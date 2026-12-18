#!/usr/bin/env bash
# hook-dispatcher の transcript 差分読みモデル (hook-dispatcher/alloy/transcript.als) を検査する。
# 実行: repo root から `bash hook-dispatcher/alloy/check-model.sh [model.als]`
# 依存: java / jq / curl / sha256sum (無ければ shasum)。
#
# Alloy は 6.2.0 に固定し、配布 jar の sha256 を検証してから実行する。
# Alloy の exec は期待と異なる結果でも終了コード 0 を返すため、commands で定義された
# コマンドと out/receipt.json の各結果・expect を突き合わせて判定する (fail-closed)。
# Alloy 6.2 の receipt.json は、解を持つコマンドにだけ expects と solution を書く。
# UNSAT のコマンド (expect 0 を書いていても) は両方とも書かないため、「expects が無いから
# expect 0・解 0 件」とみなすと、UNSAT/SAT を取り違えても通ってしまう。期待値はモデルの
# `commands` 出力の `expect N` から取り、receipt 側は次のすべてを要求する:
#   - コマンド名の集合がモデルのコマンドと一致し、重複がない
#   - expect の無いコマンドが無い (期待値を判定できないため失敗)
#   - expects と solution は両方あるか両方無いか
#   - あるときは expects が期待値と一致し、solution が配列で件数も期待値と一致する
#   - 無いときは期待値が 0 のときだけ許す
# この判定の自己検査を jar を取る前に実行する。
set -uo pipefail

ALLOY_VERSION=6.2.0
ALLOY_URL="https://github.com/AlloyTools/org.alloytools.alloy/releases/download/v${ALLOY_VERSION}/org.alloytools.alloy.dist.jar"
# org.alloytools.alloy.dist.jar (v6.2.0) の sha256
ALLOY_SHA256="6b8c1cb5bc93bedfc7c61435c4e1ab6e688a242dc702a394628d9a9801edb78d"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [ "$#" -gt 1 ]; then
  echo "usage: $0 [model.als]" >&2
  exit 2
fi
MODEL="${1:-$SCRIPT_DIR/transcript.als}"

if [ -n "${ALLOY_JAVA_BIN:-}" ]; then
  java_bin="$ALLOY_JAVA_BIN"
elif [ -n "${JAVA_HOME_21_X64:-}" ] && [ -x "${JAVA_HOME_21_X64}/bin/java" ]; then
  java_bin="${JAVA_HOME_21_X64}/bin/java"
else
  java_bin="java"
fi

sha256_of() { # $1=file
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | cut -d ' ' -f 1
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | cut -d ' ' -f 1
  else
    echo "sha256 を計算できない (sha256sum も shasum も無い)" >&2
    return 1
  fi
}

fetch_alloy() { # 標準出力に jar の path を返す
  cache_dir="${ALLOY_CACHE_DIR:-${RUNNER_TEMP:-${TMPDIR:-/tmp}}/hook-dispatcher-alloy}"
  jar="$cache_dir/alloy-$ALLOY_VERSION.jar"

  if [ -f "$jar" ]; then
    actual="$(sha256_of "$jar")" || return 1
    if [ "$actual" = "$ALLOY_SHA256" ]; then
      printf '%s\n' "$jar"
      return 0
    fi
    echo "キャッシュされた Alloy の sha256 が一致しないため取得し直す: $jar" >&2
  fi

  mkdir -p "$cache_dir" || return 1
  tmp="$jar.tmp.$$"
  rm -f "$tmp"
  if ! curl -fsSL --retry 3 --retry-delay 2 -o "$tmp" "$ALLOY_URL"; then
    echo "Alloy の取得に失敗: $ALLOY_URL" >&2
    rm -f "$tmp"
    return 1
  fi

  actual="$(sha256_of "$tmp")" || {
    rm -f "$tmp"
    return 1
  }
  if [ "$actual" != "$ALLOY_SHA256" ]; then
    echo "Alloy の sha256 が一致しない: 期待 $ALLOY_SHA256 / 実際 $actual" >&2
    rm -f "$tmp"
    return 1
  fi

  mv "$tmp" "$jar" || {
    rm -f "$tmp"
    return 1
  }
  printf '%s\n' "$jar"
}

# モデルの `commands` 出力から名前 -> expect の JSON オブジェクトを作る。
# expect を書いていないコマンドは null になる (してはいけない状態として判定側で弾く)。
receipt_expectations() { # $1=commands.tsv
  jq -Rn --rawfile tsv "$1" '
    [$tsv | split("\n")[] | select(length > 0) | split("\t")
     | {key: .[0],
        value: (if (.[1] // "") == "" then null else (.[1] | tonumber) end)}]
    | from_entries
  '
}

# shellcheck disable=SC2016 # jq の式なのでシェルの変数展開はさせない
RECEIPT_FILTER='
  def ok($cmd; $e):
    if ($cmd | type) != "object" then false
    elif $e == null then false
    elif ($cmd | has("expects")) != ($cmd | has("solution")) then false
    elif ($cmd | has("expects")) then
      ($cmd.expects | type) == "number" and $cmd.expects == $e
      and ($cmd.solution | type) == "array" and ($cmd.solution | length) == $e
    else
      $e == 0
    end;
  . as $root
  | if ($root.commands | type) != "object" then false
    else
      (($root.commands | keys) == ($expect | keys))
      and (($expect | length) == $count)
      and all($expect | to_entries[]; ok($root.commands[.key]; .value))
    end
'

# $1=receipt.json $2=expect の JSON $3=コマンド数。一致すれば 0。
receipt_matches() {
  jq -e --argjson expect "$2" --argjson count "$3" "$RECEIPT_FILTER" "$1" >/dev/null 2>&1
}

# receipt_matches が fail-closed であることを固定の receipt で確かめる。
receipt_selftest() {
  local dir="$work/selftest" n=0
  mkdir -p "$dir" || return 1

  # 正常: expect 1 は expects=1 と 1 件の解、expect 0 は expects / solution なし。
  printf 'checkOk\t1\ncheckUnsat\t0\n' >"$dir/commands.tsv"
  printf '%s\n' '{"commands":{"checkOk":{"expects":1,"solution":[{"instances":[]}]},"checkUnsat":{}}}' \
    >"$dir/receipt.json"
  if ! receipt_matches "$dir/receipt.json" \
    "$(receipt_expectations "$dir/commands.tsv")" 2; then
    echo "自己検査に失敗: 正常な receipt を拒否した" >&2
    return 1
  fi

  # 異常: いずれも受理してはいけない receipt。
  # expects だけ / solution だけ / 宣言 expect 1 で両方なし / 宣言 expect 0 で解あり /
  # expect 未記載 / コマンド集合の不一致 / solution が配列でない。
  while IFS='|' read -r name tsv json; do
    printf '%b' "$tsv" >"$dir/commands.tsv"
    printf '%s\n' "$json" >"$dir/receipt.json"
    local count
    count="$(wc -l <"$dir/commands.tsv" | tr -d '[:space:]')"
    if receipt_matches "$dir/receipt.json" \
      "$(receipt_expectations "$dir/commands.tsv")" "$count"; then
      echo "自己検査に失敗: 不正な receipt を受理した ($name)" >&2
      return 1
    fi
    n=$((n + 1))
  done <<'CASES'
expects_without_solution|checkOk\t1\n|{"commands":{"checkOk":{"expects":1}}}
solution_without_expects|checkOk\t1\n|{"commands":{"checkOk":{"solution":[{}]}}}
expected_sat_without_fields|checkOk\t1\n|{"commands":{"checkOk":{}}}
expected_unsat_with_solution|checkUnsat\t0\n|{"commands":{"checkUnsat":{"expects":0,"solution":[{}]}}}
unsat_solution_without_expects|checkUnsat\t0\n|{"commands":{"checkUnsat":{"solution":[]}}}
unsat_expects_without_solution|checkUnsat\t0\n|{"commands":{"checkUnsat":{"expects":0}}}
no_expect_in_model|checkNoExpect\t\n|{"commands":{"checkNoExpect":{}}}
command_set_mismatch|checkOk\t1\ncheckOther\t0\n|{"commands":{"checkOk":{"expects":1,"solution":[{}]}}}
solution_not_array|checkOk\t1\n|{"commands":{"checkOk":{"expects":1,"solution":{}}}}
expects_mismatch|checkOk\t1\n|{"commands":{"checkOk":{"expects":0,"solution":[]}}}
CASES

  printf 'receipt 検査の自己検査: %d 件 OK\n' "$n"
}

if [ ! -f "$MODEL" ]; then
  echo "モデルが無い: $MODEL" >&2
  exit 1
fi
for dep in "$java_bin" jq; do
  if ! command -v "$dep" >/dev/null 2>&1; then
    echo "依存が見つからない: $dep" >&2
    exit 1
  fi
done
if ! jar="$(fetch_alloy)"; then
  exit 1
fi

work="$(mktemp -d "${TMPDIR:-/tmp}/hook-dispatcher-alloy.XXXXXX")" || exit 1
trap 'rm -rf "$work"' EXIT

if ! receipt_selftest; then
  exit 1
fi

if ! jar="$(fetch_alloy)"; then
  exit 1
fi

"$java_bin" -version >&2

if ! "$java_bin" -jar "$jar" commands "$MODEL" >"$work/commands.out" 2>"$work/commands.err"; then
  echo "Alloy commands の取得に失敗した: $MODEL" >&2
  cat "$work/commands.out" "$work/commands.err" >&2
  exit 1
fi

# 名前<TAB>expect (未記載なら空) の一覧。receipt の照合と件数の両方に使う。
awk '
  /^[0-9]+[[:space:]]*\./ {
    line = $0
    sub(/^[0-9]+[[:space:]]*\.[[:space:]]+(Check|Run)[[:space:]]+/, "", line)
    n = split(line, w, /[[:space:]]+/)
    name = w[1]
    expected = ""
    for (i = 2; i < n; i++)
      if (w[i] == "expect" && (w[i + 1] == "0" || w[i + 1] == "1")) expected = w[i + 1]
    if (name != "") print name "\t" expected
  }
' "$work/commands.out" >"$work/commands.tsv"
count="$(wc -l <"$work/commands.tsv" | tr -d '[:space:]')"

if [ "${count:-0}" -le 0 ]; then
  echo "モデルに実行対象コマンドが見つからない: $MODEL" >&2
  cat "$work/commands.out" "$work/commands.err" >&2
  exit 1
fi
expect_json="$(receipt_expectations "$work/commands.tsv")" || exit 1

if ! "$java_bin" -jar "$jar" exec -c '*' -s minisat -t none -o "$work/out" "$MODEL" \
  >"$work/exec.log" 2>&1; then
  echo "Alloy の実行に失敗した: $MODEL" >&2
  cat "$work/exec.log" >&2
  exit 1
fi

receipt="$work/out/receipt.json"
if [ ! -f "$receipt" ]; then
  echo "receipt.json が生成されない: $receipt" >&2
  cat "$work/exec.log" >&2
  exit 1
fi

if ! receipt_matches "$receipt" "$expect_json" "$count"; then
  echo "Alloy モデル検査: expect と一致しない結果・欠落した結果・件数不一致 ($count コマンド想定)" >&2
  jq -r --argjson expect "$expect_json" '
    .commands | to_entries[] | .key as $k
    | "  \($k): model expect \($expect[$k] // "未記載"), receipt expects \(if (.value | has("expects")) then (.value.expects | tostring) else "なし" end), 解 \(if ((.value.solution? // null) | type) == "array" then ((.value.solution | length) | tostring) else "なし" end)"
  ' "$receipt" >&2 || cat "$work/exec.log" >&2
  exit 1
fi

jq -r --argjson expect "$expect_json" '
  .commands | to_entries[] | .key as $k
  | "OK   \($k): expect \($expect[$k]), 解 \(if (.value | has("solution")) then (.value.solution | length) else 0 end)"
' "$receipt"
printf 'Alloy モデル検査: %d コマンドすべて期待どおり (%s)\n' "$count" "$MODEL"
