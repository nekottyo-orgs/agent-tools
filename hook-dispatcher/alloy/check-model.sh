#!/usr/bin/env bash
# hook-dispatcher の transcript 差分読みモデル (hook-dispatcher/alloy/transcript.als) を検査する。
# 実行: repo root から `bash hook-dispatcher/alloy/check-model.sh [model.als]`
# 依存: java / jq / curl / sha256sum (無ければ shasum)。
#
# Alloy は 6.2.0 に固定し、配布 jar の sha256 を検証してから実行する。
# Alloy の exec は期待と異なる結果でも終了コード 0 を返すため、commands で定義された
# コマンド総数と out/receipt.json の各結果・expect を突き合わせて判定する (fail-closed)。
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

"$java_bin" -version >&2

if ! "$java_bin" -jar "$jar" commands "$MODEL" >"$work/commands.out" 2>"$work/commands.err"; then
  echo "Alloy commands の取得に失敗した: $MODEL" >&2
  cat "$work/commands.out" "$work/commands.err" >&2
  exit 1
fi

count="$(awk '
  /^[0-9]+[[:space:]]*\./ {
    line = $0
    sub(/^[0-9]+[[:space:]]*\.[[:space:]]+(Check|Run)[[:space:]]+/, "", line)
    sub(/[[:space:]].*/, "", line)
    if (line != "") n++
  }
  END { print n + 0 }
' "$work/commands.out")"

if [ "$count" -le 0 ]; then
  echo "モデルに実行対象コマンドが見つからない: $MODEL" >&2
  cat "$work/commands.out" "$work/commands.err" >&2
  exit 1
fi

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

if ! jq -e --argjson count "$count" '
  .commands | type == "object" and $count > 0 and length == $count
  and all(.[]; ((.expects // 0) as $e |
    ($e == 0 or $e == 1) and ((.solution // []) | length) == $e))
' "$receipt" >/dev/null 2>&1; then
  echo "Alloy モデル検査: expect と一致しない結果または件数不一致 ($count コマンド想定)" >&2
  jq -r '.commands | to_entries[] | "  \(.key): expect \(.value.expects // 0), 解 \((.value.solution // []) | length)"' \
    "$receipt" >&2 || cat "$work/exec.log" >&2
  exit 1
fi

jq -r '.commands | to_entries[] | "OK   \(.key): expect \(.value.expects // 0), 解 \((.value.solution // []) | length)"' \
  "$receipt"
printf 'Alloy モデル検査: %d コマンドすべて期待どおり (%s)\n' "$count" "$MODEL"
