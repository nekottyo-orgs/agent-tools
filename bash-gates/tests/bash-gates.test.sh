#!/usr/bin/env bash
# bash-gates (Rust の親 hook) の回帰テスト。
# 子は本物を使わず、BASH_GATES_DIR に置いた偽の子と小さな manifest で、きっかけ語の照合と合成規則を検証する。
# バイナリのビルドが要るので、cargo が無ければ理由を出して skip する。lean が無ければ Lean の検査だけ skip する。
# 実行: repo root から `bash bash-gates/tests/bash-gates.test.sh`
#
# set -e を外している理由 (why): 1 ケースの失敗で途中終了すると残りのケースが
# 検証されないまま集計されてしまう。全ケースを最後まで走らせて pass/fail を数え上げるため、あえて -e を付けない。
set -uo pipefail

# 対象はテストファイルからの相対で解決する (worktree 並走時に別コピーを検証しないため)
TOOL_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
pass=0
fail=0

assert_eq() { # $1=期待値 $2=実際値 $3=説明
  if [ "$1" = "$2" ]; then
    pass=$((pass + 1))
    printf 'OK   %s\n' "$3"
  else
    fail=$((fail + 1))
    printf 'NG   期待 [%s] / 実際 [%s] : %s\n' "$1" "$2" "$3"
  fi
}
assert_contains() { # $1=対象文字列 $2=含まれるべき文字列 $3=説明
  case "$1" in
  *"$2"*)
    pass=$((pass + 1))
    printf 'OK   %s\n' "$3"
    ;;
  *)
    fail=$((fail + 1))
    printf 'NG   "%s" が含まれない : %s (出力=%s)\n' "$2" "$3" "$1"
    ;;
  esac
}
assert_empty() { # $1=実際値(標準出力) $2=説明
  if [ -z "$1" ]; then
    pass=$((pass + 1))
    printf 'OK   %s\n' "$2"
  else
    fail=$((fail + 1))
    printf 'NG   出力が空でない : %s (出力=%s)\n' "$2" "$1"
  fi
}

# Lean: 証明が warning (sorry を含む) なしで通り、モデルから作り直した表が commit 済みの表と同じ。
# cargo test は表と Rust を比べるだけなので、ここで見ないとモデルや証明が壊れても気づけない。lean が無ければ skip
LEAN_DIR="$TOOL_ROOT/lean"
if command -v lean >/dev/null 2>&1; then
  lean_tmp="$(mktemp -d)"
  lean_out="$(lean -R "$LEAN_DIR" -o "$lean_tmp/BashGates.olean" "$LEAN_DIR/BashGates.lean" 2>&1)"
  assert_eq 0 "$?" "lean. 証明が通る"
  # Lean 自身の診断 (file:行:列: warning:) だけを見る。elan の proxy は toolchain の場所によって
  # "warning: could not canonicalize path" を stderr に出すが、証明とは無関係
  assert_eq '' "$(printf '%s\n' "$lean_out" | grep -E ':[0-9]+:[0-9]+: (warning|error)|sorryAx|ofReduceBool')" "lean. warning と sorry と native_decide が無い"
  # Vectors.lean は cwd からの相対パス bash-gates/lean/vectors.txt に書く。実物を上書きしないよう一時領域で作る
  mkdir -p "$lean_tmp/bash-gates/lean"
  (cd "$lean_tmp" && LEAN_PATH="$lean_tmp" lean --run "$LEAN_DIR/Vectors.lean" >/dev/null 2>&1)
  cmp -s "$lean_tmp/bash-gates/lean/vectors.txt" "$LEAN_DIR/vectors.txt"
  assert_eq 0 "$?" "lean. モデルから作り直した表が vectors.txt と一致"
  lifecycle_out="$(lean "$LEAN_DIR/ChildLifecycle.lean" 2>&1)"
  assert_eq 0 "$?" "lean. ChildLifecycle の証明が通る"
  assert_eq '' "$(printf '%s\n' "$lifecycle_out" | grep -E ':[0-9]+:[0-9]+: (warning|error)|sorryAx|ofReduceBool')" "lean. ChildLifecycle に warning と sorry と native_decide が無い"
  rm -rf "$lean_tmp"
else
  echo "lean が無いので Lean の証明検査を skip"
fi

CARGO="$(command -v cargo || true)"
if [ -z "$CARGO" ]; then
  echo "cargo が無いので skip"
  printf '結果: pass=%d fail=%d\n' "$pass" "$fail"
  [ "$fail" -eq 0 ]
  exit $?
fi

if ! "$CARGO" build --release --offline --quiet --manifest-path "$TOOL_ROOT/Cargo.toml"; then
  echo "NG   bash-gates のビルドに失敗"
  exit 1
fi
# workspace の root の target/ に出る
BIN="$TOOL_ROOT/../target/release/bash-gates"

# 0. 関数単位で Lean のモデル (lean/BashGates.lean) と一致する。表は lean/vectors.txt、比べるのは main.rs の #[cfg(test)]
"$CARGO" test --release --offline --quiet --manifest-path "$TOOL_ROOT/Cargo.toml" >/dev/null 2>&1
assert_eq 0 "$?" "0. cargo test (Lean のモデルとの突き合わせ) が通る"

TMP_ROOT="$(mktemp -d)"
cleanup() {
  for pf in "$CTL"/*.grandchild_pid "$CTL"/*.moved_pid; do
    [ -f "$pf" ] || continue
    gpid="$(cat "$pf" 2>/dev/null || true)"
    if [ -n "$gpid" ] && ps -p "$gpid" -o args= 2>/dev/null | grep -qE 'sleep|python3'; then
      kill -KILL "$gpid" 2>/dev/null || true
    fi
  done
  rm -rf "$TMP_ROOT"
}
trap cleanup EXIT
CHILD_DIR="$TMP_ROOT/children"
CTL="$TMP_ROOT/ctl"
MANIFEST="$TMP_ROOT/manifest.json"
HOOK_LOG="$TMP_ROOT/hook-events.jsonl"
export BASH_GATES_DIR="$CHILD_DIR" BASH_GATES_MANIFEST="$MANIFEST" BASH_GATES_FRESH=1 FAKE_CTL="$CTL" HOOK_LOG_FILE="$HOOK_LOG"

NAMES="a b c sub gh1 slow"
mkdir -p "$CHILD_DIR"
cat >"$TMP_ROOT/fake.sh" <<'FAKE'
#!/usr/bin/env bash
n="$(basename "$0" .sh)"
cat >/dev/null
touch "$FAKE_CTL/$n.ran"
if [ -f "$FAKE_CTL/$n.move_pgid_sleep" ]; then
  exec python3 -c '
import os, sys, time
os.setpgid(0, os.getpgid(os.getppid()))
with open(sys.argv[1], "w") as f:
    f.write(str(os.getpid()))
time.sleep(float(sys.argv[2]))
' "$FAKE_CTL/$n.moved_pid" "$(cat "$FAKE_CTL/$n.move_pgid_sleep")"
fi
if [ -f "$FAKE_CTL/$n.split_pgid_sleep" ]; then
  exec python3 -c '
import os, sys, time
child_pid = os.getpid()
gc = os.fork()
if gc == 0:
    os.execvp("sleep", ["sleep", sys.argv[3]])
os.setpgid(0, os.getpgid(os.getppid()))
for path, pid in ((sys.argv[1], child_pid), (sys.argv[2], gc)):
    tmp = f"{path}.tmp"
    with open(tmp, "w") as f:
        f.write(f"{pid}\n")
    os.replace(tmp, path)
time.sleep(float(sys.argv[3]))
' "$FAKE_CTL/$n.moved_pid" "$FAKE_CTL/$n.grandchild_pid" "$(cat "$FAKE_CTL/$n.split_pgid_sleep")"
fi
if [ -f "$FAKE_CTL/$n.grandchild_sleep" ]; then
  sleep "$(cat "$FAKE_CTL/$n.grandchild_sleep")" &
  echo $! >"$FAKE_CTL/$n.grandchild_pid"
  wait
fi
[ -f "$FAKE_CTL/$n.sig" ] && kill -s "$(cat "$FAKE_CTL/$n.sig")" "$$"
[ -f "$FAKE_CTL/$n.sleep" ] && sleep "$(cat "$FAKE_CTL/$n.sleep")"
[ -f "$FAKE_CTL/$n.err" ] && cat "$FAKE_CTL/$n.err" >&2
[ -f "$FAKE_CTL/$n.out" ] && cat "$FAKE_CTL/$n.out"
exit "$(cat "$FAKE_CTL/$n.rc" 2>/dev/null || echo 0)"
FAKE
for n in $NAMES; do
  cp "$TMP_ROOT/fake.sh" "$CHILD_DIR/$n.sh"
  chmod +x "$CHILD_DIR/$n.sh"
done
cat >"$MANIFEST" <<'J'
{"dispatched":[
 {"command":"a.sh","via":"bash-gates.sh","timeout":10,"words":["git"]},
 {"command":"b.sh","via":"bash-gates.sh","timeout":10,"words":["git"]},
 {"command":"c.sh","via":"bash-gates.sh","timeout":10,"words":["git"]},
 {"command":"sub.sh","via":"bash-gates.sh","timeout":10,"substrings":["SUB_SKIP"]},
 {"command":"gh1.sh","via":"bash-gates.sh","timeout":10,"words":["gh"]},
 {"command":"slow.sh","via":"bash-gates.sh","timeout":1,"words":["slowcmd"]},
 {"command":"other.sh","via":"another.sh","words":["git"]}]}
J

reset() { rm -rf "$CTL"; mkdir -p "$CTL"; }
decision() { # $1=名前 $2=deny|ask $3=理由
  jq -cn --arg d "$2" --arg r "$3" '{hookSpecificOutput:{hookEventName:"PreToolUse",permissionDecision:$d,permissionDecisionReason:$r}}' >"$CTL/$1.out"
}
run() { # $1=Bash の command。終了コードは $RC に入る
  jq -cn --arg c "$1" '{tool_name:"Bash",tool_input:{command:$c}}' | "$BIN" 2>/dev/null
  RC=${PIPESTATUS[1]}
}
run_raw() { printf '%s' "$1" | "$BIN" 2>/dev/null; RC=$?; }
# $(run ...) は subshell なので RC が戻らない。終了コードを見るケースはこちらで stdout を $out に受ける
runo() { run "$1" >"$TMP_ROOT/stdout"; out="$(cat "$TMP_ROOT/stdout")"; }
ran() { # 起動された子の名前を空白区切りで返す
  local n r=""
  for n in $NAMES; do [ -e "$CTL/$n.ran" ] && r="$r $n"; done
  printf '%s' "${r# }"
}
reason() { jq -r '.hookSpecificOutput.permissionDecisionReason' <<<"$1"; }

# 1. きっかけ語なしは子を 1 本も起動せず stdout 空
for c in 'ls -la' 'cat github.com/x' 'ls /home/x/.gh/worktrees/foo' 'echo $HOME'; do
  reset; out="$(run "$c")"
  assert_empty "$out" "1. [$c] は stdout 空"
  assert_eq "" "$(ran)" "1. [$c] は子を起動しない"
done

# 2. words の境界
for c in 'git status' 'cd x && git commit' 'g""it add -A' '\git add -A' '/usr/bin/git log' $'printf \'prefix\\\ng\'it' $'printf \'prefix\\\r\ng\'it'; do
  reset; run "$c" >/dev/null
  assert_eq "a b c" "$(ran)" "2. [$c] は git の子を起動する"
done
reset; run $'echo g\\\nh' >/dev/null
assert_eq "gh1" "$(ran)" "2. [echo g\\nh] は gh の子を起動する"
for c in 'git-lfs ls-files' 'legit run' $'printf \'prefix\\\ng\'ot' "printf 'prefixgit'"; do
  reset; run "$c" >/dev/null
  assert_eq "" "$(ran)" "2. [$c] は起動しない"
done

# 3. substrings
reset; run 'SUB_SKIP=1 make' >/dev/null
assert_eq "sub" "$(ran)" "3. substrings で該当の子だけ起動"
reset; run 'gh pr view 1' >/dev/null
assert_eq "gh1" "$(ran)" "3. gh は gh の子だけ起動 (via が別の子は対象外)"

# 4. 壊れた入力は全員起動 (via が違う子は除く)
reset; run_raw '{broken' >/dev/null
assert_eq "a b c sub gh1 slow" "$(ran)" "4. 入力 JSON が壊れていれば全員起動"
reset; run_raw '{"tool_input":{"command":123}}' >/dev/null
assert_eq "a b c sub gh1 slow" "$(ran)" "4. command が文字列でなければ全員起動"

# 4b. コマンド位置の展開・行継続・グロブ・不透明コマンド・パース不能境界は全員起動
for c in \
  'g$()h pr merge 1 -R owner/repo' \
  'g$(:)h pr merge 1 -R owner/repo' \
  'g${UNSET_XYZ}h pr merge 1 -R owner/repo' \
  "\$'\\x67h' pr merge 1 -R owner/repo" \
  "g\$''h pr merge 1 -R owner/repo" \
  '/usr/bin/g[h] pr merge 1 -R owner/repo' \
  'c=$(echo gh); $c pr merge 1 -R owner/repo' \
  $'g\\\nh pr merge 1 -R owner/repo' \
  $'g\\\r\nh pr merge 1 -R owner/repo' \
  $'pri\\\nntf ok' \
  $'"pri\\\nntf" ok' \
  'eval "gh pr merge 1"' \
  'exec gh pr merge 1' \
  'sh -c "gh pr merge 1"' \
  'bash -c "git commit"' \
  'true; g$()h pr merge 1' \
  'echo $(case x in x) g$()h pr merge 1;; esac)' \
  $'cat <<EOF\n\'\nEOF\ng$()h pr merge 1' \
  $'cat <<EOF\n\' $(g$()h pr merge 1)\nEOF' \
  'echo "${x:-"'"'"'"}" ; g$()h pr merge 1' \
  'echo "${x:-" #"}" ; g$()h pr merge 1' \
  'echo `g\$()h pr merge 1`' \
  'echo `echo \`g$()h pr merge 1\``' \
  $'echo $(( ${x/\\\'/0} + 0 )); g$()h pr merge 1 # \'))' \
  "cat 'unclosed" \
  'cat "unclosed' \
  $'# comment\ng$()h pr merge 1' \
  $'true # c\ng$()h pr merge 1' \
  "echo 'g\$()h pr merge 1' | bash" \
  "<<< 'g\$()h pr merge 1' sh" \
  "bash /dev/stdin <<< 'g\$()h pr merge 1'" \
  "BASH_ENV=<(echo 'g\$()h pr merge 1') bash /dev/null" \
  "bash \$'-c' 'g\$()h pr merge 1'" \
  "bash -eo pipefail -c 'g\$()h pr merge 1'" \
  "source <(echo 'g\$()h pr merge 1')" \
  "'.' <(echo 'g\$()h pr merge 1')" \
  "trap 'g\$()h pr merge 1' EXIT" \
  "alias x='g\$()h'; x pr merge 1" \
  "x='a[\$(g\$()h pr merge 1)]'; : \$((x))" \
  'x='\''$(g$()h pr merge 1)'\''; : "${x@P}"' \
  "command -p sh -c 'g\$()h pr merge 1'" \
  "echo 1 | xargs -P 1 g\$()h pr merge 1" \
  "printf '\\x67h pr merge 1\\n' | xargs env" \
  "env -S'g\${U}h pr merge 1'" \
  "timeout 10 g\$()h pr merge 1" \
  "find . -maxdepth 0 -exec g\$()h pr merge 1 \\;" \
  "FOO+=bar g\$()h pr merge 1" \
  "/usr/bin/g@(h) pr merge 1" \
  "HOME=\$(type -P g\$()h); ~ pr merge 1" \
  '\' \
  '[\' \
  "env -u >/dev/null foo sh -c 'g\$()h pr merge 1'" \
  "env -u foo sh -c \"echo ok\"" \
  $'xargs # note\n' \
  $'(printf \'\\x67h pr merge 1\\n\' | xargs env)' \
  "echo 1 | xargs -e sh /dev/fd/3 3<<< 'g\$()h pr merge 1'" \
  "echo 1 | xargs --eof sh /dev/fd/3 3<<< 'g\$()h pr merge 1'" \
  "echo 1 | xargs --replace sh /dev/fd/3 3<<< 'g\$()h pr merge 1'" \
  '[[ x ]](sh)' \
  ">\"\$(g\$()h pr merge 1)\" echo ok" \
  '"$DEST"' \
  "function f { g\$()h pr merge 1; }; f" \
  'v=abcdef; x='\''a[$(g$()h pr merge 1)]'\''; echo "${v:x}"' \
  'f=-exec; find . -maxdepth 0 $f g$()h pr merge 1 \;' \
  'find . -maxdepth 0 $(echo -exec) g$()h pr merge 1 \;' \
  $'>&2<<EOF g$()h pr merge 1\nEOF' \
  $'<&0<<EOF g$()h pr merge 1\nEOF' \
  $'>&2<<-EOF g$()h pr merge 1\nEOF' \
  $'env -u >&2<<EOF foo sh /dev/fd/3 3<<< \'g$()h pr merge 1\'\nEOF' \
  "env -u 2>/dev/null foo sh -c 'echo ok'" \
  'x='\''a[$(g$()h pr merge 1)]'\''; echo "${?:x}"' \
  'x='\''a[$(g$()h pr merge 1)]'\''; echo "${-:x}"' \
  'x='\''a[$(g$()h pr merge 1)]'\''; echo "${?:0:x}"' \
  'x='\''a[$(g$()h pr merge 1)]'\''; echo "${-:0:x}"' \
  'x='\''a[$(g$()h pr merge 1)]'\''; echo "${v:-${?:x}}"' \
  'time function f { g$()h pr merge 1; }; f' \
  'time -p function f { g$()h pr merge 1; }; f' \
  "echo 1 | xargs --max-lines sh /dev/fd/3 3<<< 'g\$()h pr merge 1'" \
  'find . -maxdepth 0 -{true,exec} sh /dev/fd/3 \; 3<<< '\''g$()h pr merge 1'\''' \
  'find . -maxdepth 0 {-print,-exec} sh /dev/fd/3 \; 3<<< '\''g$()h pr merge 1'\''' \
  'find . -maxdepth 0 {a,-exec} sh /dev/fd/3 \; 3<<< '\''g$()h pr merge 1'\''' \
  'HOME=-exec; find . -maxdepth 0 ~ sh /dev/fd/3 \; 3<<< '\''g$()h pr merge 1'\''' \
  'OLDPWD=-exec; find . -maxdepth 0 ~- sh /dev/fd/3 \; 3<<< '\''g$()h pr merge 1'\''' \
  'set -- abcdef; x='\''a[$(g$()h pr merge 1)]'\''; echo "${!#:x}"' \
  'set -- abcdef; x='\''a[$(g$()h pr merge 1)]'\''; echo "${!#:0:x}"' \
  'x='\''a[$(g$()h pr merge 1)]'\''; echo "${!?:x}"' \
  'x='\''a[$(g$()h pr merge 1)]'\''; echo "${!?:0:x}"' \
  'x='\''a[$(g$()h pr merge 1)]'\''; echo "${!:x}"' \
  "env -u 2147483648>/dev/null sh /dev/fd/3 3<<< 'g\$()h pr merge 1'" \
  "env -u 9223372036854775808>/dev/null sh /dev/fd/3 3<<< 'g\$()h pr merge 1'" \
  'unset v w; echo "${v:-${w:-'\''$(g$()h pr merge 1)'\''}}"' \
  'unset v; echo "${v:-$'\''$(g$()h pr merge 1)'\''}"' \
  'PWD=-exec; find . -maxdepth 0 ~+0 sh /dev/fd/3 \; 3<<< '\''g$()h pr merge 1'\''' \
  'PWD=-exec; find . -maxdepth 0 ~-0 sh /dev/fd/3 \; 3<<< '\''g$()h pr merge 1'\''' \
  'find . -maxdepth 0 ! -name {x,}-exec sh /dev/fd/3 \; 3<<< '\''g$()h pr merge 1'\''' \
  'find . -maxdepth 0 ! -name {,}-exec sh /dev/fd/3 \; 3<<< '\''g$()h pr merge 1'\''' \
  'find . -maxdepth 0 ! -name {a,}-execdir sh /dev/fd/3 \; 3<<< '\''g$()h pr merge 1'\''' \
  'find . -maxdepth 0 -{e..e}xec sh /dev/fd/3 \; 3<<< '\''g$()h pr merge 1'\''' \
  'find . -maxdepth 0 -{a..z}xec sh /dev/fd/3 \; 3<<< '\''g$()h pr merge 1'\''' \
  'HOME=-exec; find . -maxdepth 0 ! -name {a,~} sh /dev/fd/3 \; 3<<< '\''g$()h pr merge 1'\''' \
  'OLDPWD=-exec; find . -maxdepth 0 ! -name {a,~-} sh /dev/fd/3 \; 3<<< '\''g$()h pr merge 1'\''' \
  'PWD=-exec; find . -maxdepth 0 ! -name {a,~+} sh /dev/fd/3 \; 3<<< '\''g$()h pr merge 1'\''' \
  'HOME=-exec; find . -maxdepth 0 ! -name ~{a,} sh /dev/fd/3 \; 3<<< '\''g$()h pr merge 1'\''' \
  'HOME=-exec; find . -maxdepth 0 ! -name {a,}~ sh /dev/fd/3 \; 3<<< '\''g$()h pr merge 1'\''' \
  'xargs -I CMD env CMD -c '\''g$(:)h pr merge 1'\''' \
  'xargs -I CMD CMD -c '\''g$(:)h pr merge 1'\''' \
  'xargs --replace=CMD env CMD -c '\''g$(:)h pr merge 1'\''' \
  'xargs -ICMD env CMD -c '\''g$(:)h pr merge 1'\''' \
  'xargs -J CMD env CMD -c '\''g$(:)h pr merge 1'\''' \
  'xargs -I X find . -maxdepth 0 -exec X {} \;' \
  'env -u {FOO,sh,-c} '\''g$(:)h pr merge 1'\''' \
  'sudo -u {root,sh,-c} '\''g$(:)h pr merge 1'\''' \
  'env -u {a..b} '\''g$(:)h pr merge 1'\''' \
  'env -u A=$(echo A sh -c) '\''g$(:)h pr merge 1'\''' \
  'env -u * '\''g$(:)h pr merge 1'\''' \
  'env -u [a] '\''g$(:)h pr merge 1'\''' \
  'x='\''a[$(g$(:)h pr merge 1)]'\''; for ((x;0;0)); do :; done' \
  'x='\''a[$(g$(:)h pr merge 1)]'\''; for((x;0;0)); do :; done' \
  $'x=\'a[$(g$(:)h pr merge 1)]\'; for  \t((x;0;0)); do :; done' \
  $'x=\'a[$(g$(:)h pr merge 1)]\'; for \\\n((x;0;0)); do :; done' \
  'x='\''a[$(g$(:)h pr merge 1)]'\''; if((x)); then :; fi' \
  'x='\''a[$(g$(:)h pr merge 1)]'\''; while((x)); do break; done' \
  'x='\''a[$(g$(:)h pr merge 1)]'\''; time((x))' \
  'x='\''a[$(g$(:)h pr merge 1)]'\''; time -p((x))' \
  'x='\''a[$(g$(:)h pr merge 1)]'\''; time for((x;0;0)); do :; done' \
  'env '\''FOO=bar'\'' sh -c '\''g$()h pr merge 1'\''' \
  'sudo '\''A=b'\'' sh -c '\''g$()h pr merge 1'\''' \
  'env "FOO=bar" sh -c '\''g$()h pr merge 1'\''' \
  'env FOO\=bar sh -c '\''g$()h pr merge 1'\''' \
  'env 1=2 sh -c '\''g$()h pr merge 1'\''' \
  'env -- '\''A=b'\'' sh -c '\''g$()h pr merge 1'\''' \
  'env '\''A=b'\'' g$()h pr merge 1' \
  'xargs --replace env {} -c '\''g$(:)h pr merge 1'\''' \
  'xargs -I X xargs -I Y X -c '\''g$(:)h pr merge 1'\''' \
  'xargs -I X xargs -a /dev/null -I Y X -c '\''g$(:)h pr merge 1'\''' \
  'xargs -I X env xargs -I Y X -c '\''g$(:)h pr merge 1'\''' \
  'xargs -I X xargs --replace=Y X -c '\''g$(:)h pr merge 1'\''' \
  'xargs -I X xargs -IY X -c '\''g$(:)h pr merge 1'\''' \
  'xargs -I X xargs -J Y X -c '\''g$(:)h pr merge 1'\''' \
  'xargs -I X xargs --replace X -c '\''g$(:)h pr merge 1'\''' \
  'xargs -I R env R=x echo' \
  'xargs -I R sudo R=x echo' \
  'xargs -I A=B env A=B echo' \
  'env -u ? '\''g$(:)h pr merge 1'\''' \
  'echo $(for ((x;0;0)); do :; done)' \
  'case x in x) for ((x;0;0)); do :; done;; esac' \
  'x='\''a[$(g$()h pr merge 1)]'\''; echo "${!x}"' \
  'x='\''a[$(g$()h pr merge 1)]'\''; echo "${!x:-default}"' \
  'x='\''a[$(g$()h pr merge 1)]'\''; echo "${!x-foo:bar}"' \
  'echo "${!v:-default}"' \
  'echo "${!v-foo:bar}"' \
  'echo "${!a[0]}"' \
  'echo "${!a[@]+alt}"' \
  'echo "${!*}"' \
  'echo "${v:-${!x}}"' \
  'v=x; x='\''a[$(g$()h pr merge 1)]'\''; echo "${!v}"' \
  'v=w; w=x; x='\''a[$(g$()h pr merge 1)]'\''; echo "${!v}"' \
  'x='\''a[$(g$()h pr merge 1)]'\''; for ((x;0;)); do :; done' \
  'declare -n r='\''a[$(g$()h pr merge 1)]'\''; echo "$r"' \
  'declare -n r; r='\''a[$(g$()h pr merge 1)]'\''; echo "$r"' \
  'declare -n r=t; r='\''a[$(g$()h pr merge 1)]'\''; echo "$r"' \
  'declare -rn r='\''a[$(g$()h pr merge 1)]'\''; echo "$r"' \
  'declare "-n" r='\''a[$(g$()h pr merge 1)]'\''; echo "$r"' \
  'builtin declare -n r='\''a[$(g$()h pr merge 1)]'\''; echo "$r"' \
  'typeset -n r='\''a[$(g$()h pr merge 1)]'\''; echo "$r"' \
  'f(){ local -n r='\''a[$(g$()h pr merge 1)]'\''; echo "$r"; }; f' \
  'declare $'\''-n'\'' r='\''a[$(g$()h pr merge 1)]'\''; echo "$r"' \
  'declare $'\''\x2dn'\'' r='\''a[$(g$()h pr merge 1)]'\''; echo "$r"' \
  'declare $'\''-'\''n r='\''a[$(g$()h pr merge 1)]'\''; echo "$r"' \
  'declare -$'\''\x6e'\'' r='\''a[$(g$()h pr merge 1)]'\''; echo "$r"' \
  'typeset $'\''-n'\'' r='\''a[$(g$()h pr merge 1)]'\''; echo "$r"' \
  'f(){ local $'\''-n'\'' r='\''a[$(g$()h pr merge 1)]'\''; echo "$r"; }; f' \
  'f=-n; declare $f r='\''a[$(g$()h pr merge 1)]'\''; echo "$r"' \
  'f=-n; declare "$f" r='\''a[$(g$()h pr merge 1)]'\''; echo "$r"' \
  'f=n; declare -"$f" r='\''a[$(g$()h pr merge 1)]'\''; echo "$r"' \
  'declare ${x:--n} r='\''a[$(g$()h pr merge 1)]'\''; echo "$r"' \
  'declare "${x:--n}" r='\''a[$(g$()h pr merge 1)]'\''; echo "$r"' \
  'declare -${x:-n} r='\''a[$(g$()h pr merge 1)]'\''; echo "$r"' \
  'declare $(printf %s -n) r='\''a[$(g$()h pr merge 1)]'\''; echo "$r"' \
  'declare -$(printf n) r='\''a[$(g$()h pr merge 1)]'\''; echo "$r"' \
  'declare -A k=([-n]=1); declare "${!k[@]}" r='\''a[$(g$()h pr merge 1)]'\''; echo "$r"' \
  'declare {-,}n r='\''a[$(g$()h pr merge 1)]'\''; echo "$r"' \
  'declare {,-n} r='\''a[$(g$()h pr merge 1)]'\''; echo "$r"' \
  'declare {,}-n r='\''a[$(g$()h pr merge 1)]'\''; echo "$r"' \
  'typeset {,-n} r='\''a[$(g$()h pr merge 1)]'\''; echo "$r"' \
  'f(){ local {,-n} r='\''a[$(g$()h pr merge 1)]'\''; echo "$r"; }; f' \
  'HOME=-n; declare ~ r='\''a[$(g$()h pr merge 1)]'\''; echo "$r"' \
  'declare -? r='\''a[$(g$()h pr merge 1)]'\''; echo "$r"' \
  'declare -[n] r='\''a[$(g$()h pr merge 1)]'\''; echo "$r"' \
  'declare @(-n) r='\''a[$(g$()h pr merge 1)]'\''; echo "$r"' \
  'declare +i -n r='\''a[$(g$()h pr merge 1)]'\''; echo "$r"' \
  'declare >/dev/null -n r='\''a[$(g$()h pr merge 1)]'\''; echo "$r"' \
  $'x=\'a[$(g$()h pr merge 1)]\'; echo $\\\n{!x}' \
  $'x=\'a[$(g$()h pr merge 1)]\'; echo "$\\\n{!x}"' \
  $'x=\'a[$(g$()h pr merge 1)]\'; echo "${v:-$\\\n{!x}}"' \
  $'x=\'a[$(g$()h pr merge 1)]\'; for (\\\n(x;0;)); do :; done' \
  $'echo "$\\\n(g$()h pr merge 1)"' \
  $'x=\'a[$(g$()h pr merge 1)]\'; echo $\\\n(\\\n(x))' \
  $'x=\'a[$(g$()h pr merge 1)]\'; (\\\n(x))' \
  $'x=\'a[$(g$()h pr merge 1)]\'; if(\\\n(x)); then :; fi' \
  $'x=\'$(g$()h pr merge 1)\'; echo "${x@\\\nP}"' \
  $'cat <\\\n<EOF\n\'\nEOF\necho \'; g$()h pr merge 1' \
  'echo ${v:-{}; declare -n r='\''a[$(g$()h pr merge 1)]'\''; echo "$r" #}' \
  'echo ${!:-{}; declare -n r='\''a[$(g$()h pr merge 1)]'\''; echo "$r" #}' \
  'echo ${v:-{}; x='\''a[$(g$()h pr merge 1)]'\''; for ((x;0;)); do :; done #}' \
  'echo ${v:-{}; g$()h pr merge 1 #}' \
  'declare {fd}>/dev/null -n r='\''a[$(g$()h pr merge 1)]'\''; echo "$r"' \
  'typeset {fd}>/dev/null -n r='\''a[$(g$()h pr merge 1)]'\''; echo "$r"' \
  'f(){ local {fd}>/dev/null -n r='\''a[$(g$()h pr merge 1)]'\''; echo "$r"; }; f' \
  'builtin declare {fd}>/dev/null -n r='\''a[$(g$()h pr merge 1)]'\''; echo "$r"' \
  'declare -r {fd}>/dev/null -n r='\''a[$(g$()h pr merge 1)]'\''; echo "$r"' \
  'declare {fd}</dev/null -n r='\''a[$(g$()h pr merge 1)]'\''; echo "$r"' \
  'declare {fd}<<<x -n r='\''a[$(g$()h pr merge 1)]'\''; echo "$r"' \
  'declare {fd}>>/dev/null -n r='\''a[$(g$()h pr merge 1)]'\''; echo "$r"' \
  'declare {fd}>&1 -n r='\''a[$(g$()h pr merge 1)]'\''; echo "$r"' \
  'declare {fd}<>/dev/null -n r='\''a[$(g$()h pr merge 1)]'\''; echo "$r"' \
  $'declare {fd}<<EOF -n r=\'a[$(g$()h pr merge 1)]\'\nEOF' \
  'declare {fd}>/dev/null $'\''-n'\'' r='\''a[$(g$()h pr merge 1)]'\''; echo "$r"' \
  'f=-n; declare {fd}>/dev/null $f r='\''a[$(g$()h pr merge 1)]'\''; echo "$r"' \
  'shopt -s nullglob; declare zzz_nomatch_* -n r='\''a[$(g$()h pr merge 1)]'\''; echo "$r"' \
  'shopt -s nullglob; declare zzz_nomatch_? -n r='\''a[$(g$()h pr merge 1)]'\''; echo "$r"' \
  'shopt -s nullglob; declare a[0] -n r='\''a[$(g$()h pr merge 1)]'\''; echo "$r"' \
  'shopt -s nullglob; declare '\''a'\''* -n r='\''a[$(g$()h pr merge 1)]'\''; echo "$r"' \
  'shopt -s nullglob; declare \a* -n r='\''a[$(g$()h pr merge 1)]'\''; echo "$r"' \
  'shopt -s nullglob; declare "a"* -n r='\''a[$(g$()h pr merge 1)]'\''; echo "$r"' \
  'shopt -s nullglob; f=-n; declare a* $f r='\''a[$(g$()h pr merge 1)]'\''; echo "$r"' \
  $'shopt -s extglob nullglob\ndeclare a*(nomatch) -n r=\'a[$(g$()h pr merge 1)]\'; echo "$r"' \
  $'shopt -s extglob nullglob\ndeclare a?(nomatch) -n r=\'a[$(g$()h pr merge 1)]\'; echo "$r"' \
  'shopt -s nullglob; typeset a* -n r='\''a[$(g$()h pr merge 1)]'\''; echo "$r"' \
  'shopt -s nullglob; f(){ local a* -n r='\''a[$(g$()h pr merge 1)]'\''; echo "$r"; }; f' \
  'echo "${v%'\''}" #'\''}" ; x='\''a[$(g$()h pr merge 1)]'\''; echo "${!x}"' \
  'echo "${v%'\''}" #'\''}" ; x='\''a[$(g$()h pr merge 1)]'\''; for ((x;0;)); do :; done' \
  'echo "${v%'\''}" #'\''}" ; declare -n r='\''a[$(g$()h pr merge 1)]'\''; echo "$r"' \
  'echo "${v%'\''}" #'\''}" ; g$()h pr merge 1' \
  'echo "${v##'\''}" #'\''}" ; g$()h pr merge 1' \
  'echo "${v/'\''}" #'\''}" ; g$()h pr merge 1' \
  'echo "${v%'\''a"b'\''}" ; g$()h pr merge 1' \
  'echo "${v%'\'''\''}" ; g$()h pr merge 1' \
  'echo "${v%'\''unclosed}"' \
  'echo "${v:-'\''$(g$()h pr merge 1)'\''}"' \
  'echo "${v:-$'\''$(g$()h pr merge 1)'\''}"' \
  'echo "${v:-'\''foo'\''}"' \
  'declare -i x; x='\''a[$(g$()h pr merge 1)]'\''' \
  'local -i x; x='\''a[$(g$()h pr merge 1)]'\''' \
  'f(){ local -i x; x='\''a[$(g$()h pr merge 1)]'\''; }; f' \
  'typeset -i x; x='\''a[$(g$()h pr merge 1)]'\''' \
  'declare -i x=y' \
  'local -i x=y' \
  'f(){ local -i x=y; }; f' \
  'typeset -i x=y' \
  'declare -ri x=y' \
  'declare -i x='\''a[$(g$()h pr merge 1)]'\''' \
  'declare -i x="$y"' \
  'declare -i x=1${y}' \
  'declare -i x=0 y=z' \
  'declare -i x=0 y' \
  'declare -i a=(y)' \
  'declare '\''a[$(g$()h pr merge 1)]'\''=1' \
  'declare "a[$(g$()h pr merge 1)]"=1' \
  'declare a[x]=1' \
  'declare -- '\''a[$(g$()h pr merge 1)]'\''=1' \
  'declare x=1 '\''a[$(g$()h pr merge 1)]'\''=1' \
  'local '\''a[$(g$()h pr merge 1)]'\''=1' \
  'typeset '\''a[$(g$()h pr merge 1)]'\''=1' \
  'printf -v '\''a[$(g$()h pr merge 1)]'\'' 1' \
  'printf -v a[x] 1' \
  'printf -v '\''a[0]'\'' 1' \
  'printf -v "$v" '\''%s'\'' x' \
  'printf -v'\''a[$(g$()h pr merge 1)]'\'' 1' \
  'builtin printf -v '\''a[$(g$()h pr merge 1)]'\'' 1' \
  'printf '\''%s'\'' x; printf -v '\''a[$(g$()h pr merge 1)]'\'' 1' \
  'read '\''a[$(g$()h pr merge 1)]'\'' <<< 1' \
  'read -r '\''a[$(g$()h pr merge 1)]'\'' <<< 1' \
  'read -r -p '\''p:'\'' '\''a[$(g$()h pr merge 1)]'\'' <<< 1' \
  'read -rn1 x '\''a[$(g$()h pr merge 1)]'\'' <<< '\''1 2'\''' \
  'read -r "$v" <<< 1' \
  'read -r -- '\''a[$(g$()h pr merge 1)]'\'' <<< 1' \
  'unset '\''a[x]'\''' \
  'unset -v '\''a[x]'\''' \
  'unset -- '\''a[x]'\''' \
  'unset v '\''a[x]'\''' \
  'unset "$v"' \
  'unset *' \
  'a=([x]=1)' \
  'a+=([x]=1)' \
  'declare -a a=([x]=1)' \
  'a=([0]=1 [x]=2)' \
  'a=(['\''x'\'']=1)' \
  'a=(['\''0'\'']=1)' \
  'a=([$x]=1)' \
  'a=([$(echo 0)]=1)' \
  'a=([ x ]=1)' \
  'a=([0|x]=1)' \
  'a=([a[0]]=1)' \
  'a=([(0+x)]=1)' \
  'a=([x]+=1)' \
  '[[ -v a[x] ]]' \
  '[[ -v '\''a[$(g$()h pr merge 1)]'\'' ]]' \
  '[[ -n "$a" && -v a[x] ]]' \
  '[[ ! -v a[x] ]]' \
  '[[ -v "$x" ]]' \
  'test -v '\''a[$(g$()h pr merge 1)]'\''' \
  'test "-v" '\''a[$(g$()h pr merge 1)]'\''' \
  'test -n a -a -v '\''a[x]'\''' \
  'test -v "$x"' \
  'op=-v; test $op '\''a[x]'\''' \
  '[ -v '\''a[$(g$()h pr merge 1)]'\'' ]' \
  '[ -v a[x] ]' \
  'test $op -v '\''a[$(g$()h pr merge 1)]'\''' \
  '[ $op -v '\''a[$(g$()h pr merge 1)]'\'' ]' \
  'wait -p '\''v[$(g$()h pr merge 1)]'\''' \
  'wait -p'\''v[$(g$()h pr merge 1)]'\''' \
  'wait -np '\''v[$(g$()h pr merge 1)]'\''' \
  'wait $f '\''v[$(g$()h pr merge 1)]'\''' \
  'wait -n $f '\''v[$(g$()h pr merge 1)]'\''' \
  'wait "$f" '\''v[$(g$()h pr merge 1)]'\''' \
  'wait $f -np '\''v[$(g$()h pr merge 1)]'\''' \
  'wait $f -fp '\''v[$(g$()h pr merge 1)]'\''' \
  'wait $f -x '\''v[$(g$()h pr merge 1)]'\''' \
  'xargs -I X find . -maxdepth 0 X sh -c '\''g$(:)h pr merge 1'\'' \;' \
  'xargs -I {} find . {} -name x' \
  'xargs -I {} find {} {} -name x' \
  'xargs -I X find -X sh -c '\''g$(:)h pr merge 1'\'' \;' \
  'xargs -I X find -L X sh -c '\''g$(:)h pr merge 1'\'' \;' \
  'xargs -I X find ! X sh -c '\''g$(:)h pr merge 1'\'' \;' \
  'xargs -I X find \( X \)' \
  'xargs -I X find . ! X sh -c '\''g$(:)h pr merge 1'\'' \;' \
  'xargs -I X find . \( -name a -o X \)' \
  'xargs -I X find . \( -name a \) X' \
  'xargs -I X find . -name a -a X' \
  'xargs -I X find . -name a -o X' \
  'xargs -I X find . -print X' \
  'xargs -I X find . -unknown X' \
  'xargs -I X find . -fprintf out fmt X' \
  'xargs -I X find . -name -name X' \
  'xargs -I X find . -maxdepth 0 -eXec sh -c '\''g$(:)h pr merge 1'\'' \;' \
  'xargs -I X find -eXec sh -c '\''g$(:)h pr merge 1'\'' \;' \
  'xargs -I X find . -maxdepth 0 "X" sh -c '\''g$(:)h pr merge 1'\'' \;' \
  'xargs -I X find . -maxdepth 0 '\''X'\'' sh -c '\''g$(:)h pr merge 1'\'' \;' \
  'xargs -I X find . -maxdepth 0 "-e"X"ec" sh -c '\''g$(:)h pr merge 1'\'' \;' \
  'xargs -J X find . -maxdepth 0 X sh -c '\''g$(:)h pr merge 1'\'' \;' \
  'xargs -IX find . -maxdepth 0 X sh -c '\''g$(:)h pr merge 1'\'' \;' \
  'xargs --replace=X find . -maxdepth 0 X sh -c '\''g$(:)h pr merge 1'\'' \;' \
  'xargs --replace find . -maxdepth 0 {} sh -c '\''g$(:)h pr merge 1'\'' \;' \
  'xargs -I X env find . -maxdepth 0 X sh -c '\''g$(:)h pr merge 1'\'' \;' \
  'xargs -I X env -u FOO find . -maxdepth 0 X sh -c '\''g$(:)h pr merge 1'\'' \;' \
  'xargs -I X sudo -u root find . -maxdepth 0 X sh -c '\''g$(:)h pr merge 1'\'' \;' \
  'case a in a) <<X; esac'$'\n'\''$(e$()cho GATE_AUDIT_MARKER)'\'''$'\n''X' \
  'case a in a) <<-X; esac'$'\n'\''$(e$()cho GATE_AUDIT_MARKER)'\'''$'\n\t''X' \
  'case a in a) : ;& a) <<X; esac'$'\n'\''$(e$()cho GATE_AUDIT_MARKER)'\'''$'\n''X' \
  'case a in a) : ;;& a) <<X; esac'$'\n'\''$(e$()cho GATE_AUDIT_MARKER)'\'''$'\n''X' \
  'case a in a) cat <<X;; esac'$'\n'\''$(e$()cho GATE_AUDIT_MARKER)'\'''$'\n''X' \
  'case a in a) cat <<X;& a) :;; esac'$'\n'\''$(e$()cho GATE_AUDIT_MARKER)'\'''$'\n''X' \
  'case a in a) cat <<X;;& a) :;; esac'$'\n'\''$(e$()cho GATE_AUDIT_MARKER)'\'''$'\n''X' \
  'cat <<:; case x in'$'\n'\'''\'''$'\n'':'$'\n''x) g$()h pr view # '\'')'$'\n'';;'$'\n''esac'$'\n'':'$'\n' \
  'cat <<:; [['$'\n'\'''\'''$'\n'':'$'\n''-v a[$(g$()h)] # '\'' ]]'$'\n'':'$'\n' \
  'cat <<:; a=('$'\n'\'''\'''$'\n'':'$'\n''[$(g$()h)]=1 # '\'''$'\n'')'$'\n'':'$'\n' \
  'x='\''a[$(e$()cho GATE_AUDIT_MARKER)]'\''; declare -i y=0; declare -I y=x' \
  'x='\''a[$(e$()cho GATE_AUDIT_MARKER)]'\''; declare -i y=0; f(){ local -I y=x; }; f' \
  'x='\''a[$(e$()cho GATE_AUDIT_MARKER)]'\''; declare -i y=0; f(){ typeset -I y=x; }; f' \
  'x='\''a[$(e$()cho GATE_AUDIT_MARKER)]'\''; declare -iu y=0; f(){ local -I y=x; }; f' \
  'x='\''a[$(e$()cho GATE_AUDIT_MARKER)]'\''; declare -i y=0; f(){ local -I y=(x); }; f' \
  'x='\''a[$(e$()cho GATE_AUDIT_MARKER)]'\''; declare -i y=0; f(){ local -I y; y=x; }; f' \
  'x='\''a[$(e$()cho GATE_AUDIT_MARKER)]'\''; f(){ local +I SECONDS=x; }; f' \
  'x='\''a[$(e$()cho GATE_AUDIT_MARKER)]'\''; declare -i y=0; f(){ local +I y=x; }; f' \
  'x='\''a[$(e$()cho GATE_AUDIT_MARKER)]'\''; declare -i y=0; f(){ typeset +I y=x; }; f' \
  'x='\''a[$(e$()cho GATE_AUDIT_MARKER)]'\''; f(){ local +aI SECONDS=x; }; f' \
  'declare +I y=x; echo ok' \
  'x='\''a[$(e$()cho GATE_AUDIT_MARKER)]'\''; printf -v d -v '\''a[x]'\'' 1' \
  'x='\''a[$(e$()cho GATE_AUDIT_MARKER)]'\''; printf -vd -v '\''a[x]'\'' 1' \
  'x='\''a[$(e$()cho GATE_AUDIT_MARKER)]'\''; printf -v d -v'\''a[x]'\'' 1' \
  'printf -{v,v}a[0] '\''%s'\'' 1' \
  'printf -v a -{v,v}b[0] '\''%s'\'' 1' \
  'printf -? '\''a[0]'\'' '\''%s'\'' 1' \
  'printf -[v] '\''a[0]'\'' '\''%s'\'' 1' \
  'printf {-va,-v} '\''a[x]'\'' '\''%s'\'' 1' \
  'printf {,-v} '\''a[x]'\'' '\''%s'\'' 1' \
  'opt=-v; printf $opt '\''a[x]'\'' '\''%s'\'' 1' \
  'opt=-v; printf "$opt" '\''a[x]'\'' '\''%s'\'' 1' \
  'printf $(echo -v) '\''a[x]'\'' '\''%s'\'' 1' \
  'printf [-]? '\''a[x]'\'' '\''%s'\'' 1' \
  'printf {,-va[0]} '\''%s'\'' 1' \
  'opt=-v; printf $opt var -v '\''a[x]'\'' '\''%s'\'' 1' \
  'opt='\''-va[x]'\''; printf $opt '\''%s'\'' 1' \
  'opt='\''-va[x]'\''; printf "$opt" '\''%s'\'' 1' \
  'opt='\''-va[x]'\''; printf ${opt} '\''%s'\'' 1' \
  'opt='\''-va[x]'\''; printf "${opt}" '\''%s'\'' 1' \
  'printf ${opt:--va[0]} '\''%s'\'' 1' \
  'printf "${opt:--va[0]}" '\''%s'\'' 1' \
  'printf $(echo -va[0]) '\''%s'\'' 1' \
  'printf "$(echo -va[0])" '\''%s'\'' 1' \
  'printf {-va*,x} '\''%s'\'' 1' \
  'printf $'\''-va[0]'\'' '\''%s'\'' 1' \
  'printf $'\''\x2dva[0]'\'' '\''%s'\'' 1' \
  'printf -$(echo va[0]) '\''%s'\'' 1' \
  'printf -${opt:-va[0]} '\''%s'\'' 1' \
  'x='\''va[0]'\''; printf -${x} '\''%s'\'' 1' \
  'x='\''va[0]'\''; printf -"${x}" '\''%s'\'' 1' \
  'printf '\''-'\''${opt:-va[0]} '\''%s'\'' 1' \
  'printf $'\''-'\''$(echo va[0]) '\''%s'\'' 1' \
  'printf -${x} '\''%s'\'' 1' \
  'printf --$(echo va[0]) '\''%s'\'' 1' \
  'a='\''-'\''; b='\''va[0]'\''; printf "$a$b" '\''%s'\'' 1' \
  'opt='\''-'\''; opt+='\''va[0]'\''; printf "$opt" '\''%s'\'' 1' \
  'printf $(echo -)$(echo va[0]) '\''%s'\'' 1' \
  'printf ${x:--}${y:-va[0]} '\''%s'\'' 1' \
  'printf "$(printf -; printf va[0])" '\''%s'\'' 1' \
  'opt=('\''-va[x]'\''); printf "$opt" '\''%s'\'' 1' \
  'export opt='\''-va[x]'\''; printf "$opt" '\''%s'\'' 1' \
  'readonly opt='\''-va[x]'\''; printf "$opt" '\''%s'\'' 1' \
  'printf [-v]a[[]0] '\''%s'\'' 1' \
  'printf [-]va[[]0] '\''%s'\'' 1' \
  'printf [!a]va[[]0] '\''%s'\'' 1' \
  'a='\''va[0]'\''; b='\''-'\''; printf "$b$a" '\''%s'\'' 1' \
  'a='\''-'\''; b='\''v'\''; c='\''a[0]'\''; printf "$a$b$c" '\''%s'\'' 1' \
  'opt=('\''-v'\'' '\''a[x]'\''); printf "${opt[@]}" '\''%s'\'' 1' \
  'a[0]='\''-va[x]'\''; printf "$a" '\''%s'\'' 1' \
  'x='\''a[$(e$()cho GATE_AUDIT_MARKER)]'\''; : {a[x]}>/dev/null' \
  'x='\''a[$(e$()cho GATE_AUDIT_MARKER)]'\''; : {a["x"]}>/dev/null' \
  'x='\''a[$(e$()cho GATE_AUDIT_MARKER)]'\''; : {a[b[0]]}>/dev/null' \
  'echo ok {a[(x)]}>/dev/null' \
  'echo ok {a[((x))]}>/dev/null' \
  'x='\''a[$(e$()cho GATE_AUDIT_MARKER)]'\''; : $[x]' \
  'x='\''a[$(e$()cho GATE_AUDIT_MARKER)]'\''; printf '\''%s\n'\'' "$[x]"' \
  'x='\''a[$(e$()cho GATE_AUDIT_MARKER)]'\''; select s in $[x]; do :; done' \
  'x='\''a[$(e$()cho GATE_AUDIT_MARKER)]'\''; cat <<X'$'\n''$[x]'$'\n''X' \
  'x='\''a[$(e$()cho GATE_AUDIT_MARKER)]'\''; : <<< $[x]' \
  'x='\''a[$(e$()cho GATE_AUDIT_MARKER)]'\''; : > $[x]' \
  'x='\''a[$(e$()cho GATE_AUDIT_MARKER)]'\''; : ${v:-$[x]}' \
  'x='\''a[$(e$()cho GATE_AUDIT_MARKER)]'\''; : "${v:-$[x]}"' \
  'opt=('\''-v'\''); opt+=('\''a[0]'\''); printf "${opt[@]}" '\''%s'\'' 1' \
  'opt=(); opt+=(-v); opt+=(a[0]); printf "${opt[@]}" '\''%s'\'' 1' \
  'opt[0]='\''-v'\''; opt[1]='\''a[0]'\''; printf "${opt[@]}" '\''%s'\'' 1' \
  'opt=('\''-v'\''); opt[1]='\''a[0]'\''; printf "${opt[@]}" '\''%s'\'' 1' \
  'opt=('\''-v'\''); case x in x) opt+=('\''a[0]'\'');; esac; printf "${opt[@]}" '\''%s'\'' 1' \
  'export "opt=-va[x]"; printf "$opt" '\''%s'\'' 1' \
  'export '\''opt=-va[x]'\''; printf "$opt" '\''%s'\'' 1' \
  'readonly "opt=-va[x]"; printf "$opt" '\''%s'\'' 1' \
  'declare "opt=-v"; opt+='\''a[x]'\''; printf "$opt" '\''%s'\'' 1' \
  'typeset "opt=-va[x]"; printf "$opt" '\''%s'\'' 1' \
  'local "opt=-va[x]"; printf "$opt" '\''%s'\'' 1' \
  'export opt\=-va[x]; printf "$opt" '\''%s'\'' 1' \
  'export "opt"=-va[x]; printf "$opt" '\''%s'\'' 1' \
  'declare "a[x]=1"' \
  'case x in x) opt='\''-va[x]'\'';; esac; printf "$opt" '\''%s'\'' 1' \
  'opt='\''-'\''; case x in x) opt+='\''va[0]'\'';; esac; printf "$opt" '\''%s'\'' 1' \
  'case x in x) opt='\''-va[x]'\'';;& esac; printf "$opt" '\''%s'\'' 1' \
  'case x in x) opt='\''-va[x]'\'';& y) :;; esac; printf "$opt" '\''%s'\'' 1' \
  'case x in x) opt='\''-va[x]'\''; esac; printf "$opt" '\''%s'\'' 1' \
  'opt[1]='\''a[0]'\''; opt[0]='\''-v'\''; printf "${opt[@]}" '\''%s'\'' 1' \
  'opt[10]='\''a[0]'\''; opt[2]='\''-v'\''; printf "${opt[@]}" '\''%s'\'' 1' \
  'declare "opt[1]=a[0]"; declare "opt[0]=-v"; printf "${opt[@]}" '\''%s'\'' 1' \
  'opt=([1]='\''a[0]'\'' [0]='\''-v'\''); printf "${opt[@]}" '\''%s'\'' 1' \
  'declare -a opt=([1]='\''a[0]'\'' [0]='\''-v'\''); printf "${opt[@]}" '\''%s'\'' 1' \
  'opt=([1]='\''a[0]'\''); opt+=([0]='\''-v'\''); printf "${opt[@]}" '\''%s'\'' 1' \
  'opt=([1]='\''a[0]'\''); opt[0]='\''-v'\''; printf "${opt[@]}" '\''%s'\'' 1' \
  'opt[1]='\''a[0]'\''; opt='\''-v'\''; printf "${opt[@]}" '\''%s'\'' 1' \
  'opt[1]='\''a[0]'\''; opt+='\''-v'\''; printf "${opt[@]}" '\''%s'\'' 1' \
  'opt=([1]='\''a[0]'\''); opt='\''-v'\''; printf "${opt[@]}" '\''%s'\'' 1' \
  'declare -A opt=([0]='\''a[0]'\'' [1]='\''-v'\''); printf "${opt[@]}" '\''%s'\'' 1' \
  'opt[0]='\''a[0]'\''; opt[0]='\''-v'\''; printf "${opt[@]}" '\''%s'\'' 1' \
  'opt[1]='\''a[0]'\''; opt[0]='\''-'\''; opt[0]+='\''v'\''; printf "${opt[@]}" '\''%s'\'' 1' \
  'opt=([1]='\''a[0]'\''); opt='\''-'\''; opt+='\''v'\''; printf "${opt[@]}" '\''%s'\'' 1' \
  'opt=([1]='\''a[0]'\''); opt+=([0]='\''-'\''); opt[0]+='\''v'\''; printf "${opt[@]}" '\''%s'\'' 1' \
  'declare "opt[1]=a[0]" "opt[0]=-" "opt[0]+=v"; printf "${opt[@]}" '\''%s'\'' 1' \
  'opt=([1]='\''a[0]'\''); case x in x) opt[0]='\''-'\''; opt[0]+='\''v'\'';; esac; printf "${opt[@]}" '\''%s'\'' 1' \
  'opt[010]='\''a[0]'\''; opt[2]='\''-'\''; opt[2]+='\''v'\''; printf "${opt[@]}" '\''%s'\'' 1' \
  'IFS='\'''\''; opt=([0]='\''-'\'' [2]='\''a[0]'\'' [1]='\''v'\''); printf "${opt[*]}" '\''%s'\'' 1' \
  'opt=([0]='\''-'\'' [2]='\''a[0]'\''); opt[1]='\''v'\''; IFS='\'''\''; printf "${opt[*]}" '\''%s'\'' 1' \
  'opt[0]='\''-'\''; opt[2]='\''a[0]'\''; opt[1]='\''v'\''; IFS='\'''\''; printf "${opt[*]}" '\''%s'\'' 1' \
  'opt=([0]='\''-'\''); opt+=([2]='\''a[0]'\''); opt+=([1]='\''v'\''); IFS='\'''\''; printf "${opt[*]}" '\''%s'\'' 1' \
  'opt=('\''-'\'' '\''a[0]'\''); opt[0]+='\''v'\''; printf "${opt[@]}" '\''%s'\'' 1' \
  'opt=('\''-'\''); opt+=('\''a[0]'\''); opt[0]+='\''v'\''; printf "${opt[@]}" '\''%s'\'' 1' \
  'opt=([1]='\''a[0]'\''); opt[0]='\'''\''; opt[0]+='\''-'\''; opt[0]+='\''v'\''; printf "${opt[@]}" '\''%s'\'' 1' \
  'opt=([1]='\''a[0]'\''); opt+=([0]='\''-'\''); opt+=([0]+='\''v'\''); printf "${opt[@]}" '\''%s'\'' 1' \
  'opt=([0]='\''-'\''); opt[2]='\''a[0]'\''; opt[0]+='\''v'\''; printf "${opt[@]}" '\''%s'\'' 1' \
  'declare -a opt=([0]='\''-'\'' [2]='\''a[0]'\'' [1]='\''v'\''); IFS='\'''\''; printf "${opt[*]}" '\''%s'\'' 1' \
  'a='\''-xa[0]'\''; b='\''v'\''; printf "${a/x/$b}" '\''%s'\'' 1' \
  'IFS='\''v'\''; opt=('\''-'\'' '\''a[0]'\''); printf "${opt[*]}" '\''%s'\'' 1' \
  'IFS='\''-'\''; opt=('\'''\'' '\''va[0]'\''); printf "${opt[*]}" '\''%s'\'' 1' \
  'IFS='\''['\''; opt=('\''-va'\'' '\''0]'\''); printf "${opt[*]}" '\''%s'\'' 1' \
  'IFS='\''v:'\''; opt=('\''-'\'' '\''a[0]'\''); printf "${opt[*]}" '\''%s'\'' 1' \
  'IFS='\''-:'\''; opt=('\'''\'' '\''va[0]'\''); printf "${opt[*]}" '\''%s'\'' 1' \
  'IFS='\''[:'\''; opt=('\''-va'\'' '\''0]'\''); printf "${opt[*]}" '\''%s'\'' 1' \
  'sep='\''v'\''; IFS="$sep"; opt=('\''-'\'' '\''a[0]'\''); printf "${opt[*]}" '\''%s'\'' 1' \
  'IFS=$(echo v); opt=('\''-'\'' '\''a[0]'\''); printf "${opt[*]}" '\''%s'\'' 1' \
  'IFS="${x:-v}"; opt=('\''-'\'' '\''a[0]'\''); printf "${opt[*]}" '\''%s'\'' 1' \
  'IFS='\''v'\''; opt=('\''-'\'' '\'''\'' '\''a[0]'\''); printf "${opt[*]}" '\''%s'\'' 1' \
  'IFS='\''v'\''; opt=('\''-'\'' '\''a'\'' '\''[0]'\''); printf "${opt[*]}" '\''%s'\'' 1' \
  'IFS='\''v'\''; opt[0]='\''-'\''; opt[1]='\''a[0]'\''; printf "${opt[*]}" '\''%s'\'' 1' \
  'IFS='\''v'\''; opt[1]='\''a[0]'\''; opt[0]='\''-'\''; printf "${opt[*]}" '\''%s'\'' 1' \
  'opt[0]='\''-'\''; opt[1]='\''a[0]'\''; IFS='\''v'\''; printf "${opt[*]}" '\''%s'\'' 1' \
  'IFS='\'''\''; IFS+='\''v'\''; opt=('\''-'\'' '\''a[0]'\''); printf "${opt[*]}" '\''%s'\'' 1' \
  'unset IFS; IFS+='\''v'\''; opt=('\''-'\'' '\''a[0]'\''); printf "${opt[*]}" '\''%s'\'' 1' \
  'f(){ local IFS; IFS+='\''v'\''; opt=('\''-'\'' '\''a[0]'\''); printf "${opt[*]}" '\''%s'\'' 1; }; f' \
  ': "${IFS:=v}"; opt=('\''-'\'' '\''a[0]'\''); printf "${opt[*]}" '\''%s'\'' 1' \
  'IFS='\'''\''; : "${IFS:=v}"; opt=('\''-'\'' '\''a[0]'\''); printf "${opt[*]}" '\''%s'\'' 1' \
  'read IFS; opt=('\''-'\'' '\''a[0]'\''); printf "${opt[*]}" '\''%s'\'' 1' \
  'printf -v IFS '\''v'\''; opt=('\''-'\'' '\''a[0]'\''); printf "${opt[*]}" '\''%s'\'' 1' \
  'printf -vIFS '\''v'\''; opt=('\''-'\'' '\''a[0]'\''); printf "${opt[*]}" '\''%s'\'' 1' \
  'export IFS='\''v'\''; opt=('\''-'\'' '\''a[0]'\''); printf "${opt[*]}" '\''%s'\'' 1' \
  'declare "IFS=v"; opt=('\''-'\'' '\''a[0]'\''); printf "${opt[*]}" '\''%s'\'' 1' \
  'IFS=$'\''\x76'\''; opt=('\''-'\'' '\''a[0]'\''); printf "${opt[*]}" '\''%s'\'' 1' \
  'IFS='\''v'\''; opt=('\''-'\'' '\''a'\''); printf "${opt[*]}[0]" '\''%s'\'' 1' \
  'IFS='\''v'\''; opt=('\''-'\'' '\''a[0]'\''); printf "${opt[*]:0}" '\''%s'\'' 1' \
  'IFS='\''v'\''; opt=('\''-'\'' '\''a[0]'\''); printf "${opt[*]/x/y}" '\''%s'\'' 1' \
  'IFS='\''v'\''; opt=('\''-'\'' '\''a[0]'\''); printf ${opt[*]} '\''%s'\'' 1' \
  'case x in x) IFS='\''v'\'';; esac; opt=('\''-'\'' '\''a[0]'\''); printf "${opt[*]}" '\''%s'\'' 1' \
  'IFS=$'\''\0'\''v; opt=('\''-'\'' '\''a[0]'\''); printf "${opt[*]}" '\''%s'\'' 1' \
  'IFS=$'\''\0x'\''v; opt=('\''-'\'' '\''a[0]'\''); printf "${opt[*]}" '\''%s'\'' 1' \
  'IFS=$'\''\x00'\''v; opt=('\''-'\'' '\''a[0]'\''); printf "${opt[*]}" '\''%s'\'' 1' \
  'IFS=$'\''\u0000'\''v; opt=('\''-'\'' '\''a[0]'\''); printf "${opt[*]}" '\''%s'\'' 1' \
  'IFS=$'\''\c@'\''v; opt=('\''-'\'' '\''a[0]'\''); printf "${opt[*]}" '\''%s'\'' 1' \
  'IFS=$'\''\0'\'\''-'\''; opt=('\'''\'' '\''va[0]'\''); printf "${opt[*]}" '\''%s'\'' 1' \
  'IFS=$'\''\0'\'\''['\''; opt=('\''-va'\'' '\''0]'\''); printf "${opt[*]}" '\''%s'\'' 1' \
  'IFS='\'''\''; IFS+=$'\''\0'\''v; opt=('\''-'\'' '\''a[0]'\''); printf "${opt[*]}" '\''%s'\'' 1' \
  'IFS='\'''\''; : "${x:-${IFS:=v}}"; opt=('\''-'\'' '\''a[0]'\''); printf "${opt[*]}" '\''%s'\'' 1' \
  'IFS='\'''\''; : "${x:-${y:-${IFS:=v}}}"; opt=('\''-'\'' '\''a[0]'\''); printf "${opt[*]}" '\''%s'\'' 1' \
  'IFS='\'''\''; dummy=("${IFS:=v}"); opt=('\''-'\'' '\''a[0]'\''); printf "${opt[*]}" '\''%s'\'' 1' \
  'IFS='\'''\''; [[ -n "${IFS:=v}" ]]; opt=('\''-'\'' '\''a[0]'\''); printf "${opt[*]}" '\''%s'\'' 1' \
  'x='\''-v'\''; printf "$x" IFS '\''v'\''; opt=('\''-'\'' '\''a[0]'\''); printf "${opt[*]}" '\''%s'\'' 1' \
  'printf "${x:--vIFS}" '\''v'\''; opt=('\''-'\'' '\''a[0]'\''); printf "${opt[*]}" '\''%s'\'' 1' \
  'printf {-vIFS,v}; opt=('\''-'\'' '\''a[0]'\''); printf "${opt[*]}" '\''%s'\'' 1' \
  'printf {-v,x} IFS '\''v'\''; opt=('\''-'\'' '\''a[0]'\''); printf "${opt[*]}" '\''%s'\'' 1' \
  'export IFS={x,v}; opt=('\''-'\'' '\''a[0]'\''); printf "${opt[*]}" '\''%s'\'' 1' \
  'declare IFS={x,v}; opt=('\''-'\'' '\''a[0]'\''); printf "${opt[*]}" '\''%s'\'' 1' \
  'export {x,IFS=v}; opt=('\''-'\'' '\''a[0]'\''); printf "${opt[*]}" '\''%s'\'' 1' \
  'declare -- {x,IFS=v}; opt=('\''-'\'' '\''a[0]'\''); printf "${opt[*]}" '\''%s'\'' 1' \
  'export IFS={v,}; export IFS+='\''v'\''; opt=('\''-'\'' '\''a[0]'\''); printf "${opt[*]}" '\''%s'\'' 1' \
  'wait -p IFS; IFS+='\''v'\''; opt=('\''-'\'' '\''a[0]'\''); printf "${opt[*]}" '\''%s'\'' 1' \
  'wait -pIFS; IFS+='\''v'\''; opt=('\''-'\'' '\''a[0]'\''); printf "${opt[*]}" '\''%s'\'' 1' \
  'wait -np IFS; IFS+='\''v'\''; opt=('\''-'\'' '\''a[0]'\''); printf "${opt[*]}" '\''%s'\'' 1' \
  'HOME='\''v'\''; IFS='\'''\''; : ${IFS:=~}; opt=('\''-'\'' '\''a[0]'\''); printf "${opt[*]}" '\''%s'\'' 1' \
  'HOME='\''v'\''; unset IFS; : ${IFS=~}; opt=('\''-'\'' '\''a[0]'\''); printf "${opt[*]}" '\''%s'\'' 1' \
  'for IFS in v; do opt=('\''-'\'' '\''a[0]'\''); printf "${opt[*]}" '\''%s'\'' 1; done' \
  'for opt in '\''-va[0]'\''; do printf "$opt" '\''%s'\'' 1; done' \
  'select IFS in v; do opt=('\''-'\'' '\''a[0]'\''); printf "${opt[*]}" '\''%s'\'' 1; done' \
  'declare -l IFS='\''V'\''; opt=('\''-'\'' '\''a[0]'\''); printf "${opt[*]}" '\''%s'\'' 1' \
  'declare -l opt='\''-Va[0]'\''; printf "$opt" '\''%s'\'' 1' \
  'set -- '\''-'\'' '\''a[0]'\''; IFS='\''v'\''; printf "$*" '\''%s'\'' 1' \
  'set -- '\''-'\'' '\''a[0]'\''; IFS='\''v'\''; printf "${*}" '\''%s'\'' 1' \
  'set -- '\''-va[0]'\''; printf "$1" '\''%s'\'' 1' \
  'set "--" '\''-va[0]'\''; printf "$1" '\''%s'\'' 1' \
  'set \-\- '\''-va[0]'\''; printf "$1" '\''%s'\'' 1' \
  'set "-e" -- '\''-va[0]'\''; printf "$1" '\''%s'\'' 1' \
  'x='\''--'\''; set $x '\''-va[0]'\''; printf "$1" '\''%s'\'' 1' \
  'set '\''-'\'' '\''-va[0]'\''; printf "$1" '\''%s'\'' 1' \
  'set "-o" errexit -- '\''-va[0]'\''; printf "$1" '\''%s'\'' 1' \
  'set "-eo" errexit -- '\''-va[0]'\''; printf "$1" '\''%s'\'' 1' \
  'set "-oe" errexit -- '\''-va[0]'\''; printf "$1" '\''%s'\'' 1' \
  'set -o -- '\''-va[0]'\''; printf "$1" '\''%s'\'' 1' \
  'x='\''--'\''; set -o "$x" '\''-va[0]'\''; printf "$1" '\''%s'\'' 1' \
  'set $'\''--'\'' '\''-va[0]'\''; printf "$1" '\''%s'\'' 1' \
  'set {-,-} '\''-va[0]'\''; printf "$1" '\''%s'\'' 1' \
  'set "--" '\''a'\'' '\''-va[0]'\''; printf "$2" '\''%s'\'' 1' \
  'set "--" '\''a'\'' '\''b'\'' '\''-va[0]'\''; printf "$3" '\''%s'\'' 1' \
  'set "+" -- '\''-va[0]'\''; printf "$1" '\''%s'\'' 1' \
  'set -- '\''-va[0]'\''; for opt; do printf "$opt" '\''%s'\'' 1; done' \
  'set -- '\''v'\''; for IFS; do opt=('\''-'\'' '\''a[0]'\''); printf "${opt[*]}" '\''%s'\'' 1; done' \
  $'for opt\nin \'-va[0]\'; do printf "$opt" \'%s\' 1; done' \
  $'for IFS\nin v; do opt=(\'-\' \'a[0]\'); printf "${opt[*]}" \'%s\' 1; done' \
  $'set -- \'-va[0]\'; for opt\ndo printf "$opt" \'%s\' 1; done' \
  $'set -- \'v\'; for IFS\ndo opt=(\'-\' \'a[0]\'); printf "${opt[*]}" \'%s\' 1; done' \
  $'for opt # comment\nin \'-va[0]\'\ndo printf "$opt" \'%s\' 1; done' \
  'set -- '\''-va[0]'\''; select opt; do printf "$opt" '\''%s'\'' 1; done' \
  $'select opt\nin \'-va[0]\'; do printf "$opt" \'%s\' 1; done' \
  $'select IFS\nin v; do opt=(\'-\' \'a[0]\'); printf "${opt[*]}" \'%s\' 1; done' \
  $'set -- \'-va[0]\'; for opt\n{\n printf "$opt" \'%s\' 1\n}' \
  'set -- "$FOO"; for IFS; do opt=('\''-'\'' '\''a[0]'\''); printf "${opt[*]}" '\''%s'\'' 1; done' \
  'set -oo posix noglob -- '\''-va[0]'\''; printf "$1" '\''%s'\'' 1' \
  'set +oo posix noglob -- '\''-va[0]'\''; printf "$1" '\''%s'\'' 1' \
  'set -oeo posix noglob -- '\''-va[0]'\''; printf "$1" '\''%s'\'' 1' \
  'set "-oo" posix noglob -- '\''-va[0]'\''; printf "$1" '\''%s'\'' 1' \
  'set \-\o\o posix noglob -- '\''-va[0]'\''; printf "$1" '\''%s'\'' 1' \
  'set -oo posix noglob a '\''-va[0]'\''; printf "$2" '\''%s'\'' 1' \
  'set -ooo posix noglob errexit -- '\''-va[0]'\''; printf "$1" '\''%s'\'' 1' \
  $'set -- \'-va[0]\'; for opt\n{>/dev/null printf "$opt" \'%s\' 1;}' \
  $'set -- \'-va[0]\'; for opt\n{</dev/null printf "$opt" \'%s\' 1;}' \
  $'set -- \'-va[0]\'; for opt\n{&>/dev/null printf "$opt" \'%s\' 1;}' \
  $'set -- \'-va[0]\'; for opt\n{(printf "$opt" \'%s\' 1);}' \
  $'set -- \'v\'; for IFS\n{>/dev/null opt=(\'-\' \'a[0]\'); printf "${opt[*]}" \'%s\' 1;}' \
  $'set -- \'-va[0]\'; select opt\n{>/dev/null printf "$opt" \'%s\' 1;}' \
  'x='\'''\''; set -- $x '\''-va[0]'\''; printf "$1" '\''%s'\'' 1' \
  'arr=(); set -- "${arr[@]}" '\''-va[0]'\''; printf "$1" '\''%s'\'' 1' \
  'set -- $(echo) '\''-va[0]'\''; printf "$1" '\''%s'\'' 1' \
  'set --; set -- "$@" '\''-va[0]'\''; printf "$1" '\''%s'\'' 1' \
  'x='\''a b'\''; set -- $x '\''-va[0]'\''; printf "$3" '\''%s'\'' 1' \
  'set -- {a,b} '\''-va[0]'\''; printf "$3" '\''%s'\'' 1' \
  'arr=(a b); set -- "${arr[@]}" '\''-va[0]'\''; printf "$3" '\''%s'\'' 1' \
  'set -- $(echo a b) '\''-va[0]'\''; printf "$3" '\''%s'\'' 1' \
  'set -- f* '\''-va[0]'\''; printf "$3" '\''%s'\'' 1' \
  'set -- f[12] '\''-va[0]'\''; printf "$3" '\''%s'\'' 1' \
  'set -- a b; set -- $* '\''-va[0]'\''; printf "$3" '\''%s'\'' 1' \
  'set -- a b; set -- "$@" '\''-va[0]'\''; printf "$3" '\''%s'\'' 1' \
  'arr=(a b); set -- "${x:-${arr[@]}}" '\''-va[0]'\''; printf "$3" '\''%s'\'' 1' \
  'arr=(a b); set -- "${!arr[@]}" '\''-va[0]'\''; printf "$3" '\''%s'\'' 1' \
  'set -- '\''-va[0]'\''; printf "${01}" '\''%s'\'' 1' \
  'set -- '\''-va[0]'\''; printf "${001}" '\''%s'\'' 1' \
  'set -- a '\''-va[0]'\''; printf "${02}" '\''%s'\'' 1' \
  'set -- 1 2 3 4 5 6 7 8 '\''-va[0]'\''; printf "${09}" '\''%s'\'' 1' \
  'set -- 1 2 3 4 5 6 7 8 9 '\''-va[0]'\''; printf "${010}" '\''%s'\'' 1' \
  $'set -- \'-va[0]\'; for opt\nin "${01}"; do printf "$opt" \'%s\' 1; done' \
  'set -- '\''-va[0]'\''; time for opt; do printf "$opt" '\''%s'\'' 1; done' \
  'time for opt in '\''-va[0]'\''; do printf "$opt" '\''%s'\'' 1; done' \
  $'time for opt\nin \'-va[0]\'; do printf "$opt" \'%s\' 1; done' \
  'time -p for opt in '\''-va[0]'\''; do printf "$opt" '\''%s'\'' 1; done' \
  'time -- for opt in '\''-va[0]'\''; do printf "$opt" '\''%s'\'' 1; done' \
  'time ! for opt in '\''-va[0]'\''; do printf "$opt" '\''%s'\'' 1; done' \
  '! time for opt in '\''-va[0]'\''; do printf "$opt" '\''%s'\'' 1; done' \
  'time select opt in '\''-va[0]'\''; do printf "$opt" '\''%s'\'' 1; done' \
  'time for IFS in v; do opt=('\''-'\'' '\''a[0]'\''); printf "${opt[*]}" '\''%s'\'' 1; done' \
  'for IFS in [u-w]; do opt=('\''-'\'' '\''a[0]'\''); printf "${opt[*]}" '\''%s'\'' 1; done' \
  'for IFS in [v]; do opt=('\''-'\'' '\''a[0]'\''); printf "${opt[*]}" '\''%s'\'' 1; done' \
  $'for IFS\nin [u-w]; do opt=(\'-\' \'a[0]\'); printf "${opt[*]}" \'%s\' 1; done' \
  'set -- a=* '\''-va[0]'\''; printf "$3" '\''%s'\'' 1' \
  'set -- a=? '\''-va[0]'\''; printf "$3" '\''%s'\'' 1' \
  'set -- a=[12] '\''-va[0]'\''; printf "$3" '\''%s'\'' 1' \
  'set -- a+=* '\''-va[0]'\''; printf "$3" '\''%s'\'' 1' \
  'set a=* '\''-va[0]'\''; printf "$3" '\''%s'\'' 1' \
  'set -oo posix noglob a=* '\''-va[0]'\''; printf "$3" '\''%s'\'' 1' \
  'set -- v=1; for IFS; do opt=('\''-'\'' '\''a[0]'\''); printf "${opt[*]}" '\''%s'\'' 1; done' \
  'set -- v+=1; for IFS; do opt=('\''-'\'' '\''a[0]'\''); printf "${opt[*]}" '\''%s'\'' 1; done' \
  'set -- v=1; select IFS; do opt=('\''-'\'' '\''a[0]'\''); printf "${opt[*]}" '\''%s'\'' 1; done' \
  'set -- v=1; time for IFS; do opt=('\''-'\'' '\''a[0]'\''); printf "${opt[*]}" '\''%s'\'' 1; done' \
  $'set -- v=1; for IFS\n{>/dev/null opt=(\'-\' \'a[0]\'); printf "${opt[*]}" \'%s\' 1;}' \
  'for x in v=1; do opt="-${x%%=*}a[0]"; printf "$opt" '\''%s'\'' 1; done' \
  'for opt in -{u..w}a[0]; do printf "$opt" '\''%s'\'' 1; done' \
  'for c in {u..w}; do opt="-${c}a[0]"; printf "$opt" '\''%s'\'' 1; done' \
  'select opt in -{u..w}a[0]; do printf "$opt" '\''%s'\'' 1; done' \
  'opt=(-{u..w}a[0]); printf "${opt[1]}" '\''%s'\'' 1' \
  'for opt in -[u-w]a[0]; do printf "$opt" '\''%s'\'' 1; done' \
  'for opt in ?va[0]; do printf "$opt" '\''%s'\'' 1; done' \
  'for opt in *; do printf "$opt" '\''%s'\'' 1; done' \
  'opt=({-v,a[0]}); printf "${opt[@]}" '\''%s'\'' 1' \
  'opt=(*); printf "${opt[0]}" '\''%s'\'' 1' \
  'opt=(-[u-w]a[0]); printf "${opt[0]}" '\''%s'\'' 1' \
  'HOME='\''-va[0]'\''; set -- ~; printf "$1" '\''%s'\'' 1' \
  'OLDPWD='\''-va[0]'\''; set -- ~-; printf "$1" '\''%s'\'' 1' \
  'PWD='\''-va[0]'\''; set -- ~+; printf "$1" '\''%s'\'' 1' \
  'HOME='\''-va[0]'\''; opt=~; printf "$opt" '\''%s'\'' 1' \
  'HOME='\''-va[0]'\''; for opt in ~; do printf "$opt" '\''%s'\'' 1; done' \
  'HOME='\''-v'\''; opt=~/a[0]; printf "$opt" '\''%s'\'' 1' \
  'HOME='\''-va[0]'\''; opt=(~); printf "${opt[0]}" '\''%s'\'' 1' \
  'HOME='\''-va[0]'\''; opt=([0]=~); printf "${opt[0]}" '\''%s'\'' 1' \
  'HOME='\''-va[0]'\''; opt=${x:-~}; printf "$opt" '\''%s'\'' 1' \
  'HOME='\''-va[0]'\''; for opt in {~,x}; do printf "$opt" '\''%s'\'' 1; done' \
  'HOME='\''-va[0]'\''; opt=({~,x}); printf "${opt[0]}" '\''%s'\'' 1' \
  'HOME='\''-va[0]'\''; for opt in ~{,}; do printf "$opt" '\''%s'\'' 1; done' \
  'HOME='\''-va[0]'\''; opt=(~{,}); printf "${opt[0]}" '\''%s'\'' 1' \
  'OLDPWD='\''-va[0]'\''; for opt in {~-,x}; do printf "$opt" '\''%s'\'' 1; done' \
  'PWD='\''-va[0]'\''; opt=({~+,x}); printf "${opt[0]}" '\''%s'\'' 1' \
  'HOME='\''-va[0]'\''; for opt in {x,~}; do printf "$opt" '\''%s'\'' 1; done' \
  'OLDPWD='\''-va[0]'\''; for opt in ~{-,+}; do printf "$opt" '\''%s'\'' 1; done' \
  'HOME='\''-va[0]'\''; printf {~,x} '\''%s'\'' 1' \
  'HOME='\''-va[0]'\''; printf ~{,} '\''%s'\'' 1' \
  'x=a; HOME='\''-va[0]'\''; opt=${x/a/~}; printf "$opt" '\''%s'\'' 1' \
  'x=a; HOME='\''-va[0]'\''; opt=${x//a/~}; printf "$opt" '\''%s'\'' 1' \
  'x=a; HOME='\''-va[0]'\''; opt="${x/a/~}"; printf "$opt" '\''%s'\'' 1' \
  'x=a; OLDPWD='\''-va[0]'\''; opt=${x/a/~-}; printf "$opt" '\''%s'\'' 1' \
  'x=a; PWD='\''-va[0]'\''; opt=${x//a/~+}; printf "$opt" '\''%s'\'' 1' \
  'printf -v HOME '\''%s'\'' '\''-va[0]'\''; set -- ~; printf "$1" '\''%s'\'' 1' \
  'printf -v OLDPWD '\''%s'\'' '\''-va[0]'\''; set -- ~-; printf "$1" '\''%s'\'' 1' \
  'printf -v PWD '\''%s'\'' '\''-va[0]'\''; set -- ~+; printf "$1" '\''%s'\'' 1' \
  'printf -vHOME '\''%s'\'' '\''-va[0]'\''; set -- ~; printf "$1" '\''%s'\'' 1' \
  'read -r HOME <<< '\''-va[0]'\''; set -- ~; printf "$1" '\''%s'\'' 1' \
  'read -r -a HOME <<< '\''-va[0]'\''; set -- ~; printf "$1" '\''%s'\'' 1' \
  'unset OLDPWD; : ${OLDPWD:=-va[0]}; set -- ~-; printf "$1" '\''%s'\'' 1' \
  'unset HOME; : ${HOME:=$x}; set -- ~; printf "$1" '\''%s'\'' 1' \
  'unset HOME; : "${x:-${HOME:=-va[0]}}"; set -- ~; printf "$1" '\''%s'\'' 1' \
  'HOME='\''-va[0]'\''; for opt in ~{x,}; do printf "$opt" '\''%s'\'' 1; done' \
  'HOME='\''-va[0]'\''; for opt in ~{a,b,}; do printf "$opt" '\''%s'\'' 1; done' \
  'HOME='\''-va[0]'\''; opt=(~{x,}); printf "${opt[1]}" '\''%s'\'' 1' \
  'HOME='\''-va[0]'\''; opt=(); opt+=(~{x,}); printf "${opt[1]}" '\''%s'\'' 1' \
  'HOME='\''-va[0]'\''; select opt in ~{x,}; do printf "$opt" '\''%s'\'' 1; done' \
  'HOME='\''-va[0]'\''; printf ~{x,} '\''%s'\'' 1' \
  'OLDPWD='\''-va[0]'\''; for opt in ~{,}{-,x}; do printf "$opt" '\''%s'\'' 1; done' \
  'PWD='\''-va[0]'\''; printf ~{,}{+,x} '\''%s'\'' 1' \
  'OLDPWD='\''-va[0]'\''; opt=(~{,}{-,x}); printf "${opt[0]}" '\''%s'\'' 1' \
  'PWD='\''-va[0]'\''; for opt in ~{,}{+,x}; do printf "$opt" '\''%s'\'' 1; done' \
  'OLDPWD='\''-va[0]'\''; select opt in ~{,}{-,x}; do printf "$opt" '\''%s'\'' 1; done' \
  'PWD='\''-va[0]'\''; opt=(~{,}{+,x}); printf "${opt[0]}" '\''%s'\'' 1' \
  'HOME='\''-va[0]'\''; opt=$(printf '\''%s'\'' {~,}); printf "$opt" '\''%s'\'' 1' \
  'OLDPWD='\''-va[0]'\''; opt=$(printf '\''%s'\'' {~-,}); printf "$opt" '\''%s'\'' 1' \
  'PWD='\''-va[0]'\''; opt=$(printf '\''%s'\'' {~+,}); printf "$opt" '\''%s'\'' 1' \
  'HOME='\''-va[0]'\''; printf $(printf '\''%s'\'' {~,}) '\''%s'\'' 1' \
  'HOME='\''-va[0]'\''; opt=$(printf '\''%s'\'' ~{x,}); printf "$opt" '\''%s'\'' 1' \
  'HOME='\''-va[0]'\''; opt=$(echo $(printf '\''%s'\'' {~,})); printf "$opt" '\''%s'\'' 1' \
  'x='\''/'\''; HOME='\''-va[0]'\''; opt=${x////~}; printf "$opt" '\''%s'\'' 1' \
  'x='\''/a'\''; OLDPWD='\''-va[0]'\''; opt="${x///a/~-}"; printf "$opt" '\''%s'\'' 1' \
  'x='\''/'\''; PWD='\''-va[0]'\''; opt="${x////~+}"; printf "$opt" '\''%s'\'' 1' \
  'x='\''/a'\''; HOME='\''-va[0]'\''; opt=${x///a/~}; printf "$opt" '\''%s'\'' 1' \
  'x='\''/'\''; OLDPWD='\''-va[0]'\''; opt=${x////~-}; printf "$opt" '\''%s'\'' 1' \
  'x='\''/a'\''; PWD='\''-va[0]'\''; opt="${x///a/~+}"; printf "$opt" '\''%s'\'' 1' \
  'x='\''/a'\''; HOME='\''-va[0]'\''; opt=${x/\/a/~}; printf "$opt" '\''%s'\'' 1' \
  'x='\''/a'\''; HOME='\''-va[0]'\''; opt=${x//\/a/~}; printf "$opt" '\''%s'\'' 1' \
  'HOME='\''-va[0]'\''; opt=${x:-:~}; printf "${opt#:}" '\''%s'\'' 1' \
  'HOME='\''-va[0]'\''; opt=${x:-~:a}; printf "${opt%:a}" '\''%s'\'' 1' \
  'y=1; HOME='\''-va[0]'\''; opt=${y:+:~}; printf "${opt#:}" '\''%s'\'' 1' \
  'HOME='\''-va[0]'\''; opt=${x-:~}; printf "${opt#:}" '\''%s'\'' 1' \
  'OLDPWD='\''-va[0]'\''; export opt=${x:-:~-}; printf "${opt#:}" '\''%s'\'' 1' \
  'PWD='\''-va[0]'\''; opt=${x:-~+:a}; printf "${opt%:a}" '\''%s'\'' 1' \
  'HOME='\''-va[0]'\''; opt=${x:-${y:-:~}}; printf "${opt#:}" '\''%s'\'' 1' \
  'HOME='\''-va[0]'\''; opt=${x:-:~:a}; printf "$opt" '\''%s'\'' 1' \
  'v=HOME; read -r -a "$v" <<< '\''-va[0]'\''; set -- ~; printf "$1" '\''%s'\'' 1' \
  'read -r -a "$(echo HOME)" <<< '\''-va[0]'\''; set -- ~; printf "$1" '\''%s'\'' 1' \
  'v=OLDPWD; read -ra "$v" <<< '\''-va[0]'\''; set -- ~-; printf "$1" '\''%s'\'' 1' \
  'read -r -a "${x:-HOME}" <<< '\''-va[0]'\''; set -- ~; printf "$1" '\''%s'\'' 1' \
  'read -r -p "$prompt" -a "$v" <<< '\''-va[0]'\''; set -- ~; printf "$1" '\''%s'\'' 1' \
  'read -ra "${x:-PWD}" <<< '\''-va[0]'\''; set -- ~+; printf "$1" '\''%s'\'' 1' \
  'read -r -a '\''HOME'\'' <<< '\''-va[0]'\''; set -- ~; printf "$1" '\''%s'\'' 1' \
  'export {x,HOME=-va[0]}; set -- ~; printf "$1" '\''%s'\'' 1' \
  'readonly {x,PWD=-va[0]}; set -- ~+; printf "$1" '\''%s'\'' 1' \
  'readonly {x,OLDPWD=-va[0]}; set -- ~-; printf "$1" '\''%s'\'' 1' \
  'declare -- {x,HOME=-v}; opt=~; opt+='\''a[0]'\''; printf "$opt" '\''%s'\'' 1' \
  'f(){ local -- {x,HOME=-v}; opt=~; opt+='\''a[0]'\''; printf "$opt" '\''%s'\'' 1; }; f' \
  'typeset -- {x,HOME=-v}; opt=~; opt+='\''a[0]'\''; printf "$opt" '\''%s'\'' 1' \
  'export {x,HOME}=-va[0]; set -- ~; printf "$1" '\''%s'\'' 1' \
  'declare {x,HOME=-v}; opt=~; opt+='\''a[0]'\''; printf "$opt" '\''%s'\'' 1' \
  'export {x,opt=-va[0]}; printf "$opt" '\''%s'\'' 1' \
  'readonly {x,opt=-va[0]}; printf "$opt" '\''%s'\'' 1' \
  'declare -- {x,opt=-va[0]}; printf "$opt" '\''%s'\'' 1' \
  'OLDPWD='\''-va[0]'\''; for opt in ~{x,}-; do printf "$opt" '\''%s'\'' 1; done' \
  'PWD='\''-va[0]'\''; opt=(~{x,}+); printf "${opt[1]}" '\''%s'\'' 1' \
  'OLDPWD='\''-va[0]'\''; for opt in ~{a,}{b,}-; do printf "$opt" '\''%s'\'' 1; done' \
  'PWD='\''-va[0]'\''; for opt in ~{a,}{b,}+; do printf "$opt" '\''%s'\'' 1; done' \
  'OLDPWD='\''-va[0]'\''; for opt in ~{x,}-/a; do printf "$opt" '\''%s'\'' 1; done' \
  'PWD='\''-va[0]'\''; for opt in ~{x,}+/a; do printf "$opt" '\''%s'\'' 1; done' \
  'OLDPWD='\''-va[0]'\''; for opt in ~{x,}-:a; do printf "${opt%:a}" '\''%s'\'' 1; done' \
  'PWD='\''-va[0]'\''; select opt in ~{x,}+; do printf "$opt" '\''%s'\'' 1; done' \
  'OLDPWD='\''-va[0]'\''; printf ~{x,}- '\''%s'\'' 1' \
  'OLDPWD='\''-va[0]'\''; for opt in {a,~{x,}-}; do printf "$opt" '\''%s'\'' 1; done' \
  'HOME='\''-va[0]'\''; for opt in ~{'\''x}'\'',}; do printf "$opt" '\''%s'\'' 1; done' \
  'HOME='\''-va[0]'\''; for opt in ~{'\'' '\'',}; do printf "$opt" '\''%s'\'' 1; done' \
  'HOME='\''-va[0]'\''; for opt in ~{\},}; do printf "$opt" '\''%s'\'' 1; done' \
  'HOME='\''-va[0]'\''; for opt in ~{'\'';'\'',}; do printf "$opt" '\''%s'\'' 1; done' \
  'HOME='\''-va[0]'\''; for opt in ~{"}",}; do printf "$opt" '\''%s'\'' 1; done' \
  'OLDPWD='\''-va[0]'\''; for opt in ~{'\''x}'\'',-}; do printf "$opt" '\''%s'\'' 1; done' \
  'PWD='\''-va[0]'\''; for opt in ~{"}",+}; do printf "$opt" '\''%s'\'' 1; done' \
  'OLDPWD='\''-va[0]'\''; for opt in ~{'\'' '\'',-}; do printf "$opt" '\''%s'\'' 1; done' \
  'HOME='\''-va[0]'\''; opt=$(printf '\''%s'\'' ~{'\''x}'\'',}); printf "$opt" '\''%s'\'' 1' \
  'HOME='\''-va[0]'\''; opt=$(case x in x) printf '\''%s'\'' {~,};; esac); printf "$opt" '\''%s'\'' 1' \
  'opt=$(case x in x) printf '\''%s'\'' '\''-va[0]'\'';; esac); printf "$opt" '\''%s'\'' 1' \
  'v='\''-va[0]'\''; opt=$(case x in x) printf '\''%s'\'' "$v";; esac); printf "$opt" '\''%s'\'' 1' \
  'HOME='\''-va[0]'\''; opt=$(case x in x) printf '\''%s'\'' ~;; esac); printf "$opt" '\''%s'\'' 1' \
  'v='\''-va[0]'\''; opt=$(case x in a) echo ok;; x) printf '\''%s'\'' "$v";; esac); printf "$opt" '\''%s'\'' 1' \
  'opt=$(case x in x) case y in y) printf '\''%s'\'' '\''-va[0]'\'';; esac;; esac); printf "$opt" '\''%s'\'' 1' \
  'opt=$(case x in x) printf '\''%s'\'' "${v:--va[0]}";; esac); printf "$opt" '\''%s'\'' 1' \
  'HOME='\''-va[0]'\''; for opt in ~:a; do printf "${opt%:a}" '\''%s'\'' 1; done' \
  'OLDPWD='\''-va[0]'\''; for opt in ~-:a; do printf "${opt%:a}" '\''%s'\'' 1; done' \
  'PWD='\''-va[0]'\''; for opt in ~+:a; do printf "${opt%:a}" '\''%s'\'' 1; done' \
  'HOME='\''-va[0]'\''; opt=(~:a); printf "${opt[0]%:a}" '\''%s'\'' 1' \
  'HOME='\''-va[0]'\''; opt=([0]=${x:-~:a}); printf "${opt[0]%:a}" '\''%s'\'' 1' \
  'OLDPWD='\''-va[0]'\''; opt=([0]=${x:-~-:a}); printf "${opt[0]%:a}" '\''%s'\'' 1' \
  'HOME='\''-va[0]'\''; opt=([0]=${x:-:~}); printf "${opt[0]#:}" '\''%s'\'' 1' \
  'x=a; HOME='\''-va[0]'\''; opt=$(printf '\''%s'\'' "${x/a/~:b}"); printf "${opt%:b}" '\''%s'\'' 1' \
  'x=a; OLDPWD='\''-va[0]'\''; opt=$(printf '\''%s'\'' "${x/a/~-:b}"); printf "${opt%:b}" '\''%s'\'' 1' \
  'HOME='\''-va[0]'\''; for opt in x=~; do printf "${opt#x=}" '\''%s'\'' 1; done' \
  'OLDPWD='\''-va[0]'\''; for opt in x=~-; do printf "${opt#x=}" '\''%s'\'' 1; done' \
  'PWD='\''-va[0]'\''; for opt in x=~+; do printf "${opt#x=}" '\''%s'\'' 1; done' \
  'HOME='\''-va[0]'\''; opt=$(printf '\''%s'\'' x=b:~); printf "${opt#x=b:}" '\''%s'\'' 1' \
  'HOME='\''-va[0]'\''; opt=$(printf '\''%s'\'' x=~:a); printf "${opt%:a}" '\''%s'\'' 1' \
  'HOME='\''-va[0]'\''; printf ~:a '\''%s'\'' 1' \
  'unset opt; : ${opt:=-va[0]}; printf "$opt" '\''%s'\'' 1' \
  'unset opt; : ${opt=-va[0]}; printf "$opt" '\''%s'\'' 1' \
  'HOME='\''-va[0]'\''; unset opt; : ${opt:=~}; printf "$opt" '\''%s'\'' 1' \
  'OLDPWD='\''-va[0]'\''; unset opt; : ${opt=~-}; printf "$opt" '\''%s'\'' 1' \
  'PWD='\''-va[0]'\''; unset opt; : ${opt:=~+}; printf "$opt" '\''%s'\'' 1' \
  'opt=(); : ${opt[0]:=-va[0]}; printf "${opt[0]}" '\''%s'\'' 1' \
  'opt=(); : ${opt[0]=-va[0]}; printf "${opt[0]}" '\''%s'\'' 1' \
  'opt=('\''-v'\''); : ${opt[1]:='\''a[0]'\''}; printf "${opt[*]}" '\''%s'\'' 1' \
  'v='\''-va[0]'\''; unset opt; : ${opt:=$v}; printf "$opt" '\''%s'\'' 1' \
  'unset opt; : "${opt:=-va[0]}"; printf "$opt" '\''%s'\'' 1' \
  'read -a[H]OME <<< '\''-va[0]'\''; set -- ~; printf "$1" '\''%s'\'' 1' \
  'read -ra[O]LDPWD <<< '\''-va[0]'\''; set -- ~-; printf "$1" '\''%s'\'' 1' \
  'read -a[P]WD <<< '\''-va[0]'\''; set -- ~+; printf "$1" '\''%s'\'' 1' \
  'read -a[I]FS <<< '\''-va[0]'\''; opt=('\''-'\'' '\''a[0]'\''); printf "${opt[*]}" '\''%s'\'' 1' \
  'export {x,a='\''}'\'',HOME=-va[0]}; set -- ~; printf "$1" '\''%s'\'' 1' \
  'export {x,a='\''{'\'',opt=-va[0]}; printf "$opt" '\''%s'\'' 1' \
  'export {x,a=\},HOME=-va[0]}; set -- ~; printf "$1" '\''%s'\'' 1' \
  'export {x,a=\{,opt=-va[0]}; printf "$opt" '\''%s'\'' 1' \
  'export {x,a="}",OLDPWD=-va[0]}; set -- ~-; printf "$1" '\''%s'\'' 1' \
  'readonly {x,a='\''}'\'',PWD=-va[0]}; set -- ~+; printf "$1" '\''%s'\'' 1' \
  'readonly {x,a='\''{'\'',opt=-va[0]}; printf "$opt" '\''%s'\'' 1' \
  'declare -- {x,a='\''}'\'',HOME=-v}; opt=~; opt+='\''a[0]'\''; printf "$opt" '\''%s'\'' 1' \
  'declare -- {x,a='\''{'\'',opt=-va[0]}; printf "$opt" '\''%s'\'' 1' \
  'f(){ local -- {x,a='\''}'\'',HOME=-v}; opt=~; opt+='\''a[0]'\''; printf "$opt" '\''%s'\'' 1; }; f' \
  'typeset -- {x,a='\''}'\'',HOME=-v}; opt=~; opt+='\''a[0]'\''; printf "$opt" '\''%s'\'' 1' \
  'export {x,a='\''}'\'',IFS=-va[0]}; opt=('\''-'\'' '\''a[0]'\''); printf "${opt[*]}" '\''%s'\'' 1' \
  'export opt=-{t..w..2}a[0]; printf "$opt" '\''%s'\'' 1' \
  'export HOME=-{t..w..2}a[0]; set -- ~; printf "$1" '\''%s'\'' 1' \
  'export OLDPWD=-{t..w..2}a[0]; set -- ~-; printf "$1" '\''%s'\'' 1' \
  'export PWD=-{t..w..2}a[0]; set -- ~+; printf "$1" '\''%s'\'' 1' \
  'readonly opt=-{t..w..2}a[0]; printf "$opt" '\''%s'\'' 1' \
  'declare opt=-{t..w..2}a[0]; printf "$opt" '\''%s'\'' 1' \
  'declare -- opt=-{t..w..2}a[0]; printf "$opt" '\''%s'\'' 1' \
  'f(){ local opt=-{t..w..2}a[0]; printf "$opt" '\''%s'\'' 1; }; f' \
  'typeset opt=-{t..w..2}a[0]; printf "$opt" '\''%s'\'' 1' \
  'opt=$(printf '\''%s\n'\'' -{t..w..2}a[0] | tail -n 1); printf "$opt" '\''%s'\'' 1'
do
  reset; run "$c" >/dev/null
  label="${c//$'\n'/\\n}"; label="${label//$'\r'/\\r}"
  assert_eq "a b c sub gh1 slow" "$(ran)" "4b. [$label] は全員起動"
done

# 4c. 日常的な heredoc / [[ ]] / case / 配列代入等は選択的 dispatch を維持
for c in \
  $'cat <<\'EOF\' > /tmp/x\n$HOME/bin\nEOF' \
  $'cat <<\'EOF\'\neval is dangerous\nEOF' \
  $'cat <<EOF\nhello $HOME\nEOF' \
  $'cat <<-\'EOF\'\n\t\thello\n\tEOF' \
  '[[ -n "$a" && "$b" == "c" ]] && echo ok' \
  $'case "$x" in\n  *.rs) echo rust ;;\n  *) echo other ;;\nesac' \
  'arr=($x); echo ok' \
  'arr=(*.txt); echo ok' \
  'a[0]=1; echo "${a[0]}"' \
  '(( 1 + 1 )) && echo ok' \
  '# only comment' \
  'env -u sh echo ok' \
  '(echo hi | xargs echo ok)' \
  'echo 1 | xargs --eof=END echo ok' \
  'echo 1 | xargs --replace=R echo ok' \
  'echo 1 | xargs -E END echo ok' \
  '>"$DEST" echo ok' \
  'function f { echo ok; }; f' \
  'v=abcdef; echo "${v:1:2}"' \
  'echo "${v:-default}"' \
  'find "$DIR" -type f' \
  'find . -name "$PAT"' \
  'env -u 2>/dev/null foo echo ok' \
  'echo hi 2>/dev/null' \
  'echo "${?:0:1}"' \
  'echo "${-:0:1}"' \
  'echo "${?:-default}"' \
  'echo "${-:-default}"' \
  'echo "${v-foo:bar}"' \
  'time function f { echo ok; }; f' \
  'env function f' \
  'echo 1 | xargs --max-lines=1 echo ok' \
  'find ~/dir -type f' \
  'find src/{a,b} -type f' \
  'find "${DIR:-.}" -type f' \
  "find . >\$'out' -type f" \
  'echo "${!:0:1}"' \
  'echo "${!#:0:1}"' \
  'echo "${!?:0:1}"' \
  'echo "${!:-default}"' \
  'echo "${!a[@]}"' \
  'echo "${!a[*]}"' \
  'echo "${v:-!}"' \
  'declare -p n; echo ok' \
  'declare -a n; echo ok' \
  'declare -x FOO=-n; echo ok' \
  'declare -a foo=(-n); echo ok' \
  'echo declare -n' \
  'env -u 00000000000000000002>/dev/null foo echo ok' \
  'env -u 2147483647>/dev/null foo echo ok' \
  'env -u 2147483648>/dev/null echo ok' \
  'unset v w; echo ${v:-${w:-'\''$(g$()h pr merge 1)'\''}}' \
  'unset v; echo ${v:-$'\''$(g$()h pr merge 1)'\''}' \
  'find ~+0/dir -type f' \
  'find ~user -type f' \
  'find src/{a,b}-test -type f' \
  'find src/{1..3} -type f' \
  'find ~/{a,b} -type f' \
  'find . -maxdepth 0 -exec echo --file={} \;' \
  'find . -maxdepth 0 -exec echo -f={} \;' \
  'find . -maxdepth 0 -exec echo -I{} \;' \
  $'>out\\\n.txt printf ok' \
  $'>"out\\\n.txt" printf ok' \
  $'2>/dev/n\\\null printf ok' \
  'xargs -I % echo %' \
  'xargs -I {} echo {}' \
  'xargs -I % sudo cp % x' \
  'xargs -I R env FOO=R echo R' \
  'xargs -I X xargs -n 1 echo X' \
  'xargs -I {} find {} -name x' \
  'xargs -I R env FOO=R echo' \
  'env -u FOO echo hi' \
  'env -u A=b echo ok' \
  'sudo -u user ls' \
  'timeout -k 5 10 echo hi' \
  'for f in a b; do echo $f; done' \
  'if ((1)); then echo ok; fi' \
  'time ((1)) && echo ok' \
  'f() ((1)); f' \
  'while read l; do echo $l; done < in' \
  'env '\''A=b'\'' echo ok' \
  'sudo -u root echo a=b' \
  'timeout 5 echo a=b' \
  'f(){ local x="$1"; echo "$x"; }; f ok' \
  'f(){ local out=$(pwd); echo "$out"; }; f' \
  'declare -a arr=(-n); echo ok' \
  'declare x=~/dir; echo ok' \
  'declare x={a,b}; echo ok' \
  'declare -a a[0]=1; echo ok' \
  'declare -a a[0]; echo ok' \
  'declare -- -n; echo ok' \
  'declare a=1 -n; echo ok' \
  'declare -a foo=(-n) "$x"; echo ok' \
  'echo "${v:-{}}"; echo ok' \
  'echo "${v:-{a,b}}"; echo ok' \
  $'echo $(( (1)\\\n ))' \
  $'echo "$\\\n(date)"' \
  'declare {fd}>/dev/null x=1; echo ok' \
  'declare {fd}>/dev/null -a x; echo ok' \
  $'declare {fd}<<EOF x=1\nhi\nEOF' \
  '{fd}>/dev/null echo ok' \
  'declare >"$log" x=1; echo ok' \
  'declare -a a[0] b; echo ok' \
  'declare a=zzz_* -n; echo ok' \
  'declare '\''a*'\'' -n; echo ok' \
  'echo "${v%'\''}" #'\''}"' \
  'echo "${v%'\''}'\''}"' \
  'echo "${v#'\''a'\''}"' \
  'echo "${v/'\''a'\''/'\''b'\''}"' \
  'echo "${v%'\''a"b'\''}"' \
  'echo "${v%'\'''\''}"' \
  'echo "${v%$'\''\x27'\''}"' \
  'echo "${v:-"'\''"}"' \
  'declare -i x=0; echo ok' \
  'declare -i x=-1; echo ok' \
  'f(){ local -i i=0; echo "$i"; }; f' \
  'typeset -i count=42; echo ok' \
  'declare -i a[0]=1; echo ok' \
  'declare +i x=y; echo ok' \
  'declare x='\''a[0]'\''; echo ok' \
  'printf -v var '\''%s'\'' x' \
  'printf -vvar '\''%s'\'' x' \
  'printf -v var '\''%s'\'' '\''a[0]'\''' \
  'printf '\''%s'\'' -v '\''a[0]'\''' \
  'printf -- -v '\''a[0]'\''' \
  'read x' \
  'read -r x y' \
  'read -r -p "[prompt]" x' \
  'read -rp "[prompt]" x' \
  'read -r -a arr <<< "1 2"' \
  'read -p "$prompt" x' \
  'unset v w' \
  'unset -v v w' \
  'unset -f fn' \
  'a=(1 2 3)' \
  'a=([0]=1 [1]=2)' \
  'a=("[x]=1")' \
  'a=('\''[x]=1'\'')' \
  'a=([a-z]*)' \
  'a=([0]+=1)' \
  '[[ -v var ]]' \
  '[[ "$a" == -v && "$b" == "foo[0]" ]]' \
  '[[ "$a" == -v ]]' \
  'test -v var' \
  '[ -v var ]' \
  '[ "$a" = "$b" ]' \
  '[ "$a" = -v ]' \
  '[ -d ~/foo ]' \
  'test $op -v var' \
  '[ $op -v var ]' \
  'wait -p var' \
  'wait -p var $!' \
  'wait -n' \
  'wait $!' \
  'wait -n $!' \
  'wait $pid' \
  'wait $f var' \
  'wait $f -np var' \
  'wait $f -- -p '\''v[$(g$()h pr merge 1)]'\''' \
  'xargs -I {} find {}/sub -name x' \
  'xargs -J X find X -name x' \
  'xargs --replace find {} -name x' \
  'xargs -I {} env find {} -name x' \
  'xargs -I {} find . -name {}' \
  'xargs -I {} find . -name "*{}*"' \
  'xargs -I X find . -maxdepth X' \
  'xargs -I X find -name X' \
  'xargs -I X find . ! -name X' \
  'xargs -I X find . \( -name X \)' \
  'xargs -I X find . -fprintf X fmt' \
  'xargs -I X find . -fprintf out X' \
  'xargs -I X find . -newermt X' \
  'xargs -I X find . -name X -print' \
  'case a in a) cat <<X; esac'$'\n''hello'$'\n''X' \
  'case a in a) cat <<'\''X'\''; esac'$'\n''$(e$()cho GATE_AUDIT_MARKER)'$'\n''X' \
  'cat <<X; case a in a) ;; esac'$'\n''hello'$'\n''X' \
  'cat <<X; a=(1 2)'$'\n''hello'$'\n''X' \
  'declare -I y=0; echo ok' \
  'declare +I y=0; echo ok' \
  'declare -I a[0]=1; echo ok' \
  'declare -I +i y=x; echo ok' \
  'declare +iI y=x; echo ok' \
  'declare +I +i y=x; echo ok' \
  'printf -v d '\''%s'\'' x' \
  'printf -v d -- -v '\''a[0]'\''' \
  'printf -v a '\''%s'\'' -{v,v}b[0]' \
  'printf '\''%s'\'' hello' \
  'printf '\''a[x]'\'' '\''%s'\'' 1' \
  'printf $opt -- -v '\''a[0]'\''' \
  'printf "{-v,x}" '\''a[x]'\'' '\''%s'\'' 1' \
  'printf '\''{-v,x}'\'' '\''a[x]'\'' '\''%s'\'' 1' \
  'printf {foo} '\''a[x]'\'' '\''%s'\'' 1' \
  'printf -x '\''a[x]'\'' '\''%s'\'' 1' \
  'printf "$fmt" hello' \
  'printf [v] '\''%s'\'' 1' \
  'printf - '\''%s'\'' 1' \
  'printf '\''-'\'' '\''%s'\'' 1' \
  'tag='\''[v1.0-rc1]'\''; printf "$tag %s" ok' \
  'a='\''va[0]'\''; b='\''-'\''; printf "$a$b" '\''%s'\'' 1' \
  'if true; then opt='\''-'\''; else opt='\''va[0]'\''; fi; printf "$opt" '\''%s'\'' 1' \
  'export FOO=bar; printf "$FOO" hello' \
  'readonly FMT='\''%s'\''; printf "$FMT" hello' \
  'arr=(hello world); printf "$arr" '\''%s'\'' 1' \
  ': {fd}>/dev/null' \
  ': {a,b}>/dev/null' \
  ': {a[x]} >/dev/null' \
  ': "{a[x]}">/dev/null' \
  'printf '\''%s\n'\'' '\''$[x]'\''' \
  'opt=(); printf "${opt[@]}" '\''%s'\'' 1' \
  'opt=('\''hello'\''); opt+=('\''world'\''); printf "${opt[@]}" '\''%s'\'' 1' \
  'opt=('\''-v'\''); opt=('\''a[0]'\''); printf "${opt[@]}" '\''%s'\'' 1' \
  'export "FOO=bar"; printf "$FOO" hello' \
  'readonly '\''FMT=%s'\''; printf "$FMT" hello' \
  'declare "x=hello"; printf "$x" '\''%s'\'' 1' \
  'case x in x) opt='\''-'\'';; y) opt='\''va[0]'\'';; esac; printf "$opt" '\''%s'\'' 1' \
  'case x in x) opt='\''hello'\'';; esac; printf "$opt" '\''%s'\'' 1' \
  'opt=([1]='\''hello'\'' [0]='\''world'\''); printf "${opt[@]}" '\''%s'\'' 1' \
  'opt[1]='\''hello'\''; opt[0]='\''world'\''; printf "${opt[@]}" '\''%s'\'' 1' \
  'opt[10]='\''hello'\''; opt[2]='\''world'\''; printf "${opt[@]}" '\''%s'\'' 1' \
  'opt[0]='\''hello'\''; opt[0]='\''world'\''; printf "${opt[@]}" '\''%s'\'' 1' \
  'opt=([1]='\''-v'\''); opt=('\''a[0]'\''); printf "${opt[@]}" '\''%s'\'' 1' \
  'opt[1]='\''-v'\''; opt=('\''a[0]'\''); printf "${opt[@]}" '\''%s'\'' 1' \
  'opt='\''va[0]'\''; opt+='\''-'\''; printf "$opt" '\''%s'\'' 1' \
  'opt=([1]='\''a[0]'\''); printf "${opt[@]}" '\''%s'\'' 1' \
  'opt[0]='\''-v'\''; printf "${opt[@]}" '\''%s'\'' 1' \
  'opt='\''-'\''; opt='\''a[0]'\''; opt+='\''v'\''; printf "$opt" '\''%s'\'' 1' \
  'opt='\''a[0]'\''; opt='\''-'\''; opt+='\''v'\''; printf "$opt" '\''%s'\'' 1' \
  'opt='\''-v'\''; opt='\''a[0]'\''; printf "$opt" '\''%s'\'' 1' \
  'opt=([1]='\''-'\''); opt=('\''a[0]'\''); opt+=('\''v'\''); printf "${opt[@]}" '\''%s'\'' 1' \
  'opt=([1]='\''-v'\''); opt=('\''a[0]'\''); opt+=('\''x'\''); printf "${opt[@]}" '\''%s'\'' 1' \
  'opt=([1]='\''a[0]'\''); opt=('\''-'\''); opt[0]+='\''v'\''; printf "${opt[@]}" '\''%s'\'' 1' \
  'opt=('\''-'\'' '\''a[0]'\''); opt=('\''v'\''); printf "${opt[@]}" '\''%s'\'' 1' \
  'opt=([1]='\''foo[0]-bar'\''); opt[0]='\''v'\''; printf "${opt[@]}" '\''%s'\'' 1' \
  'opt='\''-a[0]'\''; opt+='\''v'\''; printf "$opt" '\''%s'\'' 1' \
  'opt=('\''-'\'' '\''a[0]'\''); printf "${opt[*]}" '\''%s'\'' 1' \
  'IFS='\'' '\''; opt=('\''-'\'' '\''a[0]'\''); printf "${opt[*]}" '\''%s'\'' 1' \
  'IFS=$'\'' \t\n'\''; opt=('\''-'\'' '\''a[0]'\''); printf "${opt[*]}" '\''%s'\'' 1' \
  'IFS='\'''\''; opt=('\''-'\'' '\''a[0]'\''); printf "${opt[*]}" '\''%s'\'' 1' \
  'IFS='\'':v'\''; opt=('\''-'\'' '\''a[0]'\''); printf "${opt[*]}" '\''%s'\'' 1' \
  'IFS='\'' '\''; IFS+='\''v'\''; opt=('\''-'\'' '\''a[0]'\''); printf "${opt[*]}" '\''%s'\'' 1' \
  'IFS='\''v'\''; opt=('\''-'\'' '\''a[0]'\''); printf "${opt[@]}" '\''%s'\'' 1' \
  'IFS='\''v'\''; opt=('\''-'\'' '\''a[0]'\''); printf ${opt[@]} '\''%s'\'' 1' \
  'IFS='\''v'\''; opt=(); printf "${opt[*]}" '\''%s'\'' 1' \
  'IFS='\''v'\''; opt=('\''a[0]'\''); printf "${opt[*]}" '\''%s'\'' 1' \
  'IFS='\''-'\''; opt=('\''a[0]'\''); printf "${opt[*]}" '\''%s'\'' 1' \
  'IFS='\''v'\''; opt=('\''hello'\'' '\''world'\''); printf "${opt[*]}" '\''%s'\'' 1' \
  'IFS='\''v'\''; opt=('\''a'\'' '\''b'\'' '\''c'\''); printf "${opt[*]}" '\''%s'\'' 1' \
  'sep='\''v'\''; IFS="$sep"; opt=('\''hello'\'' '\''world'\''); printf "${opt[*]}" '\''%s'\'' 1' \
  'IFS='\''v'\''; opt=('\''-'\'' '\''a[0]'\''); printf "${#opt[*]}" '\''%s'\'' 1' \
  'IFS='\''v'\''; opt=('\''-'\'' '\''a[0]'\''); printf -- "${opt[*]}" '\''%s'\'' 1' \
  'unset IFS; opt=('\''-'\'' '\''a[0]'\''); printf "${opt[*]}" '\''%s'\'' 1' \
  'IFS='\''v'\''; opt=('\''-'\'' '\''a[0]'\''); echo "${opt[*]}"' \
  'IFS=$'\''a\0'\''v; opt=('\''-'\'' '\''a[0]'\''); printf "${opt[*]}" '\''%s'\'' 1' \
  'IFS=$'\''\0'\''a; opt=('\''-'\'' '\''a[0]'\''); printf "${opt[*]}" '\''%s'\'' 1' \
  'IFS='\'''\''; : "${x:-${IFS:=a}}"; opt=('\''-'\'' '\''a[0]'\''); printf "${opt[*]}" '\''%s'\'' 1' \
  'IFS='\'''\''; dummy=("${IFS:=a}"); opt=('\''-'\'' '\''a[0]'\''); printf "${opt[*]}" '\''%s'\'' 1' \
  'IFS='\'''\''; [[ -n "${IFS:=a}" ]]; opt=('\''-'\'' '\''a[0]'\''); printf "${opt[*]}" '\''%s'\'' 1' \
  'IFS={x,v}; opt=('\''-'\'' '\''a[0]'\''); printf "${opt[*]}" '\''%s'\'' 1' \
  'export {x,FOO=bar}; echo ok' \
  'wait -p var; IFS+='\''v'\''; opt=('\''-'\'' '\''a[0]'\''); printf "${opt[*]}" '\''%s'\'' 1' \
  'HOME='\''v'\''; IFS='\'''\''; : "${IFS:=~}"; opt=('\''-'\'' '\''a[0]'\''); printf "${opt[*]}" '\''%s'\'' 1' \
  'for f in a b; do opt=('\''-'\'' '\''a[0]'\''); printf "${opt[*]}" '\''%s'\'' 1; done' \
  'for opt in -v '\''a[0]'\''; do printf "$opt" '\''%s'\'' 1; done' \
  'declare -l IFS='\''X'\''; opt=('\''-'\'' '\''a[0]'\''); printf "${opt[*]}" '\''%s'\'' 1' \
  'set -- '\''hello'\'' '\''world'\''; IFS='\''v'\''; printf "$*" '\''%s'\'' 1' \
  'set -- -v '\''a[0]'\''; printf "$1" '\''%s'\'' 1' \
  'set -euo pipefail; IFS='\''v'\''; printf "$*" '\''%s'\'' 1' \
  'set "--"; printf "$1" '\''%s'\'' 1' \
  'set "--" '\''hello'\'' '\''-va[0]'\''; printf "$1" '\''%s'\'' 1' \
  'set "--" '\''a'\'' '\''b'\'' '\''-va[0]'\''; printf "$2" '\''%s'\'' 1' \
  'set "-e" -- -v '\''a[0]'\''; printf "$1" '\''%s'\'' 1' \
  'set \-\- '\''hello'\'' '\''world'\''; printf "$1" '\''%s'\'' 1' \
  'set -- '\''hello'\'' '\''world'\''; for opt; do printf "$opt" '\''%s'\'' 1; done' \
  'set -- '\''hello'\''; for IFS; do opt=('\''-'\'' '\''a[0]'\''); printf "${opt[*]}" '\''%s'\'' 1; done' \
  $'for opt\nin -v \'a[0]\'; do printf "$opt" \'%s\' 1; done' \
  $'for IFS\nin a b; do opt=(\'-\' \'a[0]\'); printf "${opt[*]}" \'%s\' 1; done' \
  $'for opt in \'hello\' \'world\'\ndo printf "$opt" \'%s\' 1; done' \
  $'for opt in\ndo printf "$opt" \'%s\' 1; done' \
  $'for f\ndo echo "$f"; done' \
  'set -e -- '\''hello'\'' '\''world'\''; printf "$1" '\''%s'\'' 1' \
  'set -o errexit -- '\''hello'\'' '\''world'\''; printf "$1" '\''%s'\'' 1' \
  'set -oo posix noglob -- '\''hello'\'' '\''world'\''; printf "$1" '\''%s'\'' 1' \
  'set -ooo posix noglob errexit -- '\''hello'\'' '\''world'\''; printf "$1" '\''%s'\'' 1' \
  $'set -- \'hello\'; for opt\n{>/dev/null printf "$opt" \'%s\' 1;}' \
  'set -- "$FOO" '\''hello'\''; printf "$1" '\''%s'\'' 1' \
  'set -- '\''a'\'' '\''b'\''; set -- "$*" '\''hello'\''; printf "$1" '\''%s'\'' 1' \
  'arr=(a b); set -- "${#arr[@]}" '\''hello'\''; printf "$1" '\''%s'\'' 1' \
  'set -- '\''-va[0]'\''; printf "${0}" '\''%s'\'' 1' \
  'set -- '\''-va[0]'\''; printf "${00}" '\''%s'\'' 1' \
  'set -- '\''-va[0]'\''; printf "${02}" '\''%s'\'' 1' \
  'set -- '\''hello'\'' '\''world'\''; printf "${01}" '\''%s'\'' 1' \
  'time for i in 1 2 3; do echo "$i"; done' \
  'time -p for f in *.txt; do echo "$f"; done' \
  '! time for opt in '\''hello'\'' '\''world'\''; do printf "$opt" '\''%s'\'' 1; done' \
  'for f in [u-w]; do opt=('\''-'\'' '\''a[0]'\''); printf "${opt[*]}" '\''%s'\'' 1; done' \
  'set -- hello world' \
  'set --;' \
  'set "--" foo bar' \
  'for i in 1 2 3; do echo "$i"; done' \
  'for f in *.txt; do echo "$f"; done' \
  'printf -- "%s\n" hello' \
  'arr=(a b); set -- "${!arr[*]}" '\''user@example.com'\''' \
  'arr=(a b); set -- "${!arr[*]}" '\''hello'\''; echo user@host' \
  'arr=(a b); set -- "${!arr[*]}" '\''hello'\''' \
  'set -- v=1; printf "$1" '\''%s'\'' 1' \
  'set -- a=1 b=2; for IFS; do opt=('\''-'\'' '\''a[0]'\''); printf "${opt[*]}" '\''%s'\'' 1; done' \
  'for x in a=1 b=2 c=3; do printf "$x" '\''%s'\'' 1; done' \
  'for f in *.txt; do printf '\''%s\n'\'' "$f"; done' \
  'for f in *; do echo "$f"; done' \
  'for opt in {a,b}; do printf "$opt" '\''%s'\'' 1; done' \
  'for opt in {1..3}; do printf "$opt" '\''%s'\'' 1; done' \
  'opt=(*.txt); echo "${opt[@]}"' \
  'opt=(a[0]); printf "${opt[@]}" '\''%s'\'' 1' \
  'set -- ~; printf "$1" '\''%s'\'' 1' \
  'HOME='\''hello'\''; set -- ~; printf "$1" '\''%s'\'' 1' \
  'OLDPWD='\''hello'\''; set -- ~-; printf "$1" '\''%s'\'' 1' \
  'PWD='\''hello'\''; set -- ~+; printf "$1" '\''%s'\'' 1' \
  'HOME='\''-va[0]'\''; set -- ~user; printf "$1" '\''%s'\'' 1' \
  'HOME='\''-va[0]'\''; set -- '\''~'\''; printf "$1" '\''%s'\'' 1' \
  'HOME='\''-va[0]'\''; opt="${x:-~}"; printf "$opt" '\''%s'\'' 1' \
  'HOME='\''-va[0]'\''; for opt in {~}; do printf "$opt" '\''%s'\'' 1; done' \
  'HOME='\''-va[0]'\''; for opt in ~{a,b}; do printf "$opt" '\''%s'\'' 1; done' \
  'OLDPWD='\''-va[0]'\''; for opt in ~{,}; do printf "$opt" '\''%s'\'' 1; done' \
  'HOME='\''-va[0]'\''; opt=~{,}; printf "$opt" '\''%s'\'' 1' \
  'x=a; HOME='\''-va[0]'\''; opt=${x/a/'\''~'\''}; printf "$opt" '\''%s'\'' 1' \
  'x=a; HOME='\''-va[0]'\''; opt=${x/a/"~"}; printf "$opt" '\''%s'\'' 1' \
  'x=a; HOME='\''-va[0]'\''; opt=${x/a/\~}; printf "$opt" '\''%s'\'' 1' \
  'x=a; HOME='\''-va[0]'\''; opt=${x/a/b~}; printf "$opt" '\''%s'\'' 1' \
  'x=a; HOME='\''-va[0]'\''; opt=${x/a/safe}; printf "$opt" '\''%s'\'' 1' \
  'x=a; opt=${x/a/~}; printf "$opt" '\''%s'\'' 1' \
  'x=a; HOME='\''-va[0]'\''; opt=${x/a/~user}; printf "$opt" '\''%s'\'' 1' \
  'read -r x <<< '\''hello'\''; set -- ~; printf "$1" '\''%s'\'' 1' \
  'unset HOME; : ${HOME:=hello}; set -- ~; printf "$1" '\''%s'\'' 1' \
  'printf -v HOME '\''%s'\'' '\''hello'\''; echo ~' \
  'printf "$fmt" hello; set -- ~; printf "$1" '\''%s'\'' 1' \
  'HOME='\''-va[0]'\''; for opt in ~{}; do printf "$opt" '\''%s'\'' 1; done' \
  'HOME='\''-va[0]'\''; opt=(~{a,b}); printf "${opt[0]}" '\''%s'\'' 1' \
  'OLDPWD='\''-va[0]'\''; for opt in ~{,}/dir-1; do printf "$opt" '\''%s'\'' 1; done' \
  'OLDPWD='\''-va[0]'\''; for opt in ~{a,b}-foo; do printf "$opt" '\''%s'\'' 1; done' \
  'HOME='\''-va[0]'\''; opt=$(printf '\''%s'\'' {~}); printf "$opt" '\''%s'\'' 1' \
  'HOME='\''-va[0]'\''; opt=$(for f in {a,b}; do echo ok; done); printf "$opt" '\''%s'\'' 1' \
  'HOME='\''hello'\''; opt=$(printf '\''%s'\'' {~,}); printf "$opt" '\''%s'\'' 1' \
  'x='\''/'\''; HOME='\''-va[0]'\''; opt=${x///~}; printf "$opt" '\''%s'\'' 1' \
  'x='\''/'\''; HOME='\''-va[0]'\''; opt=${x/////~}; printf "$opt" '\''%s'\'' 1' \
  'x='\''/'\''; HOME='\''-va[0]'\''; opt=${x////'\''~'\''}; printf "$opt" '\''%s'\'' 1' \
  'x='\''/a'\''; HOME='\''-va[0]'\''; opt="${x///a/'\''~'\''}"; printf "$opt" '\''%s'\'' 1' \
  'HOME='\''-va[0]'\''; echo ${x:-:~}' \
  'HOME='\''-va[0]'\''; printf '\''%s\n'\'' ${x:-:~}' \
  'HOME='\''-va[0]'\''; opt="${x:-:~}"; printf "${opt#:}" '\''%s'\'' 1' \
  'HOME='\''-va[0]'\''; opt="${x:-~:a}"; printf "${opt%:a}" '\''%s'\'' 1' \
  'HOME='\''-va[0]'\''; opt=${x:-":~"}; printf "${opt#:}" '\''%s'\'' 1' \
  'HOME='\''-va[0]'\''; opt=${x:-'\''~'\'':a}; printf "${opt%:a}" '\''%s'\'' 1' \
  'HOME='\''-va[0]'\''; echo ${x:-~:a}' \
  'read -r -p "$prompt" -a arr <<< '\''1 2'\''' \
  'read -rp "$prompt" x <<< '\''1'\''' \
  'read -r -a arr <<< '\''hello'\''; set -- ~; printf "$1" '\''%s'\'' 1' \
  'export {x,var=hello}; printf "$var" '\''%s'\'' 1' \
  'export {x,HOME=hello}; set -- ~; printf "$1" '\''%s'\'' 1' \
  'declare -- {x,FOO=bar}; printf "$FOO" '\''%s'\'' 1' \
  'OLDPWD='\''-va[0]'\''; for opt in ~{x,}-foo; do printf "$opt" '\''%s'\'' 1; done' \
  'OLDPWD='\''-va[0]'\''; for opt in ~{a,b}-; do printf "$opt" '\''%s'\'' 1; done' \
  'OLDPWD='\''-va[0]'\''; for opt in ~{a,}{b,c}-; do printf "$opt" '\''%s'\'' 1; done' \
  'HOME='\''-va[0]'\''; for opt in ~{'\''x}'\'',a}; do printf "$opt" '\''%s'\'' 1; done' \
  'HOME='\''-va[0]'\''; for opt in ~{'\''x,}'\''}; do printf "$opt" '\''%s'\'' 1; done' \
  'opt=$(case x in x) printf '\''%s'\'' hello;; esac); printf "$opt" '\''%s'\'' 1' \
  'v='\''-va[0]'\''; opt=$(case "$v" in -va*) printf '\''%s'\'' hello;; esac); printf "$opt" '\''%s'\'' 1' \
  'HOME='\''-va[0]'\''; for opt in :~; do printf "$opt" '\''%s'\'' 1; done' \
  'HOME='\''-va[0]'\''; for opt in 1=~; do printf "$opt" '\''%s'\'' 1; done' \
  'HOME='\''-va[0]'\''; for opt in "x"=~; do printf "$opt" '\''%s'\'' 1; done' \
  'HOME='\''-va[0]'\''; for opt in x\=~; do printf "$opt" '\''%s'\'' 1; done' \
  'HOME='\''-va[0]'\''; for opt in x=b\:~; do printf "$opt" '\''%s'\'' 1; done' \
  ': ${opt:=hello}; printf "$opt" '\''%s'\'' 1' \
  'x=hello; : ${opt:=$x}; printf "$opt" '\''%s'\'' 1' \
  ': ${opt:=$x}; printf "$opt" '\''%s'\'' 1' \
  'HOME='\''hello'\''; unset opt; : ${opt:=~}; printf "$opt" '\''%s'\'' 1' \
  ': ${opt:--va[0]}; printf "$opt" '\''%s'\'' 1' \
  'opt='\''-v'\''; : ${opt:=a[0]}; printf "$opt" '\''%s'\'' 1' \
  'export {x,a='\''}'\'',HOME=hello}; set -- ~; printf "$1" '\''%s'\'' 1' \
  'export {x,a='\''{'\'',opt=hello}; printf "$opt" '\''%s'\'' 1' \
  'export {x,a='\''-va[0]'\'',HOME=hello}; set -- ~; printf "$1" '\''%s'\'' 1' \
  'declare -- {x,a='\''}'\'',FOO=bar}; printf "$FOO" '\''%s'\'' 1' \
  'export opt={1..5}; printf "$opt" '\''%s'\'' 1' \
  'export opt=-{t..w..2}a[0]; echo ok' \
  'opt=-{t..w..2}a[0]; printf "$opt" '\''%s'\'' 1' \
  'opt=$(printf '\''%s\n'\'' {1..5}); printf "$opt" '\''%s'\'' 1' \
  'opt=$(ls -l src/{a,b}/[0-9]*); printf "$opt" '\''%s'\'' 1'
do
  reset; run "$c" >/dev/null
  label="${c//$'\n'/\\n}"; label="${label//$'\t'/\\t}"
  assert_eq "" "$(ran)" "4c. [$label] は子を起動しない"
done
reset; run $'git commit -m "$(cat <<\'EOF\'\nfix: don\'t break\nEOF\n)"' >/dev/null
assert_eq "a b c" "$(ran)" "4c. heredoc 付き git commit は git のみ起動"
reset; run $'git commit -F - <<\'EOF\'\nfeat: demo\n\n* item 1\nEOF' >/dev/null
assert_eq "a b c" "$(ran)" "4c. markdown 箇条書き heredoc 付き git commit は git のみ起動"
reset; run $'gh pr create --body "$(cat <<\'EOF\'\n## Summary\n* change 1\nEOF\n)"' >/dev/null
assert_eq "gh1" "$(ran)" "4c. heredoc 付き gh pr create は gh のみ起動"
reset; run '>"$DEST" git status' >/dev/null
assert_eq "a b c" "$(ran)" "4c. 前置リダイレクト付き git status は git のみ起動"
reset; run 'function f { git status; }; f' >/dev/null
assert_eq "a b c" "$(ran)" "4c. function 定義内 git status は git のみ起動"
reset; run 'time function f { git status; }; f' >/dev/null
assert_eq "a b c" "$(ran)" "4c. time function 定義内 git status は git のみ起動"
reset; run 'echo "${v%'\''}" #'\''}" ; git status' >/dev/null
assert_eq "a b c" "$(ran)" "4c. ダブルクォート内 ParamSub のパターン引用後の git status は git のみ起動"

# 5. manifest が読めなければ deny、exit 0
reset
BASH_GATES_MANIFEST="$TMP_ROOT/none.json" runo 'git status'
assert_eq "deny" "$(jq -r '.hookSpecificOutput.permissionDecision' <<<"$out")" "5. manifest が読めなければ deny"
assert_eq 0 "$RC" "5. manifest が読めなくても exit 0"
printf '{broken' >"$TMP_ROOT/bad.json"
out="$(BASH_GATES_MANIFEST="$TMP_ROOT/bad.json" run 'git status')"
assert_eq "deny" "$(jq -r '.hookSpecificOutput.permissionDecision' <<<"$out")" "5. manifest が壊れていても deny"
echo '{"dispatched":[{"command":"other.sh","via":"another.sh","words":["git"]}]}' >"$TMP_ROOT/nochild.json"
out="$(BASH_GATES_MANIFEST="$TMP_ROOT/nochild.json" run 'ls')"
assert_eq "deny" "$(jq -r '.hookSpecificOutput.permissionDecision' <<<"$out")" "5. 束ねる子が 0 本なら deny"
reset
TMPDIR="$TMP_ROOT/none-dir" runo 'git status'
assert_eq "deny" "$(jq -r '.hookSpecificOutput.permissionDecision' <<<"$out")" "5. 一時領域を作れなければ deny"
assert_eq 0 "$RC" "5. 一時領域を作れなくても exit 0"
assert_eq "" "$(ran)" "5. 一時領域を作れなければ子を起動しない"
reset; chmod -x "$CHILD_DIR/b.sh"; decision a deny "理由A"
runo 'git status'
chmod +x "$CHILD_DIR/b.sh"
assert_eq "deny" "$(jq -r '.hookSpecificOutput.permissionDecision' <<<"$out")" "5. 起動できない子があれば deny"
assert_contains "$(reason "$out")" "b.sh を起動できない" "5. 起動できない子の名前が理由文に出る"
assert_contains "$(reason "$out")" "理由A" "5. 起動できた子の deny 理由も残る"
assert_eq 0 "$RC" "5. 子を起動できなくても exit 0"

# 6. 合成
reset; decision a deny "理由A"; decision b deny "理由B"
runo 'git status'
assert_eq $'[a]\n理由A\n\n[b]\n理由B' "$(reason "$out")" "6. deny 2 本は見出し付きで連結"
assert_eq 0 "$RC" "6. 終了コードは 0"

reset; decision a deny "同文"; decision b deny "同文"
out="$(run 'git status')"
assert_eq "同文" "$(reason "$out")" "6. 同じ理由文は 1 つ"

reset; decision a ask "確認A"; decision b deny "拒否B"
out="$(run 'git status')"
assert_eq "deny" "$(jq -r '.hookSpecificOutput.permissionDecision' <<<"$out")" "6. deny と ask 混在は deny"
assert_eq "拒否B" "$(reason "$out")" "6. deny 側の理由文だけ残る"

reset; decision a ask "確認A"
out="$(run 'git status')"
assert_eq "ask" "$(jq -r '.hookSpecificOutput.permissionDecision' <<<"$out")" "6. ask のみは ask"

reset
echo '{"hookSpecificOutput":{"hookEventName":"PreToolUse","additionalContext":"文脈A"}}' >"$CTL/a.out"
echo '{"hookSpecificOutput":{"hookEventName":"PreToolUse","additionalContext":"文脈B"},"systemMessage":"通知B"}' >"$CTL/b.out"
out="$(run 'git status')"
assert_eq $'文脈A\n\n文脈B' "$(jq -r '.hookSpecificOutput.additionalContext' <<<"$out")" "6. additionalContext を連結"
assert_eq "null" "$(jq -r '.hookSpecificOutput.permissionDecision // "null"' <<<"$out")" "6. context だけなら判定なし"
assert_eq "通知B" "$(jq -r '.systemMessage' <<<"$out")" "6. systemMessage をトップレベルに出す"

reset; echo "stderr の理由" >"$CTL/a.err"; echo 2 >"$CTL/a.rc"
out="$(run 'git status')"
assert_eq "deny" "$(jq -r '.hookSpecificOutput.permissionDecision' <<<"$out")" "6. exit 2 は deny"
assert_contains "$(reason "$out")" "stderr の理由" "6. exit 2 は stderr が理由文"

reset; echo 1 >"$CTL/a.rc"
runo 'git status'
assert_eq "deny" "$(jq -r '.hookSpecificOutput.permissionDecision' <<<"$out")" "6. fail-close(既定) の exit 1 は deny"
assert_contains "$(reason "$out")" "a" "6. exit 1 の deny 理由に gate 名が含まれる"
assert_contains "$(reason "$out")" "1" "6. exit 1 の deny 理由に終了コードが含まれる"
assert_eq 0 "$RC" "6. exit 1 を deny にしても親は exit 0"

reset; echo "壊れた" >"$CTL/b.out"
runo 'git status'
assert_eq "deny" "$(jq -r '.hookSpecificOutput.permissionDecision' <<<"$out")" "6. fail-close(既定) の壊れた JSON は deny"
assert_contains "$(reason "$out")" "b" "6. 壊れた JSON の deny 理由に gate 名が含まれる"
assert_eq 0 "$RC" "6. 壊れた JSON を deny にしても親は exit 0"

reset; echo '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"block","permissionDecisionReason":"x"}}' >"$CTL/a.out"
runo 'git status'
assert_eq "deny" "$(jq -r '.hookSpecificOutput.permissionDecision' <<<"$out")" "6. 未知の permissionDecision(block) は deny"
assert_contains "$(reason "$out")" "a" "6. 未知 decision(block) の deny 理由に gate 名が含まれる"
assert_contains "$(reason "$out")" "block" "6. 未知 decision(block) の deny 理由に値が含まれる"

reset; echo '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":""}}' >"$CTL/a.out"
runo 'git status'
assert_eq "deny" "$(jq -r '.hookSpecificOutput.permissionDecision' <<<"$out")" "6. permissionDecision 空文字も未知として deny"
assert_contains "$(reason "$out")" "a" "6. 空文字 decision の deny 理由に gate 名が含まれる"

reset; printf ' \n\t ' >"$CTL/a.out"
out="$(run 'git status')"
assert_empty "$out" "6. 空白のみの stdout は allow"

reset; echo '{"decision":"block","reason":"SECRET_LEAK"}' >"$CTL/a.out"
out="$(run 'git status')"
assert_eq "deny" "$(jq -r '.hookSpecificOutput.permissionDecision' <<<"$out")" "6. P8 トップレベル decision:block は deny"
assert_eq 0 "$(grep -c 'SECRET_LEAK' <<<"$(reason "$out")")" "6. P8 で理由の秘密値を漏らさない"

reset; echo '{"decision":"block","reason":"SECRET_LEAK","systemMessage":"通知併記"}' >"$CTL/a.out"
out="$(run 'git status')"
assert_eq "deny" "$(jq -r '.hookSpecificOutput.permissionDecision' <<<"$out")" "6. P8 systemMessage 併記の未知キー decision:block も deny"

reset; echo '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDesicion":"deny","additionalContext":"文脈併記"}}' >"$CTL/a.out"
out="$(run 'git status')"
assert_eq "deny" "$(jq -r '.hookSpecificOutput.permissionDecision' <<<"$out")" "6. P10 additionalContext 併記の typo キーも deny"

reset; echo '{"continue":false,"stopReason":"blocked"}' >"$CTL/a.out"
out="$(run 'git status')"
assert_eq "deny" "$(jq -r '.hookSpecificOutput.permissionDecision' <<<"$out")" "6. P9 トップレベル continue:false は deny"

reset; echo '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDesicion":"deny","permissionDecisionReason":"typo"}}' >"$CTL/a.out"
out="$(run 'git status')"
assert_eq "deny" "$(jq -r '.hookSpecificOutput.permissionDecision' <<<"$out")" "6. P10 hookSpecificOutput のキー typo は deny"

reset; echo '{}' >"$CTL/a.out"
out="$(run 'git status')"
assert_eq "deny" "$(jq -r '.hookSpecificOutput.permissionDecision' <<<"$out")" "6. P11a 空オブジェクト {} は deny"

reset; echo '{"error":"rate limit"}' >"$CTL/a.out"
out="$(run 'git status')"
assert_eq "deny" "$(jq -r '.hookSpecificOutput.permissionDecision' <<<"$out")" "6. P11b 未知エラーオブジェクトは deny"

reset; echo '{"hookSpecificOutput":{"hookEventName":"PreToolUse","additionalContext":123}}' >"$CTL/a.out"
out="$(run 'git status')"
assert_eq "deny" "$(jq -r '.hookSpecificOutput.permissionDecision' <<<"$out")" "6. P16 additionalContext 型不一致は deny"

reset; echo '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"AKIA_SECRET_TOKEN_XYZ_1234567890"}}' >"$CTL/a.out"
out="$(run 'git status')"
assert_eq "deny" "$(jq -r '.hookSpecificOutput.permissionDecision' <<<"$out")" "6. 長い未知 permissionDecision は deny"
assert_eq 0 "$(grep -c 'AKIA_SECRET_TOKEN_XYZ_1234567890' <<<"$(reason "$out")")" "6. 長い未知 permissionDecision の生値を理由に反射しない"

reset; echo '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":{"leaked_env":"ghp_SUPERSECRET1234"}}}' >"$CTL/a.out"
out="$(run 'git status')"
assert_eq "deny" "$(jq -r '.hookSpecificOutput.permissionDecision' <<<"$out")" "6. オブジェクト型の未知 permissionDecision は deny"
assert_eq 0 "$(grep -c 'ghp_SUPERSECRET1234' <<<"$(reason "$out")")" "6. オブジェクト型の未知 permissionDecision の生値を反射しない"

reset; echo '[{"hookEventName":"PreToolUse","additionalContext":"ctx"},"notice"]' >"$CTL/a.out"
runo 'git status'
assert_eq "deny" "$(jq -r '.hookSpecificOutput.permissionDecision' <<<"$out")" "6. トップレベル JSON 配列は fail-close で deny"
assert_eq "null" "$(jq -r '.systemMessage // "null"' <<<"$out")" "6. トップレベル JSON 配列の systemMessage を採用しない"
assert_eq 0 "$RC" "6. トップレベル JSON 配列でも親は exit 0"

reset; echo '{"hookSpecificOutput":["PreToolUse","ask","reason","ctx"]}' >"$CTL/a.out"
runo 'git status'
assert_eq "deny" "$(jq -r '.hookSpecificOutput.permissionDecision' <<<"$out")" "6. hookSpecificOutput 配列は ask ではなく deny"
assert_eq 0 "$RC" "6. hookSpecificOutput 配列でも親は exit 0"

reset; echo '{"systemMessage":"a","systemMessage":"b"}' >"$CTL/a.out"
out="$(run 'git status')"
assert_eq "deny" "$(jq -r '.hookSpecificOutput.permissionDecision' <<<"$out")" "6. トップレベル重複キーは deny"

reset; echo '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecision":"ask"}}' >"$CTL/a.out"
out="$(run 'git status')"
assert_eq "deny" "$(jq -r '.hookSpecificOutput.permissionDecision' <<<"$out")" "6. hookSpecificOutput 重複キーは deny"

reset; echo "TERM" >"$CTL/a.sig"
runo 'git status'
assert_eq "deny" "$(jq -r '.hookSpecificOutput.permissionDecision' <<<"$out")" "6. signal 終了も fail-close で deny"
assert_contains "$(reason "$out")" "a" "6. signal 終了の deny 理由に gate 名が含まれる"
assert_contains "$(reason "$out")" "signal" "6. signal 終了の deny 理由に signal が含まれる"

# 7. timeout: 1 秒の子が 5 秒 sleep すると fail-close(既定) は deny で、全体は 5 秒未満
reset; echo 5 >"$CTL/slow.sleep"; decision slow deny "遅い"
SECONDS=0
runo 'slowcmd'
assert_eq "deny" "$(jq -r '.hookSpecificOutput.permissionDecision' <<<"$out")" "7. timeout した fail-close の子は deny"
assert_contains "$(reason "$out")" "slow" "7. timeout の deny 理由に gate 名が含まれる"
assert_contains "$(reason "$out")" "timeout" "7. timeout の deny 理由に timeout が含まれる"
assert_eq 1 "$([ "$SECONDS" -lt 5 ] && echo 1 || echo 0)" "7. 全体が 5 秒未満で返る (${SECONDS} 秒)"
assert_eq 0 "$RC" "7. 終了コードは 0"

# 7b. timeout した子の孫プロセス (background sleep) がプロセスグループ kill で確実に消える
grandchild_alive() { # $1=pid $2=期待する sleep 引数
  ps -p "$1" -o args= 2>/dev/null | grep -q "sleep $2"
}
wait_grandchild_gone() { # $1=pid $2=期待する sleep 引数。消えれば 0、残れば 1
  local tries=0
  while [ "$tries" -lt 20 ] && grandchild_alive "$1" "$2"; do
    sleep 0.05
    tries=$((tries + 1))
  done
  if grandchild_alive "$1" "$2"; then
    kill -KILL "$1" 2>/dev/null || true
    return 1
  fi
  return 0
}
reset; echo 37 >"$CTL/slow.grandchild_sleep"; decision slow deny "遅い孫"
SECONDS=0
runo 'slowcmd'
gpid="$(cat "$CTL/slow.grandchild_pid" 2>/dev/null || true)"
assert_eq 1 "$([ -n "$gpid" ] && echo 1 || echo 0)" "7b. 孫プロセスが起動した (pid=${gpid:-none})"
assert_eq "deny" "$(jq -r '.hookSpecificOutput.permissionDecision' <<<"$out")" "7b. 孫待ちで timeout した fail-close の子は deny"
assert_contains "$(reason "$out")" "slow" "7b. timeout の deny 理由に gate 名が含まれる"
assert_contains "$(reason "$out")" "timeout" "7b. timeout の deny 理由に timeout が含まれる"
assert_eq 1 "$([ "$SECONDS" -lt 5 ] && echo 1 || echo 0)" "7b. 全体が 5 秒未満で返る (${SECONDS} 秒)"
assert_eq 0 "$RC" "7b. 終了コードは 0"
wait_grandchild_gone "$gpid" 37
assert_eq 0 "$?" "7b. timeout 後に孫プロセス (sleep 37) が残っていない"

# 7c. 複数の子が並列のとき、timeout した 1 本のグループだけが終了し、他の生存中/完了済みの子の結果が残る
reset
echo 0.1 >"$CTL/a.sleep"
echo '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"ask","permissionDecisionReason":"正常子の確認A","additionalContext":"完了済み文脈A"}}' >"$CTL/a.out"
echo 1.5 >"$CTL/b.sleep"; decision b deny "遅れて完了B"
echo 38 >"$CTL/slow.grandchild_sleep"; decision slow deny "遅い孫"
SECONDS=0
run_raw '{broken' >"$TMP_ROOT/stdout"
out="$(cat "$TMP_ROOT/stdout")"
gpid_par="$(cat "$CTL/slow.grandchild_pid" 2>/dev/null || true)"
assert_eq "deny" "$(jq -r '.hookSpecificOutput.permissionDecision' <<<"$out")" "7c. 並列で一部が timeout しても正常な子の判定が残る"
assert_contains "$(reason "$out")" "遅れて完了B" "7c. timeout 時に生存していた子 b の結果も巻き込まれず残る"
assert_contains "$(reason "$out")" "slow" "7c. timeout した子 slow の deny 理由も残る"
assert_contains "$(reason "$out")" "timeout" "7c. timeout した子 slow の理由に timeout が含まれる"
assert_eq "完了済み文脈A" "$(jq -r '.hookSpecificOutput.additionalContext' <<<"$out")" "7c. timeout 前に完了した子 a の additionalContext も残る"
assert_eq 1 "$([ "$SECONDS" -lt 5 ] && echo 1 || echo 0)" "7c. 全体が 5 秒未満で返る (${SECONDS} 秒)"
assert_eq 0 "$RC" "7c. 終了コードは 0"
assert_eq 1 "$([ -n "$gpid_par" ] && echo 1 || echo 0)" "7c. 並列実行でも孫プロセスが起動した (pid=${gpid_par:-none})"
wait_grandchild_gone "$gpid_par" 38
assert_eq 0 "$?" "7c. timeout した子の孫プロセス (sleep 38) だけ終了し残らない"

# 7e. 別プロセスグループへ移動した偽子でも timeout 後に kill(pid) フォールバックで終了しハングしない
if command -v python3 >/dev/null 2>&1; then
  moved_alive() { ps -p "$1" -o args= 2>/dev/null | grep -q 'python3'; }
  wait_moved_gone() {
    local tries=0
    while [ "$tries" -lt 20 ] && moved_alive "$1"; do
      sleep 0.05
      tries=$((tries + 1))
    done
    if moved_alive "$1"; then
      kill -KILL "$1" 2>/dev/null || true
      return 1
    fi
    return 0
  }
  reset; echo 41 >"$CTL/slow.move_pgid_sleep"; decision slow deny "別グループ移動"
  SECONDS=0
  runo 'slowcmd'
  mpid="$(cat "$CTL/slow.moved_pid" 2>/dev/null || true)"
  assert_eq 1 "$([ -n "$mpid" ] && echo 1 || echo 0)" "7e. 別グループへ移動した偽子が起動した (pid=${mpid:-none})"
  assert_eq "deny" "$(jq -r '.hookSpecificOutput.permissionDecision' <<<"$out")" "7e. 別グループ移動後に timeout した fail-close の子は deny"
  assert_contains "$(reason "$out")" "slow" "7e. 別グループ移動後の timeout 理由に gate 名が含まれる"
  assert_contains "$(reason "$out")" "timeout" "7e. 別グループ移動後の timeout 理由に timeout が含まれる"
  assert_eq 1 "$([ "$SECONDS" -lt 5 ] && echo 1 || echo 0)" "7e. 別グループ移動子でもハングせず 5 秒未満で返る (${SECONDS} 秒)"
  assert_eq 0 "$RC" "7e. 終了コードは 0"
  wait_moved_gone "$mpid"
  assert_eq 0 "$?" "7e. timeout 後に別グループへ移動した偽子が残っていない"

  # 7f. 孫を旧 PGID に残したまま子本体だけが別 PGID へ移動した場合でも、timeout 後に子本体も孫も残らない
  reset; echo 43 >"$CTL/slow.split_pgid_sleep"; decision slow deny "孫を残して別グループ移動"
  SECONDS=0
  runo 'slowcmd'
  mpid="$(cat "$CTL/slow.moved_pid" 2>/dev/null || true)"
  gpid="$(cat "$CTL/slow.grandchild_pid" 2>/dev/null || true)"
  assert_eq 1 "$([ -n "$mpid" ] && echo 1 || echo 0)" "7f. 孫を残して別グループ移動した偽子が起動した (pid=${mpid:-none})"
  assert_eq 1 "$([ -n "$gpid" ] && echo 1 || echo 0)" "7f. 旧 PGID に残る孫プロセスが起動した (pid=${gpid:-none})"
  assert_eq "deny" "$(jq -r '.hookSpecificOutput.permissionDecision' <<<"$out")" "7f. 孫を残して別グループ移動後に timeout した fail-close の子は deny"
  assert_contains "$(reason "$out")" "slow" "7f. 孫を残して別グループ移動後の timeout 理由に gate 名が含まれる"
  assert_contains "$(reason "$out")" "timeout" "7f. 孫を残して別グループ移動後の timeout 理由に timeout が含まれる"
  assert_eq 1 "$([ "$SECONDS" -lt 5 ] && echo 1 || echo 0)" "7f. ハングせず 5 秒未満で返る (${SECONDS} 秒)"
  assert_eq 0 "$RC" "7f. 終了コードは 0"
  wait_moved_gone "$mpid"
  assert_eq 0 "$?" "7f. timeout 後に別グループへ移動した子本体が残っていない"
  wait_grandchild_gone "$gpid" 43
  assert_eq 0 "$?" "7f. timeout 後に旧 PGID の孫プロセス (sleep 43) も残っていない"
fi

# 7d. 境界値: timeout (1 秒) 直前に終わる子は素通りにならず判定が採用される
reset; echo 0.2 >"$CTL/slow.sleep"; decision slow deny "間に合った"
runo 'slowcmd'
assert_eq "deny" "$(jq -r '.hookSpecificOutput.permissionDecision' <<<"$out")" "7d. timeout 前に終わった子は結果が採用される"
assert_eq "間に合った" "$(reason "$out")" "7d. timeout 前に終わった子の理由が残る"

# 7g. 通常終了・timeout 後に TMPDIR に bash-gates.* の一時ディレクトリが残らない
ISOLATED_TMP="$TMP_ROOT/isolated-tmp"
mkdir -p "$ISOLATED_TMP"
reset; decision a deny "理由A"
TMPDIR="$ISOLATED_TMP" run 'git status' >/dev/null
assert_eq "" "$(find "$ISOLATED_TMP" -mindepth 1 -maxdepth 1 -name 'bash-gates.*')" "7g. 通常終了後に一時ディレクトリが残らない"
reset; echo 39 >"$CTL/slow.grandchild_sleep"
TMPDIR="$ISOLATED_TMP" run 'slowcmd' >/dev/null
gpid_tmp="$(cat "$CTL/slow.grandchild_pid" 2>/dev/null || true)"
[ -n "$gpid_tmp" ] && wait_grandchild_gone "$gpid_tmp" 39 || true
assert_eq "" "$(find "$ISOLATED_TMP" -mindepth 1 -maxdepth 1 -name 'bash-gates.*')" "7g. timeout 終了後に一時ディレクトリが残らない"

# 7h. 並列実行時の timeout: 1 秒の子が timeout した直後に 2 秒の子がまだ残っていても TimedOut が SIGKILL(9) で上書きされない
cat >"$TMP_ROOT/race.json" <<'J'
{"dispatched":[
 {"command":"slow.sh","via":"bash-gates.sh","timeout":1,"words":["slowcmd"]},
 {"command":"a.sh","via":"bash-gates.sh","timeout":10,"words":["slowcmd"]}]}
J
reset; echo 5 >"$CTL/slow.sleep"; echo 2 >"$CTL/a.sleep"
SECONDS=0
BASH_GATES_MANIFEST="$TMP_ROOT/race.json" runo 'slowcmd'
assert_eq "deny" "$(jq -r '.hookSpecificOutput.permissionDecision' <<<"$out")" "7h. 並列 timeout した子は deny"
assert_contains "$(reason "$out")" "slow" "7h. 並列 timeout の理由に gate 名が含まれる"
assert_contains "$(reason "$out")" "timeout" "7h. 並列 timeout の理由に timeout が残る"
assert_eq 0 "$(grep -c 'signal' <<<"$(reason "$out")")" "7h. 並列 timeout の理由が signal 9 に上書きされない"
assert_eq 1 "$([ "$SECONDS" -lt 5 ] && echo 1 || echo 0)" "7h. 並列 timeout も 5 秒未満で返る (${SECONDS} 秒)"
assert_eq 0 "$RC" "7h. 並列 timeout の終了コードは 0"

# 8. fail_mode: "fail_open" を明示した子は exit 1 / 壊れた JSON / 未知 decision / signal / timeout で素通り (exit 2 / unspawned は deny)
cat >"$TMP_ROOT/open.json" <<'J'
{"dispatched":[
 {"command":"a.sh","via":"bash-gates.sh","timeout":10,"words":["git"],"fail_mode":"fail_open","fail_mode_reason":"テスト用 fail_open"},
 {"command":"b.sh","via":"bash-gates.sh","timeout":10,"words":["git"],"fail_mode":"fail_open","fail_mode_reason":"テスト用 fail_open"},
 {"command":"c.sh","via":"bash-gates.sh","timeout":10,"words":["git"],"fail_mode":"fail_close"},
 {"command":"slow.sh","via":"bash-gates.sh","timeout":1,"words":["slowcmd"],"fail_mode":"fail_open","fail_mode_reason":"テスト用 fail_open"}]}
J
reset; echo 1 >"$CTL/a.rc"; echo "壊れた" >"$CTL/b.out"
decision c deny "理由C"
out="$(BASH_GATES_MANIFEST="$TMP_ROOT/open.json" run 'git status')"
assert_eq "理由C" "$(reason "$out")" "8. fail_open の exit 1 と壊れた JSON は素通りで fail_close の子は生きる"

reset; echo 1 >"$CTL/a.rc"
echo '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"block"}}' >"$CTL/b.out"
out="$(BASH_GATES_MANIFEST="$TMP_ROOT/open.json" run 'git status')"
assert_empty "$out" "8. fail_open だけが異常なら stdout 空"

reset; echo "TERM" >"$CTL/a.sig"
out="$(BASH_GATES_MANIFEST="$TMP_ROOT/open.json" run 'git status')"
assert_empty "$out" "8. fail_open の signal 終了は素通り"

reset; echo "openでもexit2" >"$CTL/a.err"; echo 2 >"$CTL/a.rc"
out="$(BASH_GATES_MANIFEST="$TMP_ROOT/open.json" run 'git status')"
assert_eq "deny" "$(jq -r '.hookSpecificOutput.permissionDecision' <<<"$out")" "8. fail_open でも exit 2 は deny"
assert_contains "$(reason "$out")" "openでもexit2" "8. fail_open の exit 2 も stderr が理由文"

reset; chmod -x "$CHILD_DIR/a.sh"
BASH_GATES_MANIFEST="$TMP_ROOT/open.json" runo 'git status'
chmod +x "$CHILD_DIR/a.sh"
assert_eq "deny" "$(jq -r '.hookSpecificOutput.permissionDecision' <<<"$out")" "8. fail_open でも unspawned は deny"
assert_contains "$(reason "$out")" "a.sh を起動できない" "8. fail_open の unspawned も起動不能理由を出す"

reset; echo 5 >"$CTL/slow.sleep"
SECONDS=0
BASH_GATES_MANIFEST="$TMP_ROOT/open.json" runo 'slowcmd'
assert_empty "$out" "8. fail_open の子が timeout したら素通り"
assert_eq 1 "$([ "$SECONDS" -lt 5 ] && echo 1 || echo 0)" "8. fail_open の timeout も 5 秒未満で返る (${SECONDS} 秒)"
assert_eq 0 "$RC" "8. fail_open の timeout も exit 0"

# 8b. manifest 検証 (BG-5)
assert_contains "$(reason "$(BASH_GATES_MANIFEST="$TMP_ROOT/bad.json" run 'ls')")" "読めず" "8b. JSON 構文不正は『読めず』の理由を出す"

cat >"$TMP_ROOT/typo.json" <<'J'
{"dispatched":[{"command":"a.sh","via":"bash-gates.sh","word":["git"]}]}
J
BASH_GATES_MANIFEST="$TMP_ROOT/typo.json" runo 'ls'
assert_eq "deny" "$(jq -r '.hookSpecificOutput.permissionDecision' <<<"$out")" "8b. 未知フィールド (word typo) は deny"
assert_contains "$(reason "$out")" "検証に失敗" "8b. 未知フィールドの理由に『検証に失敗』が含まれる"
assert_eq 0 "$(grep -c '読めず' <<<"$(reason "$out")")" "8b. 未知フィールドの理由に『読めず』を出さない"
assert_eq 0 "$RC" "8b. 未知フィールドでも exit 0"

cat >"$TMP_ROOT/notrig.json" <<'J'
{"dispatched":[{"command":"a.sh","via":"bash-gates.sh","timeout":10}]}
J
BASH_GATES_MANIFEST="$TMP_ROOT/notrig.json" runo 'ls'
assert_eq "deny" "$(jq -r '.hookSpecificOutput.permissionDecision' <<<"$out")" "8b. words/substrings 両方空は deny"
assert_contains "$(reason "$out")" "a.sh" "8b. きっかけ語空の理由に entry 名が含まれる"
assert_contains "$(reason "$out")" "きっかけ語" "8b. きっかけ語空の理由にきっかけ語が無い旨が含まれる"
assert_eq 0 "$(grep -c '読め' <<<"$(reason "$out")")" "8b. 検証エラーは『読めない』ではなく検証理由を出す"

cat >"$TMP_ROOT/empty_word.json" <<'J'
{"dispatched":[{"command":"a.sh","via":"bash-gates.sh","timeout":10,"words":[""]}]}
J
BASH_GATES_MANIFEST="$TMP_ROOT/empty_word.json" runo 'git status'
assert_eq "deny" "$(jq -r '.hookSpecificOutput.permissionDecision' <<<"$out")" "8b. words 空文字列要素は deny"
assert_eq 0 "$(grep -c '読め' <<<"$(reason "$out")")" "8b. words 空文字列要素の理由に『読め』を出さない"
assert_eq 0 "$RC" "8b. words 空文字列要素でも exit 0"

cat >"$TMP_ROOT/empty_sub.json" <<'J'
{"dispatched":[{"command":"a.sh","via":"bash-gates.sh","timeout":10,"substrings":[""]}]}
J
BASH_GATES_MANIFEST="$TMP_ROOT/empty_sub.json" runo 'ls'
assert_eq "deny" "$(jq -r '.hookSpecificOutput.permissionDecision' <<<"$out")" "8b. substrings 空文字列要素は deny"
assert_eq 0 "$RC" "8b. substrings 空文字列要素でも exit 0"

for bad_cmd in '' '/bin/true' '../a.sh' 'sub/a.sh'; do
  jq -cn --arg c "$bad_cmd" '{"dispatched":[{"command":$c,"via":"bash-gates.sh","timeout":10,"words":["git"]}]}' >"$TMP_ROOT/badcmd.json"
  BASH_GATES_MANIFEST="$TMP_ROOT/badcmd.json" runo 'ls'
  assert_eq "deny" "$(jq -r '.hookSpecificOutput.permissionDecision' <<<"$out")" "8b. 不正 command [$bad_cmd] は deny"
  assert_eq 0 "$(grep -c '読め' <<<"$(reason "$out")")" "8b. 不正 command [$bad_cmd] の理由に『読め』を出さない"
done

cat >"$TMP_ROOT/open_noreason.json" <<'J'
{"dispatched":[{"command":"a.sh","via":"bash-gates.sh","timeout":10,"words":["git"],"fail_mode":"fail_open"}]}
J
BASH_GATES_MANIFEST="$TMP_ROOT/open_noreason.json" runo 'ls'
assert_eq "deny" "$(jq -r '.hookSpecificOutput.permissionDecision' <<<"$out")" "8b. fail_open で fail_mode_reason 欠如は deny"
assert_contains "$(reason "$out")" "fail_mode_reason" "8b. fail_open 理由欠如の文言に fail_mode_reason が含まれる"

cat >"$TMP_ROOT/open_blankreason.json" <<'J'
{"dispatched":[{"command":"a.sh","via":"bash-gates.sh","timeout":10,"words":["git"],"fail_mode":"fail_open","fail_mode_reason":"   "}]}
J
BASH_GATES_MANIFEST="$TMP_ROOT/open_blankreason.json" runo 'ls'
assert_eq "deny" "$(jq -r '.hookSpecificOutput.permissionDecision' <<<"$out")" "8b. fail_open で空白のみ fail_mode_reason は deny"

cat >"$TMP_ROOT/t0.json" <<'J'
{"dispatched":[{"command":"a.sh","via":"bash-gates.sh","timeout":0,"words":["git"]}]}
J
BASH_GATES_MANIFEST="$TMP_ROOT/t0.json" runo 'ls'
assert_eq "deny" "$(jq -r '.hookSpecificOutput.permissionDecision' <<<"$out")" "8b. timeout 0 は deny"
assert_contains "$(reason "$out")" "a.sh" "8b. timeout 0 の理由に entry 名が含まれる"
assert_contains "$(reason "$out")" "0" "8b. timeout 0 の理由に値 0 が含まれる"
assert_eq 0 "$(grep -c '読め' <<<"$(reason "$out")")" "8b. timeout 0 の理由に『読め』を出さない"

cat >"$TMP_ROOT/t301.json" <<'J'
{"dispatched":[{"command":"a.sh","via":"bash-gates.sh","timeout":301,"words":["git"]}]}
J
BASH_GATES_MANIFEST="$TMP_ROOT/t301.json" runo 'ls'
assert_eq "deny" "$(jq -r '.hookSpecificOutput.permissionDecision' <<<"$out")" "8b. timeout 301 は deny"
assert_contains "$(reason "$out")" "a.sh" "8b. timeout 301 の理由に entry 名が含まれる"
assert_contains "$(reason "$out")" "301" "8b. timeout 301 の理由に値 301 が含まれる"

cat >"$TMP_ROOT/tu64max.json" <<'J'
{"dispatched":[{"command":"a.sh","via":"bash-gates.sh","timeout":18446744073709551615,"words":["git"]}]}
J
BASH_GATES_MANIFEST="$TMP_ROOT/tu64max.json" runo 'ls'
assert_eq "deny" "$(jq -r '.hookSpecificOutput.permissionDecision' <<<"$out")" "8b. timeout u64::MAX は panic せず deny"
assert_eq 0 "$RC" "8b. timeout u64::MAX でも exit 0"

cat >"$TMP_ROOT/t300.json" <<'J'
{"dispatched":[
 {"command":"a.sh","via":"bash-gates.sh","timeout":300,"words":["git"]},
 {"command":"b.sh","via":"bash-gates.sh","timeout":1,"substrings":["SUB_OK"]},
 {"command":"other.sh","via":"another.sh"}]}
J
reset; decision a deny "境界300"
out="$(BASH_GATES_MANIFEST="$TMP_ROOT/t300.json" run 'git status')"
assert_eq "境界300" "$(reason "$out")" "8b. timeout 300・timeout 1・他 via 混在・片方空は正常動作"
reset
out="$(BASH_GATES_MANIFEST="$TMP_ROOT/t300.json" run 'ls')"
assert_empty "$out" "8b. timeout 300 境界 manifest で非該当コマンドは stdout 空"

cat >"$TMP_ROOT/badmode.json" <<'J'
{"dispatched":[{"command":"a.sh","via":"bash-gates.sh","words":["git"],"fail_mode":"unknown_mode"}]}
J
BASH_GATES_MANIFEST="$TMP_ROOT/badmode.json" runo 'git status'
assert_eq "deny" "$(jq -r '.hookSpecificOutput.permissionDecision' <<<"$out")" "8b. fail_mode 未知の値は deny"
assert_contains "$(reason "$out")" "検証に失敗" "8b. fail_mode 未知の値の理由に『検証に失敗』が含まれる"
assert_eq 0 "$(grep -c '読めず' <<<"$(reason "$out")")" "8b. fail_mode 未知の値の理由に『読めず』を出さない"
assert_eq 0 "$RC" "8b. fail_mode 未知の値でも exit 0"

# 8c. 現行の本番 manifest 形式 (トップレベル 4 キー・fail_mode 省略・via=github-post-gates.sh 混在) で正常時の挙動が変わらない
cat >"$TMP_ROOT/prod_shape.json" <<'J'
{"managed":[{"event":"PreToolUse","command":"bash-gates.sh"}],
 "external":[],
 "inactive":[],
 "excluded":[],
 "dispatched":[
  {"command":"other.sh","via":"github-post-gates.sh"},
  {"command":"a.sh","via":"bash-gates.sh","timeout":10,"words":["git"],"substrings":["SECRET_SCAN_SKIP"]},
  {"command":"b.sh","via":"bash-gates.sh","timeout":90,"words":["git"]},
  {"command":"sub.sh","via":"bash-gates.sh","substrings":["SUB_SKIP"]}]}
J
reset
out="$(BASH_GATES_MANIFEST="$TMP_ROOT/prod_shape.json" run 'ls -la')"
assert_empty "$out" "8c. 本番形式 manifest で非該当は stdout 空"
reset; decision a deny "本番互換deny"
out="$(BASH_GATES_MANIFEST="$TMP_ROOT/prod_shape.json" run 'git status')"
assert_eq "本番互換deny" "$(reason "$out")" "8c. 本番形式 manifest で正常な子の deny は従来どおり"
reset
echo '{"hookSpecificOutput":{"hookEventName":"PreToolUse","additionalContext":"通知のみ"}}' >"$CTL/sub.out"
out="$(BASH_GATES_MANIFEST="$TMP_ROOT/prod_shape.json" run 'SUB_SKIP=1 make')"
assert_eq "通知のみ" "$(jq -r '.hookSpecificOutput.additionalContext' <<<"$out")" "8c. 本番形式 manifest で additionalContext のみも従来どおり"

# 9. バイナリが source より新しくなければ、stdin を読まずに退避側へ exec する。FRESH があれば比べない
ST="$TMP_ROOT/stale"
mkdir -p "$ST/bash-gates/src"
touch -t 203001010000 "$ST/bash-gates/src/main.rs"
printf '#!/bin/sh\nprintf "fallback:"; cat\n' >"$ST/bash-gates.sh"
chmod +x "$ST/bash-gates.sh"
out="$(printf 'IN' | env -u BASH_GATES_FRESH BASH_GATES_DIR="$ST" "$BIN")"
assert_eq "fallback:IN" "$out" "9. source が新しければ未読の stdin ごと退避側へ exec"
out="$(printf '{}' | BASH_GATES_DIR="$ST" "$BIN")"
assert_eq 0 "$(grep -c fallback <<<"$out")" "9. FRESH があれば退避側へ行かない"

# 10. SIGCHLD が SIG_IGN で継承されても、子起動前に SIG_DFL へ戻すため子の終了コードと deny 判定が失われない
reset; decision a deny "SIGCHLD無視でもdeny"
out="$(bash -c 'trap "" CHLD; jq -cn --arg c "git status" "{tool_name:\"Bash\",tool_input:{command:\$c}}" | "$1" 2>/dev/null' _ "$BIN")"
assert_eq "deny" "$(jq -r '.hookSpecificOutput.permissionDecision // ""' <<<"$out")" "10. SIGCHLD=SIG_IGN 下でも子の deny 判定が失われない"
assert_eq "SIGCHLD無視でもdeny" "$(reason "$out")" "10. SIGCHLD=SIG_IGN 下でも子の理由文が返る"

# 11. 子の timeout / signal 終了 / 起動失敗を hook-events.jsonl へ 1 行ずつ記録する (判定は変えない)
log_lines() {
  local f="${1:-$HOOK_LOG}"
  if [ -f "$f" ]; then wc -l <"$f" | tr -d ' '; else echo 0; fi
}
run_sid() { # $1=command $2=session_id
  jq -cn --arg c "$1" --arg s "$2" '{tool_name:"Bash",session_id:$s,tool_input:{command:$c}}' | "$BIN" 2>/dev/null
  RC=${PIPESTATUS[1]}
}

# 11a. timeout (fail_close): deny かつちょうど 1 行記録、既存スキーマ互換 (awk -F'"' 固定位置含む)
reset; echo 5 >"$CTL/slow.sleep"
before="$(log_lines)"
run_sid 'slowcmd' 'sess1234567890' >"$TMP_ROOT/stdout"
out="$(cat "$TMP_ROOT/stdout")"
after="$(log_lines)"
assert_eq "deny" "$(jq -r '.hookSpecificOutput.permissionDecision' <<<"$out")" "11a. timeout (fail_close) は deny"
assert_eq 1 "$((after - before))" "11a. timeout で hook-events.jsonl がちょうど 1 行増える"
rec="$(tail -1 "$HOOK_LOG")"
assert_eq "slow" "$(jq -r '.hook' <<<"$rec")" "11a. hook 名が子 gate 名"
assert_eq "PreToolUse" "$(jq -r '.event' <<<"$rec")" "11a. event が PreToolUse"
assert_eq "deny" "$(jq -r '.decision' <<<"$rec")" "11a. decision が deny"
assert_eq "timeout:1s" "$(jq -r '.reason' <<<"$rec")" "11a. reason が timeout:1s"
assert_eq "sess1234" "$(jq -r '.session' <<<"$rec")" "11a. session が 8 文字に切り詰められる"
assert_eq 1 "$(jq -r '.ts | test("^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$") | if . then 1 else 0 end' <<<"$rec")" "11a. ts が UTC ISO8601"
assert_eq "slow|PreToolUse|deny" "$(printf '%s\n' "$rec" | awk -F'"' '{print $8 "|" $12 "|" $16}')" "11a. awk 固定位置互換"

# 11b. signal 終了 (fail_close): deny かつちょうど 1 行記録
reset; echo "TERM" >"$CTL/a.sig"
before="$(log_lines)"
run_sid 'git status' 'sig987654321' >"$TMP_ROOT/stdout"
out="$(cat "$TMP_ROOT/stdout")"
after="$(log_lines)"
assert_eq "deny" "$(jq -r '.hookSpecificOutput.permissionDecision' <<<"$out")" "11b. signal 終了 (fail_close) は deny"
assert_eq 1 "$((after - before))" "11b. signal 終了で hook-events.jsonl がちょうど 1 行増える"
rec="$(tail -1 "$HOOK_LOG")"
assert_eq "a" "$(jq -r '.hook' <<<"$rec")" "11b. hook 名が a"
assert_eq "deny" "$(jq -r '.decision' <<<"$rec")" "11b. decision が deny"
assert_eq "signal:15" "$(jq -r '.reason' <<<"$rec")" "11b. reason が signal:15"
assert_eq "sig98765" "$(jq -r '.session' <<<"$rec")" "11b. session が 8 文字"

# 11c. 起動失敗 (chmod -x): deny かつちょうど 1 行記録
reset; chmod -x "$CHILD_DIR/b.sh"
before="$(log_lines)"
run_sid 'git status' 'spn111112222' >"$TMP_ROOT/stdout"
out="$(cat "$TMP_ROOT/stdout")"
after="$(log_lines)"
chmod +x "$CHILD_DIR/b.sh"
assert_eq "deny" "$(jq -r '.hookSpecificOutput.permissionDecision' <<<"$out")" "11c. 起動失敗は deny"
assert_eq 1 "$((after - before))" "11c. 起動失敗で hook-events.jsonl がちょうど 1 行増える"
rec="$(tail -1 "$HOOK_LOG")"
assert_eq "b" "$(jq -r '.hook' <<<"$rec")" "11c. hook 名が b"
assert_eq "deny" "$(jq -r '.decision' <<<"$rec")" "11c. decision が deny"
assert_eq "spawn_failed" "$(jq -r '.reason' <<<"$rec")" "11c. reason が spawn_failed"
assert_eq "spn11111" "$(jq -r '.session' <<<"$rec")" "11c. session が 8 文字"

# 11d. timeout (fail_open): allow (空出力) かつ decision=allow でちょうど 1 行記録
OPEN_MANIFEST="$TMP_ROOT/open_manifest.json"
cat >"$OPEN_MANIFEST" <<'JSON'
{"dispatched":[
 {"command":"slow.sh","via":"bash-gates.sh","timeout":1,"words":["slowcmd"],"fail_mode":"fail_open","fail_mode_reason":"test only"}
]}
JSON
reset; echo 5 >"$CTL/slow.sleep"
before="$(log_lines)"
out="$(BASH_GATES_MANIFEST="$OPEN_MANIFEST" run_sid 'slowcmd' 'open123456')"
after="$(log_lines)"
assert_empty "$out" "11d. timeout (fail_open) は allow (空出力)"
assert_eq 1 "$((after - before))" "11d. fail_open timeout でも hook-events.jsonl がちょうど 1 行増える"
rec="$(tail -1 "$HOOK_LOG")"
assert_eq "slow" "$(jq -r '.hook' <<<"$rec")" "11d. hook 名が slow"
assert_eq "allow" "$(jq -r '.decision' <<<"$rec")" "11d. fail_open の decision が allow"
assert_eq "timeout:1s" "$(jq -r '.reason' <<<"$rec")" "11d. reason が timeout:1s"

# 11d-2. signal 終了 (fail_open): allow (空出力) かつ decision=allow でちょうど 1 行記録
reset; echo "TERM" >"$CTL/a.sig"
before="$(log_lines)"
out="$(BASH_GATES_MANIFEST="$TMP_ROOT/open.json" run_sid 'git status' 'opensig123')"
after="$(log_lines)"
assert_empty "$out" "11d-2. signal 終了 (fail_open) は allow (空出力)"
assert_eq 1 "$((after - before))" "11d-2. fail_open の signal 終了でも hook-events.jsonl がちょうど 1 行増える"
rec="$(tail -1 "$HOOK_LOG")"
assert_eq "a" "$(jq -r '.hook' <<<"$rec")" "11d-2. hook 名が a"
assert_eq "allow" "$(jq -r '.decision' <<<"$rec")" "11d-2. fail_open の decision が allow"
assert_eq "signal:15" "$(jq -r '.reason' <<<"$rec")" "11d-2. reason が signal:15"

# 11e. 境界値: timeout (1秒) 直前で終了する子は採用され、異常記録は 0 行増
reset; echo 0.4 >"$CTL/slow.sleep"; decision slow deny "ギリギリ完了"
before="$(log_lines)"
out="$(run_sid 'slowcmd' 'edge1234')"
after="$(log_lines)"
assert_eq "deny" "$(jq -r '.hookSpecificOutput.permissionDecision' <<<"$out")" "11e. timeout 直前完了は子の判定を採用"
assert_eq "ギリギリ完了" "$(reason "$out")" "11e. 子の理由が残る"
assert_eq 0 "$((after - before))" "11e. timeout 直前完了は hook-events.jsonl を増やさない"

# 11f. 記録ファイルと親ディレクトリが未存在でも自動作成して 1 行書く
NESTED_LOG="$TMP_ROOT/missing-parent/nested/hook-events.jsonl"
reset; echo 5 >"$CTL/slow.sleep"
out="$(HOOK_LOG_FILE="$NESTED_LOG" run_sid 'slowcmd' 'nest1234')"
assert_eq "deny" "$(jq -r '.hookSpecificOutput.permissionDecision' <<<"$out")" "11f. 親ディレクトリ不在でも deny"
assert_eq 1 "$(log_lines "$NESTED_LOG")" "11f. 親ディレクトリを自動作成し 1 行書く"

# 11g. 記録先へ書けない (ディレクトリ指定) でも判定が変わらない (fail-close は deny、fail-open は allow)
UNWRITABLE_LOG="$TMP_ROOT/not-a-file-dir"
mkdir -p "$UNWRITABLE_LOG"
reset; echo 5 >"$CTL/slow.sleep"
HOOK_LOG_FILE="$UNWRITABLE_LOG" run_sid 'slowcmd' 'badlog12' >"$TMP_ROOT/stdout"
out="$(cat "$TMP_ROOT/stdout")"
assert_eq "deny" "$(jq -r '.hookSpecificOutput.permissionDecision' <<<"$out")" "11g. 書込不能でも fail-close timeout は deny"
assert_eq 0 "$RC" "11g. 書込不能でも exit 0"
reset; echo 5 >"$CTL/slow.sleep"
out="$(HOOK_LOG_FILE="$UNWRITABLE_LOG" BASH_GATES_MANIFEST="$OPEN_MANIFEST" run_sid 'slowcmd' 'badlog34')"
assert_empty "$out" "11g. 書込不能でも fail-open timeout は allow"
reset; chmod -x "$CHILD_DIR/b.sh"
out="$(HOOK_LOG_FILE="$UNWRITABLE_LOG" run_sid 'git status' 'badlog56')"
chmod +x "$CHILD_DIR/b.sh"
assert_eq "deny" "$(jq -r '.hookSpecificOutput.permissionDecision' <<<"$out")" "11g. 書込不能でも起動失敗は deny"

printf '結果: pass=%d fail=%d\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
