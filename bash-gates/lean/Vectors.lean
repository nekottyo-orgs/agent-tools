/-
目的: BashGates.lean のモデル関数 (hasWord / isOpaque / stripQuotes / strip / triggered / select / merge) に入力を流し、結果を
      vectors.txt に書く。main.rs の #[cfg(test)] がこれを読み、Rust の同名関数と 1 件ずつ比べる。

形式 (why): 1 行 1 件、空白区切り。バイト列は `=` + hex (空なら `=` だけ)、Option の none は `-`。
  文字列のまま書くと quote・改行・多バイト文字の扱いが Lean と Rust のパーサで違いうるので、
  比べたいのは関数だけになるようバイト列で渡す。
  - `h <s> <w> <hasWord>`
  - `o <raw> <isOpaque>`
  - `q <raw> <stripQuotes>`
  - `s <raw> <strip>`
  - `t <語の数> <語…> <部分文字列の数> <部分文字列…> <raw> <triggered e [raw]> <select [e] (some raw) が e を選ぶか>`
  - `m <子の数> <子…> <結果>`。子は `-` か `o <name> <decision> <reason> <ctx> <sys>`、
    結果は `-` か `r <decision> <reason> <ctx> <sys>`

使い方: repo root で BashGates.lean の冒頭コメントにあるコマンドを打つ。乱数は固定 seed の LCG なので
  何度作り直しても同じ vectors.txt になる。
  CMDS_JSON (Bash command の JSON 配列) と CMDS_OUT を渡すと、先頭 500 件を sample の entry 全員と
  照合した行を CMDS_OUT にも書く。個人の作業コマンドを repo に残さないため vectors.txt には混ぜない
-/
import BashGates
import Lean.Data.Json

open BashGates

deriving instance Inhabited for Entry

def bytesOf (s : String) : Bytes := s.toUTF8.toList

def hex (b : Bytes) : String :=
  b.foldl (fun acc x => (acc.push (Nat.digitChar (x.toNat / 16))).push (Nat.digitChar (x.toNat % 16))) "="

def optHex : Option String → String
  | none => "-"
  | some s => hex (bytesOf s)

def bit (b : Bool) : String := if b then "1" else "0"

def entry (name : String) (ws ss : List String) : Entry := ⟨name, ws.map bytesOf, ss.map bytesOf⟩

/-- 取り込み側の manifest の dispatched に並ぶ entry を想定した例。名前ときっかけ語は汎用に置き換えてある -/
def sample : List Entry := [
  entry "post-check" ["gh"] [],
  entry "path-guard" [] ["inbox-dir"],
  entry "commit-check" ["git"] ["COMMIT_CHECK_SKIP"],
  entry "scan-check" ["git"] ["SCAN_SKIP"],
  entry "add-check" ["git"] ["ADD_OK"],
  entry "push-check" ["git"] ["PUSH_CHECK_SKIP"],
  entry "eval-check" ["git"] ["EVAL_SKIP"],
  entry "lockfile-check" [] ["pnpm-lock.yaml", "package-lock.json", "npm-shrinkwrap.json",
    "yarn.lock", "bun.lock", "go.sum", "gradle.lockfile"],
  entry "rotate-check" ["svc"] ["rotate-self", "ROTATE_OK"],
  entry "dispatch-check" ["svc"] ["rotate-other", "DISPATCH_OK"],
  entry "cd-check" ["cd"] ["CD_OK"]]

/-- 空の語・空の部分文字列・何も持たない entry -/
def edge : List Entry := [
  entry "empty-word" [""] [],
  entry "empty-sub" [] [""],
  entry "nothing" [] [],
  entry "git-and-empty" ["git", ""] []]

def entries : List Entry := sample ++ edge

def sampleWords : List String := ["gh", "git", "svc", "cd"]
def sampleSubs : List String := (sample.flatMap (·.substrings)).map fun b => String.fromUTF8! ⟨b.toArray⟩

/-- 語の前後に置く文字。語を作る文字・作らない文字・quote・空白・改行・多バイト・端 (空) -/
def ctxs : List String := ["", "_", ".", "-", "a", "Z", "0", "\\", "\"", "'", " ", "\n", "あ", "/", ";", "=", "$("]

def quotes : List String := ["\"", "'", "\\", "\"\""]

/-- 語の途中に quote を挟んだもの (g"it など) -/
def splitQuoted (w : String) : List String :=
  (List.range (w.length - 1)).flatMap fun k =>
    quotes.map fun q => String.ofList (w.toList.take (k + 1)) ++ q ++ String.ofList (w.toList.drop (k + 1))

def hLine (s w : Bytes) : String := s!"h {hex s} {hex w} {bit (hasWord s w)}"

def oLine (r : Bytes) : String := s!"o {hex r} {bit (isOpaque r)}"

def qLine (r : Bytes) : String := s!"q {hex r} {hex (stripQuotes r)}"

def sLine (r : Bytes) : String := s!"s {hex r} {hex (strip r)}"

def tLine (e : Entry) (raw : String) : String :=
  let r := bytesOf raw
  " ".intercalate (["t", toString e.words.length] ++ e.words.map hex ++
    [toString e.substrings.length] ++ e.substrings.map hex ++
    [hex r, bit (triggered e [r]), bit ((select [e] (some r)).length == 1)])

def oTokens : Option Outcome → List String
  | none => ["-"]
  | some o => ["o", hex (bytesOf o.name), optHex o.decision, hex (bytesOf o.reason), optHex o.ctx, optHex o.sys]

def mLine (os : List (Option Outcome)) : String :=
  let res := match merge os with
    | none => ["-"]
    | some o => ["r", optHex o.decision, optHex o.reason, hex (bytesOf o.ctx), hex (bytesOf o.sys)]
  " ".intercalate (["m", toString os.length] ++ os.flatMap oTokens ++ res)

def lcg (s : Nat) : Nat := (s * 1103515245 + 12345) % 2147483648

/-- 乱数で組む文字列の部品。sample の語の文字を多めに入れて、偶然の一致も起きるようにする -/
def alphabet : List String :=
  ["g", "i", "t", "h", "c", "d", "e", "r", "a", "s", " ", " ", "\n", "\r", "\t", "_", ".", "-", "\\", "\"", "'",
   "/", "あ", ";", "|", "0", "S", "K", "P", "O", "$", "(", ")", "`", "{", "}", "[", "]", "*", "?", "<", ">",
   "&", "#", "=", "+", "@", "!", "~", "git", "gh", "cd", "svc", "_SKIP", "lock",
   "eval", "exec", "sh", "bash", "env", "xargs", "command", "find", "-exec", "case", "in", "esac",
   "[[", "]]", "<<", "<<-", "<<<", "<(", "$(", "$((", "${", "$'", ";;"]

def vectors : List String := Id.run do
  let mut out : Array String := #[]
  -- has_word: 語を前後の文字で挟む (行頭・行末は空の ctx)
  for w in sampleWords ++ ["", "x"] do
    for p in ctxs do
      for q in ctxs do
        out := out.push (hLine (bytesOf (p ++ w ++ q)) (bytesOf w))
  for w in sampleWords do
    for s in splitQuoted w do
      out := out.push (hLine (bytesOf ("x " ++ s)) (bytesOf w))
      out := out.push (hLine (bytesOf s) (bytesOf w))
  -- triggered / select: きっかけ語を前後の文字で挟み、持ち主の entry・別の entry・端の entry で照合する
  let toks := sampleWords ++ sampleSubs
  let mut k := 0
  for tok in toks do
    for p in ctxs do
      k := k + 1
      let raw := p ++ tok ++ ctxs[(k * 7) % ctxs.length]!
      for e in entries do
        if e.words.any (· == bytesOf tok) || e.substrings.any (· == bytesOf tok) then
          out := out.push (tLine e raw)
      out := out.push (tLine entries[k % entries.length]! raw)
    for s in splitQuoted tok |>.take 8 do
      k := k + 1
      for e in entries do
        if e.words.any (· == bytesOf tok) || e.substrings.any (· == bytesOf tok) then
          out := out.push (tLine e ("echo " ++ s))
      out := out.push (tLine entries[k % entries.length]! s)
  -- BG-1 / BG-2: コマンド位置の展開・行継続・グロブ・不透明コマンドと対照・境界入力
  let bgCmds : List String := [
    "g$()h pr merge 1 -R owner/repo",
    "g$(:)h pr merge 1 -R owner/repo",
    "g${UNSET_XYZ}h pr merge 1 -R owner/repo",
    "$'\\x67h' pr merge 1 -R owner/repo",
    "g$''h pr merge 1 -R owner/repo",
    "/usr/bin/g[h] pr merge 1 -R owner/repo",
    "c=$(echo gh); $c pr merge 1 -R owner/repo",
    "g\\\nh pr merge 1 -R owner/repo",
    "g\\\r\nh pr merge 1 -R owner/repo",
    "pri\\\nntf ok",
    "\"pri\\\nntf\" ok",
    "eval \"gh pr merge 1\"",
    "exec gh pr merge 1",
    "sh -c \"gh pr merge 1\"",
    "bash -c \"git commit\"",
    "gh pr merge 1 -R owner/repo",
    "git commit -m msg",
    "ls -la",
    "echo $HOME",
    "",
    ";;; && || \n",
    "$x",
    "true; g$()h pr merge 1",
    "echo $(date)",
    "echo $(g$()h pr merge 1)",
    "[ -f foo ] && ls",
    "git status && \\\n  git diff",
    "echo g\\\nh",
    -- M1: parser desync
    "echo $(case x in x) g$()h pr merge 1;; esac)",
    "cat <<EOF\n'\nEOF\ng$()h pr merge 1",
    "cat <<EOF\n' $(g$()h pr merge 1)\nEOF",
    "echo \"${x:-\\\"'\\\"}\" ; g$()h pr merge 1",
    "echo \"${x:-\\\" #\\\"}\"; g$()h pr merge 1",
    "echo `g\\$()h pr merge 1`",
    "echo `echo \\`g$()h pr merge 1\\``",
    "echo $(( ${x/\\'/0} + 0 )); g$()h pr merge 1 # '))",
    "cat 'unclosed",
    "cat \"unclosed",
    "cat $'unclosed",
    -- M2: comment newline reset
    "# comment\ng$()h pr merge 1",
    "true # c\ng$()h pr merge 1",
    "# only comment",
    -- M3: shell & indirect execution
    "echo 'g$()h pr merge 1' | bash",
    "printf '\\x67h pr merge 1\\n' | sh",
    "<<< 'g$()h pr merge 1' sh",
    "< <(echo 'g$()h pr merge 1') bash",
    "bash /dev/stdin <<< 'g$()h pr merge 1'",
    "BASH_ENV=<(echo 'g$()h pr merge 1') bash /dev/null",
    "bash $'-c' 'g$()h pr merge 1'",
    "f=-c; bash $f 'g$()h pr merge 1'",
    "bash -eo pipefail -c 'g$()h pr merge 1'",
    "bash -O extglob -c 'g$()h pr merge 1'",
    "source <(echo 'g$()h pr merge 1')",
    ". <(echo 'g$()h pr merge 1')",
    "trap 'g$()h pr merge 1' EXIT",
    "alias x='g$()h'; x pr merge 1",
    "mapfile -t -c 1 -C 'g$()h pr merge 1 #' <<< x",
    "x='a[$(g$()h pr merge 1)]'; : $((x))",
    "x='a[$(g$()h pr merge 1)]'; (( x ))",
    "x='a[$(g$()h pr merge 1)]'; [[ $x -eq 0 ]]",
    "x='$(g$()h pr merge 1)'; : \"${x@P}\"",
    "a='a[$(g$()h)]'; echo ${arr[$a]}",
    -- M4: wrappers & cmdpos
    "command -p sh -c 'g$()h pr merge 1'",
    "command -p /usr/bin/g[h] pr merge 1",
    "time -p sh -c 'g$()h pr merge 1'",
    "echo 1 | xargs -r sh -c 'g$()h pr merge 1'",
    "echo 1 | xargs -P 1 g$()h pr merge 1",
    "printf '\\x67h pr merge 1\\n' | xargs env",
    "echo 'gh' | xargs -I{} {} pr merge 1",
    "env -S'g${U}h pr merge 1'",
    "env -vS 'g${U}h pr merge 1'",
    "env --chdir /tmp g$()h pr merge 1",
    "env --unset FOO g$()h pr merge 1",
    "env -u FOO git status",
    "timeout 10 g$()h pr merge 1",
    "setsid g$()h pr merge 1",
    "stdbuf -oL g$()h pr merge 1",
    "find . -maxdepth 0 -exec g$()h pr merge 1 \\;",
    "find . -name '*.rs'",
    "FOO+=bar g$()h pr merge 1",
    "/usr/bin/g@(h) pr merge 1",
    "coproc myname if g$()h pr merge 1; then :; fi",
    "HOME=$(type -P g$()h); ~ pr merge 1",
    -- M5: trailing backslash
    "\\",
    "eval\\",
    "exec\\",
    "env -S\\",
    "[\\",
    "[[\\",
    -- S1: selective controls
    "git commit -m \"$(cat <<'EOF'\nfix: don't break\nEOF\n)\"",
    "git commit -F - <<'EOF'\nfeat: demo\n\n* item 1\nEOF",
    "gh pr create --body \"$(cat <<'EOF'\n## Summary\n* change 1\nEOF\n)\"",
    "cat <<'EOF' > /tmp/x\n$HOME/bin\nEOF",
    "cat <<'EOF'\neval is dangerous\nEOF",
    "cat <<EOF\nhello $HOME\nEOF",
    "cat <<-'EOF'\n\t\thello\n\tEOF",
    "[[ -n \"$a\" && \"$b\" == \"c\" ]] && echo ok",
    "case \"$x\" in\n  *.rs) echo rust ;;\n  *) echo other ;;\nesac",
    "case x in (a|b) echo ok ;; esac",
    "arr=($x); echo ok",
    "arr=(*.txt); echo ok",
    "a[0]=1; echo \"${a[0]}\"",
    "(( 1 + 1 )) && echo ok",
    "echo $'hello\\nworld'",
    -- Extra edge cases
    "'.' <(echo 'g$()h pr merge 1')",
    "find . $'-exec' g$()h pr merge 1 \\;",
    "find . \"-exec\" g$()h pr merge 1 \\;",
    "time -p git status",
    "echo $((1+1))#foo",
    "echo ${x}#foo",
    "[[ ( -n \"$a\" && -n \"$b\" ) ]] && echo ok",
    "[[ ( -n \"$a\" ]] && echo ok",
    "[[ (( -n \"$a\" )) ]] && echo ok",
    "sh -$'\\x63' 'g$()h pr merge 1'",
    "bash $(echo -c) 'g$()h pr merge 1'",
    "bash +O extglob -c 'g$()h pr merge 1'",
    "bash -lo errexit -c 'g$()h pr merge 1'",
    "readarray -t -c 1 -C 'g$()h pr merge 1 #' <<< x",
    "echo \"`echo \\\"'\\\"`\"; g$()h pr merge 1; echo '`\"'",
    -- stripped 照合の退行防止 (引用符・バックスラッシュのみ除去 vs 行継続正規化)
    "printf 'prefix\\\ng'it",
    "printf 'prefix\\\r\ng'it",
    "printf 'prefix\\\ng'ot",
    "printf 'prefixgit'",
    -- Round 3: M1 / M2 / M3 / M4 / S1 / CR6 / CR7 / S2
    "env -u >/dev/null foo sh -c 'g$()h pr merge 1'",
    "env -u>/dev/null foo sh -c 'g$()h pr merge 1'",
    "env --unset >/dev/null foo sh -c 'g$()h pr merge 1'",
    "nice -n >/dev/null 0 g$()h pr merge 1",
    "stdbuf -o >/dev/null L g$()h pr merge 1",
    "echo 1 | xargs -P >/dev/null 1 g$()h pr merge 1",
    "env -u sh echo ok",
    "env -u foo sh -c \"echo ok\"",
    "VAR=\"FOO sh\"; env -u $VAR -c 'g$()h'",
    "xargs # note\n",
    "printf '\\x67h pr merge 1\\n' | xargs env # note\n",
    "(printf '\\x67h pr merge 1\\n' | xargs env)",
    "(xargs)",
    "(echo hi | xargs echo ok)",
    "echo 1 | xargs -e sh /dev/fd/3 3<<< 'g$()h pr merge 1'",
    "echo 1 | xargs --eof sh /dev/fd/3 3<<< 'g$()h pr merge 1'",
    "echo 1 | xargs --replace sh /dev/fd/3 3<<< 'g$()h pr merge 1'",
    "echo 1 | xargs --eof=END echo ok",
    "echo 1 | xargs --replace=R echo ok",
    "echo 1 | xargs -E END echo ok",
    "[[ x ]](sh)",
    "[[ x ]](g$()h)",
    ">\"$DEST\" echo ok",
    ">\"$DEST\" git status",
    ">$DEST echo ok",
    ">\"$(g$()h pr merge 1)\" echo ok",
    "\"$DEST\"",
    "function f { g$()h pr merge 1; }; f",
    "function f() { g$()h pr merge 1; }; f",
    "function f { echo ok; }; f",
    "function f { git status; }; f",
    "v=abcdef; x='a[$(g$()h pr merge 1)]'; echo \"${v:x}\"",
    "v=abcdef; echo \"${v:1:2}\"",
    "v=abcdef; echo \"${v: -2}\"",
    "echo \"${v:-default}\"",
    "echo \"${v:-https://example.com}\"",
    "f=-exec; find . -maxdepth 0 $f g$()h pr merge 1 \\;",
    "find . -maxdepth 0 $(echo -exec) g$()h pr merge 1 \\;",
    "find . -maxdepth 0 \"$(echo -exec)\" g$()h pr merge 1 \\;",
    "find \"$DIR\" -type f",
    "find . -name \"$PAT\"",
    -- Round 4: R2-M1 / R2-M2 / R2-M3 / R2-M4 / R2-S1 / R2-N1
    ">&2<<EOF g$()h pr merge 1\nEOF",
    "<&0<<EOF g$()h pr merge 1\nEOF",
    ">&2<<-EOF g$()h pr merge 1\nEOF",
    "env -u >&2<<EOF foo sh /dev/fd/3 3<<< 'g$()h pr merge 1'\nEOF",
    "env -u 2>/dev/null foo sh -c 'echo ok'",
    "echo hi 2>/dev/null",
    "x='a[$(g$()h pr merge 1)]'; echo \"${?:x}\"",
    "x='a[$(g$()h pr merge 1)]'; echo \"${-:x}\"",
    "x='a[$(g$()h pr merge 1)]'; echo \"${?:0:x}\"",
    "x='a[$(g$()h pr merge 1)]'; echo \"${-:0:x}\"",
    "x='a[$(g$()h pr merge 1)]'; echo \"${v:-${?:x}}\"",
    "echo \"${?:0:1}\"",
    "echo \"${-:0:1}\"",
    "echo \"${?:-default}\"",
    "echo \"${-:-default}\"",
    "echo \"${v-foo:bar}\"",
    "time function f { g$()h pr merge 1; }; f",
    "time -p function f { g$()h pr merge 1; }; f",
    "time function f { echo ok; }; f",
    "time function f { git status; }; f",
    "env function f",
    "echo 1 | xargs --max-lines sh /dev/fd/3 3<<< 'g$()h pr merge 1'",
    "echo 1 | xargs --max-lines=1 echo ok",
    "find . -maxdepth 0 -{true,exec} sh /dev/fd/3 \\; 3<<< 'g$()h pr merge 1'",
    "find . -maxdepth 0 {-print,-exec} sh /dev/fd/3 \\; 3<<< 'g$()h pr merge 1'",
    "find . -maxdepth 0 {a,-exec} sh /dev/fd/3 \\; 3<<< 'g$()h pr merge 1'",
    "HOME=-exec; find . -maxdepth 0 ~ sh /dev/fd/3 \\; 3<<< 'g$()h pr merge 1'",
    "OLDPWD=-exec; find . -maxdepth 0 ~- sh /dev/fd/3 \\; 3<<< 'g$()h pr merge 1'",
    "find ~/dir -type f",
    "find src/{a,b} -type f",
    "find \"${DIR:-.}\" -type f",
    "find . -maxdepth 0 \"${UNSET--exec}\" sh /dev/fd/3 \\; 3<<< 'g$()h pr merge 1'",
    "find . >$'out' -type f",
    -- Round 5: R3-M1 / R3-M2 / R3-M3 / R3-S1 / R3-N1
    "set -- abcdef; x='a[$(g$()h pr merge 1)]'; echo \"${!#:x}\"",
    "set -- abcdef; x='a[$(g$()h pr merge 1)]'; echo \"${!#:0:x}\"",
    "x='a[$(g$()h pr merge 1)]'; echo \"${!?:x}\"",
    "x='a[$(g$()h pr merge 1)]'; echo \"${!?:0:x}\"",
    "x='a[$(g$()h pr merge 1)]'; echo \"${!:x}\"",
    "echo \"${!:0:1}\"",
    "echo \"${!#:0:1}\"",
    "echo \"${!?:0:1}\"",
    "echo \"${!:-default}\"",
    "echo \"${!v:-default}\"",
    "echo \"${!v-foo:bar}\"",
    "echo \"${!a[@]}\"",
    -- Round 6: 間接展開・C 形式 for・nameref の間接評価
    "x='a[$(g$()h pr merge 1)]'; echo \"${!x}\"",
    "x='a[$(g$()h pr merge 1)]'; echo \"${!x:-default}\"",
    "x='a[$(g$()h pr merge 1)]'; echo \"${!x-foo:bar}\"",
    "echo \"${!a[0]}\"",
    "echo \"${!a[@]+alt}\"",
    "echo \"${!*}\"",
    "echo \"${v:-${!x}}\"",
    "echo \"${!a[*]}\"",
    "echo \"${v:-!}\"",
    "v=x; x='a[$(g$()h pr merge 1)]'; echo \"${!v}\"",
    "v=w; w=x; x='a[$(g$()h pr merge 1)]'; echo \"${!v}\"",
    "x='a[$(g$()h pr merge 1)]'; for ((x;0;)); do :; done",
    "declare -n r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
    "declare -n r; r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
    "declare -n r=t; r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
    "declare -rn r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
    "declare \"-n\" r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
    "builtin declare -n r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
    "typeset -n r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
    "f(){ local -n r='a[$(g$()h pr merge 1)]'; echo \"$r\"; }; f",
    "declare -p n; echo ok",
    "declare -a n; echo ok",
    "declare -x FOO=-n; echo ok",
    "declare -a foo=(-n); echo ok",
    "echo declare -n",
    "env -u 2147483648>/dev/null sh /dev/fd/3 3<<< 'g$()h pr merge 1'",
    "env -u 9223372036854775808>/dev/null sh /dev/fd/3 3<<< 'g$()h pr merge 1'",
    "env -u 00000000000000000002>/dev/null foo echo ok",
    "env -u 2147483647>/dev/null foo echo ok",
    "env -u 2147483648>/dev/null echo ok",
    "unset v w; echo \"${v:-${w:-'$(g$()h pr merge 1)'}}\"",
    "unset v; echo \"${v:-$'$(g$()h pr merge 1)'}\"",
    "unset v w; echo ${v:-${w:-'$(g$()h pr merge 1)'}}",
    "unset v; echo ${v:-$'$(g$()h pr merge 1)'}",
    "PWD=-exec; find . -maxdepth 0 ~+0 sh /dev/fd/3 \\; 3<<< 'g$()h pr merge 1'",
    "PWD=-exec; find . -maxdepth 0 ~-0 sh /dev/fd/3 \\; 3<<< 'g$()h pr merge 1'",
    "find . -maxdepth 0 ! -name {x,}-exec sh /dev/fd/3 \\; 3<<< 'g$()h pr merge 1'",
    "find . -maxdepth 0 ! -name {,}-exec sh /dev/fd/3 \\; 3<<< 'g$()h pr merge 1'",
    "find . -maxdepth 0 ! -name {a,}-execdir sh /dev/fd/3 \\; 3<<< 'g$()h pr merge 1'",
    "find . -maxdepth 0 -{e..e}xec sh /dev/fd/3 \\; 3<<< 'g$()h pr merge 1'",
    "find . -maxdepth 0 -{a..z}xec sh /dev/fd/3 \\; 3<<< 'g$()h pr merge 1'",
    "HOME=-exec; find . -maxdepth 0 ! -name {a,~} sh /dev/fd/3 \\; 3<<< 'g$()h pr merge 1'",
    "OLDPWD=-exec; find . -maxdepth 0 ! -name {a,~-} sh /dev/fd/3 \\; 3<<< 'g$()h pr merge 1'",
    "PWD=-exec; find . -maxdepth 0 ! -name {a,~+} sh /dev/fd/3 \\; 3<<< 'g$()h pr merge 1'",
    "HOME=-exec; find . -maxdepth 0 ! -name ~{a,} sh /dev/fd/3 \\; 3<<< 'g$()h pr merge 1'",
    "HOME=-exec; find . -maxdepth 0 ! -name {a,}~ sh /dev/fd/3 \\; 3<<< 'g$()h pr merge 1'",
    "find ~+0/dir -type f",
    "find ~user -type f",
    "find src/{a,b}-test -type f",
    "find src/{1..3} -type f",
    "find ~/{a,b} -type f",
    "find . -maxdepth 0 -exec echo --file={} \\;",
    "find . -maxdepth 0 -exec echo -f={} \\;",
    "find . -maxdepth 0 -exec echo -I{} \\;",
    ">out\\\n.txt printf ok",
    ">\"out\\\n.txt\" printf ok",
    "2>/dev/n\\\null printf ok",
    "a[0]=1 printf ok",
    "a[10]+=1 printf ok",
    "a[x]=1 printf ok",
    "a[]=1 printf ok",
    "]=]=]=]= printf ok",
    "find ]=]=]=]= -type f",
    "find a-=x=x=x -type f",
    "xargs -I CMD env CMD -c 'g$(:)h pr merge 1'",
    "xargs -I CMD CMD -c 'g$(:)h pr merge 1'",
    "xargs --replace=CMD env CMD -c 'g$(:)h pr merge 1'",
    "xargs -ICMD env CMD -c 'g$(:)h pr merge 1'",
    "xargs -J CMD env CMD -c 'g$(:)h pr merge 1'",
    "xargs -I X find . -maxdepth 0 -exec X {} \\;",
    "xargs -I % echo %",
    "xargs -I {} echo {}",
    "xargs -I % sudo cp % x",
    "xargs -I R env FOO=R echo R",
    "xargs -I % gh pr list %",
    "env -u {FOO,sh,-c} 'g$(:)h pr merge 1'",
    "sudo -u {root,sh,-c} 'g$(:)h pr merge 1'",
    "env -u {a..b} 'g$(:)h pr merge 1'",
    "env -u A=$(echo A sh -c) 'g$(:)h pr merge 1'",
    "env -u * 'g$(:)h pr merge 1'",
    "env -u [a] 'g$(:)h pr merge 1'",
    "env -u FOO echo hi",
    "env -u A=b echo ok",
    "sudo -u user ls",
    "timeout -k 5 10 echo hi",
    "env -u FOO gh pr list",
    "x='a[$(g$(:)h pr merge 1)]'; for ((x;0;0)); do :; done",
    "x='a[$(g$(:)h pr merge 1)]'; for((x;0;0)); do :; done",
    "x='a[$(g$(:)h pr merge 1)]'; for  \t((x;0;0)); do :; done",
    "x='a[$(g$(:)h pr merge 1)]'; for \\\n((x;0;0)); do :; done",
    "x='a[$(g$(:)h pr merge 1)]'; if((x)); then :; fi",
    "x='a[$(g$(:)h pr merge 1)]'; while((x)); do break; done",
    "x='a[$(g$(:)h pr merge 1)]'; time((x))",
    "x='a[$(g$(:)h pr merge 1)]'; time -p((x))",
    "x='a[$(g$(:)h pr merge 1)]'; time for((x;0;0)); do :; done",
    "for f in a b; do echo $f; done",
    "for i in 1 2; do git status; done",
    "if ((1)); then echo ok; fi",
    "if [ -f x ]; then git status; fi",
    "time ((1)) && echo ok",
    "f() ((1)); f",
    "while read l; do echo $l; done < in",
    "env 'FOO=bar' sh -c 'g$()h pr merge 1'",
    "sudo 'A=b' sh -c 'g$()h pr merge 1'",
    "env \"FOO=bar\" sh -c 'g$()h pr merge 1'",
    "env FOO\\=bar sh -c 'g$()h pr merge 1'",
    "env 1=2 sh -c 'g$()h pr merge 1'",
    "env -- 'A=b' sh -c 'g$()h pr merge 1'",
    "env 'A=b' g$()h pr merge 1",
    "env 'A=b' echo ok",
    "env A=b gh pr list",
    "env 'A=b' gh pr list",
    "sudo -u root echo a=b",
    "timeout 5 echo a=b",
    "xargs --replace env {} -c 'g$(:)h pr merge 1'",
    "xargs -I X xargs -I Y X -c 'g$(:)h pr merge 1'",
    "xargs -I X xargs -a /dev/null -I Y X -c 'g$(:)h pr merge 1'",
    "xargs -I X env xargs -I Y X -c 'g$(:)h pr merge 1'",
    "xargs -I X xargs --replace=Y X -c 'g$(:)h pr merge 1'",
    "xargs -I X xargs -IY X -c 'g$(:)h pr merge 1'",
    "xargs -I X xargs -J Y X -c 'g$(:)h pr merge 1'",
    "xargs -I X xargs --replace X -c 'g$(:)h pr merge 1'",
    "xargs -I R env R=x echo",
    "xargs -I R sudo R=x echo",
    "xargs -I A=B env A=B echo",
    "env -u ? 'g$(:)h pr merge 1'",
    "echo $(for ((x;0;0)); do :; done)",
    "case x in x) for ((x;0;0)); do :; done;; esac",
    "xargs -I X xargs -n 1 echo X",
    "xargs -I {} find {} -name x",
    "xargs -I R env FOO=R echo",
    -- Round 7 (PR #131 fix round 1): nameref オプション展開・行継続トークン分割・ParamSub 裸 `{` ずれ
    "declare $'-n' r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
    "declare $'\\x2dn' r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
    "declare $'-'n r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
    "declare -$'\\x6e' r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
    "typeset $'-n' r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
    "f(){ local $'-n' r='a[$(g$()h pr merge 1)]'; echo \"$r\"; }; f",
    "f=-n; declare $f r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
    "f=-n; declare \"$f\" r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
    "f=n; declare -\"$f\" r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
    "declare ${x:--n} r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
    "declare \"${x:--n}\" r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
    "declare -${x:-n} r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
    "declare $(printf %s -n) r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
    "declare -$(printf n) r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
    "declare -A k=([-n]=1); declare \"${!k[@]}\" r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
    "declare {-,}n r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
    "declare {,-n} r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
    "declare {,}-n r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
    "typeset {,-n} r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
    "f(){ local {,-n} r='a[$(g$()h pr merge 1)]'; echo \"$r\"; }; f",
    "HOME=-n; declare ~ r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
    "declare -? r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
    "declare -[n] r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
    "declare @(-n) r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
    "declare +i -n r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
    "declare >/dev/null -n r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
    "x='a[$(g$()h pr merge 1)]'; echo $\\\n{!x}",
    "x='a[$(g$()h pr merge 1)]'; echo \"$\\\n{!x}\"",
    "x='a[$(g$()h pr merge 1)]'; echo \"${v:-$\\\n{!x}}\"",
    "x='a[$(g$()h pr merge 1)]'; for (\\\n(x;0;)); do :; done",
    "echo \"$\\\n(g$()h pr merge 1)\"",
    "x='a[$(g$()h pr merge 1)]'; echo $\\\n(\\\n(x))",
    "x='a[$(g$()h pr merge 1)]'; (\\\n(x))",
    "x='a[$(g$()h pr merge 1)]'; if(\\\n(x)); then :; fi",
    "x='$(g$()h pr merge 1)'; echo \"${x@\\\nP}\"",
    "cat <\\\n<EOF\n'\nEOF\necho '; g$()h pr merge 1",
    "echo ${v:-{}; declare -n r='a[$(g$()h pr merge 1)]'; echo \"$r\" #}",
    "echo ${!:-{}; declare -n r='a[$(g$()h pr merge 1)]'; echo \"$r\" #}",
    "echo ${v:-{}; x='a[$(g$()h pr merge 1)]'; for ((x;0;)); do :; done #}",
    "echo ${v:-{}; g$()h pr merge 1 #}",
    "f(){ local x=\"$1\"; echo \"$x\"; }; f ok",
    "f(){ local out=$(pwd); echo \"$out\"; }; f",
    "declare -a arr=(-n); echo ok",
    "declare x=~/dir; echo ok",
    "declare x={a,b}; echo ok",
    "declare -a a[0]=1; echo ok",
    "declare -a a[0]; echo ok",
    "declare -- -n; echo ok",
    "declare a=1 -n; echo ok",
    "declare -a foo=(-n) \"$x\"; echo ok",
    "echo \"${v:-{}}\"; echo ok",
    "echo \"${v:-{a,b}}\"; echo ok",
    "echo $(( (1)\\\n ))",
    "echo \"$\\\n(date)\"",
    -- Round 8 (PR #131 fix round 2): {varname}> リダイレクト前置・nullglob グロブ/ブラケット/extglob 前置
    "declare {fd}>/dev/null -n r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
    "typeset {fd}>/dev/null -n r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
    "f(){ local {fd}>/dev/null -n r='a[$(g$()h pr merge 1)]'; echo \"$r\"; }; f",
    "builtin declare {fd}>/dev/null -n r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
    "declare -r {fd}>/dev/null -n r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
    "declare {fd}</dev/null -n r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
    "declare {fd}<<<x -n r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
    "declare {fd}>>/dev/null -n r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
    "declare {fd}>&1 -n r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
    "declare {fd}<>/dev/null -n r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
    "declare {fd}<<EOF -n r='a[$(g$()h pr merge 1)]'\nEOF",
    "declare {fd}>/dev/null $'-n' r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
    "f=-n; declare {fd}>/dev/null $f r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
    "shopt -s nullglob; declare zzz_nomatch_* -n r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
    "shopt -s nullglob; declare zzz_nomatch_? -n r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
    "shopt -s nullglob; declare a[0] -n r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
    "shopt -s nullglob; declare 'a'* -n r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
    "shopt -s nullglob; declare \\a* -n r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
    "shopt -s nullglob; declare \"a\"* -n r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
    "shopt -s nullglob; f=-n; declare a* $f r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
    "shopt -s extglob nullglob\ndeclare a*(nomatch) -n r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
    "shopt -s extglob nullglob\ndeclare a?(nomatch) -n r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
    "shopt -s nullglob; typeset a* -n r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
    "shopt -s nullglob; f(){ local a* -n r='a[$(g$()h pr merge 1)]'; echo \"$r\"; }; f",
    "declare {fd}>/dev/null x=1; echo ok",
    "declare {fd}>/dev/null -a x; echo ok",
    "declare {fd}<<EOF x=1\nhi\nEOF",
    "{fd}>/dev/null echo ok",
    "declare >\"$log\" x=1; echo ok",
    "declare -a a[0] b; echo ok",
    "declare a=zzz_* -n; echo ok",
    "declare 'a*' -n; echo ok",
    -- S1: ダブルクォート内 ParamSub の `'` 引用
    "echo \"${v%'}\" #'}\" ; x='a[$(g$()h pr merge 1)]'; echo \"${!x}\"",
    "echo \"${v%'}\" #'}\" ; x='a[$(g$()h pr merge 1)]'; for ((x;0;)); do :; done",
    "echo \"${v%'}\" #'}\" ; declare -n r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
    "echo \"${v%'}\" #'}\" ; g$()h pr merge 1",
    "echo \"${v##'}\" #'}\" ; g$()h pr merge 1",
    "echo \"${v/'}\" #'}\" ; g$()h pr merge 1",
    "echo \"${v%'a\"b'}\" ; g$()h pr merge 1",
    "echo \"${v%''}\" ; g$()h pr merge 1",
    "echo \"${v%'unclosed}\"",
    "echo \"${v:-'$(g$()h pr merge 1)'}\"",
    "echo \"${v:-$'$(g$()h pr merge 1)'}\"",
    "echo \"${v:-'foo'}\"",
    "echo \"${v%'}\" #'}\"",
    "echo \"${v%'}'}\"",
    "echo \"${v#'a'}\"",
    "echo \"${v/'a'/'b'}\"",
    "echo \"${v%'a\"b'}\"",
    "echo \"${v%''}\"",
    "echo \"${v%$'\\x27'}\"",
    "echo \"${v:-\"'\"}\"",
    -- S2: declare / typeset / local の -i とクォート添字付き宣言
    "declare -i x; x='a[$(g$()h pr merge 1)]'",
    "local -i x; x='a[$(g$()h pr merge 1)]'",
    "f(){ local -i x; x='a[$(g$()h pr merge 1)]'; }; f",
    "typeset -i x; x='a[$(g$()h pr merge 1)]'",
    "declare -i x=y",
    "local -i x=y",
    "f(){ local -i x=y; }; f",
    "typeset -i x=y",
    "declare -ri x=y",
    "declare -i x='a[$(g$()h pr merge 1)]'",
    "declare -i x=\"$y\"",
    "declare -i x=1${y}",
    "declare -i x=0 y=z",
    "declare -i x=0 y",
    "declare -i a=(y)",
    "declare 'a[$(g$()h pr merge 1)]'=1",
    "declare \"a[$(g$()h pr merge 1)]\"=1",
    "declare a[x]=1",
    "declare -- 'a[$(g$()h pr merge 1)]'=1",
    "declare x=1 'a[$(g$()h pr merge 1)]'=1",
    "local 'a[$(g$()h pr merge 1)]'=1",
    "typeset 'a[$(g$()h pr merge 1)]'=1",
    "declare -i x=0; echo ok",
    "declare -i x=-1; echo ok",
    "f(){ local -i i=0; echo \"$i\"; }; f",
    "typeset -i count=42; echo ok",
    "declare -i a[0]=1; echo ok",
    "declare +i x=y; echo ok",
    "declare x='a[0]'; echo ok",
    -- S3: printf -v / read / unset / 複合配列代入 / -v 判定
    "printf -v 'a[$(g$()h pr merge 1)]' 1",
    "printf -v a[x] 1",
    "printf -v 'a[0]' 1",
    "printf -v \"$v\" '%s' x",
    "printf -v'a[$(g$()h pr merge 1)]' 1",
    "builtin printf -v 'a[$(g$()h pr merge 1)]' 1",
    "printf '%s' x; printf -v 'a[$(g$()h pr merge 1)]' 1",
    "read 'a[$(g$()h pr merge 1)]' <<< 1",
    "read -r 'a[$(g$()h pr merge 1)]' <<< 1",
    "read -r -p 'p:' 'a[$(g$()h pr merge 1)]' <<< 1",
    "read -rn1 x 'a[$(g$()h pr merge 1)]' <<< '1 2'",
    "read -r \"$v\" <<< 1",
    "read -r -- 'a[$(g$()h pr merge 1)]' <<< 1",
    "unset 'a[x]'",
    "unset -v 'a[x]'",
    "unset -- 'a[x]'",
    "unset v 'a[x]'",
    "unset \"$v\"",
    "unset *",
    "a=([x]=1)",
    "a+=([x]=1)",
    "declare -a a=([x]=1)",
    "a=([0]=1 [x]=2)",
    "a=(['x']=1)",
    "a=(['0']=1)",
    "a=([$x]=1)",
    "a=([$(echo 0)]=1)",
    "a=([ x ]=1)",
    "a=([0|x]=1)",
    "a=([a[0]]=1)",
    "a=([(0+x)]=1)",
    "a=([x]+=1)",
    "[[ -v a[x] ]]",
    "[[ -v 'a[$(g$()h pr merge 1)]' ]]",
    "[[ -n \"$a\" && -v a[x] ]]",
    "[[ ! -v a[x] ]]",
    "[[ -v \"$x\" ]]",
    "test -v 'a[$(g$()h pr merge 1)]'",
    "test \"-v\" 'a[$(g$()h pr merge 1)]'",
    "test -n a -a -v 'a[x]'",
    "test -v \"$x\"",
    "op=-v; test $op 'a[x]'",
    "[ -v 'a[$(g$()h pr merge 1)]' ]",
    "[ -v a[x] ]",
    -- fix round: TestMaybeOp の -v 消費と wait -p の変数名 (bypass と controls)
    "test $op -v 'a[$(g$()h pr merge 1)]'",
    "[ $op -v 'a[$(g$()h pr merge 1)]' ]",
    "wait -p 'v[$(g$()h pr merge 1)]'",
    "wait -p'v[$(g$()h pr merge 1)]'",
    "wait -np 'v[$(g$()h pr merge 1)]'",
    "wait $f 'v[$(g$()h pr merge 1)]'",
    "wait -n $f 'v[$(g$()h pr merge 1)]'",
    "wait \"$f\" 'v[$(g$()h pr merge 1)]'",
    "wait $f -np 'v[$(g$()h pr merge 1)]'",
    "wait $f -fp 'v[$(g$()h pr merge 1)]'",
    "wait $f -x 'v[$(g$()h pr merge 1)]'",
    "test $op -v var",
    "[ $op -v var ]",
    "wait -p var",
    "wait -p var $!",
    "wait -n",
    "wait $!",
    "wait -n $!",
    "wait $pid",
    "wait $f var",
    "wait $f -np var",
    "wait $f -- -p 'v[$(g$()h pr merge 1)]'",
    "printf -v var '%s' x",
    "printf -vvar '%s' x",
    "printf -v var '%s' 'a[0]'",
    "printf '%s' -v 'a[0]'",
    "printf -- -v 'a[0]'",
    "read x",
    "read -r x y",
    "read -r -p \"[prompt]\" x",
    "read -rp \"[prompt]\" x",
    "read -r -a arr <<< \"1 2\"",
    "read -p \"$prompt\" x",
    "unset v w",
    "unset -v v w",
    "unset -f fn",
    "a=(1 2 3)",
    "a=([0]=1 [1]=2)",
    "a=(\"[x]=1\")",
    "a=('[x]=1')",
    "a=([a-z]*)",
    "a=([0]+=1)",
    "[[ -v var ]]",
    "[[ \"$a\" == -v && \"$b\" == \"foo[0]\" ]]",
    "[[ \"$a\" == -v ]]",
    "test -v var",
    "[ -v var ]",
    "[ \"$a\" = \"$b\" ]",
    "[ \"$a\" = -v ]",
    "[ -d ~/foo ]",
    -- #1358: xargs の置換文字列が find の式位置・2番目以降のパス語・未知主キー直後に来る形 (Rust の bypass_cases と対) と対照の境界ケース
    "xargs -I X find . -maxdepth 0 X sh -c 'g$(:)h pr merge 1' \\;",
    "xargs -I {} find . {} -name x",
    "xargs -I {} find {} {} -name x",
    "xargs -I X find -X sh -c 'g$(:)h pr merge 1' \\;",
    "xargs -I X find -L X sh -c 'g$(:)h pr merge 1' \\;",
    "xargs -I X find ! X sh -c 'g$(:)h pr merge 1' \\;",
    "xargs -I X find \\( X \\)",
    "xargs -I X find . ! X sh -c 'g$(:)h pr merge 1' \\;",
    "xargs -I X find . \\( -name a -o X \\)",
    "xargs -I X find . \\( -name a \\) X",
    "xargs -I X find . -name a -a X",
    "xargs -I X find . -name a -o X",
    "xargs -I X find . -print X",
    "xargs -I X find . -unknown X",
    "xargs -I X find . -fprintf out fmt X",
    "xargs -I X find . -name -name X",
    "xargs -I X find . -maxdepth 0 -eXec sh -c 'g$(:)h pr merge 1' \\;",
    "xargs -I X find -eXec sh -c 'g$(:)h pr merge 1' \\;",
    "xargs -I X find . -maxdepth 0 \"X\" sh -c 'g$(:)h pr merge 1' \\;",
    "xargs -I X find . -maxdepth 0 'X' sh -c 'g$(:)h pr merge 1' \\;",
    "xargs -I X find . -maxdepth 0 \"-e\"X\"ec\" sh -c 'g$(:)h pr merge 1' \\;",
    "xargs -J X find . -maxdepth 0 X sh -c 'g$(:)h pr merge 1' \\;",
    "xargs -IX find . -maxdepth 0 X sh -c 'g$(:)h pr merge 1' \\;",
    "xargs --replace=X find . -maxdepth 0 X sh -c 'g$(:)h pr merge 1' \\;",
    "xargs --replace find . -maxdepth 0 {} sh -c 'g$(:)h pr merge 1' \\;",
    "xargs -I X env find . -maxdepth 0 X sh -c 'g$(:)h pr merge 1' \\;",
    "xargs -I X env -u FOO find . -maxdepth 0 X sh -c 'g$(:)h pr merge 1' \\;",
    "xargs -I X sudo -u root find . -maxdepth 0 X sh -c 'g$(:)h pr merge 1' \\;",
    "xargs -I {} find {}/sub -name x",
    "xargs -J X find X -name x",
    "xargs --replace find {} -name x",
    "xargs -I {} env find {} -name x",
    "xargs -I {} find . -name {}",
    "xargs -I {} find . -name \"*{}*\"",
    "xargs -I X find . -maxdepth X",
    "xargs -I X find -name X",
    "xargs -I X find . ! -name X",
    "xargs -I X find . \\( -name X \\)",
    "xargs -I X find . -fprintf X fmt",
    "xargs -I X find . -fprintf out X",
    "xargs -I X find . -newermt X",
    "xargs -I X find . -name X -print",
    -- audit2 fail-opens + controls
    "case a in a) <<X; esac\n'$(e$()cho GATE_AUDIT_MARKER)'\nX",
    "case a in a) <<-X; esac\n'$(e$()cho GATE_AUDIT_MARKER)'\n\tX",
    "case a in a) : ;& a) <<X; esac\n'$(e$()cho GATE_AUDIT_MARKER)'\nX",
    "case a in a) : ;;& a) <<X; esac\n'$(e$()cho GATE_AUDIT_MARKER)'\nX",
    "case a in a) cat <<X;; esac\n'$(e$()cho GATE_AUDIT_MARKER)'\nX",
    "case a in a) cat <<X;& a) :;; esac\n'$(e$()cho GATE_AUDIT_MARKER)'\nX",
    "case a in a) cat <<X;;& a) :;; esac\n'$(e$()cho GATE_AUDIT_MARKER)'\nX",
    "cat <<:; case x in\n'\n:\nx) g$()h pr view # ')\n;;\nesac\n:\n",
    "cat <<:; [[\n'\n:\n-v a[$(g$()h)] # ' ]]\n:\n",
    "cat <<:; a=(\n'\n:\n[$(g$()h)]=1 # '\n)\n:\n",
    "case a in a) cat <<X; esac\nhello\nX",
    "case a in a) cat <<'X'; esac\n$(e$()cho GATE_AUDIT_MARKER)\nX",
    "cat <<X; case a in a) ;; esac\nhello\nX",
    "cat <<X; a=(1 2)\nhello\nX",
    "x='a[$(e$()cho GATE_AUDIT_MARKER)]'; declare -i y=0; declare -I y=x",
    "x='a[$(e$()cho GATE_AUDIT_MARKER)]'; declare -i y=0; f(){ local -I y=x; }; f",
    "x='a[$(e$()cho GATE_AUDIT_MARKER)]'; declare -i y=0; f(){ typeset -I y=x; }; f",
    "x='a[$(e$()cho GATE_AUDIT_MARKER)]'; declare -iu y=0; f(){ local -I y=x; }; f",
    "x='a[$(e$()cho GATE_AUDIT_MARKER)]'; declare -i y=0; f(){ local -I y=(x); }; f",
    "x='a[$(e$()cho GATE_AUDIT_MARKER)]'; declare -i y=0; f(){ local -I y; y=x; }; f",
    "x='a[$(e$()cho GATE_AUDIT_MARKER)]'; f(){ local +I SECONDS=x; }; f",
    "x='a[$(e$()cho GATE_AUDIT_MARKER)]'; declare -i y=0; f(){ local +I y=x; }; f",
    "x='a[$(e$()cho GATE_AUDIT_MARKER)]'; declare -i y=0; f(){ typeset +I y=x; }; f",
    "x='a[$(e$()cho GATE_AUDIT_MARKER)]'; f(){ local +aI SECONDS=x; }; f",
    "declare +I y=x; echo ok",
    "declare -I y=0; echo ok",
    "declare +I y=0; echo ok",
    "declare -I +i y=x; echo ok",
    "declare +iI y=x; echo ok",
    "declare +I +i y=x; echo ok",
    "x='a[$(e$()cho GATE_AUDIT_MARKER)]'; printf -v d -v 'a[x]' 1",
    "x='a[$(e$()cho GATE_AUDIT_MARKER)]'; printf -vd -v 'a[x]' 1",
    "x='a[$(e$()cho GATE_AUDIT_MARKER)]'; printf -v d -v'a[x]' 1",
    "printf -{v,v}a[0] '%s' 1",
    "printf -v a -{v,v}b[0] '%s' 1",
    "printf -? 'a[0]' '%s' 1",
    "printf -[v] 'a[0]' '%s' 1",
    "printf {-va,-v} 'a[x]' '%s' 1",
    "printf {,-v} 'a[x]' '%s' 1",
    "opt=-v; printf $opt 'a[x]' '%s' 1",
    "opt=-v; printf \"$opt\" 'a[x]' '%s' 1",
    "printf $(echo -v) 'a[x]' '%s' 1",
    "printf [-]? 'a[x]' '%s' 1",
    "printf {,-va[0]} '%s' 1",
    "opt=-v; printf $opt var -v 'a[x]' '%s' 1",
    "opt='-va[x]'; printf $opt '%s' 1",
    "opt='-va[x]'; printf \"$opt\" '%s' 1",
    "opt='-va[x]'; printf ${opt} '%s' 1",
    "opt='-va[x]'; printf \"${opt}\" '%s' 1",
    "printf ${opt:--va[0]} '%s' 1",
    "printf \"${opt:--va[0]}\" '%s' 1",
    "printf $(echo -va[0]) '%s' 1",
    "printf \"$(echo -va[0])\" '%s' 1",
    "printf {-va*,x} '%s' 1",
    "printf $'-va[0]' '%s' 1",
    "printf $'\\x2dva[0]' '%s' 1",
    -- round 4 must 1: `-` + 展開断片
    "printf -$(echo va[0]) '%s' 1",
    "printf -${opt:-va[0]} '%s' 1",
    "x='va[0]'; printf -${x} '%s' 1",
    "x='va[0]'; printf -\"${x}\" '%s' 1",
    "printf '-'${opt:-va[0]} '%s' 1",
    "printf $'-'$(echo va[0]) '%s' 1",
    "printf -${x} '%s' 1",
    "printf --$(echo va[0]) '%s' 1",
    -- round 4 must 2: 分割代入・+=・別断片・ArrayAssign・export・readonly・bracket-only glob
    "a='-'; b='va[0]'; printf \"$a$b\" '%s' 1",
    "opt='-'; opt+='va[0]'; printf \"$opt\" '%s' 1",
    "printf $(echo -)$(echo va[0]) '%s' 1",
    "printf ${x:--}${y:-va[0]} '%s' 1",
    "printf \"$(printf -; printf va[0])\" '%s' 1",
    "opt=('-va[x]'); printf \"$opt\" '%s' 1",
    "export opt='-va[x]'; printf \"$opt\" '%s' 1",
    "readonly opt='-va[x]'; printf \"$opt\" '%s' 1",
    "printf [-v]a[[]0] '%s' 1",
    "printf [-]va[[]0] '%s' 1",
    "printf [!a]va[[]0] '%s' 1",
    "a='va[0]'; b='-'; printf \"$b$a\" '%s' 1",
    "a='-'; b='v'; c='a[0]'; printf \"$a$b$c\" '%s' 1",
    "opt=('-v' 'a[x]'); printf \"${opt[@]}\" '%s' 1",
    "a[0]='-va[x]'; printf \"$a\" '%s' 1",
    -- round 4 controls
    "printf - '%s' 1",
    "printf '-' '%s' 1",
    "tag='[v1.0-rc1]'; printf \"$tag %s\" ok",
    "a='va[0]'; b='-'; printf \"$a$b\" '%s' 1",
    "if true; then opt='-'; else opt='va[0]'; fi; printf \"$opt\" '%s' 1",
    "export FOO=bar; printf \"$FOO\" hello",
    "readonly FMT='%s'; printf \"$FMT\" hello",
    "arr=(hello world); printf \"$arr\" '%s' 1",
    "printf -v d '%s' x",
    "printf -v d -- -v 'a[0]'",
    "printf -v a '%s' -{v,v}b[0]",
    "printf '%s' hello",
    "printf 'a[x]' '%s' 1",
    "printf $opt -- -v 'a[0]'",
    "printf \"{-v,x}\" 'a[x]' '%s' 1",
    "printf '{-v,x}' 'a[x]' '%s' 1",
    "printf {foo} 'a[x]' '%s' 1",
    "printf -x 'a[x]' '%s' 1",
    "printf \"$fmt\" hello",
    "printf [v] '%s' 1",
    "x='a[$(e$()cho GATE_AUDIT_MARKER)]'; : {a[x]}>/dev/null",
    "x='a[$(e$()cho GATE_AUDIT_MARKER)]'; : {a[\"x\"]}>/dev/null",
    "x='a[$(e$()cho GATE_AUDIT_MARKER)]'; : {a[b[0]]}>/dev/null",
    "echo ok {a[(x)]}>/dev/null",
    "echo ok {a[((x))]}>/dev/null",
    ": {fd}>/dev/null",
    ": {a[x]} >/dev/null",
    "x='a[$(e$()cho GATE_AUDIT_MARKER)]'; : $[x]",
    "x='a[$(e$()cho GATE_AUDIT_MARKER)]'; printf '%s\\n' \"$[x]\"",
    "x='a[$(e$()cho GATE_AUDIT_MARKER)]'; select s in $[x]; do :; done",
    "x='a[$(e$()cho GATE_AUDIT_MARKER)]'; cat <<X\n$[x]\nX",
    "x='a[$(e$()cho GATE_AUDIT_MARKER)]'; : <<< $[x]",
    "x='a[$(e$()cho GATE_AUDIT_MARKER)]'; : > $[x]",
    "x='a[$(e$()cho GATE_AUDIT_MARKER)]'; : ${v:-$[x]}",
    "x='a[$(e$()cho GATE_AUDIT_MARKER)]'; : \"${v:-$[x]}\"",
    "printf '%s\\n' '$[x]'",
    -- round 5 must A: ArrayAssign の += と indexed element の join
    "opt=('-v'); opt+=('a[0]'); printf \"${opt[@]}\" '%s' 1",
    "opt=(); opt+=(-v); opt+=(a[0]); printf \"${opt[@]}\" '%s' 1",
    "opt[0]='-v'; opt[1]='a[0]'; printf \"${opt[@]}\" '%s' 1",
    "opt=('-v'); opt[1]='a[0]'; printf \"${opt[@]}\" '%s' 1",
    "opt=('-v'); case x in x) opt+=('a[0]');; esac; printf \"${opt[@]}\" '%s' 1",
    "opt=(); printf \"${opt[@]}\" '%s' 1",
    "opt=('hello'); opt+=('world'); printf \"${opt[@]}\" '%s' 1",
    "opt=('-v'); opt=('a[0]'); printf \"${opt[@]}\" '%s' 1",
    -- round 5 must B: quoted な export / readonly / declare / typeset / local 代入
    "export \"opt=-va[x]\"; printf \"$opt\" '%s' 1",
    "export 'opt=-va[x]'; printf \"$opt\" '%s' 1",
    "readonly \"opt=-va[x]\"; printf \"$opt\" '%s' 1",
    "declare \"opt=-v\"; opt+='a[x]'; printf \"$opt\" '%s' 1",
    "typeset \"opt=-va[x]\"; printf \"$opt\" '%s' 1",
    "local \"opt=-va[x]\"; printf \"$opt\" '%s' 1",
    "export opt\\=-va[x]; printf \"$opt\" '%s' 1",
    "export \"opt\"=-va[x]; printf \"$opt\" '%s' 1",
    "export \"FOO=bar\"; printf \"$FOO\" hello",
    "readonly 'FMT=%s'; printf \"$FMT\" hello",
    "declare \"x=hello\"; printf \"$x\" '%s' 1",
    "declare \"a[x]=1\"",
    -- round 5 must C: case ;; / ;& / ;;& 後の assign_vars 保持
    "case x in x) opt='-va[x]';; esac; printf \"$opt\" '%s' 1",
    "opt='-'; case x in x) opt+='va[0]';; esac; printf \"$opt\" '%s' 1",
    "case x in x) opt='-va[x]';;& esac; printf \"$opt\" '%s' 1",
    "case x in x) opt='-va[x]';& y) :;; esac; printf \"$opt\" '%s' 1",
    "case x in x) opt='-va[x]'; esac; printf \"$opt\" '%s' 1",
    "case x in x) opt='-';; y) opt='va[0]';; esac; printf \"$opt\" '%s' 1",
    "case x in x) opt='hello';; esac; printf \"$opt\" '%s' 1",
    -- round 6 must A: 添字逆順・連想配列・境界値・controls
    "opt[1]='a[0]'; opt[0]='-v'; printf \"${opt[@]}\" '%s' 1",
    "opt[10]='a[0]'; opt[2]='-v'; printf \"${opt[@]}\" '%s' 1",
    "declare \"opt[1]=a[0]\"; declare \"opt[0]=-v\"; printf \"${opt[@]}\" '%s' 1",
    "opt=([1]='a[0]' [0]='-v'); printf \"${opt[@]}\" '%s' 1",
    "declare -a opt=([1]='a[0]' [0]='-v'); printf \"${opt[@]}\" '%s' 1",
    "opt=([1]='a[0]'); opt+=([0]='-v'); printf \"${opt[@]}\" '%s' 1",
    "opt=([1]='a[0]'); opt[0]='-v'; printf \"${opt[@]}\" '%s' 1",
    "opt[1]='a[0]'; opt='-v'; printf \"${opt[@]}\" '%s' 1",
    "opt[1]='a[0]'; opt+='-v'; printf \"${opt[@]}\" '%s' 1",
    "opt=([1]='a[0]'); opt='-v'; printf \"${opt[@]}\" '%s' 1",
    "declare -A opt=([0]='a[0]' [1]='-v'); printf \"${opt[@]}\" '%s' 1",
    "opt[0]='a[0]'; opt[0]='-v'; printf \"${opt[@]}\" '%s' 1",
    "opt=([1]='hello' [0]='world'); printf \"${opt[@]}\" '%s' 1",
    "opt[1]='hello'; opt[0]='world'; printf \"${opt[@]}\" '%s' 1",
    "opt=([1]='-v'); opt=('a[0]'); printf \"${opt[@]}\" '%s' 1",
    "opt='va[0]'; opt+='-'; printf \"$opt\" '%s' 1",
    "opt=([1]='a[0]'); printf \"${opt[@]}\" '%s' 1",
    "opt[0]='-v'; printf \"${opt[@]}\" '%s' 1",
    -- round 7 must: 3 ステップ以上の任意順序蓄積 (split += / IFS='' / ParamSub) と controls
    "opt[1]='a[0]'; opt[0]='-'; opt[0]+='v'; printf \"${opt[@]}\" '%s' 1",
    "opt=([1]='a[0]'); opt='-'; opt+='v'; printf \"${opt[@]}\" '%s' 1",
    "opt=([1]='a[0]'); opt+=([0]='-'); opt[0]+='v'; printf \"${opt[@]}\" '%s' 1",
    "declare \"opt[1]=a[0]\" \"opt[0]=-\" \"opt[0]+=v\"; printf \"${opt[@]}\" '%s' 1",
    "opt=([1]='a[0]'); case x in x) opt[0]='-'; opt[0]+='v';; esac; printf \"${opt[@]}\" '%s' 1",
    "opt[010]='a[0]'; opt[2]='-'; opt[2]+='v'; printf \"${opt[@]}\" '%s' 1",
    "IFS=''; opt=([0]='-' [2]='a[0]' [1]='v'); printf \"${opt[*]}\" '%s' 1",
    "opt=([0]='-' [2]='a[0]'); opt[1]='v'; IFS=''; printf \"${opt[*]}\" '%s' 1",
    "opt[0]='-'; opt[2]='a[0]'; opt[1]='v'; IFS=''; printf \"${opt[*]}\" '%s' 1",
    "opt=([0]='-'); opt+=([2]='a[0]'); opt+=([1]='v'); IFS=''; printf \"${opt[*]}\" '%s' 1",
    "opt=('-' 'a[0]'); opt[0]+='v'; printf \"${opt[@]}\" '%s' 1",
    "opt=('-'); opt+=('a[0]'); opt[0]+='v'; printf \"${opt[@]}\" '%s' 1",
    "opt=([1]='a[0]'); opt[0]=''; opt[0]+='-'; opt[0]+='v'; printf \"${opt[@]}\" '%s' 1",
    "opt=([1]='a[0]'); opt+=([0]='-'); opt+=([0]+='v'); printf \"${opt[@]}\" '%s' 1",
    "opt=([0]='-'); opt[2]='a[0]'; opt[0]+='v'; printf \"${opt[@]}\" '%s' 1",
    "declare -a opt=([0]='-' [2]='a[0]' [1]='v'); IFS=''; printf \"${opt[*]}\" '%s' 1",
    "a='-xa[0]'; b='v'; printf \"${a/x/$b}\" '%s' 1",
    "opt='-'; opt='a[0]'; opt+='v'; printf \"$opt\" '%s' 1",
    "opt='a[0]'; opt='-'; opt+='v'; printf \"$opt\" '%s' 1",
    "opt='-v'; opt='a[0]'; printf \"$opt\" '%s' 1",
    "opt=([1]='-'); opt=('a[0]'); opt+=('v'); printf \"${opt[@]}\" '%s' 1",
    "opt=([1]='-v'); opt=('a[0]'); opt+=('x'); printf \"${opt[@]}\" '%s' 1",
    "opt=([1]='a[0]'); opt=('-'); opt[0]+='v'; printf \"${opt[@]}\" '%s' 1",
    "opt=('-' 'a[0]'); opt=('v'); printf \"${opt[@]}\" '%s' 1",
    "opt=([1]='foo[0]-bar'); opt[0]='v'; printf \"${opt[@]}\" '%s' 1",
    "opt='-a[0]'; opt+='v'; printf \"$opt\" '%s' 1",
    -- round 8 must: IFS separator injection (${...[*]} 結合時の IFS 先頭バイト追跡) と controls
    "IFS='v'; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1",
    "IFS='-'; opt=('' 'va[0]'); printf \"${opt[*]}\" '%s' 1",
    "IFS='['; opt=('-va' '0]'); printf \"${opt[*]}\" '%s' 1",
    "IFS='v:'; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1",
    "IFS='-:'; opt=('' 'va[0]'); printf \"${opt[*]}\" '%s' 1",
    "IFS='[:'; opt=('-va' '0]'); printf \"${opt[*]}\" '%s' 1",
    "sep='v'; IFS=\"$sep\"; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1",
    "IFS=$(echo v); opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1",
    "IFS=\"${x:-v}\"; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1",
    "IFS='v'; opt=('-' '' 'a[0]'); printf \"${opt[*]}\" '%s' 1",
    "IFS='v'; opt=('-' 'a' '[0]'); printf \"${opt[*]}\" '%s' 1",
    "IFS='v'; opt[0]='-'; opt[1]='a[0]'; printf \"${opt[*]}\" '%s' 1",
    "IFS='v'; opt[1]='a[0]'; opt[0]='-'; printf \"${opt[*]}\" '%s' 1",
    "opt[0]='-'; opt[1]='a[0]'; IFS='v'; printf \"${opt[*]}\" '%s' 1",
    "IFS=''; IFS+='v'; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1",
    "unset IFS; IFS+='v'; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1",
    "f(){ local IFS; IFS+='v'; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1; }; f",
    ": \"${IFS:=v}\"; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1",
    "IFS=''; : \"${IFS:=v}\"; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1",
    "read IFS; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1",
    "printf -v IFS 'v'; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1",
    "printf -vIFS 'v'; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1",
    "export IFS='v'; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1",
    "declare \"IFS=v\"; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1",
    "IFS=$'\\x76'; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1",
    "IFS='v'; opt=('-' 'a'); printf \"${opt[*]}[0]\" '%s' 1",
    "IFS='v'; opt=('-' 'a[0]'); printf \"${opt[*]:0}\" '%s' 1",
    "IFS='v'; opt=('-' 'a[0]'); printf \"${opt[*]/x/y}\" '%s' 1",
    "IFS='v'; opt=('-' 'a[0]'); printf ${opt[*]} '%s' 1",
    "case x in x) IFS='v';; esac; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1",
    "opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1",
    "IFS=' '; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1",
    "IFS=$' \\t\\n'; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1",
    "IFS=''; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1",
    "IFS=':v'; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1",
    "IFS=' '; IFS+='v'; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1",
    "IFS='v'; opt=('-' 'a[0]'); printf \"${opt[@]}\" '%s' 1",
    "IFS='v'; opt=('-' 'a[0]'); printf ${opt[@]} '%s' 1",
    "IFS='v'; opt=(); printf \"${opt[*]}\" '%s' 1",
    "IFS='v'; opt=('a[0]'); printf \"${opt[*]}\" '%s' 1",
    "IFS='-'; opt=('a[0]'); printf \"${opt[*]}\" '%s' 1",
    "IFS='v'; opt=('hello' 'world'); printf \"${opt[*]}\" '%s' 1",
    "IFS='v'; opt=('a' 'b' 'c'); printf \"${opt[*]}\" '%s' 1",
    "sep='v'; IFS=\"$sep\"; opt=('hello' 'world'); printf \"${opt[*]}\" '%s' 1",
    "IFS='v'; opt=('-' 'a[0]'); printf \"${#opt[*]}\" '%s' 1",
    "IFS='v'; opt=('-' 'a[0]'); printf -- \"${opt[*]}\" '%s' 1",
    "unset IFS; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1",
    "IFS='v'; opt=('-' 'a[0]'); echo \"${opt[*]}\""
  ]
  for c in bgCmds do
    out := out.push (oLine (bytesOf c))
    out := out.push (qLine (bytesOf c))
    out := out.push (sLine (bytesOf c))
    for e in [entry "post-check" ["gh"] [], entry "commit-check" ["git"] [], entry "path-guard" [] ["SUB_SKIP"]] do
      out := out.push (tLine e c)
  -- 乱数
  let mut rng := 42
  for _ in [0:600] do
    rng := lcg rng
    let n := (rng / 65536) % 12
    let mut s := ""
    for _ in [0:n] do
      rng := lcg rng
      s := s ++ alphabet[(rng / 65536) % alphabet.length]!
    rng := lcg rng
    let wn := (rng / 65536) % 3
    let mut w := ""
    for _ in [0:wn] do
      rng := lcg rng
      w := w ++ alphabet[(rng / 65536) % alphabet.length]!
    out := out.push (hLine (bytesOf s) (bytesOf w))
    out := out.push (oLine (bytesOf s))
    out := out.push (qLine (bytesOf s))
    out := out.push (sLine (bytesOf s))
    rng := lcg rng
    out := out.push (tLine entries[(rng / 65536) % entries.length]! s)
  -- has_word は任意のバイト列も受けるので、UTF-8 として正しくない列も混ぜる
  for _ in [0:150] do
    rng := lcg rng
    let n := (rng / 65536) % 10
    let mut s : Bytes := []
    for _ in [0:n] do
      rng := lcg rng
      s := s ++ [((rng / 65536) % 256).toUInt8]
    rng := lcg rng
    let w := s.drop ((rng / 65536) % 4) |>.take ((rng / 1024) % 3)
    out := out.push (hLine s w)
  -- merge: 理由文を少数から選んで重複 (dedupe) を起こし、ctx / sys には none と空文字の両方を入れる
  let names := ["a", "b", "child-a", "あ"]
  let decisions : List (Option String) := [none, some "deny", some "ask", some "allow", some "Deny"]
  let reasons := ["", "理由A", "r1", "r2", "line\nbreak", "[a]\nr1"]
  let extras : List (Option String) := [none, none, some "", some "c1", some "文脈\n2"]
  for _ in [0:350] do
    rng := lcg rng
    let n := (rng / 65536) % 6
    let mut os : List (Option Outcome) := []
    for _ in [0:n] do
      rng := lcg rng
      let r := rng / 65536
      if r % 5 == 0 then
        os := os ++ [none]
      else
        os := os ++ [some ⟨names[(r / 5) % names.length]!, decisions[(r / 20) % decisions.length]!,
          reasons[(r / 100) % reasons.length]!, extras[(r / 600) % extras.length]!,
          extras[(r / 3000) % extras.length]!⟩]
    out := out.push (mLine os)
  return out.toList

def writeLines (path : String) (ls : List String) : IO Unit :=
  IO.FS.writeFile path (String.join (ls.map (· ++ "\n")))

def main : IO Unit := do
  writeLines "bash-gates/lean/vectors.txt" vectors
  -- CMDS_OUT に既定値を置かない: 既定で cwd (repo root) に書くと実コマンドが repo に紛れ込む
  if let (some cmds, some dest) := (← IO.getEnv "CMDS_JSON", ← IO.getEnv "CMDS_OUT") then
    let j ← IO.ofExcept (Lean.Json.parse (← IO.FS.readFile cmds))
    let arr ← IO.ofExcept j.getArr?
    let cs := (arr.toList.take 500).filterMap fun c => c.getStr?.toOption
    writeLines dest (cs.flatMap fun c => sample.map (tLine · c))
