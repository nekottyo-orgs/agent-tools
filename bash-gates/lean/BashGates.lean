/-
目的: bash-gates/src/main.rs の判定部 (has_word / is_opaque / strip_quotes / strip_command / triggered / select) と
      合成部 (joined / merge) を写したモデルと、その性質の証明。コマンド位置の走査器 (is_opaque) も写している。

範囲 (why):
  - 証明の対象はこのモデル。Rust との一致は main.rs の #[cfg(test)] が、Vectors.lean の
    `main` が書き出す突き合わせ表 (vectors.txt) を読んで関数単位で確かめる
    (表の作り直しは repo root で `d=$(mktemp -d) && lean -q -R bash-gates/lean -o "$d/BashGates.olean" bash-gates/lean/BashGates.lean && LEAN_PATH="$d" lean --run bash-gates/lean/Vectors.lean`)
  - spawn・timeout・kill・stale 時の exec・JSON の解釈は対象外。command は「文字列なら
    そのバイト列、文字列でなければ none」として受ける (serde と Lean の JSON は重複キー等で
    挙動が違いうるため、解釈はモデルに入れない)
  - 文字列はバイト列 (List UInt8) で扱う。Rust の has_word・is_opaque・strip_command がバイト単位、
    strip_quotes が char 単位だが、UTF-8 の多バイト列は ASCII のバイトを含まないので同じ結果になる
  - Mathlib は使わない (core の tactic で足りる)
-/

namespace BashGates

abbrev Bytes := List UInt8

/-- `[A-Za-z0-9_.-]`。Rust の is_wordish -/
def isWordish (b : UInt8) : Bool :=
  let n := b.toNat
  (48 ≤ n && n ≤ 57) || (65 ≤ n && n ≤ 90) || (97 ≤ n && n ≤ 122) || n == 95 || n == 46 || n == 45

/-- Rust の has_word を添字の走査のまま写したもの -/
def hasWord (s w : Bytes) : Bool :=
  !w.isEmpty && decide (w.length ≤ s.length) &&
  (List.range (s.length - w.length + 1)).any fun i =>
    (s.drop i).take w.length == w &&
    (i == 0 || !isWordish (s.getD (i - 1) 0)) &&
    (i + w.length == s.length || !isWordish (s.getD (i + w.length) 0))

/-- Rust の str::contains。空の substring は常に当たる -/
def containsB (t sub : Bytes) : Bool :=
  (List.range (t.length + 1)).any fun i => (t.drop i).take sub.length == sub

structure Entry where
  name : String
  words : List Bytes
  substrings : List Bytes
deriving Repr, DecidableEq

def triggered (e : Entry) (texts : List Bytes) : Bool :=
  texts.any fun t => e.words.any (hasWord t) || e.substrings.any (containsB t)

/-- `\` `"` `'` を消す (改行は保持する) -/
def stripQuotes (t : Bytes) : Bytes :=
  t.filter fun b => !(b == 92 || b == 34 || b == 39)

/-- 行継続 (`\` + CR? + LF) と `\` `"` `'` を消す (`\\` はエスケープされた `\` なので行継続にしない) -/
def strip : Bytes → Bytes
  | [] => []
  | 92 :: 92 :: rest => strip rest
  | 92 :: 13 :: 10 :: rest => strip rest
  | 92 :: 10 :: rest => strip rest
  | 92 :: rest => strip rest
  | 34 :: rest => strip rest
  | 39 :: rest => strip rest
  | b :: rest => b :: strip rest

private def asciiBytes (s : String) : Bytes := s.toList.map (fun c => UInt8.ofNat c.toNat)

private def isSpaceB (b : UInt8) : Bool := b == 32 || b == 9

private def isSepB (b : UInt8) : Bool :=
  b == 10 || b == 59 || b == 38 || b == 124 || b == 40 || b == 41 || b == 60 || b == 62

private def isDigitB (b : UInt8) : Bool := 48 ≤ b.toNat && b.toNat ≤ 57

private def isIdentStartB (b : UInt8) : Bool :=
  let n := b.toNat
  (65 ≤ n && n ≤ 90) || (97 ≤ n && n ≤ 122) || n == 95

private def isIdentCharB (b : UInt8) : Bool := isIdentStartB b || isDigitB b

private def isValidIdent : Bytes → Bool
  | [] => false
  | b :: rest => isIdentStartB b && rest.all isIdentCharB

private def isDigitsOnly (bs : Bytes) : Bool := !bs.isEmpty && bs.all isDigitB

private def isIoNumber (bs : Bytes) : Bool :=
  if !isDigitsOnly bs then false
  else
    let sig := bs.dropWhile (· == 48)
    sig.length < 10 || (sig.length == 10 && sig.foldl (fun acc b => acc * 10 + (b.toNat - 48)) 0 ≤ 2147483647)

private def isIoVar (bs : Bytes) : Bool :=
  match bs with
  | 123 :: rest =>
    !rest.isEmpty && rest.getLast? == some 125 && isValidIdent rest.dropLast
  | _ => false

-- Rust の is_valid_assign_lhs は、`=` ごとの全走査 (O(n^2)) を避けるため末尾から辿るが、結果はこの定義 (先頭の `[` で割る) と同じ
-- (main.rs の lhs_matches_reference_impl が短い列を網羅して確かめる)
private def isValidAssignLhs (bs : Bytes) : Bool :=
  let core := if bs.getLast? == some 43 then bs.dropLast else bs
  if core.getLast? == some 93 then
    let inner := core.dropLast
    let prefixPart := inner.takeWhile (· != 91)
    let afterBracket := inner.dropWhile (· != 91)
    match afterBracket with
    | 91 :: digits => isValidIdent prefixPart && isDigitsOnly digits
    | _ => false
  else
    isValidIdent core

private def isDollarVarChar (b : UInt8) : Bool :=
  isIdentCharB b || b == 64 || b == 42 || b == 35 || b == 63 ||
  b == 36 || b == 33 || b == 45 || b == 123

private def basenameB (bs : Bytes) : Bytes :=
  bs.foldl (fun acc b => if b == 47 then [] else acc ++ [b]) []

private def cmdKeywords : List Bytes :=
  ["if", "then", "elif", "else", "while", "until", "do", "!"].map asciiBytes

private def opaqueCmds : List Bytes :=
  ["eval", "exec", "source", "trap", "alias", "mapfile", "readarray", "coproc", "let",
   "sh", "bash", "dash", "zsh", "ksh", "ash", "rbash", "busybox"].map asciiBytes

inductive WrapperKind where
  | none | generic | command | builtin | nohup | setsid | time
  | env | nice | stdbuf | sudo | doas | timeoutDur | xargs
deriving Repr, DecidableEq

private def wrapperOf : Bytes → WrapperKind
  | bs =>
    if bs == asciiBytes "command" then .command
    else if bs == asciiBytes "builtin" then .builtin
    else if bs == asciiBytes "nohup" then .nohup
    else if bs == asciiBytes "setsid" then .setsid
    else if bs == asciiBytes "time" then .time
    else if bs == asciiBytes "env" then .env
    else if bs == asciiBytes "nice" then .nice
    else if bs == asciiBytes "stdbuf" then .stdbuf
    else if bs == asciiBytes "sudo" then .sudo
    else if bs == asciiBytes "doas" then .doas
    else if bs == asciiBytes "timeout" then .timeoutDur
    else if bs == asciiBytes "xargs" then .xargs
    else .none

private def startsWithB (bs pre : Bytes) : Bool :=
  bs.take pre.length == pre

private def checkWrapperFlag (w : WrapperKind) (flag : Bytes) : Option Bool :=
  match w with
  | .command =>
    if flag.length > 1 && (flag.drop 1).all (fun b => b == 112 || b == 118 || b == 86) then some false
    else none
  | .time =>
    if flag == asciiBytes "-p" then some false else none
  | .builtin | .nohup | .generic | .none => none
  | .setsid =>
    if flag == asciiBytes "-w" || flag == asciiBytes "--wait" then some false else none
  | .nice =>
    if flag == asciiBytes "-n" || flag == asciiBytes "--adjustment" then some true
    else if startsWithB flag (asciiBytes "-n") && flag.length > 2 then some false
    else if startsWithB flag (asciiBytes "--adjustment=") then some false
    else if isDigitsOnly (flag.drop 1) then some false
    else none
  | .stdbuf =>
    if flag == asciiBytes "-i" || flag == asciiBytes "-o" || flag == asciiBytes "-e" ||
       flag == asciiBytes "--input" || flag == asciiBytes "--output" || flag == asciiBytes "--error" then some true
    else if (startsWithB flag (asciiBytes "-i") || startsWithB flag (asciiBytes "-o") ||
             startsWithB flag (asciiBytes "-e")) && flag.length > 2 then some false
    else if startsWithB flag (asciiBytes "--input=") || startsWithB flag (asciiBytes "--output=") ||
            startsWithB flag (asciiBytes "--error=") then some false
    else none
  | .env =>
    if startsWithB flag (asciiBytes "--") then
      if flag == asciiBytes "--unset" || flag == asciiBytes "--chdir" || flag == asciiBytes "--argv0" then some true
      else if flag == asciiBytes "--ignore-environment" || flag == asciiBytes "--null" || flag == asciiBytes "--debug" ||
              startsWithB flag (asciiBytes "--unset=") || startsWithB flag (asciiBytes "--chdir=") ||
              startsWithB flag (asciiBytes "--argv0=") then some false
      else none
    else if flag.contains 83 then none -- 'S' (-S / -vS / -iS etc.)
    else if flag == asciiBytes "-u" || flag == asciiBytes "-C" || flag == asciiBytes "-a" then some true
    else if (startsWithB flag (asciiBytes "-u") || startsWithB flag (asciiBytes "-C") ||
             startsWithB flag (asciiBytes "-a")) && flag.length > 2 then some false
    else if flag.length > 1 && (flag.drop 1).all (fun b => b == 105 || b == 48 || b == 118) then some false
    else none
  | .sudo =>
    if flag == asciiBytes "-u" || flag == asciiBytes "-g" || flag == asciiBytes "-C" ||
       flag == asciiBytes "-D" || flag == asciiBytes "-h" || flag == asciiBytes "-p" ||
       flag == asciiBytes "-r" || flag == asciiBytes "-t" || flag == asciiBytes "-T" ||
       flag == asciiBytes "-U" || flag == asciiBytes "--user" || flag == asciiBytes "--group" ||
       flag == asciiBytes "--chdir" || flag == asciiBytes "--host" || flag == asciiBytes "--prompt" ||
       flag == asciiBytes "--role" || flag == asciiBytes "--type" || flag == asciiBytes "--command-timeout" ||
       flag == asciiBytes "--other-user" then some true
    else if flag == asciiBytes "-n" || flag == asciiBytes "-E" || flag == asciiBytes "-H" ||
            flag == asciiBytes "-b" || flag == asciiBytes "-k" || flag == asciiBytes "-K" ||
            flag == asciiBytes "-P" || flag == asciiBytes "-S" || flag == asciiBytes "-v" ||
            flag == asciiBytes "-A" || flag == asciiBytes "--preserve-env" || flag == asciiBytes "--set-home" ||
            flag == asciiBytes "--non-interactive" || flag == asciiBytes "--background" ||
            flag == asciiBytes "--stdin" || flag == asciiBytes "--validate" || flag == asciiBytes "--askpass" ||
            startsWithB flag (asciiBytes "--user=") || startsWithB flag (asciiBytes "--group=") ||
            startsWithB flag (asciiBytes "--chdir=") || startsWithB flag (asciiBytes "--host=") ||
            startsWithB flag (asciiBytes "--prompt=") || startsWithB flag (asciiBytes "--role=") ||
            startsWithB flag (asciiBytes "--type=") || startsWithB flag (asciiBytes "--command-timeout=") ||
            startsWithB flag (asciiBytes "--other-user=") then some false
    else none
  | .doas =>
    if flag == asciiBytes "-u" || flag == asciiBytes "-C" then some true
    else if flag == asciiBytes "-n" then some false
    else none
  | .timeoutDur =>
    if flag == asciiBytes "-k" || flag == asciiBytes "--kill-after" ||
       flag == asciiBytes "-s" || flag == asciiBytes "--signal" then some true
    else if (startsWithB flag (asciiBytes "-k") || startsWithB flag (asciiBytes "-s")) && flag.length > 2 then some false
    else if flag == asciiBytes "--preserve-status" || flag == asciiBytes "--foreground" ||
            flag == asciiBytes "-v" || flag == asciiBytes "--verbose" ||
            startsWithB flag (asciiBytes "--kill-after=") || startsWithB flag (asciiBytes "--signal=") then some false
    else none
  | .xargs =>
    if flag == asciiBytes "-a" || flag == asciiBytes "-d" || flag == asciiBytes "-E" ||
       flag == asciiBytes "-I" || flag == asciiBytes "-L" ||
       flag == asciiBytes "-n" || flag == asciiBytes "-P" || flag == asciiBytes "-s" ||
       flag == asciiBytes "-J" || flag == asciiBytes "--arg-file" || flag == asciiBytes "--delimiter" ||
       flag == asciiBytes "--max-args" || flag == asciiBytes "--max-procs" || flag == asciiBytes "--max-chars" then some true
    else if flag == asciiBytes "-0" || flag == asciiBytes "--null" || flag == asciiBytes "-p" ||
            flag == asciiBytes "--interactive" || flag == asciiBytes "-r" || flag == asciiBytes "--no-run-if-empty" ||
            flag == asciiBytes "-t" || flag == asciiBytes "--verbose" || flag == asciiBytes "-x" ||
            flag == asciiBytes "--exit" || flag == asciiBytes "--show-limits" ||
            flag == asciiBytes "-e" || flag == asciiBytes "--eof" || flag == asciiBytes "--replace" ||
            flag == asciiBytes "--max-lines" ||
            ((startsWithB flag (asciiBytes "-I") || startsWithB flag (asciiBytes "-n") ||
              startsWithB flag (asciiBytes "-P") || startsWithB flag (asciiBytes "-L") ||
              startsWithB flag (asciiBytes "-s") || startsWithB flag (asciiBytes "-d") ||
              startsWithB flag (asciiBytes "-E") || startsWithB flag (asciiBytes "-a")) && flag.length > 2) ||
            startsWithB flag (asciiBytes "--arg-file=") || startsWithB flag (asciiBytes "--delimiter=") ||
            startsWithB flag (asciiBytes "--eof=") || startsWithB flag (asciiBytes "--replace=") ||
            startsWithB flag (asciiBytes "--max-lines=") || startsWithB flag (asciiBytes "--max-args=") ||
            startsWithB flag (asciiBytes "--max-procs=") || startsWithB flag (asciiBytes "--max-chars=") then some false
    else none

private def findCmdBytes : Bytes := asciiBytes "find"

private def isFindExecFlag (w : Bytes) : Bool :=
  w == asciiBytes "-exec" || w == asciiBytes "-execdir" ||
  w == asciiBytes "-ok" || w == asciiBytes "-okdir"

private def isNewerXyChar (b : UInt8) : Bool :=
  b == 97 || b == 66 || b == 99 || b == 109 || b == 116

private def findValueArg1s : List Bytes :=
  ["-name", "-iname", "-path", "-ipath", "-wholename", "-iwholename",
   "-regex", "-iregex", "-lname", "-ilname", "-user", "-group", "-uid", "-gid",
   "-type", "-xtype", "-perm", "-size", "-inum", "-links", "-used",
   "-atime", "-amin", "-ctime", "-cmin", "-mtime", "-mmin", "-Btime", "-Bmin",
   "-newer", "-anewer", "-cnewer", "-mnewer", "-Bnewer",
   "-samefile", "-fstype", "-printf", "-fprint", "-fprint0", "-fls",
   "-context", "-maxdepth", "-mindepth", "-regextype", "-files0-from", "-D"].map asciiBytes

private def findValueArgs (w : Bytes) : Nat :=
  if w == asciiBytes "-fprintf" then 2
  else if findValueArg1s.contains w ||
      (w.length == 8 && startsWithB w (asciiBytes "-newer") &&
       isNewerXyChar (w.getD 6 0) && isNewerXyChar (w.getD 7 0)) then 1
  else 0

private def isCondArithOp (w : Bytes) : Bool :=
  w == asciiBytes "-eq" || w == asciiBytes "-ne" || w == asciiBytes "-lt" ||
  w == asciiBytes "-le" || w == asciiBytes "-gt" || w == asciiBytes "-ge"

private def isTestBinop (w : Bytes) : Bool :=
  w == asciiBytes "=" || w == asciiBytes "==" || w == asciiBytes "!=" ||
  w == asciiBytes "<" || w == asciiBytes ">" || w == asciiBytes "-a" ||
  w == asciiBytes "-o" || w == asciiBytes "]" || w == asciiBytes "-nt" ||
  w == asciiBytes "-ot" || w == asciiBytes "-ef" || isCondArithOp w

inductive ReadFlagArg where
  | none | skipArg | arrVar
deriving Repr, DecidableEq

private def checkReadFlags : Bytes → Option ReadFlagArg
  | [] => some .none
  | b :: rest =>
    if b == 101 || b == 114 || b == 115 then checkReadFlags rest
    else if b == 97 then some (if rest.isEmpty then .arrVar else .none)
    else if b == 100 || b == 105 || b == 110 || b == 78 || b == 112 || b == 116 || b == 117 then
      some (if rest.isEmpty then .skipArg else .none)
    else none

private def checkReadFlag (flag : Bytes) : Option ReadFlagArg :=
  match flag with
  | 45 :: rest => if rest.isEmpty then none else checkReadFlags rest
  | _ => none

private def isSafeIntRhs (bs : Bytes) (hadQuotes hadExpansion : Bool) : Bool :=
  if hadQuotes || hadExpansion then false
  else
    match bs.dropWhile (· != 61) with
    | 61 :: rhs =>
      let digits := match rhs with
        | 43 :: rest | 45 :: rest => rest
        | _ => rhs
      isDigitsOnly digits
    | _ => false

structure Heredoc where
  delim : Bytes
  stripTabs : Bool
  quoted : Bool
deriving Repr, DecidableEq

inductive Quote where
  | none | single | ansiC | ansiCNul | double | comment
deriving Repr, DecidableEq

inductive Delim where
  | top | cmdSub | arith | paramSub (inDouble : Bool) | arrayAssign | cond
  | caseWord | caseIn | casePattern | caseBody
deriving Repr, DecidableEq

inductive ArgMode where
  | none | assign | printfOpt | printfVar | printfMaybe | readOpt | readSkipArg | readArrVar | readVars
  | unsetOpt | unsetVars | test | testVar | testMaybeOp | waitOpt | waitVar | waitMaybe
  | forVar | forIn | forList | setOpt | setOptArg (rem : Nat) | setArgs
deriving Repr, DecidableEq

inductive ArrSub where
  | none | start | digits | other | closedDigits | closedDigitsPlus
  | closedOther | closedOtherPlus | done | bad
deriving Repr, DecidableEq

inductive IoVarSub where
  | none | openBrace | ident | inSub (depth : Nat) | closedBracket | closedBrace | bad
deriving Repr, DecidableEq

inductive ParamSlash where
  | none | first | patStart | pat | replStart | replBody
deriving Repr, DecidableEq

private def printfFlag (word : Bytes) (hadExpansion hasGlob hasBracket braceMayExpand : Bool) :
    Option (Bool × ArgMode) :=
  let mayExpand := hadExpansion || hasGlob || hasBracket || braceMayExpand
  if word == asciiBytes "--" && !mayExpand then some (false, .none)
  else if !startsWithB word (asciiBytes "-") then none
  else if mayExpand then some (true, .printfOpt)
  else if word.length ≤ 1 then none
  else if word == asciiBytes "-v" then some (false, .printfVar)
  else if startsWithB word (asciiBytes "-v") then some ((word.drop 2).contains 91, .printfOpt)
  else some (false, .none)

private def hexVal (b : UInt8) : Option Nat :=
  if b ≥ 48 && b ≤ 57 then some (b.toNat - 48)
  else if b ≥ 97 && b ≤ 102 then some (b.toNat - 87)
  else if b ≥ 65 && b ≤ 70 then some (b.toNat - 55)
  else none

private def octVal (b : UInt8) : Option Nat :=
  if b ≥ 48 && b ≤ 55 then some (b.toNat - 48) else none

private def readDigits (base : Nat) (digitFn : UInt8 → Option Nat) : Nat → Nat → Bytes → Nat × Nat
  | 0, val, _ => (val, 0)
  | m + 1, val, bs =>
    match bs with
    | b :: rest =>
      match digitFn b with
      | some d =>
        let (v, c) := readDigits base digitFn m (val * base + d) rest
        (v, c + 1)
      | none => (val, 0)
    | [] => (val, 0)

private def utf8Bytes (cp : Nat) : Option Bytes :=
  if cp ≤ 0x7f then some [cp.toUInt8]
  else if cp ≤ 0x7ff then
    some [(0xc0 ||| (cp >>> 6)).toUInt8, (0x80 ||| (cp &&& 0x3f)).toUInt8]
  else if cp ≤ 0xffff then
    some [(0xe0 ||| (cp >>> 12)).toUInt8, (0x80 ||| ((cp >>> 6) &&& 0x3f)).toUInt8,
      (0x80 ||| (cp &&& 0x3f)).toUInt8]
  else if cp ≤ 0x10ffff then
    some [(0xf0 ||| (cp >>> 18)).toUInt8, (0x80 ||| ((cp >>> 12) &&& 0x3f)).toUInt8,
      (0x80 ||| ((cp >>> 6) &&& 0x3f)).toUInt8, (0x80 ||| (cp &&& 0x3f)).toUInt8]
  else none

private def decodeAnsiCEscape : Bytes → Bytes × Nat
  | 97 :: _ => ([7], 1)
  | 98 :: _ => ([8], 1)
  | 101 :: _ => ([27], 1)
  | 69 :: _ => ([27], 1)
  | 102 :: _ => ([12], 1)
  | 110 :: _ => ([10], 1)
  | 114 :: _ => ([13], 1)
  | 116 :: _ => ([9], 1)
  | 118 :: _ => ([11], 1)
  | 92 :: _ => ([92], 1)
  | 39 :: _ => ([39], 1)
  | 34 :: _ => ([34], 1)
  | 63 :: _ => ([63], 1)
  | 120 :: rest =>
    let (val, count) := readDigits 16 hexVal 2 0 rest
    if count == 0 then ([92, 120], 1) else ([(val &&& 0xff).toUInt8], 1 + count)
  | 117 :: rest =>
    let (val, count) := readDigits 16 hexVal 4 0 rest
    if count == 0 then ([92, 117], 1)
    else match utf8Bytes val with
      | some bs => (bs, 1 + count)
      | none => ([92, 117], 1)
  | 85 :: rest =>
    let (val, count) := readDigits 16 hexVal 8 0 rest
    if count == 0 then ([92, 85], 1)
    else match utf8Bytes val with
      | some bs => (bs, 1 + count)
      | none => ([92, 85], 1)
  | 99 :: rest =>
    match rest with
    | [] => ([], 1)
    | ch :: _ => ([ch &&& 0x1f], 2)
  | b :: rest =>
    if (octVal b).isSome then
      let (val, count) := readDigits 8 octVal 3 0 (b :: rest)
      ([(val &&& 0xff).toUInt8], count)
    else ([92, b], 1)
  | [] => ([], 0)

private def waitFlag (word : Bytes) (hadExpansion hasGlob braceMayExpand : Bool) :
    Option (Bool × ArgMode) :=
  if word == asciiBytes "--" then some (false, .none)
  else if word == asciiBytes "-p" then some (false, .waitVar)
  else if !startsWithB word (asciiBytes "-") || word.length ≤ 1 then none
  else if hadExpansion || hasGlob || braceMayExpand then some (true, .waitOpt)
  else
    let flags := word.drop 1
    if flags.all (fun b => b == 110 || b == 102) then some (false, .waitOpt)
    else if flags.length > 1 &&
        (flags.take (flags.length - 1)).all (fun b => b == 110 || b == 102) &&
        flags.getLast? == some 112 then some (false, .waitVar)
    else if startsWithB word (asciiBytes "-p") then some ((word.drop 2).contains 91, .waitOpt)
    else some (true, .waitOpt)

structure DashVSub where
  dash : Bool := false
  v : Bool := false
  bracket : Bool := false
  dashV : Bool := false
  vBracket : Bool := false
  dashBracket : Bool := false
  dashVBracket : Bool := false
deriving Repr, DecidableEq

private def DashVSub.empty : DashVSub := {}

private def DashVSub.isEmpty (d : DashVSub) : Bool :=
  !d.dash && !d.v && !d.bracket

private def DashVSub.feedByte (d : DashVSub) (b : UInt8) : DashVSub :=
  if b == 45 then { d with dash := true }
  else if b == 118 then { d with dashV := d.dashV || d.dash, v := true }
  else if b == 91 then
    { d with
      dashVBracket := d.dashVBracket || d.dashV,
      vBracket := d.vBracket || d.v,
      dashBracket := d.dashBracket || d.dash,
      bracket := true }
  else d

private def DashVSub.merge (a b : DashVSub) : DashVSub :=
  { dash := a.dash || b.dash,
    v := a.v || b.v,
    bracket := a.bracket || b.bracket,
    dashV := a.dashV || b.dashV || (a.dash && b.v),
    vBracket := a.vBracket || b.vBracket || (a.v && b.bracket),
    dashBracket := a.dashBracket || b.dashBracket || (a.dash && b.bracket),
    dashVBracket := a.dashVBracket || b.dashVBracket || (a.dashV && b.bracket) || (a.dash && b.vBracket) }

private def DashVSub.join (a b : DashVSub) : DashVSub :=
  { dash := a.dash || b.dash,
    v := a.v || b.v,
    bracket := a.bracket || b.bracket,
    dashV := a.dashV || b.dashV,
    vBracket := a.vBracket || b.vBracket,
    dashBracket := a.dashBracket || b.dashBracket,
    dashVBracket := a.dashVBracket || b.dashVBracket }

private def DashVSub.combineBoth (a b : DashVSub) : DashVSub :=
  { dash := a.dash || b.dash,
    v := a.v || b.v,
    bracket := a.bracket || b.bracket,
    dashV := a.dashV || b.dashV || (a.dash && b.v) || (b.dash && a.v),
    vBracket := a.vBracket || b.vBracket || (a.v && b.bracket) || (b.v && a.bracket),
    dashBracket := a.dashBracket || b.dashBracket || (a.dash && b.bracket) || (b.dash && a.bracket),
    dashVBracket := a.dashVBracket || b.dashVBracket ||
      (a.dashV && b.bracket) || (b.dashV && a.bracket) ||
      (a.dash && b.vBracket) || (b.dash && a.vBracket) ||
      (a.dashBracket && b.v) || (b.dashBracket && a.v) }

private def DashVSub.unknownIfs : DashVSub :=
  { dash := true, v := true, bracket := true }

private def DashVSub.all : DashVSub :=
  { dash := true, v := true, bracket := true, dashV := true, vBracket := true,
    dashBracket := true, dashVBracket := true }

private def DashVSub.fromSingleByte (b : UInt8) : DashVSub :=
  DashVSub.empty.feedByte b

structure Frame where
  delim : Delim
  quote : Quote
  parenDepth : Nat
  cmdPos : Bool
  wrapper : WrapperKind
  wrapperEndFlags : Bool
  usedXargs : Bool
  inFind : Bool
  findInExpr : Bool
  findSkipArgs : Nat
  declCmd : Bool
  declArgs : Bool
  declInt : Bool
  declLower : Bool
  argMode : ArgMode
  arrSub : ArrSub
  ioVarSub : IoVarSub
  paramSeenOp : Bool
  paramArith : Bool
  paramPattern : Bool
  paramSlash : ParamSlash
  skipRedirWord : Bool
  skipWrapperArg : Bool
  repl : Bytes
  replNext : Bool
  expectFuncName : Bool
  inWord : Bool
  word : Bytes
  wordQuoted : List Bool
  wordHadQuotes : Bool
  wordHadExpansion : Bool
  wordHadDynExp : Bool
  wordHadSplitExp : Bool
  isAssignRhs : Bool
  wordHasGlob : Bool
  wordHasBracket : Bool
  wordHasBrace : Bool
  wordDv : DashVSub
  wordDvBrace : DashVSub
  wordDvBraceTilde : DashVSub
  subDv : DashVSub
  subSeenByte : Bool
  subAfterColon : Bool
  subHasDynExp : Bool
  paramName : Bytes
  paramSeenSub : Bool
  paramIsLen : Bool
  paramExpectOpChar : Bool
  paramStarSub : Bool
  paramAtSub : Bool
  paramAssignOp : Bool
  ifsSep : DashVSub
  ifsMayEmpty : Bool
  arrName : Bytes
  arrAppend : Bool
  arrSeenElem : Bool
  arrIndexed : Bool
  forVar : Bytes
  setIdx : Nat
  posMayDyn : Bool
  assignVars : List (Bytes × DashVSub × Bool)
  pendingHeredocs : List Heredoc
deriving Repr, DecidableEq

private def Frame.fresh (d : Delim) : Frame :=
  let isCmd := match d with
    | .top | .cmdSub | .caseBody => true
    | _ => false
  { delim := d, quote := .none, parenDepth := 0, cmdPos := isCmd,
    wrapper := .none, wrapperEndFlags := false, usedXargs := false, inFind := false,
    findInExpr := false, findSkipArgs := 0,
    declCmd := false, declArgs := false, declInt := false, declLower := false, argMode := .none, arrSub := .none,
    ioVarSub := .none,
    paramSeenOp := false, paramArith := false, paramPattern := false, paramSlash := .none,
    skipRedirWord := false, skipWrapperArg := false,
    repl := [], replNext := false,
    expectFuncName := false, inWord := false, word := [], wordQuoted := [],
    wordHadQuotes := false, wordHadExpansion := false, wordHadDynExp := false, wordHadSplitExp := false, isAssignRhs := false,
    wordHasGlob := false, wordHasBracket := false, wordHasBrace := false,
    wordDv := .empty, wordDvBrace := .empty, wordDvBraceTilde := .empty, subDv := .empty, subSeenByte := false, subAfterColon := false, subHasDynExp := false,
    paramName := [], paramSeenSub := false, paramIsLen := false, paramExpectOpChar := false,
    paramStarSub := false, paramAtSub := false, paramAssignOp := false,
    ifsSep := .empty, ifsMayEmpty := false,
    arrName := [], arrAppend := false, arrSeenElem := false, arrIndexed := false, forVar := [], setIdx := 0, posMayDyn := false, assignVars := [],
    pendingHeredocs := [] }

private def Frame.clearWord (f : Frame) : Frame :=
  { f with
    arrSub := .none, ioVarSub := .none, inWord := false, word := [], wordQuoted := [], wordHadQuotes := false,
    wordHadExpansion := false, wordHadDynExp := false, wordHadSplitExp := false,
    isAssignRhs := false, wordHasGlob := false, wordHasBracket := false, wordHasBrace := false,
    wordDv := .empty, wordDvBrace := .empty, wordDvBraceTilde := .empty, paramName := [], paramSeenSub := false, paramIsLen := false,
    paramExpectOpChar := false, paramStarSub := false, paramAtSub := false, paramAssignOp := false }

private def Frame.resetCmd (f : Frame) : Frame :=
  let c := f.clearWord
  let isCmd := match f.delim with
    | .top | .cmdSub | .caseBody => true
    | _ => false
  { c with
    cmdPos := isCmd, wrapper := .none, wrapperEndFlags := false,
    usedXargs := false, inFind := false, findInExpr := false, findSkipArgs := 0,
    declCmd := false, declArgs := false, declInt := false, declLower := false,
    argMode := .none, skipRedirWord := false, skipWrapperArg := false,
    repl := [], replNext := false, expectFuncName := false,
    forVar := [], setIdx := 0 }

private def Frame.resetCmdOnNewline (f : Frame) : Frame :=
  if f.argMode == .forIn then
    { f.resetCmd with cmdPos := false, argMode := .forIn, forVar := f.forVar }
  else
    f.resetCmd

private def Frame.keepWord (f : Frame) : Bool :=
  f.cmdPos || f.inFind || f.declArgs || f.argMode != .none || f.delim == .cmdSub || f.delim == .cond ||
  f.delim == .caseIn || f.delim == .casePattern || f.delim == .caseBody ||
  f.delim == .arrayAssign

private def Frame.expandsHead (f : Frame) : Bool :=
  (f.cmdPos || f.declCmd) && !f.isAssignRhs && !f.skipRedirWord

private def Frame.braceMayExpand (f : Frame) : Bool :=
  f.wordHasBrace && (f.word.contains 44 || containsB f.word [46, 46])

private def Frame.varArgIsOpaque (f : Frame) : Bool :=
  f.word.contains 91 || f.wordHadExpansion || f.wordHasGlob || f.braceMayExpand

private def Frame.markArrSubOther (f : Frame) : Frame :=
  if f.delim == .arrayAssign && (f.arrSub == .start || f.arrSub == .digits) then
    { f with arrSub := .other }
  else f

private def Frame.markIoVarNonSubBad (f : Frame) : Frame :=
  match f.ioVarSub with
  | .inSub _ => f
  | _ => { f with ioVarSub := .bad }

private def Frame.inArrSubBracket (f : Frame) : Bool :=
  f.delim == .arrayAssign && (f.arrSub == .start || f.arrSub == .digits || f.arrSub == .other)

private def Frame.inArrOrIoSub (f : Frame) : Bool :=
  f.inArrSubBracket || match f.ioVarSub with | .inSub _ => true | _ => false

private def Frame.pushCarryHeredocs (parent : Frame) (d : Delim) : Frame × Frame :=
  ({ Frame.fresh d with pendingHeredocs := parent.pendingHeredocs }, { parent with pendingHeredocs := [] })

private def skipCont : Bytes → Bytes
  | 92 :: 13 :: 10 :: rest => skipCont rest
  | 92 :: 10 :: rest => skipCont rest
  | bs => bs

private theorem skipCont_len (bs : Bytes) : (skipCont bs).length ≤ bs.length := by
  induction bs using skipCont.induct <;> simp [skipCont] <;> omega

private def nextArrSub (inWord : Bool) (b : UInt8) (quoted : Bool) : ArrSub → ArrSub
  | .none => if !inWord && !quoted && b == 91 then .start else .none
  | .start =>
    if !quoted && isDigitB b then .digits
    else if !quoted && b == 93 then .closedOther
    else .other
  | .digits =>
    if !quoted && isDigitB b then .digits
    else if !quoted && b == 93 then .closedDigits
    else .other
  | .other => if !quoted && b == 93 then .closedOther else .other
  | .closedDigits =>
    if !quoted && b == 61 then .done
    else if !quoted && b == 43 then .closedDigitsPlus
    else if !quoted && b == 93 then .closedOther
    else .other
  | .closedDigitsPlus =>
    if !quoted && b == 61 then .done
    else if !quoted && b == 93 then .closedOther
    else .other
  | .closedOther =>
    if !quoted && b == 61 then .bad
    else if !quoted && b == 43 then .closedOtherPlus
    else if !quoted && b == 93 then .closedOther
    else .other
  | .closedOtherPlus =>
    if !quoted && b == 61 then .bad
    else if !quoted && b == 93 then .closedOther
    else .other
  | .done => .done
  | .bad => .bad

private def nextIoVarSub (inWord : Bool) (b : UInt8) (quoted : Bool) : IoVarSub → IoVarSub
  | .none => if !inWord && !quoted && b == 123 then .openBrace else .bad
  | .openBrace => if !quoted && isIdentStartB b then .ident else .bad
  | .ident =>
    if !quoted && isIdentCharB b then .ident
    else if !quoted && b == 91 then .inSub 1
    else .bad
  | .inSub depth =>
    if !quoted && b == 91 then .inSub (depth + 1)
    else if !quoted && b == 93 then
      if depth ≤ 1 then .closedBracket else .inSub (depth - 1)
    else .inSub depth
  | .closedBracket => if !quoted && b == 125 then .closedBrace else .bad
  | .closedBrace | .bad => .bad

private def toAsciiLowerB (b : UInt8) : UInt8 :=
  if 65 ≤ b && b ≤ 90 then b + 32 else b

private def natToBytesGo : Nat → Nat → Bytes → Bytes
  | 0, _, acc => acc
  | fuel + 1, n, acc =>
    let d := (48 + n % 10).toUInt8
    if n < 10 then d :: acc
    else natToBytesGo fuel (n / 10) (d :: acc)

private def natToBytes (n : Nat) : Bytes :=
  natToBytesGo (n + 1) n []

private def Frame.noteSubByte (f : Frame) (b : UInt8) : Frame :=
  { f with subDv := f.subDv.feedByte b, subSeenByte := true, subAfterColon := b == 58 }

private def Frame.advanceParamSlashNonSlash (f : Frame) : Frame :=
  let next := match f.paramSlash with
    | .first | .patStart => .pat
    | .replStart => .replBody
    | s => s
  { f with paramSlash := next }

private def Frame.advanceParamSlashByte (f : Frame) (b : UInt8) : Frame :=
  if b == 47 then
    let next := match f.paramSlash with
      | .first => .patStart
      | .patStart => .pat
      | .pat => .replStart
      | .replStart => .replBody
      | s => s
    { f with paramSlash := next }
  else f.advanceParamSlashNonSlash

private def isTildeEnvVar (name : Bytes) : Bool :=
  name == asciiBytes "HOME" || name == asciiBytes "OLDPWD" || name == asciiBytes "PWD"

private def readAttachedArrVarGo : Bytes → Option Bytes
  | [] => none
  | b :: rest =>
    if b == 101 || b == 114 || b == 115 then readAttachedArrVarGo rest
    else if b == 97 then some rest
    else none

private def readAttachedArrVar (flag : Bytes) : Option Bytes :=
  if startsWithB flag (asciiBytes "-") then readAttachedArrVarGo (flag.drop 1)
  else none

private def Frame.addWordByte (f : Frame) (b : UInt8) (quoted : Bool) : Frame :=
  let allowQuotedAssign := f.declArgs || f.argMode == .assign
  let inAssignCtx := f.cmdPos || f.declArgs || f.argMode == .assign
  let isEq := inAssignCtx && (!quoted || allowQuotedAssign) && b == 61 && !f.isAssignRhs &&
    (!f.wordHadQuotes || allowQuotedAssign) && !f.skipWrapperArg && isValidAssignLhs f.word
  let nextSub := if f.delim == .arrayAssign then nextArrSub f.inWord b quoted f.arrSub else f.arrSub
  let nextIo := nextIoVarSub f.inWord b quoted f.ioVarSub
  let inSub := f.delim == .cmdSub || f.delim == .caseBody || match f.delim with | .paramSub _ => f.paramSeenOp | _ => false
  let resetDv := (isEq && f.delim != .arrayAssign) || (f.delim == .arrayAssign && nextSub == .done && f.arrSub != .done)
  let baseDv := if resetDv then DashVSub.empty else f.wordDv
  let baseDvBrace := if resetDv then DashVSub.empty else f.wordDvBrace
  let baseDvBraceTilde := if resetDv then DashVSub.empty else f.wordDvBraceTilde
  let lowerDv := f.declLower && ((f.declArgs && f.isAssignRhs) || (f.delim == .arrayAssign && !f.inArrSubBracket))
  let dvB := if lowerDv then toAsciiLowerB b else b
  let nextWordDv := if resetDv then baseDv else baseDv.feedByte dvB
  let nextWordDvBrace := if resetDv then baseDvBrace else baseDvBrace.feedByte dvB
  { f with
    subDv := if inSub then f.subDv.feedByte b else f.subDv
    subSeenByte := f.subSeenByte || inSub
    subAfterColon := if inSub then b == 58 else f.subAfterColon
    wordDv := nextWordDv
    wordDvBrace := nextWordDvBrace
    wordDvBraceTilde := baseDvBraceTilde
    arrSub := nextSub
    ioVarSub := nextIo
    inWord := true
    word := if f.keepWord then f.word ++ [b] else f.word
    wordQuoted := if f.keepWord then f.wordQuoted ++ [quoted] else f.wordQuoted
    wordHadQuotes := f.wordHadQuotes || quoted
    isAssignRhs := f.isAssignRhs || isEq }

private def extractAssignVarName (lhsRaw : Bytes) : Bytes :=
  let noPlus := if lhsRaw.getLast? == some 43 then lhsRaw.take (lhsRaw.length - 1) else lhsRaw
  let br := noPlus.findIdx (· == 91)
  noPlus.take br

private def upsertAssignVar (vars : List (Bytes × DashVSub × Bool)) (name : Bytes)
    (dv : DashVSub) (indexed : Bool) (useCombineBoth : Bool) :
    List (Bytes × DashVSub × Bool) :=
  match vars with
  | [] => [(name, dv, indexed)]
  | (k, v, idx) :: rest =>
    if k == name then
      let combined := if useCombineBoth then DashVSub.combineBoth v dv else v.join dv
      (k, combined, idx || indexed) :: rest
    else (k, v, idx) :: upsertAssignVar rest name dv indexed useCombineBoth

private def Frame.recordAssignVar (f : Frame) (name : Bytes) (dv : DashVSub)
    (indexed : Bool) (useCombineBoth : Bool) : Frame :=
  if name.isEmpty || dv.isEmpty then f
  else { f with assignVars := upsertAssignVar f.assignVars name dv indexed useCombineBoth }

private def Frame.recordTildeEnvIfMatch (f : Frame) (name : Bytes) : Frame :=
  if isTildeEnvVar name then f.recordAssignVar name DashVSub.all false false else f

private def Frame.recordAllTildeEnvs (f : Frame) : Frame :=
  ((f.recordAssignVar (asciiBytes "HOME") DashVSub.all false false).recordAssignVar
    (asciiBytes "OLDPWD") DashVSub.all false false).recordAssignVar
    (asciiBytes "PWD") DashVSub.all false false

private def hasTrackedAssign (cur : Frame) (stack : List Frame) : Bool :=
  !cur.assignVars.isEmpty || stack.any (fun f => !f.assignVars.isEmpty)

private def lookupAssignedVar (cur : Frame) (stack : List Frame) (name : Bytes) : DashVSub × Bool :=
  (stack.reverse ++ [cur]).foldl (fun (acc, idx) f =>
    match f.assignVars.find? (fun p => p.1 == name) with
    | some (_, dv, i) => (acc.join dv, idx || i)
    | none => (acc, idx)) (DashVSub.empty, false)

private def lookupIfs (cur : Frame) (stack : List Frame) : DashVSub × Bool :=
  (stack.reverse ++ [cur]).foldl (fun (sep, mayEmpty) f =>
    (sep.join f.ifsSep, mayEmpty || f.ifsMayEmpty)) (DashVSub.empty, false)

private def Frame.recordIfsRhs (f : Frame) (stack : List Frame) (isPlus isDyn : Bool) (rhs : Bytes) : Frame :=
  let (_, mayEmpty) := lookupIfs f stack
  if !isPlus || mayEmpty then
    if isDyn then
      { f with ifsSep := f.ifsSep.join DashVSub.unknownIfs, ifsMayEmpty := true }
    else
      match rhs.head? with
      | none | some 0 => { f with ifsMayEmpty := true }
      | some first =>
        let b := if f.declArgs && f.declLower then toAsciiLowerB first else first
        { f with ifsSep := f.ifsSep.join (DashVSub.fromSingleByte b) }
  else f

private def Frame.recordIfsAssign (f : Frame) (stack : List Frame) (isPlus : Bool) (rhs : Bytes) : Frame :=
  let isDyn := f.wordHadDynExp || ((f.declArgs || f.argMode == .assign) && f.braceMayExpand)
  f.recordIfsRhs stack isPlus isDyn rhs

private def Frame.recordPosArg (f : Frame) : Bool × Frame :=
  if f.wordHadSplitExp || f.wordHasGlob || f.wordHasBracket || f.braceMayExpand then
    (true, f)
  else
    let idx := f.setIdx + 1
    let dyn := f.posMayDyn || f.wordHadDynExp || f.wordHasGlob || f.wordHasBracket || f.braceMayExpand
    let f1 := f.recordAssignVar (asciiBytes "*") f.wordDv true true
    let f2 := f1.recordAssignVar (natToBytes idx) f1.wordDv false false
    (false, { f2 with setIdx := idx, posMayDyn := dyn })

private def Frame.recordForPositional (f : Frame) (stack : List Frame) : Frame :=
  if f.forVar.isEmpty then f
  else
    let posDv := (lookupAssignedVar f stack (asciiBytes "*")).1
    let posDyn := f.posMayDyn || stack.any (·.posMayDyn)
    let f1 :=
      if f.forVar == asciiBytes "IFS" then
        let sep : DashVSub :=
          if posDyn then DashVSub.unknownIfs
          else { dash := posDv.dash, v := posDv.v, bracket := posDv.bracket }
        { f with ifsSep := f.ifsSep.join sep, ifsMayEmpty := true }
      else f
    f1.recordAssignVar f1.forVar posDv false false

private def Frame.handleSetOpt (f : Frame) : Bool × Frame :=
  let mayExpand := f.wordHadExpansion || f.wordHasGlob || f.wordHasBracket || f.braceMayExpand
  if mayExpand then (true, f)
  else if f.word == asciiBytes "--" || f.word == asciiBytes "-" then
    (false, { f with argMode := .setArgs })
  else if (startsWithB f.word (asciiBytes "-") || startsWithB f.word (asciiBytes "+")) &&
      f.word.length > 1 then
    let oCount := (f.word.drop 1).foldl (fun n b => if b == 111 then n + 1 else n) 0
    if oCount > 0 then (false, { f with argMode := .setOptArg oCount })
    else (false, f)
  else if f.word == asciiBytes "+" then
    (false, f)
  else ({ f with argMode := .setArgs }.recordPosArg)

private def parseDecNat? (bs : Bytes) : Option Nat :=
  if bs.isEmpty || bs.length > 4 || !isDigitsOnly bs then none
  else if bs.length > 1 && bs.head? == some 48 then none
  else some (bs.foldl (fun acc b => acc * 10 + (b.toNat - 48)) 0)

private abbrev BraceTok := UInt8 × Bool

private def natRangeBytesStep (n1 n2 step : Nat) : List (List BraceTok) :=
  if n1 ≤ n2 then
    (List.range ((n2 - n1) / step + 1)).map fun k =>
      (natToBytes (n1 + k * step)).map (·, false)
  else
    (List.range ((n1 - n2) / step + 1)).map fun k =>
      (natToBytes (n1 - k * step)).map (·, false)

private def charRangeBytesStep (c1 c2 : UInt8) (step : Nat) : List (List BraceTok) :=
  if c1 ≤ c2 then
    (List.range ((c2.toNat - c1.toNat) / step + 1)).map fun k =>
      [((c1.toNat + k * step).toUInt8, false)]
  else
    (List.range ((c1.toNat - c2.toNat) / step + 1)).map fun k =>
      [((c1.toNat - k * step).toUInt8, false)]

private def hasTopCommaTok (depth : Nat) : List BraceTok → Bool
  | [] => false
  | (123, false) :: rest => hasTopCommaTok (depth + 1) rest
  | (125, false) :: rest => hasTopCommaTok (depth - 1) rest
  | (44, false) :: rest => if depth == 0 then true else hasTopCommaTok depth rest
  | _ :: rest => hasTopCommaTok depth rest

private def splitTopCommaTokGo (depth : Nat) (curRev : List BraceTok) (accRev : List (List BraceTok)) :
    List BraceTok → List (List BraceTok)
  | [] => (curRev.reverse :: accRev).reverse
  | (123, false) :: rest => splitTopCommaTokGo (depth + 1) ((123, false) :: curRev) accRev rest
  | (125, false) :: rest => splitTopCommaTokGo (depth - 1) ((125, false) :: curRev) accRev rest
  | (44, false) :: rest =>
    if depth == 0 then splitTopCommaTokGo 0 [] (curRev.reverse :: accRev) rest
    else splitTopCommaTokGo depth ((44, false) :: curRev) accRev rest
  | t :: rest => splitTopCommaTokGo depth (t :: curRev) accRev rest

private def splitCommaBranchesTok (inner : List BraceTok) : Option (List (List BraceTok)) :=
  if hasTopCommaTok 0 inner then some (splitTopCommaTokGo 0 [] [] inner) else none

private def splitDotDot? (pfxRev : Bytes) : Bytes → Option (Bytes × Bytes)
  | [] => none
  | 46 :: 46 :: rest => some (pfxRev.reverse, rest)
  | b :: rest => splitDotDot? (b :: pfxRev) rest

private def parseRangeStep (bs : Bytes) : Option Nat :=
  let digits := match bs with
    | 43 :: rest => rest
    | 45 :: rest => rest
    | _ => bs
  match parseDecNat? digits with
  | some n => if digits.length ≤ 4 then some (Nat.max n 1) else none
  | none => none

private def isAsciiLowerB (b : UInt8) : Bool := 97 ≤ b && b ≤ 122
private def isAsciiUpperB (b : UInt8) : Bool := 65 ≤ b && b ≤ 90

private def splitBraceBranches (inner : List BraceTok) : Option (List (List BraceTok)) :=
  match splitCommaBranchesTok inner with
  | some branches => some branches
  | none =>
    if inner.any (·.2) then none
    else
      let raw := inner.map Prod.fst
      match splitDotDot? [] raw with
      | none => none
      | some (lhs, after1) =>
        let parsed := match splitDotDot? [] after1 with
          | some (rhs, rest) =>
            match splitDotDot? [] rest with
            | some _ => none
            | none => (parseRangeStep rest).map (rhs, ·)
          | none => some (after1, 1)
        match parsed with
        | none => none
        | some (rhs, step) =>
          match lhs, rhs with
          | [c1], [c2] =>
            if (isAsciiLowerB c1 && isAsciiLowerB c2) || (isAsciiUpperB c1 && isAsciiUpperB c2) then
              some (charRangeBytesStep c1 c2 step)
            else none
          | _, _ =>
            match parseDecNat? lhs, parseDecNat? rhs with
            | some n1, some n2 =>
              let diff := if n1 ≤ n2 then n2 - n1 else n1 - n2
              if diff / step ≤ 32 then some (natRangeBytesStep n1 n2 step) else none
            | _, _ => none

private def findCloseBraceGo (depth : Nat) (hasSep : Bool) (accRev : List BraceTok) :
    List BraceTok → Option (List BraceTok × List BraceTok)
  | [] => none
  | (123, false) :: rest => findCloseBraceGo (depth + 1) hasSep ((123, false) :: accRev) rest
  | (125, false) :: rest =>
    if depth == 1 then
      if hasSep then some (accRev.reverse, rest) else none
    else findCloseBraceGo (depth - 1) hasSep ((125, false) :: accRev) rest
  | (44, false) :: rest => findCloseBraceGo depth (hasSep || depth == 1) ((44, false) :: accRev) rest
  | (46, false) :: (46, false) :: rest =>
    findCloseBraceGo depth (hasSep || depth == 1) ((46, false) :: (46, false) :: accRev) rest
  | t :: rest => findCloseBraceGo depth hasSep (t :: accRev) rest

private def findFirstBraceGroupGo (pfxRev : List BraceTok) :
    List BraceTok → Option (List BraceTok × List BraceTok × List BraceTok)
  | [] => none
  | (123, false) :: rest =>
    match findCloseBraceGo 1 false [] rest with
    | some (inner, sfx) => some (pfxRev.reverse, inner, sfx)
    | none => findFirstBraceGroupGo ((123, false) :: pfxRev) rest
  | t :: rest => findFirstBraceGroupGo (t :: pfxRev) rest

private def expandBraceWordsGo : Nat → Bool → List (List BraceTok) → List (List BraceTok) → Option (List Bytes)
  | 0, _, _, _ => none
  | _ + 1, expandedAny, [], accRev =>
    if expandedAny then some (accRev.reverse.map (·.map Prod.fst)) else none
  | fuel + 1, expandedAny, w :: rest, accRev =>
    if accRev.length ≥ 64 then none
    else match findFirstBraceGroupGo [] w with
      | none => expandBraceWordsGo fuel expandedAny rest (w :: accRev)
      | some (pfx, inner, sfx) =>
        match splitBraceBranches inner with
        | none => none
        | some branches =>
          if accRev.length + rest.length + branches.length > 64 then none
          else
            let expanded := branches.map fun br => pfx ++ br ++ sfx
            expandBraceWordsGo fuel true (expanded ++ rest) accRev

private def expandBraceWords (toks : List BraceTok) : Option (List Bytes) :=
  expandBraceWordsGo 128 false [toks] []

private def splitFirstEq? (pfxRev : Bytes) : Bytes → Option (Bytes × Bytes)
  | [] => none
  | 61 :: rest => some (pfxRev.reverse, rest)
  | b :: rest => splitFirstEq? (b :: pfxRev) rest

private def Frame.recordAssignLhsDv (f : Frame) (stack : List Frame) (lhsRaw : Bytes) (dv : DashVSub) : Frame :=
  let isPlus := lhsRaw.getLast? == some 43
  let hasSubscript := lhsRaw.contains 91
  let lhs := extractAssignVarName lhsRaw
  let (prev, prevIndexed) := lookupAssignedVar f stack lhs
  if hasSubscript || prevIndexed then
    f.recordAssignVar lhs (DashVSub.combineBoth prev dv) true false
  else if isPlus then
    f.recordAssignVar lhs (prev.merge dv) false false
  else
    f.recordAssignVar lhs dv false false

private def Frame.recordAssign (f : Frame) (stack : List Frame) : Frame :=
  if !f.isAssignRhs then f
  else
    let eq := f.word.findIdx (· == 61)
    if eq ≥ f.word.length then f
    else
      let lhsRaw := f.word.take eq
      let isPlus := lhsRaw.getLast? == some 43
      let hasSubscript := lhsRaw.contains 91
      let lhs := extractAssignVarName lhsRaw
      let f1 :=
        if lhs == asciiBytes "IFS" && !hasSubscript then
          f.recordIfsAssign stack isPlus (f.word.drop (eq + 1))
        else f
      let dv := if (f1.declArgs || f1.argMode == .assign) && f1.braceMayExpand then f1.wordDvBrace else f1.wordDv
      f1.recordAssignLhsDv stack lhsRaw dv

private def Frame.recordBraceAssigns (f : Frame) (stack : List Frame) : Bool × Frame :=
  if !f.word.contains 61 then (false, f)
  else match expandBraceWords (f.word.zip f.wordQuoted) with
    | none => (true, f)
    | some words =>
      let lowerRhs := f.declArgs && f.declLower
      words.foldl (fun (acc : Bool × Frame) (ew : Bytes) =>
        if acc.1 then acc
        else match splitFirstEq? [] ew with
          | none => acc
          | some (lhsRaw, rhs) =>
            if !isValidAssignLhs lhsRaw then
              if acc.2.wordHadExpansion then (true, acc.2) else acc
            else
              let baseDv := if acc.2.wordHadExpansion then acc.2.wordDv else DashVSub.empty
              let dv := rhs.foldl (fun d b => d.feedByte (if lowerRhs then toAsciiLowerB b else b)) baseDv
              (false, acc.2.recordAssignLhsDv stack lhsRaw dv)
      ) (false, f)

private def stripLeadingZeros : Bytes → Bytes
  | 48 :: rest => stripLeadingZeros rest
  | bs => bs

private def normalizeParamLookupName (name : Bytes) : Bytes :=
  if !name.isEmpty && name.all isDigitB then
    let stripped := stripLeadingZeros name
    if stripped.isEmpty then name else stripped
  else name

private def popFrame (cur : Frame) (stack : List Frame) : Frame × List Frame :=
  match stack with
  | parent :: outer =>
    let isExp := match cur.delim with
      | .cmdSub | .arith | .paramSub _ => true
      | _ => false
    let isSub := match cur.delim with
      | .cmdSub | .paramSub _ => true
      | _ => false
    let parentInDouble := parent.quote == .double || match parent.delim with | .paramSub true => true | _ => false
    let isSplitExp := match cur.delim with
      | .cmdSub | .arith => !parentInDouble
      | .paramSub inDouble => !inDouble || cur.paramAtSub
      | _ => false
    let propagateParamAt := match parent.delim, cur.delim with
      | .paramSub _, .paramSub _ => cur.paramAtSub
      | _, _ => false
    let varDv := match cur.delim with
      | .paramSub _ =>
        if cur.paramName.isEmpty then DashVSub.empty
        else (lookupAssignedVar parent outer (normalizeParamLookupName cur.paramName)).1
      | _ => DashVSub.empty
    let ifsDv := match cur.delim with
      | .paramSub _ =>
        if cur.paramStarSub then (lookupIfs parent outer).1
        else DashVSub.empty
      | _ => DashVSub.empty
    let dv := match cur.delim with
      | .paramSub _ => DashVSub.combineBoth (DashVSub.combineBoth varDv ifsDv) cur.subDv
      | _ => cur.subDv
    let parentIsSub := match parent.delim with
      | .cmdSub | .paramSub _ | .caseBody => true
      | _ => false
    let p0 :=
      match cur.delim with
      | .paramSub _ =>
        let p0a : Frame := cur.assignVars.foldl (fun (acc : Frame) (e : Bytes × DashVSub × Bool) => acc.recordAssignVar e.1 e.2.1 e.2.2 false) parent
        let p : Frame := { p0a with
          ifsSep := p0a.ifsSep.join cur.ifsSep
          ifsMayEmpty := p0a.ifsMayEmpty || cur.ifsMayEmpty }
        let p1 : Frame :=
          if cur.paramAssignOp && cur.paramName == asciiBytes "IFS" then
            if cur.subHasDynExp then
              { p with ifsSep := p.ifsSep.join DashVSub.unknownIfs, ifsMayEmpty := true }
            else
              let sep : DashVSub := { dash := cur.subDv.dash, v := cur.subDv.v, bracket := cur.subDv.bracket }
              { p with
                ifsSep := p.ifsSep.join sep
                ifsMayEmpty := p.ifsMayEmpty || !cur.subSeenByte }
          else p
        if cur.paramAssignOp && isValidIdent cur.paramName then
          let assignDv := if isTildeEnvVar cur.paramName && cur.subHasDynExp then DashVSub.all else cur.subDv
          let (prev, prevIndexed) := lookupAssignedVar p1 outer cur.paramName
          let indexed := cur.paramSeenSub || prevIndexed
          let finalDv := if indexed then DashVSub.combineBoth prev assignDv else assignDv
          p1.recordAssignVar cur.paramName finalDv indexed false
        else p1
      | .caseBody | .casePattern =>
        let p : Frame := cur.assignVars.foldl (fun (acc : Frame) (p : Bytes × DashVSub × Bool) => acc.recordAssignVar p.1 p.2.1 p.2.2 false) parent
        let mergeSub := parent.delim == Delim.cmdSub || parent.delim == Delim.caseBody
        { p with
          ifsSep := p.ifsSep.join cur.ifsSep
          ifsMayEmpty := p.ifsMayEmpty || cur.ifsMayEmpty
          posMayDyn := p.posMayDyn || cur.posMayDyn
          subDv := if mergeSub then p.subDv.merge cur.subDv else p.subDv
          subHasDynExp := p.subHasDynExp || (mergeSub && cur.subHasDynExp) }
      | .arrayAssign =>
        let arrIdx := cur.arrIndexed || cur.arrAppend
        let p : Frame := cur.assignVars.foldl (fun (acc : Frame) (p : Bytes × DashVSub × Bool) =>
          let (dv, prevIdx) :=
            if cur.arrAppend then
              let (prev, pidx) := lookupAssignedVar parent outer p.1
              (DashVSub.combineBoth prev p.2.1, pidx)
            else (p.2.1, false)
          acc.recordAssignVar p.1 dv (p.2.2 || arrIdx || prevIdx) false) parent
        { p with
          ifsSep := p.ifsSep.join cur.ifsSep
          ifsMayEmpty := p.ifsMayEmpty || cur.ifsMayEmpty || cur.arrName == asciiBytes "IFS" }
      | .cond =>
        let p0a : Frame := cur.assignVars.foldl (fun (acc : Frame) (e : Bytes × DashVSub × Bool) => acc.recordAssignVar e.1 e.2.1 e.2.2 false) parent
        { p0a with
          ifsSep := p0a.ifsSep.join cur.ifsSep
          ifsMayEmpty := p0a.ifsMayEmpty || cur.ifsMayEmpty }
      | _ => parent
    let p1 := { p0 with
      inWord := p0.inWord || isExp
      wordHadExpansion := p0.wordHadExpansion || isExp
      wordHadDynExp := p0.wordHadDynExp || isExp
      wordHadSplitExp := p0.wordHadSplitExp || isSplitExp
      paramAtSub := p0.paramAtSub || propagateParamAt
      subHasDynExp := p0.subHasDynExp || (isExp && parentIsSub)
      wordDv := if isSub then p0.wordDv.merge dv else p0.wordDv
      wordDvBrace := if isSub then p0.wordDvBrace.merge dv else p0.wordDvBrace
      subDv := if isSub && parentIsSub then p0.subDv.merge dv else p0.subDv
      pendingHeredocs := p0.pendingHeredocs ++ cur.pendingHeredocs }
    (if isExp then p1.markArrSubOther.markIoVarNonSubBad else p1, outer)
  | [] => (cur, [])

/-- Rust の skip_word_may_expand。wrapper のオプション引数が展開で複数語や別の語になりうるか (引用符は区別しない) -/
private def skipWordMayExpand (w : Bytes) : Bool :=
  w.any (fun b => b == 42 || b == 63 || b == 91) ||
  (w.contains 123 && (w.contains 44 || containsB w [46, 46]))

private def optMatches (p : UInt8 → Bool) : Option UInt8 → Bool
  | some b => p b
  | none => false

private def finishWord (f : Frame) (stack : List Frame) : Bool × Frame × List Frame :=
  if !f.inWord then (false, f, stack)
  else if f.skipRedirWord then
    let c := f.clearWord
    (false, { c with skipRedirWord := false }, stack)
  else if f.skipWrapperArg then
    if skipWordMayExpand f.word then (true, f, stack)
    else
      let c := f.clearWord
      (false, { c with skipWrapperArg := false, repl := if f.replNext then f.word else f.repl, replNext := false }, stack)
  else if f.delim == .caseWord then
    (false, { f.clearWord with delim := .caseIn }, stack)
  else if f.delim == .caseIn then
    if !f.wordHadQuotes && f.word == asciiBytes "in" then
      (false, { f.clearWord with delim := .casePattern }, stack)
    else
      (true, f, stack)
  else if f.delim == .casePattern then
    if !f.wordHadQuotes && f.word == asciiBytes "esac" then
      let (next, outer) := popFrame f.clearWord stack
      (false, next, outer)
    else
      (false, f.clearWord, stack)
  else if f.delim == .cond then
    if !f.wordHadQuotes && f.word == asciiBytes "]]" then
      if f.parenDepth > 0 then (true, f, stack)
      else
        let (next, outer) := popFrame f.clearWord stack
        (false, next, outer)
    else if !f.wordHadQuotes && isCondArithOp f.word then
      (true, f, stack)
    else if f.argMode == .testVar then
      if f.varArgIsOpaque then (true, f, stack)
      else (false, { f.clearWord with argMode := .none }, stack)
    else if !f.wordHadQuotes && f.word == asciiBytes "-v" then
      (false, { f.clearWord with argMode := .testVar }, stack)
    else
      (false, f.clearWord, stack)
  else if f.delim == .caseBody && f.cmdPos && !f.wordHadQuotes && f.word == asciiBytes "esac" then
    let (next, outer) := popFrame f.clearWord stack
    (false, next, outer)
  else if f.cmdPos then
    if f.expectFuncName then
      if f.wordHasGlob || (f.wordHasBracket && f.word != asciiBytes "[" && f.word != asciiBytes "[[") then
        (true, f, stack)
      else
        (false, { f.clearWord with cmdPos := true, expectFuncName := false }, stack)
    else if f.isAssignRhs then
      -- Rust の同じ箇所。`=` の位置までに始まる置換文字列の出現だけを見る (値側は透明)
      if !f.repl.isEmpty && containsB (f.word.take (f.word.findIdx (· == 61) + f.repl.length)) f.repl then
        (true, f, stack)
      else
        (false, (f.recordAssign stack).clearWord, stack)
    else if f.wordHasGlob then
      (true, f, stack)
    else if f.wordHasBracket && f.word != asciiBytes "[" && f.word != asciiBytes "[[" then
      (true, f, stack)
    else if !f.repl.isEmpty && containsB f.word f.repl then
      (true, f, stack)
    else if !f.wordHadQuotes && f.word == asciiBytes "[[" then
      let parent := { f.clearWord with cmdPos := false, wrapper := .none, wrapperEndFlags := false }
      let (child, parent') := parent.pushCarryHeredocs .cond
      (false, child, parent' :: stack)
    else if !f.wordHadQuotes && f.word == asciiBytes "case" then
      let parent := { f.clearWord with cmdPos := false, wrapper := .none, wrapperEndFlags := false }
      let (child, parent') := parent.pushCarryHeredocs .caseWord
      (false, child, parent' :: stack)
    else if !f.wordHadQuotes && (f.wrapper == .none || f.wrapper == .time) && f.word == asciiBytes "function" then
      (false, { f.clearWord with cmdPos := true, wrapper := .none, wrapperEndFlags := false, expectFuncName := true }, stack)
    else if !f.wordHadQuotes && cmdKeywords.contains f.word then
      (false, f.clearWord, stack)
    else
      let base := basenameB f.word
      let c := f.clearWord
      if f.word == asciiBytes "." || opaqueCmds.contains base then
        (true, f, stack)
      else if f.wrapper != .none && !f.wrapperEndFlags && f.word.head? == some 45 then
        if f.word == asciiBytes "--" then
          (false, { c with cmdPos := true, wrapperEndFlags := true }, stack)
        else
          match checkWrapperFlag f.wrapper f.word with
          | none => (true, f, stack)
          | some skip =>
            -- Rust の sets_repl。置換文字列は 1 本しか持たないので、2 本目の指定は opaque にする
            let setsRepl :=
              f.word == asciiBytes "-I" || f.word == asciiBytes "-J" || f.word == asciiBytes "--replace" ||
              startsWithB f.word (asciiBytes "--replace=") || startsWithB f.word (asciiBytes "-I")
            if f.wrapper == .xargs && setsRepl && !f.repl.isEmpty then
              (true, f, stack)
            else
              let c' :=
                if f.wrapper == .xargs then
                  if f.word == asciiBytes "-I" || f.word == asciiBytes "-J" then { c with replNext := true }
                  else if f.word == asciiBytes "--replace" then { c with repl := asciiBytes "{}" }
                  else if startsWithB f.word (asciiBytes "--replace=") then { c with repl := f.word.drop 10 }
                  else if startsWithB f.word (asciiBytes "-I") then { c with repl := f.word.drop 2 }
                  else c
                else c
              (false, { c' with cmdPos := true, skipWrapperArg := skip }, stack)
      else if f.wrapper == .timeoutDur then
        (false, { c with cmdPos := true, wrapper := .generic, wrapperEndFlags := false }, stack)
      else if f.wrapper != .none && f.word.contains 61 then
        (false, { c with cmdPos := true }, stack)
      else
        if (f.wrapper == .none || f.wrapper == .time) && !f.wordHadQuotes &&
            (f.word == asciiBytes "for" || f.word == asciiBytes "select") then
          (false, { c with cmdPos := false, wrapper := .none, wrapperEndFlags := false,
                           argMode := .forVar, forVar := [] }, stack)
        else
          let wk := wrapperOf base
          if wk != .none then
            (false, { c with cmdPos := true, wrapper := wk, wrapperEndFlags := false,
                             usedXargs := f.usedXargs || wk == .xargs }, stack)
          else
            let isDecl := base == asciiBytes "declare" || base == asciiBytes "typeset" || base == asciiBytes "local"
            let nextArgMode : ArgMode :=
              if base == asciiBytes "printf" then .printfOpt
              else if base == asciiBytes "read" then .readOpt
              else if base == asciiBytes "unset" then .unsetOpt
              else if base == asciiBytes "test" || base == asciiBytes "[" then .test
              else if base == asciiBytes "wait" then .waitOpt
              else if base == asciiBytes "export" || base == asciiBytes "readonly" then .assign
              else if base == asciiBytes "set" then .setOpt
              else .none
            (false, { c with cmdPos := false, wrapper := .none, wrapperEndFlags := false,
                             declCmd := isDecl, declArgs := isDecl, declInt := false, declLower := false,
                             argMode := nextArgMode, setIdx := 0,
                             inFind := f.inFind || base == findCmdBytes }, stack)
  else
    if f.delim == .arrayAssign && f.arrSub == .bad then
      (true, f, stack)
    else if f.declArgs && !f.isAssignRhs && f.word.contains 91 &&
        (f.wordHadQuotes || !isValidAssignLhs f.word) then
      (true, f, stack)
    else
      let hasGlobOrBracket := f.wordHasGlob || f.wordHasBracket
      let opDecl :=
        if f.declCmd && !f.isAssignRhs then
          let globMayDash :=
            hasGlobOrBracket &&
            (startsWithB f.word (asciiBytes "-") ||
              !optMatches (fun b => isIdentCharB b || b == 43) f.word.head?)
          (startsWithB f.word (asciiBytes "-") && (f.word.drop 1).contains 110) ||
          globMayDash || f.braceMayExpand
        else false
      if opDecl then
        (true, f, stack)
      else
        let nextDeclInt :=
          if f.declCmd && !f.isAssignRhs && !hasGlobOrBracket then
            if startsWithB f.word (asciiBytes "+") && (f.word.drop 1).contains 105 then false
            else if (startsWithB f.word (asciiBytes "-") && (f.word.drop 1).contains 105) ||
                ((startsWithB f.word (asciiBytes "-") || startsWithB f.word (asciiBytes "+")) &&
                  (f.word.drop 1).contains 73) then true
            else f.declInt
          else f.declInt
        let nextDeclLower :=
          if f.declCmd && !f.isAssignRhs && !hasGlobOrBracket then
            if startsWithB f.word (asciiBytes "+") && (f.word.drop 1).contains 108 then false
            else if startsWithB f.word (asciiBytes "-") && (f.word.drop 1).contains 108 then true
            else f.declLower
          else f.declLower
        let clearDeclCmd :=
          f.declCmd &&
          (f.isAssignRhs ||
           (!hasGlobOrBracket &&
            (f.word == asciiBytes "--" || f.word.length ≤ 1 ||
             !(startsWithB f.word (asciiBytes "-") || startsWithB f.word (asciiBytes "+")))))
        let declBraceIfs := (f.declArgs || f.argMode == .assign) && !f.isAssignRhs && f.braceMayExpand
        let f1a := { f with
          declCmd := if clearDeclCmd then false else f.declCmd,
          declInt := nextDeclInt,
          declLower := nextDeclLower,
          ifsSep := if declBraceIfs then f.ifsSep.join DashVSub.unknownIfs else f.ifsSep,
          ifsMayEmpty := f.ifsMayEmpty || declBraceIfs || (f.declArgs && !f.isAssignRhs && f.word == asciiBytes "IFS") }
        let (opBraceAssign, f1) := if declBraceIfs then f1a.recordBraceAssigns stack else (false, f1a)
        let opDeclInt :=
          if opBraceAssign then true
          else if f1.declArgs && f1.declInt then
            if f1.isAssignRhs then
              !isSafeIntRhs f1.word f1.wordHadQuotes f1.wordHadExpansion
            else if !f1.declCmd && f1.word != asciiBytes "--" then
              true
            else if f1.declCmd && f1.word != asciiBytes "--" &&
                !(startsWithB f1.word (asciiBytes "-") || startsWithB f1.word (asciiBytes "+")) then
              true
            else false
          else false
        if opDeclInt then
          (true, f, stack)
        else
          let (opArg, f2) := match f1.argMode with
            | .none | .assign => (false, f1)
            | .printfOpt =>
              match printfFlag f1.word f1.wordHadExpansion f1.wordHasGlob f1.wordHasBracket f1.braceMayExpand with
              | some (true, _) => (true, f1)
              | some (false, next) =>
                let f1' := if f1.word == asciiBytes "-vIFS" then
                  { f1 with ifsSep := f1.ifsSep.join DashVSub.unknownIfs, ifsMayEmpty := true } else f1
                let f1'' := if startsWithB f1'.word (asciiBytes "-v") then
                  f1'.recordTildeEnvIfMatch (f1'.word.drop 2) else f1'
                (false, { f1'' with argMode := next })
              | none =>
                if f1.wordHadExpansion || f1.wordHasGlob || f1.wordHasBracket || f1.braceMayExpand then
                  let dv := if f1.braceMayExpand then f1.wordDvBrace else f1.wordDv
                  if f1.wordHasGlob || dv.dashVBracket ||
                      (f1.wordHasBracket && (f1.word.filter (· == 91)).length ≥ 2) ||
                      ((f1.wordHadExpansion || f1.braceMayExpand) && f1.word.contains 91) then
                    (true, f1)
                  else
                    let f1' := if dv.dashV then f1.recordAllTildeEnvs else f1
                    (false, { f1' with
                      ifsSep := f1'.ifsSep.join DashVSub.unknownIfs,
                      ifsMayEmpty := true,
                      argMode := .printfMaybe })
                else (false, { f1 with argMode := .none })
            | .printfVar =>
              if f1.varArgIsOpaque then (true, f1)
              else
                let f1' := if f1.word == asciiBytes "IFS" then
                  { f1 with ifsSep := f1.ifsSep.join DashVSub.unknownIfs, ifsMayEmpty := true } else f1
                let f1'' := f1'.recordTildeEnvIfMatch f1'.word
                (false, { f1'' with argMode := .printfOpt })
            | .printfMaybe =>
              match printfFlag f1.word f1.wordHadExpansion f1.wordHasGlob f1.wordHasBracket f1.braceMayExpand with
              | some (true, _) => (true, f1)
              | some (false, next) =>
                let f1' := if f1.word == asciiBytes "-vIFS" then
                  { f1 with ifsSep := f1.ifsSep.join DashVSub.unknownIfs, ifsMayEmpty := true } else f1
                let f1'' := if startsWithB f1'.word (asciiBytes "-v") then
                  f1'.recordTildeEnvIfMatch (f1'.word.drop 2) else f1'
                (false, { f1'' with argMode := next })
              | none =>
                if f1.varArgIsOpaque then (true, f1)
                else
                  let f1' := if f1.word == asciiBytes "IFS" then
                    { f1 with ifsSep := f1.ifsSep.join DashVSub.unknownIfs, ifsMayEmpty := true } else f1
                  let f1'' := f1'.recordTildeEnvIfMatch f1'.word
                  (false, { f1'' with argMode := .printfOpt })
            | .readOpt =>
              if f1.word == asciiBytes "--" then (false, { f1 with argMode := .readVars })
              else if startsWithB f1.word (asciiBytes "-") && f1.word.length > 1 then
                if f1.wordHadExpansion || f1.wordHasGlob || f1.wordHasBracket || f1.braceMayExpand then (true, f1)
                else match checkReadFlag f1.word with
                  | none => (true, f1)
                  | some .skipArg => (false, { f1 with argMode := .readSkipArg })
                  | some .arrVar => (false, { f1 with argMode := .readArrVar })
                  | some .none =>
                    let f1' := match readAttachedArrVar f1.word with
                      | some name =>
                        let f1a := if name == asciiBytes "IFS" then
                          { f1 with ifsSep := f1.ifsSep.join DashVSub.unknownIfs, ifsMayEmpty := true } else f1
                        f1a.recordTildeEnvIfMatch name
                      | none => f1
                    (false, f1')
              else
                if f1.varArgIsOpaque then (true, f1)
                else
                  let f1' := if f1.word == asciiBytes "IFS" then
                    { f1 with ifsSep := f1.ifsSep.join DashVSub.unknownIfs, ifsMayEmpty := true } else f1
                  let f1'' := f1'.recordTildeEnvIfMatch f1'.word
                  (false, { f1'' with argMode := .readVars })
            | .readSkipArg =>
              if (!f1.wordHadQuotes && f1.wordHadExpansion) || f1.wordHasGlob || f1.wordHasBracket || f1.braceMayExpand then
                (true, f1)
              else
                (false, { f1 with argMode := .readOpt })
            | .readArrVar =>
              if f1.varArgIsOpaque then (true, f1)
              else
                let f1' := if f1.word == asciiBytes "IFS" then
                  { f1 with ifsSep := f1.ifsSep.join DashVSub.unknownIfs, ifsMayEmpty := true } else f1
                let f1'' := f1'.recordTildeEnvIfMatch f1'.word
                (false, { f1'' with argMode := .readOpt })
            | .readVars =>
              if f1.varArgIsOpaque then (true, f1)
              else
                let f1' := if f1.word == asciiBytes "IFS" then
                  { f1 with ifsSep := f1.ifsSep.join DashVSub.unknownIfs, ifsMayEmpty := true } else f1
                let f1'' := f1'.recordTildeEnvIfMatch f1'.word
                (false, f1'')
            | .unsetOpt =>
              if f1.word == asciiBytes "--" then (false, { f1 with argMode := .unsetVars })
              else if startsWithB f1.word (asciiBytes "-") && f1.word.length > 1 then
                if f1.wordHadExpansion || f1.wordHasGlob || f1.braceMayExpand then (true, f1)
                else if (f1.word.drop 1).all (fun b => b == 102 || b == 118 || b == 110) then (false, f1)
                else (true, f1)
              else
                if f1.varArgIsOpaque then (true, f1)
                else
                  let f1' := if f1.word == asciiBytes "IFS" then { f1 with ifsMayEmpty := true } else f1
                  (false, { f1' with argMode := .unsetVars })
            | .unsetVars =>
              if f1.varArgIsOpaque then (true, f1)
              else
                let f1' := if f1.word == asciiBytes "IFS" then { f1 with ifsMayEmpty := true } else f1
                (false, f1')
            | .test =>
              if f1.word == asciiBytes "-v" then (false, { f1 with argMode := .testVar })
              else if f1.wordHadExpansion && !isTestBinop f1.word then (false, { f1 with argMode := .testMaybeOp })
              else (false, f1)
            | .testVar =>
              if f1.varArgIsOpaque then (true, f1)
              else (false, { f1 with argMode := .test })
            | .testMaybeOp =>
              if f1.word == asciiBytes "-v" then (false, { f1 with argMode := .testVar })
              else if !isTestBinop f1.word && f1.varArgIsOpaque then (true, f1)
              else (false, { f1 with argMode := .test })
            | .waitOpt =>
              match waitFlag f1.word f1.wordHadExpansion f1.wordHasGlob f1.braceMayExpand with
              | some (true, _) => (true, f1)
              | some (false, next) =>
                let f1' := if f1.word == asciiBytes "-pIFS" then { f1 with ifsMayEmpty := true } else f1
                (false, { f1' with argMode := next })
              | none =>
                if f1.wordHadExpansion || f1.wordHasGlob || f1.braceMayExpand then
                  (false, { f1 with ifsMayEmpty := true, argMode := .waitMaybe })
                else (false, f1)
            | .waitVar =>
              if f1.varArgIsOpaque then (true, f1)
              else
                let f1' := if f1.word == asciiBytes "IFS" then { f1 with ifsMayEmpty := true } else f1
                (false, { f1' with argMode := .waitOpt })
            | .waitMaybe =>
              match waitFlag f1.word f1.wordHadExpansion f1.wordHasGlob f1.braceMayExpand with
              | some (true, _) => (true, f1)
              | some (false, next) =>
                let f1' := if f1.word == asciiBytes "-pIFS" then { f1 with ifsMayEmpty := true } else f1
                (false, { f1' with argMode := next })
              | none =>
                if f1.varArgIsOpaque then (true, f1)
                else
                  let f1' := if f1.word == asciiBytes "IFS" then { f1 with ifsMayEmpty := true } else f1
                  (false, { f1' with argMode := .waitOpt })
            | .forVar =>
              (false, { f1 with forVar := f1.word, argMode := .forIn })
            | .forIn =>
              if !f1.wordHadQuotes && f1.word == asciiBytes "in" then
                (false, { f1 with argMode := .forList })
              else
                let f1' :=
                  if !f1.wordHadQuotes && f1.word == asciiBytes "do" then
                    let isCmd := match f1.delim with | .top | .cmdSub | .caseBody => true | _ => false
                    { f1.recordForPositional stack with cmdPos := isCmd }
                  else f1
                (false, { f1' with forVar := [], argMode := .none })
            | .forList =>
              let f1' :=
                if f1.forVar == asciiBytes "IFS" then
                  let isDyn := f1.wordHadDynExp || f1.wordHasGlob || f1.wordHasBracket || f1.braceMayExpand
                  f1.recordIfsRhs stack false isDyn f1.word
                else f1
              let dv := if f1'.braceMayExpand then f1'.wordDvBrace else f1'.wordDv
              (false, f1'.recordAssignVar f1'.forVar dv false false)
            | .setOpt =>
              f1.handleSetOpt
            | .setOptArg rem =>
              let mayExpand := f1.wordHadExpansion || f1.wordHasGlob || f1.wordHasBracket || f1.braceMayExpand
              if mayExpand then (true, f1)
              else if startsWithB f1.word (asciiBytes "-") || startsWithB f1.word (asciiBytes "+") then
                { f1 with argMode := .setOpt }.handleSetOpt
              else if rem ≤ 1 then
                (false, { f1 with argMode := .setOpt })
              else
                (false, { f1 with argMode := .setOptArg (rem - 1) })
            | .setArgs =>
              f1.recordPosArg
          if opArg then
            (true, f, stack)
          else if f2.inFind then
            let isTildeStack :=
              (startsWithB f2.word (asciiBytes "~+") || startsWithB f2.word (asciiBytes "~-")) &&
              isDigitsOnly (f2.word.drop 2)
            let hasEmptyBraceHyphen :=
              containsB f2.word (asciiBytes "}-") &&
              (containsB f2.word (asciiBytes "{,") || containsB f2.word (asciiBytes ",}") || containsB f2.word (asciiBytes ",,"))
            let hasBraceTilde :=
              containsB f2.word (asciiBytes "{~") || containsB f2.word (asciiBytes ",~") ||
              containsB f2.word (asciiBytes "}~") || containsB f2.word (asciiBytes "~{")
            if isFindExecFlag f2.word then
              (false, { f2.clearWord with cmdPos := true, findInExpr := true, findSkipArgs := 0 }, stack)
            else if !f2.wordHadQuotes &&
                (f2.word == asciiBytes "~" || f2.word == asciiBytes "~-" || f2.word == asciiBytes "~+" || isTildeStack) then
              (true, f2, stack)
            else if f2.wordHasBrace && (containsB f2.word [44] || containsB f2.word [46, 46]) &&
                (startsWithB f2.word (asciiBytes "-") || containsB f2.word (asciiBytes "{-") ||
                 containsB f2.word (asciiBytes ",-") || hasEmptyBraceHyphen || hasBraceTilde) then
              (true, f2, stack)
            else if f2.findSkipArgs > 0 then
              (false, { f2.clearWord with findSkipArgs := f2.findSkipArgs - 1 }, stack)
            else
              let isExprStart :=
                startsWithB f2.word (asciiBytes "-") ||
                f2.word == asciiBytes "!" || f2.word == asciiBytes "(" || f2.word == asciiBytes ")"
              if (f2.findInExpr || isExprStart) && !f2.repl.isEmpty && containsB f2.word f2.repl then
                (true, f2, stack)
              else
                (false, { f2.clearWord with findInExpr := true, findSkipArgs := findValueArgs f2.word }, stack)
          else
            let f3 :=
              if (f2.declArgs || f2.argMode == .assign) && f2.isAssignRhs then f2.recordAssign stack
              else if f2.delim == .arrayAssign && !f2.arrName.isEmpty then
                let nextIdx := f2.arrIndexed || f2.arrSub == .done || f2.arrSeenElem
                let f2' := { f2 with arrSeenElem := true, arrIndexed := nextIdx }
                let dv := if f2'.braceMayExpand then f2'.wordDvBrace else f2'.wordDv
                f2'.recordAssignVar f2.arrName dv nextIdx true
              else f2
            let f4 :=
              if (f3.delim == .cmdSub || f3.delim == .caseBody) && f3.braceMayExpand && f3.argMode != .forList then
                let s0 := f3.subDv.merge f3.wordDvBraceTilde
                let s1 := match expandBraceWords (f3.word.zip f3.wordQuoted) with
                  | none => s0
                  | some words =>
                    let joined := words.foldl (fun acc ew =>
                      let wDv := ew.foldl (fun d b => d.feedByte b) DashVSub.empty
                      acc.join wDv) DashVSub.empty
                    s0.merge joined
                { f3 with subDv := s1 }
              else f3
            (false, f4.clearWord, stack)

private def finishRedirect (f : Frame) (stack : List Frame) : Bool × Frame × List Frame :=
  if !f.skipRedirWord && f.ioVarSub == .closedBrace then
    (true, f, stack)
  else if !f.skipRedirWord && f.inWord && !f.wordHadQuotes && (isIoNumber f.word || isIoVar f.word) then
    (false, f.clearWord, stack)
  else
    finishWord f stack

private def scanSingleQuoted (n : Nat) (acc : Bytes) : Bytes → Option (Bytes × Nat)
  | [] => none
  | 39 :: _ => some (acc, n + 1)
  | b :: rest => scanSingleQuoted (n + 1) (acc ++ [b]) rest

private def scanDoubleQuotedHeredoc (n : Nat) (acc : Bytes) : Bytes → Option (Bytes × Nat)
  | [] => none
  | 34 :: _ => some (acc, n + 1)
  | 92 :: _ => none
  | 36 :: _ => none
  | 96 :: _ => none
  | b :: rest => scanDoubleQuotedHeredoc (n + 1) (acc ++ [b]) rest

private def parseHeredocDelimGo (fuel n : Nat) (delim : Bytes) (quoted started : Bool) (bs : Bytes) :
    Option (Bytes × Bool × Nat) :=
  match fuel with
  | 0 => none
  | fuel + 1 =>
    match bs with
    | [] => if delim.isEmpty then none else some (delim, quoted, n)
    | 39 :: rest =>
      match scanSingleQuoted (n + 1) [] rest with
      | none => none
      | some (chunk, n') =>
        parseHeredocDelimGo fuel n' (delim ++ chunk) true true (rest.drop (n' - (n + 1)))
    | 34 :: rest =>
      match scanDoubleQuotedHeredoc (n + 1) [] rest with
      | none => none
      | some (chunk, n') =>
        parseHeredocDelimGo fuel n' (delim ++ chunk) true true (rest.drop (n' - (n + 1)))
    | 92 :: b :: rest =>
      if b == 10 || b == 13 then none
      else parseHeredocDelimGo fuel (n + 2) (delim ++ [b]) true true rest
    | 92 :: [] => none
    | 36 :: _ => none
    | 96 :: _ => none
    | 35 :: rest =>
      if !started then none
      else parseHeredocDelimGo fuel (n + 1) (delim ++ [35]) quoted true rest
    | b :: rest =>
      if isSpaceB b || isSepB b then
        if delim.isEmpty then none else some (delim, quoted, n)
      else
        parseHeredocDelimGo fuel (n + 1) (delim ++ [b]) quoted true rest

private def skipSpacesCount (n : Nat) : Bytes → Nat × Bytes
  | 32 :: rest | 9 :: rest => skipSpacesCount (n + 1) rest
  | bs => (n, bs)

private def parseHeredocDelim (bs : Bytes) : Option (Bytes × Bool × Nat) :=
  let (sp, rest) := skipSpacesCount 0 bs
  parseHeredocDelimGo (rest.length + 1) sp [] false false rest

private def splitLineCount (n : Nat) (acc : Bytes) : Bytes → Bytes × Bool × Nat
  | [] => (acc, false, n)
  | 10 :: _ => (acc, true, n + 1)
  | b :: rest => splitLineCount (n + 1) (acc ++ [b]) rest

private def stripLeadingTabs : Bytes → Bytes
  | 9 :: rest => stripLeadingTabs rest
  | bs => bs

private def unquotedBodyHasOpaque : Bytes → Bool
  | [] => false
  | 92 :: 92 :: rest => unquotedBodyHasOpaque rest
  | [92] => true
  | 92 :: 13 :: [] => true
  | 92 :: _ :: rest => unquotedBodyHasOpaque rest
  | 36 :: 40 :: _ => true
  | 36 :: 123 :: _ => true
  | 36 :: 91 :: _ => true
  | 96 :: _ => true
  | _ :: rest => unquotedBodyHasOpaque rest

private def consumeOneHeredoc (fuel n : Nat) (hd : Heredoc) (bs : Bytes) : Option Nat :=
  match fuel with
  | 0 => none
  | fuel + 1 =>
    let (line, hasNl, nextN) := splitLineCount n [] bs
    let cmp := if hd.stripTabs then stripLeadingTabs line else line
    if cmp == hd.delim then some nextN
    else if !hasNl then none
    else if !hd.quoted && unquotedBodyHasOpaque line then none
    else consumeOneHeredoc fuel nextN hd (bs.drop (nextN - n))

private def consumeHeredocsGo (n : Nat) (hs : List Heredoc) (bs : Bytes) : Option Nat :=
  match hs with
  | [] => some n
  | hd :: restHs =>
    match consumeOneHeredoc (bs.length + 1) n hd bs with
    | none => none
    | some nextN => consumeHeredocsGo nextN restHs (bs.drop (nextN - n))

private def consumeHeredocs (hs : List Heredoc) (bs : Bytes) : Option Nat :=
  consumeHeredocsGo 0 hs bs

private def skipDigitsBracket (n : Nat) : Bytes → Option Nat
  | 93 :: _ => some (n + 1)
  | c :: r => if isDigitB c then skipDigitsBracket (n + 1) r else none
  | [] => none

private def isSafeArraySubscript : Bytes → Option Nat
  | 64 :: 93 :: _ => some 2
  | 42 :: 93 :: _ => some 2
  | d :: rest => if isDigitB d then skipDigitsBracket 1 rest else none
  | [] => none

private def safeBangArraySub : Bytes → Option UInt8
  | first :: tail =>
    if isIdentStartB first then
      match tail.dropWhile isIdentCharB with
      | 91 :: 64 :: 93 :: 125 :: _ => some 64
      | 91 :: 42 :: 93 :: 125 :: _ => some 42
      | _ => none
    else none
  | [] => none

private def isSafeBangParam : Bytes → Bool
  | 125 :: _ | 58 :: _ | 45 :: _ | 61 :: _ | 43 :: _ => true
  | 35 :: 58 :: _ | 35 :: 125 :: _ | 63 :: 58 :: _ | 63 :: 125 :: _ => true
  | bs => (safeBangArraySub bs).isSome

private def isTildeEnd (bs : Bytes) (_inAssignRhs inParamSub inBrace : Bool) : Bool :=
  match (skipCont bs).head? with
  | none => true
  | some 47 | some 58 => true
  | some b =>
    isSpaceB b || isSepB b ||
    ((inParamSub || inBrace) && b == 125) || (inBrace && (b == 123 || b == 44))

private def tildeVarName (bs : Bytes) (inAssignRhs inParamSub inBrace : Bool) : Option Bytes :=
  match skipCont bs with
  | 45 :: rest => if isTildeEnd rest inAssignRhs inParamSub inBrace then some (asciiBytes "OLDPWD") else none
  | 43 :: rest => if isTildeEnd rest inAssignRhs inParamSub inBrace then some (asciiBytes "PWD") else none
  | after => if isTildeEnd after inAssignRhs inParamSub inBrace then some (asciiBytes "HOME") else none

private inductive BraceQuote where
  | none
  | single
  | double
  | ansiC
deriving Repr, DecidableEq

private def scanBraceTokensGo (q : BraceQuote) (hadQuoteByte : Bool) (braceDepth : Nat)
    (stopAtBraceEnd : Bool) (ctxStack : List (UInt8 × BraceQuote)) (accRev : List BraceTok) :
    Bytes → List BraceTok
  | [] => accRev.reverse
  | bs =>
    match q with
    | .single =>
      match bs with
      | [] => accRev.reverse
      | 39 :: rest =>
        let acc1 := if ctxStack.isEmpty && !hadQuoteByte then (0, true) :: accRev else accRev
        scanBraceTokensGo .none hadQuoteByte braceDepth stopAtBraceEnd ctxStack acc1 rest
      | b :: rest =>
        let acc1 := if ctxStack.isEmpty then (b, true) :: accRev else accRev
        scanBraceTokensGo .single true braceDepth stopAtBraceEnd ctxStack acc1 rest
    | .ansiC =>
      match bs with
      | [] => accRev.reverse
      | 92 :: b :: rest =>
        let acc1 := if ctxStack.isEmpty then (b, true) :: accRev else accRev
        scanBraceTokensGo .ansiC true braceDepth stopAtBraceEnd ctxStack acc1 rest
      | 39 :: rest =>
        let acc1 := if ctxStack.isEmpty && !hadQuoteByte then (0, true) :: accRev else accRev
        scanBraceTokensGo .none hadQuoteByte braceDepth stopAtBraceEnd ctxStack acc1 rest
      | b :: rest =>
        let acc1 := if ctxStack.isEmpty then (b, true) :: accRev else accRev
        scanBraceTokensGo .ansiC true braceDepth stopAtBraceEnd ctxStack acc1 rest
    | .double =>
      match bs with
      | [] => accRev.reverse
      | 92 :: 13 :: 10 :: rest => scanBraceTokensGo .double hadQuoteByte braceDepth stopAtBraceEnd ctxStack accRev rest
      | 92 :: 10 :: rest => scanBraceTokensGo .double hadQuoteByte braceDepth stopAtBraceEnd ctxStack accRev rest
      | 92 :: b :: rest =>
        let acc1 := if ctxStack.isEmpty then (b, true) :: accRev else accRev
        scanBraceTokensGo .double true braceDepth stopAtBraceEnd ctxStack acc1 rest
      | 34 :: rest =>
        let acc1 := if ctxStack.isEmpty && !hadQuoteByte then (0, true) :: accRev else accRev
        scanBraceTokensGo .none hadQuoteByte braceDepth stopAtBraceEnd ctxStack acc1 rest
      | 36 :: 40 :: rest =>
        let acc1 := if ctxStack.isEmpty then (36, true) :: accRev else accRev
        scanBraceTokensGo .none true braceDepth stopAtBraceEnd ((41, .double) :: ctxStack) acc1 rest
      | 36 :: 123 :: rest =>
        let acc1 := if ctxStack.isEmpty then (36, true) :: accRev else accRev
        scanBraceTokensGo .none true braceDepth stopAtBraceEnd ((125, .double) :: ctxStack) acc1 rest
      | b :: rest =>
        let acc1 := if ctxStack.isEmpty then (b, true) :: accRev else accRev
        scanBraceTokensGo .double true braceDepth stopAtBraceEnd ctxStack acc1 rest
    | .none =>
      match ctxStack with
      | (topClose, prevQ) :: restStack =>
        match bs with
        | [] => accRev.reverse
        | 92 :: 13 :: 10 :: rest => scanBraceTokensGo .none hadQuoteByte braceDepth stopAtBraceEnd ctxStack accRev rest
        | 92 :: 10 :: rest => scanBraceTokensGo .none hadQuoteByte braceDepth stopAtBraceEnd ctxStack accRev rest
        | 92 :: _ :: rest => scanBraceTokensGo .none hadQuoteByte braceDepth stopAtBraceEnd ctxStack accRev rest
        | 39 :: rest => scanBraceTokensGo .single true braceDepth stopAtBraceEnd ctxStack accRev rest
        | 34 :: rest => scanBraceTokensGo .double true braceDepth stopAtBraceEnd ctxStack accRev rest
        | 36 :: 39 :: rest => scanBraceTokensGo .ansiC true braceDepth stopAtBraceEnd ctxStack accRev rest
        | 36 :: 34 :: rest => scanBraceTokensGo .double true braceDepth stopAtBraceEnd ctxStack accRev rest
        | 36 :: 40 :: rest => scanBraceTokensGo .none hadQuoteByte braceDepth stopAtBraceEnd ((41, .none) :: ctxStack) accRev rest
        | 36 :: 123 :: rest => scanBraceTokensGo .none hadQuoteByte braceDepth stopAtBraceEnd ((125, .none) :: ctxStack) accRev rest
        | b :: rest =>
          if b == 40 && topClose == 41 then
            scanBraceTokensGo .none hadQuoteByte braceDepth stopAtBraceEnd ((41, .none) :: ctxStack) accRev rest
          else if b == 123 && topClose == 125 then
            scanBraceTokensGo .none hadQuoteByte braceDepth stopAtBraceEnd ((125, .none) :: ctxStack) accRev rest
          else if b == topClose then
            scanBraceTokensGo prevQ true braceDepth stopAtBraceEnd restStack accRev rest
          else
            scanBraceTokensGo .none hadQuoteByte braceDepth stopAtBraceEnd ctxStack accRev rest
      | [] =>
        match bs with
        | [] => accRev.reverse
        | 92 :: 13 :: 10 :: rest => scanBraceTokensGo .none hadQuoteByte braceDepth stopAtBraceEnd [] accRev rest
        | 92 :: 10 :: rest => scanBraceTokensGo .none hadQuoteByte braceDepth stopAtBraceEnd [] accRev rest
        | 92 :: b :: rest => scanBraceTokensGo .none hadQuoteByte braceDepth stopAtBraceEnd [] ((b, true) :: accRev) rest
        | [92] => accRev.reverse
        | 39 :: rest => scanBraceTokensGo .single false braceDepth stopAtBraceEnd [] accRev rest
        | 34 :: rest => scanBraceTokensGo .double false braceDepth stopAtBraceEnd [] accRev rest
        | 36 :: 39 :: rest => scanBraceTokensGo .ansiC false braceDepth stopAtBraceEnd [] accRev rest
        | 36 :: 34 :: rest => scanBraceTokensGo .double false braceDepth stopAtBraceEnd [] accRev rest
        | 36 :: 40 :: rest => scanBraceTokensGo .none hadQuoteByte braceDepth stopAtBraceEnd [(41, .none)] ((36, true) :: accRev) rest
        | 36 :: 123 :: rest => scanBraceTokensGo .none hadQuoteByte braceDepth stopAtBraceEnd [(125, .none)] ((36, true) :: accRev) rest
        | b :: rest =>
          if isSpaceB b || isSepB b then accRev.reverse
          else if stopAtBraceEnd && braceDepth == 0 && (b == 44 || b == 125) then accRev.reverse
          else if b == 123 then scanBraceTokensGo .none hadQuoteByte (braceDepth + 1) stopAtBraceEnd [] ((123, false) :: accRev) rest
          else if b == 125 then scanBraceTokensGo .none hadQuoteByte (braceDepth - 1) stopAtBraceEnd [] ((125, false) :: accRev) rest
          else scanBraceTokensGo .none hadQuoteByte braceDepth stopAtBraceEnd [] ((b, false) :: accRev) rest

private structure BraceTilde where
  empty : Bool
  slashOrColon : Bool
  home : Bool
  dash : Bool
  oldpwd : Bool
  plus : Bool
  pwd : Bool
deriving Repr, DecidableEq

private def BraceTilde.btEmpty : BraceTilde :=
  { empty := true, slashOrColon := false, home := false, dash := false, oldpwd := false, plus := false, pwd := false }

private def BraceTilde.btOther : BraceTilde :=
  { empty := false, slashOrColon := false, home := false, dash := false, oldpwd := false, plus := false, pwd := false }

private def BraceTilde.btAll : BraceTilde :=
  { empty := true, slashOrColon := true, home := true, dash := true, oldpwd := true, plus := true, pwd := true }

private def BraceTilde.seq (a b : BraceTilde) : BraceTilde :=
  { empty := a.empty && b.empty
    slashOrColon := a.slashOrColon || (a.empty && b.slashOrColon)
    home := a.home || (a.empty && b.home)
    dash := (a.dash && b.empty) || (a.empty && b.dash)
    oldpwd := a.oldpwd || (a.empty && b.oldpwd) || (a.dash && b.slashOrColon)
    plus := (a.plus && b.empty) || (a.empty && b.plus)
    pwd := a.pwd || (a.empty && b.pwd) || (a.plus && b.slashOrColon) }

private def BraceTilde.join (a b : BraceTilde) : BraceTilde :=
  { empty := a.empty || b.empty
    slashOrColon := a.slashOrColon || b.slashOrColon
    home := a.home || b.home
    dash := a.dash || b.dash
    oldpwd := a.oldpwd || b.oldpwd
    plus := a.plus || b.plus
    pwd := a.pwd || b.pwd }

private def evalBraceLit : List BraceTok → BraceTilde
  | [] => BraceTilde.btEmpty
  | (_, true) :: _ => BraceTilde.btOther
  | (47, false) :: _ | (58, false) :: _ => { BraceTilde.btOther with slashOrColon := true }
  | [(45, false)] => { BraceTilde.btOther with dash := true }
  | (45, false) :: (47, false) :: _ | (45, false) :: (58, false) :: _ => { BraceTilde.btOther with oldpwd := true }
  | [(43, false)] => { BraceTilde.btOther with plus := true }
  | (43, false) :: (47, false) :: _ | (43, false) :: (58, false) :: _ => { BraceTilde.btOther with pwd := true }
  | _ => BraceTilde.btOther

private def evalBraceSeq : Nat → List BraceTok → BraceTilde
  | 0, _ => BraceTilde.btAll
  | fuel + 1, toks =>
    match findFirstBraceGroupGo [] toks with
    | none => evalBraceLit toks
    | some (pfx, inner, sfx) =>
      let pfxSt := evalBraceLit pfx
      let grpSt := match splitCommaBranchesTok inner with
        | some branches => branches.foldl (fun acc br => acc.join (evalBraceSeq fuel br)) BraceTilde.btOther
        | none => BraceTilde.btOther
      let sfxSt := evalBraceSeq fuel sfx
      (pfxSt.seq grpSt).seq sfxSt

private def braceTildeVars (bs : Bytes) (inOuterBrace : Bool) : Bool × Bool × Bool :=
  let toks := scanBraceTokensGo .none false 0 inOuterBrace [] [] bs
  let res := evalBraceSeq 64 toks
  (res.empty || res.slashOrColon || res.home, res.dash || res.oldpwd, res.plus || res.pwd)

private def mergeBraceTildeDv (cur : Frame) (stack : List Frame) (afterTilde : Bytes) (inOuterBrace : Bool) : Frame :=
  let after := skipCont afterTilde
  if after.head? == some 123 then
    let (hasHome, hasOldpwd, hasPwd) := braceTildeVars after inOuterBrace
    let mergeIf (cond : Bool) (name : String) (f : Frame) : Frame :=
      if cond then
        let dv := (lookupAssignedVar f stack (asciiBytes name)).1
        if dv.isEmpty then f
        else { f with wordDvBrace := f.wordDvBrace.merge dv, wordDvBraceTilde := f.wordDvBraceTilde.merge dv }
      else f
    let f1 := mergeIf hasHome "HOME" cur
    let f2 := mergeIf hasOldpwd "OLDPWD" f1
    mergeIf hasPwd "PWD" f2
  else
    match tildeVarName afterTilde false false true with
    | some vname =>
      let dv := (lookupAssignedVar cur stack vname).1
      if dv.isEmpty then cur
      else { cur with wordDvBrace := cur.wordDvBrace.merge dv, wordDvBraceTilde := cur.wordDvBraceTilde.merge dv }
    | none => cur

private def hasUnquotedAssignPrefix (word : Bytes) (wordQuoted : List Bool) : Bool :=
  let eq := word.findIdx (· == 61)
  if eq ≥ word.length then false
  else
    let pfxQuoted := wordQuoted.take (eq + 1)
    pfxQuoted.length == eq + 1 && !pfxQuoted.any id && isValidAssignLhs (word.take eq)

private def paramInAssignRhs : List Frame → Bool
  | [] => false
  | f :: rest =>
    match f.delim with
    | .paramSub _ => paramInAssignRhs rest
    | _ => f.isAssignRhs || (f.delim == .arrayAssign && f.arrSub == .done)

private abbrev StepRes := Sum Bool (Frame × List Frame × Bytes)

private def withSkipCont (bs : Bytes) (k : Bytes → StepRes) : StepRes :=
  k (skipCont bs)

private theorem withSkipCont_le {bs : Bytes} {k : Bytes → StepRes}
    {cur' stack' rest'} {n : Nat} (_ : bs.length ≤ n)
    (h : withSkipCont bs k = .inr (cur', stack', rest'))
    (hk : ∀ after, after.length ≤ bs.length → k after = .inr (cur', stack', rest') → rest'.length ≤ n) :
    rest'.length ≤ n :=
  hk (skipCont bs) (skipCont_len bs) h

private theorem withSkipCont_lt {bs : Bytes} {b : UInt8} {k : Bytes → StepRes}
    {cur' stack' rest'}
    (h : withSkipCont bs k = .inr (cur', stack', rest'))
    (hk : ∀ after, after.length ≤ bs.length → k after = .inr (cur', stack', rest') → rest'.length ≤ bs.length) :
    rest'.length < (b :: bs).length :=
  Nat.lt_of_le_of_lt (hk (skipCont bs) (skipCont_len bs) h) (Nat.lt_succ_self _)

private def stepComment (cur : Frame) (stack : List Frame) : Bytes → StepRes
  | [] => .inl (cur.delim != .top || cur.parenDepth > 0 || !cur.pendingHeredocs.isEmpty || (cur.usedXargs && cur.wrapper != .none))
  | b :: rest =>
    if b == 10 then
      if cur.usedXargs && cur.wrapper != .none then .inl true
      else
        let next := { cur.resetCmdOnNewline with quote := .none }
        if next.pendingHeredocs.isEmpty then .inr (next, stack, rest)
        else match consumeHeredocs next.pendingHeredocs rest with
          | none => .inl true
          | some consumed => .inr ({ next with pendingHeredocs := [] }, stack, rest.drop consumed)
    else .inr (cur, stack, rest)

private def stepSingle (cur : Frame) (stack : List Frame) : Bytes → StepRes
  | [] => .inl true
  | b :: rest =>
    if b == 39 then .inr ({ cur with quote := .none, inWord := true }, stack, rest)
    else .inr (cur.addWordByte b true, stack, rest)

private def readIdentGo : Nat → Bytes → Bytes
  | 0, _ => []
  | fuel + 1, bs =>
    match skipCont bs with
    | b :: rest =>
      if isIdentCharB b then b :: readIdentGo fuel rest
      else []
    | [] => []

private def readIdent (bs : Bytes) : Bytes :=
  match skipCont bs with
  | b :: rest =>
    if isIdentStartB b then b :: readIdentGo rest.length rest
    else []
  | [] => []

private def Frame.mergeTrackedDv (cur : Frame) (dv : DashVSub) (inSubBody : Bool) : Frame :=
  if dv.isEmpty then cur
  else
    { cur with
      wordDv := cur.wordDv.merge dv
      wordDvBrace := cur.wordDvBrace.merge dv
      subDv := if inSubBody then cur.subDv.merge dv else cur.subDv }

private def Frame.noteDollarVar (cur : Frame) (stack : List Frame) (after : Bytes) (inSubBody : Bool) : Frame :=
  match after.head? with
  | some 42 =>
    let posDv := (lookupAssignedVar cur stack (asciiBytes "*")).1
    let ifsDv := (lookupIfs cur stack).1
    cur.mergeTrackedDv (DashVSub.combineBoth posDv ifsDv) inSubBody
  | some 64 =>
    let posDv := (lookupAssignedVar cur stack (asciiBytes "*")).1
    cur.mergeTrackedDv posDv inSubBody
  | some d =>
    if 49 ≤ d && d ≤ 57 then
      let dv := (lookupAssignedVar cur stack [d]).1
      cur.mergeTrackedDv dv inSubBody
    else if !hasTrackedAssign cur stack then cur
    else
      let name := readIdent after
      if name.isEmpty then cur
      else
        let (dv, _) := lookupAssignedVar cur stack name
        cur.mergeTrackedDv dv inSubBody
  | none => cur

private def feedAnsiCBytes (f : Frame) : Bytes → Frame
  | [] => f
  | b :: rest =>
    if b == 0 then { f with quote := .ansiCNul }
    else feedAnsiCBytes (f.addWordByte b true) rest

private def stepAnsiC (cur : Frame) (stack : List Frame) : Bytes → StepRes
  | [] => .inl true
  | 92 :: [] => .inl true
  | 39 :: rest => .inr ({ cur with quote := .none, inWord := true }, stack, rest)
  | 92 :: rest =>
    let (decoded, consumed) := decodeAnsiCEscape rest
    let next := feedAnsiCBytes cur decoded
    .inr (next, stack, rest.drop consumed)
  | 0 :: rest => .inr ({ cur with quote := .ansiCNul }, stack, rest)
  | b :: rest => .inr (cur.addWordByte b true, stack, rest)

private def stepAnsiCNul (cur : Frame) (stack : List Frame) : Bytes → StepRes
  | [] => .inl true
  | 92 :: [] => .inl true
  | 39 :: rest => .inr ({ cur with quote := .none, inWord := true }, stack, rest)
  | 92 :: rest =>
    let (_, consumed) := decodeAnsiCEscape rest
    .inr (cur, stack, rest.drop consumed)
  | _ :: rest => .inr (cur, stack, rest)

private def stepDouble (cur : Frame) (stack : List Frame) : Bytes → StepRes
  | [] => .inl true
  | 92 :: 13 :: 10 :: rest =>
    if cur.cmdPos && !cur.isAssignRhs && !cur.skipRedirWord && cur.inWord then .inl true
    else .inr (cur, stack, rest)
  | 92 :: 10 :: rest =>
    if cur.cmdPos && !cur.isAssignRhs && !cur.skipRedirWord && cur.inWord then .inl true
    else .inr (cur, stack, rest)
  | 92 :: b :: rest =>
    if b == 34 || b == 92 || b == 36 || b == 96 then
      .inr (cur.addWordByte b true, stack, rest)
    else
      .inr ((cur.addWordByte 92 true).addWordByte b true, stack, rest)
  | 92 :: [] => .inl true
  | 34 :: rest => .inr ({ cur with quote := .none, inWord := true }, stack, rest)
  | 36 :: rest =>
    withSkipCont rest fun after =>
      match after with
      | 40 :: rest2 =>
        withSkipCont rest2 fun after2 =>
          match after2 with
          | 40 :: rest3 =>
            if cur.expandsHead then .inl true
            else .inr (Frame.fresh .arith, cur :: stack, rest3)
          | _ =>
            if cur.expandsHead || (cur.inFind && !cur.skipRedirWord) then .inl true
            else .inr (Frame.fresh .cmdSub, cur :: stack, rest2)
      | 123 :: rest2 =>
        if cur.expandsHead then .inl true
        else .inr (Frame.fresh (.paramSub true), cur :: stack, rest2)
      | 91 :: _ => .inl true
      | after' =>
        if optMatches isDollarVarChar after'.head? then
          if cur.expandsHead then .inl true
          else
            let inSub := cur.delim == .cmdSub || cur.delim == .caseBody || match cur.delim with | .paramSub _ => cur.paramSeenOp | _ => false
            let isAt := after'.head? == some 64
            let isParamSub := match cur.delim with | .paramSub _ => true | _ => false
            let c1 := (cur.addWordByte 36 true).noteDollarVar stack after' inSub
            .inr ({ c1 with
              wordHadExpansion := true, wordHadDynExp := true,
              wordHadSplitExp := cur.wordHadSplitExp || (isAt && !isParamSub),
              paramAtSub := cur.paramAtSub || (isAt && isParamSub),
              subHasDynExp := cur.subHasDynExp || inSub }.markArrSubOther, stack, rest)
        else .inr (cur.addWordByte 36 true, stack, rest)
  | 96 :: _ => .inl true
  | b :: rest => .inr (cur.addWordByte b true, stack, rest)

private def stepArith (cur : Frame) (stack : List Frame) : Bytes → StepRes
  | [] => .inl true
  | 92 :: 13 :: 10 :: rest => .inr (cur, stack, rest)
  | 92 :: 10 :: rest => .inr (cur, stack, rest)
  | 36 :: rest =>
    withSkipCont rest fun after =>
      match after with
      | 40 :: rest2 =>
        withSkipCont rest2 fun after2 =>
          match after2 with
          | 40 :: rest3 => .inr (Frame.fresh .arith, cur :: stack, rest3)
          | _ => .inr (Frame.fresh .cmdSub, cur :: stack, rest2)
      | _ => .inl true
  | 40 :: rest => .inr ({ cur with parenDepth := cur.parenDepth + 1 }, stack, rest)
  | 41 :: rest =>
    if cur.parenDepth > 0 then
      .inr ({ cur with parenDepth := cur.parenDepth - 1 }, stack, rest)
    else
      withSkipCont rest fun after =>
        match after with
        | 41 :: rest2 =>
          let (next, outer) := popFrame cur stack
          .inr (next, outer, rest2)
        | _ => .inr (cur, stack, rest)
  | b :: rest =>
    if b == 36 || b == 96 || b == 39 || b == 34 || b == 92 || b == 91 || isIdentStartB b then .inl true
    else .inr (cur, stack, rest)

private def stepParamArith (cur : Frame) (stack : List Frame) : Bytes → StepRes
  | [] => .inl true
  | 125 :: rest =>
    let (next, outer) := popFrame cur stack
    .inr (next, outer, rest)
  | b :: rest =>
    if b == 36 || b == 96 || b == 39 || b == 34 || b == 92 || b == 91 || b == 123 || isIdentStartB b then .inl true
    else .inr (cur, stack, rest)

private def stepParamSub (inDouble : Bool) (cur : Frame) (stack : List Frame) : Bytes → StepRes
  | [] => .inl true
  | 92 :: 13 :: 10 :: rest => .inr (cur, stack, rest)
  | 92 :: 10 :: rest => .inr (cur, stack, rest)
  | 92 :: b :: rest =>
    if cur.paramSeenOp then
      .inr ((({ cur with paramExpectOpChar := false }).noteSubByte b).advanceParamSlashNonSlash, stack, rest)
    else .inr (cur, stack, rest)
  | 92 :: [] => .inl true
  | 34 :: rest =>
    let c0 := if cur.paramSeenOp then { cur.advanceParamSlashNonSlash with subAfterColon := false } else cur
    .inr ({ c0 with quote := .double }, stack, rest)
  | 39 :: rest =>
    if !inDouble || cur.paramPattern then
      let c0 := if cur.paramSeenOp then { cur.advanceParamSlashNonSlash with subAfterColon := false } else cur
      .inr ({ c0 with quote := .single }, stack, rest)
    else .inl true
  | 36 :: rest =>
    let curAdv := if cur.paramSeenOp then { cur.advanceParamSlashNonSlash with subAfterColon := false } else cur
    withSkipCont rest fun after =>
      match after with
      | 39 :: rest2 =>
        if !inDouble || cur.paramPattern then .inr ({ curAdv with quote := .ansiC }, stack, rest2)
        else .inl true
      | 34 :: rest2 => .inr ({ curAdv with quote := .double, subHasDynExp := curAdv.subHasDynExp || curAdv.paramSeenOp }, stack, rest2)
      | 40 :: rest2 =>
        withSkipCont rest2 fun after2 =>
          match after2 with
          | 40 :: rest3 => .inr (Frame.fresh .arith, curAdv :: stack, rest3)
          | _ => .inr (Frame.fresh .cmdSub, curAdv :: stack, rest2)
      | 123 :: rest2 => .inr (Frame.fresh (.paramSub inDouble), curAdv :: stack, rest2)
      | 91 :: _ => .inl true
      | after' =>
        let c1 := curAdv.noteDollarVar stack after' curAdv.paramSeenOp
        let dyn := optMatches isDollarVarChar after'.head? && curAdv.paramSeenOp
        let atSub := curAdv.paramSeenOp && after'.head? == some 64
        .inr ({ c1 with subHasDynExp := curAdv.subHasDynExp || dyn, paramAtSub := curAdv.paramAtSub || atSub }, stack, rest)
  | 33 :: rest =>
    if !cur.inWord && !cur.paramSeenOp && !isSafeBangParam (skipCont rest) then .inl true
    else if !cur.inWord && !cur.paramSeenOp then
      let bangAt := safeBangArraySub (skipCont rest) == some 64
      .inr ({ cur with paramIsLen := true, paramAtSub := cur.paramAtSub || bangAt }, stack, rest)
    else
      let c0 := if cur.paramSeenOp then { cur.advanceParamSlashNonSlash with subAfterColon := false } else cur
      .inr (c0, stack, rest)
  | 96 :: _ => .inl true
  | 64 :: rest =>
    if optMatches (· == 80) (skipCont rest).head? then .inl true
    else
      let isBareAt := !cur.inWord && !cur.paramSeenOp && !cur.paramIsLen
      let pname := if isBareAt then cur.paramName ++ [42] else cur.paramName
      let c0 := if cur.paramSeenOp then { cur.advanceParamSlashNonSlash with subAfterColon := false } else cur
      .inr ({ c0 with paramName := pname, inWord := true, paramSeenSub := true, paramAtSub := cur.paramAtSub || isBareAt }, stack, rest)
  | 125 :: rest =>
    let (next, outer) := popFrame cur stack
    .inr (next, outer, rest)
  | 91 :: rest =>
    if !cur.paramSeenOp then
      withSkipCont rest fun after =>
        match isSafeArraySubscript after with
        | none => .inl true
        | some consumed =>
          let isStar := after.head? == some 42 && !cur.paramIsLen
          let isAt := after.head? == some 64 && !cur.paramIsLen
          .inr ({ cur with paramSeenSub := true, paramStarSub := cur.paramStarSub || isStar, paramAtSub := cur.paramAtSub || isAt }, stack, after.drop consumed)
    else .inr ((({ cur with paramExpectOpChar := false }).noteSubByte 91).advanceParamSlashNonSlash, stack, rest)
  | 58 :: rest =>
    if !cur.paramSeenOp then
      let nextCh := (skipCont rest).head?
      let hasOpChar := match nextCh with
        | some 45 | some 61 | some 63 | some 43 => true
        | _ => false
      .inr ({ cur with paramSeenOp := true, paramArith := !hasOpChar, paramExpectOpChar := hasOpChar,
                       paramAssignOp := nextCh == some 61 }, stack, rest)
    else .inr ((({ cur with paramExpectOpChar := false }).noteSubByte 58).advanceParamSlashNonSlash, stack, rest)
  | b :: rest =>
    let isPatOp := b == 47 || b == 37 || b == 94 || b == 44 || b == 35
    let isOp := isPatOp || b == 45 || b == 43 || b == 61 || b == 63
    let isSpecialParam := b == 63 || b == 45 || b == 64 || b == 42 || b == 36
    let enterOp := !cur.paramSeenOp && cur.inWord && isOp
    let seenOp := cur.paramSeenOp || enterOp
    let patOp := cur.paramPattern || (enterOp && isPatOp)
    let assignOp := cur.paramAssignOp || (enterOp && b == 61)
    let starSub := cur.paramStarSub || (!cur.paramSeenOp && !enterOp && !cur.inWord && !cur.paramIsLen && b == 42)
    let inW := cur.inWord || isIdentCharB b || isSpecialParam
    let inRhs := paramInAssignRhs stack
    let isReplTilde := cur.paramSlash == .replStart
    let isStartTilde := !inDouble && !cur.subSeenByte
    let isColonTilde := !inDouble && !cur.paramPattern && inRhs && cur.subAfterColon
    let tildeDyn := cur.paramSeenOp && !cur.paramExpectOpChar && (isStartTilde || isReplTilde || isColonTilde) && b == 126
    let c0 :=
      if tildeDyn then
        match tildeVarName rest inRhs true false with
        | some vname =>
          let dv := (lookupAssignedVar cur stack vname).1
          if dv.isEmpty then cur else { cur with subDv := cur.subDv.merge dv }
        | none => cur
      else cur
    let c1 :=
      if c0.paramSeenOp then
        if c0.paramExpectOpChar then { c0 with paramExpectOpChar := false }
        else (c0.noteSubByte b).advanceParamSlashByte b
      else if !c0.inWord && b == 35 then
        { c0 with paramIsLen := true }
      else if !enterOp && !c0.paramSeenSub && !c0.paramIsLen &&
          (isIdentCharB b || (!c0.inWord && b == 42)) then
        { c0 with paramName := c0.paramName ++ [b] }
      else c0
    let nextSlash := if enterOp && b == 47 then ParamSlash.first else c1.paramSlash
    .inr ({ c1 with paramSeenOp := seenOp, paramPattern := patOp, paramAssignOp := assignOp,
                     paramStarSub := starSub, inWord := inW, paramSlash := nextSlash,
                     subHasDynExp := c1.subHasDynExp || tildeDyn }, stack, rest)

private def stepOpenParen (cur : Frame) (stack : List Frame) (rest : Bytes) : StepRes :=
  if cur.inArrOrIoSub then
    .inr ({ cur.addWordByte 40 false with parenDepth := cur.parenDepth + 1 }, stack, rest)
  else if cur.inWord && (cur.cmdPos || cur.declCmd) && !cur.isAssignRhs &&
      (cur.word.getLast? == some 43 || cur.word.getLast? == some 64 || cur.word.getLast? == some 33 ||
       cur.word.getLast? == some 42 || cur.word.getLast? == some 63) then .inl true
  else if cur.inWord && cur.isAssignRhs && cur.word.getLast? == some 61 then
    if cur.declInt then .inl true
    else
      let lhsRaw := cur.word.take (cur.word.length - 1)
      let arrAppend := lhsRaw.getLast? == some 43
      let arrName := extractAssignVarName lhsRaw
      let (child, parent') := { cur.clearWord with declCmd := false }.pushCarryHeredocs .arrayAssign
      .inr ({ child with arrName := arrName, arrAppend := arrAppend, declLower := cur.declArgs && cur.declLower }, parent' :: stack, rest)
  else if cur.delim == .casePattern then
    if !cur.inWord && cur.parenDepth == 0 then .inr (cur, stack, rest)
    else .inr ({ cur.clearWord with parenDepth := cur.parenDepth + 1 }, stack, rest)
  else
    let (op, cur', stack') := finishWord cur stack
    if op then .inl true
    else if cur'.delim == .cond then
      .inr ({ cur' with parenDepth := cur'.parenDepth + 1, argMode := .none }, stack', rest)
    else .inr ({ cur'.resetCmd with parenDepth := cur'.parenDepth + 1 }, stack', rest)

private def stepNone (cur : Frame) (stack : List Frame) : Bytes → StepRes
  | [] =>
    let (op, cur', _) := finishWord cur stack
    .inl (op || cur'.delim != .top || cur'.parenDepth > 0 || !cur'.pendingHeredocs.isEmpty || (cur'.usedXargs && cur'.wrapper != .none))
  | 92 :: 13 :: 10 :: rest =>
    if cur.cmdPos && !cur.isAssignRhs && !cur.skipRedirWord && cur.inWord then .inl true
    else .inr (cur, stack, rest)
  | 92 :: 10 :: rest =>
    if cur.cmdPos && !cur.isAssignRhs && !cur.skipRedirWord && cur.inWord then .inl true
    else .inr (cur, stack, rest)
  | 92 :: b :: rest => .inr (cur.addWordByte b true, stack, rest)
  | 92 :: [] => .inl true
  | 39 :: rest =>
    .inr ({ cur.markArrSubOther.markIoVarNonSubBad with quote := .single, inWord := true, wordHadQuotes := true }, stack, rest)
  | 34 :: rest =>
    .inr ({ cur.markArrSubOther.markIoVarNonSubBad with quote := .double, inWord := true, wordHadQuotes := true }, stack, rest)
  | 36 :: rest =>
    let headOrFind := cur.expandsHead || (cur.inFind && !cur.skipRedirWord)
    withSkipCont rest fun after =>
      match after with
      | 40 :: rest2 =>
        if headOrFind then .inl true
        else
          withSkipCont rest2 fun after2 =>
            match after2 with
            | 40 :: rest3 => .inr (Frame.fresh .arith, cur :: stack, rest3)
            | _ => .inr (Frame.fresh .cmdSub, cur :: stack, rest2)
      | 123 :: rest2 =>
        if headOrFind then .inl true
        else .inr (Frame.fresh (.paramSub false), cur :: stack, rest2)
      | 91 :: _ => .inl true
      | 39 :: rest2 =>
        if headOrFind then .inl true
        else .inr ({ cur.markArrSubOther.markIoVarNonSubBad with quote := .ansiC, inWord := true, wordHadQuotes := true, wordHadExpansion := true }, stack, rest2)
      | 34 :: rest2 =>
        if headOrFind then .inl true
        else .inr ({ cur.markArrSubOther.markIoVarNonSubBad with quote := .double, inWord := true, wordHadQuotes := true, wordHadExpansion := true, wordHadDynExp := true, subHasDynExp := cur.subHasDynExp || cur.delim == .cmdSub || cur.delim == .caseBody }, stack, rest2)
      | after' =>
        if optMatches isDollarVarChar after'.head? then
          if headOrFind then .inl true
          else
            let inSub := cur.delim == .cmdSub || cur.delim == .caseBody
            let c1 := (cur.addWordByte 36 false).noteDollarVar stack after' inSub
            .inr ({ c1 with wordHadExpansion := true, wordHadDynExp := true, wordHadSplitExp := true, subHasDynExp := cur.subHasDynExp || inSub }.markArrSubOther.markIoVarNonSubBad, stack, rest)
        else .inr (cur.addWordByte 36 false, stack, rest)
  | 96 :: _ => .inl true
  | 126 :: rest =>
    let inRhs := cur.isAssignRhs || (cur.delim == .arrayAssign && cur.arrSub == .done)
    let isArgAssignLike := cur.delim != .arrayAssign && !cur.inArrSubBracket &&
      hasUnquotedAssignPrefix cur.word cur.wordQuoted
    let rhsTildeCtx := inRhs || isArgAssignLike
    let lastUnquoted := cur.wordQuoted.getLast? == some false
    let isRhsTilde := rhsTildeCtx && (cur.word.getLast? == some 61 || cur.word.getLast? == some 58) && lastUnquoted
    let braceTildeCtx := !cur.isAssignRhs && !cur.inArrSubBracket && !cur.skipRedirWord &&
      (!cur.inWord || (cur.wordHasBrace && (cur.word.getLast? == some 123 || cur.word.getLast? == some 44 || cur.word.getLast? == some 125) && lastUnquoted))
    if !cur.inWord && cur.expandsHead then .inl true
    else
      let cur0a :=
        if !cur.inWord || isRhsTilde then
          match tildeVarName rest rhsTildeCtx false false with
          | some vname => cur.mergeTrackedDv (lookupAssignedVar cur stack vname).1 (cur.delim == .cmdSub || cur.delim == .caseBody)
          | none => cur
        else cur
      let cur0 := if braceTildeCtx then mergeBraceTildeDv cur0a stack rest cur.inWord else cur0a
      let cur1 := cur0.addWordByte 126 false
      if !cur.inWord then
        .inr ({ cur1 with wordHadExpansion := true, wordHadDynExp := true }, stack, rest)
      else if isRhsTilde then
        .inr ({ cur1 with wordHadDynExp := true }, stack, rest)
      else .inr (cur1, stack, rest)
  | 35 :: rest =>
    if !cur.inWord && cur.delim != .cond then .inr ({ cur with quote := .comment }, stack, rest)
    else .inr (cur.addWordByte 35 false, stack, rest)
  | 59 :: rest =>
    if cur.inArrSubBracket then .inr (cur.addWordByte 59 false, stack, rest)
    else withSkipCont rest fun after =>
      match after with
      | 59 :: rest2 =>
        let (op, cur', stack') := finishWord cur stack
        if op || cur'.delim != .caseBody || cur'.parenDepth > 0 || (cur'.usedXargs && cur'.wrapper != .none) then .inl true
        else
          withSkipCont rest2 fun after2 =>
            match after2 with
            | 38 :: rest3 => .inr ({ cur'.resetCmd with delim := .casePattern, cmdPos := false }, stack', rest3)
            | _ => .inr ({ cur'.resetCmd with delim := .casePattern, cmdPos := false }, stack', rest2)
      | 38 :: rest2 =>
        let (op, cur', stack') := finishWord cur stack
        if op || cur'.delim != .caseBody || cur'.parenDepth > 0 || (cur'.usedXargs && cur'.wrapper != .none) then .inl true
        else
          .inr ({ cur'.resetCmd with delim := .casePattern, cmdPos := false }, stack', rest2)
      | _ =>
        let (op, cur', stack') := finishWord cur stack
        if op || (cur'.usedXargs && cur'.wrapper != .none) then .inl true
        else
          let cur'' := if cur'.argMode == .forIn then cur'.recordForPositional stack' else cur'
          .inr (cur''.resetCmd, stack', rest)
  | 38 :: rest =>
    if cur.inArrSubBracket then .inr (cur.addWordByte 38 false, stack, rest)
    else withSkipCont rest fun after =>
      match after with
      | 62 :: rest2 =>
        let (op, cur', stack') := finishWord cur stack
        if op then .inl true
        else
          withSkipCont rest2 fun after2 =>
            match after2 with
            | 62 :: rest3 => .inr ({ cur' with skipRedirWord := true }, stack', rest3)
            | _ => .inr ({ cur' with skipRedirWord := true }, stack', rest2)
      | 38 :: rest2 =>
        let (op, cur', stack') := finishWord cur stack
        if op || (cur'.usedXargs && cur'.wrapper != .none) then .inl true
        else if cur'.delim == .cond then .inr ({ cur' with argMode := .none }, stack', rest2)
        else .inr (cur'.resetCmd, stack', rest2)
      | _ =>
        let (op, cur', stack') := finishWord cur stack
        if op || (cur'.usedXargs && cur'.wrapper != .none) then .inl true
        else
          let cur'' := if cur'.argMode == .forIn then cur'.recordForPositional stack' else cur'
          .inr (cur''.resetCmd, stack', rest)
  | 124 :: rest =>
    if cur.inArrSubBracket then .inr (cur.addWordByte 124 false, stack, rest)
    else withSkipCont rest fun after =>
      match after with
      | 38 :: rest2 =>
        let (op, cur', stack') := finishWord cur stack
        if op || (cur'.usedXargs && cur'.wrapper != .none) then .inl true
        else .inr (cur'.resetCmd, stack', rest2)
      | 124 :: rest2 =>
        let (op, cur', stack') := finishWord cur stack
        if op || (cur'.usedXargs && cur'.wrapper != .none) then .inl true
        else if cur'.delim == .cond then .inr ({ cur' with argMode := .none }, stack', rest2)
        else .inr (cur'.resetCmd, stack', rest2)
      | _ =>
        let (op, cur', stack') := finishWord cur stack
        if op || (cur'.usedXargs && cur'.wrapper != .none) then .inl true
        else if cur'.delim == .casePattern then .inr (cur', stack', rest)
        else .inr (cur'.resetCmd, stack', rest)
  | 10 :: rest =>
    if cur.inArrSubBracket then .inr (cur.addWordByte 10 false, stack, rest)
    else
      let (op, cur', stack') := finishWord cur stack
      if op || (cur'.usedXargs && cur'.wrapper != .none) then .inl true
      else
        let next := cur'.resetCmdOnNewline
        if next.pendingHeredocs.isEmpty then .inr (next, stack', rest)
        else match consumeHeredocs next.pendingHeredocs rest with
          | none => .inl true
          | some consumed => .inr ({ next with pendingHeredocs := [] }, stack', rest.drop consumed)
  | 60 :: rest =>
    if cur.inArrSubBracket then .inr (cur.addWordByte 60 false, stack, rest)
    else withSkipCont rest fun after =>
      match after with
      | 60 :: rest2 =>
        let (op, cur', stack') := finishRedirect cur stack
        if op || cur'.delim == .cond || cur'.delim == .casePattern then .inl true
        else
          withSkipCont rest2 fun after2 =>
            match after2 with
            | 60 :: rest3 => .inr ({ cur' with skipRedirWord := true }, stack', rest3)
            | 45 :: rest3 =>
              match parseHeredocDelim rest3 with
              | none => .inl true
              | some (delim, quoted, consumed) =>
                let hd : Heredoc := ⟨delim, true, quoted⟩
                .inr ({ cur' with pendingHeredocs := cur'.pendingHeredocs ++ [hd] }, stack', rest3.drop consumed)
            | after2' =>
              match parseHeredocDelim after2' with
              | none => .inl true
              | some (delim, quoted, consumed) =>
                let hd : Heredoc := ⟨delim, false, quoted⟩
                .inr ({ cur' with pendingHeredocs := cur'.pendingHeredocs ++ [hd] }, stack', after2'.drop consumed)
      | 40 :: rest2 =>
        if cur.isAssignRhs then .inr (Frame.fresh .cmdSub, cur :: stack, rest2)
        else
          let (op, cur', stack') := finishRedirect cur stack
          if op then .inl true else .inr (Frame.fresh .cmdSub, cur' :: stack', rest2)
      | 38 :: rest2 | 62 :: rest2 =>
        let (op, cur', stack') := finishRedirect cur stack
        if op then .inl true else .inr ({ cur' with skipRedirWord := true }, stack', rest2)
      | _ =>
        let (op, cur', stack') := finishRedirect cur stack
        if op then .inl true else .inr ({ cur' with skipRedirWord := true }, stack', rest)
  | 62 :: rest =>
    if cur.inArrSubBracket then .inr (cur.addWordByte 62 false, stack, rest)
    else withSkipCont rest fun after =>
      match after with
      | 40 :: rest2 =>
        if cur.isAssignRhs then .inr (Frame.fresh .cmdSub, cur :: stack, rest2)
        else
          let (op, cur', stack') := finishRedirect cur stack
          if op then .inl true else .inr (Frame.fresh .cmdSub, cur' :: stack', rest2)
      | 62 :: rest2 | 38 :: rest2 | 124 :: rest2 =>
        let (op, cur', stack') := finishRedirect cur stack
        if op then .inl true else .inr ({ cur' with skipRedirWord := true }, stack', rest2)
      | _ =>
        let (op, cur', stack') := finishRedirect cur stack
        if op then .inl true else .inr ({ cur' with skipRedirWord := true }, stack', rest)
  | 40 :: rest =>
    if cur.inArrOrIoSub then .inr ({ cur.addWordByte 40 false with parenDepth := cur.parenDepth + 1 }, stack, rest)
    else withSkipCont rest fun after =>
      match after with
      | 40 :: rest2 =>
        if (cur.inWord && cur.cmdPos && !cur.isAssignRhs) ||
            (!cur.inWord && !cur.cmdPos && (cur.delim == .top || cur.delim == .cmdSub || cur.delim == .caseBody)) then .inl true
        else if !cur.inWord && cur.cmdPos then
          .inr (Frame.fresh .arith, cur :: stack, rest2)
        else
          stepOpenParen cur stack rest
      | _ => stepOpenParen cur stack rest
  | 41 :: rest =>
    if cur.inArrOrIoSub && cur.parenDepth > 0 then
      .inr ({ cur.addWordByte 41 false with parenDepth := cur.parenDepth - 1 }, stack, rest)
    else
      let (op, cur', stack') := finishWord cur stack
      if op then .inl true
      else if cur'.delim == .casePattern then
        if cur'.parenDepth > 0 then .inr ({ cur' with parenDepth := cur'.parenDepth - 1 }, stack', rest)
        else
          let c := cur'.clearWord
          .inr ({ c with delim := .caseBody, cmdPos := true }, stack', rest)
      else if cur'.delim == .arrayAssign && cur'.parenDepth == 0 then
        let (next, outer) := popFrame cur' stack'
        .inr (next, outer, rest)
      else if cur'.delim == .cmdSub && cur'.parenDepth == 0 then
        if !cur'.pendingHeredocs.isEmpty || (cur'.usedXargs && cur'.wrapper != .none) then .inl true
        else
          let (next, outer) := popFrame cur' stack'
          .inr (next, outer, rest)
      else if cur'.delim == .cond then
        .inr ({ cur' with parenDepth := cur'.parenDepth - 1, argMode := .none }, stack', rest)
      else if cur'.parenDepth == 0 then .inl true
      else if cur'.usedXargs && cur'.wrapper != .none then .inl true
      else .inr ({ cur'.resetCmd with parenDepth := cur'.parenDepth - 1 }, stack', rest)
  | 123 :: rest =>
    if cur.inArrSubBracket then .inr (cur.addWordByte 123 false, stack, rest)
    else
      let after := skipCont rest
      if !cur.inWord && (cur.cmdPos || cur.argMode == .forIn) && (after.isEmpty || optMatches (fun c => isSpaceB c || isSepB c) after.head?) then
        let cur' := if cur.argMode == .forIn then cur.recordForPositional stack else cur
        .inr (cur'.resetCmd, stack, rest)
      else
        let cur0 := cur.addWordByte 123 false
        let braceDv := if cur0.argMode == .forList || cur0.delim == .arrayAssign || cur0.declArgs || cur0.argMode == .assign then cur0.wordDvBrace.merge DashVSub.unknownIfs else cur0.wordDvBrace
        .inr ({ cur0 with wordHasGlob := cur0.wordHasGlob || (cur0.cmdPos && !cur0.isAssignRhs), wordHasBrace := true, wordDvBrace := braceDv }, stack, rest)
  | 125 :: rest =>
    if cur.inArrSubBracket then .inr (cur.addWordByte 125 false, stack, rest)
    else if !cur.inWord && cur.cmdPos then .inr (cur.resetCmd, stack, rest)
    else .inr (cur.addWordByte 125 false, stack, rest)
  | 42 :: rest =>
    let cur' := cur.addWordByte 42 false
    let inArrElem := cur'.delim == .arrayAssign && !cur'.inArrSubBracket
    let trackGlob := (cur'.cmdPos || cur'.declCmd || cur'.argMode != .none || inArrElem) && !cur'.isAssignRhs
    let mergeAll := cur'.argMode == .forList || inArrElem
    let dv := if mergeAll then cur'.wordDv.merge DashVSub.all else cur'.wordDv
    let dvB := if mergeAll then cur'.wordDvBrace.merge DashVSub.all else cur'.wordDvBrace
    .inr ({ cur' with wordHasGlob := cur'.wordHasGlob || trackGlob, wordDv := dv, wordDvBrace := dvB }, stack, rest)
  | 63 :: rest =>
    let cur' := cur.addWordByte 63 false
    let inArrElem := cur'.delim == .arrayAssign && !cur'.inArrSubBracket
    let trackGlob := (cur'.cmdPos || cur'.declCmd || cur'.argMode != .none || inArrElem) && !cur'.isAssignRhs
    let mergeUnk := cur'.argMode == .forList || inArrElem
    let dv := if mergeUnk then cur'.wordDv.merge DashVSub.unknownIfs else cur'.wordDv
    let dvB := if mergeUnk then cur'.wordDvBrace.merge DashVSub.unknownIfs else cur'.wordDvBrace
    .inr ({ cur' with wordHasGlob := cur'.wordHasGlob || trackGlob, wordDv := dv, wordDvBrace := dvB }, stack, rest)
  | 91 :: rest =>
    let cur' := cur.addWordByte 91 false
    let inArrElem := cur'.delim == .arrayAssign && !cur'.inArrSubBracket
    let trackBr := (cur'.cmdPos || cur'.declCmd || cur'.argMode != .none || inArrElem) && !cur'.isAssignRhs
    let mergeUnk := cur'.argMode == .forList || cur'.delim == .arrayAssign
    let dv := if mergeUnk then cur'.wordDv.merge DashVSub.unknownIfs else cur'.wordDv
    let dvB := if mergeUnk then cur'.wordDvBrace.merge DashVSub.unknownIfs else cur'.wordDvBrace
    .inr ({ cur' with wordHasBracket := cur'.wordHasBracket || trackBr, wordDv := dv, wordDvBrace := dvB }, stack, rest)
  | b :: rest =>
    if isSpaceB b && !cur.inArrSubBracket then
      let (op, cur', stack') := finishWord cur stack
      if op then .inl true else .inr (cur', stack', rest)
    else
      .inr (cur.addWordByte b false, stack, rest)

private def stepOpaque (cur : Frame) (stack : List Frame) (bs : Bytes) : StepRes :=
  match cur.quote with
  | .comment => stepComment cur stack bs
  | .single => stepSingle cur stack bs
  | .ansiC => stepAnsiC cur stack bs
  | .ansiCNul => stepAnsiCNul cur stack bs
  | .double => stepDouble cur stack bs
  | .none =>
    match cur.delim with
    | .arith => stepArith cur stack bs
    | .paramSub inDouble =>
      if cur.paramArith then stepParamArith cur stack bs
      else stepParamSub inDouble cur stack bs
    | _ => stepNone cur stack bs

private def isOpaqueGo : Nat → Frame → List Frame → Bytes → Bool
  | 0, _, _, _ => true
  | fuel + 1, cur, stack, bs =>
    match stepOpaque cur stack bs with
    | .inl b => b
    | .inr (cur', stack', rest') => isOpaqueGo fuel cur' stack' rest'

/-- コマンド位置に静的断定できない展開・行継続・グロブ・不透明コマンドがあれば true -/
def isOpaque (raw : Bytes) : Bool :=
  isOpaqueGo (raw.length + 1) (Frame.fresh .top) [] raw

/-- command が文字列でなければ (none) 全員を起動する。文字列でもコマンド位置が不透明なら全員を起動する -/
def select (es : List Entry) : Option Bytes → List Entry
  | none => es
  | some raw =>
    if isOpaque raw then es
    else es.filter fun e => triggered e [raw, stripQuotes raw, strip raw]

structure Outcome where
  name : String
  decision : Option String
  reason : String
  ctx : Option String
  sys : Option String
deriving Repr, DecidableEq

/-- 合成結果。ctx / sys が空文字なら Rust はその field を出さない -/
structure Out where
  decision : Option String
  reason : Option String
  ctx : String
  sys : String
deriving Repr, DecidableEq

/-- 同じ理由文は最初に出た子だけを残す -/
def dedupe (xs : List Outcome) : List Outcome :=
  xs.foldl (fun acc x => if acc.any (·.reason == x.reason) then acc else acc ++ [x]) []

def joined (xs : List Outcome) : String :=
  match dedupe xs with
  | [u] => u.reason
  | us => "\n\n".intercalate (us.map fun u => s!"[{u.name}]\n{u.reason}")

def merge (os : List (Option Outcome)) : Option Out :=
  let rs := os.filterMap id
  let deny := rs.filter (·.decision == some "deny")
  let ask := rs.filter (·.decision == some "ask")
  let ctx := "\n\n".intercalate (rs.filterMap (·.ctx))
  let sys := "\n\n".intercalate (rs.filterMap (·.sys))
  if !deny.isEmpty then some ⟨some "deny", some (joined deny), ctx, sys⟩
  else if !ask.isEmpty then some ⟨some "ask", some (joined ask), ctx, sys⟩
  else if ctx.isEmpty && sys.isEmpty then none
  else some ⟨none, none, ctx, sys⟩

/-! ## 性質 -/

/-- S-stripQuotes: stripQuotes 後のバイト列は `\` `"` `'` を一切含まない -/
theorem stripQuotes_no_quotes_or_escape (bs : Bytes) :
    92 ∉ stripQuotes bs ∧ 34 ∉ stripQuotes bs ∧ 39 ∉ stripQuotes bs := by
  unfold stripQuotes
  simp [List.mem_filter]

/-- S-strip: strip 後のバイト列は `\` `"` `'` を一切含まない -/
theorem strip_no_quotes_or_escape (bs : Bytes) :
    92 ∉ strip bs ∧ 34 ∉ strip bs ∧ 39 ∉ strip bs := by
  induction bs using strip.induct with
  | case1 => simp [strip]
  | case2 rest ih | case3 rest ih | case4 rest ih => simp [strip]; exact ih
  | case5 rest _ _ _ ih => simp [strip]; exact ih
  | case6 rest ih | case7 rest ih => simp [strip]; exact ih
  | case8 b rest _ _ _ h4 h5 h6 ih =>
    simp only [strip, List.mem_cons, not_or]
    exact ⟨⟨fun he => h4 he.symm, ih.1⟩,
           ⟨fun he => h5 he.symm, ih.2.1⟩,
           ⟨fun he => h6 he.symm, ih.2.2⟩⟩

/-- S-empty: 空コマンドは不透明でない -/
theorem isOpaque_empty : isOpaque [] = false := by decide

/-- S-bs: EOF 直前の単独バックスラッシュは fail-closed (true) -/
theorem isOpaque_trailing_bs : isOpaque [92] = true := by decide

/-- S-eval: eval は不透明 (true) -/
theorem isOpaque_eval : isOpaque [101, 118, 97, 108] = true := by decide

/-- S-find-repl: xargs の置換文字列が find の式位置に来る場合は不透明 (true) -/
theorem isOpaque_xargs_find_expr_repl :
    isOpaque (asciiBytes "xargs -I X find . -maxdepth 0 X sh -c 'g$(:)h pr merge 1' \\;") = true := by
  decide

/-- S-find-first-path: find の最初のパス語に出る置換文字列は透明 (false) -/
theorem isOpaque_xargs_find_first_path_repl :
    isOpaque (asciiBytes "xargs -I {} find {} -name x") = false := by
  decide

/-- S-find-value: find の値位置に出る置換文字列は透明 (false) -/
theorem isOpaque_xargs_find_name_value_repl :
    isOpaque (asciiBytes "xargs -I {} find . -name {}") = false := by
  decide

/-- S-printf-dash-exp: `-` の後ろに展開断片が続く printf は fail-closed (true) -/
theorem isOpaque_printf_dash_exp :
    isOpaque (asciiBytes "printf -$(echo va[0]) '%s' 1") = true := by
  decide

/-- S-printf-split-assign: 分割代入を結合する printf は fail-closed (true) -/
theorem isOpaque_printf_split_assign :
    isOpaque (asciiBytes "a='-'; b='va[0]'; printf \"$a$b\" '%s' 1") = true := by
  decide

/-- S-printf-plus-assign: += で組み立てる printf は fail-closed (true) -/
theorem isOpaque_printf_plus_assign :
    isOpaque (asciiBytes "opt='-'; opt+='va[0]'; printf \"$opt\" '%s' 1") = true := by
  decide

/-- S-printf-array-assign: 配列代入由来の printf は fail-closed (true) -/
theorem isOpaque_printf_array_assign :
    isOpaque (asciiBytes "opt=('-va[x]'); printf \"$opt\" '%s' 1") = true := by
  decide

/-- S-printf-export-assign: export 代入由来の printf は fail-closed (true) -/
theorem isOpaque_printf_export_assign :
    isOpaque (asciiBytes "export opt='-va[x]'; printf \"$opt\" '%s' 1") = true := by
  decide

/-- S-printf-bracket-glob: bracket のみ複数を含む printf グロブは fail-closed (true) -/
theorem isOpaque_printf_bracket_glob :
    isOpaque (asciiBytes "printf [-v]a[[]0] '%s' 1") = true := by
  decide

/-- S-printf-dash-ctrl: 単独 `-` の printf は透明 (false) -/
theorem isOpaque_printf_dash_ctrl :
    isOpaque (asciiBytes "printf - '%s' 1") = false := by
  decide

/-- S-printf-single-bracket-ctrl: 単一ブラケット `[v]` の printf は透明 (false) -/
theorem isOpaque_printf_single_bracket_ctrl :
    isOpaque (asciiBytes "printf [v] '%s' 1") = false := by
  decide

/-- S-printf-array-plus: `opt=('-v'); opt+=('a[0]')` 由来の printf は fail-closed (true) -/
theorem isOpaque_printf_array_plus :
    isOpaque (asciiBytes "opt=('-v'); opt+=('a[0]'); printf \"${opt[@]}\" '%s' 1") = true := by
  decide

/-- S-printf-array-empty-plus: `opt=(); opt+=(-v); opt+=(a[0])` 由来の printf は fail-closed (true) -/
theorem isOpaque_printf_array_empty_plus :
    isOpaque (asciiBytes "opt=(); opt+=(-v); opt+=(a[0]); printf \"${opt[@]}\" '%s' 1") = true := by
  decide

/-- S-printf-array-indexed: `opt[0]='-v'; opt[1]='a[0]'` 由来の printf は fail-closed (true) -/
theorem isOpaque_printf_array_indexed :
    isOpaque (asciiBytes "opt[0]='-v'; opt[1]='a[0]'; printf \"${opt[@]}\" '%s' 1") = true := by
  decide

/-- S-printf-export-quoted: クォートされた export 代入由来の printf は fail-closed (true) -/
theorem isOpaque_printf_export_quoted :
    isOpaque (asciiBytes "export \"opt=-va[x]\"; printf \"$opt\" '%s' 1") = true := by
  decide

/-- S-printf-declare-quoted: クォートされた declare 代入 + `+=` 由来の printf は fail-closed (true) -/
theorem isOpaque_printf_declare_quoted :
    isOpaque (asciiBytes "declare \"opt=-v\"; opt+='a[x]'; printf \"$opt\" '%s' 1") = true := by
  decide

/-- S-printf-case-semi: `case ... ;; esac` 内の代入由来の printf は fail-closed (true) -/
theorem isOpaque_printf_case_semi :
    isOpaque (asciiBytes "case x in x) opt='-va[x]';; esac; printf \"$opt\" '%s' 1") = true := by
  decide

/-- S-printf-case-plus: `case ... ;; esac` 内の `+=` 代入由来の printf は fail-closed (true) -/
theorem isOpaque_printf_case_plus :
    isOpaque (asciiBytes "opt='-'; case x in x) opt+='va[0]';; esac; printf \"$opt\" '%s' 1") = true := by
  decide

/-- S-printf-case-overwrite-ctrl: case の別分岐の非 `+=` 上書きは透明 (false) -/
theorem isOpaque_printf_case_overwrite_ctrl :
    isOpaque (asciiBytes "case x in x) opt='-';; y) opt='va[0]';; esac; printf \"$opt\" '%s' 1") = false := by
  decide

/-- S-printf-export-quoted-ctrl: 無害なクォート付き export 代入は透明 (false) -/
theorem isOpaque_printf_export_quoted_ctrl :
    isOpaque (asciiBytes "export \"FOO=bar\"; printf \"$FOO\" hello") = false := by
  decide

/-- S-printf-array-indexed-rev: 添字逆順の配列要素代入は fail-closed (true) -/
theorem isOpaque_printf_array_indexed_rev :
    isOpaque (asciiBytes "opt[1]='a[0]'; opt[0]='-v'; printf \"${opt[@]}\" '%s' 1") = true := by
  decide

/-- S-printf-array-indexed-2digit-rev: 2桁添字逆順の配列要素代入は fail-closed (true) -/
theorem isOpaque_printf_array_indexed_2digit_rev :
    isOpaque (asciiBytes "opt[10]='a[0]'; opt[2]='-v'; printf \"${opt[@]}\" '%s' 1") = true := by
  decide

/-- S-printf-declare-indexed-rev: クォート付き declare 添字逆順は fail-closed (true) -/
theorem isOpaque_printf_declare_indexed_rev :
    isOpaque (asciiBytes "declare \"opt[1]=a[0]\"; declare \"opt[0]=-v\"; printf \"${opt[@]}\" '%s' 1") = true := by
  decide

/-- S-printf-compound-indexed-rev: 複合配列代入内の添字逆順は fail-closed (true) -/
theorem isOpaque_printf_compound_indexed_rev :
    isOpaque (asciiBytes "opt=([1]='a[0]' [0]='-v'); printf \"${opt[@]}\" '%s' 1") = true := by
  decide

/-- S-printf-declare-compound-indexed-rev: declare -a 複合配列代入内の添字逆順は fail-closed (true) -/
theorem isOpaque_printf_declare_compound_indexed_rev :
    isOpaque (asciiBytes "declare -a opt=([1]='a[0]' [0]='-v'); printf \"${opt[@]}\" '%s' 1") = true := by
  decide

/-- S-printf-compound-plus-indexed-rev: 複合配列代入への += 添字逆順は fail-closed (true) -/
theorem isOpaque_printf_compound_plus_indexed_rev :
    isOpaque (asciiBytes "opt=([1]='a[0]'); opt+=([0]='-v'); printf \"${opt[@]}\" '%s' 1") = true := by
  decide

/-- S-printf-compound-elem-rev: 複合配列代入後の添字逆順代入は fail-closed (true) -/
theorem isOpaque_printf_compound_elem_rev :
    isOpaque (asciiBytes "opt=([1]='a[0]'); opt[0]='-v'; printf \"${opt[@]}\" '%s' 1") = true := by
  decide

/-- S-printf-indexed-scalar-rev: 添字代入後のスカラー代入による index 0 上書きは fail-closed (true) -/
theorem isOpaque_printf_indexed_scalar_rev :
    isOpaque (asciiBytes "opt[1]='a[0]'; opt='-v'; printf \"${opt[@]}\" '%s' 1") = true := by
  decide

/-- S-printf-indexed-benign-rev-ctrl: `-v`/`[` を含まない逆順配列代入は透明 (false) -/
theorem isOpaque_printf_indexed_benign_rev_ctrl :
    isOpaque (asciiBytes "opt=([1]='hello' [0]='world'); printf \"${opt[@]}\" '%s' 1") = false := by
  decide

/-- S-printf-indexed-overwrite-ctrl: 全体再代入で値が置き換わる形状は透明 (false) -/
theorem isOpaque_printf_indexed_overwrite_ctrl :
    isOpaque (asciiBytes "opt=([1]='-v'); opt=('a[0]'); printf \"${opt[@]}\" '%s' 1") = false := by
  decide

/-- S-printf-scalar-plus-safe-ctrl: 添字なしスカラー `+=` の安全順は透明 (false) -/
theorem isOpaque_printf_scalar_plus_safe_ctrl :
    isOpaque (asciiBytes "opt='va[0]'; opt+='-'; printf \"$opt\" '%s' 1") = false := by
  decide

/-- DashVSub.combineBoth は可換 -/
theorem DashVSub.combineBoth_comm (a b : DashVSub) :
    DashVSub.combineBoth a b = DashVSub.combineBoth b a := by
  cases a; cases b
  simp only [DashVSub.combineBoth]
  congr 1 <;> ac_rfl

/-- DashVSub.combineBoth は結合的 (3 ステップ以上の任意順序蓄積で取りこぼさない) -/
theorem DashVSub.combineBoth_assoc (a b c : DashVSub) :
    DashVSub.combineBoth (DashVSub.combineBoth a b) c =
      DashVSub.combineBoth a (DashVSub.combineBoth b c) := by
  cases a; cases b; cases c
  simp only [DashVSub.combineBoth, Bool.and_or_distrib_left, Bool.and_or_distrib_right]
  congr 1 <;> ac_rfl

/-- S-printf-3step-split-plus: 添字逆順の後に `[0]+='v'` を追加する 3-step は fail-closed (true) -/
theorem isOpaque_printf_3step_split_plus :
    isOpaque (asciiBytes "opt[1]='a[0]'; opt[0]='-'; opt[0]+='v'; printf \"${opt[@]}\" '%s' 1") = true := by
  decide

/-- S-printf-3step-compound-scalar-plus: 複合配列の後に scalar 代入・`+=` する 3-step は fail-closed (true) -/
theorem isOpaque_printf_3step_compound_scalar_plus :
    isOpaque (asciiBytes "opt=([1]='a[0]'); opt='-'; opt+='v'; printf \"${opt[@]}\" '%s' 1") = true := by
  decide

/-- S-printf-3step-compound-plus-elem: 複合配列 += と要素 += の 3-step は fail-closed (true) -/
theorem isOpaque_printf_3step_compound_plus_elem :
    isOpaque (asciiBytes "opt=([1]='a[0]'); opt+=([0]='-'); opt[0]+='v'; printf \"${opt[@]}\" '%s' 1") = true := by
  decide

/-- S-printf-3step-declare-quoted: クォートされた declare 3 引数の添字逆順 + `+=` は fail-closed (true) -/
theorem isOpaque_printf_3step_declare_quoted :
    isOpaque (asciiBytes "declare \"opt[1]=a[0]\" \"opt[0]=-\" \"opt[0]+=v\"; printf \"${opt[@]}\" '%s' 1") = true := by
  decide

/-- S-printf-3step-case-split-plus: case 文内の 2 ステップを跨ぐ 3-step は fail-closed (true) -/
theorem isOpaque_printf_3step_case_split_plus :
    isOpaque (asciiBytes "opt=([1]='a[0]'); case x in x) opt[0]='-'; opt[0]+='v';; esac; printf \"${opt[@]}\" '%s' 1") = true := by
  decide

/-- S-printf-3step-octal-split-plus: 0 始まり添字の 3-step は fail-closed (true) -/
theorem isOpaque_printf_3step_octal_split_plus :
    isOpaque (asciiBytes "opt[010]='a[0]'; opt[2]='-'; opt[2]+='v'; printf \"${opt[@]}\" '%s' 1") = true := by
  decide

/-- S-printf-3step-ifs-compound-order: IFS='' と [0]='-' [2]='a[0]' [1]='v' の複合配列は fail-closed (true) -/
theorem isOpaque_printf_3step_ifs_compound_order :
    isOpaque (asciiBytes "IFS=''; opt=([0]='-' [2]='a[0]' [1]='v'); printf \"${opt[*]}\" '%s' 1") = true := by
  decide

/-- S-printf-3step-ifs-indexed-order: 添字順が [0], [2], [1] に分かれた 3-step は fail-closed (true) -/
theorem isOpaque_printf_3step_ifs_indexed_order :
    isOpaque (asciiBytes "opt[0]='-'; opt[2]='a[0]'; opt[1]='v'; IFS=''; printf \"${opt[*]}\" '%s' 1") = true := by
  decide

/-- S-printf-3step-paramsub-insert: `-xa[0]` へ `${a/x/$b}` で `v` を挿入する形は fail-closed (true) -/
theorem isOpaque_printf_3step_paramsub_insert :
    isOpaque (asciiBytes "a='-xa[0]'; b='v'; printf \"${a/x/$b}\" '%s' 1") = true := by
  decide

/-- S-printf-scalar-overwrite-3step-ctrl: スカラー全体置き換え後に `+=` する安全形状は透明 (false) -/
theorem isOpaque_printf_scalar_overwrite_3step_ctrl :
    isOpaque (asciiBytes "opt='a[0]'; opt='-'; opt+='v'; printf \"$opt\" '%s' 1") = false := by
  decide

/-- S-printf-compound-overwrite-3step-ctrl: 複合配列全体置き換え後に `+=` する安全形状は透明 (false) -/
theorem isOpaque_printf_compound_overwrite_3step_ctrl :
    isOpaque (asciiBytes "opt=([1]='-'); opt=('a[0]'); opt+=('v'); printf \"${opt[@]}\" '%s' 1") = false := by
  decide

/-- unknownIfs 単体および空配列との結合は dashVBracket を発火しない (制御形状で過検出しない) -/
theorem DashVSub.combineBoth_empty_unknownIfs :
    (DashVSub.combineBoth DashVSub.empty DashVSub.unknownIfs).dashVBracket = false := by
  decide

/-- 任意の 1 バイト IFS の DashVSub は unknownIfs に包含される (単調性の根拠) -/
theorem DashVSub.fromSingleByte_le_unknownIfs (b : UInt8) :
    let s := DashVSub.fromSingleByte b
    (s.dash = true → DashVSub.unknownIfs.dash = true) ∧
    (s.v = true → DashVSub.unknownIfs.v = true) ∧
    (s.bracket = true → DashVSub.unknownIfs.bracket = true) ∧
    s.dashV = false ∧ s.vBracket = false ∧ s.dashBracket = false ∧ s.dashVBracket = false := by
  unfold DashVSub.fromSingleByte DashVSub.feedByte DashVSub.empty DashVSub.unknownIfs
  by_cases h1 : b == 45 <;> by_cases h2 : b == 118 <;> by_cases h3 : b == 91 <;> simp_all

/-- S-printf-ifs-sep-v: IFS='v' と '-' / 'a[0]' の [*] 結合は fail-closed (true) -/
theorem isOpaque_printf_ifs_sep_v :
    isOpaque (asciiBytes "IFS='v'; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1") = true := by
  decide

/-- S-printf-ifs-sep-dash: IFS='-' と '' / 'va[0]' の [*] 結合は fail-closed (true) -/
theorem isOpaque_printf_ifs_sep_dash :
    isOpaque (asciiBytes "IFS='-'; opt=('' 'va[0]'); printf \"${opt[*]}\" '%s' 1") = true := by
  decide

/-- S-printf-ifs-sep-bracket: IFS='[' と '-va' / '0]' の [*] 結合は fail-closed (true) -/
theorem isOpaque_printf_ifs_sep_bracket :
    isOpaque (asciiBytes "IFS='['; opt=('-va' '0]'); printf \"${opt[*]}\" '%s' 1") = true := by
  decide

/-- S-printf-ifs-sep-multibyte: 先頭バイトが 'v' の複数バイト IFS は fail-closed (true) -/
theorem isOpaque_printf_ifs_sep_multibyte :
    isOpaque (asciiBytes "IFS='v:'; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1") = true := by
  decide

/-- S-printf-ifs-sep-dyn: 展開代入による未知 IFS と '-' / 'a[0]' の [*] 結合は fail-closed (true) -/
theorem isOpaque_printf_ifs_sep_dyn :
    isOpaque (asciiBytes "sep='v'; IFS=\"$sep\"; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1") = true := by
  decide

/-- S-printf-ifs-sep-3elem: 3 要素結合で IFS='v' が間に挟まる形は fail-closed (true) -/
theorem isOpaque_printf_ifs_sep_3elem :
    isOpaque (asciiBytes "IFS='v'; opt=('-' '' 'a[0]'); printf \"${opt[*]}\" '%s' 1") = true := by
  decide

/-- S-printf-ifs-sep-indexed: 添字代入で作った配列の [*] 結合は fail-closed (true) -/
theorem isOpaque_printf_ifs_sep_indexed :
    isOpaque (asciiBytes "IFS='v'; opt[1]='a[0]'; opt[0]='-'; printf \"${opt[*]}\" '%s' 1") = true := by
  decide

/-- S-printf-ifs-sep-at-ctrl: quoted ${opt[@]} は IFS 結合しないため透明 (false) -/
theorem isOpaque_printf_ifs_sep_at_ctrl :
    isOpaque (asciiBytes "IFS='v'; opt=('-' 'a[0]'); printf \"${opt[@]}\" '%s' 1") = false := by
  decide

/-- S-printf-ifs-sep-default-ctrl: IFS 未設定の ${opt[*]} は空白結合のため透明 (false) -/
theorem isOpaque_printf_ifs_sep_default_ctrl :
    isOpaque (asciiBytes "opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1") = false := by
  decide

/-- S-printf-ifs-sep-ansic-default-ctrl: IFS=$' \t\n' の ${opt[*]} は安全先頭バイトのため透明 (false) -/
theorem isOpaque_printf_ifs_sep_ansic_default_ctrl :
    isOpaque (asciiBytes "IFS=$' \\t\\n'; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1") = false := by
  decide

/-- S-printf-ifs-sep-safe-first-ctrl: 先頭バイトが ':' の IFS=':v' は安全先頭バイトのため透明 (false) -/
theorem isOpaque_printf_ifs_sep_safe_first_ctrl :
    isOpaque (asciiBytes "IFS=':v'; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1") = false := by
  decide

/-- S-printf-ifs-sep-dyn-benign-ctrl: 展開代入 IFS でも配列に - や v や [ が無ければ透明 (false) -/
theorem isOpaque_printf_ifs_sep_dyn_benign_ctrl :
    isOpaque (asciiBytes "sep='v'; IFS=\"$sep\"; opt=('hello' 'world'); printf \"${opt[*]}\" '%s' 1") = false := by
  decide

/-- S-ifs-nul-trailing-byte: $'\0'v 等は NUL で $'...' トークンだけが終端し後続の v が IFS 先頭バイトになる -/
theorem isOpaque_ifs_nul_trailing_byte :
    isOpaque (asciiBytes "IFS=$'\\0'v; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1") = true := by
  decide

/-- S-ifs-nested-paramsub-pop: ParamSub / ArrayAssign / Cond を跨ぐネスト ${IFS:=v} を保持する -/
theorem isOpaque_ifs_nested_paramsub_pop :
    isOpaque (asciiBytes "IFS=''; : \"${x:-${IFS:=v}}\"; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1") = true := by
  decide

/-- S-ifs-nested-array-pop: ArrayAssign 内のネスト ${IFS:=v} を pop で保持する -/
theorem isOpaque_ifs_nested_array_pop :
    isOpaque (asciiBytes "IFS=''; dummy=(\"${IFS:=v}\"); opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1") = true := by
  decide

/-- S-ifs-nested-cond-pop: Cond 内のネスト ${IFS:=v} を pop で保持する -/
theorem isOpaque_ifs_nested_cond_pop :
    isOpaque (asciiBytes "IFS=''; [[ -n \"${IFS:=v}\" ]]; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1") = true := by
  decide

/-- S-ifs-printf-maybe-ifs: PrintfMaybe の IFS 変数引数で IFS 上書きを追跡する -/
theorem isOpaque_ifs_printf_maybe_ifs :
    isOpaque (asciiBytes "x='-v'; printf \"$x\" IFS 'v'; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1") = true := by
  decide

/-- S-ifs-printf-brace-vifs: printf の brace 由来の -vIFS 候補を追跡する -/
theorem isOpaque_ifs_printf_brace_vifs :
    isOpaque (asciiBytes "printf {-vIFS,v}; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1") = true := by
  decide

/-- S-ifs-decl-brace-rhs: export IFS={x,v} の brace 展開で未知 IFS を追跡する -/
theorem isOpaque_ifs_decl_brace_rhs :
    isOpaque (asciiBytes "export IFS={x,v}; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1") = true := by
  decide

/-- S-ifs-decl-brace-word: export {x,IFS=v} の brace 展開で未知 IFS を追跡する -/
theorem isOpaque_ifs_decl_brace_word :
    isOpaque (asciiBytes "export {x,IFS=v}; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1") = true := by
  decide

/-- S-ifs-wait-p: wait -p IFS 後の IFS+='v' を追跡する -/
theorem isOpaque_ifs_wait_p :
    isOpaque (asciiBytes "wait -p IFS; IFS+='v'; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1") = true := by
  decide

/-- S-ifs-paramsub-tilde: ${IFS:=~} の unquoted チルダを動的展開として追跡する -/
theorem isOpaque_ifs_paramsub_tilde :
    isOpaque (asciiBytes "HOME='v'; IFS=''; : ${IFS:=~}; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1") = true := by
  decide

/-- S-for-ifs: for IFS in v の変数束縛を追跡する -/
theorem isOpaque_for_ifs :
    isOpaque (asciiBytes "for IFS in v; do opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1; done") = true := by
  decide

/-- S-declare-lower-ifs: declare -l IFS='V' の小文字化を追跡する -/
theorem isOpaque_declare_lower_ifs :
    isOpaque (asciiBytes "declare -l IFS='V'; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1") = true := by
  decide

/-- S-set-positional-star: set -- '-' 'a[0]' と IFS='v' の $* 結合を追跡する -/
theorem isOpaque_set_positional_star :
    isOpaque (asciiBytes "set -- '-' 'a[0]'; IFS='v'; printf \"$*\" '%s' 1") = true := by
  decide

/-- S-set-positional-1: set -- '-va[0]' の $1 を追跡する -/
theorem isOpaque_set_positional_1 :
    isOpaque (asciiBytes "set -- '-va[0]'; printf \"$1\" '%s' 1") = true := by
  decide

/-- S-set-quoted-sep: set "--" '-va[0]' のクォート付き区切り語を $1 として消費せず追跡する -/
theorem isOpaque_set_quoted_sep :
    isOpaque (asciiBytes "set \"--\" '-va[0]'; printf \"$1\" '%s' 1") = true := by
  decide

/-- S-set-escaped-sep: set \-\- '-va[0]' のエスケープ付き区切り語を追跡する -/
theorem isOpaque_set_escaped_sep :
    isOpaque (asciiBytes "set \\-\\- '-va[0]'; printf \"$1\" '%s' 1") = true := by
  decide

/-- S-set-quoted-flag: set "-e" -- '-va[0]' のクォート付きフラグを位置引数と誤認しない -/
theorem isOpaque_set_quoted_flag :
    isOpaque (asciiBytes "set \"-e\" -- '-va[0]'; printf \"$1\" '%s' 1") = true := by
  decide

/-- S-set-expanded-opt: set $x の展開オプションを fail-closed で opaque にする -/
theorem isOpaque_set_expanded_opt :
    isOpaque (asciiBytes "x='--'; set $x '-va[0]'; printf \"$1\" '%s' 1") = true := by
  decide

/-- S-for-semi-positional: for opt; do ... の暗黙 "$@" 束縛を追跡する -/
theorem isOpaque_for_semi_positional :
    isOpaque (asciiBytes "set -- '-va[0]'; for opt; do printf \"$opt\" '%s' 1; done") = true := by
  decide

/-- S-for-semi-ifs: for IFS; do ... の暗黙 "$@" 束縛で IFS 先頭バイトを追跡する -/
theorem isOpaque_for_semi_ifs :
    isOpaque (asciiBytes "set -- 'v'; for IFS; do opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1; done") = true := by
  decide

/-- S-for-nl-before-in: for opt\nin ... の改行跨ぎ in リストを追跡する -/
theorem isOpaque_for_nl_before_in :
    isOpaque (asciiBytes "for opt\nin '-va[0]'; do printf \"$opt\" '%s' 1; done") = true := by
  decide

/-- S-for-nl-before-in-ifs: for IFS\nin v の改行跨ぎ IFS 束縛を追跡する -/
theorem isOpaque_for_nl_before_in_ifs :
    isOpaque (asciiBytes "for IFS\nin v; do opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1; done") = true := by
  decide

/-- S-set-quoted-sep-ctrl: set "--" 'hello' '-va[0]' で $1 は無害のままである -/
theorem isOpaque_set_quoted_sep_ctrl :
    isOpaque (asciiBytes "set \"--\" 'hello' '-va[0]'; printf \"$1\" '%s' 1") = false := by
  decide

/-- S-for-semi-ctrl: 無害な位置パラメータ上の for opt; do ... は透明のまま -/
theorem isOpaque_for_semi_ctrl :
    isOpaque (asciiBytes "set -- 'hello' 'world'; for opt; do printf \"$opt\" '%s' 1; done") = false := by
  decide

/-- S-set-multi-o: set -oo posix noglob で 2 個の option 名を消費し -- 以降を追跡する -/
theorem isOpaque_set_multi_o :
    isOpaque (asciiBytes "set -oo posix noglob -- '-va[0]'; printf \"$1\" '%s' 1") = true := by
  decide

/-- S-set-plus-multi-o: set +oo posix noglob でも 2 個の option 名を消費する -/
theorem isOpaque_set_plus_multi_o :
    isOpaque (asciiBytes "set +oo posix noglob -- '-va[0]'; printf \"$1\" '%s' 1") = true := by
  decide

/-- S-set-multi-o-ctrl: set -oo posix noglob 後の無害位置引数は透明のまま -/
theorem isOpaque_set_multi_o_ctrl :
    isOpaque (asciiBytes "set -oo posix noglob -- 'hello' 'world'; printf \"$1\" '%s' 1") = false := by
  decide

/-- S-for-brace-redir: for opt\n{>/dev/null ...} の metacharacter 区切り `{` を追跡する -/
theorem isOpaque_for_brace_redir :
    isOpaque (asciiBytes "set -- '-va[0]'; for opt\n{>/dev/null printf \"$opt\" '%s' 1;}") = true := by
  decide

/-- S-for-brace-subshell: for opt\n{(...)} の `(` 区切り `{` を追跡する -/
theorem isOpaque_for_brace_subshell :
    isOpaque (asciiBytes "set -- '-va[0]'; for opt\n{(printf \"$opt\" '%s' 1);}") = true := by
  decide

/-- S-set-split-empty-var: 0 語展開しうる $x が位置引数に現れたら opaque に倒す -/
theorem isOpaque_set_split_empty_var :
    isOpaque (asciiBytes "x=''; set -- $x '-va[0]'; printf \"$1\" '%s' 1") = true := by
  decide

/-- S-set-split-at-arr: クォート付き "${arr[@]}" の語数変化を opaque に倒す -/
theorem isOpaque_set_split_at_arr :
    isOpaque (asciiBytes "arr=(); set -- \"${arr[@]}\" '-va[0]'; printf \"$1\" '%s' 1") = true := by
  decide

/-- S-set-split-brace: ブレース展開 {a,b} の語数変化を opaque に倒す -/
theorem isOpaque_set_split_brace :
    isOpaque (asciiBytes "set -- {a,b} '-va[0]'; printf \"$3\" '%s' 1") = true := by
  decide

/-- S-set-quoted-scalar-ctrl: クォート付きスカラー展開 "$FOO" の位置引数は語数不変で透明維持 -/
theorem isOpaque_set_quoted_scalar_ctrl :
    isOpaque (asciiBytes "set -- \"$FOO\" 'hello'; printf \"$1\" '%s' 1") = false := by
  decide

/-- S-set-leading-zero-01: ${01} は先行ゼロを剥がして $1 を引く -/
theorem isOpaque_set_leading_zero_01 :
    isOpaque (asciiBytes "set -- '-va[0]'; printf \"${01}\" '%s' 1") = true := by
  decide

/-- S-set-leading-zero-010: ${010} は先行ゼロを剥がして $10 を引く -/
theorem isOpaque_set_leading_zero_010 :
    isOpaque (asciiBytes "set -- 1 2 3 4 5 6 7 8 9 '-va[0]'; printf \"${010}\" '%s' 1") = true := by
  decide

/-- S-set-zero-ctrl: ${0} は $1 に化けず透明のまま -/
theorem isOpaque_set_zero_ctrl :
    isOpaque (asciiBytes "set -- '-va[0]'; printf \"${0}\" '%s' 1") = false := by
  decide

/-- S-time-for-positional: time for opt; do ... を追跡する -/
theorem isOpaque_time_for_positional :
    isOpaque (asciiBytes "set -- '-va[0]'; time for opt; do printf \"$opt\" '%s' 1; done") = true := by
  decide

/-- S-time-p-for: time -p for opt in ... を追跡する -/
theorem isOpaque_time_p_for :
    isOpaque (asciiBytes "time -p for opt in '-va[0]'; do printf \"$opt\" '%s' 1; done") = true := by
  decide

/-- S-time-for-ctrl: 無害な time for ループは透明のまま -/
theorem isOpaque_time_for_ctrl :
    isOpaque (asciiBytes "time for i in 1 2 3; do echo \"$i\"; done") = false := by
  decide

/-- S-for-ifs-bracket-glob: for IFS in [u-w] のブラケットグロブを動的 IFS として追跡する -/
theorem isOpaque_for_ifs_bracket_glob :
    isOpaque (asciiBytes "for IFS in [u-w]; do opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1; done") = true := by
  decide

/-- S-for-bracket-non-ifs-ctrl: 非 IFS 変数の for f in [u-w] は透明のまま -/
theorem isOpaque_for_bracket_non_ifs_ctrl :
    isOpaque (asciiBytes "for f in [u-w]; do opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1; done") = false := by
  decide

/-- S-non-assign-eq-glob: SetArgs 内の `<ident>=*` は代入にならず glob として fail-closed (true) -/
theorem isOpaque_non_assign_eq_glob :
    isOpaque (asciiBytes "set -- a=* '-va[0]'; printf \"$3\" '%s' 1") = true := by
  decide

/-- S-non-assign-eq-dv: SetArgs/ForList 内の `<ident>=` で `=` 前の文字が wordDv から消えない (true) -/
theorem isOpaque_non_assign_eq_dv :
    isOpaque (asciiBytes "set -- v=1; for IFS; do opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1; done") = true := by
  decide

/-- S-for-non-ifs-brace: 非 IFS ループ変数のブレース展開で `-va[0]` になりうる形を捕捉 (true) -/
theorem isOpaque_for_non_ifs_brace :
    isOpaque (asciiBytes "for opt in -{u..w}a[0]; do printf \"$opt\" '%s' 1; done") = true := by
  decide

/-- S-array-non-ifs-brace: 配列要素のブレース展開で `-va[0]` になりうる形を捕捉 (true) -/
theorem isOpaque_array_non_ifs_brace :
    isOpaque (asciiBytes "opt=(-{u..w}a[0]); printf \"${opt[1]}\" '%s' 1") = true := by
  decide

/-- S-for-non-ifs-glob-star: 非 IFS ループ変数の `*` が printf 先頭引数へ渡る形を捕捉 (true) -/
theorem isOpaque_for_non_ifs_glob_star :
    isOpaque (asciiBytes "for opt in *; do printf \"$opt\" '%s' 1; done") = true := by
  decide

/-- S-tilde-home: 追跡済み HOME のチルダ展開を printf 検査へ反映 (true) -/
theorem isOpaque_tilde_home :
    isOpaque (asciiBytes "HOME='-va[0]'; set -- ~; printf \"$1\" '%s' 1") = true := by
  decide

/-- S-tilde-oldpwd: 追跡済み OLDPWD の `~-` チルダ展開を printf 検査へ反映 (true) -/
theorem isOpaque_tilde_oldpwd :
    isOpaque (asciiBytes "OLDPWD='-va[0]'; set -- ~-; printf \"$1\" '%s' 1") = true := by
  decide

/-- S-tilde-pwd: 追跡済み PWD の `~+` チルダ展開を printf 検査へ反映 (true) -/
theorem isOpaque_tilde_pwd :
    isOpaque (asciiBytes "PWD='-va[0]'; set -- ~+; printf \"$1\" '%s' 1") = true := by
  decide

/-- S-bang-star-at-ctrl: `${!arr[*]}` の後の `@` は別語・後続コマンドでも過検出しない (false) -/
theorem isOpaque_bang_star_at_ctrl :
    isOpaque (asciiBytes "arr=(a b); set -- \"${!arr[*]}\" 'user@example.com'") = false := by
  decide

/-- S-for-brace-tilde-home: `for` リスト内のブレース展開 `{~,x}` で HOME のチルダ展開を捕捉 (true) -/
theorem isOpaque_for_brace_tilde_home :
    isOpaque (asciiBytes "HOME='-va[0]'; for opt in {~,x}; do printf \"$opt\" '%s' 1; done") = true := by
  decide

/-- S-array-brace-tilde-home: 配列要素内のブレース展開 `{~,x}` で HOME のチルダ展開を捕捉 (true) -/
theorem isOpaque_array_brace_tilde_home :
    isOpaque (asciiBytes "HOME='-va[0]'; opt=({~,x}); printf \"${opt[0]}\" '%s' 1") = true := by
  decide

/-- S-for-tilde-brace-home: `for` リスト内の `~{,}` で HOME のチルダ展開を捕捉 (true) -/
theorem isOpaque_for_tilde_brace_home :
    isOpaque (asciiBytes "HOME='-va[0]'; for opt in ~{,}; do printf \"$opt\" '%s' 1; done") = true := by
  decide

/-- S-array-tilde-brace-home: 配列要素内の `~{,}` で HOME のチルダ展開を捕捉 (true) -/
theorem isOpaque_array_tilde_brace_home :
    isOpaque (asciiBytes "HOME='-va[0]'; opt=(~{,}); printf \"${opt[0]}\" '%s' 1") = true := by
  decide

/-- S-for-brace-tilde-oldpwd: `for` リスト内の `{~-,x}` で OLDPWD のチルダ展開を捕捉 (true) -/
theorem isOpaque_for_brace_tilde_oldpwd :
    isOpaque (asciiBytes "OLDPWD='-va[0]'; for opt in {~-,x}; do printf \"$opt\" '%s' 1; done") = true := by
  decide

/-- S-array-brace-tilde-pwd: 配列要素内の `{~+,x}` で PWD のチルダ展開を捕捉 (true) -/
theorem isOpaque_array_brace_tilde_pwd :
    isOpaque (asciiBytes "PWD='-va[0]'; opt=({~+,x}); printf \"${opt[0]}\" '%s' 1") = true := by
  decide

/-- S-param-slash-tilde: `${var/pat/~}` の置換文字列先頭のチルダ展開を捕捉 (true) -/
theorem isOpaque_param_slash_tilde :
    isOpaque (asciiBytes "x=a; HOME='-va[0]'; opt=${x/a/~}; printf \"$opt\" '%s' 1") = true := by
  decide

/-- S-param-dslash-tilde: `${var//pat/~}` の置換文字列先頭のチルダ展開を捕捉 (true) -/
theorem isOpaque_param_dslash_tilde :
    isOpaque (asciiBytes "x=a; HOME='-va[0]'; opt=${x//a/~}; printf \"$opt\" '%s' 1") = true := by
  decide

/-- S-param-slash-tilde-quoted-ctrl: `${var/pat/'~'}` のクォート済みチルダは過検出しない (false) -/
theorem isOpaque_param_slash_tilde_quoted_ctrl :
    isOpaque (asciiBytes "x=a; HOME='-va[0]'; opt=${x/a/'~'}; printf \"$opt\" '%s' 1") = false := by
  decide

/-- S-printf-v-home-tilde: `printf -v HOME` による変更を後続の `~` に反映 (true) -/
theorem isOpaque_printf_v_home_tilde :
    isOpaque (asciiBytes "printf -v HOME '%s' '-va[0]'; set -- ~; printf \"$1\" '%s' 1") = true := by
  decide

/-- S-printf-v-oldpwd-tilde: `printf -v OLDPWD` による変更を後続の `~-` に反映 (true) -/
theorem isOpaque_printf_v_oldpwd_tilde :
    isOpaque (asciiBytes "printf -v OLDPWD '%s' '-va[0]'; set -- ~-; printf \"$1\" '%s' 1") = true := by
  decide

/-- S-printf-v-pwd-tilde: `printf -v PWD` による変更を後続の `~+` に反映 (true) -/
theorem isOpaque_printf_v_pwd_tilde :
    isOpaque (asciiBytes "printf -v PWD '%s' '-va[0]'; set -- ~+; printf \"$1\" '%s' 1") = true := by
  decide

/-- S-read-home-tilde: `read -r HOME` による変更を後続の `~` に反映 (true) -/
theorem isOpaque_read_home_tilde :
    isOpaque (asciiBytes "read -r HOME <<< '-va[0]'; set -- ~; printf \"$1\" '%s' 1") = true := by
  decide

/-- S-param-assign-oldpwd-tilde: `${OLDPWD:=-va[0]}` による変更を後続の `~-` に反映 (true) -/
theorem isOpaque_param_assign_oldpwd_tilde :
    isOpaque (asciiBytes "unset OLDPWD; : ${OLDPWD:=-va[0]}; set -- ~-; printf \"$1\" '%s' 1") = true := by
  decide

/-- S-brace-trailing-empty: `~{x,}` の末尾空分岐で HOME チルダ展開を捕捉 (true) -/
theorem isOpaque_brace_trailing_empty :
    isOpaque (asciiBytes "HOME='-va[0]'; for opt in ~{x,}; do printf \"$opt\" '%s' 1; done") = true := by
  decide

/-- S-brace-adjacent-group-oldpwd: `~{,}{-,x}` の隣接ブレースで OLDPWD チルダ展開を捕捉 (true) -/
theorem isOpaque_brace_adjacent_group_oldpwd :
    isOpaque (asciiBytes "OLDPWD='-va[0]'; for opt in ~{,}{-,x}; do printf \"$opt\" '%s' 1; done") = true := by
  decide

/-- S-brace-adjacent-group-slash-ctrl: `~{,}/dir-1` の `/` 後続ハイフンは OLDPWD を過検出しない (false) -/
theorem isOpaque_brace_adjacent_group_slash_ctrl :
    isOpaque (asciiBytes "OLDPWD='-va[0]'; for opt in ~{,}/dir-1; do printf \"$opt\" '%s' 1; done") = false := by
  decide

/-- S-cmdsub-brace-tilde: `$(printf '%s' {~,})` 内の brace tilde が subDv 経由で伝播 (true) -/
theorem isOpaque_cmdsub_brace_tilde :
    isOpaque (asciiBytes "HOME='-va[0]'; opt=$(printf '%s' {~,}); printf \"$opt\" '%s' 1") = true := by
  decide

/-- S-cmdsub-brace-literal-ctrl: `$(printf '%s' {~})` はコンマ無しのため過検出しない (false) -/
theorem isOpaque_cmdsub_brace_literal_ctrl :
    isOpaque (asciiBytes "HOME='-va[0]'; opt=$(printf '%s' {~}); printf \"$opt\" '%s' 1") = false := by
  decide

/-- S-param-dslash-leading-slash: `${x////~}` の pattern 先頭 `/` を正しく数えて置換側チルダを捕捉 (true) -/
theorem isOpaque_param_dslash_leading_slash :
    isOpaque (asciiBytes "x='/'; HOME='-va[0]'; opt=${x////~}; printf \"$opt\" '%s' 1") = true := by
  decide

/-- S-param-dslash-pat-tilde-ctrl: `${x///~}` は pattern 内チルダのため過検出しない (false) -/
theorem isOpaque_param_dslash_pat_tilde_ctrl :
    isOpaque (asciiBytes "x='/'; HOME='-va[0]'; opt=${x///~}; printf \"$opt\" '%s' 1") = false := by
  decide

/-- S-param-assign-rhs-colon-tilde: `opt=${x:-:~}` の割当 RHS colon 直後チルダを捕捉 (true) -/
theorem isOpaque_param_assign_rhs_colon_tilde :
    isOpaque (asciiBytes "HOME='-va[0]'; opt=${x:-:~}; printf \"${opt#:}\" '%s' 1") = true := by
  decide

/-- S-param-assign-rhs-colon-end-tilde: `opt=${x:-~:a}` の割当 RHS colon 終端チルダを捕捉 (true) -/
theorem isOpaque_param_assign_rhs_colon_end_tilde :
    isOpaque (asciiBytes "HOME='-va[0]'; opt=${x:-~:a}; printf \"${opt%:a}\" '%s' 1") = true := by
  decide

/-- S-param-echo-colon-tilde-ctrl: `echo ${x:-:~}` は非割当文脈のため literal 維持 (false) -/
theorem isOpaque_param_echo_colon_tilde_ctrl :
    isOpaque (asciiBytes "HOME='-va[0]'; echo ${x:-:~}") = false := by
  decide

/-- S-read-arr-quoted-var: `read -r -a "$v"` は ReadArrVar として展開を fail-closed 化 (true) -/
theorem isOpaque_read_arr_quoted_var :
    isOpaque (asciiBytes "v=HOME; read -r -a \"$v\" <<< '-va[0]'; set -- ~; printf \"$1\" '%s' 1") = true := by
  decide

/-- S-read-prompt-quoted-ctrl: `read -p "$prompt" x` は ReadSkipArg 維持で過検出しない (false) -/
theorem isOpaque_read_prompt_quoted_ctrl :
    isOpaque (asciiBytes "read -p \"$prompt\" x") = false := by
  decide

/-- S-decl-brace-export-home: `export {x,HOME=-va[0]}` のブレース代入で HOME を更新 (true) -/
theorem isOpaque_decl_brace_export_home :
    isOpaque (asciiBytes "export {x,HOME=-va[0]}; set -- ~; printf \"$1\" '%s' 1") = true := by
  decide

/-- S-decl-brace-export-opt: `export {x,opt=-va[0]}` のブレース代入で任意変数 opt も更新 (true) -/
theorem isOpaque_decl_brace_export_opt :
    isOpaque (asciiBytes "export {x,opt=-va[0]}; printf \"$opt\" '%s' 1") = true := by
  decide

/-- S-decl-brace-declare-dashdash-home: `declare -- {x,HOME=-v}` のブレース代入で HOME を更新 (true) -/
theorem isOpaque_decl_brace_declare_dashdash_home :
    isOpaque (asciiBytes "declare -- {x,HOME=-v}; opt=~; opt+='a[0]'; printf \"$opt\" '%s' 1") = true := by
  decide

/-- S-decl-brace-safe-ctrl: `export {x,var=hello}` は安全な代入値で過検出しない (false) -/
theorem isOpaque_decl_brace_safe_ctrl :
    isOpaque (asciiBytes "export {x,var=hello}; printf \"$var\" '%s' 1") = false := by
  decide

private theorem stepSingle_len (cur : Frame) (stack : List Frame) (bs : Bytes)
    {cur' stack' rest'} (h : stepSingle cur stack bs = .inr (cur', stack', rest')) :
    rest'.length < bs.length := by
  unfold stepSingle at h
  split at h <;> repeat (first | (cases h <;> simp) | split at h)

private theorem stepComment_len (cur : Frame) (stack : List Frame) (bs : Bytes)
    {cur' stack' rest'} (h : stepComment cur stack bs = .inr (cur', stack', rest')) :
    rest'.length < bs.length := by
  unfold stepComment at h
  split at h <;> try dsimp only at h
  all_goals repeat (first | (cases h <;> simp [List.length_drop] <;> omega) | split at h)

private theorem stepAnsiC_len (cur : Frame) (stack : List Frame) (bs : Bytes)
    {cur' stack' rest'} (h : stepAnsiC cur stack bs = .inr (cur', stack', rest')) :
    rest'.length < bs.length := by
  unfold stepAnsiC at h
  split at h <;> cases h <;> simp [List.length_drop] <;> omega

private theorem stepAnsiCNul_len (cur : Frame) (stack : List Frame) (bs : Bytes)
    {cur' stack' rest'} (h : stepAnsiCNul cur stack bs = .inr (cur', stack', rest')) :
    rest'.length < bs.length := by
  unfold stepAnsiCNul at h
  split at h <;> cases h <;> simp [List.length_drop] <;> omega

private theorem stepDouble_len (cur : Frame) (stack : List Frame) (bs : Bytes)
    {cur' stack' rest'} (h : stepDouble cur stack bs = .inr (cur', stack', rest')) :
    rest'.length < bs.length := by
  unfold stepDouble at h
  split at h <;> repeat (first
    | (cases h <;> simp at * <;> omega)
    | (refine withSkipCont_lt h (fun _ _ h => ?_))
    | (refine withSkipCont_le (by simp at *; omega) h (fun _ _ h => ?_))
    | split at h)

private theorem stepArith_len (cur : Frame) (stack : List Frame) (bs : Bytes)
    {cur' stack' rest'} (h : stepArith cur stack bs = .inr (cur', stack', rest')) :
    rest'.length < bs.length := by
  unfold stepArith at h
  split at h <;> repeat (first
    | (cases h <;> simp at * <;> omega)
    | (refine withSkipCont_lt h (fun _ _ h => ?_))
    | (refine withSkipCont_le (by simp at *; omega) h (fun _ _ h => ?_))
    | split at h)

private theorem stepParamArith_len (cur : Frame) (stack : List Frame) (bs : Bytes)
    {cur' stack' rest'} (h : stepParamArith cur stack bs = .inr (cur', stack', rest')) :
    rest'.length < bs.length := by
  unfold stepParamArith at h
  split at h <;> repeat (first | (cases h <;> simp <;> omega) | split at h)

private theorem stepParamSub_len (inDouble : Bool) (cur : Frame) (stack : List Frame) (bs : Bytes)
    {cur' stack' rest'} (h : stepParamSub inDouble cur stack bs = .inr (cur', stack', rest')) :
    rest'.length < bs.length := by
  unfold stepParamSub at h
  split at h <;> repeat (first
    | (cases h <;> simp [List.length_drop] at * <;> omega)
    | (refine withSkipCont_lt h (fun _ _ h => ?_))
    | (refine withSkipCont_le (by simp at *; omega) h (fun _ _ h => ?_))
    | split at h)

private theorem stepOpenParen_len (cur : Frame) (stack : List Frame) (rest : Bytes)
    {cur' stack' rest'} (h : stepOpenParen cur stack rest = .inr (cur', stack', rest')) :
    rest'.length ≤ rest.length := by
  unfold stepOpenParen at h
  dsimp only at h
  repeat (first | (cases h <;> simp <;> omega) | split at h)

private theorem stepNone_len (cur : Frame) (stack : List Frame) (bs : Bytes)
    {cur' stack' rest'} (h : stepNone cur stack bs = .inr (cur', stack', rest')) :
    rest'.length < bs.length := by
  unfold stepNone at h
  split at h <;> try dsimp only at h
  all_goals repeat (first
    | (cases h <;> simp [List.length_drop] at * <;> omega)
    | (have := stepOpenParen_len _ _ _ h; simp at *; omega)
    | (refine withSkipCont_lt h (fun _ _ h => ?_))
    | (refine withSkipCont_le (by simp at *; omega) h (fun _ _ h => ?_))
    | split at h)

private theorem stepOpaque_len (cur : Frame) (stack : List Frame) (bs : Bytes)
    {cur' stack' rest'} (h : stepOpaque cur stack bs = .inr (cur', stack', rest')) :
    rest'.length < bs.length := by
  unfold stepOpaque at h
  cases hq : cur.quote with
  | comment => rw [hq] at h; exact stepComment_len _ _ _ h
  | single => rw [hq] at h; exact stepSingle_len _ _ _ h
  | ansiC => rw [hq] at h; exact stepAnsiC_len _ _ _ h
  | ansiCNul => rw [hq] at h; exact stepAnsiCNul_len _ _ _ h
  | double => rw [hq] at h; exact stepDouble_len _ _ _ h
  | none =>
    rw [hq] at h
    cases hd : cur.delim with
    | arith => rw [hd] at h; exact stepArith_len _ _ _ h
    | paramSub inDouble =>
      rw [hd] at h
      by_cases ha : cur.paramArith
      · simp only [ha, ite_true] at h; exact stepParamArith_len _ _ _ h
      · simp only [ha] at h; exact stepParamSub_len _ _ _ _ h
    | _ => rw [hd] at h; exact stepNone_len _ _ _ h

private theorem isOpaqueGo_fuel_irrel (f1 : Nat) :
    ∀ (f2 : Nat) cur stack bs, bs.length < f1 → bs.length < f2 →
      isOpaqueGo f1 cur stack bs = isOpaqueGo f2 cur stack bs := by
  induction f1 with
  | zero => intro _ _ _ bs h1; omega
  | succ f1 ih =>
    intro f2 cur stack bs h1 h2
    cases f2 with
    | zero => omega
    | succ f2 =>
      unfold isOpaqueGo
      cases hs : stepOpaque cur stack bs with
      | inl b => rfl
      | inr nxt =>
        obtain ⟨cur', stack', rest'⟩ := nxt
        have hlt := stepOpaque_len cur stack bs hs
        exact ih f2 cur' stack' rest' (by omega) (by omega)

/-- S-single: 閉じないシングルクォートは fail-closed (true) -/
private theorem isOpaqueGo_unclosed_single (fuel : Nat) :
    ∀ (f : Frame) (stack : List Frame) (bs : Bytes),
      f.quote = .single → 39 ∉ bs → isOpaqueGo fuel f stack bs = true := by
  induction fuel with
  | zero => intro _ _ _ _ _; rfl
  | succ fuel ih =>
    intro f stack bs hf h
    cases bs with
    | nil => simp [isOpaqueGo, stepOpaque, stepSingle, hf]
    | cons b rest =>
      have hb : b ≠ 39 := fun he => h (he ▸ List.mem_cons_self)
      have hrest : 39 ∉ rest := fun hm => h (List.mem_cons_of_mem b hm)
      have hq : (f.addWordByte b true).quote = .single := by simp [Frame.addWordByte, hf]
      have hstep : stepOpaque f stack (b :: rest) = .inr (f.addWordByte b true, stack, rest) := by
        simp [stepOpaque, hf, stepSingle, hb]
      simp only [isOpaqueGo, hstep]
      exact ih (f.addWordByte b true) stack rest hq hrest

theorem isOpaque_unclosed_single (bs : Bytes) (h : 39 ∉ bs) : isOpaque (39 :: bs) = true := by
  unfold isOpaque
  have hstep : stepOpaque (Frame.fresh .top) [] (39 :: bs) =
      .inr ({ Frame.fresh .top with ioVarSub := .bad, quote := .single, inWord := true, wordHadQuotes := true }, [], bs) := by
    rfl
  simp only [List.length_cons, isOpaqueGo, hstep]
  exact isOpaqueGo_unclosed_single (bs.length + 1) _ [] bs rfl h

/-- S-comment: `# ... \n` のコメント行は改行で確実に `.none` に戻り、後続の判定に影響しない -/
private theorem isOpaqueGo_comment_skip (fuel : Nat) (f : Frame) (stack : List Frame)
    (cmt rest : Bytes) (hq : f.quote = .comment) (h : ∀ b ∈ cmt, b ≠ 10)
    (hfuel : (cmt ++ 10 :: rest).length < fuel) :
    isOpaqueGo fuel f stack (cmt ++ 10 :: rest) =
      isOpaqueGo (fuel - cmt.length) f stack (10 :: rest) := by
  induction cmt generalizing fuel with
  | nil => simp
  | cons b cs ih =>
    cases fuel with
    | zero => simp at hfuel
    | succ fuel =>
      have hb : b ≠ 10 := h b List.mem_cons_self
      have hcs : ∀ x ∈ cs, x ≠ 10 := fun x hx => h x (List.mem_cons_of_mem b hx)
      have hstep : stepOpaque f stack (b :: (cs ++ 10 :: rest)) = .inr (f, stack, cs ++ 10 :: rest) := by
        simp [stepOpaque, hq, stepComment, hb]
      simp only [List.cons_append, List.length_cons]
      conv => lhs; unfold isOpaqueGo; rw [hstep]
      dsimp only
      have hsub : fuel + 1 - (cs.length + 1) = fuel - cs.length := by omega
      rw [hsub]
      exact ih fuel hcs (by simp only [List.length_append, List.length_cons] at hfuel ⊢; omega)

theorem isOpaque_comment_line (cmt rest : Bytes) (h : ∀ b ∈ cmt, b ≠ 10) :
    isOpaque (35 :: cmt ++ 10 :: rest) = isOpaque rest := by
  unfold isOpaque
  simp only [List.cons_append, List.length_cons]
  have hstep1 : stepOpaque (Frame.fresh .top) [] (35 :: (cmt ++ 10 :: rest)) =
      .inr ({ Frame.fresh .top with quote := .comment }, [], cmt ++ 10 :: rest) := by
    rfl
  conv => lhs; unfold isOpaqueGo; rw [hstep1]; dsimp only
  have hlen : (cmt ++ 10 :: rest).length + 1 = cmt.length + rest.length + 2 := by
    simp [List.length_append]; omega
  rw [hlen, isOpaqueGo_comment_skip (cmt.length + rest.length + 2) _ [] cmt rest rfl h (by simp [List.length_append]; omega)]
  have hsub : cmt.length + rest.length + 2 - cmt.length = rest.length + 2 := by omega
  rw [hsub]
  have hstep2 : stepOpaque { Frame.fresh .top with quote := .comment } [] (10 :: rest) =
      .inr (Frame.fresh .top, [], rest) := by
    rfl
  conv => lhs; unfold isOpaqueGo; rw [hstep2]; dsimp only

/-- T1: has_word は「前後が語を作らない文字か端である w の出現がある」と同値 -/
theorem hasWord_spec (s w : Bytes) :
    hasWord s w = true ↔
      w ≠ [] ∧ ∃ p q, s = p ++ w ++ q ∧
        (∀ b, p.getLast? = some b → isWordish b = false) ∧
        (∀ b, q.head? = some b → isWordish b = false) := by
  unfold hasWord
  simp only [Bool.and_eq_true, Bool.not_eq_true', List.isEmpty_eq_false_iff, decide_eq_true_eq,
    List.any_eq_true, List.mem_range, Bool.or_eq_true, beq_iff_eq, ne_eq]
  constructor
  · rintro ⟨⟨hw, hlen⟩, i, hi, ⟨htake, hl⟩, hr⟩
    refine ⟨hw, s.take i, s.drop (i + w.length), ?_, ?_, ?_⟩
    · conv => lhs; rw [← List.take_append_drop i s, ← List.take_append_drop w.length (s.drop i)]
      rw [htake, List.drop_drop, List.append_assoc]
    · intro b hb
      have hi0 : i ≠ 0 := by rintro rfl; simp at hb
      rcases hl with hl | hl
      · exact absurd hl hi0
      · have hi1 : i - 1 < i := by omega
        rw [List.getLast?_eq_getElem?, List.length_take, List.getElem?_take] at hb
        have hmin : min i s.length - 1 = i - 1 := by omega
        simp only [hmin, hi1, ite_true] at hb
        rw [List.getD_eq_getElem?_getD, hb] at hl
        simpa using hl
    · intro b hb
      rcases hr with hr | hr
      · rw [hr] at hb; simp at hb
      · rw [List.head?_drop] at hb
        rw [List.getD_eq_getElem?_getD, hb] at hr
        simpa using hr
  · rintro ⟨hw, p, q, rfl, hp, hq⟩
    refine ⟨⟨hw, by simp only [List.length_append]; omega⟩, p.length,
      by simp only [List.length_append]; omega, ⟨?_, ?_⟩, ?_⟩
    · rw [List.append_assoc, List.drop_left, List.take_left]
    · cases h : p.getLast? with
      | none => left; simpa using h
      | some b =>
        right
        have hne : p ≠ [] := by intro h'; subst h'; simp at h
        have hlt : p.length - 1 < p.length := by
          have := List.length_pos_iff.mpr hne; omega
        rw [List.getD_eq_getElem?_getD, List.append_assoc, List.getElem?_append_left hlt,
          ← List.getLast?_eq_getElem?, h]
        exact hp b h
    · cases h : q.head? with
      | none => left; rw [List.head?_eq_none_iff] at h; subst h; simp
      | some b =>
        right
        rw [List.getD_eq_getElem?_getD, List.getElem?_append_right (by simp),
          List.length_append, Nat.sub_self, ← List.head?_eq_getElem?, h]
        exact hq b h

/-- T2a: command が文字列でなければ全員を起動する -/
theorem select_none (es : List Entry) : select es none = es := by
  rfl

/-- T2b: 選ぶのは元の並びを保った部分列だけ -/
theorem select_sublist (es : List Entry) (c : Option Bytes) : (select es c).Sublist es := by
  cases c with
  | none => exact List.Sublist.refl es
  | some raw =>
    unfold select
    dsimp only
    split
    · exact List.Sublist.refl es
    · exact List.filter_sublist

/-- T2c: コマンド位置が不透明な場合は全 entry を起動する (fail-closed) -/
theorem select_opaque (es : List Entry) (raw : Bytes) (h : isOpaque raw = true) :
    select es (some raw) = es := by
  simp [select, h]

/-- T3: コマンド位置が静的に透明なとき、生の command、`\` `"` `'` 除去後の command、
    行継続正規化後の command のどれかで当たる entry は必ず起動し、どれでも当たらない entry は起動しない -/
theorem mem_select (es : List Entry) (raw : Bytes) (e : Entry) (h : isOpaque raw = false) :
    e ∈ select es (some raw) ↔
      e ∈ es ∧ (triggered e [raw] = true ∨ triggered e [stripQuotes raw] = true ∨ triggered e [strip raw] = true) := by
  simp only [select, h, Bool.false_eq_true, ite_false, List.mem_filter, triggered,
    List.any_cons, List.any_nil, Bool.or_false, Bool.or_eq_true, or_assoc]

/-- os の中に decision が d の子がいるかどうかが、merge の分岐条件 (filter の非空) と一致する -/
theorem pick_isEmpty (os : List (Option Outcome)) (d : String) :
    ((os.filterMap id).filter (·.decision == some d)).isEmpty = true ↔
      ∀ x, some x ∈ os → x.decision ≠ some d := by
  simp [List.isEmpty_iff, List.filter_eq_nil_iff, List.mem_filterMap]

theorem pick_nonempty (os : List (Option Outcome)) (r : Outcome) (d : String)
    (hr : some r ∈ os) (hd : r.decision = some d) :
    ((os.filterMap id).filter (·.decision == some d)).isEmpty = false := by
  cases h : ((os.filterMap id).filter (·.decision == some d)).isEmpty with
  | false => rfl
  | true => exact absurd hd ((pick_isEmpty os d).mp h r hr)

/-- T4a: deny が 1 件でもあれば deny -/
theorem merge_deny (os : List (Option Outcome)) (r : Outcome)
    (hr : some r ∈ os) (hd : r.decision = some "deny") :
    ∃ o, merge os = some o ∧ o.decision = some "deny" := by
  have h := pick_nonempty os r _ hr hd
  unfold merge
  simp only [h, Bool.not_false, ite_true]
  exact ⟨_, rfl, rfl⟩

/-- T4b: deny が無く ask があれば ask -/
theorem merge_ask (os : List (Option Outcome)) (r : Outcome)
    (hr : some r ∈ os) (ha : r.decision = some "ask")
    (hn : ∀ x, some x ∈ os → x.decision ≠ some "deny") :
    ∃ o, merge os = some o ∧ o.decision = some "ask" := by
  have hd := (pick_isEmpty os "deny").mpr hn
  have h := pick_nonempty os r _ hr ha
  unfold merge
  simp only [hd, h, Bool.not_false, Bool.not_true, ite_true, Bool.false_eq_true, ite_false]
  exact ⟨_, rfl, rfl⟩

/-- T4c: deny と ask 以外の decision (allow 等) は出さない -/
theorem merge_decision (os : List (Option Outcome)) (o : Out) (h : merge os = some o) :
    o.decision = none ∨ o.decision = some "deny" ∨ o.decision = some "ask" := by
  unfold merge at h
  dsimp only at h
  split at h
  · cases h; simp
  · split at h
    · cases h; simp
    · split at h
      · cases h
      · cases h; simp

/-- dedupe は先に集めたものを消さない -/
theorem dedupe_go_mono (acc xs : List Outcome) (u : Outcome) (hu : u ∈ acc) :
    u ∈ xs.foldl (fun acc x => if acc.any (·.reason == x.reason) then acc else acc ++ [x]) acc := by
  induction xs generalizing acc with
  | nil => exact hu
  | cons x xs ih =>
    simp only [List.foldl_cons]
    apply ih
    split
    · exact hu
    · exact List.mem_append_left _ hu

/-- 入力のどの理由文も、dedupe の結果のどれかと同じ理由文として残る -/
theorem dedupe_go_cover (acc xs : List Outcome) (x : Outcome) (hx : x ∈ xs) :
    ∃ u ∈ xs.foldl (fun acc x => if acc.any (·.reason == x.reason) then acc else acc ++ [x]) acc,
      u.reason = x.reason := by
  induction xs generalizing acc with
  | nil => cases hx
  | cons y ys ih =>
    simp only [List.foldl_cons]
    rcases List.mem_cons.mp hx with rfl | hx
    · split
      · rename_i h
        obtain ⟨u, hu, he⟩ := List.any_eq_true.mp h
        exact ⟨u, dedupe_go_mono _ _ _ hu, by simpa using he⟩
      · exact ⟨x, dedupe_go_mono _ _ _ (by simp), rfl⟩
    · exact ih _ hx

theorem infix_intercalate (sep x : List Char) (l : List (List Char)) (hx : x ∈ l) :
    x <:+: sep.intercalate l := by
  induction l with
  | nil => cases hx
  | cons a l ih =>
    cases l with
    | nil =>
      rw [List.mem_singleton.mp hx]
      simp [List.intercalate]
    | cons b l =>
      rw [List.intercalate_cons_cons]
      rcases List.mem_cons.mp hx with rfl | hx
      · exact (List.prefix_append _ _).isInfix.trans
          ((List.prefix_append _ _).isInfix)
      · exact (ih hx).trans (List.suffix_append _ _).isInfix

/-- joined は入力のどの理由文も部分列として含む -/
theorem joined_keeps (xs : List Outcome) (x : Outcome) (hx : x ∈ xs) :
    x.reason.toList <:+: (joined xs).toList := by
  obtain ⟨u, hu, he⟩ := dedupe_go_cover [] xs x hx
  unfold joined
  split
  · rename_i v hv
    have : u = v := by
      have := hu; unfold dedupe at hv; rw [hv] at this; simpa using this
    subst this
    rw [he]
    exact List.infix_refl _
  · rw [String.toList_intercalate]
    apply List.IsInfix.trans _ (infix_intercalate _ _ _ (List.mem_map_of_mem
      (List.mem_map_of_mem (f := fun u : Outcome => s!"[{u.name}]\n{u.reason}") hu)))
    show x.reason.toList <:+: ("[" ++ u.name ++ "]\n" ++ u.reason).toList
    rw [he]
    simp only [String.toList_append]
    exact (List.suffix_append _ _).isInfix

/-- T5: deny した子の理由文は、合成後の理由文に部分列としてすべて残る -/
theorem merge_keeps_deny_reason (os : List (Option Outcome)) (r : Outcome)
    (hr : some r ∈ os) (hd : r.decision = some "deny") :
    ∃ o rsn, merge os = some o ∧ o.reason = some rsn ∧ r.reason.toList <:+: rsn.toList := by
  have h := pick_nonempty os r _ hr hd
  unfold merge
  simp only [h, Bool.not_false, ite_true]
  refine ⟨_, _, rfl, rfl, joined_keeps _ _ ?_⟩
  simp [List.mem_filter, List.mem_filterMap, hr, hd]

/-- T6: 何も返さないのは deny・ask・ctx・sys がどれも無いときだけ -/
theorem merge_none (os : List (Option Outcome)) :
    merge os = none ↔
      (∀ x, some x ∈ os → x.decision ≠ some "deny" ∧ x.decision ≠ some "ask") ∧
      "\n\n".intercalate ((os.filterMap id).filterMap (·.ctx)) = "" ∧
      "\n\n".intercalate ((os.filterMap id).filterMap (·.sys)) = "" := by
  have hd := pick_isEmpty os "deny"
  have ha := pick_isEmpty os "ask"
  unfold merge
  dsimp only
  constructor
  · intro h
    split at h
    · cases h
    · split at h
      · cases h
      · split at h
        · rename_i h1 h2 h3
          simp only [Bool.not_eq_true', Bool.not_eq_false, Bool.and_eq_true, String.isEmpty_iff]
            at h1 h2 h3
          exact ⟨fun x hx => ⟨hd.mp h1 x hx, ha.mp h2 x hx⟩, h3⟩
        · cases h
  · rintro ⟨hx, hc, hs⟩
    have h1 := hd.mpr fun x h => (hx x h).1
    have h2 := ha.mpr fun x h => (hx x h).2
    simp only [h1, h2, hc, hs, Bool.not_true, Bool.false_eq_true, ite_false]
    rfl

end BashGates

-- 証明が sorry や native_decide に頼っていないことの確認 (propext / Classical.choice / Quot.sound だけが出る)
#print axioms BashGates.stripQuotes_no_quotes_or_escape
#print axioms BashGates.strip_no_quotes_or_escape
#print axioms BashGates.isOpaque_empty
#print axioms BashGates.isOpaque_trailing_bs
#print axioms BashGates.isOpaque_eval
#print axioms BashGates.isOpaque_xargs_find_expr_repl
#print axioms BashGates.isOpaque_xargs_find_first_path_repl
#print axioms BashGates.isOpaque_xargs_find_name_value_repl
#print axioms BashGates.isOpaque_printf_dash_exp
#print axioms BashGates.isOpaque_printf_split_assign
#print axioms BashGates.isOpaque_printf_plus_assign
#print axioms BashGates.isOpaque_printf_array_assign
#print axioms BashGates.isOpaque_printf_export_assign
#print axioms BashGates.isOpaque_printf_bracket_glob
#print axioms BashGates.isOpaque_printf_dash_ctrl
#print axioms BashGates.isOpaque_printf_single_bracket_ctrl
#print axioms BashGates.isOpaque_printf_array_plus
#print axioms BashGates.isOpaque_printf_array_empty_plus
#print axioms BashGates.isOpaque_printf_array_indexed
#print axioms BashGates.isOpaque_printf_export_quoted
#print axioms BashGates.isOpaque_printf_declare_quoted
#print axioms BashGates.isOpaque_printf_case_semi
#print axioms BashGates.isOpaque_printf_case_plus
#print axioms BashGates.isOpaque_printf_case_overwrite_ctrl
#print axioms BashGates.isOpaque_printf_export_quoted_ctrl
#print axioms BashGates.isOpaque_printf_array_indexed_rev
#print axioms BashGates.isOpaque_printf_array_indexed_2digit_rev
#print axioms BashGates.isOpaque_printf_declare_indexed_rev
#print axioms BashGates.isOpaque_printf_compound_indexed_rev
#print axioms BashGates.isOpaque_printf_declare_compound_indexed_rev
#print axioms BashGates.isOpaque_printf_compound_plus_indexed_rev
#print axioms BashGates.isOpaque_printf_compound_elem_rev
#print axioms BashGates.isOpaque_printf_indexed_scalar_rev
#print axioms BashGates.isOpaque_printf_indexed_benign_rev_ctrl
#print axioms BashGates.isOpaque_printf_indexed_overwrite_ctrl
#print axioms BashGates.isOpaque_printf_scalar_plus_safe_ctrl
#print axioms BashGates.DashVSub.combineBoth_comm
#print axioms BashGates.DashVSub.combineBoth_assoc
#print axioms BashGates.isOpaque_printf_3step_split_plus
#print axioms BashGates.isOpaque_printf_3step_compound_scalar_plus
#print axioms BashGates.isOpaque_printf_3step_compound_plus_elem
#print axioms BashGates.isOpaque_printf_3step_declare_quoted
#print axioms BashGates.isOpaque_printf_3step_case_split_plus
#print axioms BashGates.isOpaque_printf_3step_octal_split_plus
#print axioms BashGates.isOpaque_printf_3step_ifs_compound_order
#print axioms BashGates.isOpaque_printf_3step_ifs_indexed_order
#print axioms BashGates.isOpaque_printf_3step_paramsub_insert
#print axioms BashGates.isOpaque_printf_scalar_overwrite_3step_ctrl
#print axioms BashGates.isOpaque_printf_compound_overwrite_3step_ctrl
#print axioms BashGates.DashVSub.combineBoth_empty_unknownIfs
#print axioms BashGates.DashVSub.fromSingleByte_le_unknownIfs
#print axioms BashGates.isOpaque_printf_ifs_sep_v
#print axioms BashGates.isOpaque_printf_ifs_sep_dash
#print axioms BashGates.isOpaque_printf_ifs_sep_bracket
#print axioms BashGates.isOpaque_printf_ifs_sep_multibyte
#print axioms BashGates.isOpaque_printf_ifs_sep_dyn
#print axioms BashGates.isOpaque_printf_ifs_sep_3elem
#print axioms BashGates.isOpaque_printf_ifs_sep_indexed
#print axioms BashGates.isOpaque_printf_ifs_sep_at_ctrl
#print axioms BashGates.isOpaque_printf_ifs_sep_default_ctrl
#print axioms BashGates.isOpaque_printf_ifs_sep_ansic_default_ctrl
#print axioms BashGates.isOpaque_printf_ifs_sep_safe_first_ctrl
#print axioms BashGates.isOpaque_printf_ifs_sep_dyn_benign_ctrl
#print axioms BashGates.isOpaque_ifs_nul_trailing_byte
#print axioms BashGates.isOpaque_ifs_nested_paramsub_pop
#print axioms BashGates.isOpaque_ifs_nested_array_pop
#print axioms BashGates.isOpaque_ifs_nested_cond_pop
#print axioms BashGates.isOpaque_ifs_printf_maybe_ifs
#print axioms BashGates.isOpaque_ifs_printf_brace_vifs
#print axioms BashGates.isOpaque_ifs_decl_brace_rhs
#print axioms BashGates.isOpaque_ifs_decl_brace_word
#print axioms BashGates.isOpaque_ifs_wait_p
#print axioms BashGates.isOpaque_ifs_paramsub_tilde
#print axioms BashGates.isOpaque_for_ifs
#print axioms BashGates.isOpaque_declare_lower_ifs
#print axioms BashGates.isOpaque_set_positional_star
#print axioms BashGates.isOpaque_set_positional_1
#print axioms BashGates.isOpaque_set_quoted_sep
#print axioms BashGates.isOpaque_set_escaped_sep
#print axioms BashGates.isOpaque_set_quoted_flag
#print axioms BashGates.isOpaque_set_expanded_opt
#print axioms BashGates.isOpaque_for_semi_positional
#print axioms BashGates.isOpaque_for_semi_ifs
#print axioms BashGates.isOpaque_for_nl_before_in
#print axioms BashGates.isOpaque_for_nl_before_in_ifs
#print axioms BashGates.isOpaque_set_quoted_sep_ctrl
#print axioms BashGates.isOpaque_for_semi_ctrl
#print axioms BashGates.isOpaque_set_multi_o
#print axioms BashGates.isOpaque_set_plus_multi_o
#print axioms BashGates.isOpaque_set_multi_o_ctrl
#print axioms BashGates.isOpaque_for_brace_redir
#print axioms BashGates.isOpaque_for_brace_subshell
#print axioms BashGates.isOpaque_set_split_empty_var
#print axioms BashGates.isOpaque_set_split_at_arr
#print axioms BashGates.isOpaque_set_split_brace
#print axioms BashGates.isOpaque_set_quoted_scalar_ctrl
#print axioms BashGates.isOpaque_set_leading_zero_01
#print axioms BashGates.isOpaque_set_leading_zero_010
#print axioms BashGates.isOpaque_set_zero_ctrl
#print axioms BashGates.isOpaque_time_for_positional
#print axioms BashGates.isOpaque_time_p_for
#print axioms BashGates.isOpaque_time_for_ctrl
#print axioms BashGates.isOpaque_for_ifs_bracket_glob
#print axioms BashGates.isOpaque_for_bracket_non_ifs_ctrl
#print axioms BashGates.isOpaque_non_assign_eq_glob
#print axioms BashGates.isOpaque_non_assign_eq_dv
#print axioms BashGates.isOpaque_for_non_ifs_brace
#print axioms BashGates.isOpaque_array_non_ifs_brace
#print axioms BashGates.isOpaque_for_non_ifs_glob_star
#print axioms BashGates.isOpaque_tilde_home
#print axioms BashGates.isOpaque_tilde_oldpwd
#print axioms BashGates.isOpaque_tilde_pwd
#print axioms BashGates.isOpaque_bang_star_at_ctrl
#print axioms BashGates.isOpaque_for_brace_tilde_home
#print axioms BashGates.isOpaque_array_brace_tilde_home
#print axioms BashGates.isOpaque_for_tilde_brace_home
#print axioms BashGates.isOpaque_array_tilde_brace_home
#print axioms BashGates.isOpaque_for_brace_tilde_oldpwd
#print axioms BashGates.isOpaque_array_brace_tilde_pwd
#print axioms BashGates.isOpaque_param_slash_tilde
#print axioms BashGates.isOpaque_param_dslash_tilde
#print axioms BashGates.isOpaque_param_slash_tilde_quoted_ctrl
#print axioms BashGates.isOpaque_printf_v_home_tilde
#print axioms BashGates.isOpaque_printf_v_oldpwd_tilde
#print axioms BashGates.isOpaque_printf_v_pwd_tilde
#print axioms BashGates.isOpaque_read_home_tilde
#print axioms BashGates.isOpaque_param_assign_oldpwd_tilde
#print axioms BashGates.isOpaque_brace_trailing_empty
#print axioms BashGates.isOpaque_brace_adjacent_group_oldpwd
#print axioms BashGates.isOpaque_brace_adjacent_group_slash_ctrl
#print axioms BashGates.isOpaque_cmdsub_brace_tilde
#print axioms BashGates.isOpaque_cmdsub_brace_literal_ctrl
#print axioms BashGates.isOpaque_param_dslash_leading_slash
#print axioms BashGates.isOpaque_param_dslash_pat_tilde_ctrl
#print axioms BashGates.isOpaque_param_assign_rhs_colon_tilde
#print axioms BashGates.isOpaque_param_assign_rhs_colon_end_tilde
#print axioms BashGates.isOpaque_param_echo_colon_tilde_ctrl
#print axioms BashGates.isOpaque_read_arr_quoted_var
#print axioms BashGates.isOpaque_read_prompt_quoted_ctrl
#print axioms BashGates.isOpaque_decl_brace_export_home
#print axioms BashGates.isOpaque_decl_brace_export_opt
#print axioms BashGates.isOpaque_decl_brace_declare_dashdash_home
#print axioms BashGates.isOpaque_decl_brace_safe_ctrl
#print axioms BashGates.isOpaque_unclosed_single
#print axioms BashGates.isOpaque_comment_line
#print axioms BashGates.hasWord_spec
#print axioms BashGates.select_none
#print axioms BashGates.select_sublist
#print axioms BashGates.select_opaque
#print axioms BashGates.mem_select
#print axioms BashGates.merge_deny
#print axioms BashGates.merge_ask
#print axioms BashGates.merge_decision
#print axioms BashGates.merge_keeps_deny_reason
#print axioms BashGates.merge_none
