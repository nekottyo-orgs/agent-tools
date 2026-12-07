/-
目的: bash-gates/src/main.rs の判定部 (has_word / triggered / select) と合成部
      (joined / merge) を写したモデルと、その性質の証明。

範囲 (why):
  - 証明の対象はこのモデル。Rust との一致は main.rs の #[cfg(test)] が、Vectors.lean の
    `main` が書き出す突き合わせ表 (vectors.txt) を読んで関数単位で確かめる
    (表の作り直しは repo root で `d=$(mktemp -d) && lean -q -R bash-gates/lean -o "$d/BashGates.olean" bash-gates/lean/BashGates.lean && LEAN_PATH="$d" lean --run bash-gates/lean/Vectors.lean`)
  - spawn・timeout・kill・stale 時の exec・JSON の解釈は対象外。command は「文字列なら
    そのバイト列、文字列でなければ none」として受ける (serde と Lean の JSON は重複キー等で
    挙動が違いうるため、解釈はモデルに入れない)
  - 文字列はバイト列 (List UInt8) で扱う。Rust の has_word がバイト添字だから。quote 除去は
    Rust では char 単位だが、UTF-8 の多バイト列は ASCII のバイトを含まないので同じ結果になる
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

private def asciiBytes (s : String) : Bytes := s.toUTF8.toList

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

private def isDollarVarChar (b : UInt8) : Bool :=
  isIdentCharB b || b == 64 || b == 42 || b == 35 || b == 63 ||
  b == 36 || b == 33 || b == 45 || b == 123

private def basenameB (bs : Bytes) : Bytes :=
  bs.foldl (fun acc b => if b == 47 then [] else acc ++ [b]) []

private def cmdKeywords : List Bytes :=
  ["if", "then", "elif", "else", "while", "until", "do", "!", "coproc"].map asciiBytes

private def opaqueCmds : List Bytes := ["eval", "exec"].map asciiBytes

private def shellCmds : List Bytes := ["sh", "bash", "dash", "zsh", "ksh", "ash"].map asciiBytes

private def wrapperCmds : List Bytes :=
  ["command", "builtin", "nohup", "env", "time", "nice", "sudo", "doas", "xargs"].map asciiBytes

private def wrapperArgFlags : List Bytes :=
  ["-u", "-C", "-g", "-p", "-r", "-t", "-U", "-I", "-n", "-L"].map asciiBytes

inductive Quote where
  | none | single | ansiC | double | comment
deriving Repr, DecidableEq

inductive Delim where
  | top | cmdSub | backtick | arith
deriving Repr, DecidableEq

structure Frame where
  delim : Delim
  quote : Quote
  parenDepth : Nat
  cmdPos : Bool
  inShell : Bool
  shellEndFlags : Bool
  afterWrapper : Bool
  skipNextWord : Bool
  inWord : Bool
  word : Bytes
  wordHadQuotes : Bool
  isAssignRhs : Bool
  wordHasGlob : Bool
  wordHasBracket : Bool
deriving Repr, DecidableEq

private def Frame.fresh (d : Delim) : Frame :=
  { delim := d, quote := .none, parenDepth := 0, cmdPos := d != .arith,
    inShell := false, shellEndFlags := false, afterWrapper := false, skipNextWord := false,
    inWord := false, word := [], wordHadQuotes := false, isAssignRhs := false,
    wordHasGlob := false, wordHasBracket := false }

private def Frame.clearWord (f : Frame) : Frame :=
  { f with
    inWord := false, word := [], wordHadQuotes := false,
    isAssignRhs := false, wordHasGlob := false, wordHasBracket := false }

private def Frame.resetCmd (f : Frame) : Frame :=
  let c := f.clearWord
  { c with
    cmdPos := true, inShell := false, shellEndFlags := false,
    afterWrapper := false, skipNextWord := false }

private def Frame.addWordByte (f : Frame) (b : UInt8) (quoted : Bool) : Frame :=
  let isEq := !quoted && b == 61 && !f.isAssignRhs && !f.wordHadQuotes && isValidIdent f.word
  let keepWord := f.cmdPos || f.inShell
  { f with
    inWord := true
    word := if keepWord then f.word ++ [b] else f.word
    wordHadQuotes := f.wordHadQuotes || quoted
    isAssignRhs := f.isAssignRhs || isEq }

private def finishWord (f : Frame) : Bool × Frame :=
  if !f.inWord then (false, f)
  else if f.skipNextWord then
    let c := f.clearWord
    (false, { c with skipNextWord := false })
  else if f.cmdPos then
    if f.isAssignRhs then
      (false, f.clearWord)
    else if f.wordHasGlob then
      (true, f)
    else if f.wordHasBracket && f.word != asciiBytes "[" && f.word != asciiBytes "[[" then
      (true, f)
    else if !f.wordHadQuotes && cmdKeywords.contains f.word then
      (false, f.clearWord)
    else
      let base := basenameB f.word
      let c := f.clearWord
      if opaqueCmds.contains base then
        (true, f)
      else if wrapperCmds.contains base then
        (false, { c with cmdPos := true, afterWrapper := true })
      else if f.afterWrapper && f.word.head? == some 45 then
        if f.word == asciiBytes "-S" || f.word.take 14 == asciiBytes "--split-string" then
          (true, f)
        else
          (false, { c with
            cmdPos := true, afterWrapper := true,
            skipNextWord := wrapperArgFlags.contains f.word })
      else if shellCmds.contains base then
        (false, { c with
          cmdPos := false, afterWrapper := false,
          inShell := true, shellEndFlags := false })
      else
        (false, { c with cmdPos := false, afterWrapper := false })
  else if f.inShell && !f.shellEndFlags then
    let c := f.clearWord
    if f.word == asciiBytes "--" then
      (false, { c with shellEndFlags := true })
    else if f.word.take 2 == asciiBytes "--" then
      let skip := f.word == asciiBytes "--rcfile" || f.word == asciiBytes "--init-file"
      (false, { c with skipNextWord := skip })
    else if f.word.head? == some 45 then
      if f.word.contains 99 || f.word.contains 115 then
        (true, f)
      else
        (false, { c with skipNextWord := f.word == asciiBytes "-o" })
    else if f.word.head? == some 43 then
      (false, { c with skipNextWord := f.word == asciiBytes "+o" })
    else
      (false, { c with inShell := false })
  else
    (false, f.clearWord)

private def finishRedirect (f : Frame) : Bool × Frame :=
  if f.inWord && !f.wordHadQuotes && isDigitsOnly f.word then
    (false, f.clearWord)
  else
    finishWord f

private def popFrame (cur : Frame) (stack : List Frame) : Frame × List Frame :=
  match stack with
  | parent :: outer =>
    ({ parent with inWord := parent.inWord || cur.delim != .top }, outer)
  | [] => (cur, [])

private def optMatches (p : UInt8 → Bool) : Option UInt8 → Bool
  | some b => p b
  | none => false

private def isOpaqueGo (cur : Frame) (stack : List Frame) (bs : Bytes) : Bool :=
    match cur.quote with
    | .comment =>
      match bs with
      | [] => cur.delim != .top
      | 10 :: rest => isOpaqueGo cur.resetCmd stack rest
      | _ :: rest => isOpaqueGo cur stack rest
    | .single =>
      match bs with
      | [] => cur.delim != .top || (finishWord cur).1
      | 39 :: rest => isOpaqueGo { cur with quote := .none, inWord := true } stack rest
      | b :: rest => isOpaqueGo (cur.addWordByte b true) stack rest
    | .ansiC =>
      match bs with
      | [] => cur.delim != .top || (finishWord cur).1
      | 92 :: _ :: rest => isOpaqueGo cur stack rest
      | 92 :: [] => cur.delim != .top || (finishWord cur).1
      | 39 :: rest => isOpaqueGo { cur with quote := .none, inWord := true } stack rest
      | _ :: rest => isOpaqueGo cur stack rest
    | .double =>
      match bs with
      | [] => cur.delim != .top || (finishWord cur).1
      | 92 :: 13 :: 10 :: rest =>
        if cur.cmdPos && !cur.isAssignRhs && cur.inWord then true
        else isOpaqueGo cur stack rest
      | 92 :: 10 :: rest =>
        if cur.cmdPos && !cur.isAssignRhs && cur.inWord then true
        else isOpaqueGo cur stack rest
      | 92 :: b :: rest =>
        if b == 34 || b == 92 || b == 36 || b == 96 then
          isOpaqueGo (cur.addWordByte b true) stack rest
        else
          isOpaqueGo ((cur.addWordByte 92 true).addWordByte b true) stack rest
      | 34 :: rest => isOpaqueGo { cur with quote := .none, inWord := true } stack rest
      | 36 :: 40 :: 40 :: rest =>
        if cur.cmdPos && !cur.isAssignRhs then true
        else isOpaqueGo (Frame.fresh .arith) (cur :: stack) rest
      | 36 :: 40 :: rest =>
        if cur.cmdPos && !cur.isAssignRhs then true
        else isOpaqueGo (Frame.fresh .cmdSub) (cur :: stack) rest
      | 36 :: rest =>
        if cur.cmdPos && !cur.isAssignRhs && optMatches isDollarVarChar rest.head? then true
        else isOpaqueGo (cur.addWordByte 36 true) stack rest
      | 96 :: rest =>
        if cur.cmdPos && !cur.isAssignRhs then true
        else isOpaqueGo (Frame.fresh .backtick) (cur :: stack) rest
      | b :: rest => isOpaqueGo (cur.addWordByte b true) stack rest
    | .none =>
      if cur.delim == .arith then
        match bs with
        | [] => true
        | 36 :: 40 :: 40 :: rest => isOpaqueGo (Frame.fresh .arith) (cur :: stack) rest
        | 36 :: 40 :: rest => isOpaqueGo (Frame.fresh .cmdSub) (cur :: stack) rest
        | 96 :: rest => isOpaqueGo (Frame.fresh .backtick) (cur :: stack) rest
        | 39 :: rest => isOpaqueGo { cur with quote := .single } stack rest
        | 34 :: rest => isOpaqueGo { cur with quote := .double } stack rest
        | 40 :: rest => isOpaqueGo { cur with parenDepth := cur.parenDepth + 1 } stack rest
        | 41 :: 41 :: rest =>
          if cur.parenDepth > 0 then
            isOpaqueGo { cur with parenDepth := cur.parenDepth - 1 } stack (41 :: rest)
          else
            let (next, outer) := popFrame cur stack
            isOpaqueGo next outer rest
        | 41 :: rest =>
          if cur.parenDepth > 0 then
            isOpaqueGo { cur with parenDepth := cur.parenDepth - 1 } stack rest
          else
            isOpaqueGo cur stack rest
        | _ :: rest => isOpaqueGo cur stack rest
      else
        match bs with
        | [] => cur.delim != .top || (finishWord cur).1
        | 92 :: 13 :: 10 :: rest =>
          if cur.cmdPos && !cur.isAssignRhs && cur.inWord then true
          else isOpaqueGo cur stack rest
        | 92 :: 10 :: rest =>
          if cur.cmdPos && !cur.isAssignRhs && cur.inWord then true
          else isOpaqueGo cur stack rest
        | 92 :: b :: rest => isOpaqueGo (cur.addWordByte b true) stack rest
        | 39 :: rest =>
          isOpaqueGo { cur with quote := .single, inWord := true, wordHadQuotes := true } stack rest
        | 34 :: rest =>
          isOpaqueGo { cur with quote := .double, inWord := true, wordHadQuotes := true } stack rest
        | 36 :: 40 :: 40 :: rest =>
          if cur.cmdPos && !cur.isAssignRhs then true
          else isOpaqueGo (Frame.fresh .arith) (cur :: stack) rest
        | 36 :: 40 :: rest =>
          if cur.cmdPos && !cur.isAssignRhs then true
          else isOpaqueGo (Frame.fresh .cmdSub) (cur :: stack) rest
        | 36 :: 39 :: rest =>
          if cur.cmdPos && !cur.isAssignRhs then true
          else isOpaqueGo { cur with quote := .ansiC, inWord := true, wordHadQuotes := true } stack rest
        | 36 :: 34 :: rest =>
          if cur.cmdPos && !cur.isAssignRhs then true
          else isOpaqueGo { cur with quote := .double, inWord := true, wordHadQuotes := true } stack rest
        | 36 :: rest =>
          if cur.cmdPos && !cur.isAssignRhs && optMatches isDollarVarChar rest.head? then true
          else isOpaqueGo (cur.addWordByte 36 false) stack rest
        | 96 :: rest =>
          if cur.delim == .backtick then
            let (op, cur') := finishWord cur
            if op then true
            else
              let (next, outer) := popFrame cur' stack
              isOpaqueGo next outer rest
          else if cur.cmdPos && !cur.isAssignRhs then true
          else isOpaqueGo (Frame.fresh .backtick) (cur :: stack) rest
        | 35 :: rest =>
          if !cur.inWord then isOpaqueGo { cur with quote := .comment } stack rest
          else isOpaqueGo (cur.addWordByte 35 false) stack rest
        | 38 :: 62 :: 62 :: rest =>
          let (op, cur') := finishWord cur
          if op then true else isOpaqueGo { cur' with skipNextWord := true } stack rest
        | 38 :: 62 :: rest =>
          let (op, cur') := finishWord cur
          if op then true else isOpaqueGo { cur' with skipNextWord := true } stack rest
        | 38 :: 38 :: rest =>
          let (op, cur') := finishWord cur
          if op then true else isOpaqueGo cur'.resetCmd stack rest
        | 38 :: rest =>
          let (op, cur') := finishWord cur
          if op then true else isOpaqueGo cur'.resetCmd stack rest
        | 124 :: 38 :: rest =>
          let (op, cur') := finishWord cur
          if op then true else isOpaqueGo cur'.resetCmd stack rest
        | 124 :: 124 :: rest =>
          let (op, cur') := finishWord cur
          if op then true else isOpaqueGo cur'.resetCmd stack rest
        | 124 :: rest =>
          let (op, cur') := finishWord cur
          if op then true else isOpaqueGo cur'.resetCmd stack rest
        | 59 :: rest =>
          let (op, cur') := finishWord cur
          if op then true else isOpaqueGo cur'.resetCmd stack rest
        | 10 :: rest =>
          let (op, cur') := finishWord cur
          if op then true else isOpaqueGo cur'.resetCmd stack rest
        | 60 :: 60 :: 60 :: rest =>
          let (op, cur') := finishRedirect cur
          if op || cur'.inShell then true else isOpaqueGo { cur' with skipNextWord := true } stack rest
        | 60 :: 60 :: rest =>
          let (op, cur') := finishRedirect cur
          if op || cur'.inShell then true else isOpaqueGo { cur' with skipNextWord := true } stack rest
        | 60 :: 40 :: rest =>
          let (op, cur') := finishRedirect cur
          if op || cur'.inShell then true else isOpaqueGo (Frame.fresh .cmdSub) (cur' :: stack) rest
        | 62 :: 40 :: rest =>
          let (op, cur') := finishRedirect cur
          if op || cur'.inShell then true else isOpaqueGo (Frame.fresh .cmdSub) (cur' :: stack) rest
        | 62 :: 62 :: rest =>
          let (op, cur') := finishRedirect cur
          if op then true else isOpaqueGo { cur' with skipNextWord := true } stack rest
        | 62 :: 38 :: rest =>
          let (op, cur') := finishRedirect cur
          if op then true else isOpaqueGo { cur' with skipNextWord := true } stack rest
        | 60 :: 38 :: rest =>
          let (op, cur') := finishRedirect cur
          if op then true else isOpaqueGo { cur' with skipNextWord := true } stack rest
        | 62 :: 124 :: rest =>
          let (op, cur') := finishRedirect cur
          if op then true else isOpaqueGo { cur' with skipNextWord := true } stack rest
        | 60 :: 62 :: rest =>
          let (op, cur') := finishRedirect cur
          if op then true else isOpaqueGo { cur' with skipNextWord := true } stack rest
        | 62 :: rest =>
          let (op, cur') := finishRedirect cur
          if op then true else isOpaqueGo { cur' with skipNextWord := true } stack rest
        | 60 :: rest =>
          let (op, cur') := finishRedirect cur
          if op then true else isOpaqueGo { cur' with skipNextWord := true } stack rest
        | 40 :: rest =>
          if cur.inWord && cur.cmdPos && !cur.isAssignRhs &&
              (cur.word == [43] || cur.word == [64] || cur.word == [33]) then true
          else
            let (op, cur') := finishWord cur
            if op then true else isOpaqueGo { cur'.resetCmd with parenDepth := cur'.parenDepth + 1 } stack rest
        | 41 :: rest =>
          let (op, cur') := finishWord cur
          if op then true
          else if cur'.delim == .cmdSub && cur'.parenDepth == 0 then
            let (next, outer) := popFrame cur' stack
            isOpaqueGo next outer rest
          else
            isOpaqueGo { cur'.resetCmd with parenDepth := cur'.parenDepth - 1 } stack rest
        | 123 :: rest =>
          if !cur.inWord && (rest.isEmpty || optMatches (fun c => isSpaceB c || isSepB c || c == 125) rest.head?) then
            isOpaqueGo cur.resetCmd stack rest
          else
            let cur' := cur.addWordByte 123 false
            isOpaqueGo { cur' with wordHasGlob := cur'.wordHasGlob || (cur'.cmdPos && !cur'.isAssignRhs) } stack rest
        | 125 :: rest =>
          if !cur.inWord then isOpaqueGo cur.resetCmd stack rest
          else isOpaqueGo (cur.addWordByte 125 false) stack rest
        | 42 :: rest =>
          let cur' := cur.addWordByte 42 false
          isOpaqueGo { cur' with wordHasGlob := cur'.wordHasGlob || (cur'.cmdPos && !cur'.isAssignRhs) } stack rest
        | 63 :: rest =>
          let cur' := cur.addWordByte 63 false
          isOpaqueGo { cur' with wordHasGlob := cur'.wordHasGlob || (cur'.cmdPos && !cur'.isAssignRhs) } stack rest
        | 91 :: rest =>
          let cur' := cur.addWordByte 91 false
          isOpaqueGo { cur' with wordHasBracket := cur'.wordHasBracket || (cur'.cmdPos && !cur'.isAssignRhs) } stack rest
        | b :: rest =>
          if isSpaceB b then
            let (op, cur') := finishWord cur
            if op then true else isOpaqueGo cur' stack rest
          else
            isOpaqueGo (cur.addWordByte b false) stack rest
termination_by bs.length

/-- コマンド位置に静的断定できない展開・行継続・グロブ・不透明コマンドがあれば true -/
def isOpaque (raw : Bytes) : Bool :=
  isOpaqueGo (Frame.fresh .top) [] raw

/-- command が文字列でなければ (none) 全員を起動する。文字列でもコマンド位置が不透明なら全員を起動する -/
def select (es : List Entry) : Option Bytes → List Entry
  | none => es
  | some raw =>
    if isOpaque raw then es
    else es.filter fun e => triggered e [raw, strip raw]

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

/-- T3: コマンド位置が静的に透明なとき、生の command と正規化後の command のどちらかで
    当たる entry は必ず起動し、どちらでも当たらない entry は起動しない -/
theorem mem_select (es : List Entry) (raw : Bytes) (e : Entry) (h : isOpaque raw = false) :
    e ∈ select es (some raw) ↔ e ∈ es ∧ (triggered e [raw] = true ∨ triggered e [strip raw] = true) := by
  simp only [select, h, Bool.false_eq_true, ite_false, List.mem_filter, triggered,
    List.any_cons, List.any_nil, Bool.or_false, Bool.or_eq_true]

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
