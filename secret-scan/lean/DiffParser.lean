/-
目的: secret-scan/src/secret_scan.rs の diff parser 状態機械 (SS-4 バイナリ diff fail-close +
      SS-5 hunk 外 +++ 堅牢化) のモデルと不変条件の証明。

前提・範囲 (why):
  - 対象は行分割・hunk header 数値解析・quote 展開の「後」の抽象行トークン列 (`List Line`) に対する
    状態遷移 (`step` / `runParser`)。
  - UTF-8 検証、正規表現マッチング、entropy、policy 読み込み・exempt 照合はモデル外。
  - Rust 実装との対応は `Vectors.lean` が生成する `vectors.txt` を `cargo test` が読んで
    全件照合することで担保する。
  - Mathlib は使わない (core の tactic で足りる)。
-/

namespace SecretScan

inductive BinaryTarget where
  | delete
  | change (path : Option String)
deriving Repr, DecidableEq

/-- 抽象化された diff 行トークン (Rust の `diff_lines` 後の 1 行に対応) -/
inductive Line where
  | diffGit (bPath : Option String)
  | extDeleted
  | extNew
  | extRenameTo (path : String)
  | extIndex (isNullNew : Bool)
  | extOther
  | minusHeader
  | plusHeader (target : Option String) (rawAdded : String)
  | hunkHeader (start oldCnt newCnt : Nat)
  | badHunkHeader
  | binaryDiffer (target : BinaryTarget)
  | gitBinaryPatch
  | patchHeader (isLiteralZero : Bool)
  | patchData
  | plusLine (content : String)
  | minusLine
  | spaceLine
  | noNewline
  | emptyLine
  | otherLine
deriving Repr, DecidableEq

/-- diff parser の section 状態 -/
inductive Sec where
  | start
  | unifiedHeader
  | diffHeader (bPath : Option String) (renameTo : Option String)
      (deleted : Bool) (newFile : Bool) (sawIndex : Bool) (nullNewIndex : Bool) (sawMinus : Bool)
  | body
  | afterBinary
  | binaryPatch (path : Option String) (pendingDelCheck : Bool) (blocks : Nat)
deriving Repr, DecidableEq

structure AddedLine where
  file : String
  line : Nat
  content : String
deriving Repr, DecidableEq

inductive BinaryRule where
  | binaryFile
  | gitBinaryPatch
deriving Repr, DecidableEq

structure BinaryFinding where
  file : Option String
  rule : BinaryRule
deriving Repr, DecidableEq

structure ParserState where
  sec : Sec
  path : Option String
  lineno : Nat
  remOld : Nat
  remNew : Nat
  added : List AddedLine
  binaries : List BinaryFinding
deriving Repr, DecidableEq

def initState : ParserState :=
  { sec := .start
  , path := none
  , lineno := 0
  , remOld := 0
  , remNew := 0
  , added := []
  , binaries := [] }

def ParserState.inHunk (st : ParserState) : Bool :=
  st.remOld > 0 || st.remNew > 0

def maxU64 : Nat := 2 ^ 64 - 1

def satIncU64 (n : Nat) : Nat :=
  min (n + 1) maxU64

def pushAdded (st : ParserState) (content : String) : ParserState :=
  match st.path with
  | some p => { st with added := st.added ++ [{ file := p, line := st.lineno, content }], lineno := satIncU64 st.lineno }
  | none => { st with lineno := satIncU64 st.lineno }

def flushPendingBinary (st : ParserState) : ParserState :=
  match st.sec with
  | .binaryPatch p true _ =>
      { st with binaries := st.binaries ++ [{ file := p, rule := .gitBinaryPatch }] }
  | _ => st

def isPlusLike : Line → Option String
  | .plusLine c => some c
  | .plusHeader _ raw => some raw
  | _ => none

def isMinusLike : Line → Bool
  | .minusLine => true
  | .minusHeader => true
  | _ => false

def isSpaceLike : Line → Bool
  | .spaceLine => true
  | _ => false

def mergeOpt : Option (Option String) → Option String → Option (Option String)
  | none, _ => none
  | some acc, none => some acc
  | some none, some x => some (some x)
  | some (some a), some x => if a == x then some (some a) else none

def agreeOpt (cands : List (Option String)) : Option String :=
  (cands.foldl mergeOpt (some none)).join

def resolveBinaryPath (bPath renameTo : Option String) (target : BinaryTarget) : Option String :=
  match target with
  | .delete => agreeOpt [renameTo, bPath]
  | .change (some p) => agreeOpt [renameTo, some p, bPath]
  | .change none =>
      match renameTo with
      | some r => agreeOpt [some r, bPath]
      | none => none

def resolvePatchPath (bPath renameTo : Option String) : Option String :=
  agreeOpt [renameTo, bPath]

def enterAfterBinary (st : ParserState) (finding : Option BinaryFinding) : ParserState :=
  let bins := match finding with
    | some f => st.binaries ++ [f]
    | none => st.binaries
  { st with sec := .afterBinary, path := none, remOld := 0, remNew := 0, binaries := bins }

def stepOutOfHunk (st : ParserState) (ln : Line) : Except String ParserState :=
  match ln with
  | .diffGit bPath =>
      let st' := flushPendingBinary st
      .ok { st' with
        sec := .diffHeader bPath none false false false false false
        path := none
        remOld := 0
        remNew := 0 }
  | _ =>
    match st.sec with
    | .binaryPatch p pending blocks =>
        match ln with
        | .emptyLine => .ok st
        | .patchHeader isLiteralZero =>
            if blocks ≥ 2 then
              .error "unexpected binary patch block"
            else if pending then
              if isLiteralZero then
                .ok { st with sec := .binaryPatch p false (blocks + 1) }
              else
                .ok { st with
                  sec := .binaryPatch p false (blocks + 1)
                  binaries := st.binaries ++ [{ file := p, rule := .gitBinaryPatch }] }
            else
              .ok { st with sec := .binaryPatch p false (blocks + 1) }
        | .patchData =>
            if pending then
              .ok { st with
                sec := .binaryPatch p false blocks
                binaries := st.binaries ++ [{ file := p, rule := .gitBinaryPatch }] }
            else
              .ok st
        | _ => .error "unexpected line in binary patch"
    | .afterBinary =>
        match ln with
        | .emptyLine => .ok st
        | _ => .error "unexpected line after binary diff"
    | .start =>
        match ln with
        | .minusHeader => .ok { st with sec := .unifiedHeader }
        | .plusHeader target _ =>
            .ok { st with sec := .body, path := target }
        | .binaryDiffer target =>
            let f := match target with
              | .delete => none
              | .change p => some { file := p, rule := BinaryRule.binaryFile }
            .ok (enterAfterBinary st f)
        | .gitBinaryPatch =>
            .ok { st with
              sec := .binaryPatch none false 0
              path := none
              remOld := 0
              remNew := 0
              binaries := st.binaries ++ [{ file := none, rule := .gitBinaryPatch }] }
        | .hunkHeader _ _ _ | .badHunkHeader =>
            .error "hunk header before file header"
        | .plusLine _ =>
            .ok st
        | _ => .ok st
    | .unifiedHeader =>
        match ln with
        | .plusHeader target _ =>
            .ok { st with sec := .body, path := target }
        | .binaryDiffer target =>
            let f := match target with
              | .delete => none
              | .change p => some { file := p, rule := BinaryRule.binaryFile }
            .ok (enterAfterBinary st f)
        | .gitBinaryPatch =>
            .ok { st with
              sec := .binaryPatch none false 0
              path := none
              remOld := 0
              remNew := 0
              binaries := st.binaries ++ [{ file := none, rule := .gitBinaryPatch }] }
        | .hunkHeader _ _ _ | .badHunkHeader =>
            .error "hunk header before +++ header"
        | .plusLine _ =>
            .error "unexpected + line before +++ header"
        | _ => .ok st
    | .diffHeader bPath renameTo deleted newFile sawIndex nullNewIndex sawMinus =>
        match ln with
        | .extDeleted =>
            if newFile || renameTo.isSome then
              .error "conflicting diff header"
            else
              .ok { st with sec := .diffHeader bPath renameTo true newFile sawIndex nullNewIndex sawMinus }
        | .extNew =>
            if deleted || renameTo.isSome then
              .error "conflicting diff header"
            else
              .ok { st with sec := .diffHeader bPath renameTo deleted true sawIndex nullNewIndex sawMinus }
        | .extRenameTo p =>
            if deleted || newFile || (match renameTo with | some r => r != p | none => false) then
              .error "conflicting diff header"
            else
              .ok { st with sec := .diffHeader bPath (some p) deleted newFile sawIndex nullNewIndex sawMinus }
        | .extIndex isNullNew =>
            .ok { st with sec := .diffHeader bPath renameTo deleted newFile true isNullNew sawMinus }
        | .extOther => .ok st
        | .minusHeader => .ok { st with sec := .diffHeader bPath renameTo deleted newFile sawIndex nullNewIndex true }
        | .plusHeader target _ =>
            match target with
            | none =>
                if !newFile && (sawMinus || deleted) then
                  .ok { st with sec := .body, path := none }
                else
                  .error "unexpected /dev/null header without --- or deleted mode"
            | some p =>
                .ok { st with sec := .body, path := some p }
        | .binaryDiffer target =>
            let allowDelete := deleted && !newFile && renameTo.isNone && (!sawIndex || nullNewIndex)
            let f : Option BinaryFinding := match target with
              | .delete =>
                  if allowDelete then
                    none
                  else
                    some { file := resolveBinaryPath bPath renameTo .delete, rule := .binaryFile }
              | .change p =>
                  some { file := resolveBinaryPath bPath renameTo (.change p), rule := .binaryFile }
            .ok (enterAfterBinary st f)
        | .gitBinaryPatch =>
            let p := resolvePatchPath bPath renameTo
            let delCheck := deleted && nullNewIndex && !newFile && renameTo.isNone
            if delCheck then
              .ok { st with sec := .binaryPatch p true 0, path := none, remOld := 0, remNew := 0 }
            else
              .ok { st with
                sec := .binaryPatch p false 0
                path := none
                remOld := 0
                remNew := 0
                binaries := st.binaries ++ [{ file := p, rule := .gitBinaryPatch }] }
        | .hunkHeader _ _ _ | .badHunkHeader =>
            .error "hunk header before +++ header"
        | .plusLine _ =>
            .error "unexpected + line before +++ header"
        | _ => .ok st
    | .body =>
        match ln with
        | .hunkHeader start oldCnt newCnt =>
            .ok { st with lineno := start, remOld := oldCnt, remNew := newCnt }
        | .badHunkHeader =>
            .error "unreadable hunk header"
        | .binaryDiffer target =>
            let f := match target with
              | .delete => none
              | .change p => some { file := p, rule := BinaryRule.binaryFile }
            .ok (enterAfterBinary st f)
        | .gitBinaryPatch =>
            .ok { st with
              sec := .binaryPatch none false 0
              path := none
              remOld := 0
              remNew := 0
              binaries := st.binaries ++ [{ file := none, rule := .gitBinaryPatch }] }
        | .plusHeader _ raw =>
            match st.path with
            | some _ => .ok (pushAdded st raw)
            | none => .error "unexpected +++ header outside file header"
        | .plusLine c =>
            .ok (pushAdded st c)
        | _ => .ok st

def step (st : ParserState) (ln : Line) : Except String ParserState :=
  if st.inHunk then
    match isPlusLike ln with
    | some c => .ok (pushAdded { st with remNew := st.remNew - 1 } c)
    | none =>
        if isMinusLike ln then
          .ok { st with remOld := st.remOld - 1 }
        else if isSpaceLike ln then
          .ok { st with remOld := st.remOld - 1, remNew := st.remNew - 1, lineno := satIncU64 st.lineno }
        else
          stepOutOfHunk st ln
  else
    stepOutOfHunk st ln

def finish (st : ParserState) : ParserState :=
  flushPendingBinary st

def runParser (lines : List Line) : Except String ParserState := do
  let st ← lines.foldlM step initState
  pure (finish st)

/-! ## 性質の証明 -/

def noDiffGit : Line → Bool
  | .diffGit _ => false
  | _ => true

def notAfterBinaryChange : Line → Bool
  | .diffGit _ => false
  | .binaryDiffer _ => false
  | .gitBinaryPatch => false
  | _ => true

theorem pushAdded_path_sec (st : ParserState) (c : String) :
    (pushAdded st c).path = st.path ∧ (pushAdded st c).sec = st.sec := by
  unfold pushAdded
  cases st.path <;> simp

/-- T1 (SS-5 不変条件): `body` 状態に入った後、`diff --git` / バイナリ切替が無い限り `path` は絶対に変わらない。
    `+++ /dev/null` も `+++ b/<exempt>` も `--- /dev/null` も `@@ -0,0 +1,0 @@` も `path` を変えられない。-/
theorem body_path_invariant (st st' : ParserState) (ln : Line)
    (hsec : st.sec = .body)
    (hno : notAfterBinaryChange ln = true)
    (hstep : step st ln = .ok st') :
    st'.path = st.path ∧ st'.sec = .body := by
  have hout : stepOutOfHunk st ln = .ok st' → st'.path = st.path ∧ st'.sec = .body := by
    intro ho
    unfold stepOutOfHunk at ho
    cases ln <;> simp [notAfterBinaryChange] at hno
    all_goals simp [hsec] at ho
    case plusHeader target raw =>
      cases hp : st.path <;> simp [hp] at ho
      subst st'
      simpa [hsec, hp] using pushAdded_path_sec st raw
    case plusLine c =>
      subst st'
      simpa [hsec] using pushAdded_path_sec st c
    all_goals (subst st'; simp [hsec])
  unfold step at hstep
  by_cases hh : st.inHunk = true
  · simp [hh] at hstep
    cases h1 : isPlusLike ln with
    | some c =>
        simp [h1] at hstep
        cases hstep
        have hps := pushAdded_path_sec { st with remNew := st.remNew - 1 } c
        simpa [hsec] using hps
    | none =>
        simp [h1] at hstep
        by_cases hm : isMinusLike ln = true
        · simp [hm] at hstep; cases hstep; exact ⟨rfl, hsec⟩
        · have hm' : isMinusLike ln = false := by revert hm; cases isMinusLike ln <;> simp
          simp [hm'] at hstep
          by_cases hs : isSpaceLike ln = true
          · simp [hs] at hstep; cases hstep; exact ⟨rfl, hsec⟩
          · have hs' : isSpaceLike ln = false := by revert hs; cases isSpaceLike ln <;> simp
            simp [hs'] at hstep
            exact hout hstep
  · have hh' : st.inHunk = false := by revert hh; cases st.inHunk <;> simp
    simp [hh'] at hstep
    exact hout hstep

/-- T2 (SS-5 不変条件・列): `body` 状態で `diff --git` やバイナリ切替を含まない任意の行の列を実行して成功すれば、
    `path` は最初から最後まで不変である。-/
theorem body_trace_preserves_path (lines : List Line) (st st' : ParserState)
    (hsec : st.sec = .body)
    (hno : ∀ l ∈ lines, notAfterBinaryChange l = true)
    (hrun : lines.foldlM step st = .ok st') :
    st'.path = st.path ∧ st'.sec = .body := by
  induction lines generalizing st with
  | nil =>
      simp [List.foldlM, pure, Except.pure] at hrun
      cases hrun
      exact ⟨rfl, hsec⟩
  | cons l ls ih =>
      simp only [List.foldlM, Bind.bind, Except.bind] at hrun
      cases hs : step st l with
      | error e => simp [hs] at hrun
      | ok mid =>
          simp [hs] at hrun
          have hl : notAfterBinaryChange l = true := hno l (by simp)
          have hmid := body_path_invariant st mid l hsec hl hs
          have hls : ∀ x ∈ ls, notAfterBinaryChange x = true := fun x hx => hno x (by simp [hx])
          have hrest := ih mid hmid.2 hls hrun
          exact ⟨hrest.1.trans hmid.1, hrest.2⟩

/-- T3 (SS-5 攻撃耐性): `body` 状態かつ `path = some p` なら、hunk 外で `+++ /dev/null` に続いて `+secret` が来ても
    `secret` は `p` の追加行として必ず記録される。-/
theorem ss5_out_of_hunk_plus_detected (st st1 st2 : ParserState) (p raw sec : String)
    (hsec : st.sec = .body)
    (hpath : st.path = some p)
    (hhunk : st.remOld = 0 ∧ st.remNew = 0)
    (h1 : step st (.plusHeader none raw) = .ok st1)
    (h2 : step st1 (.plusLine sec) = .ok st2) :
    ∃ lno1 lno2,
      st2.added = st.added ++ [{ file := p, line := lno1, content := raw }, { file := p, line := lno2, content := sec }] := by
  have hin : st.inHunk = false := by simp [ParserState.inHunk, hhunk.1, hhunk.2]
  unfold step stepOutOfHunk at h1
  simp [hin, hsec, hpath, pushAdded] at h1
  rcases h1 with rfl
  let mid : ParserState :=
    { sec := Sec.body, path := some p, lineno := satIncU64 st.lineno, remOld := st.remOld, remNew := st.remNew,
      added := st.added ++ [{ file := p, line := st.lineno, content := raw }], binaries := st.binaries }
  have hin1 : mid.inHunk = false := by simp [mid, ParserState.inHunk, hhunk.1, hhunk.2]
  unfold step stepOutOfHunk at h2
  change (if mid.inHunk then _ else _) = Except.ok st2 at h2
  rw [hin1] at h2
  simp [pushAdded] at h2
  rcases h2 with rfl
  exact ⟨st.lineno, satIncU64 st.lineno, by simp⟩

/-- T4 (SS-5 対照): hunk 内 (`remNew ≥ 2`) の `+++ /dev/null` (`+` 始まり行) と `+secret` は `p` で記録される。-/
theorem in_hunk_plus_detected (st st1 st2 : ParserState) (p raw sec : String)
    (hpath : st.path = some p)
    (hrem1 : st.remNew ≥ 2)
    (h1 : step st (.plusHeader none raw) = .ok st1)
    (h2 : step st1 (.plusLine sec) = .ok st2) :
    ∃ lno1 lno2,
      st2.added = st.added ++ [{ file := p, line := lno1, content := raw }, { file := p, line := lno2, content := sec }] := by
  have hin : st.inHunk = true := by simp [ParserState.inHunk]; right; omega
  unfold step at h1
  simp [hin, isPlusLike, hpath, pushAdded] at h1
  rcases h1 with rfl
  let mid : ParserState :=
    { sec := st.sec, path := some p, lineno := satIncU64 st.lineno, remOld := st.remOld, remNew := st.remNew - 1,
      added := st.added ++ [{ file := p, line := st.lineno, content := raw }], binaries := st.binaries }
  have hin1 : mid.inHunk = true := by simp [mid, ParserState.inHunk]; right; omega
  unfold step at h2
  change (if mid.inHunk then _ else _) = Except.ok st2 at h2
  rw [hin1] at h2
  simp [isPlusLike, pushAdded] at h2
  rcases h2 with rfl
  exact ⟨st.lineno, satIncU64 st.lineno, by simp⟩

/-- T5 (SS-4 バイナリ追加/変更の fail-close): hunk 外で `binaryDiffer (.change p)` を読めば、
    `binaries` が必ず 1 件増える (`binaryFile`)。-/
theorem binary_add_or_mod_emits_finding (st st' : ParserState) (p : Option String)
    (hhunk : st.remOld = 0 ∧ st.remNew = 0)
    (hnotpatch : ∀ q ped blk, st.sec ≠ .binaryPatch q ped blk)
    (hnotafter : st.sec ≠ .afterBinary)
    (hstep : step st (.binaryDiffer (.change p)) = .ok st') :
    ∃ f, st'.binaries = st.binaries ++ [{ file := f, rule := .binaryFile }] ∧ st'.sec = .afterBinary := by
  have hin : st.inHunk = false := by simp [ParserState.inHunk, hhunk.1, hhunk.2]
  unfold step stepOutOfHunk at hstep
  simp [hin] at hstep
  cases hs : st.sec with
  | binaryPatch q ped blk => exact absurd hs (hnotpatch q ped blk)
  | afterBinary => exact absurd hs hnotafter
  | start => simp [hs, enterAfterBinary] at hstep; cases hstep; exact ⟨p, rfl, rfl⟩
  | unifiedHeader => simp [hs, enterAfterBinary] at hstep; cases hstep; exact ⟨p, rfl, rfl⟩
  | diffHeader bPath renameTo deleted newFile sawIndex nullNewIndex sawMinus =>
      simp [hs, enterAfterBinary] at hstep; cases hstep
      exact ⟨resolveBinaryPath bPath renameTo (.change p), rfl, rfl⟩
  | body => simp [hs, enterAfterBinary] at hstep; cases hstep; exact ⟨p, rfl, rfl⟩

/-- T6 (SS-4 バイナリ削除の許可): `diffHeader` では `deleted = true ∧ newFile = false ∧ renameTo = none ∧
    (!sawIndex ∨ nullNewIndex)` のときのみ `binaryDiffer .delete` が `binaries` を増やさない。-/
theorem binary_delete_no_finding (st st' : ParserState)
    (hhunk : st.remOld = 0 ∧ st.remNew = 0)
    (hnotpatch : ∀ q ped blk, st.sec ≠ .binaryPatch q ped blk)
    (hnotafter : st.sec ≠ .afterBinary)
    (hdelonly : ∀ bp rt del nf si ni sm, st.sec = .diffHeader bp rt del nf si ni sm →
        del = true ∧ nf = false ∧ rt = none ∧ (si = false ∨ ni = true))
    (hstep : step st (.binaryDiffer .delete) = .ok st') :
    st'.binaries = st.binaries ∧ st'.sec = .afterBinary := by
  have hin : st.inHunk = false := by simp [ParserState.inHunk, hhunk.1, hhunk.2]
  unfold step stepOutOfHunk at hstep
  simp [hin] at hstep
  cases hs : st.sec with
  | binaryPatch q ped blk => exact absurd hs (hnotpatch q ped blk)
  | afterBinary => exact absurd hs hnotafter
  | start => simp [hs, enterAfterBinary] at hstep; cases hstep; exact ⟨rfl, rfl⟩
  | unifiedHeader => simp [hs, enterAfterBinary] at hstep; cases hstep; exact ⟨rfl, rfl⟩
  | diffHeader bPath renameTo deleted newFile sawIndex nullNewIndex sawMinus =>
      rcases hdelonly bPath renameTo deleted newFile sawIndex nullNewIndex sawMinus hs with
        ⟨rfl, rfl, rfl, hsi⟩
      rcases hsi with rfl | rfl <;>
        (simp [hs, enterAfterBinary] at hstep; cases hstep; exact ⟨rfl, rfl⟩)
  | body => simp [hs, enterAfterBinary] at hstep; cases hstep; exact ⟨rfl, rfl⟩

/-- T6b (SS-4 `x and /dev/null` 変更・rename の fail-close): `diffHeader` で `deleted = false` のまま
    `binaryDiffer .delete` が来ても、`binaries` が必ず 1 件増える。-/
theorem binary_delete_without_deleted_mode_emits_finding (st st' : ParserState)
    (bPath renameTo : Option String) (newFile sawIndex nullNewIndex sawMinus : Bool)
    (hsec : st.sec = .diffHeader bPath renameTo false newFile sawIndex nullNewIndex sawMinus)
    (hhunk : st.remOld = 0 ∧ st.remNew = 0)
    (hstep : step st (.binaryDiffer .delete) = .ok st') :
    ∃ f, st'.binaries = st.binaries ++ [{ file := f, rule := .binaryFile }] ∧ st'.sec = .afterBinary := by
  have hin : st.inHunk = false := by simp [ParserState.inHunk, hhunk.1, hhunk.2]
  unfold step stepOutOfHunk at hstep
  simp [hin, hsec, enterAfterBinary] at hstep
  cases hstep
  exact ⟨resolveBinaryPath bPath renameTo .delete, rfl, rfl⟩

/-- T7 (SS-4 + AfterBinary の fail-close): バイナリ削除の直後に `@@` や `+line` を注入しても
    次の `diff --git` が無ければ必ず `error` になる。-/
theorem after_binary_rejects_injected_hunk_or_plus (st : ParserState) (ln : Line)
    (hsec : st.sec = .afterBinary)
    (hhunk : st.remOld = 0 ∧ st.remNew = 0)
    (hnotempty : ln ≠ .emptyLine)
    (hnodiff : noDiffGit ln = true) :
    ∃ e, step st ln = .error e := by
  have hin : st.inHunk = false := by simp [ParserState.inHunk, hhunk.1, hhunk.2]
  unfold step stepOutOfHunk
  simp [hin, hsec]
  cases ln with
  | diffGit _ => simp [noDiffGit] at hnodiff
  | emptyLine => exact absurd rfl hnotempty
  | _ => exact ⟨_, rfl⟩

def isAllowedInBinaryPatch : Line → Bool
  | .diffGit _ => true
  | .emptyLine => true
  | .patchHeader _ => true
  | .patchData => true
  | _ => false

/-- T8 (SS-4 + BinaryPatch の fail-close): `GIT binary patch` (削除 `literal 0` 後や免除後を含む) の中に
    `diff --git` 無しで hunk / `+` / `+++` / `Binary files` 等を注入すると必ず `error` になる。-/
theorem binary_patch_rejects_injected_lines (st : ParserState) (ln : Line)
    (p : Option String) (pending : Bool) (blocks : Nat)
    (hsec : st.sec = .binaryPatch p pending blocks)
    (hhunk : st.remOld = 0 ∧ st.remNew = 0)
    (hbad : isAllowedInBinaryPatch ln = false) :
    ∃ e, step st ln = .error e := by
  have hin : st.inHunk = false := by simp [ParserState.inHunk, hhunk.1, hhunk.2]
  unfold step stepOutOfHunk
  simp [hin, hsec]
  cases ln with
  | diffGit _ => simp [isAllowedInBinaryPatch] at hbad
  | emptyLine => simp [isAllowedInBinaryPatch] at hbad
  | patchHeader _ => simp [isAllowedInBinaryPatch] at hbad
  | patchData => simp [isAllowedInBinaryPatch] at hbad
  | _ => exact ⟨_, rfl⟩

/-- T9 (SS-5 `Start` の `+` 行耐性): `start` 状態で裸の `+line` を読んでも `body` に遷移せず、
    後続の `@@` は必ず `error` になる。-/
theorem start_plus_line_stays_and_rejects_hunk (st st1 : ParserState) (c : String) (s o n : Nat)
    (hsec : st.sec = .start)
    (hhunk : st.remOld = 0 ∧ st.remNew = 0)
    (h1 : step st (.plusLine c) = .ok st1) :
    ∃ e, step st1 (.hunkHeader s o n) = .error e := by
  have hin : st.inHunk = false := by simp [ParserState.inHunk, hhunk.1, hhunk.2]
  unfold step stepOutOfHunk at h1
  simp [hin, hsec] at h1
  cases h1
  unfold step stepOutOfHunk
  simp [hin, hsec]

#print axioms body_path_invariant
#print axioms body_trace_preserves_path
#print axioms ss5_out_of_hunk_plus_detected
#print axioms in_hunk_plus_detected
#print axioms binary_add_or_mod_emits_finding
#print axioms binary_delete_no_finding
#print axioms binary_delete_without_deleted_mode_emits_finding
#print axioms after_binary_rejects_injected_hunk_or_plus
#print axioms binary_patch_rejects_injected_lines
#print axioms start_plus_line_stays_and_rejects_hunk

end SecretScan
