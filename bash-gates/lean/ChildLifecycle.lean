/-
目的: bash-gates/src/main.rs の ChildState / ChildSlot (reap と timeout kill の同期) の
      状態遷移モデルと、不変条件・安全性の一般証明 (トレース長に上限なし)。

対応するコード (bash-gates/src/main.rs):
  - ChildState (Running / Killed / Reaped)
  - ChildSlot::kill_if_running / ChildSlot::reap_with
  - wait_exited_no_reap (waitid WEXITED | WNOWAIT)

前提・範囲:
  - waitid(WNOWAIT) により、子の終了観測だけでは OS の PID は解放 (free) されない。
  - reap_with が Mutex 内で wait() と Reaped 遷移を不可分に行う。
  - kill_if_running が Mutex 内で killpg() と Killed 遷移を不可分に行う。
  - Mathlib は使わない (core の tactic のみ)。
-/

namespace ChildLifecycle

inductive OsState where
  | alive
  | zombie
  | free
  | reused
deriving Repr, DecidableEq

inductive SlotState where
  | running
  | killed
  | reaped
deriving Repr, DecidableEq

structure State where
  slot : SlotState
  os : OsState
deriving Repr, DecidableEq

def init : State :=
  { slot := .running, os := .alive }

inductive Action where
  | childExit
  | waitReap
  | timeoutKill
  | pidReuse
deriving Repr, DecidableEq

def step (s : State) : Action → State × Bool
  | .childExit =>
    if s.os = .alive then ({ s with os := .zombie }, false) else (s, false)
  | .waitReap =>
    if s.os = .zombie ∧ s.slot ≠ .reaped then
      ({ slot := .reaped, os := .free }, false)
    else
      (s, false)
  | .timeoutKill =>
    match s.slot with
    | .running =>
      let os' := if s.os = .alive then .zombie else s.os
      ({ slot := .killed, os := os' }, true)
    | .killed | .reaped => (s, false)
  | .pidReuse =>
    if s.os = .free then ({ s with os := .reused }, false) else (s, false)

def Inv (s : State) : Prop :=
  (s.slot ≠ .reaped → s.os = .alive ∨ s.os = .zombie) ∧
  ((s.os = .free ∨ s.os = .reused) → s.slot = .reaped)

theorem init_inv : Inv init := by
  refine ⟨fun _ => Or.inl rfl, ?_⟩
  intro h
  cases h with
  | inl h => cases h
  | inr h => cases h

theorem step_preserves_inv (s : State) (a : Action) (h : Inv s) :
    Inv (step s a).1 := by
  obtain ⟨hNotReaped, hFreed⟩ := h
  cases a with
  | childExit =>
    dsimp [step, Inv]
    split
    · rename_i halive
      refine ⟨fun hnr => Or.inr rfl, ?_⟩
      intro hf
      cases hf with
      | inl h => cases h
      | inr h => cases h
    · exact ⟨hNotReaped, hFreed⟩
  | waitReap =>
    dsimp [step, Inv]
    split
    · refine ⟨fun hnr => absurd rfl hnr, fun _ => rfl⟩
    · exact ⟨hNotReaped, hFreed⟩
  | timeoutKill =>
    dsimp [step, Inv]
    cases hs : s.slot with
    | running =>
      have hos := hNotReaped (by simp [hs])
      refine ⟨?_, ?_⟩
      · intro _
        rcases hos with h1 | h2
        · simp [h1]
        · simp [h2]
      · intro hf
        rcases hos with h1 | h2
        · simp [h1] at hf
        · simp [h2] at hf
    | killed => exact ⟨hNotReaped, hFreed⟩
    | reaped => exact ⟨hNotReaped, hFreed⟩
  | pidReuse =>
    dsimp [step, Inv]
    split
    · rename_i hfree
      have hsr : s.slot = .reaped := hFreed (Or.inl hfree)
      refine ⟨fun hnr => absurd hsr hnr, fun _ => hsr⟩
    · exact ⟨hNotReaped, hFreed⟩

inductive Reachable : State → Prop where
  | base : Reachable init
  | trans {s : State} (a : Action) : Reachable s → Reachable (step s a).1

theorem reachable_inv {s : State} (hr : Reachable s) : Inv s := by
  induction hr with
  | base => exact init_inv
  | trans a _ ih => exact step_preserves_inv _ a ih

/-- T1: 到達可能な状態では、free または reused な PID に killpg が飛ぶことはない -/
theorem no_kill_on_free_or_reused {s : State} (hr : Reachable s)
    (hfree : s.os = .free ∨ s.os = .reused) :
    (step s .timeoutKill).2 = false := by
  have hslot : s.slot = .reaped := (reachable_inv hr).2 hfree
  simp [step, hslot]

/-- T2: reaped 状態の後は killpg が飛ばず、reaped のまま留まる -/
theorem no_kill_after_reap (s : State) (hslot : s.slot = .reaped) :
    step s .timeoutKill = (s, false) := by
  simp [step, hslot]

/-- T3: killed / reaped になったら、以後のどの遷移列でも二度と killpg は飛ばない -/
theorem non_running_stays_non_running {s : State} (a : Action)
    (hnr : s.slot ≠ .running) :
    (step s a).1.slot ≠ .running := by
  cases a <;> dsimp [step]
  · split <;> exact hnr
  · split
    · simp
    · exact hnr
  · cases hs : s.slot with
    | running => exact absurd hs hnr
    | killed => simp [hs]
    | reaped => simp [hs]
  · split <;> exact hnr

theorem no_second_kill {s : State} (hnr : s.slot ≠ .running) :
    (step s .timeoutKill).2 = false := by
  cases hs : s.slot with
  | running => exact absurd hs hnr
  | killed => simp [step, hs]
  | reaped => simp [step, hs]

end ChildLifecycle

#print axioms ChildLifecycle.reachable_inv
#print axioms ChildLifecycle.no_kill_on_free_or_reused
#print axioms ChildLifecycle.no_kill_after_reap
#print axioms ChildLifecycle.non_running_stays_non_running
#print axioms ChildLifecycle.no_second_kill
