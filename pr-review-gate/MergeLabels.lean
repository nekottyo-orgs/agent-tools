-- GitHub の応答を分類した後の判定。照合後のラベル変更は対象外。
def mayProceed (enabled complete blocked : Bool) : Bool :=
  !enabled || (complete && !blocked)

theorem guarded (complete blocked : Bool) :
    mayProceed true complete blocked = true ↔ complete = true ∧ blocked = false := by
  cases complete <;> cases blocked <;> decide
