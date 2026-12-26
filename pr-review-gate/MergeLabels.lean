-- GitHub の応答を分類した後の判定。照合後のラベル変更は対象外。
def mayProceed (enabled complete blocked : Bool) : Bool :=
  !enabled || (complete && !blocked)

theorem guarded (complete blocked : Bool) :
    mayProceed true complete blocked = true ↔ complete = true ∧ blocked = false := by
  cases complete <;> cases blocked <;> decide

-- draft 解除と merge の前の照合。作者を引けないときは、記録の有無に関わらず通さない。
inductive Author where
  | own
  | other
  | unknown

def mayFinish (author : Author) (recorded : Bool) : Bool :=
  match author with
  | .own => recorded
  | .other => true
  | .unknown => false

theorem unknown_author_is_denied (recorded : Bool) :
    mayFinish .unknown recorded = false := rfl

theorem own_requires_record (recorded : Bool) :
    mayFinish .own recorded = true ↔ recorded = true := by
  cases recorded <;> decide

-- merge は head の固定も要る。MCP の merge は固定する引数が無いので、常に pinned = false として扱う。
def mayMerge (pinned : Bool) (author : Author) (recorded : Bool) : Bool :=
  pinned && mayFinish author recorded

theorem merge_requires_pin (author : Author) (recorded : Bool) :
    mayMerge false author recorded = false := rfl
