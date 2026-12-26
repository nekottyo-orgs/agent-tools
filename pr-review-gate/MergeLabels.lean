-- GitHub の応答とコマンドを分類した後の判定。分類そのものと、照合後の変更は対象外で、src/lib.rs のテストで確かめる。
-- 対応するコード: mayFinish は gate_self_review、mayMerge は handle_bash の merge の分岐と handle_merge_mcp、
-- mayRequest は requests_human_reviewer_via_api、adds_human_reviewer とその呼び出し元。
-- 検証: lean pr-review-gate/MergeLabels.lean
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

-- gh api での reviewer の依頼。宛先を読めない依頼は、人間宛てと同じに扱う。
inductive Request where
  | none
  | copilotOnly
  | human
  | unreadable

def mayRequest (request : Request) (approved : Bool) : Bool :=
  match request with
  | .none | .copilotOnly => true
  | .human | .unreadable => approved

theorem human_request_requires_approval (approved : Bool) :
    mayRequest .human approved = true ↔ approved = true := by
  cases approved <;> decide

theorem unreadable_is_treated_as_human (approved : Bool) :
    mayRequest .unreadable approved = mayRequest .human approved := rfl
