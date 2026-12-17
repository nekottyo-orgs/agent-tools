// ci-gate の集約判定 (.github/scripts/ci-gate/check-results.sh) のモデル。
//
// 対応 (correspondence):
//   - Name は check-results.sh の required_jobs と、そこに無い job 名 (UnknownName) を表す。
//   - Result は success / skipped / failure / cancelled と、それ以外の result (UnknownResult) を表す。
//   - Entry は `job名=result` の 1 引数。Input.args は引数の並び (重複を区別するため seq)。
//   - scriptGate は check-results.sh の判定をそのまま写す。引数が 1 つ以上あり、未知の job 名が
//     無く、success / skipped 以外の result が無く、引数の各位置の job 名が互いに異なり、
//     必須 job がすべて現れるときだけ成功する。
//   - expected は「必須 job がちょうど揃い、すべて success か skipped」という仕様。
//
// 抽象化の範囲 (why):
//   - `=` の無い引数、空の job 名、空の result は、いずれも check-results.sh が失敗にする。
//     モデルでは UnknownName / UnknownResult を伴う Entry として扱う。gate の成否は同じ失敗に
//     なるので、この 3 つを区別しない。形式ごとの扱いは ci-gate.test.sh が確かめる。
//   - 空の引数列は Input.args.elems が空になる。check-results.sh の「引数が 0 個」と同じ。
//   - 未知の job 名と result は、必須集合・既知集合への所属だけを見るため、種類ごとに 1 atom で足りる。
//   - 引数の順序は成否に影響しない。seq を使うのは重複を区別するためだけ。
//   - 実装との対応確認 (correspondence check) は ci-gate.test.sh の 4^7 の真理表と、
//     必須 7 job に重複を足した 8 引数の例 (EightPositionsRejected)。
//
// 検証: repo root から (Alloy 6.2.0 で確認)
//   java -jar <alloy.jar> exec -f -c Correspondence -t text -o /tmp/ci-gate-alloy \
//     .github/scripts/ci-gate/ci-gate.als
//   java -jar <alloy.jar> exec -f -c EightPositionsRejected -t text -o /tmp/ci-gate-alloy \
//     .github/scripts/ci-gate/ci-gate.als
// check は scope 内の反例探索 (有限の全列挙ではない)。scope を 9 にしているのは、必須 7 job に
// 重複や未知の job を足した反例 (最大 8 引数) まで含めるため。個数の literal 8 は既定の
// 4 bit Int (最大 7) に収まらないため、各コマンドで Int の bitwidth を 5 に上げる。

module ciGate

// check-results.sh の required_jobs と同じ並び・同じ 7 つ
abstract sig Name {}
one sig Paths, BashGates, HerdrTimeline, InboxCore, PrReviewGate, SecretScan, HookDispatcher, UnknownName extends Name {}

fun Required : set Name {
  Paths + BashGates + HerdrTimeline + InboxCore + PrReviewGate + SecretScan + HookDispatcher
}

abstract sig Result {}
one sig Success, Skipped, Failure, Cancelled, UnknownResult extends Result {}

fun Passing : set Result { Success + Skipped }

sig Entry {
  name : one Name,
  result : one Result
}

one sig Input {
  // 引数の並び。同じ job 名を複数の位置に置けるように seq にする
  args : seq Entry
}

// check-results.sh の重複判定: 同じ job 名が 2 回以上現れない。
// elems は集合なので同じ Entry が複数の位置に現れても 1 つに畳まれる。位置ごとに数える。
pred noDuplicates {
  all disj i, j : Input.args.inds | Input.args[i].name != Input.args[j].name
}

// check-results.sh の判定。成功なら終了コード 0
pred scriptGate {
  some Input.args.elems
  no (Input.args.elems.name & UnknownName)
  no (Input.args.elems.result - Passing)
  noDuplicates
  Required in Input.args.elems.name
}

// 仕様: 必須 job がちょうど揃い、すべて success か skipped。
// 個数は位置を数える (#Input.args)。elems で数えると重複した位置が消える。
pred expected {
  Input.args.elems.name = Required
  #Input.args = #Required
  no (Input.args.elems.result - Passing)
}

// 集約ルールの性質: gate が成功するのは、必須 job がちょうど揃い、
// すべて success か skipped のとき、かつそのときに限る
assert Correspondence {
  scriptGate iff expected
}

check Correspondence for 9 but 5 int

// 8 position の例: 必須 7 job がすべて success / skipped でも、8 個目は必須 job の重複か
// 未知の job になり、check-results.sh は失敗する。elems を見るだけでは重複した位置が消えるため、
// 位置を数える実装との対応をこの性質で固定する。
pred eightPositions {
  #Input.args = 8
  Required in Input.args.elems.name
  no (Input.args.elems.result - Passing)
}

assert EightPositionsRejected {
  eightPositions implies (not scriptGate and not expected)
}

check EightPositionsRejected for 9 but 5 int

// 8 position の入力が存在すること (check が空の集合で自明に通っていないことの確認)
pred showEightPositions { eightPositions }
run showEightPositions for 9 but 5 int

// 成功する入力が存在すること (check が空の scope で自明に通っていないことの確認)
pred showPass { expected }
run showPass for 9 but 5 int
