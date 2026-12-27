//! deny 理由の文面。移行元の shell と一字も変えない (テストが文字列を仕様として固定する)。

pub const HOOK_NAME: &str = "pr-review-request-gate";
pub const EVENT: &str = "PreToolUse";

pub fn conditions_unmet(pr: &str, listed: &str) -> String {
    format!(
        "PR #{pr} はまだ人間にレビューを依頼する段階にない。

満たしていない条件:
{listed}

開発サイクルでは、人間への review 依頼は最後の工程:
  実装 → unit / integration → draft PR → e2e → /review-repo
  → 指摘の修正 → draft 解除 + 人間へ依頼

対処:
  - 不足している条件を満たしてから再実行する。
  - レビュー条件は Copilot のレビュー 1 件以上、または /review-repo の self review (現 head) のどちらかで満たせる。
  - Copilot にレビューを依頼するだけなら止まらない (gh pr edit <N> --add-reviewer @copilot)。
  - ユーザーが明示的に許可した場合に限り、コマンド先頭に REVIEW_REQUEST_OK=1 を付けて再実行してよい。
  - 決定の経緯: adr/093-pr-review-request-gate.md"
    )
}

pub const SELF_REVIEW_NONCANONICAL: &str = "自分の PR の draft 解除 / merge は、PR 番号と -R を明示した単独のコマンドでだけ照合する。
gh pr merge <番号> -R <owner>/<repo> --squash --match-head-commit <現 head の 40 桁の SHA> のように、PR 番号と -R を明示した単独のコマンドにする。本文は付けない (--body / --subject は使えない)。

cd・環境変数の前置・&& や ; での連結・引用符を含む形は、hook 側で PR を確実に特定できない
(別の PR を引くか gh が失敗して、記録の無い merge が通る)。
決定の経緯: adr/093-pr-review-request-gate.md の追補 (2026-11-26)";

pub const GRAPHQL_MERGE: &str = "graphql の merge / draft 解除 mutation は使わない (node id から PR を引けず、/review-repo の記録を照合できない)。
gh pr ready / gh pr merge を使えば、現 head の /review-repo の記録を確かめたうえで通す。
決定の経緯: adr/093-pr-review-request-gate.md の追補 (2026-11-26)";

pub const API_MERGE: &str = "gh api の PUT .../pulls/<N>/merge は使わない (repo の展開が cwd・環境変数に依存し、/review-repo の記録を照合できない)。
gh pr merge <番号> -R <owner>/<repo> --squash --match-head-commit <現 head の 40 桁の SHA> のように、PR 番号と -R を明示した単独のコマンドにする。本文は付けない (--body / --subject は使えない)。
決定の経緯: adr/093-pr-review-request-gate.md の追補 (2026-11-26)";

pub const SELF_REVIEW_UNAVAILABLE: &str =
    "PR の情報か作者を取得できず、draft 解除 / merge の前の /review-repo の記録を照合できない。

対処:
  - gh auth status と通信を確かめてから、同じコマンドを再実行する。
  - 急ぐときは、人が GitHub の画面から ready / merge する。
決定の経緯: adr/093-pr-review-request-gate.md";

pub fn merge_unpinned(repo: &str, number: &str) -> String {
    format!(
        "merge には --match-head-commit での head の固定が要る (確認した後に push された commit を取り込まないため)。MCP の merge_pull_request は固定できないので使わない。

対処:
  1. gh pr view {number} -R {repo} --json headRefOid --jq .headRefOid で現 head の SHA を引き、CI とレビューがその head のものか確かめる。
  2. gh pr merge {number} -R {repo} --squash --match-head-commit <現 head の 40 桁の SHA> を単独で実行する。
決定の経緯: adr/093-pr-review-request-gate.md"
    )
}

pub const REVIEWER_WITHOUT_NUMBER: &str = "人間の reviewer を足す PR の番号か repo を読めず (変数のまま、GH_REPO や GH_HOST での指定、同じコマンドに cd か pushd があって -R も PR の URL も無いなど)、レビュー可能かを確かめられない。

対処:
  - GH_HOST と GH_REPO の指定があれば外し、gh pr edit <番号> -R <owner>/<repo> --add-reviewer <人> のように、番号と -R を文字で書いて再実行する (github.com 以外は -R <host>/<owner>/<repo>)。PR の URL でもよい。
  - MCP の update_pull_request では、owner、repo、pullNumber をすべて渡す。
  - Copilot にレビューを依頼するだけなら止まらない (--add-reviewer @copilot)。
  - ユーザーが明示的に許可した場合に限り、コマンド先頭に REVIEW_REQUEST_OK=1 を付けて再実行してよい。
決定の経緯: adr/093-pr-review-request-gate.md";

pub const API_REVIEWER: &str = "gh api (requested_reviewers と graphql の requestReviews) で人間の reviewer を足さないこと (レビュー可能かを確かめられない)。

対処:
  - gh pr edit <番号> -R <owner>/<repo> --add-reviewer <人> を使う (条件を満たしていれば通る)。
  - ユーザーが明示的に許可した場合に限り、コマンド先頭に REVIEW_REQUEST_OK=1 を付けて再実行してよい。
決定の経緯: adr/093-pr-review-request-gate.md";

pub fn self_review_missing(number: &str, head7: &str, note: &str) -> String {
    format!(
        "自分の PR #{number} の draft 解除 / merge の前に、現 head ({head7}) で /review-repo が回っていない。

証跡は {note} のトップレベル head_sha が PR の head と一致すること。
head が進むと (修正 push・base の merge を含む) 記録は古くなるので、もう 1 巡回す
(自明な修正だけなら follow-up gate が skip / carry で短く済ませる)。

対処:
  - /review-repo を現 head で回し、収束させてから再実行する。
  - 人が省略を決めた場合は、人が GitHub の画面から ready / merge する。agent 側の例外は無く、REVIEW_REQUEST_OK=1 でも PR 本文の記述でも通らない。
  - 決定の経緯: adr/093-pr-review-request-gate.md の追補 (2026-11-26)"
    )
}

pub const NO_DRAFT: &str = "PR は draft で作ること (--draft が無い)。

非 draft で作ると、実装がまだ動いている段階でレビュアーへ通知が飛ぶ。
実際に非 draft で作られた PR では、作成直後に複数人へ依頼が飛び、その後も commit が積まれた例がある。

対処:
  - gh pr create に --draft を付ける。
  - レビューは Copilot にだけ依頼し、e2e と /review-repo を通してから draft を解除する。
  - ユーザーが明示的に許可した場合に限り、コマンド先頭に REVIEW_REQUEST_OK=1 を付けて再実行してよい。
  - 決定の経緯: adr/093-pr-review-request-gate.md";

pub const REVIEWER_AT_CREATE: &str = "PR 作成時に人間の reviewer を指定しないこと。

draft PR の時点では CI も Copilot レビューも存在しないため、レビュー可能かを判定できない。
人間への依頼は e2e と /review-repo を通し、draft を解除するときに行う。

対処:
  - --reviewer を外して draft で作成し、Copilot にだけレビューを依頼する。
  - サイクルを通した後、gh pr edit --add-reviewer で人間を追加する (条件を満たしていれば通る)。
  - ユーザーが明示的に許可した場合に限り、コマンド先頭に REVIEW_REQUEST_OK=1 を付けて再実行してよい。
  - 決定の経緯: adr/093-pr-review-request-gate.md";

pub fn merge_auto(repo: &str, number: &str) -> String {
    format!(
        "gh pr merge --auto は使えない (repo / CodeRabbit の状態を問わず一律 deny)。

理由: --auto は登録時にしか CodeRabbit の状態を見ない。GitHub が merge する時点では再確認されず、ADR-369 の検査が無効化される。

正規の手順:
  1. bash ~/.agents/scripts/coderabbit-state.sh --wait {repo} {number} で review 完了を待つ。
  2. 完了後、gh pr merge {number} -R {repo} --squash --match-head-commit <現 head の完全な SHA> で通常 merge する。
  - auto-merge を取り消す gh pr merge {number} -R {repo} --disable-auto はそのまま使える。
  - 決定の経緯: adr/369-coderabbit-wait-before-merge.md と本人の決定 (2026-12-07)"
    )
}

pub const DEPLOY_BODY_NOTE: &str = "PR 本文の「## deploy 後の確認」に「### 期待する観測結果」「### デプロイ前後の比較」「### 事前確認」を記入する。事前確認は 1 行 1 項目で「結果: ...」「変更前の値: ...」「未確認 (理由)」「対象外 (理由)」のいずれかにする (例: - p95: 未確認 (stg にメトリクスが無い))。理由は直後の括弧内だけを見るため、理由が状態語の前にある文や括弧なしの文は「<項目>: 未確認 (<理由>)」の形に書き換える (空・なし・無し・理由なし・不明は不可)。括弧の外にある「未確認」「対象外」は、結果や変更前の値の文中の語やラベルであっても状態語として扱うため、理由の一部として書くときは括弧の中に入れる。";

pub fn deploy_body_missing() -> String {
    format!("{DEPLOY_BODY_NOTE} 確認手順が揃うまで draft のままにする。")
}

pub fn deploy_body_create_deny() -> String {
    format!("{DEPLOY_BODY_NOTE} 準備中は --draft を付ける。")
}

pub fn deploy_body_draft_context() -> String {
    format!("{DEPLOY_BODY_NOTE} draft を解除する前に本文を更新する。")
}

pub const CODERABBIT_READ_TIMEOUT: &str =
    "CodeRabbit の照合が時間制限で中断した。レビューの取得を完了してから merge を再実行する。";

pub const CODERABBIT_STATE_OUTDATED: &str = "CodeRabbit の判定スクリプトを起動できないか、旧形式を返した。判定スクリプトと merge hook の版を揃え、gh と jq を確認する。";

pub fn coderabbit_pending(message: &str, repo: &str, number: &str) -> String {
    format!(
        "CodeRabbit の review が済んでいない、または指摘が残っている。

{message}

対処:
  - run_in_background (または timeout を 600000 ms に明示) で bash ~/.agents/scripts/coderabbit-state.sh --wait {repo} {number} を実行して待つ。
  - 指摘は handle-review で直して返信・resolve する。本文の指摘を直したら push し、新しい review を待つ。
  - 決定の経緯: adr/369-coderabbit-wait-before-merge.md"
    )
}

pub const NO_DRAFT_MCP: &str = "PR は draft で作ること (draft: true が無い)。

非 draft で作ると、実装がまだ動いている段階でレビュアーへ通知が飛ぶ。
MCP 経路ではコマンド先頭のセンチネルを使えないので、bypass するなら Bash 経路の
gh pr create へ切り替えて REVIEW_REQUEST_OK=1 を付けること。

決定の経緯: adr/093-pr-review-request-gate.md";
