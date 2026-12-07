//! pr-review-gate: agents repo の PreToolUse gate の判定を Rust へ移したもの。
//!
//! stdin の hook input を読み、deny のときだけ hookSpecificOutput JSON を stdout に出す。
//! allow は無出力。終了コードは常に 0。内部エラー・panic は fail-open (無出力) に倒す。

pub mod canonical;
pub mod cmdpos;
pub mod conditions;
pub mod gh;
pub mod hooklog;
pub mod messages;

use std::env;
use std::io::{ErrorKind, Read};
use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;

use regex::Regex;
use serde::Serialize;
use serde_json::Value;

use canonical::{canonical_ready_merge, Action, Method};
use cmdpos::{cmdpos_line, Mode};
use conditions::{
    check_classification, classify_checks, count_pending_items, extract_flag_values_all,
    find_linked_kanban, has_human_reviewer, note_has_head_sha, CiClass,
};
use gh::{CommandGh, GhRunner};
use hooklog::{EventLog, FileLog, LogConfig};
use messages::{
    coderabbit_pending, conditions_unmet, deploy_body_create_deny, deploy_body_draft_context,
    deploy_body_missing, merge_auto, self_review_missing, API_MERGE, CODERABBIT_READ_TIMEOUT,
    CODERABBIT_STATE_OUTDATED, GRAPHQL_MERGE, NO_DRAFT, NO_DRAFT_MCP, REVIEWER_AT_CREATE,
    SELF_REVIEW_NONCANONICAL,
};

const GH_PREFIX: &str = r"(^|[^[:alnum:]_.-])gh([[:space:]]+-[^[:space:]]+([[:space:]]+[^-][^[:space:]]*)?)*[[:space:]]+";

pub struct Env {
    pub gh_program: String,
    pub gh_timeout: Duration,
    pub kanban_root: PathBuf,
    pub reviews_root: PathBuf,
    pub log: LogConfig,
    /// deploy 後確認の本文チェック対象 repo。空ならチェックしない。
    /// 実リポジトリ名を公開コードに置かないため、値は環境変数で渡す。
    pub deploy_repo: String,
    /// CodeRabbit の状態を読むスクリプト。空なら照合しない。
    pub coderabbit_state_bin: String,
    /// 状態取得の契約不一致 (timeout / rc 2) を deny する owner。
    pub coderabbit_strict_owners: Vec<String>,
}

impl Env {
    pub fn from_env() -> Self {
        let home = env::var("HOME").unwrap_or_default();
        let get = |name: &str| -> Option<String> { env::var(name).ok().filter(|v| !v.is_empty()) };
        let gh_program = get("PR_REVIEW_REQUEST_GATE_GH").unwrap_or_else(|| "gh".to_string());
        let timeout = get("PR_REVIEW_REQUEST_GATE_TIMEOUT")
            .and_then(|v| v.parse().ok())
            .unwrap_or(5u64);
        let kanban_root = get("PR_REVIEW_REQUEST_GATE_KANBAN_ROOT")
            .unwrap_or_else(|| format!("{home}/.agents/kanban"));
        let reviews_root = get("PR_REVIEW_REQUEST_GATE_REVIEWS_ROOT")
            .unwrap_or_else(|| format!("{home}/.agents/skills/review-repo/repos"));
        let deploy_repo = get("PR_REVIEW_REQUEST_GATE_DEPLOY_REPO").unwrap_or_default();
        let coderabbit_state_bin = get("CODERABBIT_STATE_BIN")
            .unwrap_or_else(|| format!("{home}/.agents/scripts/coderabbit-state.sh"));
        let coderabbit_strict_owners = get("PR_REVIEW_REQUEST_GATE_CODERABBIT_STRICT_OWNERS")
            .map(|v| {
                v.split([',', ' ', '|'])
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        Self {
            gh_program,
            gh_timeout: Duration::from_secs(timeout),
            kanban_root: PathBuf::from(kanban_root),
            reviews_root: PathBuf::from(reviews_root),
            log: LogConfig::from_env(),
            deploy_repo,
            coderabbit_state_bin,
            coderabbit_strict_owners,
        }
    }
}

pub struct Gate<'a> {
    pub env: &'a Env,
    pub gh: &'a dyn GhRunner,
    pub log: &'a dyn EventLog,
}

impl<'a> Gate<'a> {
    /// deny するなら理由文を返す。allow なら `None`。
    pub fn handle(&self, raw: &str) -> Option<String> {
        let input: Value = serde_json::from_str(raw).ok()?;
        let tool = input.get("tool_name")?.as_str()?;
        let session = input
            .get("session_id")
            .and_then(Value::as_str)
            .unwrap_or("");
        let tool_input = input.get("tool_input").unwrap_or(&Value::Null);
        match tool {
            "Bash" => self.handle_bash(tool_input, session),
            "mcp__plugin_github_github__create_pull_request" => {
                self.handle_create_mcp(tool_input, session)
            }
            "mcp__plugin_github_github__merge_pull_request" => {
                self.handle_merge_mcp(tool_input, session)
            }
            "mcp__plugin_github_github__update_pull_request" => {
                self.handle_update_mcp(tool_input, session)
            }
            _ => None,
        }
    }

    fn deny(&self, session: &str, detail: String, token: &str) -> Option<String> {
        self.log.log("deny", token, session);
        Some(format!("[pr review request gate] {detail}"))
    }

    fn allow(&self, session: &str, token: &str) {
        self.log.log("allow", token, session);
    }

    fn allow_context(&self, session: &str, token: &str, context: &str) -> Option<String> {
        self.log.log("allow", token, session);
        Some(format!("{CONTEXT_MARKER}{}", context_json(context)))
    }

    fn handle_bash(&self, ti: &Value, session: &str) -> Option<String> {
        let cmd = jq_empty(ti.get("command"));
        if cmd.is_empty() {
            return None;
        }

        // (3) 自 PR の draft 解除・merge
        let ready_merge = format!(r"{GH_PREFIX}pr[[:space:]]+(ready|merge)([[:space:]]|$)");
        if cmdpos_line(&cmd, &ready_merge, Mode::Any).is_some() {
            let trimmed = trim_outer_whitespace(&cmd);
            let canon = match canonical_ready_merge(&trimmed) {
                Some(c) => c,
                None => {
                    return self.deny(
                        session,
                        SELF_REVIEW_NONCANONICAL.to_string(),
                        "self_review_noncanonical",
                    )
                }
            };
            if canon.auto {
                return self.deny(
                    session,
                    merge_auto(&canon.repo, &canon.number),
                    "merge_auto",
                );
            }
            if !canon.undo {
                return self.gate_self_review(
                    &canon.number,
                    &canon.repo,
                    canon.pinned.as_deref(),
                    canon.action,
                    canon.method,
                    None,
                    session,
                );
            }
            return None;
        }

        // gh api 経路
        let api = format!(r"{GH_PREFIX}api([[:space:]]|$)");
        if cmdpos_line(&cmd, &api, Mode::Any).is_some() {
            if static_regex(
                r"(mergePullRequest|enablePullRequestAutoMerge|markPullRequestReadyForReview)",
            )
            .is_match(&cmd)
            {
                return self.deny(session, GRAPHQL_MERGE.to_string(), "graphql_merge");
            }
            let merge_path = static_regex(r"pulls/[^/[:space:]]+/merge");
            let method_put = static_regex_ci(r#"(-X|--method)([[:space:]]+|=)?["']?PUT"#);
            if merge_path.is_match(&cmd) && method_put.is_match(&cmd) {
                return self.deny(session, API_MERGE.to_string(), "api_merge");
            }
        }

        let create_pat = format!(r"{GH_PREFIX}pr[[:space:]]+create([[:space:]]|$)");
        let edit_pat = format!(r"{GH_PREFIX}pr[[:space:]]+edit([[:space:]]|$)");
        let is_create = cmdpos_line(&cmd, &create_pat, Mode::Execute).is_some();
        let is_edit = cmdpos_line(&cmd, &edit_pat, Mode::Execute).is_some();
        if !is_create && !is_edit {
            return None;
        }

        let sentinel = cmd.contains("REVIEW_REQUEST_OK=1");
        if sentinel {
            self.log.log("bypass", "skip_sentinel", session);
        }

        let repo_opt = extract_flag_values_all(&cmd, "--repo")
            .into_iter()
            .next()
            .unwrap_or_default();

        if is_create {
            let draft_flag = has_draft_flag(&cmd);
            let deploy_draft = is_draft_command(&cmd);
            let body = extract_flag_values_all(&cmd, "--body")
                .into_iter()
                .chain(extract_flag_values_all(&cmd, "-b"))
                .next()
                .unwrap_or_default();
            let deploy_explicit = extract_flag_values_all(&cmd, "--repo")
                .into_iter()
                .chain(extract_flag_values_all(&cmd, "-R"))
                .next()
                .unwrap_or_default();
            let deploy_repo = self.create_deploy_repo(&cmd, &deploy_explicit);
            let deploy_missing = deploy_repo
                .as_deref()
                .map(|repo| {
                    !self.env.deploy_repo.is_empty()
                        && repo.eq_ignore_ascii_case(&self.env.deploy_repo)
                        && deploy_body_is_missing(&body)
                })
                .unwrap_or(false);
            let mut context = None;
            if deploy_missing {
                if !deploy_draft {
                    return self.deny(session, deploy_body_create_deny(), "deploy_body_missing");
                }
                context = Some(deploy_body_draft_context());
            }
            if sentinel {
                return context
                    .map(|context| format!("{CONTEXT_MARKER}{}", context_json(&context)));
            }
            if !draft_flag {
                return self.deny(session, NO_DRAFT.to_string(), "no_draft");
            }
            let mut reviewers = extract_flag_values_all(&cmd, "--reviewer");
            if reviewers.is_empty() {
                reviewers = extract_flag_values_all(&cmd, "-r");
            }
            if has_human_reviewer(&reviewers.join(",")) {
                return self.deny(
                    session,
                    REVIEWER_AT_CREATE.to_string(),
                    "reviewer_at_create",
                );
            }
            if let Some(context) = context {
                return self.allow_context(session, "deploy_body_draft", &context);
            }
            self.allow(session, "ok");
            return None;
        }

        // gh pr edit --add-reviewer
        let reviewers = extract_flag_values_all(&cmd, "--add-reviewer").join(",");
        if !has_human_reviewer(&reviewers) {
            return None;
        }
        let pr = pr_number_from_url(&cmd).or_else(|| pr_number_from_edit(&cmd))?;
        let missing = self.evaluate_conditions(&pr, &repo_opt);
        if !missing.is_empty() {
            return self.deny_with_conditions(session, &pr, &missing);
        }
        self.allow(session, "ok");
        None
    }

    fn create_deploy_repo(&self, cmd: &str, explicit: &str) -> Option<String> {
        let gh_pos = cmd.find("gh pr create")?;
        let prefix = &cmd[..gh_pos];
        if static_regex(r"^[[:space:]]*(?:[A-Za-z_][A-Za-z0-9_]*=[^[:space:]]*[[:space:]]+)*(timeout|sudo|nice)\b")
            .is_match(prefix)
        {
            return None;
        }
        if let Some(c) = static_regex(r"(?:^|[[:space:]])GH_HOST=([^[:space:]]+)").captures(prefix)
        {
            if c.get(1).map(|m| m.as_str()) != Some("github.com") {
                return None;
            }
        }
        if let Some(c) = static_regex(r"(?:^|[[:space:]])GH_REPO=([^[:space:]]+)").captures(prefix)
        {
            let value = c.get(1).map(|m| m.as_str()).unwrap_or("");
            if value.contains('$') {
                return None;
            }
            return Some(strip_github_prefix(value));
        }
        if !explicit.is_empty() {
            return Some(strip_github_prefix(explicit));
        }
        let out = self.gh.run(&[
            "repo".to_string(),
            "view".to_string(),
            "--json".to_string(),
            "url".to_string(),
            "--jq".to_string(),
            ".url".to_string(),
        ])?;
        let url = out.trim();
        url.strip_prefix("https://github.com/")
            .map(str::to_string)
            .or_else(|| url.strip_prefix("http://github.com/").map(str::to_string))
    }

    fn handle_create_mcp(&self, ti: &Value, session: &str) -> Option<String> {
        let draft = jq_empty(ti.get("draft"));
        if draft != "true" {
            return self.deny(session, NO_DRAFT_MCP.to_string(), "no_draft_mcp");
        }
        self.allow(session, "ok");
        None
    }

    fn handle_merge_mcp(&self, ti: &Value, session: &str) -> Option<String> {
        let pr = jq_empty(ti.get("pullNumber"));
        let repo = format!("{}/{}", jq_empty(ti.get("owner")), jq_empty(ti.get("repo")));
        self.gate_self_review(
            &pr,
            &repo,
            None,
            Action::Merge,
            Method::Default,
            None,
            session,
        )
    }

    fn handle_update_mcp(&self, ti: &Value, session: &str) -> Option<String> {
        if matches!(ti.get("draft"), Some(Value::Bool(false))) {
            let pr = jq_empty(ti.get("pullNumber"));
            let repo = format!("{}/{}", jq_empty(ti.get("owner")), jq_empty(ti.get("repo")));
            let body = ti.get("body").and_then(Value::as_str);
            if let Some(deny) = self.gate_self_review(
                &pr,
                &repo,
                None,
                Action::Ready,
                Method::Default,
                body,
                session,
            ) {
                return Some(deny);
            }
        }

        let reviewers = jq_join(ti.get("reviewers"));
        if !has_human_reviewer(&reviewers) {
            return None;
        }
        let pr = jq_empty(ti.get("pullNumber"));
        if pr.is_empty() {
            return None;
        }
        let owner = jq_empty(ti.get("owner"));
        let name = jq_empty(ti.get("repo"));
        let repo_opt = if !owner.is_empty() && !name.is_empty() {
            format!("{owner}/{name}")
        } else {
            String::new()
        };
        let missing = self.evaluate_conditions(&pr, &repo_opt);
        if !missing.is_empty() {
            return self.deny_with_conditions(session, &pr, &missing);
        }
        self.allow(session, "ok");
        None
    }

    fn deny_with_conditions(&self, session: &str, pr: &str, missing: &str) -> Option<String> {
        let listed = missing
            .split('\n')
            .map(|line| format!("  - {line}"))
            .collect::<Vec<_>>()
            .join("\n");
        self.deny(session, conditions_unmet(pr, &listed), "conditions_unmet")
    }

    #[allow(clippy::too_many_arguments)]
    fn gate_self_review(
        &self,
        sel: &str,
        repo: &str,
        pinned: Option<&str>,
        action: Action,
        method: Method,
        body_override: Option<&str>,
        session: &str,
    ) -> Option<String> {
        let mut args: Vec<String> = vec!["pr".into(), "view".into()];
        if !sel.is_empty() {
            args.push(sel.to_string());
        }
        if !repo.is_empty() {
            args.push("--repo".into());
            args.push(repo.to_string());
        }
        args.push("--json".into());
        args.push("url,author,headRefOid,body".into());

        let pr = match self
            .gh
            .run(&args)
            .and_then(|s| serde_json::from_str::<Value>(&s).ok())
            .filter(Value::is_object)
        {
            Some(pr) => pr,
            None => {
                if pinned.is_some() {
                    return self.deny(
                        session,
                        "固定 SHA の照合に必要な PR の情報を取得できない。".to_string(),
                        "self_review_pinned_unavailable",
                    );
                }
                return None;
            }
        };

        let head = jq_empty(pr.get("headRefOid"));
        if let Some(pinned) = pinned {
            if head != pinned {
                return self.deny(
                    session,
                    "指定した固定 SHA が PR の現 head と一致しない。".to_string(),
                    "self_review_pinned_mismatch",
                );
            }
        }

        let url = jq_empty(pr.get("url"));
        if action == Action::Ready {
            if let Some(target) = deploy_url_repo(&url) {
                if !self.env.deploy_repo.is_empty()
                    && target.eq_ignore_ascii_case(&self.env.deploy_repo)
                {
                    let body = body_override
                        .map(str::to_string)
                        .or_else(|| pr.get("body").and_then(Value::as_str).map(str::to_string))
                        .unwrap_or_default();
                    if deploy_body_is_missing(&body) {
                        return self.deny(session, deploy_body_missing(), "deploy_body_missing");
                    }
                }
            }
        }

        let me = self
            .gh
            .run(&["api".into(), "user".into(), "--jq".into(), ".login".into()])?;
        let me = me.trim_end_matches('\n');
        let author = jq_empty(pr.get("author").and_then(|a| a.get("login")));
        if me.is_empty() || author.is_empty() {
            if pinned.is_some() {
                return self.deny(
                    session,
                    "固定 SHA を指定した PR の作者を照合できない。".to_string(),
                    "self_review_pinned_unavailable",
                );
            }
            return None;
        }
        if me != author {
            return None;
        }

        let url_re = static_regex(r"github\.com/[^/]+/([^/]+)/pull/([0-9]+)");
        let caps = match url_re.captures(&url) {
            Some(c) => c,
            None => {
                if pinned.is_some() {
                    return self.deny(
                        session,
                        "固定 SHA の照合に必要な PR の URL を取得できない。".to_string(),
                        "self_review_pinned_unavailable",
                    );
                }
                return None;
            }
        };
        let name = caps.get(1).map(|m| m.as_str()).unwrap_or("");
        let number = caps.get(2).map(|m| m.as_str()).unwrap_or("");
        let note = self.review_note(name, number);

        if !head.is_empty() && note.is_file() {
            if let Ok(text) = std::fs::read_to_string(&note) {
                if note_has_head_sha(&text, &head) {
                    if action == Action::Merge {
                        if let Some((detail, token)) =
                            self.coderabbit_merge_gate(number, method, pinned, &head, &url)
                        {
                            return self.deny(session, detail, token);
                        }
                    }
                    self.allow(session, "self_review_ok");
                    return None;
                }
            }
        }

        let head7: String = head.chars().take(7).collect();
        let note_str = format!(
            "{}/{}/reviews/pr-{}.md",
            self.env.reviews_root.display(),
            name,
            number
        );
        self.deny(
            session,
            self_review_missing(number, &head7, &note_str),
            "self_review_missing",
        )
    }

    /// shell の coderabbit-state 照合 (421-478) の移植。state bin が無ければ照合しない。
    fn coderabbit_merge_gate(
        &self,
        number: &str,
        method: Method,
        pinned: Option<&str>,
        head: &str,
        url: &str,
    ) -> Option<(String, &'static str)> {
        let bin = &self.env.coderabbit_state_bin;
        if bin.is_empty() || !is_executable(bin) {
            return None;
        }
        let repo_full = url_owner_repo(url)?;
        let args = vec![
            "--merge-gate-json".to_string(),
            repo_full.clone(),
            number.to_string(),
        ];
        let (rc, out) = run_status_with_timeout(bin, &args, self.env.gh_timeout);
        let owner = repo_full.split('/').next().unwrap_or("");
        if rc == 124 && self.env.coderabbit_strict_owners.iter().any(|o| o == owner) {
            return Some((
                CODERABBIT_READ_TIMEOUT.to_string(),
                "coderabbit_read_timeout",
            ));
        }
        if rc == 12 || (rc == 2 && self.env.coderabbit_strict_owners.iter().any(|o| o == owner)) {
            return Some((
                CODERABBIT_STATE_OUTDATED.to_string(),
                "coderabbit_state_outdated",
            ));
        }
        if rc == 10 || rc == 11 {
            let message = coderabbit_message(&out);
            if rc == 11 && coderabbit_is_body_only(&out, &repo_full, number) {
                if pinned.is_none() {
                    return Some((
                        format!(
                            "CodeRabbit の本文指摘を pool:nits で管理する merge は、--match-head-commit {head} を指定する。"
                        ),
                        "coderabbit_pool_unpinned",
                    ));
                }
                let method_note = if method == Method::Squash {
                    ""
                } else {
                    "\n\nsquash 以外の merge では、commit message に指摘ごとの CodeRabbit finding 行が必要になる。"
                };
                // pool:nits issue と PR 本文の照合は外部の gh / jq ライブラリに依存する。
                // 証跡を確認できないまま通さず、fail-closed にする。
                return Some((
                    format!(
                        "CodeRabbit の本文指摘の pool:nits 証跡を照合できない。\n\n{message}{method_note}\n\nPR 本文の CodeRabbit pool / CodeRabbit review 行と、open の pool:nits issue にある元 PR URL、同じ照合行、指摘ごとの CodeRabbit finding 行を確認する。"
                    ),
                    "coderabbit_pool_missing",
                ));
            }
            let token = if rc == 10 {
                "coderabbit_pending"
            } else {
                "coderabbit_findings"
            };
            return Some((coderabbit_pending(&message), token));
        }
        None
    }

    fn review_note(&self, name: &str, number: &str) -> PathBuf {
        self.env
            .reviews_root
            .join(name)
            .join("reviews")
            .join(format!("pr-{number}.md"))
    }

    fn evaluate_conditions(&self, pr: &str, repo: &str) -> String {
        let mut args: Vec<String> = vec!["pr".into(), "view".into(), pr.into()];
        if !repo.is_empty() {
            args.push("--repo".into());
            args.push(repo.to_string());
        }
        args.push("--json".into());
        args.push("headRefName,headRefOid,statusCheckRollup,reviews,url".into());

        let pr_json = match self.gh.run(&args) {
            Some(s) => s,
            None => return String::new(),
        };
        let pr_value: Value = match serde_json::from_str(&pr_json) {
            Ok(v) => v,
            Err(_) => return String::new(),
        };

        let mut missing: Vec<String> = Vec::new();
        let head_ref = jq_empty(pr_value.get("headRefName"));

        if let Some(path) = find_linked_kanban(&self.env.kanban_root, pr, &head_ref) {
            if let Ok(text) = std::fs::read_to_string(&path) {
                let pending = count_pending_items(&text);
                if pending > 0 {
                    let base = path
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    missing.push(format!(
                        "kanban: {base} に Todo / Doing が {pending} 件残っている"
                    ));
                }
            }
        }

        if let Some(checks) = checks_from_rollup(pr_value.get("statusCheckRollup")) {
            match classify_checks(&checks) {
                Some(CiClass::Failure) => missing.push("CI: 失敗している check がある".to_string()),
                Some(CiClass::Pending) => missing.push("CI: 未完了の check がある".to_string()),
                None => {}
            }
        }

        let (owner, name) = if !repo.is_empty() {
            let (o, n) = split_owner_name(repo);
            (o.to_string(), n.to_string())
        } else {
            let nwo = self
                .gh
                .run(&[
                    "repo".into(),
                    "view".into(),
                    "--json".into(),
                    "nameWithOwner".into(),
                    "-q".into(),
                    ".nameWithOwner".into(),
                ])
                .unwrap_or_default();
            let (o, n) = split_owner_name(nwo.trim_end_matches('\n'));
            (o.to_string(), n.to_string())
        };

        let copilot_reviews = count_copilot_reviews(pr_value.get("reviews"));
        if copilot_reviews == 0 {
            let head_oid = jq_empty(pr_value.get("headRefOid"));
            let note = self.review_note(&name, pr);
            let ok = !head_oid.is_empty()
                && !name.is_empty()
                && note.is_file()
                && std::fs::read_to_string(&note)
                    .map(|text| note_has_head_sha(&text, &head_oid))
                    .unwrap_or(false);
            if !ok {
                missing.push(format!(
                    "レビュー: Copilot のレビューが 1 件も無く、現 head の review-repo self review の記録 (reviews/pr-{pr}.md) も無い。/review-repo を回す"
                ));
            }
        }

        if !owner.is_empty() && !name.is_empty() && owner != name {
            let query = "query($owner:String!,$name:String!,$number:Int!){
        repository(owner:$owner,name:$name){
          pullRequest(number:$number){
            reviewThreads(first:100){ nodes { isResolved isOutdated } }
          }
        }
      }";
            let jq = "[.data.repository.pullRequest.reviewThreads.nodes[]
             | select(.isResolved == false and .isOutdated == false)] | length";
            let out = self.gh.run(&[
                "api".into(),
                "graphql".into(),
                "-F".into(),
                format!("owner={owner}"),
                "-F".into(),
                format!("name={name}"),
                "-F".into(),
                format!("number={pr}"),
                "-f".into(),
                format!("query={query}"),
                "--jq".into(),
                jq.into(),
            ]);
            if let Some(out) = out {
                let trimmed = out.trim();
                if let Ok(n) = trimmed.parse::<i64>() {
                    if n > 0 {
                        missing.push(format!("レビュースレッド: 未 resolve が {n} 件ある"));
                    }
                }
            }
        }

        missing.join("\n")
    }
}

fn static_regex(pattern: &str) -> Regex {
    Regex::new(pattern).expect("static regex")
}

fn static_regex_ci(pattern: &str) -> Regex {
    regex::RegexBuilder::new(pattern)
        .case_insensitive(true)
        .build()
        .expect("static regex")
}

fn has_draft_flag(cmd: &str) -> bool {
    static_regex(r"(?m)(^|[[:space:]])(--draft|-d)([[:space:]]|=|$)").is_match(cmd)
}

fn is_draft_command(cmd: &str) -> bool {
    if static_regex(r"(?m)(^|[[:space:]])(--draft|-d)(=|[[:space:]]+)false([[:space:]]|$)")
        .is_match(cmd)
    {
        return false;
    }
    has_draft_flag(cmd)
}

fn strip_github_prefix(repo: &str) -> String {
    repo.strip_prefix("https://github.com/")
        .or_else(|| repo.strip_prefix("http://github.com/"))
        .or_else(|| repo.strip_prefix("github.com/"))
        .unwrap_or(repo)
        .to_string()
}

fn deploy_url_repo(url: &str) -> Option<String> {
    static_regex(r"^https://github\.com/([^/]+/[^/]+)/pull/[0-9]+$")
        .captures(url)
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().to_string())
}

fn url_owner_repo(url: &str) -> Option<String> {
    static_regex(r"github\.com/([^/]+/[^/]+)/pull/[0-9]+")
        .captures(url)
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().to_string())
}

fn is_executable(path: &str) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path)
            .map(|m| m.permissions().mode() & 0o111 != 0)
            .unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        std::path::Path::new(path).is_file()
    }
}

/// `timeout` と同じ上限で外部コマンドを実行し、終了コードと stdout を返す。
/// timeout が無い環境では直接実行する (shell の `command -v timeout` と同じ分岐)。
fn run_status_with_timeout(program: &str, args: &[String], timeout: Duration) -> (i32, String) {
    let secs = timeout.as_secs().max(1).to_string();
    let mut cmd = Command::new("timeout");
    cmd.arg(secs).arg(program).args(args);
    let output = match cmd.output() {
        Ok(output) => output,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            let mut direct = Command::new(program);
            direct.args(args);
            match direct.output() {
                Ok(output) => output,
                Err(_) => return (-1, String::new()),
            }
        }
        Err(_) => return (-1, String::new()),
    };
    let rc = output.status.code().unwrap_or(-1);
    let out = String::from_utf8_lossy(&output.stdout)
        .trim_end_matches(['\n', '\r'])
        .to_string();
    (rc, out)
}

fn coderabbit_message(out: &str) -> String {
    let parsed: Option<Value> = serde_json::from_str(out).ok();
    let Some(v) = parsed else {
        return out.to_string();
    };
    let state = v.get("state").and_then(Value::as_str);
    let reason = v.get("reason").and_then(Value::as_str);
    let next = v.get("next").and_then(Value::as_str);
    let (Some(state), Some(reason), Some(next)) = (state, reason, next) else {
        return out.to_string();
    };
    let mut message = format!("判定: {state}\n詳細: {reason}\n次アクション: {next}");
    if let Some(receipt) = v.get("pool_receipt").and_then(Value::as_str) {
        if !receipt.is_empty() {
            message.push('\n');
            message.push_str(receipt);
        }
    }
    message
}

fn coderabbit_is_body_only(out: &str, repo: &str, number: &str) -> bool {
    let Ok(v) = serde_json::from_str::<Value>(out) else {
        return false;
    };
    v.get("state").and_then(Value::as_str) == Some("body-only")
        && v.get("repo").and_then(Value::as_str) == Some(repo)
        && v.get("pr").map(|pr| match pr {
            Value::String(s) => s == number,
            Value::Number(n) => n.to_string() == number,
            _ => false,
        }) == Some(true)
}

/// deploy 後確認の本文が欠けていれば true。
/// shell の check-deploy-pr-body.py と同じ見出し・節の必須条件を見る。
fn deploy_body_is_missing(body: &str) -> bool {
    let without_comments = static_regex(r"(?s)<!--.*?-->")
        .replace_all(body, "")
        .to_string();
    let mut lines: Vec<&str> = Vec::new();
    let mut in_fence = false;
    for line in without_comments.lines() {
        if line.trim_start().starts_with("```") {
            in_fence = !in_fence;
            continue;
        }
        if !in_fence {
            lines.push(line);
        }
    }

    let Some(start) = lines.iter().position(|l| l.trim() == "## deploy 後の確認") else {
        return true;
    };
    let rest = &lines[start + 1..];
    let end = rest
        .iter()
        .position(|l| l.trim_start().starts_with("## "))
        .unwrap_or(rest.len());
    let section = &rest[..end];

    for heading in ["### 事前確認", "### 変更後の確認", "### 変更前の確認"] {
        let Some(idx) = section.iter().position(|l| l.trim() == heading) else {
            return true;
        };
        let after = &section[idx + 1..];
        let next = after
            .iter()
            .position(|l| l.trim_start().starts_with("### "))
            .unwrap_or(after.len());
        if after[..next].iter().all(|l| l.trim().is_empty()) {
            return true;
        }
    }
    false
}

fn jq_empty(value: Option<&Value>) -> String {
    match value {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Bool(true)) => "true".to_string(),
        Some(Value::Number(n)) => n.to_string(),
        _ => String::new(),
    }
}

fn jq_join(value: Option<&Value>) -> String {
    match value {
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| match item {
                Value::String(s) => s.clone(),
                Value::Null => String::new(),
                other => other.to_string(),
            })
            .collect::<Vec<_>>()
            .join(","),
        _ => String::new(),
    }
}

fn checks_from_rollup(value: Option<&Value>) -> Option<Vec<String>> {
    match value {
        None | Some(Value::Null) => Some(Vec::new()),
        Some(Value::Array(items)) => Some(items.iter().map(check_classification).collect()),
        // jq の `.[]` が失敗する形。checks="" として条件をスキップする。
        _ => None,
    }
}

fn count_copilot_reviews(value: Option<&Value>) -> usize {
    match value {
        Some(Value::Array(items)) => items
            .iter()
            .filter(|item| {
                let login = item
                    .get("author")
                    .and_then(|a| a.get("login"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                login.to_ascii_lowercase().contains("copilot")
            })
            .count(),
        _ => 0,
    }
}

fn split_owner_name(repo: &str) -> (&str, &str) {
    let owner = repo.split_once('/').map(|(o, _)| o).unwrap_or(repo);
    let name = repo.rsplit_once('/').map(|(_, n)| n).unwrap_or(repo);
    (owner, name)
}

fn trim_outer_whitespace(cmd: &str) -> String {
    let mut lines: Vec<String> = cmd.split('\n').map(str::to_string).collect();
    if cmd.ends_with('\n') {
        lines.pop();
    }
    if let Some(first) = lines.first_mut() {
        *first = first
            .trim_start_matches(|c: char| c.is_whitespace())
            .to_string();
    }
    if let Some(last) = lines.last_mut() {
        *last = last
            .trim_end_matches(|c: char| c.is_whitespace())
            .to_string();
    }
    lines.join("\n").trim_end_matches('\n').to_string()
}

fn pr_number_from_url(cmd: &str) -> Option<String> {
    let re = static_regex(r".*/pull/([0-9]+).*");
    for line in cmd.split('\n') {
        if let Some(caps) = re.captures(line) {
            if let Some(m) = caps.get(1) {
                return Some(m.as_str().to_string());
            }
        }
    }
    None
}

fn pr_number_from_edit(cmd: &str) -> Option<String> {
    let re = static_regex(
        r".*pr[[:space:]]+edit[[:space:]]+(--repo[[:space:]]+[^[:space:]]+[[:space:]]+)?([0-9]+).*",
    );
    for line in cmd.split('\n') {
        if let Some(caps) = re.captures(line) {
            if let Some(m) = caps.get(2) {
                return Some(m.as_str().to_string());
            }
        }
    }
    None
}

#[derive(Serialize)]
struct HookSpecificOutput<'a> {
    #[serde(rename = "hookEventName")]
    hook_event_name: &'a str,
    #[serde(rename = "permissionDecision")]
    permission_decision: &'a str,
    #[serde(rename = "permissionDecisionReason")]
    permission_decision_reason: &'a str,
}

#[derive(Serialize)]
struct DenyEnvelope<'a> {
    #[serde(rename = "hookSpecificOutput")]
    hook_specific_output: HookSpecificOutput<'a>,
}

/// 現行 shell の jq -cn 出力と同じ compact JSON (非 ASCII は素通し)。
pub fn deny_json(reason: &str) -> String {
    serde_json::to_string(&DenyEnvelope {
        hook_specific_output: HookSpecificOutput {
            hook_event_name: messages::EVENT,
            permission_decision: "deny",
            permission_decision_reason: reason,
        },
    })
    .unwrap_or_default()
}

#[derive(Serialize)]
struct ContextEnvelope<'a> {
    #[serde(rename = "hookSpecificOutput")]
    hook_specific_output: ContextOutput<'a>,
}

#[derive(Serialize)]
struct ContextOutput<'a> {
    #[serde(rename = "hookEventName")]
    hook_event_name: &'a str,
    #[serde(rename = "additionalContext")]
    additional_context: &'a str,
}

/// allow と一緒に出す additionalContext。deny と区別する内部 marker を付ける。
const CONTEXT_MARKER: &str = "\u{1}CTX\u{1}";

/// shell の emit_deploy_context と同じ形の additionalContext。
pub fn context_json(context: &str) -> String {
    serde_json::to_string(&ContextEnvelope {
        hook_specific_output: ContextOutput {
            hook_event_name: messages::EVENT,
            additional_context: context,
        },
    })
    .unwrap_or_default()
}

/// バイナリの本体。panic は呼び出し側 (main) が握り潰す。
pub fn run_binary<R: Read, W: std::io::Write>(mut input: R, mut out: W) {
    let mut bytes = Vec::new();
    if input.read_to_end(&mut bytes).is_err() {
        return;
    }
    let raw = match String::from_utf8(bytes) {
        Ok(s) => s,
        Err(_) => return,
    };
    if raw.is_empty() {
        return;
    }
    let env = Env::from_env();
    let gh = CommandGh {
        program: env.gh_program.clone(),
        timeout: env.gh_timeout,
    };
    let log = FileLog {
        config: env.log.clone(),
    };
    let gate = Gate {
        env: &env,
        gh: &gh,
        log: &log,
    };
    if let Some(reason) = gate.handle(&raw) {
        if let Some(context) = reason.strip_prefix(CONTEXT_MARKER) {
            let _ = writeln!(out, "{context}");
        } else {
            let _ = writeln!(out, "{}", deny_json(&reason));
        }
        let _ = out.flush();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gh::FnGh;
    use hooklog::NullLog;
    use serde_json::json;
    use std::sync::Mutex;

    struct TestEnv {
        _dir: PathBuf,
        env: Env,
    }

    fn test_env() -> TestEnv {
        let dir = std::env::temp_dir().join(format!(
            "prg-gate-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("kanban")).unwrap();
        std::fs::create_dir_all(dir.join("reviews")).unwrap();
        let env = Env {
            gh_program: "gh".into(),
            gh_timeout: Duration::from_secs(1),
            kanban_root: dir.join("kanban"),
            reviews_root: dir.join("reviews"),
            log: LogConfig {
                file: dir.join("hook-events.jsonl"),
                max_bytes: 1_000_000,
                keep_lines: 100,
                stats_file: dir.join("stats.jsonl"),
            },
            deploy_repo: String::new(),
            coderabbit_state_bin: String::new(),
            coderabbit_strict_owners: Vec::new(),
        };
        TestEnv { _dir: dir, env }
    }

    fn input(tool: &str, tool_input: Value) -> String {
        json!({"session_id": "session-1", "tool_name": tool, "tool_input": tool_input}).to_string()
    }

    fn run(env: &Env, gh: &dyn GhRunner, raw: &str) -> Option<String> {
        Gate {
            env,
            gh,
            log: &NullLog,
        }
        .handle(raw)
    }

    #[test]
    fn empty_and_broken_json_are_allowed() {
        let t = test_env();
        let gh = FnGh(|_: &[String]| None);
        assert_eq!(run(&t.env, &gh, ""), None);
        assert_eq!(run(&t.env, &gh, "not json"), None);
        assert_eq!(run(&t.env, &gh, "{}"), None);
    }

    #[test]
    fn missing_tool_input_is_allowed() {
        let t = test_env();
        let gh = FnGh(|_: &[String]| None);
        assert_eq!(run(&t.env, &gh, r#"{"tool_name":"Bash"}"#), None);
        assert_eq!(
            run(&t.env, &gh, r#"{"tool_name":"Unknown","tool_input":{}}"#),
            None
        );
    }

    #[test]
    fn create_without_draft_is_denied() {
        let t = test_env();
        let gh = FnGh(|_: &[String]| None);
        let got = run(
            &t.env,
            &gh,
            &input("Bash", json!({"command": "gh pr create --title x"})),
        );
        assert!(got.unwrap().contains("--draft"));
    }

    #[test]
    fn create_with_draft_is_allowed() {
        let t = test_env();
        let gh = FnGh(|_: &[String]| None);
        assert_eq!(
            run(
                &t.env,
                &gh,
                &input("Bash", json!({"command": "gh pr create --draft"})),
            ),
            None
        );
    }

    #[test]
    fn create_with_human_reviewer_is_denied() {
        let t = test_env();
        let gh = FnGh(|_: &[String]| None);
        let got = run(
            &t.env,
            &gh,
            &input(
                "Bash",
                json!({"command": "gh pr create --draft --reviewer alice"}),
            ),
        );
        assert!(got.unwrap().contains("人間の reviewer"));
    }

    #[test]
    fn create_with_copilot_reviewer_is_allowed() {
        let t = test_env();
        let gh = FnGh(|_: &[String]| None);
        assert_eq!(
            run(
                &t.env,
                &gh,
                &input(
                    "Bash",
                    json!({"command": "gh pr create --draft --reviewer @copilot"}),
                ),
            ),
            None
        );
    }

    #[test]
    fn heredoc_body_is_not_a_create() {
        let t = test_env();
        let gh = FnGh(|_: &[String]| None);
        assert_eq!(
            run(
                &t.env,
                &gh,
                &input(
                    "Bash",
                    json!({"command": "cat <<'EOF' > /tmp/x\ngh pr create\nEOF\n"}),
                ),
            ),
            None
        );
    }

    #[test]
    fn noncanonical_merge_is_denied() {
        let t = test_env();
        let gh = FnGh(|_: &[String]| None);
        let got = run(
            &t.env,
            &gh,
            &input(
                "Bash",
                json!({"command": "cd /x && gh pr merge 1 --squash"}),
            ),
        );
        assert!(got.unwrap().contains("単独のコマンド"));
    }

    #[test]
    fn canonical_merge_without_record_is_denied() {
        let t = test_env();
        let gh = FnGh(|args: &[String]| {
            if args.first().map(String::as_str) == Some("pr") {
                Some(
                    json!({
                        "url": "https://github.com/o/r/pull/1",
                        "author": {"login": "me"},
                        "headRefOid": "abcdef123456"
                    })
                    .to_string(),
                )
            } else {
                Some("me\n".to_string())
            }
        });
        let got = run(
            &t.env,
            &gh,
            &input("Bash", json!({"command": "gh pr merge 1 -R o/r --squash"})),
        );
        assert!(got.unwrap().contains("abcdef1"));
    }

    #[test]
    fn canonical_merge_with_matching_record_is_allowed() {
        let t = test_env();
        std::fs::create_dir_all(t.env.reviews_root.join("r/reviews")).unwrap();
        std::fs::write(
            t.env.reviews_root.join("r/reviews/pr-1.md"),
            "---\nhead_sha: abcdef123456\n---\n",
        )
        .unwrap();
        let gh = FnGh(|args: &[String]| {
            if args.first().map(String::as_str) == Some("pr") {
                Some(
                    json!({
                        "url": "https://github.com/o/r/pull/1",
                        "author": {"login": "me"},
                        "headRefOid": "abcdef123456"
                    })
                    .to_string(),
                )
            } else {
                Some("me\n".to_string())
            }
        });
        assert_eq!(
            run(
                &t.env,
                &gh,
                &input("Bash", json!({"command": "gh pr merge 1 -R o/r --squash"}),),
            ),
            None
        );
    }

    #[test]
    fn merge_of_other_author_fails_open() {
        let t = test_env();
        let gh = FnGh(|args: &[String]| {
            if args.first().map(String::as_str) == Some("pr") {
                Some(
                    json!({
                        "url": "https://github.com/o/r/pull/1",
                        "author": {"login": "someone"},
                        "headRefOid": "abcdef123456"
                    })
                    .to_string(),
                )
            } else {
                Some("me\n".to_string())
            }
        });
        assert_eq!(
            run(
                &t.env,
                &gh,
                &input("Bash", json!({"command": "gh pr merge 1 -R o/r --squash"}),),
            ),
            None
        );
    }

    #[test]
    fn gh_failure_on_self_review_fails_open() {
        let t = test_env();
        let gh = FnGh(|_: &[String]| None);
        assert_eq!(
            run(
                &t.env,
                &gh,
                &input("Bash", json!({"command": "gh pr merge 1 -R o/r --squash"}),),
            ),
            None
        );
    }

    #[test]
    fn auto_merge_is_denied_even_with_disable_auto() {
        let t = test_env();
        let gh = FnGh(|_: &[String]| None);
        for command in [
            "gh pr merge 1 -R o/r --auto",
            "gh pr merge 1 -R o/r --squash --auto",
            "gh pr merge 1 -R o/r --auto --disable-auto",
        ] {
            let got = run(&t.env, &gh, &input("Bash", json!({"command": command})));
            assert!(got.unwrap().contains("--auto"), "{command}");
        }
    }

    #[test]
    fn conflicting_or_duplicate_merge_method_is_denied_before_gh() {
        let t = test_env();
        let gh = FnGh(|_: &[String]| None);
        for command in [
            "gh pr merge 1 -R o/r --squash --merge",
            "gh pr merge 1 -R o/r --squash --squash",
        ] {
            let got = run(&t.env, &gh, &input("Bash", json!({"command": command})));
            assert!(got.unwrap().contains("単独のコマンド"), "{command}");
        }
    }

    fn self_review_gh(
        head: &'static str,
        url: &'static str,
    ) -> impl Fn(&[String]) -> Option<String> {
        move |args: &[String]| {
            if args.first().map(String::as_str) == Some("pr") {
                Some(
                    json!({
                        "url": url,
                        "author": {"login": "me"},
                        "headRefOid": head,
                        "body": ""
                    })
                    .to_string(),
                )
            } else {
                Some("me\n".to_string())
            }
        }
    }

    fn write_review_note(t: &TestEnv, name: &str, number: &str, sha: &str) {
        std::fs::create_dir_all(t.env.reviews_root.join(name).join("reviews")).unwrap();
        std::fs::write(
            t.env
                .reviews_root
                .join(name)
                .join("reviews")
                .join(format!("pr-{number}.md")),
            format!("---\nhead_sha: {sha}\n---\n"),
        )
        .unwrap();
    }

    #[test]
    fn ready_denies_missing_deploy_body_for_target_repo() {
        let mut t = test_env();
        t.env.deploy_repo = "acme/widget".to_string();
        let gh = FnGh(self_review_gh(
            "abcdef123456",
            "https://github.com/acme/widget/pull/1",
        ));
        let got = run(
            &t.env,
            &gh,
            &input("Bash", json!({"command": "gh pr ready 1 -R acme/widget"})),
        );
        let got = got.unwrap();
        assert!(got.contains("deploy 後の確認"), "{got}");
        assert!(got.contains("draft のまま"), "{got}");
    }

    #[test]
    fn ready_allows_complete_deploy_body_for_target_repo() {
        let mut t = test_env();
        t.env.deploy_repo = "acme/widget".to_string();
        write_review_note(&t, "widget", "1", "abcdef123456");
        let gh = FnGh(move |args: &[String]| {
            if args.first().map(String::as_str) == Some("pr") {
                Some(
                    json!({
                        "url": "https://github.com/acme/widget/pull/1",
                        "author": {"login": "me"},
                        "headRefOid": "abcdef123456",
                        "body": "## deploy 後の確認\n\n### 事前確認\n- 結果: OK\n\n### 変更後の確認\n- p95: 100ms\n\n### 変更前の確認\n- p95: 120ms\n"
                    })
                    .to_string(),
                )
            } else {
                Some("me\n".to_string())
            }
        });
        assert_eq!(
            run(
                &t.env,
                &gh,
                &input("Bash", json!({"command": "gh pr ready 1 -R acme/widget"})),
            ),
            None
        );
    }

    #[test]
    fn ready_does_not_check_deploy_body_for_other_repos() {
        let mut t = test_env();
        t.env.deploy_repo = "acme/widget".to_string();
        write_review_note(&t, "repo", "1", "abcdef123456");
        let gh = FnGh(self_review_gh(
            "abcdef123456",
            "https://github.com/other/repo/pull/1",
        ));
        assert_eq!(
            run(
                &t.env,
                &gh,
                &input("Bash", json!({"command": "gh pr ready 1 -R other/repo"})),
            ),
            None
        );
    }

    #[test]
    fn match_head_commit_allows_matching_head() {
        let t = test_env();
        let sha = "0123456789abcdef0123456789abcdef01234567";
        write_review_note(&t, "r", "1", sha);
        let gh = FnGh(self_review_gh(sha, "https://github.com/o/r/pull/1"));
        assert_eq!(
            run(
                &t.env,
                &gh,
                &input(
                    "Bash",
                    json!({"command": format!("gh pr merge 1 -R o/r --squash --match-head-commit {sha}")}),
                ),
            ),
            None
        );
    }

    #[test]
    fn match_head_commit_mismatch_is_denied() {
        let t = test_env();
        let sha = "0123456789abcdef0123456789abcdef01234567";
        let gh = FnGh(self_review_gh(
            "ffffffffffffffffffffffffffffffffffffffff",
            "https://github.com/o/r/pull/1",
        ));
        let got = run(
            &t.env,
            &gh,
            &input(
                "Bash",
                json!({"command": format!("gh pr merge 1 -R o/r --squash --match-head-commit {sha}")}),
            ),
        );
        assert!(got.unwrap().contains("固定 SHA"));
    }

    #[test]
    fn match_head_commit_unavailable_is_denied() {
        let t = test_env();
        let sha = "0123456789abcdef0123456789abcdef01234567";
        let gh = FnGh(|_: &[String]| None);
        let got = run(
            &t.env,
            &gh,
            &input(
                "Bash",
                json!({"command": format!("gh pr merge 1 -R o/r --squash --match-head-commit {sha}")}),
            ),
        );
        assert!(got.unwrap().contains("固定 SHA"));
    }

    #[test]
    fn coderabbit_pending_denies_merge() {
        let mut t = test_env();
        write_review_note(&t, "r", "1", "abcdef123456");
        let script = t._dir.join("cr-state.sh");
        std::fs::write(
            &script,
            "#!/bin/sh\nprintf '%s' '{\"state\":\"pending\",\"reason\":\"review running\",\"next\":\"wait\"}'\nexit 10\n",
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        t.env.coderabbit_state_bin = script.display().to_string();
        let gh = FnGh(self_review_gh(
            "abcdef123456",
            "https://github.com/o/r/pull/1",
        ));
        let got = run(
            &t.env,
            &gh,
            &input("Bash", json!({"command": "gh pr merge 1 -R o/r --squash"})),
        );
        let got = got.unwrap();
        assert!(got.contains("review running"), "{got}");
    }

    #[test]
    fn coderabbit_timeout_denies_for_strict_owner() {
        let mut t = test_env();
        write_review_note(&t, "r", "1", "abcdef123456");
        let script = t._dir.join("cr-timeout.sh");
        std::fs::write(&script, "#!/bin/sh\nsleep 3\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        t.env.coderabbit_state_bin = script.display().to_string();
        t.env.gh_timeout = Duration::from_millis(100);
        t.env.coderabbit_strict_owners = vec!["o".to_string()];
        let gh = FnGh(self_review_gh(
            "abcdef123456",
            "https://github.com/o/r/pull/1",
        ));
        let got = run(
            &t.env,
            &gh,
            &input("Bash", json!({"command": "gh pr merge 1 -R o/r --squash"})),
        );
        assert!(got.unwrap().contains("時間制限"));
    }

    #[test]
    fn coderabbit_check_is_skipped_without_state_bin() {
        let mut t = test_env();
        write_review_note(&t, "r", "1", "abcdef123456");
        t.env.coderabbit_state_bin = "/nonexistent/coderabbit-state".to_string();
        let gh = FnGh(self_review_gh(
            "abcdef123456",
            "https://github.com/o/r/pull/1",
        ));
        assert_eq!(
            run(
                &t.env,
                &gh,
                &input("Bash", json!({"command": "gh pr merge 1 -R o/r --squash"})),
            ),
            None
        );
    }

    #[test]
    fn graphql_merge_is_denied() {
        let t = test_env();
        let gh = FnGh(|_: &[String]| None);
        let got = run(
            &t.env,
            &gh,
            &input(
                "Bash",
                json!({"command": "gh api graphql -f query='mutation { mergePullRequest }'"}),
            ),
        );
        assert!(got.unwrap().contains("graphql"));
    }

    #[test]
    fn rest_merge_put_is_denied() {
        let t = test_env();
        let gh = FnGh(|_: &[String]| None);
        let got = run(
            &t.env,
            &gh,
            &input(
                "Bash",
                json!({"command": "gh api -X PUT repos/o/r/pulls/1/merge"}),
            ),
        );
        assert!(got.unwrap().contains("PUT"));
    }

    #[test]
    fn rest_merge_get_is_allowed() {
        let t = test_env();
        let gh = FnGh(|_: &[String]| None);
        assert_eq!(
            run(
                &t.env,
                &gh,
                &input("Bash", json!({"command": "gh api repos/o/r/pulls/1/merge"}),),
            ),
            None
        );
    }

    #[test]
    fn sentinel_bypasses_create() {
        let t = test_env();
        let gh = FnGh(|_: &[String]| None);
        assert_eq!(
            run(
                &t.env,
                &gh,
                &input(
                    "Bash",
                    json!({"command": "REVIEW_REQUEST_OK=1 gh pr create --title x"}),
                ),
            ),
            None
        );
    }

    #[test]
    fn sentinel_does_not_bypass_merge() {
        let t = test_env();
        let gh = FnGh(|args: &[String]| {
            if args.first().map(String::as_str) == Some("pr") {
                Some(
                    json!({
                        "url": "https://github.com/o/r/pull/1",
                        "author": {"login": "me"},
                        "headRefOid": "abcdef123456"
                    })
                    .to_string(),
                )
            } else {
                Some("me\n".to_string())
            }
        });
        let got = run(
            &t.env,
            &gh,
            &input(
                "Bash",
                json!({"command": "REVIEW_REQUEST_OK=1 gh pr merge 1 -R o/r --squash"}),
            ),
        );
        assert!(got.unwrap().contains("単独のコマンド"));
    }

    #[test]
    fn mcp_create_requires_true_draft() {
        let t = test_env();
        let gh = FnGh(|_: &[String]| None);
        let tool = "mcp__plugin_github_github__create_pull_request";
        assert!(run(&t.env, &gh, &input(tool, json!({"draft": false}))).is_some());
        assert!(run(&t.env, &gh, &input(tool, json!({}))).is_some());
        assert_eq!(run(&t.env, &gh, &input(tool, json!({"draft": true}))), None);
    }

    #[test]
    fn edit_add_reviewer_with_unmet_conditions_is_denied() {
        let t = test_env();
        let gh = FnGh(|args: &[String]| {
            if args.first().map(String::as_str) == Some("pr") {
                Some(
                    json!({
                        "headRefName": "feature/x",
                        "headRefOid": "abcdef123456",
                        "statusCheckRollup": [],
                        "reviews": []
                    })
                    .to_string(),
                )
            } else {
                None
            }
        });
        let got = run(
            &t.env,
            &gh,
            &input(
                "Bash",
                json!({"command": "gh pr edit 7 -R o/r --add-reviewer alice"}),
            ),
        );
        let got = got.unwrap();
        assert!(got.contains("PR #7"));
        assert!(got.contains("レビュー: Copilot"));
        assert!(got.contains("  - "));
    }

    #[test]
    fn edit_add_copilot_only_is_allowed() {
        let t = test_env();
        let gh = FnGh(|_: &[String]| None);
        assert_eq!(
            run(
                &t.env,
                &gh,
                &input(
                    "Bash",
                    json!({"command": "gh pr edit 7 -R o/r --add-reviewer @copilot"}),
                ),
            ),
            None
        );
    }

    #[test]
    fn gh_failure_in_conditions_fails_open() {
        let t = test_env();
        let gh = FnGh(|_: &[String]| None);
        assert_eq!(
            run(
                &t.env,
                &gh,
                &input(
                    "Bash",
                    json!({"command": "gh pr edit 7 -R o/r --add-reviewer alice"}),
                ),
            ),
            None
        );
    }

    #[test]
    fn update_mcp_draft_false_checks_self_review() {
        let t = test_env();
        let gh = FnGh(|args: &[String]| {
            if args.first().map(String::as_str) == Some("pr") {
                Some(
                    json!({
                        "url": "https://github.com/o/r/pull/3",
                        "author": {"login": "me"},
                        "headRefOid": "0123456789ab"
                    })
                    .to_string(),
                )
            } else {
                Some("me\n".to_string())
            }
        });
        let got = run(
            &t.env,
            &gh,
            &input(
                "mcp__plugin_github_github__update_pull_request",
                json!({"draft": false, "owner": "o", "repo": "r", "pullNumber": 3}),
            ),
        );
        assert!(got.unwrap().contains("0123456"));
    }

    #[test]
    fn deny_json_shape_and_unicode() {
        let reason = "日本語の理由 \"quote\" \\ backslash\nnext\tline";
        let s = deny_json(reason);
        assert!(s.starts_with(
            r#"{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"#
        ));
        assert!(s.contains("日本語の理由"));
        assert!(s.contains(r#"\"quote\""#));
        assert!(s.contains(r#"\\ backslash"#));
        assert!(s.contains(r"\nnext\tline"));
        assert!(s.ends_with(r#""}}"#));
        let parsed: Value = serde_json::from_str(&s).unwrap();
        assert_eq!(
            parsed["hookSpecificOutput"]["permissionDecisionReason"],
            reason
        );
    }

    #[test]
    fn large_command_does_not_panic() {
        let t = test_env();
        let gh = FnGh(|_: &[String]| None);
        let cmd = "x".repeat(10 * 1024 * 1024);
        assert_eq!(
            run(&t.env, &gh, &input("Bash", json!({"command": cmd}))),
            None
        );
    }

    #[test]
    fn trim_outer_whitespace_matches_sed() {
        assert_eq!(trim_outer_whitespace("  gh pr merge 1  "), "gh pr merge 1");
        assert_eq!(
            trim_outer_whitespace("  gh pr merge 1  \n"),
            "gh pr merge 1"
        );
        assert_eq!(
            trim_outer_whitespace("\n gh pr merge 1"),
            "\n gh pr merge 1"
        );
    }

    #[test]
    fn pr_number_extraction() {
        assert_eq!(
            pr_number_from_url("gh pr edit https://github.com/o/r/pull/42 --add-reviewer x"),
            Some("42".into())
        );
        assert_eq!(
            pr_number_from_edit("gh pr edit 42 --add-reviewer x"),
            Some("42".into())
        );
        assert_eq!(
            pr_number_from_edit("gh pr edit --repo o/r 42 --add-reviewer x"),
            Some("42".into())
        );
        assert_eq!(pr_number_from_edit("gh pr edit --add-reviewer x"), None);
    }

    #[test]
    fn copilot_review_detection() {
        let reviews = json!([
            {"author": {"login": "Copilot"}},
            {"author": {"login": "alice"}}
        ]);
        assert_eq!(count_copilot_reviews(Some(&reviews)), 1);
        assert_eq!(count_copilot_reviews(None), 0);
    }

    type LogEvent = (String, String, String);
    type LogEvents = Vec<LogEvent>;

    struct RecordingLog(Mutex<LogEvents>);

    impl EventLog for RecordingLog {
        fn log(&self, decision: &str, reason: &str, session: &str) {
            self.0.lock().unwrap().push((
                decision.to_string(),
                reason.to_string(),
                session.to_string(),
            ));
        }
    }

    fn run_logged(env: &Env, gh: &dyn GhRunner, raw: &str) -> LogEvents {
        let log = RecordingLog(Mutex::new(Vec::new()));
        let _ = Gate { env, gh, log: &log }.handle(raw);
        log.0.into_inner().unwrap()
    }

    fn events(decision: &str, reason: &str) -> LogEvents {
        vec![(
            decision.to_string(),
            reason.to_string(),
            "session-1".to_string(),
        )]
    }

    #[test]
    fn log_tokens_match_shell_positions() {
        let t = test_env();
        let gh = FnGh(|_: &[String]| None);
        let cases: Vec<(String, LogEvents)> = vec![
            (
                input("Bash", json!({"command": "gh pr create --title x"})),
                events("deny", "no_draft"),
            ),
            (
                input("Bash", json!({"command": "gh pr create --draft"})),
                events("allow", "ok"),
            ),
            (
                input(
                    "Bash",
                    json!({"command": "gh pr create --draft --reviewer alice"}),
                ),
                events("deny", "reviewer_at_create"),
            ),
            (
                input(
                    "Bash",
                    json!({"command": "REVIEW_REQUEST_OK=1 gh pr create --title x"}),
                ),
                events("bypass", "skip_sentinel"),
            ),
            (
                input("Bash", json!({"command": "cd /x && gh pr merge 1"})),
                events("deny", "self_review_noncanonical"),
            ),
            (
                input(
                    "Bash",
                    json!({"command": "gh api graphql -f query='mergePullRequest'"}),
                ),
                events("deny", "graphql_merge"),
            ),
            (
                input(
                    "Bash",
                    json!({"command": "gh api -X PUT repos/o/r/pulls/1/merge"}),
                ),
                events("deny", "api_merge"),
            ),
            (
                input("mcp__plugin_github_github__create_pull_request", json!({})),
                events("deny", "no_draft_mcp"),
            ),
        ];
        for (raw, want) in cases {
            assert_eq!(run_logged(&t.env, &gh, &raw), want, "{raw}");
        }
    }

    #[test]
    fn log_tokens_for_self_review() {
        let t = test_env();
        let gh = FnGh(|args: &[String]| {
            if args.first().map(String::as_str) == Some("pr") {
                Some(
                    json!({
                        "url": "https://github.com/o/r/pull/1",
                        "author": {"login": "me"},
                        "headRefOid": "abcdef123456"
                    })
                    .to_string(),
                )
            } else {
                Some("me\n".to_string())
            }
        });
        let raw = input("Bash", json!({"command": "gh pr merge 1 -R o/r --squash"}));
        assert_eq!(
            run_logged(&t.env, &gh, &raw),
            events("deny", "self_review_missing")
        );

        std::fs::create_dir_all(t.env.reviews_root.join("r/reviews")).unwrap();
        std::fs::write(
            t.env.reviews_root.join("r/reviews/pr-1.md"),
            "head_sha: abcdef123456\n",
        )
        .unwrap();
        assert_eq!(
            run_logged(&t.env, &gh, &raw),
            events("allow", "self_review_ok")
        );
    }
}
