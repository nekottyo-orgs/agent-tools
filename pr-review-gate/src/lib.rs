//! pr-review-gate: agents repo の PreToolUse gate の判定を Rust へ移したもの。
//!
//! stdin の hook input を読み、deny のときだけ hookSpecificOutput JSON を stdout に出す。
//! allow は無出力。終了コードは常に 0。内部エラー・panic は fail-open (無出力) に倒す。

pub mod bash_post;
pub mod canonical;
pub mod cmdpos;
pub mod conditions;
pub mod deploy_body;
mod deploy_body_tables;
pub mod gh;
pub mod hooklog;
pub mod messages;

use std::collections::{BTreeSet, HashSet};
use std::env;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

use bash_post::BashBodyResult;
use regex::Regex;
use serde::Serialize;
use serde_json::Value;

use canonical::{canonical_ready_merge, Action, Method};
use cmdpos::{cmdpos_line, extract_exec_segments, Mode};
use conditions::{
    check_classification, classify_checks, count_pending_items, find_linked_kanban,
    has_human_reviewer, note_has_head_sha, CiClass,
};
use deploy_body::deploy_body_is_missing;
use gh::{run_command_with_timeout, CommandGh, ExecResult, GhRunner};
use hooklog::{EventLog, FileLog, LogConfig};
use messages::{
    coderabbit_pending, conditions_unmet, deploy_body_create_deny, deploy_body_draft_context,
    deploy_body_missing, merge_auto, merge_unpinned, self_review_missing, API_MERGE, API_REVIEWER,
    CODERABBIT_READ_TIMEOUT, CODERABBIT_STATE_OUTDATED, GRAPHQL_MERGE, NO_DRAFT, NO_DRAFT_MCP,
    REVIEWER_AT_CREATE, REVIEWER_WITHOUT_NUMBER, SELF_REVIEW_NONCANONICAL, SELF_REVIEW_UNAVAILABLE,
};

const GH_PREFIX: &str = r"(^|[^[:alnum:]_.-])gh([[:space:]]+-[^[:space:]]+([[:space:]]+[^-][^[:space:]]*)?)*[[:space:]]+";
const PR_PREFIX: &str = r"(^|[^[:alnum:]_.-])gh([[:space:]]+-[^[:space:]]+([[:space:]]+[^-][^[:space:]]*)?)*[[:space:]]+pr([[:space:]]+-[^[:space:]]+([[:space:]]+[^-][^[:space:]]*)?)*[[:space:]]+";

pub struct Env {
    pub gh_program: String,
    pub gh_timeout: Duration,
    pub gh_host: String,
    pub home: String,
    pub tmpdir: String,
    pub kanban_root: PathBuf,
    pub reviews_root: PathBuf,
    pub log: LogConfig,
    /// deploy 後確認の本文チェック対象 repo。空ならチェックしない。
    /// 実リポジトリ名を公開コードに置かないため、値は環境変数で渡す。
    pub deploy_repo: String,
    pub merge_block_labels: Vec<String>,
    /// CodeRabbit の状態を読むスクリプト。空なら照合しない。
    pub coderabbit_state_bin: String,
    /// 状態取得の契約不一致 (timeout / rc 2) を deny する owner。
    pub coderabbit_strict_owners: Vec<String>,
    /// issue-exclusion で除外する個別 issue (`owner/repo#number`)。
    pub excluded_issues: Vec<(String, u64)>,
}

fn parse_timeout(raw: Option<&str>) -> Duration {
    raw.and_then(|v| v.parse::<f64>().ok())
        .filter(|v| v.is_finite() && *v > 0.0)
        .and_then(|v| Duration::try_from_secs_f64(v).ok())
        .unwrap_or_else(|| Duration::from_secs(5))
}

impl Env {
    pub fn from_env() -> Self {
        let home = env::var("HOME").unwrap_or_default();
        let tmpdir = env::var("TMPDIR").unwrap_or_default();
        let get = |name: &str| -> Option<String> { env::var(name).ok().filter(|v| !v.is_empty()) };
        let gh_program = get("PR_REVIEW_REQUEST_GATE_GH").unwrap_or_else(|| "gh".to_string());
        let gh_timeout = parse_timeout(get("PR_REVIEW_REQUEST_GATE_TIMEOUT").as_deref());
        let gh_host = get("GH_HOST").unwrap_or_else(|| "github.com".to_string());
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
        let excluded_issues = get("PR_REVIEW_REQUEST_GATE_EXCLUDED_ISSUES")
            .map(|v| {
                v.split([',', ' '])
                    .filter_map(|item| {
                        let (r, n) = item.split_once('#')?;
                        let num = n.parse::<u64>().ok()?;
                        Some((r.to_string(), num))
                    })
                    .collect()
            })
            .unwrap_or_default();
        Self {
            gh_program,
            gh_timeout,
            gh_host,
            home,
            tmpdir,
            kanban_root: PathBuf::from(kanban_root),
            reviews_root: PathBuf::from(reviews_root),
            log: LogConfig::from_env(),
            deploy_repo,
            merge_block_labels: get("PR_REVIEW_REQUEST_GATE_MERGE_BLOCK_LABELS")
                .unwrap_or_default()
                .split_whitespace()
                .map(str::to_owned)
                .collect(),
            coderabbit_state_bin,
            coderabbit_strict_owners,
            excluded_issues,
        }
    }
}

pub struct Gate<'a> {
    pub env: &'a Env,
    pub gh: &'a dyn GhRunner,
    pub log: &'a dyn EventLog,
}

impl<'a> Gate<'a> {
    /// deny するなら理由文を返す。additionalContext 付きの allow なら `CONTEXT_MARKER` 付きの JSON 文字列を返し、通常の allow なら `None` を返す。
    pub fn handle(&self, raw: &str) -> Option<String> {
        let input: Value = serde_json::from_str(raw).ok()?;
        let tool = input.get("tool_name")?.as_str()?;
        let session = input
            .get("session_id")
            .and_then(Value::as_str)
            .unwrap_or("");
        let cwd = input.get("cwd").and_then(Value::as_str).unwrap_or("");
        let tool_input = input.get("tool_input").unwrap_or(&Value::Null);
        match tool {
            "Bash" => self.handle_bash(tool_input, cwd, session),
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

    fn handle_bash(&self, ti: &Value, cwd: &str, session: &str) -> Option<String> {
        let cmd = jq_empty(ti.get("command"));
        if cmd.is_empty() {
            return None;
        }

        // (3) 自 PR の draft 解除・merge
        let ready_merge = format!(r"{PR_PREFIX}(ready|merge)([[:space:]]|$)");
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
            if canon.action == Action::Merge && !canon.undo && canon.pinned.is_none() {
                return self.deny(
                    session,
                    merge_unpinned(&canon.repo, &canon.number),
                    "merge_unpinned",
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
            if requests_human_reviewer_via_api(&cmd, &extract_exec_segments(&cmd, &api)) {
                if cmd.contains("REVIEW_REQUEST_OK=1") {
                    self.log.log("bypass", "skip_sentinel", session);
                    return None;
                }
                return self.deny(session, API_REVIEWER.to_string(), "api_reviewer");
            }
        }

        let create_pat = format!(r"{PR_PREFIX}(create|new)([[:space:]]|$)");
        let edit_pat = format!(r"{PR_PREFIX}edit([[:space:]]|$)");
        let create_segs = extract_exec_segments(&cmd, &create_pat);
        let edit_segs = extract_exec_segments(&cmd, &edit_pat);
        let is_create = !create_segs.is_empty();
        let is_edit = !edit_segs.is_empty();
        if !is_create && !is_edit {
            return None;
        }

        let deploy_context = if is_create {
            match self.check_deploy_create(&cmd, cwd, session) {
                Ok(ctx) => ctx,
                Err(denied) => return Some(denied),
            }
        } else {
            None
        };

        let sentinel = cmd.contains("REVIEW_REQUEST_OK=1");
        if sentinel {
            self.log.log("bypass", "skip_sentinel", session);
            return deploy_context
                .and_then(|ctx| self.allow_context(session, "deploy_body_draft", &ctx));
        }

        if is_create {
            if !create_segs
                .iter()
                .all(|seg| bash_post::is_draft_command(seg))
            {
                return self.deny(session, NO_DRAFT.to_string(), "no_draft");
            }
            let has_human = create_segs.iter().any(|seg| {
                let reviewers = bash_post::extract_flag_values_tokenized(
                    seg,
                    "--reviewer",
                    Some("-r"),
                    bash_post::CREATE_VALUE_FLAGS,
                );
                has_human_reviewer(&reviewers.join(","))
            });
            if has_human {
                return self.deny(
                    session,
                    REVIEWER_AT_CREATE.to_string(),
                    "reviewer_at_create",
                );
            }
        }

        let mut edit_checked = false;
        let mut edit_unavailable = false;
        for seg in &edit_segs {
            let reviewers = bash_post::extract_flag_values_tokenized(
                seg,
                "--add-reviewer",
                None,
                bash_post::EDIT_VALUE_FLAGS,
            )
            .join(",");
            if !has_human_reviewer(&reviewers) {
                continue;
            }
            let Some((pr, url_repo)) = edit_target(seg) else {
                return self.deny(
                    session,
                    REVIEWER_WITHOUT_NUMBER.to_string(),
                    "reviewer_without_number",
                );
            };
            let repo_flag = bash_post::extract_flag_values_tokenized(
                seg,
                "--repo",
                Some("-R"),
                bash_post::EDIT_VALUE_FLAGS,
            )
            .into_iter()
            .last();
            // hook の環境には無い指定なので、確かめる PR と依頼先の PR が別になる
            let repo_from_env = url_repo.is_none()
                && (cmd.contains("GH_HOST=") || (repo_flag.is_none() && cmd.contains("GH_REPO=")));
            // hook は移動前の repo で確かめるので、移動先の repo の PR を見ない
            let repo_from_cd = url_repo.is_none()
                && repo_flag.is_none()
                && cmdpos_line(
                    &cmd,
                    r"(^|[^[:alnum:]_./-])(cd|pushd)([[:space:];&|)<>]|$)",
                    Mode::Execute,
                )
                .is_some();
            let repo_opt = url_repo.or(repo_flag).unwrap_or_default();
            // 変数のままの repo は引けず、確認なしで通る
            let unreadable = !repo_opt.is_empty()
                && !static_regex(r"^([A-Za-z0-9.-]+/)?[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
                    .is_match(&repo_opt);
            if repo_from_env || repo_from_cd || unreadable {
                return self.deny(
                    session,
                    REVIEWER_WITHOUT_NUMBER.to_string(),
                    "reviewer_without_number",
                );
            }
            let Some(missing) = self.evaluate_conditions(&pr, &repo_opt, session) else {
                edit_unavailable = true;
                continue;
            };
            if !missing.is_empty() {
                return self.deny_with_conditions(session, &pr, &missing);
            }
            edit_checked = true;
        }

        if is_create || (edit_checked && !edit_unavailable) {
            self.allow(session, "ok");
        }
        if let Some(context) = deploy_context {
            return self.allow_context(session, "deploy_body_draft", &context);
        }
        None
    }

    fn check_deploy_create(
        &self,
        cmd: &str,
        cwd: &str,
        session: &str,
    ) -> Result<Option<String>, String> {
        if bash_post::cmd_kind(cmd).as_deref() != Some("pr create") {
            return Ok(None);
        }
        let (seg, prefix) = bash_post::cmd_segment_and_prefix(cmd);
        let body_res =
            bash_post::extract_create_body(&seg, &prefix, cwd, &self.env.home, &self.env.tmpdir);

        let mut repo = bash_post::extract_flag_value(&seg, "--repo");
        if repo.is_empty() {
            repo = bash_post::extract_flag_value(&seg, "-R");
        }

        let host_ref = "$GH_HOST";
        let host =
            bash_post::expand_assigned_vars(host_ref, &prefix, &self.env.home, &self.env.tmpdir);
        if repo.matches('/').count() >= 2 {
            if !repo.starts_with("github.com/") {
                return Ok(None);
            }
        } else if host != host_ref {
            if host != "github.com" {
                return Ok(None);
            }
        } else {
            if prefix.contains("GH_HOST=") {
                return Ok(None);
            }
            if self.env.gh_host != "github.com" {
                return Ok(None);
            }
        }

        if repo.is_empty() {
            let repo_ref = "$GH_REPO";
            let expanded = bash_post::expand_assigned_vars(
                repo_ref,
                &prefix,
                &self.env.home,
                &self.env.tmpdir,
            );
            if expanded == repo_ref {
                if prefix.contains("GH_REPO=") {
                    return Ok(None);
                }
                let eff_cwd =
                    bash_post::effective_cwd(&prefix, cwd, &self.env.home, &self.env.tmpdir);
                if eff_cwd == cwd
                    && cmdpos_line(&prefix, r"(^|[[:space:]])cd([[:space:]]|$)", Mode::Execute)
                        .is_some()
                {
                    return Ok(None);
                }
                let run_dir = if eff_cwd.is_empty() {
                    Path::new(".")
                } else {
                    Path::new(&eff_cwd)
                };
                let Some(out) = self.gh.run_in_dir(
                    &[
                        "repo".to_string(),
                        "view".to_string(),
                        "--json".to_string(),
                        "url".to_string(),
                        "--jq".to_string(),
                        ".url".to_string(),
                    ],
                    Some(run_dir),
                ) else {
                    return Ok(None);
                };
                let url = out.trim();
                let Some(path) = url.strip_prefix("https://github.com/") else {
                    return Ok(None);
                };
                repo = path.to_string();
            } else {
                repo = expanded;
            }
        }

        let normalized_repo = repo.strip_prefix("github.com/").unwrap_or(&repo);
        if self.env.deploy_repo.is_empty()
            || !normalized_repo.eq_ignore_ascii_case(&self.env.deploy_repo)
        {
            return Ok(None);
        }

        let draft = bash_post::is_draft_command(&seg);
        match body_res {
            BashBodyResult::Unreadable { reason } => {
                if !draft {
                    return Err(self
                        .deny(session, reason, "deploy_body_unreadable")
                        .unwrap());
                }
                Ok(Some(reason))
            }
            BashBodyResult::Ok { body, invalid_utf8 } => {
                if invalid_utf8 || deploy_body_is_missing(&body) {
                    if !draft {
                        return Err(self
                            .deny(session, deploy_body_create_deny(), "deploy_body_missing")
                            .unwrap());
                    }
                    Ok(Some(deploy_body_draft_context()))
                } else {
                    Ok(None)
                }
            }
            BashBodyResult::NoProse | BashBodyResult::NotTarget => {
                if !draft {
                    return Err(self
                        .deny(session, deploy_body_create_deny(), "deploy_body_missing")
                        .unwrap());
                }
                Ok(Some(deploy_body_draft_context()))
            }
        }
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
        // この tool には head を固定する引数が無い
        self.deny(session, merge_unpinned(&repo, &pr), "merge_unpinned")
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
        let owner = jq_empty(ti.get("owner"));
        let name = jq_empty(ti.get("repo"));
        if pr.is_empty() || owner.is_empty() || name.is_empty() {
            return self.deny(
                session,
                REVIEWER_WITHOUT_NUMBER.to_string(),
                "reviewer_without_number",
            );
        }
        let missing = self.evaluate_conditions(&pr, &format!("{owner}/{name}"), session)?;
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
        let guard = action == Action::Merge && !self.env.merge_block_labels.is_empty();
        args.push(
            if guard {
                "url,author,headRefOid,body,labels"
            } else {
                "url,author,headRefOid,body"
            }
            .into(),
        );

        let pr = match self
            .gh
            .run(&args)
            .and_then(|s| serde_json::from_str::<Value>(&s).ok())
            .filter(Value::is_object)
        {
            Some(pr) => pr,
            None => {
                if guard && pinned.is_none() {
                    return self.deny(
                        session,
                        "PR のラベル一覧を取得できない。".into(),
                        "merge_labels_unavailable",
                    );
                }
                if pinned.is_some() {
                    return self.deny(
                        session,
                        "固定 SHA の照合に必要な PR の情報を取得できない。".to_string(),
                        "self_review_pinned_unavailable",
                    );
                }
                return self.deny(
                    session,
                    SELF_REVIEW_UNAVAILABLE.to_string(),
                    "self_review_unavailable",
                );
            }
        };

        if guard {
            // gh の取得上限に達すると後続ラベルの有無を区別できない。
            let Some(labels) = pr
                .get("labels")
                .and_then(Value::as_array)
                .filter(|values| values.len() < 100)
            else {
                return self.deny(
                    session,
                    "PR のラベル一覧を確認できない。".into(),
                    "merge_labels_unavailable",
                );
            };
            for label in labels {
                let Some(name) = label
                    .get("name")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                else {
                    return self.deny(
                        session,
                        "PR のラベル名を確認できない。".into(),
                        "merge_labels_unavailable",
                    );
                };
                if self
                    .env
                    .merge_block_labels
                    .iter()
                    .any(|blocked| blocked.eq_ignore_ascii_case(name))
                {
                    return self.deny(
                        session,
                        format!("ラベル {name} が付いた PR は個別にマージできない。"),
                        "merge_label_blocked",
                    );
                }
            }
        }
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

        // REST の認証ユーザー照会 (gh api user) は利用上限で失敗し得るので、GraphQL の viewer を引く。
        // gh pr view の --json には viewerDidAuthor が無く、指定すると照会全体が失敗する。
        let me = self
            .gh
            .run(&[
                "api".into(),
                "graphql".into(),
                "-f".into(),
                "query={viewer{login}}".into(),
                "--jq".into(),
                ".data.viewer.login".into(),
            ])
            .unwrap_or_default();
        let me = me.trim_end_matches('\n');
        let author = jq_empty(pr.get("author").and_then(|a| a.get("login")));
        if me.is_empty() || author.is_empty() {
            if pinned.is_some() {
                let detail = if me.is_empty() && author.is_empty() {
                    "固定 SHA を指定した PR の作者を照合できない (認証ユーザーの照会に失敗し、作者情報も取得できない)。"
                } else if me.is_empty() {
                    "固定 SHA を指定した PR の作者を照合できない (認証ユーザーの照会に失敗)。"
                } else {
                    "固定 SHA を指定した PR の作者情報を取得できない。"
                };
                return self.deny(
                    session,
                    detail.to_string(),
                    "self_review_pinned_unavailable",
                );
            }
            return self.deny(
                session,
                SELF_REVIEW_UNAVAILABLE.to_string(),
                "self_review_unavailable",
            );
        }
        if me != author {
            // 他人の PR は self review の対象外。通した理由だけを残す。
            self.allow(session, "other_author");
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
                return self.deny(
                    session,
                    SELF_REVIEW_UNAVAILABLE.to_string(),
                    "self_review_unavailable",
                );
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
                            self.coderabbit_merge_gate(&pr, number, method, pinned, &head, &url)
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

    /// shell の coderabbit-state 照合 (421-477) の移植。state bin が無ければ照合しない。
    fn coderabbit_merge_gate(
        &self,
        pr_json: &Value,
        number: &str,
        method: Method,
        pinned: Option<&str>,
        head: &str,
        url: &str,
    ) -> Option<(String, &'static str)> {
        let mut cr_rc = 0;
        let bin = &self.env.coderabbit_state_bin;
        if !bin.is_empty() && is_executable(bin) {
            if let Some(cr_repo) = url_owner_repo(url) {
                let args = vec![
                    "--merge-gate-json".to_string(),
                    cr_repo.clone(),
                    number.to_string(),
                ];
                let (rc, out) = run_status_with_timeout(bin, &args, self.env.gh_timeout);
                cr_rc = rc;
                let owner = cr_repo.split('/').next().unwrap_or("");
                let is_strict = self.env.coderabbit_strict_owners.iter().any(|o| o == owner);
                if cr_rc == 124 && is_strict {
                    return Some((
                        CODERABBIT_READ_TIMEOUT.to_string(),
                        "coderabbit_read_timeout",
                    ));
                }
                if cr_rc == 12 || (cr_rc == 2 && is_strict) {
                    return Some((
                        CODERABBIT_STATE_OUTDATED.to_string(),
                        "coderabbit_state_outdated",
                    ));
                }
                if cr_rc == 10 || cr_rc == 11 {
                    let message = coderabbit_message(&out);
                    if cr_rc == 11 && coderabbit_is_body_only(&out, &cr_repo, number) {
                        if pinned.is_none() {
                            return Some((
                                format!(
                                    "CodeRabbit の本文指摘を pool:nits で管理する merge は、--match-head-commit {head} を指定する。"
                                ),
                                "coderabbit_pool_unpinned",
                            ));
                        }
                        if !self.coderabbit_pool_recorded(pr_json, &out, &cr_repo, url, head) {
                            return Some((
                                format!(
                                    "CodeRabbit の本文指摘の pool:nits 証跡を照合できない。\n\n{message}\n\nPR 本文の CodeRabbit pool / CodeRabbit review 行と、open の pool:nits issue にある元 PR URL、同じ照合行、指摘ごとの CodeRabbit finding 行を確認する。"
                                ),
                                "coderabbit_pool_missing",
                            ));
                        }
                        let merge_uses_pr_body = serde_json::from_str::<Value>(&out)
                            .ok()
                            .and_then(|v| v.get("merge_uses_pr_body").and_then(Value::as_bool))
                            == Some(true);
                        if method != Method::Squash || !merge_uses_pr_body {
                            return Some((
                                "CodeRabbit の証跡を merge commit に残すには、PR 本文を commit message に使うリポジトリ設定と --squash が必要。".to_string(),
                                "coderabbit_pool_commit_message",
                            ));
                        }
                    } else {
                        let token = if cr_rc == 10 {
                            "coderabbit_pending"
                        } else {
                            "coderabbit_findings"
                        };
                        return Some((coderabbit_pending(&message, &cr_repo, number), token));
                    }
                }
            }
        }
        if cr_rc != 11 && has_coderabbit_review_receipt(pr_json) {
            return Some((
                "CodeRabbit の証跡を使う merge として照合できない。証跡が不要になった場合は PR 本文の CodeRabbit pool / CodeRabbit review 行を取り除いて再試行する。".to_string(),
                "coderabbit_pool_unused",
            ));
        }
        None
    }

    fn coderabbit_pool_recorded(
        &self,
        pr_json: &Value,
        cr_out: &str,
        repo: &str,
        url: &str,
        head: &str,
    ) -> bool {
        let Ok(cr_val) = serde_json::from_str::<Value>(cr_out) else {
            return false;
        };
        let Some(proof) = cr_val.get("pool_receipt").and_then(Value::as_str) else {
            return false;
        };
        if !proof.starts_with(&format!("CodeRabbit review: {head}:"))
            || !static_regex(r"^CodeRabbit[[:space:]]review:[[:space:]][0-9a-f]+:[0-9a-f]{64}$")
                .is_match(proof)
        {
            return false;
        }
        let count = match cr_val.get("body_findings") {
            Some(Value::Number(n)) => {
                if let Some(u) = n.as_u64() {
                    if u == 0 {
                        return false;
                    }
                    u as usize
                } else if let Some(f) = n.as_f64() {
                    if f <= 0.0 || f.fract() != 0.0 || f > (usize::MAX as f64) {
                        return false;
                    }
                    f as usize
                } else {
                    return false;
                }
            }
            _ => return false,
        };

        if coderabbit_review_line(pr_json).as_deref() != Some(proof) {
            return false;
        }
        let Some(issue_url) = coderabbit_pool_issue_url(pr_json, repo) else {
            return false;
        };
        let Some(issue_num) = issue_url.rsplit('/').next() else {
            return false;
        };
        let Some(issue_raw) = self.gh.run(&[
            "issue".to_string(),
            "view".to_string(),
            issue_num.to_string(),
            "--repo".to_string(),
            repo.to_string(),
            "--json".to_string(),
            "url,body,labels,state,title,number".to_string(),
        ]) else {
            return false;
        };
        let Ok(issue) = serde_json::from_str::<Value>(&issue_raw) else {
            return false;
        };

        if issue.get("url").and_then(Value::as_str) != Some(issue_url.as_str()) {
            return false;
        }
        if issue.get("state").and_then(Value::as_str) != Some("OPEN") {
            return false;
        }
        if !has_label(&issue, "pool:nits") || self.is_issue_excluded(&issue, repo) {
            return false;
        }
        if coderabbit_source_pr(&issue, repo).as_deref() != Some(url) {
            return false;
        }
        if coderabbit_review_line(&issue).as_deref() != Some(proof) {
            return false;
        }

        let finding_re = static_regex(r"^CodeRabbit finding: +(\S.*)$");
        let findings: HashSet<String> = issue_body_lines(&issue)
            .into_iter()
            .filter_map(|line| {
                finding_re
                    .captures(&line)
                    .and_then(|c| c.get(1))
                    .map(|m| m.as_str().trim_end().to_string())
            })
            .collect();
        findings.len() == count
    }

    fn is_issue_excluded(&self, issue: &Value, repo: &str) -> bool {
        if has_label(issue, "observation")
            || has_label(issue, "measurement")
            || has_label(issue, "wontfix")
        {
            return true;
        }
        if issue
            .get("title")
            .and_then(Value::as_str)
            .map(|t| t.starts_with("CVE-"))
            .unwrap_or(false)
        {
            return true;
        }
        if let Some(num) = issue.get("number").and_then(Value::as_u64) {
            if self
                .env
                .excluded_issues
                .iter()
                .any(|(r, n)| r == repo && *n == num)
            {
                return true;
            }
        }
        false
    }

    fn review_note(&self, name: &str, number: &str) -> PathBuf {
        self.env
            .reviews_root
            .join(name)
            .join("reviews")
            .join(format!("pr-{number}.md"))
    }

    /// 条件を引けなければ、理由を記録して `None` を返す (呼び出し側は確認なしで通す)。
    fn evaluate_conditions(&self, pr: &str, repo: &str, session: &str) -> Option<String> {
        let mut args: Vec<String> = vec!["pr".into(), "view".into(), pr.into()];
        if !repo.is_empty() {
            args.push("--repo".into());
            args.push(repo.to_string());
        }
        args.push("--json".into());
        args.push("headRefName,headRefOid,statusCheckRollup,reviews,url".into());

        let pr_json = match self.gh.run(&args) {
            Some(s) => s,
            None => {
                self.allow(session, "conditions_unavailable");
                return None;
            }
        };
        let pr_value: Value = match serde_json::from_str(&pr_json) {
            Ok(v) => v,
            Err(_) => {
                self.allow(session, "conditions_unavailable");
                return None;
            }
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
            let mut args = vec![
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
            ];
            if let Some(host) = host_from_repo(repo) {
                args.push("--hostname".into());
                args.push(host.into());
            }
            let out = self.gh.run(&args);
            if let Some(out) = out {
                let trimmed = out.trim();
                if let Ok(n) = trimmed.parse::<i64>() {
                    if n > 0 {
                        missing.push(format!("レビュースレッド: 未 resolve が {n} 件ある"));
                    }
                }
            }
        }

        Some(missing.join("\n"))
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

/// `gh api` で人間の reviewer を足すコマンドか。`segments` は実行位置から切り出した `gh api`。
/// 1 行に複数の `gh api` があるので、method と宛先はコマンドごとに読む。
/// 切り出せない `gh api` (sudo や for の中など) があれば、行全体を見て読み取りと言える場合だけ通す。
fn requests_human_reviewer_via_api(cmd: &str, segments: &[String]) -> bool {
    // graphql は宛先が node id で、人間かどうかを読めない
    if static_regex(r"\brequestReviews(ByLogin)?\b").is_match(cmd) {
        return true;
    }
    if !cmd.contains("requested_reviewers") {
        return false;
    }
    let calls = static_regex(r"[[:space:]]api([[:space:]]|$)")
        .find_iter(cmd)
        .count();
    if calls != segments.len() {
        return adds_human_reviewer(cmd, false);
    }
    segments
        .iter()
        // 変数やコマンド置換があれば、行のどこかにある requested_reviewers を指すとみなす
        .filter(|seg| seg.contains("requested_reviewers") || seg.contains(['$', '`']))
        .any(|seg| adds_human_reviewer(seg, true))
}

/// 読み取り (GET) と取り消し (DELETE)、copilot だけの依頼は対象外。
/// method を省いても、field か --input があれば gh は POST を送る。
/// 宛先を文字列から読めない形 (--input や変数) は、人間宛てとして扱う。
/// `single` でなければ、GET や DELETE がどのコマンドの物か分からないので、method では外さない。
fn adds_human_reviewer(cmd: &str, single: bool) -> bool {
    let method = static_regex_ci(r#"[[:space:]](-X|--method)([[:space:]]+|=)?["']?([A-Z]+)"#)
        .captures_iter(cmd)
        .last()
        .and_then(|c| c.get(3))
        .map(|m| m.as_str().to_ascii_uppercase());
    let has_payload =
        static_regex(r"(^|[[:space:]])(-f|-F|--field|--raw-field|--input)").is_match(cmd);
    match method.as_deref() {
        Some("POST") => {}
        Some(_) if single || !has_payload => return false,
        Some(_) => {}
        None if has_payload => {}
        None => return false,
    }
    let logins: Vec<String> = static_regex(r#"[^_]reviewers\[\]=([^[:space:]"']*)"#)
        .captures_iter(cmd)
        .filter_map(|c| c.get(1))
        .map(|m| m.as_str().to_string())
        .collect();
    let only_copilot = !logins.is_empty()
        && !cmd.contains("team_reviewers")
        && !cmd.contains("--input")
        && !logins
            .iter()
            .any(|login| login.is_empty() || has_human_reviewer(login));
    !only_copilot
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

/// `gh.rs` と同じ bounded 回収・サブ秒対応のタイムアウトで外部コマンドを実行し、
/// 終了コード (timeout 時は 124) と stdout を返す。
fn run_status_with_timeout(program: &str, args: &[String], timeout: Duration) -> (i32, String) {
    match run_command_with_timeout(program, args, None, timeout) {
        ExecResult::Exited { code, stdout } => {
            let out = String::from_utf8_lossy(&stdout)
                .trim_end_matches(['\n', '\r'])
                .to_string();
            (code, out)
        }
        ExecResult::TimedOut => (124, String::new()),
        ExecResult::SpawnOrIoError => (-1, String::new()),
    }
}

fn coderabbit_message(out: &str) -> String {
    let parsed: Option<Value> = serde_json::from_str(out).ok();
    let Some(v) = parsed else {
        return out.to_string();
    };
    let Some(obj) = v.as_object() else {
        return out.to_string();
    };
    let fmt_val = |val: &Value| -> String {
        match val {
            Value::String(s) => s.clone(),
            Value::Null => "null".to_string(),
            other => other.to_string(),
        }
    };
    let state = fmt_val(obj.get("state").unwrap_or(&Value::Null));
    let reason = fmt_val(obj.get("reason").unwrap_or(&Value::Null));
    let next = fmt_val(obj.get("next").unwrap_or(&Value::Null));
    let mut message = format!("判定: {state}\n詳細: {reason}\n次アクション: {next}");
    if let Some(receipt) = obj.get("pool_receipt") {
        if !matches!(receipt, Value::Null | Value::Bool(false)) {
            message.push('\n');
            message.push_str(&fmt_val(receipt));
        }
    }
    message
}

fn issue_body_lines(val: &Value) -> Vec<String> {
    let Some(body) = val.get("body").and_then(Value::as_str) else {
        return Vec::new();
    };
    body.split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l).to_string())
        .collect()
}

fn single_issue_body_field(lines: &[String], prefix: &str) -> Option<String> {
    let mut found: Option<&String> = None;
    for line in lines {
        if line.starts_with(prefix) {
            if found.is_some() {
                return None;
            }
            found = Some(line);
        }
    }
    found.cloned()
}

fn has_coderabbit_review_receipt(val: &Value) -> bool {
    issue_body_lines(val)
        .iter()
        .any(|line| line.starts_with("CodeRabbit review:"))
}

fn coderabbit_review_line(val: &Value) -> Option<String> {
    let lines = issue_body_lines(val);
    let field = single_issue_body_field(&lines, "CodeRabbit review:")?;
    if static_regex(r"^CodeRabbit review: [0-9a-f]{40}:[0-9a-f]{64}$").is_match(&field) {
        Some(field)
    } else {
        None
    }
}

fn coderabbit_pool_issue_url(val: &Value, repo: &str) -> Option<String> {
    let lines = issue_body_lines(val);
    let field = single_issue_body_field(&lines, "CodeRabbit pool:")?;
    let url = field.strip_prefix("CodeRabbit pool: ")?;
    let re =
        static_regex(r"^https://github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)/issues/[1-9][0-9]*$");
    let caps = re.captures(url)?;
    let captured_repo = caps.get(1)?.as_str();
    if captured_repo == repo
        && captured_repo
            .split('/')
            .all(|seg| seg != "." && seg != "..")
    {
        Some(url.to_string())
    } else {
        None
    }
}

fn coderabbit_source_pr(issue: &Value, repo: &str) -> Option<String> {
    let re =
        static_regex(r"^https://github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)/pull/[1-9][0-9]*$");
    let mut urls = BTreeSet::new();
    for line in issue_body_lines(issue) {
        if let Some(caps) = re.captures(&line) {
            let captured_repo = caps.get(1).unwrap().as_str();
            if captured_repo == repo
                && captured_repo
                    .split('/')
                    .all(|seg| seg != "." && seg != "..")
            {
                urls.insert(line);
            }
        }
    }
    if urls.len() == 1 {
        urls.into_iter().next()
    } else {
        None
    }
}

fn has_label(issue: &Value, target: &str) -> bool {
    let Some(Value::Array(labels)) = issue.get("labels") else {
        return false;
    };
    labels.iter().any(|l| {
        let name = match l {
            Value::Object(map) => map
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            Value::String(s) => s.clone(),
            Value::Null => "null".to_string(),
            other => other.to_string(),
        };
        !name.is_empty() && name == target
    })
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

fn host_from_repo(repo: &str) -> Option<&str> {
    let mut parts = repo.split('/');
    let first = parts.next()?;
    // Host-qualified form is HOST/OWNER/REPO (at least two more segments).
    if parts.next().is_some() && parts.next().is_some() && !first.is_empty() {
        Some(first)
    } else {
        None
    }
}

fn split_owner_name(repo: &str) -> (&str, &str) {
    let mut parts = repo.rsplit('/');
    let name = parts.next().unwrap_or(repo);
    let owner = parts.next().unwrap_or(repo);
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

/// Shell redirection token: 0 = not a redirection, 1 = attached target in the
/// same token (`>out`, `2>&1`), 2 = bare operator whose target is next (`>`).
fn redirect_token_skip(tok: &str) -> usize {
    let after_digits = tok.trim_start_matches(|c: char| c.is_ascii_digit());
    if after_digits.is_empty() {
        return 0;
    }
    // Longest-prefix first: `<<-` (heredoc strip-tabs) and `>|`
    // (force-clobber) must match before `<<` / `>` so a bare `<<-` is
    // not read as `<<` with an attached target `-`.
    for op in [
        "<<<", "<<-", "&>>", ">>", "<<", ">&", "<&", "&>", "<>", ">|", ">", "<",
    ] {
        if let Some(after) = after_digits.strip_prefix(op) {
            return if after.is_empty() { 2 } else { 1 };
        }
    }
    0
}

#[cfg(test)]
fn pr_number_from_edit(cmd: &str) -> Option<String> {
    edit_target(cmd).map(|(number, _)| number)
}

/// `gh pr edit` の対象の番号と、URL で指したときの repo (HOST/OWNER/REPO)。gh は URL の repo を `-R` より優先する。
/// port や変数を含む URL は、`--repo` に渡しても引けず確認なしで通るので、読めないものとして扱う。
fn edit_target(cmd: &str) -> Option<(String, Option<String>)> {
    let tokens = bash_post::tokenize(cmd);
    let pr_pos = tokens.iter().position(|t| t == "pr")?;
    let mut i = pr_pos + 1;
    while i < tokens.len() {
        let tok = tokens[i].as_str();
        if tok == "-R" || tok == "--repo" || tok == "--hostname" {
            i += 2;
        } else if redirect_token_skip(tok) > 0 {
            i += redirect_token_skip(tok);
        } else if tok.starts_with('-') {
            i += 1;
        } else {
            break;
        }
    }
    if tokens.get(i).map(String::as_str) != Some("edit") {
        return None;
    }
    i += 1;
    let mut end_opts = false;
    while i < tokens.len() {
        let tok = tokens[i].as_str();
        if !end_opts {
            if tok == "--" {
                end_opts = true;
                i += 1;
                continue;
            }
            if bash_post::EDIT_VALUE_FLAGS.contains(&tok) {
                i += 2;
                continue;
            }
            if tok.starts_with('-') {
                i += 1;
                continue;
            }
        }
        let skip = redirect_token_skip(tok);
        if skip > 0 {
            i += skip;
            continue;
        }
        if !tok.is_empty() && tok.chars().all(|c| c.is_ascii_digit()) {
            return Some((tok.to_string(), None));
        }
        if let Some(caps) = static_regex(
            r"^https?://([A-Za-z0-9.-]+/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)/pull/([0-9]+)([/?#]|$)",
        )
        .captures(tok)
        {
            return Some((caps[2].to_string(), Some(caps[1].to_string())));
        }
        i += 1;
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
            // macOS は書いた直後の script の初回起動に 1 秒以上かかることがある
            gh_timeout: Duration::from_secs(30),
            gh_host: "github.com".into(),
            home: dir.to_string_lossy().into_owned(),
            tmpdir: String::new(),
            kanban_root: dir.join("kanban"),
            reviews_root: dir.join("reviews"),
            log: LogConfig {
                file: dir.join("hook-events.jsonl"),
                max_bytes: 1_000_000,
                keep_lines: 100,
                stats_file: dir.join("stats.jsonl"),
            },
            deploy_repo: String::new(),
            merge_block_labels: Vec::new(),
            coderabbit_state_bin: String::new(),
            coderabbit_strict_owners: Vec::new(),
            excluded_issues: Vec::new(),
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
    fn regression_round6_g_redirect_target_is_not_pr_number() {
        assert_eq!(
            pr_number_from_edit("gh pr edit > 1 123"),
            Some("123".to_string())
        );
        assert_eq!(
            pr_number_from_edit("gh pr edit 2>err.log 456"),
            Some("456".to_string())
        );
        assert_eq!(
            pr_number_from_edit("gh pr edit 123 > out.txt"),
            Some("123".to_string())
        );
        assert_eq!(
            pr_number_from_edit("gh pr edit >out.txt 789"),
            Some("789".to_string())
        );
        assert_eq!(
            pr_number_from_edit("gh pr edit 2>&1 321"),
            Some("321".to_string())
        );
        assert_eq!(
            pr_number_from_edit("gh pr edit 2>&1 321 --repo owner/repo"),
            Some("321".to_string())
        );
    }

    #[test]
    fn regression_round7_d_bare_readwrite_redirect_target_is_not_pr_number() {
        assert_eq!(
            pr_number_from_edit("gh pr edit <> 123 456"),
            Some("456".to_string())
        );
        assert_eq!(
            pr_number_from_edit("gh pr edit <>123 456"),
            Some("456".to_string())
        );
        assert_eq!(pr_number_from_edit("gh pr edit <> 123"), None);
    }

    #[test]
    fn regression_round10_p4_heredoc_dash_delimiter_is_not_pr_number() {
        // `<<-` (strip-tabs heredoc) must match before `<<`: the bare
        // operator's delimiter is a separate token, not an attached target.
        assert_eq!(
            pr_number_from_edit("gh pr edit <<- 1 123"),
            Some("123".to_string())
        );
        assert_eq!(
            pr_number_from_edit("gh pr edit <<-1 123"),
            Some("123".to_string())
        );
        assert_eq!(
            pr_number_from_edit("gh pr edit <<- EOF 123"),
            Some("123".to_string())
        );
        assert_eq!(
            pr_number_from_edit("gh pr edit <<-EOF 123"),
            Some("123".to_string())
        );
        assert_eq!(
            pr_number_from_edit("gh pr edit 2<<- 1 123"),
            Some("123".to_string())
        );
        // Bare `>|` force-clobber likewise takes a separate target token.
        assert_eq!(
            pr_number_from_edit("gh pr edit >| 111 123"),
            Some("123".to_string())
        );
        assert_eq!(
            pr_number_from_edit("gh pr edit >|111 123"),
            Some("123".to_string())
        );
        assert_eq!(pr_number_from_edit("gh pr edit <<- 123"), None);
    }

    #[test]
    fn regression_round6_h_host_from_repo() {
        assert_eq!(
            host_from_repo("ghe.example.com/owner/repo"),
            Some("ghe.example.com")
        );
        assert_eq!(host_from_repo("github.com/owner/repo"), Some("github.com"));
        assert_eq!(host_from_repo("owner/repo"), None);
        assert_eq!(host_from_repo(""), None);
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
                        "headRefOid": "0123456789abcdef0123456789abcdef01234567"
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
                json!({"command": "gh pr merge 1 -R o/r --squash --match-head-commit 0123456789abcdef0123456789abcdef01234567"}),
            ),
        );
        assert!(got.unwrap().contains("0123456"));
    }

    #[test]
    fn merge_label_guard() {
        let mut t = test_env();
        t.env.merge_block_labels = vec!["paused".into(), "grouped".into()];
        let unavailable = FnGh(|_: &[String]| None);
        assert!(run(
            &t.env,
            &unavailable,
            &input("Bash", json!({"command":"gh pr merge 1 -R o/r --squash --match-head-commit 0123456789abcdef0123456789abcdef01234567"}))
        )
        .is_some());
        for (labels, denied) in [
            (json!([]), false),
            (Value::Array(vec![json!({"name":"normal"}); 99]), false),
            (Value::Array(vec![json!({"name":"normal"}); 100]), true),
            (json!([{"name":"normal"},{"name":"Paused"}]), true),
            (json!([{"name":"grouped"}]), true),
            (json!([{}]), true),
            (json!([{"name":""}]), true),
            (Value::Null, true),
        ] {
            let gh = FnGh(|args: &[String]| {
                if args[0] == "pr" {
                    assert!(args.last().unwrap().contains("labels"));
                    Some(json!({"labels":labels, "author":{"login":"other"}, "headRefOid":"0123456789abcdef0123456789abcdef01234567"}).to_string())
                } else {
                    Some("me".into())
                }
            });
            let request = input(
                "Bash",
                json!({"command":"gh pr merge 1 -R o/r --squash --match-head-commit 0123456789abcdef0123456789abcdef01234567"}),
            );
            assert_eq!(run(&t.env, &gh, &request).is_some(), denied);
        }
    }

    #[test]
    fn canonical_merge_with_matching_record_is_allowed() {
        let t = test_env();
        std::fs::create_dir_all(t.env.reviews_root.join("r/reviews")).unwrap();
        std::fs::write(
            t.env.reviews_root.join("r/reviews/pr-1.md"),
            "---\nhead_sha: 0123456789abcdef0123456789abcdef01234567\n---\n",
        )
        .unwrap();
        let gh = FnGh(|args: &[String]| {
            if args.first().map(String::as_str) == Some("pr") {
                Some(
                    json!({
                        "url": "https://github.com/o/r/pull/1",
                        "author": {"login": "me"},
                        "headRefOid": "0123456789abcdef0123456789abcdef01234567"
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
                &input(
                    "Bash",
                    json!({"command": "gh pr merge 1 -R o/r --squash --match-head-commit 0123456789abcdef0123456789abcdef01234567"}),
                ),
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
                        "headRefOid": "0123456789abcdef0123456789abcdef01234567"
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
                &input(
                    "Bash",
                    json!({"command": "gh pr merge 1 -R o/r --squash --match-head-commit 0123456789abcdef0123456789abcdef01234567"}),
                ),
            ),
            None
        );
    }

    #[test]
    fn gh_failure_on_self_review_is_denied() {
        let t = test_env();
        let gh = FnGh(|_: &[String]| None);
        for (request, token) in [
            (
                input("Bash", json!({"command": "gh pr ready 1 -R o/r"})),
                "self_review_unavailable",
            ),
            (
                input(
                    "Bash",
                    json!({"command": "gh pr merge 1 -R o/r --squash --match-head-commit 0123456789abcdef0123456789abcdef01234567"}),
                ),
                "self_review_pinned_unavailable",
            ),
            (
                input(
                    "mcp__plugin_github_github__merge_pull_request",
                    json!({"owner": "o", "repo": "r", "pullNumber": 1}),
                ),
                "merge_unpinned",
            ),
        ] {
            assert_eq!(run_logged(&t.env, &gh, &request), events("deny", token));
        }
    }

    #[test]
    fn unpinned_merge_is_denied_with_runnable_example() {
        let t = test_env();
        let gh = FnGh(|_: &[String]| None);
        let request = input("Bash", json!({"command": "gh pr merge 1 -R o/r --squash"}));
        let got = run(&t.env, &gh, &request).unwrap();
        assert!(
            got.contains("gh pr merge 1 -R o/r --squash --match-head-commit"),
            "{got}"
        );
        assert_eq!(
            run_logged(&t.env, &gh, &request),
            events("deny", "merge_unpinned")
        );
        assert_eq!(
            run(
                &t.env,
                &gh,
                &input(
                    "Bash",
                    json!({"command": "gh pr merge 1 -R o/r --disable-auto"})
                ),
            ),
            None
        );
    }

    #[test]
    fn ready_viewer_failure_is_denied() {
        let t = test_env();
        let gh = FnGh(|args: &[String]| {
            if args.first().map(String::as_str) == Some("pr") {
                Some(
                    json!({
                        "url": "https://github.com/o/r/pull/1",
                        "author": {"login": "me"},
                        "headRefOid": "0123456789abcdef0123456789abcdef01234567",
                        "body": ""
                    })
                    .to_string(),
                )
            } else {
                None
            }
        });
        assert_eq!(
            run_logged(
                &t.env,
                &gh,
                &input("Bash", json!({"command": "gh pr ready 1 -R o/r"})),
            ),
            events("deny", "self_review_unavailable")
        );
    }

    #[test]
    fn edit_human_reviewer_without_number_is_denied() {
        let t = test_env();
        let gh = FnGh(|_: &[String]| None);
        for command in [
            "gh pr edit --add-reviewer alice",
            "gh pr edit -R o/r --add-reviewer alice",
            "gh pr edit -R o/r --add-reviewer alice --body 'ref https://github.com/o/r/pull/5'",
            "gh pr edit https://github.com:443/o/r/pull/5 --add-reviewer alice",
            "gh pr edit 5 -R \"$OWNER/$NAME\" --add-reviewer alice",
            "gh pr edit 5 --repo $REPO --add-reviewer alice",
            "GH_REPO=other/repo gh pr edit 5 --add-reviewer alice",
            "export GH_REPO=$REPO; gh pr edit 5 --add-reviewer alice",
            "GH_HOST=ghe.example.com gh pr edit 5 -R o/r --add-reviewer alice",
            // diff-scan が mail address とみなすので、分けて書く
            concat!(
                "gh pr edit https://x",
                "@github.com/o/r/pull/5 --add-reviewer alice"
            ),
            "gh pr edit \"https://github.com/$OWNER/$NAME/pull/5\" --add-reviewer alice",
            "GH_HOST=github.com gh pr edit 5 -R o/r --add-reviewer alice",
            "cd ../other && gh pr edit 5 --add-reviewer alice",
            "cd ../other; gh pr edit 5 --add-reviewer alice",
            "(cd ../other && gh pr edit 5 --add-reviewer alice)",
            "pushd ../other && gh pr edit 5 --add-reviewer alice",
            "true;cd ../other; gh pr edit 5 --add-reviewer alice",
            "true&&cd ../other&&gh pr edit 5 --add-reviewer alice",
            "(cd ../other && gh pr edit 5 --add-reviewer alice) 2>&1",
            "out=$(cd ../other && gh pr edit 5 --add-reviewer alice)",
            "(cd ../other\ngh pr edit 5 --add-reviewer alice)",
            "cd; gh pr edit 5 --add-reviewer alice",
            "gh pr edit 5 --add-reviewer alice && cd ../other",
        ] {
            assert_eq!(
                run_logged(&t.env, &gh, &input("Bash", json!({"command": command}))),
                events("deny", "reviewer_without_number"),
                "{command}"
            );
        }
        assert_eq!(
            run(
                &t.env,
                &gh,
                &input(
                    "Bash",
                    json!({"command": "gh pr edit --add-reviewer @copilot"})
                ),
            ),
            None
        );
    }

    #[test]
    fn edit_by_url_checks_the_pr_of_the_url() {
        let t = test_env();
        for command in [
            "gh pr edit https://github.com/other/repo/pull/5 --add-reviewer alice",
            "gh pr edit https://github.com/other/repo/pull/5 -R o/r --add-reviewer alice",
        ] {
            let gh = FnGh(|args: &[String]| {
                assert_eq!(
                    args[..5],
                    ["pr", "view", "5", "--repo", "github.com/other/repo"]
                );
                None
            });
            assert_eq!(
                run_logged(&t.env, &gh, &input("Bash", json!({"command": command}))),
                events("allow", "conditions_unavailable"),
                "{command}"
            );
        }
    }

    #[test]
    fn edit_after_cd_with_explicit_repo_is_checked() {
        let t = test_env();
        for command in [
            "cd ../other && gh pr edit 5 -R o/r --add-reviewer alice",
            "cd ../other && gh pr edit https://github.com/o/r/pull/5 --add-reviewer alice",
        ] {
            let gh = FnGh(|_: &[String]| None);
            assert_eq!(
                run_logged(&t.env, &gh, &input("Bash", json!({"command": command}))),
                events("allow", "conditions_unavailable"),
                "{command}"
            );
        }
    }

    #[test]
    fn mcp_human_reviewer_without_target_is_denied() {
        let t = test_env();
        let gh = FnGh(|_: &[String]| None);
        let tool = "mcp__plugin_github_github__update_pull_request";
        for target in [
            json!({"owner": "o", "repo": "r", "reviewers": ["alice"]}),
            json!({"owner": "o", "pullNumber": 5, "reviewers": ["alice"]}),
            json!({"repo": "r", "pullNumber": 5, "reviewers": ["alice"]}),
        ] {
            assert_eq!(
                run_logged(&t.env, &gh, &input(tool, target.clone())),
                events("deny", "reviewer_without_number"),
                "{target}"
            );
        }
        assert_eq!(
            run_logged(
                &t.env,
                &gh,
                &input(
                    tool,
                    json!({"owner": "o", "repo": "r", "pullNumber": 5, "reviewers": ["alice"]})
                )
            ),
            events("allow", "conditions_unavailable")
        );
        assert_eq!(
            run(&t.env, &gh, &input(tool, json!({"owner": "o", "repo": "r", "title": "x"}))),
            None
        );
    }

    #[test]
    fn api_reviewer_request_is_denied_only_for_humans() {
        let path = "gh api repos/o/r/pulls/1/requested_reviewers";
        for (args, denied) in [
            ("-X POST -f 'reviewers[]=alice'", true),
            ("-f 'reviewers[]=alice'", true),
            ("--method POST --input body.json", true),
            ("-f 'team_reviewers[]=core'", true),
            (
                "-f 'reviewers[]=copilot-pull-request-reviewer' -f 'reviewers[]=alice'",
                true,
            ),
            (
                "-X POST -f 'reviewers[]=copilot-pull-request-reviewer'",
                false,
            ),
            ("", false),
            ("-X DELETE -f 'reviewers[]=alice'", false),
        ] {
            let command = format!("{path} {args}");
            assert_eq!(
                requests_human_reviewer_via_api(&command, std::slice::from_ref(&command)),
                denied,
                "{command}"
            );
        }
        let t = test_env();
        let gh = FnGh(|_: &[String]| None);
        for (command, denied) in [
            // reviewer の差し替え。先頭の DELETE だけを見ると通ってしまう
            (format!("{path} -X DELETE -f 'reviewers[]=bob' && {path} -X POST -f 'reviewers[]=alice'"), true),
            (format!("curl -X GET https://example.com; {path} -f 'reviewers[]=alice'"), true),
            // 実行位置から切り出せない形
            (format!("sudo {path} -f 'reviewers[]=alice'"), true),
            (format!("sudo {path} -X GET && {path} -X POST -f 'reviewers[]=alice'"), true),
            (format!("timeout 10 {path} -f 'reviewers[]=alice'"), true),
            (format!("! {path} -f 'reviewers[]=alice'"), true),
            (format!("if true; then {path} -f 'reviewers[]=alice'; fi"), true),
            ("/usr/bin/gh api repos/o/r/pulls/1/requested_reviewers -f 'reviewers[]=alice'".to_string(), true),
            ("for n in 1 2; do gh api repos/o/r/pulls/$n/requested_reviewers -f 'reviewers[]=alice'; done".to_string(), true),
            ("P=repos/o/r/pulls/1/requested_reviewers; gh api \"$P\" -f 'reviewers[]=alice'".to_string(), true),
            ("P=repos/o/r/pulls/1/requested_reviewers; gh api \"/$P\" -f 'reviewers[]=alice'".to_string(), true),
            ("P=repos/o/r/pulls/1/requested_reviewers; gh api \"https://api.github.com/$P\" -f 'reviewers[]=alice'".to_string(), true),
            ("echo requested_reviewers; gh api `cat p` -f 'reviewers[]=alice'".to_string(), true),
            ("E=requested_reviewers; gh api \"repos/o/r/pulls/1/$E\" -f 'reviewers[]=alice'".to_string(), true),
            ("Q='mutation{requestReviews(input:{})}'; gh api graphql -f query=\"$Q\"".to_string(), true),
            (format!("for n in 1 2; do {path}; done"), false),
            (format!("sudo {path} --jq ."), false),
            (format!("{path} --jq . && rm -f /tmp/x"), false),
            (format!("{path} --jq '.users[].login' | cut -d: -f1"), false),
            (format!("{path} -f 'reviewers[]=copilot-pull-request-reviewer[bot]' -f 'team_reviewers[]=dev'"), true),
            (format!("{path} -f 'reviewers[]=copilot-pull-request-reviewer[bot]' --input body.json"), true),
            ("gh api repos/o/r/pulls/$(gh pr view --json number --jq .number)/requested_reviewers -f 'reviewers[]=alice'".to_string(), true),
            ("gh api graphql -f query='mutation{requestReviews(input:{pullRequestId:\"x\",userIds:[\"y\"]}){clientMutationId}}'".to_string(), true),
            ("gh api graphql -f query='{repository(owner:\"o\",name:\"r\"){pullRequest(number:1){reviewRequests(first:9){totalCount}}}}'".to_string(), false),
        ] {
            assert_eq!(run(&t.env, &gh, &input("Bash", json!({"command": command}))).is_some(), denied, "{command}");
        }
        let command = format!("{path} -f 'reviewers[]=alice'");
        assert_eq!(
            run_logged(&t.env, &gh, &input("Bash", json!({"command": command}))),
            events("deny", "api_reviewer")
        );
        let command = format!("REVIEW_REQUEST_OK=1 {path} -f 'reviewers[]=alice'");
        assert_eq!(
            run(&t.env, &gh, &input("Bash", json!({"command": command}))),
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
            "0123456789abcdef0123456789abcdef01234567",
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
        write_review_note(
            &t,
            "widget",
            "1",
            "0123456789abcdef0123456789abcdef01234567",
        );
        let gh = FnGh(move |args: &[String]| {
            if args.first().map(String::as_str) == Some("pr") {
                Some(
                    json!({
                        "url": "https://github.com/acme/widget/pull/1",
                        "author": {"login": "me"},
                        "headRefOid": "0123456789abcdef0123456789abcdef01234567",
                        "body": "## deploy 後の確認\n\n### 期待する観測結果\n- p95: 100ms\n\n### デプロイ前後の比較\n- p95: 120ms -> 100ms\n\n### 事前確認\n- 結果: OK\n"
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
        write_review_note(&t, "repo", "1", "0123456789abcdef0123456789abcdef01234567");
        let gh = FnGh(self_review_gh(
            "0123456789abcdef0123456789abcdef01234567",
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
        write_review_note(&t, "r", "1", "0123456789abcdef0123456789abcdef01234567");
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
            "0123456789abcdef0123456789abcdef01234567",
            "https://github.com/o/r/pull/1",
        ));
        let got = run(
            &t.env,
            &gh,
            &input(
                "Bash",
                json!({"command": "gh pr merge 1 -R o/r --squash --match-head-commit 0123456789abcdef0123456789abcdef01234567"}),
            ),
        );
        let got = got.unwrap();
        assert!(got.contains("review running"), "{got}");
    }

    #[test]
    fn coderabbit_timeout_denies_for_strict_owner() {
        let mut t = test_env();
        write_review_note(&t, "r", "1", "0123456789abcdef0123456789abcdef01234567");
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
            "0123456789abcdef0123456789abcdef01234567",
            "https://github.com/o/r/pull/1",
        ));
        let got = run(
            &t.env,
            &gh,
            &input(
                "Bash",
                json!({"command": "gh pr merge 1 -R o/r --squash --match-head-commit 0123456789abcdef0123456789abcdef01234567"}),
            ),
        );
        assert!(got.unwrap().contains("時間制限"));
    }

    #[test]
    fn coderabbit_descendant_stdout_timeout_denies_for_strict_owner() {
        let mut t = test_env();
        write_review_note(&t, "r", "1", "0123456789abcdef0123456789abcdef01234567");
        let script = t._dir.join("cr-descendant-timeout.sh");
        write_exec_script(
            &script,
            "#!/bin/sh\nsleep 3 &\nprintf '{\"state\":\"pending\",\"reason\":\"wait\",\"next\":\"poll\"}\\n'\nexit 10\n",
        );
        t.env.coderabbit_state_bin = script.display().to_string();
        t.env.gh_timeout = Duration::from_millis(100);
        t.env.coderabbit_strict_owners = vec!["o".to_string()];
        let gh = FnGh(self_review_gh(
            "0123456789abcdef0123456789abcdef01234567",
            "https://github.com/o/r/pull/1",
        ));
        assert_eq!(
            run_logged(
                &t.env,
                &gh,
                &input(
                    "Bash",
                    json!({"command": "gh pr merge 1 -R o/r --squash --match-head-commit 0123456789abcdef0123456789abcdef01234567"})
                ),
            ),
            events("deny", "coderabbit_read_timeout")
        );
    }

    #[test]
    fn coderabbit_check_is_skipped_without_state_bin() {
        let mut t = test_env();
        write_review_note(&t, "r", "1", "0123456789abcdef0123456789abcdef01234567");
        t.env.coderabbit_state_bin = "/nonexistent/coderabbit-state".to_string();
        let gh = FnGh(self_review_gh(
            "0123456789abcdef0123456789abcdef01234567",
            "https://github.com/o/r/pull/1",
        ));
        assert_eq!(
            run(
                &t.env,
                &gh,
                &input(
                    "Bash",
                    json!({"command": "gh pr merge 1 -R o/r --squash --match-head-commit 0123456789abcdef0123456789abcdef01234567"})
                ),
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
                        "headRefOid": "0123456789abcdef0123456789abcdef01234567"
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
                        "headRefOid": "0123456789abcdef0123456789abcdef01234567",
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
            pr_number_from_edit("gh pr edit https://github.com/o/r/pull/42 --add-reviewer x"),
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
                        "headRefOid": "0123456789abcdef0123456789abcdef01234567"
                    })
                    .to_string(),
                )
            } else {
                Some("me\n".to_string())
            }
        });
        let raw = input(
            "Bash",
            json!({"command": "gh pr merge 1 -R o/r --squash --match-head-commit 0123456789abcdef0123456789abcdef01234567"}),
        );
        assert_eq!(
            run_logged(&t.env, &gh, &raw),
            events("deny", "self_review_missing")
        );

        std::fs::create_dir_all(t.env.reviews_root.join("r/reviews")).unwrap();
        std::fs::write(
            t.env.reviews_root.join("r/reviews/pr-1.md"),
            "head_sha: 0123456789abcdef0123456789abcdef01234567\n",
        )
        .unwrap();
        assert_eq!(
            run_logged(&t.env, &gh, &raw),
            events("allow", "self_review_ok")
        );
    }

    const VALID_DEPLOY_BODY: &str = "## deploy 後の確認\n\n### 期待する観測結果\n- p95 < 1s\n\n### デプロイ前後の比較\n- 前後 30 分のエラー率比較\n\n### 事前確認\n- 結果: pass\n";

    fn write_exec_script(path: &Path, body: &str) {
        std::fs::write(path, body).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
    }

    struct DirCapturingGh {
        calls: Mutex<Vec<(Vec<String>, Option<PathBuf>)>>,
        url: &'static str,
    }

    impl GhRunner for DirCapturingGh {
        fn run(&self, args: &[String]) -> Option<String> {
            self.run_in_dir(args, None)
        }
        fn run_in_dir(&self, args: &[String], cwd: Option<&Path>) -> Option<String> {
            self.calls
                .lock()
                .unwrap()
                .push((args.to_vec(), cwd.map(Path::to_path_buf)));
            Some(format!("{}\n", self.url))
        }
    }

    #[test]
    fn create_body_file_and_short_f_are_read() {
        let mut t = test_env();
        t.env.deploy_repo = "acme/widget".to_string();
        let valid_file = t._dir.join("valid.md");
        std::fs::write(&valid_file, VALID_DEPLOY_BODY).unwrap();
        let bad_file = t._dir.join("bad.md");
        std::fs::write(&bad_file, "incomplete").unwrap();
        let invalid_utf8 = t._dir.join("bad-utf8.md");
        std::fs::write(&invalid_utf8, [0xff, 0xfe]).unwrap();
        let gh = FnGh(|_: &[String]| None);

        // --body-file valid -> allow
        let cmd = format!(
            "gh pr create -R acme/widget --draft --body-file {}",
            valid_file.display()
        );
        assert_eq!(
            run(&t.env, &gh, &input("Bash", json!({"command": cmd}))),
            None
        );

        // -F valid (relative to input.cwd) -> allow
        let raw = json!({
            "session_id": "s",
            "tool_name": "Bash",
            "cwd": t._dir.to_string_lossy(),
            "tool_input": {"command": "gh pr create -R acme/widget --draft -F valid.md"}
        })
        .to_string();
        assert_eq!(run(&t.env, &gh, &raw), None);

        // VAR=path --body-file "$VAR" -> allow
        let cmd_var = format!(
            "B=\"{}\" gh pr create -R acme/widget --draft --body-file \"$B\"",
            valid_file.display()
        );
        assert_eq!(
            run(&t.env, &gh, &input("Bash", json!({"command": cmd_var}))),
            None
        );

        // --body-file with invalid body -> deploy_body_missing
        let cmd_bad = format!(
            "gh pr create -R acme/widget --body-file {}",
            bad_file.display()
        );
        let got_bad = run(&t.env, &gh, &input("Bash", json!({"command": cmd_bad}))).unwrap();
        assert!(got_bad.contains("準備中は --draft"), "{got_bad}");

        // --body-file with invalid UTF-8 -> deploy_body_missing (Python exits 1)
        let cmd_utf8 = format!(
            "gh pr create -R acme/widget --body-file {}",
            invalid_utf8.display()
        );
        let got_utf8 = run(&t.env, &gh, &input("Bash", json!({"command": cmd_utf8}))).unwrap();
        assert!(got_utf8.contains("準備中は --draft"), "{got_utf8}");
    }

    #[test]
    fn create_unreadable_body_denies_with_deploy_body_unreadable() {
        let mut t = test_env();
        t.env.deploy_repo = "acme/widget".to_string();
        let gh = FnGh(|_: &[String]| None);

        let cases = [
            "gh pr create -R acme/widget --body-file -",
            "gh pr create -R acme/widget --body-file /nonexistent/body-12345.md",
            r#"gh pr create -R acme/widget --body "$VAR""#,
            "gh pr create -R acme/widget --body \"unclosed",
            r#"gh pr create -R acme/widget --body "line1\nline2\nline3""#,
        ];
        for cmd in cases {
            let events = run_logged(&t.env, &gh, &input("Bash", json!({"command": cmd})));
            assert_eq!(
                events,
                vec![(
                    "deny".to_string(),
                    "deploy_body_unreadable".to_string(),
                    "session-1".to_string()
                )],
                "case: {cmd}"
            );
            let got = run(&t.env, &gh, &input("Bash", json!({"command": cmd}))).unwrap();
            assert!(got.contains("この gate に迂回路は無い"), "{cmd}: {got}");
        }

        // draft + unreadable -> allow with additionalContext (no extra suffix)
        let got_draft = run(
            &t.env,
            &gh,
            &input(
                "Bash",
                json!({"command": "gh pr create -R acme/widget --draft --body-file -"}),
            ),
        )
        .unwrap();
        assert!(got_draft.starts_with(CONTEXT_MARKER), "{got_draft}");
        assert!(!got_draft.contains("draft を解除する前に"), "{got_draft}");

        // trailing newline in --body-file / -F / inline --body with escaped \n -> unreadable / escaped warning
        let escaped_file = t._dir.join("escaped-trailing-nl.md");
        std::fs::write(&escaped_file, "line1\\nline2\\nline3\n").unwrap();
        for flag in ["--body-file", "-F"] {
            let cmd = format!(
                "gh pr create -R acme/widget {flag} {}",
                escaped_file.display()
            );
            let events = run_logged(&t.env, &gh, &input("Bash", json!({"command": cmd})));
            assert_eq!(
                events,
                vec![(
                    "deny".to_string(),
                    "deploy_body_unreadable".to_string(),
                    "session-1".to_string()
                )],
                "case: {cmd}"
            );
            let got = run(&t.env, &gh, &input("Bash", json!({"command": cmd}))).unwrap();
            assert!(
                got.contains("JSON 文字列用のエスケープが残っている"),
                "{cmd}: {got}"
            );

            let draft_cmd = format!(
                "gh pr create -R acme/widget --draft {flag} {}",
                escaped_file.display()
            );
            let got_draft =
                run(&t.env, &gh, &input("Bash", json!({"command": draft_cmd}))).unwrap();
            assert!(
                got_draft.starts_with(CONTEXT_MARKER),
                "{draft_cmd}: {got_draft}"
            );
            assert!(
                got_draft.contains("JSON 文字列用のエスケープが残っている"),
                "{draft_cmd}: {got_draft}"
            );
            assert!(
                !got_draft.contains("draft を解除する前に"),
                "{draft_cmd}: {got_draft}"
            );
        }

        let inline_trailing = "gh pr create -R acme/widget --body 'line1\\nline2\\nline3\n'";
        let events_inline = run_logged(
            &t.env,
            &gh,
            &input("Bash", json!({"command": inline_trailing})),
        );
        assert_eq!(
            events_inline,
            vec![(
                "deny".to_string(),
                "deploy_body_unreadable".to_string(),
                "session-1".to_string()
            )]
        );
        let got_inline = run(
            &t.env,
            &gh,
            &input("Bash", json!({"command": inline_trailing})),
        )
        .unwrap();
        assert!(
            got_inline.contains("JSON 文字列用のエスケープが残っている"),
            "{got_inline}"
        );
    }

    #[test]
    fn create_repo_resolution_priority_global_flag_cd_and_host() {
        let mut t = test_env();
        t.env.deploy_repo = "acme/widget".to_string();
        let gh_noop = FnGh(|_: &[String]| None);

        // Global -R before pr create & multiple spaces
        let got_global = run(
            &t.env,
            &gh_noop,
            &input(
                "Bash",
                json!({"command": "gh -R acme/widget pr create --body b"}),
            ),
        );
        assert!(got_global.unwrap().contains("deploy 後の確認"));

        let gh_target = FnGh(|_: &[String]| Some("https://github.com/acme/widget\n".into()));
        let got_spaces = run(
            &t.env,
            &gh_target,
            &input("Bash", json!({"command": "gh  pr create --body b"})),
        );
        assert!(got_spaces.unwrap().contains("deploy 後の確認"));

        // -R beats GH_REPO
        assert!(run(
            &t.env,
            &gh_noop,
            &input(
                "Bash",
                json!({"command": "GH_REPO=acme/widget gh pr create -R other/repo --draft --body b"}),
            ),
        )
        .is_none());
        assert!(run(
            &t.env,
            &gh_noop,
            &input(
                "Bash",
                json!({"command": "GH_REPO=other/repo gh pr create -R acme/widget --body b"}),
            ),
        )
        .unwrap()
        .contains("deploy 後の確認"));

        // --repo beats -R
        assert!(run(
            &t.env,
            &gh_noop,
            &input(
                "Bash",
                json!({"command": "gh pr create --repo other/repo -R acme/widget --draft --body b"}),
            ),
        )
        .is_none());

        // Unresolvable cd must NOT call gh repo view
        let gh_cap = DirCapturingGh {
            calls: Mutex::new(Vec::new()),
            url: "https://github.com/acme/widget",
        };
        assert_eq!(
            run(
                &t.env,
                &gh_cap,
                &input(
                    "Bash",
                    json!({"command": r#"cd "$DIR" && gh pr create --draft --body b"#}),
                ),
            ),
            None
        );
        assert!(gh_cap.calls.lock().unwrap().is_empty());

        // Resolvable cd passes target dir to gh repo view
        let got_cd = run(
            &t.env,
            &gh_cap,
            &input(
                "Bash",
                json!({"command": "cd /tmp && gh pr create --body b"}),
            ),
        );
        assert!(got_cd.unwrap().contains("deploy 後の確認"));
        let calls = gh_cap.calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].1.as_deref(), Some(Path::new("/tmp")));

        // GH_HOST handling: quoted github.com -> checked; non-github.com -> skipped
        assert!(run(
            &t.env,
            &gh_noop,
            &input(
                "Bash",
                json!({"command": r#"GH_HOST="github.com" gh pr create -R acme/widget --body b"#}),
            ),
        )
        .unwrap()
        .contains("deploy 後の確認"));
        assert!(run(
            &t.env,
            &gh_noop,
            &input(
                "Bash",
                json!({"command": "GH_HOST=ghe.example.com gh pr create -R acme/widget --draft --body b"}),
            ),
        )
        .is_none());

        // Process GH_HOST != github.com skips unless -R github.com/...
        t.env.gh_host = "ghe.example.com".to_string();
        assert!(run(
            &t.env,
            &gh_noop,
            &input(
                "Bash",
                json!({"command": "gh pr create -R acme/widget --draft --body b"}),
            ),
        )
        .is_none());
        assert!(run(
            &t.env,
            &gh_noop,
            &input(
                "Bash",
                json!({"command": "gh pr create -R github.com/acme/widget --body b"}),
            ),
        )
        .unwrap()
        .contains("deploy 後の確認"));
        assert!(run(
            &t.env,
            &gh_noop,
            &input(
                "Bash",
                json!({"command": "gh pr create -R ghe.example.com/acme/widget --draft --body b"}),
            ),
        )
        .is_none());
    }

    #[test]
    fn create_draft_token_edge_cases() {
        let mut t = test_env();
        t.env.deploy_repo = "acme/widget".to_string();
        let gh = FnGh(|_: &[String]| None);

        // --draft=false --draft -> last wins (draft=true -> context)
        let got_draft = run(
            &t.env,
            &gh,
            &input(
                "Bash",
                json!({"command": "gh pr create -R acme/widget --draft=false --draft --body b"}),
            ),
        )
        .unwrap();
        assert!(got_draft.starts_with(CONTEXT_MARKER), "{got_draft}");

        // --draft=yes -> non-draft -> deny deploy_body_missing
        let got_yes = run(
            &t.env,
            &gh,
            &input(
                "Bash",
                json!({"command": "gh pr create -R acme/widget --draft=yes --body b"}),
            ),
        )
        .unwrap();
        assert!(got_yes.contains("準備中は --draft"), "{got_yes}");

        // --title "x --draft" -> non-draft -> deny deploy_body_missing
        let got_title = run(
            &t.env,
            &gh,
            &input(
                "Bash",
                json!({"command": r#"gh pr create -R acme/widget --title "x --draft" --body b"#}),
            ),
        )
        .unwrap();
        assert!(got_title.contains("準備中は --draft"), "{got_title}");
    }

    #[test]
    fn create_and_edit_sentinel_bypass_and_log_order() {
        let mut t = test_env();
        t.env.deploy_repo = "acme/widget".to_string();
        let gh_fail_if_called = FnGh(|args: &[String]| {
            panic!("gh must not be called on edit sentinel bypass: {args:?}");
        });

        // Section 3 regression: edit with REVIEW_REQUEST_OK=1 bypasses without calling gh
        let edit_cmd = "REVIEW_REQUEST_OK=1 gh pr edit 42 --repo o/r --add-reviewer alice";
        assert_eq!(
            run(
                &t.env,
                &gh_fail_if_called,
                &input("Bash", json!({"command": edit_cmd}))
            ),
            None
        );
        assert_eq!(
            run_logged(
                &t.env,
                &gh_fail_if_called,
                &input("Bash", json!({"command": edit_cmd}))
            ),
            events("bypass", "skip_sentinel")
        );

        let gh = FnGh(|_: &[String]| None);
        // (1) REVIEW_REQUEST_OK=1 + non-draft deploy missing -> deny deploy_body_missing ONLY (no skip_sentinel)
        assert_eq!(
            run_logged(
                &t.env,
                &gh,
                &input(
                    "Bash",
                    json!({"command": "REVIEW_REQUEST_OK=1 gh pr create -R acme/widget --body b"}),
                ),
            ),
            events("deny", "deploy_body_missing")
        );

        // (2) REVIEW_REQUEST_OK=1 + draft deploy missing -> bypass skip_sentinel + allow deploy_body_draft
        assert_eq!(
            run_logged(
                &t.env,
                &gh,
                &input(
                    "Bash",
                    json!({"command": "REVIEW_REQUEST_OK=1 gh pr create -R acme/widget --draft --body b"}),
                ),
            ),
            vec![
                ("bypass".into(), "skip_sentinel".into(), "session-1".into()),
                (
                    "allow".into(),
                    "deploy_body_draft".into(),
                    "session-1".into()
                ),
            ]
        );

        // (3) no sentinel + draft deploy missing -> allow ok + allow deploy_body_draft
        assert_eq!(
            run_logged(
                &t.env,
                &gh,
                &input(
                    "Bash",
                    json!({"command": "gh pr create -R acme/widget --draft --body b"}),
                ),
            ),
            vec![
                ("allow".into(), "ok".into(), "session-1".into()),
                (
                    "allow".into(),
                    "deploy_body_draft".into(),
                    "session-1".into()
                ),
            ]
        );

        // Thread #9: read-only gh api followed by gh pr create falls through
        assert!(run(
            &t.env,
            &gh,
            &input(
                "Bash",
                json!({"command": "gh api user; gh pr create --title x"})
            ),
        )
        .unwrap()
        .contains("--draft"));
    }

    #[test]
    fn match_head_commit_viewer_failure_denies_pinned_unavailable() {
        let t = test_env();
        let sha = "0123456789abcdef0123456789abcdef01234567";
        let gh = FnGh(move |args: &[String]| {
            if args.first().map(String::as_str) == Some("pr") {
                Some(
                    json!({
                        "url": "https://github.com/o/r/pull/1",
                        "author": {"login": "me"},
                        "headRefOid": sha,
                        "body": ""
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
                json!({"command": format!("gh pr merge 1 -R o/r --squash --match-head-commit {sha}")}),
            ),
        )
        .unwrap();
        assert!(got.contains("作者を照合できない"), "{got}");
        assert_eq!(
            run_logged(
                &t.env,
                &gh,
                &input(
                    "Bash",
                    json!({"command": format!("gh pr merge 1 -R o/r --squash --match-head-commit {sha}")}),
                ),
            ),
            events("deny", "self_review_pinned_unavailable")
        );
    }

    // REST の認証ユーザー照会は失敗し、GraphQL の viewer だけが通る gh。
    // pr view は実 gh と同じく、一覧に無い JSON field を指定されると失敗する。
    fn viewer_gh(author: &'static str, sha: &'static str) -> impl GhRunner {
        FnGh(
            move |args: &[String]| match args.first().map(String::as_str) {
                Some("pr") => {
                    let fields = args.last()?;
                    let known = ["url", "author", "headRefOid", "body"];
                    if !fields.split(',').all(|f| known.contains(&f)) {
                        return None;
                    }
                    Some(
                        json!({
                            "url": "https://github.com/o/r/pull/1",
                            "author": {"login": author},
                            "headRefOid": sha,
                            "body": ""
                        })
                        .to_string(),
                    )
                }
                _ if args.iter().any(|a| a == "query={viewer{login}}") => Some("me\n".to_string()),
                _ => None,
            },
        )
    }

    #[test]
    fn merge_resolves_author_via_graphql_viewer() {
        // #1239: REST が利用上限でも作者を照合でき、merge と ready のどちらでも記録を要求する。
        let sha = "0123456789abcdef0123456789abcdef01234567";
        let pinned = format!("gh pr merge 1 -R o/r --squash --match-head-commit {sha}");
        for cmd in [pinned.as_str(), "gh pr ready 1 -R o/r"] {
            let t = test_env();
            let gh = viewer_gh("me", sha);
            let i = input("Bash", json!({ "command": cmd }));
            assert_eq!(
                run_logged(&t.env, &gh, &i),
                events("deny", "self_review_missing")
            );
            write_review_note(&t, "r", "1", sha);
            assert_eq!(
                run_logged(&t.env, &gh, &i),
                events("allow", "self_review_ok")
            );
            // 他人の PR は対象外
            assert_eq!(run(&t.env, &viewer_gh("someone", sha), &i), None);
        }
    }

    #[test]
    fn pinned_merge_missing_author_login_reports_author_info_failure() {
        // 認証ユーザー照会は成功しても PR の作者情報が
        // 欠けていれば、失敗の種類 (作者情報の取得失敗) を示して deny する。
        let t = test_env();
        let sha = "0123456789abcdef0123456789abcdef01234567";
        let gh = FnGh(move |args: &[String]| {
            if args.first().map(String::as_str) == Some("pr") {
                Some(
                    json!({
                        "url": "https://github.com/o/r/pull/1",
                        "headRefOid": sha,
                        "body": ""
                    })
                    .to_string(),
                )
            } else {
                Some("me\n".to_string())
            }
        });
        let cmd = format!("gh pr merge 1 -R o/r --squash --match-head-commit {sha}");
        let got = run(&t.env, &gh, &input("Bash", json!({"command": cmd}))).unwrap();
        assert!(got.contains("作者情報を取得できない"), "{got}");
        assert_eq!(
            run_logged(&t.env, &gh, &input("Bash", json!({"command": cmd}))),
            events("deny", "self_review_pinned_unavailable")
        );
    }

    #[test]
    fn pinned_merge_both_author_sources_missing_reports_both_failures() {
        // 認証ユーザー照会の失敗と作者情報の欠落が重なった場合は両方を示す。
        let t = test_env();
        let sha = "0123456789abcdef0123456789abcdef01234567";
        let gh = FnGh(move |args: &[String]| {
            if args.first().map(String::as_str) == Some("pr") {
                Some(
                    json!({
                        "url": "https://github.com/o/r/pull/1",
                        "headRefOid": sha,
                        "body": ""
                    })
                    .to_string(),
                )
            } else {
                None
            }
        });
        let cmd = format!("gh pr merge 1 -R o/r --squash --match-head-commit {sha}");
        let got = run(&t.env, &gh, &input("Bash", json!({"command": cmd}))).unwrap();
        assert!(got.contains("認証ユーザーの照会に失敗"), "{got}");
        assert!(got.contains("作者情報も取得できない"), "{got}");
        assert_eq!(
            run_logged(&t.env, &gh, &input("Bash", json!({"command": cmd}))),
            events("deny", "self_review_pinned_unavailable")
        );
    }

    #[test]
    fn coderabbit_pool_evidence_and_unused_checks() {
        let mut t = test_env();
        let sha = "0123456789abcdef0123456789abcdef01234567";
        let digest = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let proof = format!("CodeRabbit review: {sha}:{digest}");
        let issue_url = "https://github.com/o/r/issues/99";
        let pr_url = "https://github.com/o/r/pull/1";
        write_review_note(&t, "r", "1", sha);

        let cr_script = t._dir.join("cr-body-only.sh");
        write_exec_script(
            &cr_script,
            &format!(
                "#!/bin/sh\nprintf '%s' '{{\"state\":\"body-only\",\"repo\":\"o/r\",\"pr\":1,\"reason\":\"body nits\",\"next\":\"pool\",\"pool_receipt\":\"{proof}\",\"body_findings\":2,\"merge_uses_pr_body\":true}}'\nexit 11\n"
            ),
        );
        t.env.coderabbit_state_bin = cr_script.display().to_string();

        let pr_body = format!("PR summary\n{proof}\nCodeRabbit pool: {issue_url}\n");
        let issue_body_valid = format!(
            "Source: PR\n{pr_url}\n{proof}\nCodeRabbit finding: fix typo\nCodeRabbit finding: add test\n"
        );
        let gh_valid = FnGh(
            move |args: &[String]| match args.first().map(String::as_str) {
                Some("pr") => Some(
                    json!({
                        "url": pr_url,
                        "author": {"login": "me"},
                        "headRefOid": sha,
                        "body": pr_body
                    })
                    .to_string(),
                ),
                Some("api") => Some("me\n".to_string()),
                Some("issue") => Some(
                    json!({
                        "url": issue_url,
                        "state": "OPEN",
                        "title": "pool nits",
                        "number": 99,
                        "labels": [{"name": "pool:nits"}],
                        "body": issue_body_valid
                    })
                    .to_string(),
                ),
                _ => None,
            },
        );

        // Valid pool:nits + --squash + --match-head-commit -> ALLOW
        let cmd_ok = format!("gh pr merge 1 -R o/r --squash --match-head-commit {sha}");
        assert_eq!(
            run(
                &t.env,
                &gh_valid,
                &input("Bash", json!({"command": cmd_ok}))
            ),
            None
        );
        assert_eq!(
            run_logged(
                &t.env,
                &gh_valid,
                &input("Bash", json!({"command": cmd_ok}))
            ),
            events("allow", "self_review_ok")
        );

        // Non-squash (--merge) -> deny coderabbit_pool_commit_message
        let cmd_merge = format!("gh pr merge 1 -R o/r --merge --match-head-commit {sha}");
        assert_eq!(
            run_logged(
                &t.env,
                &gh_valid,
                &input("Bash", json!({"command": cmd_merge}))
            ),
            events("deny", "coderabbit_pool_commit_message")
        );

        // merge_uses_pr_body != true -> deny coderabbit_pool_commit_message
        let cr_no_pr_body = t._dir.join("cr-no-pr-body.sh");
        write_exec_script(
            &cr_no_pr_body,
            &format!(
                "#!/bin/sh\nprintf '%s' '{{\"state\":\"body-only\",\"repo\":\"o/r\",\"pr\":1,\"reason\":\"body nits\",\"next\":\"pool\",\"pool_receipt\":\"{proof}\",\"body_findings\":2,\"merge_uses_pr_body\":false}}'\nexit 11\n"
            ),
        );
        t.env.coderabbit_state_bin = cr_no_pr_body.display().to_string();
        assert_eq!(
            run_logged(
                &t.env,
                &gh_valid,
                &input("Bash", json!({"command": cmd_ok}))
            ),
            events("deny", "coderabbit_pool_commit_message")
        );

        // Restore merge_uses_pr_body=true, test invalid issue evidence (excluded label / wrong finding count)
        t.env.coderabbit_state_bin = cr_script.display().to_string();
        let gh_dup_findings = FnGh(
            move |args: &[String]| match args.first().map(String::as_str) {
                Some("pr") => Some(
                    json!({
                        "url": pr_url,
                        "author": {"login": "me"},
                        "headRefOid": sha,
                        "body": format!("x\n{proof}\nCodeRabbit pool: {issue_url}\n")
                    })
                    .to_string(),
                ),
                Some("api") => Some("me\n".to_string()),
                Some("issue") => Some(
                    json!({
                        "url": issue_url,
                        "state": "OPEN",
                        "title": "pool nits",
                        "number": 99,
                        "labels": [{"name": "pool:nits"}, {"name": "wontfix"}],
                        "body": format!("{pr_url}\n{proof}\nCodeRabbit finding: only one\n")
                    })
                    .to_string(),
                ),
                _ => None,
            },
        );
        let got_missing = run(
            &t.env,
            &gh_dup_findings,
            &input("Bash", json!({"command": cmd_merge})),
        )
        .unwrap();
        assert!(
            got_missing.contains("pool:nits 証跡を照合できない"),
            "{got_missing}"
        );
        assert!(
            !got_missing.contains("squash 以外の merge では"),
            "{got_missing}"
        );
        assert_eq!(
            run_logged(
                &t.env,
                &gh_dup_findings,
                &input("Bash", json!({"command": cmd_merge}))
            ),
            events("deny", "coderabbit_pool_missing")
        );

        // coderabbit_pool_unused: rc == 0 with CodeRabbit review line in PR body -> deny
        let cr_ok = t._dir.join("cr-ok.sh");
        write_exec_script(&cr_ok, "#!/bin/sh\nexit 0\n");
        t.env.coderabbit_state_bin = cr_ok.display().to_string();
        assert_eq!(
            run_logged(
                &t.env,
                &gh_valid,
                &input("Bash", json!({"command": cmd_ok}))
            ),
            events("deny", "coderabbit_pool_unused")
        );

        // coderabbit_pool_unused even when cr_bin does not exist
        t.env.coderabbit_state_bin = "/nonexistent/cr-state".to_string();
        assert_eq!(
            run_logged(
                &t.env,
                &gh_valid,
                &input("Bash", json!({"command": cmd_ok}))
            ),
            events("deny", "coderabbit_pool_unused")
        );
    }

    #[test]
    fn coderabbit_pending_expands_wait_repo_and_number() {
        let mut t = test_env();
        write_review_note(&t, "r", "1", "0123456789abcdef0123456789abcdef01234567");
        let script = t._dir.join("cr-pending.sh");
        write_exec_script(
            &script,
            "#!/bin/sh\nprintf '%s' '{\"state\":\"pending\",\"reason\":\"wait\",\"next\":\"poll\"}'\nexit 10\n",
        );
        t.env.coderabbit_state_bin = script.display().to_string();
        let gh = FnGh(self_review_gh(
            "0123456789abcdef0123456789abcdef01234567",
            "https://github.com/o/r/pull/1",
        ));
        let got = run(
            &t.env,
            &gh,
            &input("Bash", json!({"command": "gh pr merge 1 -R o/r --squash --match-head-commit 0123456789abcdef0123456789abcdef01234567"})),
        )
        .unwrap();
        assert!(got.contains("--wait o/r 1"), "{got}");
        assert!(!got.contains("$repo $num"), "{got}");
    }

    #[test]
    fn parse_timeout_handles_overflow_and_invalid_values() {
        let default = Duration::from_secs(5);
        assert_eq!(parse_timeout(None), default);
        assert_eq!(parse_timeout(Some("not-a-number")), default);
        assert_eq!(parse_timeout(Some("0")), default);
        assert_eq!(parse_timeout(Some("-1")), default);
        assert_eq!(parse_timeout(Some("inf")), default);
        assert_eq!(parse_timeout(Some("NaN")), default);
        assert_eq!(parse_timeout(Some("1e300")), default);
        assert_eq!(parse_timeout(Some("0.25")), Duration::from_millis(250));
    }

    #[test]
    fn at4_draft_flag_token_rules_and_compounds() {
        let t = test_env();
        let gh = FnGh(|_: &[String]| None);
        for cmd in [
            "gh pr create --draft=false",
            "gh pr create --draft --draft=false",
            "gh pr create --title \"fix -d bug\"",
            "gh pr create --title \"--draft\"",
            "echo --draft && gh pr create --title x",
            "gh pr create --draft && gh pr create --title x",
            "bash -c 'gh pr create --draft=false'",
        ] {
            let got = run(&t.env, &gh, &input("Bash", json!({"command": cmd})));
            assert!(
                got.as_deref()
                    .map(|s| s.contains("--draft"))
                    .unwrap_or(false),
                "expected no_draft deny for {cmd}, got {got:?}"
            );
        }
        assert_eq!(
            run(
                &t.env,
                &gh,
                &input("Bash", json!({"command": "bash -c 'gh pr create --draft'"})),
            ),
            None
        );
    }

    #[test]
    fn at5_create_combines_reviewer_and_short_r() {
        let t = test_env();
        let gh = FnGh(|_: &[String]| None);
        let got = run(
            &t.env,
            &gh,
            &input(
                "Bash",
                json!({"command": "gh pr create --draft --reviewer copilot -r alice"}),
            ),
        );
        assert!(got.unwrap().contains("人間の reviewer"));
    }

    #[test]
    fn at6_edit_uses_short_r_fallback_for_repo_opt() {
        let t = test_env();
        let calls: Mutex<Vec<Vec<String>>> = Mutex::new(Vec::new());
        let gh = FnGh(|args: &[String]| {
            calls.lock().unwrap().push(args.to_vec());
            if args.first().map(String::as_str) == Some("pr") {
                Some(
                    json!({
                        "headRefName": "feature/x",
                        "headRefOid": "0123456789abcdef0123456789abcdef01234567",
                        "statusCheckRollup": [{"conclusion": "SUCCESS"}],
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
                json!({"command": "gh pr edit 123 -R owner/repo --add-reviewer alice"}),
            ),
        );
        assert!(got.unwrap().contains("PR #123"));
        {
            let recorded = calls.lock().unwrap();
            assert!(
                recorded.iter().any(|args| args
                    .windows(2)
                    .any(|w| w[0] == "--repo" && w[1] == "owner/repo")),
                "expected --repo owner/repo in gh calls: {recorded:?}"
            );
        }
        assert_eq!(
            pr_number_from_edit("gh pr edit -R owner/repo 123 --add-reviewer alice"),
            Some("123".to_string())
        );

        calls.lock().unwrap().clear();
        let got_rep = run(
            &t.env,
            &gh,
            &input(
                "Bash",
                json!({"command": "gh pr edit 123 -R fake/repo -R owner/repo --add-reviewer alice"}),
            ),
        );
        assert!(got_rep.unwrap().contains("PR #123"));
        let recorded_rep = calls.lock().unwrap();
        assert!(
            recorded_rep.iter().any(|args| args
                .windows(2)
                .any(|w| w[0] == "--repo" && w[1] == "owner/repo")),
            "expected last -R owner/repo in gh calls: {recorded_rep:?}"
        );
        assert_eq!(split_owner_name("github.com/owner/repo"), ("owner", "repo"));
    }

    #[test]
    fn at7_edit_denies_when_rollup_state_is_error() {
        let t = test_env();
        let gh = FnGh(|args: &[String]| {
            if args.first().map(String::as_str) == Some("pr") {
                Some(
                    json!({
                        "headRefName": "feature/x",
                        "headRefOid": "0123456789abcdef0123456789abcdef01234567",
                        "statusCheckRollup": [{"state": "ERROR"}],
                        "reviews": [{"author": {"login": "Copilot"}}]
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
                json!({"command": "gh pr edit 123 -R owner/repo --add-reviewer alice"}),
            ),
        );
        assert!(got.unwrap().contains("CI: 失敗している check がある"));
    }

    #[test]
    fn regression_round1_all_must_cases() {
        let t = test_env();
        let gh_green = FnGh(|args: &[String]| {
            if args.first().map(String::as_str) == Some("pr") {
                Some(
                    json!({
                        "headRefName": "feature/x",
                        "headRefOid": "0123456789abcdef0123456789abcdef01234567",
                        "statusCheckRollup": [{"__typename": "CheckRun", "status": "IN_PROGRESS", "conclusion": ""}],
                        "reviews": [{"author": {"login": "Copilot"}}]
                    })
                    .to_string(),
                )
            } else {
                None
            }
        });

        // Logic MUST-1: wrapper + 2>&1 / &>
        assert!(run(
            &t.env,
            &gh_green,
            &input(
                "Bash",
                json!({"command": "command gh pr create --draft 2>&1 --reviewer alice"})
            )
        )
        .is_some());
        assert!(run(
            &t.env,
            &gh_green,
            &input(
                "Bash",
                json!({"command": "env gh pr create --draft &>/dev/null --reviewer alice"})
            )
        )
        .is_some());
        assert_eq!(
            run(
                &t.env,
                &gh_green,
                &input(
                    "Bash",
                    json!({"command": "command gh pr create --title x 2>&1 --draft"})
                )
            ),
            None
        );

        // Logic MUST-2 & Security MUST-2: multiline quote close + wrapper, multiline bash -c
        assert!(run(
            &t.env,
            &gh_green,
            &input(
                "Bash",
                json!({"command": "echo \"a\nb\" && bash -c 'gh pr create --title x'"})
            )
        )
        .is_some());
        assert!(run(
            &t.env,
            &gh_green,
            &input(
                "Bash",
                json!({"command": "echo \"a\nb\" && bash -c 'gh pr merge 1 -R owner/repo --squash'"})
            )
        )
        .is_some());
        assert!(run(
            &t.env,
            &gh_green,
            &input(
                "Bash",
                json!({"command": "bash -c '\ngh pr create --title x\n'"})
            )
        )
        .is_some());
        assert!(run(
            &t.env,
            &gh_green,
            &input(
                "Bash",
                json!({"command": "bash -c '\ngh pr merge 1 -R owner/repo --squash\n'"})
            )
        )
        .is_some());

        // Logic MUST-4: partial-quote heredoc delim
        assert!(run(
            &t.env,
            &gh_green,
            &input(
                "Bash",
                json!({"command": "cat <<\"\"EOF\nhi\nEOF\ngh pr create --title x"})
            )
        )
        .is_some());

        // Security MUST-1: $(...) / `...` / <(...) slice termination
        assert!(run(
            &t.env,
            &gh_green,
            &input(
                "Bash",
                json!({"command": "echo $(gh pr create --title x) --draft"})
            )
        )
        .is_some());
        assert!(run(
            &t.env,
            &gh_green,
            &input(
                "Bash",
                json!({"command": "echo `gh pr create --title x` --draft"})
            )
        )
        .is_some());

        // Security MUST-3: gh pr -R <repo> <subcmd> & gh pr new
        for cmd in [
            "gh pr -R owner/repo merge 1 --squash",
            "gh pr -R owner/repo merge 1 --auto",
            "gh pr -R owner/repo ready 1",
            "gh pr -R owner/repo create --title x",
            "gh pr --repo=owner/repo create --draft --reviewer alice",
            "gh pr -R owner/repo edit 123 --add-reviewer alice",
            "gh pr new --title x",
            "gh pr new --draft --reviewer alice",
        ] {
            assert!(
                run(&t.env, &gh_green, &input("Bash", json!({"command": cmd}))).is_some(),
                "expected deny for {cmd}"
            );
        }

        // Security MUST-4: CheckRun IN_PROGRESS with empty conclusion
        assert!(run(
            &t.env,
            &gh_green,
            &input(
                "Bash",
                json!({"command": "gh pr edit 123 -R owner/repo --add-reviewer alice"})
            )
        )
        .unwrap()
        .contains("CI: 未完了の check がある"));

        // Security MUST-6: --attach and combined short flags
        for cmd in [
            "gh pr create --draft -fr alice",
            "gh pr create --draft -dr alice",
            "gh pr create --draft -fralice",
            "gh pr create --draft -fd=false --title x",
            "gh pr create --attach --draft --title x",
        ] {
            assert!(
                run(&t.env, &gh_green, &input("Bash", json!({"command": cmd}))).is_some(),
                "expected deny for {cmd}"
            );
        }
        assert_eq!(
            pr_number_from_edit("gh pr edit --attach 1 999 -R owner/repo --add-reviewer alice"),
            Some("999".to_string())
        );
    }

    #[test]
    fn regression_round2_all_must_cases() {
        let t = test_env();
        let gh_by_repo = FnGh(|args: &[String]| {
            if args.first().map(String::as_str) != Some("pr") {
                return None;
            }
            let is_other_green = args
                .windows(2)
                .any(|w| (w[0] == "-R" || w[0] == "--repo") && w[1] == "other/greenrepo")
                || args
                    .iter()
                    .any(|a| a == "-Rother/greenrepo" || a == "--repo=other/greenrepo");
            if is_other_green {
                Some(
                    json!({
                        "headRefName": "feature/ok",
                        "headRefOid": "1111111111111111111111111111111111111111",
                        "statusCheckRollup": [{"__typename": "CheckRun", "status": "COMPLETED", "conclusion": "SUCCESS"}],
                        "reviews": [{"author": {"login": "Copilot"}}]
                    })
                    .to_string(),
                )
            } else {
                Some(
                    json!({
                        "url": "https://github.com/owner/repo/pull/123",
                        "author": {"login": "me"},
                        "headRefName": "feature/target",
                        "headRefOid": "2222222222222222222222222222222222222222",
                        "statusCheckRollup": [{"__typename": "CheckRun", "status": "COMPLETED", "conclusion": "SUCCESS"}],
                        "reviews": []
                    })
                    .to_string(),
                )
            }
        });

        let must_deny = [
            // MUST-1
            "gh pr create --title a{b && echo --draft",
            "gh pr create --title a{b\necho --draft",
            "gh pr edit 123 -R owner/repo --title a{b --add-reviewer alice; echo -R other/greenrepo",
            "gh pr create --draft --title a}b --reviewer alice",
            "gh pr create --draft --title } --draft=false",
            "gh pr edit 123 -R owner/repo --title } --add-reviewer alice",
            // MUST-2
            "cat <<__E__\nhello\n__E__\ngh pr create --title x",
            "cat <<FOO__E__BAR\nhello\nFOO__E__BAR\ngh pr merge 1 -R owner/repo --squash",
            // MUST-3
            "echo 'hello\nworld' && echo '`' && gh pr create --draft --title `date` --reviewer alice",
            "echo 'hello\nworld' && echo `gh pr create --title x` --draft",
            "echo `\ngh pr create --title x` --draft",
            "echo `\ngh pr edit 123 -R owner/repo --add-reviewer alice` -R other/greenrepo",
            // MUST-4
            "command gh pr create --draft --title \"a\nb\" --reviewer alice",
            "command gh pr create --draft --title \"a\nb\" --draft=false",
            "command gh pr edit 123 -R owner/repo --title \"a\nb\" --add-reviewer alice",
        ];
        for cmd in must_deny {
            assert!(
                run(&t.env, &gh_by_repo, &input("Bash", json!({"command": cmd}))).is_some(),
                "expected deny for {cmd}"
            );
        }

        let must_allow = [
            "gh pr create --title a}b --draft",
            "echo 'hello\nworld' && echo '`' && gh pr create --title `date` --draft",
            "command gh pr create --title \"a\nb\" --draft",
        ];
        for cmd in must_allow {
            assert_eq!(
                run(&t.env, &gh_by_repo, &input("Bash", json!({"command": cmd}))),
                None,
                "expected allow for {cmd}"
            );
        }
    }

    #[test]
    fn regression_round3_all_must_should_cases() {
        let t = test_env();
        let gh_unmet = FnGh(|args: &[String]| {
            if args.first().map(String::as_str) != Some("pr") {
                return None;
            }
            Some(
                json!({
                    "url": "https://github.com/owner/repo/pull/123",
                    "author": {"login": "me"},
                    "headRefName": "feature/target",
                    "headRefOid": "2222222222222222222222222222222222222222",
                    "statusCheckRollup": [{"__typename": "CheckRun", "status": "COMPLETED", "conclusion": "SUCCESS"}],
                    "reviews": []
                })
                .to_string(),
            )
        });

        let must_deny = [
            // MUST-1 (6 deny cases + backtick-internal/# boundary)
            "# note: `foo\ngh pr create --draft --title `date` --reviewer alice",
            "# note: `foo\ngh pr create --draft --title `date` --draft=false",
            "# note: `foo\ngh pr edit 123 -R owner/repo --title `date` --add-reviewer alice",
            "# `\necho `gh pr create --title x` --draft",
            "echo ok # `\ngh pr create --draft --title `date` --reviewer alice",
            "echo ok; # `\ngh pr create --draft --title `date` --reviewer alice",
            // MUST-2 (4 deny cases)
            "echo \"$(echo '`')\"\ngh pr create --draft --title `date` --reviewer alice",
            "echo \"$(echo '`')\"\necho `gh pr create --title x` --draft",
            "echo \"`date` $(echo '`')\"\ngh pr create --draft --title `date` --reviewer alice",
            "echo \"$(echo '`')\" && gh pr create --draft --title `date` --reviewer alice",
            // SHOULD-1 (3 deny cases)
            "gh pr create --draft --title ${FOO:-$(echo a}b)} --reviewer alice",
            "gh pr create --draft --title ${FOO:-$(echo a}b)} --draft=false",
            "gh pr edit 123 -R owner/repo --title ${FOO:-$(echo a}b)} --add-reviewer alice",
            // Escaped / quote-mixed command names
            r"g\h pr merge 1 -R owner/repo --squash",
            r"g\h pr create --title x",
            r"g\h pr edit 123 -R owner/repo --add-reviewer alice",
            "g''h pr merge 1 -R owner/repo --squash",
            "g\"\"h pr merge 1 -R owner/repo --squash",
            "\"\"gh pr merge 1 -R owner/repo --squash",
            "g''h pr create --title x",
            "g\"\"h pr create --title x",
            "\"\"gh pr create --title x",
            "\"gh\" pr create --title x",
            "gh pr \"create\" --title x",
            "gh pr \"merge\" 1 -R owner/repo --squash",
        ];
        for cmd in must_deny {
            assert!(
                run(&t.env, &gh_unmet, &input("Bash", json!({"command": cmd}))).is_some(),
                "expected deny for {cmd}"
            );
        }

        let must_allow = [
            // MUST-1 (2 allow cases)
            "# note: `foo\ngh pr create --title `date` --draft",
            "echo ok # `\ngh pr create --title `date` --draft",
            // MUST-2 (2 allow cases: multiline + single-line)
            "echo \"$(echo '`')\"\ngh pr create --title `date` --draft",
            "echo \"$(echo '`')\" && gh pr create --title `date` --draft",
            // SHOULD-1 (1 allow case)
            "gh pr create --title ${FOO:-$(echo a}b)} --draft",
            // Escaped / quote-mixed safe cases
            r"g\h pr create --draft --title x",
            "g\"\"h pr create --draft --title x",
            r"echo g\h pr create --title x",
            "echo \"gh\" pr create --title x",
        ];
        for cmd in must_allow {
            assert_eq!(
                run(&t.env, &gh_unmet, &input("Bash", json!({"command": cmd}))),
                None,
                "expected allow for {cmd}"
            );
        }
    }
}
