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
use std::io::Read;
use std::path::PathBuf;
use std::time::Duration;

use regex::Regex;
use serde::Serialize;
use serde_json::Value;

use canonical::canonical_ready_merge;
use cmdpos::{cmdpos_line, Mode};
use conditions::{
    check_classification, classify_checks, count_pending_items, extract_flag_values_all,
    find_linked_kanban, has_human_reviewer, note_has_head_sha, CiClass,
};
use gh::{CommandGh, GhRunner};
use hooklog::{EventLog, FileLog, LogConfig};
use messages::{
    conditions_unmet, self_review_missing, API_MERGE, GRAPHQL_MERGE, NO_DRAFT, NO_DRAFT_MCP,
    REVIEWER_AT_CREATE, SELF_REVIEW_NONCANONICAL,
};

const GH_PREFIX: &str = r"(^|[^[:alnum:]_.-])gh([[:space:]]+-[^[:space:]]+([[:space:]]+[^-][^[:space:]]*)?)*[[:space:]]+";

pub struct Env {
    pub gh_program: String,
    pub gh_timeout: Duration,
    pub kanban_root: PathBuf,
    pub reviews_root: PathBuf,
    pub log: LogConfig,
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
        Self {
            gh_program,
            gh_timeout: Duration::from_secs(timeout),
            kanban_root: PathBuf::from(kanban_root),
            reviews_root: PathBuf::from(reviews_root),
            log: LogConfig::from_env(),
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
            if !canon.undo {
                return self.gate_self_review(&canon.number, &canon.repo, session);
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
            return None;
        }

        let create_pat = format!(r"{GH_PREFIX}pr[[:space:]]+create([[:space:]]|$)");
        let edit_pat = format!(r"{GH_PREFIX}pr[[:space:]]+edit([[:space:]]|$)");
        let is_create = cmdpos_line(&cmd, &create_pat, Mode::Execute).is_some();
        let is_edit = cmdpos_line(&cmd, &edit_pat, Mode::Execute).is_some();
        if !is_create && !is_edit {
            return None;
        }

        if cmd.contains("REVIEW_REQUEST_OK=1") {
            self.log.log("bypass", "skip_sentinel", session);
            return None;
        }

        let repo_opt = extract_flag_values_all(&cmd, "--repo")
            .into_iter()
            .next()
            .unwrap_or_default();

        if is_create {
            if !static_regex(r"(?m)(^|[[:space:]])(--draft|-d)([[:space:]]|=|$)").is_match(&cmd) {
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
        self.gate_self_review(&pr, &repo, session)
    }

    fn handle_update_mcp(&self, ti: &Value, session: &str) -> Option<String> {
        if matches!(ti.get("draft"), Some(Value::Bool(false))) {
            let pr = jq_empty(ti.get("pullNumber"));
            let repo = format!("{}/{}", jq_empty(ti.get("owner")), jq_empty(ti.get("repo")));
            if let Some(deny) = self.gate_self_review(&pr, &repo, session) {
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

    fn gate_self_review(&self, sel: &str, repo: &str, session: &str) -> Option<String> {
        let mut args: Vec<String> = vec!["pr".into(), "view".into()];
        if !sel.is_empty() {
            args.push(sel.to_string());
        }
        if !repo.is_empty() {
            args.push("--repo".into());
            args.push(repo.to_string());
        }
        args.push("--json".into());
        args.push("url,author,headRefOid".into());

        let pr_json = self.gh.run(&args)?;
        let pr: Value = serde_json::from_str(&pr_json).ok()?;

        let me = self
            .gh
            .run(&["api".into(), "user".into(), "--jq".into(), ".login".into()])?;
        let me = me.trim_end_matches('\n');
        let author = jq_empty(pr.get("author").and_then(|a| a.get("login")));
        if me.is_empty() || me != author {
            return None;
        }

        let head = jq_empty(pr.get("headRefOid"));
        let url = jq_empty(pr.get("url"));
        let url_re = static_regex(r"github\.com/[^/]+/([^/]+)/pull/([0-9]+)");
        let caps = url_re.captures(&url)?;
        let name = caps.get(1).map(|m| m.as_str()).unwrap_or("");
        let number = caps.get(2).map(|m| m.as_str()).unwrap_or("");
        let note = self.review_note(name, number);

        if !head.is_empty() && note.is_file() {
            if let Ok(text) = std::fs::read_to_string(&note) {
                if note_has_head_sha(&text, &head) {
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
        let _ = writeln!(out, "{}", deny_json(&reason));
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
