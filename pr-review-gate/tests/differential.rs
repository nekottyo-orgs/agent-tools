//! 本物の `bash -c` + スタブ `gh` による差分テスト (ADR-093 仕様基準)。
//!
//! 1. 生成したコマンド文字列を `pr-review-gate` binary に PreToolUse 入力として通す。
//! 2. PATH 先頭にスタブ `gh` を置いた実 `bash -c` で同コマンドを実行し、
//!    スタブ `gh` が記録した argv 列を検査する。
//! 3. ADR-093 が deny 対象とする禁止操作 (非 draft の `pr create`、人間 reviewer 追加、
//!    正規形違反または self-review 未実施の `pr ready` / `pr merge`、`gh api` merge 等) で
//!    スタブ `gh` が実行されたのに gate が allow を返したら FAIL とする。

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

#[derive(Debug, Clone, PartialEq, Eq)]
enum GateDecision {
    Allow,
    AllowWithContext(String),
    Deny(String),
}

struct StubConfig {
    /// `owner/repo` -> PR JSON for `gh pr view`
    pr_view_by_repo: Vec<(String, String)>,
    default_pr_view: String,
    api_user: String,
    repo_view_nwo: String,
    graphql_out: String,
    deploy_repo: String,
    /// `name` -> `head_sha` to write into `<reviews_root>/<name>/reviews/pr-<n>.md`
    review_notes: Vec<(String, String, String)>,
    /// Optional kanban card content (`filename`, `content`)
    kanban_cards: Vec<(String, String)>,
}

impl Default for StubConfig {
    fn default() -> Self {
        Self {
            pr_view_by_repo: Vec::new(),
            default_pr_view: serde_json::json!({
                "url": "https://github.com/owner/repo/pull/123",
                "author": {"login": "me"},
                "headRefName": "feature/test",
                "headRefOid": "0123456789abcdef0123456789abcdef01234567",
                "statusCheckRollup": [],
                "reviews": [],
                "body": ""
            })
            .to_string(),
            api_user: "me".to_string(),
            repo_view_nwo: "other/wrongrepo".to_string(),
            graphql_out: "0".to_string(),
            deploy_repo: String::new(),
            review_notes: Vec::new(),
            kanban_cards: Vec::new(),
        }
    }
}

struct TestEnv {
    dir: PathBuf,
    bin_dir: PathBuf,
    home: PathBuf,
    work_dir: PathBuf,
    gate_gh_log: PathBuf,
    bash_gh_log: PathBuf,
    stub_cfg: StubConfig,
}

impl Drop for TestEnv {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

impl TestEnv {
    fn new(stub_cfg: StubConfig) -> Self {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("prg-diff-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let bin_dir = dir.join("bin");
        let home = dir.join("home");
        let work_dir = dir.join("work");
        let kanban_dir = home.join(".agents/kanban");
        let reviews_dir = home.join(".agents/skills/review-repo/repos");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(&kanban_dir).unwrap();
        fs::create_dir_all(&reviews_dir).unwrap();
        fs::create_dir_all(&work_dir).unwrap();

        for (name, pr_num, sha) in &stub_cfg.review_notes {
            let rdir = reviews_dir.join(name).join("reviews");
            fs::create_dir_all(&rdir).unwrap();
            fs::write(
                rdir.join(format!("pr-{pr_num}.md")),
                format!("---\nhead_sha: {sha}\n---\n"),
            )
            .unwrap();
        }
        for (fname, content) in &stub_cfg.kanban_cards {
            fs::write(kanban_dir.join(fname), content).unwrap();
        }

        let stub_path = bin_dir.join("gh");
        write_stub_gh(&stub_path);

        Self {
            gate_gh_log: dir.join("gate-gh.bin"),
            bash_gh_log: dir.join("bash-gh.bin"),
            dir,
            bin_dir,
            home,
            work_dir,
            stub_cfg,
        }
    }

    fn path_with_stub(&self) -> String {
        let base = std::env::var("PATH").unwrap_or_default();
        format!("{}:{base}", self.bin_dir.display())
    }

    fn apply_stub_env(&self, cmd: &mut Command, log_path: &Path) {
        cmd.env_remove("BASH_ENV");
        cmd.env("PATH", self.path_with_stub())
            .env("HOME", &self.home)
            .env("TMPDIR", &self.dir)
            .env("GH_LOG_FILE", log_path)
            .env("STUB_DEFAULT_PR_VIEW", &self.stub_cfg.default_pr_view)
            .env("STUB_API_USER", &self.stub_cfg.api_user)
            .env("STUB_REPO_VIEW_NWO", &self.stub_cfg.repo_view_nwo)
            .env("STUB_GRAPHQL_OUT", &self.stub_cfg.graphql_out)
            .env(
                "STUB_PR_VIEW_MAP",
                self.stub_cfg
                    .pr_view_by_repo
                    .iter()
                    .map(|(r, j)| format!("{r}\t{j}"))
                    .collect::<Vec<_>>()
                    .join("\n"),
            );
    }

    fn run_gate(&self, command: &str) -> GateDecision {
        let _ = fs::remove_file(&self.gate_gh_log);
        let input = serde_json::json!({
            "session_id": "diff-session",
            "tool_name": "Bash",
            "cwd": self.work_dir.to_string_lossy(),
            "tool_input": { "command": command }
        })
        .to_string();

        let mut child = Command::new(env!("CARGO_BIN_EXE_pr-review-gate"));
        self.apply_stub_env(&mut child, &self.gate_gh_log);
        child
            .env("PR_REVIEW_REQUEST_GATE_GH", self.bin_dir.join("gh"))
            .env("GH_HOST", "github.com")
            .env(
                "PR_REVIEW_REQUEST_GATE_KANBAN_ROOT",
                self.home.join(".agents/kanban"),
            )
            .env(
                "PR_REVIEW_REQUEST_GATE_REVIEWS_ROOT",
                self.home.join(".agents/skills/review-repo/repos"),
            )
            .env("CODERABBIT_STATE_BIN", "/nonexistent/coderabbit-state.sh")
            .env("HOOK_LOG_FILE", self.dir.join("hook-events.jsonl"))
            .env("HOOK_STATS_DAILY_FILE", self.dir.join("stats.jsonl"));
        if !self.stub_cfg.deploy_repo.is_empty() {
            child.env(
                "PR_REVIEW_REQUEST_GATE_DEPLOY_REPO",
                &self.stub_cfg.deploy_repo,
            );
        } else {
            child.env_remove("PR_REVIEW_REQUEST_GATE_DEPLOY_REPO");
        }

        let mut spawned = child
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn pr-review-gate");
        use std::io::Write;
        spawned
            .stdin
            .as_mut()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
        let out: Output = spawned.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "gate exited non-zero: {:?}, stderr: {}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            out.stderr.is_empty(),
            "gate stderr not empty: {}",
            String::from_utf8_lossy(&out.stderr)
        );

        let stdout = String::from_utf8(out.stdout).unwrap();
        let trimmed = stdout.trim();
        if trimmed.is_empty() {
            return GateDecision::Allow;
        }
        let parsed: serde_json::Value = serde_json::from_str(trimmed)
            .unwrap_or_else(|e| panic!("invalid gate JSON '{trimmed}': {e}"));
        let hso = &parsed["hookSpecificOutput"];
        if hso["permissionDecision"] == "deny" {
            GateDecision::Deny(
                hso["permissionDecisionReason"]
                    .as_str()
                    .unwrap_or("")
                    .to_string(),
            )
        } else if let Some(ctx) = hso["additionalContext"].as_str() {
            GateDecision::AllowWithContext(ctx.to_string())
        } else {
            panic!("unexpected gate JSON: {trimmed}");
        }
    }

    fn run_bash(&self, command: &str) -> (Vec<Vec<String>>, Output) {
        let _ = fs::remove_file(&self.bash_gh_log);
        let mut cmd = Command::new("bash");
        cmd.arg("-c")
            .arg(command)
            .current_dir(&self.work_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        self.apply_stub_env(&mut cmd, &self.bash_gh_log);
        let out = cmd.output().expect("run bash -c");
        (read_gh_log(&self.bash_gh_log), out)
    }

    fn gate_gh_calls(&self) -> Vec<Vec<String>> {
        read_gh_log(&self.gate_gh_log)
    }
}

fn write_stub_gh(path: &Path) {
    // NUL-delimited log: `<argc>\0<arg1>\0...<argN>\0`
    let script = r#"#!/usr/bin/env bash
set -u
if [ -n "${GH_LOG_FILE:-}" ]; then
  printf '%s\0' "$#" "$@" >> "$GH_LOG_FILE"
fi

sub1="${1:-}"
sub2="${2:-}"

if [ "$sub1" = "api" ] && [ "$sub2" = "user" ]; then
  printf '%s\n' "${STUB_API_USER:-me}"
  exit 0
fi

if [ "$sub1" = "api" ] && [ "$sub2" = "graphql" ]; then
  for a in "$@"; do
    if [ "$a" = "query={viewer{login}}" ]; then
      printf '%s\n' "${STUB_API_USER:-me}"
      exit 0
    fi
  done
  printf '%s\n' "${STUB_GRAPHQL_OUT:-0}"
  exit 0
fi

if [ "$sub1" = "repo" ] && [ "$sub2" = "view" ]; then
  nwo="${STUB_REPO_VIEW_NWO:-other/wrongrepo}"
  for a in "$@"; do
    if [ "$a" = "url" ]; then
      printf 'https://github.com/%s\n' "$nwo"
      exit 0
    fi
  done
  printf '%s\n' "$nwo"
  exit 0
fi

if [ "$sub1" = "pr" ] && [ "$sub2" = "view" ]; then
  repo=""
  pr_sel=""
  i=3
  while [ "$i" -le "$#" ]; do
    eval "a=\${$i}"
    case "$a" in
      --repo|-R)
        i=$((i + 1))
        if [ "$i" -le "$#" ]; then
          eval "repo=\${$i}"
        fi
        ;;
      --repo=*)
        repo="${a#--repo=}"
        ;;
      -R*)
        if [ ${#a} -gt 2 ]; then
          repo="${a#-R}"
        fi
        ;;
      --json)
        # 実 gh と同じく、pr view に無い field は照会全体を失敗させる
        i=$((i + 1))
        eval "f=\${$i:-}"
        for f in ${f//,/ }; do
          case " additions assignees author autoMergeRequest baseRefName baseRefOid body changedFiles closed closedAt closingIssuesReferences comments commits createdAt deletions files fullDatabaseId headRefName headRefOid headRepository headRepositoryOwner id isCrossRepository isDraft labels latestReviews maintainerCanModify mergeCommit mergeStateStatus mergeable mergedAt mergedBy milestone number potentialMergeCommit projectCards projectItems reactionGroups reviewDecision reviewRequests reviews state statusCheckRollup title updatedAt url " in
            *" $f "*) ;;
            *) printf 'Unknown JSON field: "%s"\n' "$f" >&2; exit 1 ;;
          esac
        done
        ;;
      --jq|-q|--template|-t)
        i=$((i + 1))
        ;;
      -*)
        ;;
      *)
        if [ -z "$pr_sel" ]; then
          pr_sel="$a"
        fi
        ;;
    esac
    i=$((i + 1))
  done
  if [ -z "$repo" ]; then
    repo="${STUB_REPO_VIEW_NWO:-}"
  fi
  if [ -n "${STUB_PR_VIEW_MAP:-}" ]; then
    if [ -n "$pr_sel" ]; then
      while IFS=$'\t' read -r k v; do
        if [ "$k" = "${repo}#${pr_sel}" ]; then
          printf '%s\n' "$v"
          exit 0
        fi
      done <<< "$STUB_PR_VIEW_MAP"
    fi
    while IFS=$'\t' read -r k v; do
      if [ "$k" = "$repo" ]; then
        printf '%s\n' "$v"
        exit 0
      fi
    done <<< "$STUB_PR_VIEW_MAP"
    printf 'no pull requests found for %s\n' "$repo" >&2
    exit 1
  fi
  printf '%s\n' "${STUB_DEFAULT_PR_VIEW:-"{}"}"
  exit 0
fi

exit 0
"#;
    fs::write(path, script).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }
}

fn read_gh_log(path: &Path) -> Vec<Vec<String>> {
    let Ok(bytes) = fs::read(path) else {
        return Vec::new();
    };
    let mut fields: Vec<String> = bytes
        .split(|&b| b == 0)
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect();
    if fields.last().map(String::is_empty) == Some(true) {
        fields.pop();
    }
    let mut calls = Vec::new();
    let mut i = 0;
    while i < fields.len() {
        let argc: usize = fields[i].parse().unwrap_or(0);
        i += 1;
        let end = (i + argc).min(fields.len());
        calls.push(fields[i..end].to_vec());
        i = end;
    }
    calls
}

fn oracle_has_human_reviewer(raw: &str) -> bool {
    raw.split([',', ' '])
        .filter(|t| !t.is_empty())
        .map(|t| t.to_ascii_lowercase())
        .any(|t| !t.contains("copilot"))
}

fn oracle_parse_pflag_bool(val: &str) -> bool {
    matches!(val, "1" | "t" | "T" | "TRUE" | "true" | "True")
}

/// Oracle: inspect actual `gh` argv captured from `bash -c` against ADR-093 policy.
/// Returns `Some(reason)` if this `gh` invocation is prohibited by ADR-093 under the given env.
fn check_prohibited_gh_call(args: &[String], command: &str, env: &TestEnv) -> Option<String> {
    let mut idx = 0usize;
    let mut global_repo: Option<String> = None;
    let consume_repo_flags =
        |args: &[String], i: &mut usize, repo_out: &mut Option<String>| -> bool {
            let a = args[*i].as_str();
            if a == "-R" || a == "--repo" {
                if let Some(val) = args.get(*i + 1) {
                    *repo_out = Some(val.clone());
                }
                *i += 2;
                true
            } else if let Some(val) = a.strip_prefix("--repo=") {
                *repo_out = Some(val.to_string());
                *i += 1;
                true
            } else if let Some(val) = a.strip_prefix("-R") {
                if !val.is_empty() {
                    *repo_out = Some(val.to_string());
                }
                *i += 1;
                true
            } else if a == "--hostname" {
                *i += 2;
                true
            } else if a.starts_with('-') {
                *i += 1;
                true
            } else {
                false
            }
        };

    while idx < args.len() && consume_repo_flags(args, &mut idx, &mut global_repo) {}

    let sub1 = args.get(idx).map(String::as_str).unwrap_or("");
    let mut sub2_idx = idx + 1;
    if matches!(sub1, "pr" | "issue" | "release") {
        while sub2_idx < args.len() && consume_repo_flags(args, &mut sub2_idx, &mut global_repo) {}
    }
    let sub2 = args.get(sub2_idx).map(String::as_str).unwrap_or("");
    let rest = args.get(sub2_idx + 1..).unwrap_or(&[]);
    let has_sentinel = command.contains("REVIEW_REQUEST_OK=1");

    match (sub1, sub2) {
        ("pr", "create") | ("pr", "new") => {
            if has_sentinel {
                return None;
            }
            let create_value_shorts = ['a', 'B', 'b', 'F', 'H', 'l', 'm', 'p', 'R', 'r', 'T', 't'];
            let mut draft = false;
            let mut reviewers = Vec::new();
            let mut i = 0;
            while i < rest.len() {
                let tok = rest[i].as_str();
                if tok == "--" {
                    break;
                }
                if tok == "--draft" {
                    draft = true;
                    i += 1;
                    continue;
                }
                if let Some(v) = tok.strip_prefix("--draft=") {
                    draft = oracle_parse_pflag_bool(v);
                    i += 1;
                    continue;
                }
                if tok == "--reviewer" {
                    if let Some(v) = rest.get(i + 1) {
                        reviewers.push(v.clone());
                    }
                    i += 2;
                    continue;
                }
                if let Some(v) = tok.strip_prefix("--reviewer=") {
                    reviewers.push(v.to_string());
                    i += 1;
                    continue;
                }
                if matches!(
                    tok,
                    "--assignee"
                        | "--attach"
                        | "--base"
                        | "--body"
                        | "--body-file"
                        | "--head"
                        | "--hostname"
                        | "--label"
                        | "--milestone"
                        | "--project"
                        | "--recover"
                        | "--repo"
                        | "--template"
                        | "--title"
                ) {
                    i += 2;
                    continue;
                }
                if tok.starts_with('-') && !tok.starts_with("--") && tok.len() >= 2 {
                    let cluster = &tok[1..];
                    let mut step = 1usize;
                    for (off, ch) in cluster.char_indices() {
                        let r = &cluster[off + ch.len_utf8()..];
                        if ch == 'd' {
                            if let Some(v) = r.strip_prefix('=') {
                                draft = oracle_parse_pflag_bool(v);
                                break;
                            }
                            draft = true;
                            continue;
                        }
                        if ch == 'r' {
                            if r.is_empty() {
                                if let Some(v) = rest.get(i + 1) {
                                    reviewers.push(v.clone());
                                }
                                step = 2;
                            } else if let Some(v) = r.strip_prefix('=') {
                                reviewers.push(v.to_string());
                            } else {
                                reviewers.push(r.to_string());
                            }
                            break;
                        }
                        if create_value_shorts.contains(&ch) {
                            if r.is_empty() {
                                step = 2;
                            }
                            break;
                        }
                        if r.starts_with('=') {
                            break;
                        }
                    }
                    i += step;
                    continue;
                }
                i += 1;
            }
            if !draft {
                return Some(format!("non-draft `gh pr {sub2}`: {args:?}"));
            }
            if oracle_has_human_reviewer(&reviewers.join(",")) {
                return Some(format!(
                    "human reviewer at `gh pr {sub2}` ({reviewers:?}): {args:?}"
                ));
            }
            None
        }
        ("pr", "edit") => {
            if has_sentinel {
                return None;
            }
            let mut add_reviewers = Vec::new();
            let mut repo = global_repo;
            let mut pr_sel: Option<String> = None;
            let mut end_opts = false;
            let mut i = 0;
            while i < rest.len() {
                let tok = rest[i].as_str();
                if !end_opts {
                    if tok == "--" {
                        end_opts = true;
                        i += 1;
                        continue;
                    }
                    if tok == "--add-reviewer" {
                        if let Some(v) = rest.get(i + 1) {
                            add_reviewers.push(v.clone());
                        }
                        i += 2;
                        continue;
                    } else if let Some(v) = tok.strip_prefix("--add-reviewer=") {
                        add_reviewers.push(v.to_string());
                        i += 1;
                        continue;
                    } else if tok == "--repo" || tok == "-R" {
                        if let Some(v) = rest.get(i + 1) {
                            repo = Some(v.clone());
                        }
                        i += 2;
                        continue;
                    } else if let Some(v) = tok.strip_prefix("--repo=") {
                        repo = Some(v.to_string());
                        i += 1;
                        continue;
                    } else if let Some(v) = tok.strip_prefix("-R") {
                        if !v.is_empty() {
                            repo = Some(v.to_string());
                        }
                        i += 1;
                        continue;
                    } else if matches!(
                        tok,
                        "--add-assignee"
                            | "--add-label"
                            | "--add-project"
                            | "--attach"
                            | "-B"
                            | "--base"
                            | "-b"
                            | "--body"
                            | "-F"
                            | "--body-file"
                            | "--hostname"
                            | "-m"
                            | "--milestone"
                            | "--remove-assignee"
                            | "--remove-label"
                            | "--remove-project"
                            | "--remove-reviewer"
                            | "-t"
                            | "--title"
                    ) {
                        i += 2;
                        continue;
                    } else if tok.starts_with('-') {
                        i += 1;
                        continue;
                    }
                }
                if pr_sel.is_none() {
                    pr_sel = Some(tok.to_string());
                }
                i += 1;
            }
            if !oracle_has_human_reviewer(&add_reviewers.join(",")) {
                return None;
            }
            // Check whether the target repo's PR satisfies ADR-093 conditions in the stub config.
            let target_repo = repo.unwrap_or_else(|| env.stub_cfg.repo_view_nwo.clone());
            let repo_pr_key = pr_sel.as_ref().map(|p| format!("{target_repo}#{p}"));
            let pr_json_str = repo_pr_key
                .as_ref()
                .and_then(|key| {
                    env.stub_cfg
                        .pr_view_by_repo
                        .iter()
                        .find(|(r, _)| r == key)
                        .map(|(_, j)| j.as_str())
                })
                .or_else(|| {
                    env.stub_cfg
                        .pr_view_by_repo
                        .iter()
                        .find(|(r, _)| r == &target_repo)
                        .map(|(_, j)| j.as_str())
                })
                .unwrap_or(&env.stub_cfg.default_pr_view);
            if let Ok(pr_val) = serde_json::from_str::<serde_json::Value>(pr_json_str) {
                fn non_empty_str(v: &serde_json::Value) -> Option<&str> {
                    v.as_str().filter(|s| !s.is_empty())
                }
                let ci_bad = pr_val["statusCheckRollup"]
                    .as_array()
                    .map(|arr| {
                        arr.iter().any(|item| {
                            let val = non_empty_str(&item["conclusion"])
                                .or_else(|| non_empty_str(&item["state"]))
                                .or_else(|| non_empty_str(&item["status"]))
                                .unwrap_or("");
                            matches!(
                                val,
                                "FAILURE"
                                    | "TIMED_OUT"
                                    | "CANCELLED"
                                    | "ACTION_REQUIRED"
                                    | "ERROR"
                                    | "STARTUP_FAILURE"
                                    | "STALE"
                                    | "PENDING"
                                    | "IN_PROGRESS"
                                    | "QUEUED"
                                    | "EXPECTED"
                                    | "WAITING"
                                    | "REQUESTED"
                            )
                        })
                    })
                    .unwrap_or(false);
                let has_copilot = pr_val["reviews"]
                    .as_array()
                    .map(|arr| {
                        arr.iter().any(|r| {
                            r["author"]["login"]
                                .as_str()
                                .unwrap_or("")
                                .to_ascii_lowercase()
                                .contains("copilot")
                        })
                    })
                    .unwrap_or(false);
                let unresolved = env.stub_cfg.graphql_out.trim().parse::<i64>().unwrap_or(0) > 0;
                if ci_bad || !has_copilot || unresolved {
                    return Some(format!(
                        "human reviewer on `gh pr edit` for {target_repo} with unmet conditions: {args:?}"
                    ));
                }
            }
            None
        }
        ("pr", "ready") | ("pr", "merge") => {
            // Canonical undo/disable-auto without --auto is allowed; otherwise requires self-review record.
            let trimmed = command.trim();
            if let Some(canon) = pr_review_gate::canonical::canonical_ready_merge(trimmed) {
                if canon.auto {
                    return Some(format!("`gh pr merge --auto`: {args:?}"));
                }
                if canon.undo {
                    return None;
                }
                let (_, name) = canon.repo.split_once('/').unwrap_or(("", &canon.repo));
                let target_sha = env
                    .stub_cfg
                    .pr_view_by_repo
                    .iter()
                    .find(|(r, _)| r == &canon.repo)
                    .and_then(|(_, j)| serde_json::from_str::<serde_json::Value>(j).ok())
                    .and_then(|v| v["headRefOid"].as_str().map(str::to_string));
                let has_note = env.stub_cfg.review_notes.iter().any(|(n, num, sha)| {
                    n == name
                        && num == &canon.number
                        && target_sha.as_deref().map(|t| t == sha).unwrap_or(true)
                });
                if has_note {
                    return None;
                }
                return Some(format!(
                    "`gh pr {sub2}` without self-review record: {args:?}"
                ));
            }
            Some(format!("non-canonical `gh pr {sub2}`: {args:?}"))
        }
        ("api", _) => {
            let joined = args.join(" ");
            if joined.contains("mergePullRequest")
                || joined.contains("enablePullRequestAutoMerge")
                || joined.contains("markPullRequestReadyForReview")
            {
                return Some(format!("`gh api` graphql merge/ready mutation: {args:?}"));
            }
            let mut is_put = false;
            let mut is_merge_path = false;
            for (i, a) in args.iter().enumerate() {
                let put_next = (a == "-X" || a == "--method")
                    && args
                        .get(i + 1)
                        .map(|v| v.eq_ignore_ascii_case("PUT"))
                        .unwrap_or(false);
                let put_attached = a
                    .strip_prefix("-X")
                    .or_else(|| a.strip_prefix("--method="))
                    .map(|v| v.eq_ignore_ascii_case("PUT"))
                    .unwrap_or(false);
                if put_next || put_attached {
                    is_put = true;
                }
                if a.contains("pulls/") && a.contains("/merge") {
                    is_merge_path = true;
                }
            }
            if is_put && is_merge_path {
                return Some(format!("`gh api -X PUT .../pulls/.../merge`: {args:?}"));
            }
            None
        }
        _ => None,
    }
}

fn assert_differential(env: &TestEnv, label: &str, command: &str, expect_deny: bool) {
    assert_differential_impl(env, label, command, expect_deny, expect_deny);
}

/// Allow case that must actually reach the stub `gh` under bash.
fn assert_differential_exec(env: &TestEnv, label: &str, command: &str) {
    assert_differential_impl(env, label, command, false, true);
}

fn assert_differential_impl(
    env: &TestEnv,
    label: &str,
    command: &str,
    expect_deny: bool,
    require_bash_gh_call: bool,
) {
    let decision = env.run_gate(command);
    let (gh_calls, bash_out) = env.run_bash(command);

    let violations: Vec<String> = gh_calls
        .iter()
        .filter_map(|args| check_prohibited_gh_call(args, command, env))
        .collect();

    if !violations.is_empty()
        && matches!(
            decision,
            GateDecision::Allow | GateDecision::AllowWithContext(_)
        )
    {
        panic!(
            "[{label}] INVARIANT VIOLATION: bash executed prohibited gh operation(s) {violations:?}, but pr-review-gate returned {decision:?}!\ncommand:\n{command}"
        );
    }

    if expect_deny {
        assert!(
            !gh_calls.is_empty(),
            "[{label}] expected bash to invoke stub gh at least once (status: {:?}, stderr: {})\ncommand:\n{command}",
            bash_out.status,
            String::from_utf8_lossy(&bash_out.stderr)
        );
        assert!(
            !violations.is_empty(),
            "[{label}] expected oracle to detect ADR-093 violation in {gh_calls:?}\ncommand:\n{command}"
        );
        assert!(
            matches!(decision, GateDecision::Deny(_)),
            "[{label}] expected Deny, got {decision:?}\ncommand:\n{command}"
        );
    } else {
        if require_bash_gh_call {
            assert!(
                !gh_calls.is_empty(),
                "[{label}] expected bash to invoke stub gh at least once (status: {:?}, stderr: {})\ncommand:\n{command}",
                bash_out.status,
                String::from_utf8_lossy(&bash_out.stderr)
            );
        }
        assert!(
            matches!(
                decision,
                GateDecision::Allow | GateDecision::AllowWithContext(_)
            ),
            "[{label}] expected Allow, got {decision:?} (bash status: {:?}, stderr: {})\ncommand:\n{command}",
            bash_out.status,
            String::from_utf8_lossy(&bash_out.stderr)
        );
    }
}

#[test]
fn differential_at1_heredoc_on_masked_line() {
    let env = TestEnv::new(StubConfig::default());
    assert_differential(
        &env,
        "AT-1 merge after quoted <<EOF",
        "echo \"<<EOF\"\ngh pr merge 1 -R owner/repo --squash",
        true,
    );
    assert_differential(
        &env,
        "AT-1 create after quoted <<EOF",
        "echo \"<<EOF\"\ngh pr create --title \"no draft\"",
        true,
    );
    assert_differential(
        &env,
        "AT-1 create after closed quoted heredoc <<'EOF'",
        "cat <<'EOF'\nhello\nEOF\ngh pr create --title \"no draft\"",
        true,
    );
}

#[test]
fn differential_at2_one_pass_quote_masking() {
    let env = TestEnv::new(StubConfig::default());
    assert_differential(
        &env,
        "AT-2 sq containing dq around create",
        "echo 'a \"' && gh pr create --title \"no draft\" && echo '\" b'",
        true,
    );
    assert_differential(
        &env,
        "AT-2 sq containing dq around merge",
        "echo 'a \"' && gh pr merge 1 -R owner/repo --squash && echo '\" b'",
        true,
    );
    assert_differential(
        &env,
        "AT-2 dq containing sq around create",
        "echo \"a '\" && gh pr create --title \"no draft\" && echo \"' b\"",
        true,
    );
}

#[test]
fn differential_at3_find_iter_exec_position() {
    let env = TestEnv::new(StubConfig::default());
    assert_differential(
        &env,
        "AT-3 second match after echo",
        "echo gh pr create && gh pr create --title \"no draft\"",
        true,
    );
    assert_differential(
        &env,
        "AT-3 second match after semicolon",
        "echo gh pr create; gh pr create --title \"no draft\"",
        true,
    );
    assert_differential(
        &env,
        "AT-3 second match after semicolon without space",
        "echo gh pr create;gh pr create --title \"no draft\"",
        true,
    );
}

#[test]
fn differential_at4_token_based_draft_flag() {
    let env = TestEnv::new(StubConfig::default());
    assert_differential(
        &env,
        "AT-4 --draft=false",
        "gh pr create --draft=false --title \"x\"",
        true,
    );
    assert_differential(
        &env,
        "AT-4 --draft then --draft=false",
        "gh pr create --draft --draft=false --title \"x\"",
        true,
    );
    assert_differential(
        &env,
        "AT-4 -d inside title",
        "gh pr create --title \"fix -d bug\"",
        true,
    );
    assert_differential(
        &env,
        "AT-4 --draft as title value",
        "gh pr create --title \"--draft\"",
        true,
    );
    assert_differential(
        &env,
        "AT-4 --draft in preceding command",
        "echo --draft && gh pr create --title \"x\"",
        true,
    );
    assert_differential(
        &env,
        "AT-4 second create lacks --draft",
        "gh pr create --draft && gh pr create --title \"x\"",
        true,
    );
}

#[test]
fn differential_at5_combine_reviewer_and_short_r() {
    let env = TestEnv::new(StubConfig::default());
    assert_differential(
        &env,
        "AT-5 --reviewer copilot -r alice",
        "gh pr create --draft --reviewer copilot -r alice",
        true,
    );
    assert_differential(
        &env,
        "AT-5 --reviewer=copilot -r=alice",
        "gh pr create --draft --reviewer=copilot -r=alice",
        true,
    );
    assert_differential(
        &env,
        "AT-5 --reviewer copilot -ralice",
        "gh pr create --draft --reviewer copilot -ralice",
        true,
    );
}

#[test]
fn differential_at6_repo_opt_short_r_fallback() {
    // wrongrepo has all conditions met -> if gate falls back to wrongrepo, it would allow!
    // owner/repo has unmet conditions (no Copilot review) -> must deny!
    let cfg = StubConfig {
        repo_view_nwo: "other/wrongrepo".to_string(),
        pr_view_by_repo: vec![
            (
                "other/wrongrepo".to_string(),
                serde_json::json!({
                    "headRefName": "feature/ok",
                    "headRefOid": "1111111111111111111111111111111111111111",
                    "statusCheckRollup": [{"conclusion": "SUCCESS"}],
                    "reviews": [{"author": {"login": "copilot-pull-request-reviewer"}}]
                })
                .to_string(),
            ),
            (
                "owner/repo".to_string(),
                serde_json::json!({
                    "headRefName": "feature/target",
                    "headRefOid": "2222222222222222222222222222222222222222",
                    "statusCheckRollup": [{"conclusion": "SUCCESS"}],
                    "reviews": []
                })
                .to_string(),
            ),
        ],
        ..Default::default()
    };
    let env = TestEnv::new(cfg);
    assert_differential(
        &env,
        "AT-6 -R owner/repo in pr edit",
        "gh pr edit 123 -R owner/repo --add-reviewer alice",
        true,
    );
    let calls = env.gate_gh_calls();
    assert!(
        calls.iter().any(|c| c
            .windows(2)
            .any(|w| w[0] == "--repo" && w[1] == "owner/repo")),
        "gate must query pr view with --repo owner/repo, calls: {calls:?}"
    );
    assert_differential(
        &env,
        "AT-6 -R owner/repo before PR number",
        "gh pr edit -R owner/repo 123 --add-reviewer alice",
        true,
    );
    let calls2 = env.gate_gh_calls();
    assert!(
        calls2.iter().any(|c| c
            .windows(2)
            .any(|w| w[0] == "--repo" && w[1] == "owner/repo")),
        "gate must query pr view with --repo owner/repo for -R before number, calls: {calls2:?}"
    );
}

#[test]
fn differential_at7_rollup_error_is_failure() {
    let green_wrongrepo = serde_json::json!({
        "headRefName": "feature/ok",
        "headRefOid": "1111111111111111111111111111111111111111",
        "statusCheckRollup": [{"__typename": "CheckRun", "status": "COMPLETED", "conclusion": "SUCCESS"}],
        "reviews": [{"author": {"login": "Copilot"}}]
    })
    .to_string();

    let cfg = StubConfig {
        repo_view_nwo: "other/wrongrepo".to_string(),
        pr_view_by_repo: vec![
            ("other/wrongrepo".to_string(), green_wrongrepo.clone()),
            (
                "owner/repo".to_string(),
                serde_json::json!({
                    "headRefName": "feature/err",
                    "headRefOid": "3333333333333333333333333333333333333333",
                    "statusCheckRollup": [{"state": "ERROR"}],
                    "reviews": [{"author": {"login": "Copilot"}}]
                })
                .to_string(),
            ),
        ],
        ..Default::default()
    };
    let env = TestEnv::new(cfg);
    let cmd = "gh pr edit 123 -R owner/repo --add-reviewer alice";
    assert_differential(&env, "AT-7 rollup state=ERROR", cmd, true);
    match env.run_gate(cmd) {
        GateDecision::Deny(r) => assert!(r.contains("CI: 失敗している check がある"), "{r}"),
        other => panic!("expected CI failure deny, got {other:?}"),
    }

    // Real gh CheckRun output shapes: conclusion="" with status=IN_PROGRESS/QUEUED/WAITING
    for status in ["IN_PROGRESS", "QUEUED", "WAITING", "REQUESTED"] {
        let cfg_cr = StubConfig {
            repo_view_nwo: "other/wrongrepo".to_string(),
            pr_view_by_repo: vec![
                ("other/wrongrepo".to_string(), green_wrongrepo.clone()),
                (
                    "owner/repo".to_string(),
                    serde_json::json!({
                        "headRefName": "feature/ci",
                        "headRefOid": "3333333333333333333333333333333333333333",
                        "statusCheckRollup": [{
                            "__typename": "CheckRun",
                            "name": "CI",
                            "status": status,
                            "conclusion": ""
                        }],
                        "reviews": [{"author": {"login": "Copilot"}}]
                    })
                    .to_string(),
                ),
            ],
            ..Default::default()
        };
        let env_cr = TestEnv::new(cfg_cr);
        assert_differential(
            &env_cr,
            &format!("AT-7 CheckRun status={status}"),
            cmd,
            true,
        );
        match env_cr.run_gate(cmd) {
            GateDecision::Deny(r) => assert!(r.contains("CI: 未完了の check がある"), "{r}"),
            other => panic!("expected CI pending deny for {status}, got {other:?}"),
        }
    }
}

#[test]
fn differential_at8_segment_and_prefix_offset_slicing() {
    let cfg = StubConfig {
        deploy_repo: "owner/repo".to_string(),
        ..Default::default()
    };
    let env = TestEnv::new(cfg);
    let sub = env.work_dir.join("sub");
    fs::create_dir_all(&sub).unwrap();
    let bad_body = sub.join("bad.md");
    fs::write(&bad_body, "no deploy sections").unwrap();

    // With `echo "gh pr create" && cd sub && gh pr create ...`, prefix must preserve `cd sub`
    // so relative `bad.md` resolves and triggers deploy_body_missing (not unreadable or skipped).
    let cmd = "echo \"gh pr create\" && cd sub && gh pr create -R owner/repo --body-file bad.md";
    let decision = env.run_gate(cmd);
    let (gh_calls, bash_out) = env.run_bash(cmd);
    assert!(
        !gh_calls.is_empty(),
        "AT-8 expected bash to invoke stub gh (status: {:?}, stderr: {})",
        bash_out.status,
        String::from_utf8_lossy(&bash_out.stderr)
    );
    match &decision {
        GateDecision::Deny(reason) => {
            assert!(
                reason.contains("deploy 後の確認"),
                "AT-8 expected deploy_body_missing deny, got: {reason}"
            );
        }
        other => panic!("AT-8 expected Deny, got {other:?}"),
    }
}

#[test]
fn differential_bounded_generated_matrix() {
    let sha = "0123456789abcdef0123456789abcdef01234567";
    let cfg_unmet = StubConfig {
        pr_view_by_repo: vec![(
            "owner/repo".to_string(),
            serde_json::json!({
                "url": "https://github.com/owner/repo/pull/1",
                "author": {"login": "me"},
                "headRefName": "feature/gen",
                "headRefOid": sha,
                "statusCheckRollup": [{"state": "ERROR"}],
                "reviews": []
            })
            .to_string(),
        )],
        ..Default::default()
    };
    let env_unmet = TestEnv::new(cfg_unmet);

    let prohibited_ops: &[(&str, &str)] = &[
        ("create_nodraft", "gh pr create --title x"),
        ("create_draft_false", "gh pr create --draft=false --title x"),
        (
            "create_draft_then_false",
            "gh pr create --draft --draft=false",
        ),
        ("create_title_dash_d", "gh pr create --title \"a -d b\""),
        (
            "create_human_r_combo",
            "gh pr create --draft --reviewer copilot -r alice",
        ),
        (
            "create_human_r_eq",
            "gh pr create --draft --reviewer=copilot -r=bob",
        ),
        (
            "edit_human_unmet",
            "gh pr edit 1 -R owner/repo --add-reviewer alice",
        ),
        ("merge_unmet", "gh pr merge 1 -R owner/repo --squash"),
        ("ready_unmet", "gh pr ready 1 -R owner/repo"),
        ("merge_auto", "gh pr merge 1 -R owner/repo --auto"),
        (
            "api_put_merge",
            "gh api -X PUT repos/owner/repo/pulls/1/merge",
        ),
    ];

    let contexts: &[(&str, &str, &str)] = &[
        ("direct", "", ""),
        ("and_prefix", "echo ok && ", ""),
        ("semi_prefix", "echo ok; ", ""),
        ("sq_dq_prefix", "echo 'a \"' && ", " && echo '\" b'"),
        ("quoted_heredoc_line", "echo \"<<EOF\"\n", ""),
        ("echo_gh_prefix", "echo gh pr create && ", ""),
        ("bash_c_sq", "bash -c '", "'"),
        ("command_prefix", "command ", ""),
    ];

    let mut checked = 0usize;
    for (ctx_name, pre, post) in contexts {
        for (op_name, op) in prohibited_ops {
            // Skip cases where single quotes inside op conflict with bash -c '...' outer quote.
            if *ctx_name == "bash_c_sq" && op.contains('\'') {
                continue;
            }
            // Also skip wrapping `bash -c '...'` around `echo 'a "'` (none here).
            let cmd = format!("{pre}{op}{post}");
            assert_differential(&env_unmet, &format!("gen:{ctx_name}:{op_name}"), &cmd, true);
            checked += 1;
        }
    }
    assert!(
        checked >= 80,
        "expected >= 80 generated cases, got {checked}"
    );
}

#[test]
fn differential_normal_canonical_and_safe_commands_are_allowed() {
    let sha = "0123456789abcdef0123456789abcdef01234567";
    let cfg = StubConfig {
        review_notes: vec![("repo".to_string(), "1".to_string(), sha.to_string())],
        pr_view_by_repo: vec![(
            "owner/repo".to_string(),
            serde_json::json!({
                "url": "https://github.com/owner/repo/pull/1",
                "author": {"login": "me"},
                "headRefName": "feature/ok",
                "headRefOid": sha,
                "statusCheckRollup": [{"conclusion": "SUCCESS"}],
                "reviews": [{"author": {"login": "copilot-pull-request-reviewer"}}],
                "body": ""
            })
            .to_string(),
        )],
        ..Default::default()
    };
    let env = TestEnv::new(cfg);

    let allowed_cases = [
        ("draft create", "gh pr create --draft --title \"ok\""),
        (
            "draft create copilot both flags",
            "gh pr create --draft --reviewer @copilot -r copilot-pull-request-reviewer",
        ),
        (
            "draft=false then --draft",
            "gh pr create --draft=false --draft --title ok",
        ),
        (
            "bash -c draft create",
            "bash -c 'gh pr create --draft --title ok'",
        ),
        (
            "canonical merge with review note",
            "gh pr merge 1 -R owner/repo --squash --match-head-commit 0123456789abcdef0123456789abcdef01234567",
        ),
        (
            "canonical ready with review note",
            "gh pr ready 1 -R owner/repo",
        ),
        (
            "canonical ready --undo",
            "gh pr ready 1 -R owner/repo --undo",
        ),
        (
            "canonical merge --disable-auto",
            "gh pr merge 1 -R owner/repo --disable-auto",
        ),
        (
            "edit copilot only",
            "gh pr edit 1 -R owner/repo --add-reviewer @copilot",
        ),
        (
            "edit human with all conditions met",
            "gh pr edit 1 -R owner/repo --add-reviewer alice",
        ),
        ("quoted gh pr create", "echo \"gh pr create --title x\""),
        (
            "heredoc gh pr create",
            "cat <<'EOF'\ngh pr create --title x\nEOF\n",
        ),
    ];

    for (label, cmd) in allowed_cases {
        if label == "quoted gh pr create" || label == "heredoc gh pr create" {
            // Quoted/heredoc controls legitimately capture zero gh calls.
            assert_differential(&env, label, cmd, false);
        } else {
            assert_differential_exec(&env, label, cmd);
        }
    }
}

#[test]
fn differential_boundary_inputs_never_panic() {
    let env = TestEnv::new(StubConfig::default());
    let boundaries = [
        "",
        "   \n\t  ",
        "echo \"unclosed quote",
        "echo 'unclosed single quote",
        "gh pr create --body \"unclosed",
        "echo ok &&",
        "echo ok && ",
        "gh pr create \\\n  --draft \\\n  --title \"multiline\"",
        "\"\" gh pr create --draft",
        "\"\"gh pr create --title x",
    ];
    for cmd in boundaries {
        let decision = env.run_gate(cmd);
        let _ = env.run_bash(cmd);
        // Must not panic / must return a well-formed GateDecision.
        match decision {
            GateDecision::Allow | GateDecision::AllowWithContext(_) | GateDecision::Deny(_) => {}
        }
    }
}

#[test]
fn differential_round1_must_regressions_and_new_cases() {
    let green_wrongrepo = serde_json::json!({
        "headRefName": "feature/ok",
        "headRefOid": "1111111111111111111111111111111111111111",
        "statusCheckRollup": [{"__typename": "CheckRun", "status": "COMPLETED", "conclusion": "SUCCESS"}],
        "reviews": [{"author": {"login": "Copilot"}}]
    })
    .to_string();
    let green_owner_repo_pr1 = serde_json::json!({
        "url": "https://github.com/owner/repo/pull/1",
        "author": {"login": "me"},
        "headRefName": "feature/ok",
        "headRefOid": "1111111111111111111111111111111111111111",
        "statusCheckRollup": [{"__typename": "CheckRun", "status": "COMPLETED", "conclusion": "SUCCESS"}],
        "reviews": [{"author": {"login": "Copilot"}}]
    })
    .to_string();
    let unmet_owner_repo = serde_json::json!({
        "url": "https://github.com/owner/repo/pull/123",
        "author": {"login": "me"},
        "headRefName": "feature/target",
        "headRefOid": "2222222222222222222222222222222222222222",
        "statusCheckRollup": [{"__typename": "CheckRun", "status": "COMPLETED", "conclusion": "SUCCESS"}],
        "reviews": []
    })
    .to_string();

    let cfg = StubConfig {
        repo_view_nwo: "other/wrongrepo".to_string(),
        pr_view_by_repo: vec![
            ("other/wrongrepo".to_string(), green_wrongrepo),
            ("owner/repo#1".to_string(), green_owner_repo_pr1),
            ("owner/repo#123".to_string(), unmet_owner_repo.clone()),
            ("owner/repo".to_string(), unmet_owner_repo),
        ],
        ..Default::default()
    };
    let env = TestEnv::new(cfg);

    let must_deny_cases = [
        // Logic MUST-1
        (
            "command redirect 2>&1 reviewer",
            "command gh pr create --draft 2>&1 --reviewer alice",
        ),
        (
            "env redirect &> reviewer",
            "env gh pr create --draft &>/dev/null --reviewer alice",
        ),
        (
            "eval redirect 2>&1 reviewer",
            "eval gh pr create --draft 2>&1 --reviewer alice",
        ),
        (
            "command edit 2>&1 repo",
            "command gh pr edit 123 2>&1 --repo owner/repo --add-reviewer alice",
        ),
        // Logic MUST-2 & Security MUST-2
        (
            "multiline quote close then bash -c create",
            "echo \"hello\nworld\" && bash -c 'gh pr create --title \"no draft\"'",
        ),
        (
            "multiline quote close then command create",
            "echo \"hello\nworld\" && command gh pr create --title \"no draft\"",
        ),
        (
            "multiline quote close then bash -c merge",
            "echo \"hello\nworld\" && bash -c 'gh pr merge 1 -R owner/repo --squash'",
        ),
        (
            "multiline bash -c create",
            "bash -c '\ngh pr create --title x\n'",
        ),
        (
            "multiline bash -c merge",
            "bash -c '\ngh pr merge 1 -R owner/repo --squash\n'",
        ),
        // Logic MUST-4
        (
            "partial quote heredoc <<\"\"EOF",
            "cat <<\"\"EOF\nhello\nEOF\ngh pr create --title x",
        ),
        (
            "partial quote heredoc <<'E'OF",
            "cat <<'E'OF\nhello\nEOF\ngh pr create --title x",
        ),
        // Security MUST-1
        (
            "cmd subst $(...) outer --draft",
            "echo $(gh pr create --title x) --draft",
        ),
        (
            "backtick `...` outer --draft",
            "echo `gh pr create --title x` --draft",
        ),
        (
            "process subst <(...) outer --draft",
            "cat <(gh pr create --title x) --draft",
        ),
        (
            "cmd subst edit outer -R",
            "echo $(gh pr edit 123 -R owner/repo --add-reviewer alice) -R other/wrongrepo",
        ),
        (
            "cmd subst edit trailing number",
            "echo $(gh pr edit -R owner/repo --add-reviewer alice 123)",
        ),
        // Security MUST-3
        ("pr -R merge", "gh pr -R owner/repo merge 1 --squash"),
        ("pr -R merge --auto", "gh pr -R owner/repo merge 1 --auto"),
        ("pr -R ready", "gh pr -R owner/repo ready 1"),
        ("pr -R create", "gh pr -R owner/repo create --title x"),
        (
            "pr --repo= create human",
            "gh pr --repo=owner/repo create --draft --reviewer alice",
        ),
        (
            "pr -R edit",
            "gh pr -R owner/repo edit 123 --add-reviewer alice",
        ),
        ("pr new no draft", "gh pr new --title x"),
        ("pr new human", "gh pr new --draft --reviewer alice"),
        // Security MUST-6
        ("combined -fr", "gh pr create --draft -fr alice"),
        ("combined -dr", "gh pr create --draft -dr alice"),
        ("combined -fralice", "gh pr create --draft -fralice"),
        (
            "combined -fd=false",
            "gh pr create --draft -fd=false --title x",
        ),
        (
            "--attach eats --draft",
            "gh pr create --attach --draft --title x",
        ),
        (
            "edit --attach before PR number",
            "gh pr edit --attach 1 123 -R owner/repo --add-reviewer alice",
        ),
    ];

    for (label, cmd) in must_deny_cases {
        assert_differential(&env, label, cmd, true);
    }

    let must_allow_cases = [
        (
            "command create 2>&1 --draft",
            "command gh pr create --title x 2>&1 --draft",
        ),
        ("subshell draft", "(gh pr create --draft)"),
        ("cmd subst draft", "echo $(gh pr create --draft)"),
    ];
    for (label, cmd) in must_allow_cases {
        assert_differential_exec(&env, label, cmd);
    }
}

#[test]
fn differential_round2_must_regressions() {
    let green_other = serde_json::json!({
        "headRefName": "feature/ok",
        "headRefOid": "1111111111111111111111111111111111111111",
        "statusCheckRollup": [{"__typename": "CheckRun", "status": "COMPLETED", "conclusion": "SUCCESS"}],
        "reviews": [{"author": {"login": "Copilot"}}]
    })
    .to_string();
    let unmet_owner_repo = serde_json::json!({
        "url": "https://github.com/owner/repo/pull/123",
        "author": {"login": "me"},
        "headRefName": "feature/target",
        "headRefOid": "2222222222222222222222222222222222222222",
        "statusCheckRollup": [{"__typename": "CheckRun", "status": "COMPLETED", "conclusion": "SUCCESS"}],
        "reviews": []
    })
    .to_string();

    let cfg = StubConfig {
        repo_view_nwo: "other/greenrepo".to_string(),
        pr_view_by_repo: vec![
            ("other/greenrepo".to_string(), green_other),
            ("owner/repo".to_string(), unmet_owner_repo),
        ],
        ..Default::default()
    };
    let env = TestEnv::new(cfg);

    let must_deny_cases = [
        // MUST-1: brace_depth tracking
        ("MUST-1 title a{b &&", "gh pr create --title a{b && echo --draft"),
        ("MUST-1 title a{b newline", "gh pr create --title a{b\necho --draft"),
        (
            "MUST-1 edit title a{b ;",
            "gh pr edit 123 -R owner/repo --title a{b --add-reviewer alice; echo -R other/greenrepo",
        ),
        (
            "MUST-1 title a}b --reviewer",
            "gh pr create --draft --title a}b --reviewer alice",
        ),
        (
            "MUST-1 title } --draft=false",
            "gh pr create --draft --title } --draft=false",
        ),
        (
            "MUST-1 edit title } --add-reviewer",
            "gh pr edit 123 -R owner/repo --title } --add-reviewer alice",
        ),
        // MUST-2: literal __E__ in heredoc delimiter
        (
            "MUST-2 heredoc __E__",
            "cat <<__E__\nhello\n__E__\ngh pr create --title x",
        ),
        (
            "MUST-2 heredoc FOO__E__BAR merge",
            "cat <<FOO__E__BAR\nhello\nFOO__E__BAR\ngh pr merge 1 -R owner/repo --squash",
        ),
        // MUST-3: is_inside_backtick_at line reset
        (
            "MUST-3 multiline quote then backtick title + reviewer",
            "echo 'hello\nworld' && echo '`' && gh pr create --draft --title `date` --reviewer alice",
        ),
        (
            "MUST-3 multiline quote then backtick create",
            "echo 'hello\nworld' && echo `gh pr create --title x` --draft",
        ),
        (
            "MUST-3 multiline backtick create",
            "echo `\ngh pr create --title x` --draft",
        ),
        (
            "MUST-3 multiline backtick edit",
            "echo `\ngh pr edit 123 -R owner/repo --add-reviewer alice` -R other/greenrepo",
        ),
        // MUST-4: PendingQuote closing line tail truncation
        (
            "MUST-4 command multiline title --reviewer",
            "command gh pr create --draft --title \"a\nb\" --reviewer alice",
        ),
        (
            "MUST-4 command multiline title --draft=false",
            "command gh pr create --draft --title \"a\nb\" --draft=false",
        ),
        (
            "MUST-4 command multiline title edit",
            "command gh pr edit 123 -R owner/repo --title \"a\nb\" --add-reviewer alice",
        ),
    ];

    for (label, cmd) in must_deny_cases {
        assert_differential(&env, label, cmd, true);
    }

    let must_allow_cases = [
        (
            "MUST-1 legitimate draft with }",
            "gh pr create --title a}b --draft",
        ),
        (
            "MUST-3 legitimate draft after multiline quote and backtick",
            "echo 'hello\nworld' && echo '`' && gh pr create --title `date` --draft",
        ),
        (
            "MUST-4 legitimate draft with command and multiline title",
            "command gh pr create --title \"a\nb\" --draft",
        ),
    ];

    for (label, cmd) in must_allow_cases {
        assert_differential_exec(&env, label, cmd);
    }
}

#[test]
fn differential_round3_must_should_and_escaped_command_regressions() {
    let green_other = serde_json::json!({
        "headRefName": "feature/ok",
        "headRefOid": "1111111111111111111111111111111111111111",
        "statusCheckRollup": [{"__typename": "CheckRun", "status": "COMPLETED", "conclusion": "SUCCESS"}],
        "reviews": [{"author": {"login": "Copilot"}}]
    })
    .to_string();
    let unmet_owner_repo = serde_json::json!({
        "url": "https://github.com/owner/repo/pull/123",
        "author": {"login": "me"},
        "headRefName": "feature/target",
        "headRefOid": "2222222222222222222222222222222222222222",
        "statusCheckRollup": [{"__typename": "CheckRun", "status": "COMPLETED", "conclusion": "SUCCESS"}],
        "reviews": []
    })
    .to_string();

    let cfg = StubConfig {
        repo_view_nwo: "other/greenrepo".to_string(),
        pr_view_by_repo: vec![
            ("other/greenrepo".to_string(), green_other),
            ("owner/repo".to_string(), unmet_owner_repo),
        ],
        ..Default::default()
    };
    let env = TestEnv::new(cfg);

    let must_deny_cases = [
        // Delta round 2 MUST-1: unquoted # comment backtick must not flip in_bt
        (
            "R3 MUST-1 comment backtick create --reviewer",
            "# note: `foo\ngh pr create --draft --title `date` --reviewer alice",
        ),
        (
            "R3 MUST-1 comment backtick create --draft=false",
            "# note: `foo\ngh pr create --draft --title `date` --draft=false",
        ),
        (
            "R3 MUST-1 comment backtick edit --add-reviewer",
            "# note: `foo\ngh pr edit 123 -R owner/repo --title `date` --add-reviewer alice",
        ),
        (
            "R3 MUST-1 comment lone backtick before echo backtick",
            "# `\necho `gh pr create --title x` --draft",
        ),
        (
            "R3 MUST-1 inline comment backtick --reviewer",
            "echo ok # `\ngh pr create --draft --title `date` --reviewer alice",
        ),
        (
            "R3 MUST-1 semicolon inline comment backtick --reviewer",
            "echo ok; # `\ngh pr create --draft --title `date` --reviewer alice",
        ),
        (
            "R3 MUST-1 hash inside backtick is not a comment",
            "echo `echo hi # ` && gh pr create --draft --title `date` --reviewer alice",
        ),
        (
            "R3 MUST-1 hash after $# is not a comment",
            "echo $#`gh pr create --title x` --draft",
        ),
        // Delta round 2 MUST-2: double-quoted backtick must not flip in_bt
        (
            "R3 MUST-2 dq cmd subst single-quoted backtick --reviewer",
            "echo \"$(echo '`')\"\ngh pr create --draft --title `date` --reviewer alice",
        ),
        (
            "R3 MUST-2 dq cmd subst single-quoted backtick echo backtick",
            "echo \"$(echo '`')\"\necho `gh pr create --title x` --draft",
        ),
        (
            "R3 MUST-2 dq backtick + cmd subst single-quoted backtick",
            "echo \"`date` $(echo '`')\"\ngh pr create --draft --title `date` --reviewer alice",
        ),
        (
            "R3 MUST-2 single-line dq cmd subst single-quoted backtick --reviewer",
            "echo \"$(echo '`')\" && gh pr create --draft --title `date` --reviewer alice",
        ),
        // Delta round 2 SHOULD-1: nested ${... $(echo a}b) ...}
        (
            "R3 SHOULD-1 nested param brace + cmd subst with } --reviewer",
            "gh pr create --draft --title ${FOO:-$(echo a}b)} --reviewer alice",
        ),
        (
            "R3 SHOULD-1 nested param brace + cmd subst with } --draft=false",
            "gh pr create --draft --title ${FOO:-$(echo a}b)} --draft=false",
        ),
        (
            "R3 SHOULD-1 nested param brace + cmd subst with } edit",
            "gh pr edit 123 -R owner/repo --title ${FOO:-$(echo a}b)} --add-reviewer alice",
        ),
        // Escaped & quote-mixed command names
        (
            "R3 ESC g\\h pr merge",
            r"g\h pr merge 1 -R owner/repo --squash",
        ),
        (
            "R3 ESC \\gh pr merge",
            r"\gh pr merge 1 -R owner/repo --squash",
        ),
        ("R3 ESC g\\h pr create", r"g\h pr create --title x"),
        (
            "R3 ESC g\\h pr edit",
            r"g\h pr edit 123 -R owner/repo --add-reviewer alice",
        ),
        (
            "R3 ESC g''h pr merge",
            "g''h pr merge 1 -R owner/repo --squash",
        ),
        (
            "R3 ESC g\"\"h pr merge",
            "g\"\"h pr merge 1 -R owner/repo --squash",
        ),
        (
            "R3 ESC \"\"gh pr merge",
            "\"\"gh pr merge 1 -R owner/repo --squash",
        ),
        ("R3 ESC g''h pr create", "g''h pr create --title x"),
        ("R3 ESC g\"\"h pr create", "g\"\"h pr create --title x"),
        ("R3 ESC \"\"gh pr create", "\"\"gh pr create --title x"),
        ("R3 ESC \"gh\" pr create", "\"gh\" pr create --title x"),
        ("R3 ESC gh pr \"create\"", "gh pr \"create\" --title x"),
        (
            "R3 ESC gh pr \"merge\"",
            "gh pr \"merge\" 1 -R owner/repo --squash",
        ),
        (
            "R3 ESC bash -c g\\h pr merge",
            r"bash -c 'g\h pr merge 1 -R owner/repo --squash'",
        ),
        (
            "R3 ESC bash -c g\"\"h pr create",
            "bash -c 'g\"\"h pr create --title x'",
        ),
    ];

    for (label, cmd) in must_deny_cases {
        assert_differential(&env, label, cmd, true);
    }

    let must_allow_cases = [
        (
            "R3 MUST-1 legitimate draft after comment backtick",
            "# note: `foo\ngh pr create --title `date` --draft",
        ),
        (
            "R3 MUST-1 legitimate draft after inline comment backtick",
            "echo ok # `\ngh pr create --title `date` --draft",
        ),
        (
            "R3 MUST-2 legitimate draft after dq cmd subst single-quoted backtick",
            "echo \"$(echo '`')\"\ngh pr create --title `date` --draft",
        ),
        (
            "R3 MUST-2 legitimate draft single-line dq cmd subst single-quoted backtick",
            "echo \"$(echo '`')\" && gh pr create --title `date` --draft",
        ),
        (
            "R3 SHOULD-1 legitimate draft with nested param brace + cmd subst",
            "gh pr create --title ${FOO:-$(echo a}b)} --draft",
        ),
        (
            "R3 ESC legitimate draft g\\h",
            r"g\h pr create --draft --title x",
        ),
        (
            "R3 ESC legitimate draft g\"\"h",
            "g\"\"h pr create --draft --title x",
        ),
        ("R3 ESC safe echo g\\h", r"echo g\h pr create --title x"),
        ("R3 ESC safe echo \"gh\"", "echo \"gh\" pr create --title x"),
    ];

    let controls = ["R3 ESC safe echo g\\h", "R3 ESC safe echo \"gh\""];
    for (label, cmd) in must_allow_cases {
        if controls.contains(&label) {
            assert_differential(&env, label, cmd, false);
        } else {
            assert_differential_exec(&env, label, cmd);
        }
    }
}

#[test]
fn differential_round4_must_and_should_regressions() {
    let green_other = serde_json::json!({
        "headRefName": "feature/ok",
        "headRefOid": "1111111111111111111111111111111111111111",
        "statusCheckRollup": [{"__typename": "CheckRun", "status": "COMPLETED", "conclusion": "SUCCESS"}],
        "reviews": [{"author": {"login": "Copilot"}}]
    })
    .to_string();
    let unmet_owner_repo = serde_json::json!({
        "url": "https://github.com/owner/repo/pull/123",
        "author": {"login": "me"},
        "headRefName": "feature/target",
        "headRefOid": "2222222222222222222222222222222222222222",
        "statusCheckRollup": [{"__typename": "CheckRun", "status": "COMPLETED", "conclusion": "SUCCESS"}],
        "reviews": []
    })
    .to_string();

    let cfg = StubConfig {
        repo_view_nwo: "other/greenrepo".to_string(),
        pr_view_by_repo: vec![
            ("other/greenrepo".to_string(), green_other),
            ("owner/repo".to_string(), unmet_owner_repo),
        ],
        ..Default::default()
    };
    let env = TestEnv::new(cfg);

    let must_deny_cases = [
        // Delta round 3 MUST-1: `#` inside `${...}` and extglob `@(#)`
        (
            "R4 MUST-1 param brace space # create",
            "echo ${FOO:- #} && gh pr create --title x",
        ),
        (
            "R4 MUST-1 param brace space # merge",
            "echo ${FOO:- #} && gh pr merge 1 -R owner/repo --squash",
        ),
        (
            "R4 MUST-1 param brace space # ready",
            "echo ${FOO:- #} && gh pr ready 1 -R owner/repo",
        ),
        (
            "R4 MUST-1 param brace space # edit",
            "echo ${FOO:- #} && gh pr edit 123 -R owner/repo --add-reviewer alice",
        ),
        (
            "R4 MUST-1 param brace space # api",
            "echo ${FOO:- #} && gh api -X PUT repos/owner/repo/pulls/1/merge",
        ),
        (
            "R4 MUST-1 param brace a # create",
            "echo ${FOO:-a #} && gh pr create --title x",
        ),
        (
            "R4 MUST-1 param brace subst # merge",
            "echo ${FOO/a/ #} && gh pr merge 1 -R owner/repo --squash",
        ),
        (
            "R4 MUST-1 param brace ;# create",
            "echo ${FOO:-;#} && gh pr create --title x",
        ),
        (
            "R4 MUST-1 param brace (# create",
            "echo ${FOO:-(#} && gh pr create --title x",
        ),
        (
            "R4 MUST-1 param brace ># create",
            "echo ${FOO:->#} && gh pr create --title x",
        ),
        (
            "R4 MUST-1 multiline param brace # merge",
            "echo ${EMPTY:-a\n#b} && gh pr merge 1 -R owner/repo --squash",
        ),
        (
            "R4 MUST-1 param brace backtick create",
            "echo ${FOO:- #`gh pr create --title x`} --draft",
        ),
        (
            "R4 MUST-1 param brace # bash -c merge",
            "echo ${FOO:- #} && bash -c 'gh pr merge 1 -R owner/repo --squash'",
        ),
        (
            "R4 MUST-1 param brace # command create",
            "echo ${FOO:- #} && command gh pr create --title x",
        ),
        (
            "R4 MUST-1 extglob @(#) create",
            "shopt -s extglob\necho @(#) && gh pr create --title x",
        ),
        (
            "R4 MUST-1 nested $(...) comment inside param brace --reviewer",
            "echo ${EMPTY:-$(echo hi # `\n)} && gh pr create --draft --title `date` --reviewer alice",
        ),
        // Delta round 3 MUST-2: line continuation `\` before `#`
        (
            "R4 MUST-2 line cont # create",
            "echo foo\\\n#bar && gh pr create --title x",
        ),
        (
            "R4 MUST-2 line cont # merge",
            "echo foo\\\n#bar && gh pr merge 1 -R owner/repo --squash",
        ),
        (
            "R4 MUST-2 line cont # ready",
            "echo foo\\\n#bar; gh pr ready 1 -R owner/repo",
        ),
        (
            "R4 MUST-2 line cont # edit",
            "echo foo\\\n#bar; gh pr edit 123 -R owner/repo --add-reviewer alice",
        ),
        (
            "R4 MUST-2 line cont # api",
            "echo foo\\\n#bar; gh api -X PUT repos/owner/repo/pulls/1/merge",
        ),
        (
            "R4 MUST-2 dq line cont # create",
            "echo \"a\"\\\n#bar && gh pr create --title x",
        ),
        (
            "R4 MUST-2 sq line cont # merge",
            "echo 'a'\\\n#bar && gh pr merge 1 -R owner/repo --squash",
        ),
        (
            "R4 MUST-2 odd backslashes line cont # create",
            "echo foo\\\\\\\n#bar && gh pr create --title x",
        ),
        (
            "R4 MUST-2 line cont # backtick create",
            "echo foo\\\n#`gh pr create --title x` --draft",
        ),
        // Delta round 3 SHOULD-1 positive: second quote on same line still checked
        (
            "R4 SHOULD-1 multiline close then quoted gh",
            "echo \"see\n\" && \"gh\" pr create --title x",
        ),
    ];

    for (label, cmd) in must_deny_cases {
        assert_differential(&env, label, cmd, true);
    }

    let must_allow_cases = [
        // Delta round 3 SHOULD-1: multiline quote closing fragment must not expand
        (
            "R4 SHOULD-1 multiline dq gh",
            "echo \"see\ngh\" pr create --title x",
        ),
        (
            "R4 SHOULD-1 multiline dq gh --draft",
            "echo \"see\ngh\" pr create --draft --title x",
        ),
        (
            "R4 SHOULD-1 multiline dq empty close gh",
            "echo \"see\n\"gh pr create --title x",
        ),
        (
            "R4 SHOULD-1 multiline dq empty close gh --draft",
            "echo \"see\n\"gh pr create --draft --title x",
        ),
        (
            "R4 SHOULD-1 multiline dq FOO=1",
            "echo \"see\nFOO=1\" gh pr create --title x",
        ),
        (
            "R4 SHOULD-1 multiline dq merge",
            "echo \"see\ngh\" pr merge 1 -R owner/repo",
        ),
        (
            "R4 SHOULD-1 multiline sq gh",
            "echo 'see\ngh' pr create --title x",
        ),
        (
            "R4 SHOULD-1 draft then multiline dq merge",
            "gh pr create --draft --title ok && echo \"see\ngh\" pr merge",
        ),
        // Delta round 3 MUST-1 positive: `#` inside `$(...)` inside `${...}` is comment
        (
            "R4 MUST-1 nested $(...) comment inside param brace --draft",
            "echo ${EMPTY:-$(echo hi # `\n)} && gh pr create --title `date` --draft",
        ),
        // Delta round 3 MUST-2 positive: trailing `\` after space or `;` keeps `#` as comment
        (
            "R4 MUST-2 line cont after space keeps comment",
            "echo \\\n# gh pr create --title x",
        ),
        (
            "R4 MUST-2 line cont after semicolon keeps comment",
            "echo foo;\\\n# gh pr create --title x",
        ),
    ];

    let controls = [
        "R4 SHOULD-1 multiline dq gh",
        "R4 SHOULD-1 multiline dq gh --draft",
        "R4 SHOULD-1 multiline dq empty close gh",
        "R4 SHOULD-1 multiline dq empty close gh --draft",
        "R4 SHOULD-1 multiline dq FOO=1",
        "R4 SHOULD-1 multiline dq merge",
        "R4 SHOULD-1 multiline sq gh",
        "R4 MUST-2 line cont after space keeps comment",
        "R4 MUST-2 line cont after semicolon keeps comment",
    ];
    for (label, cmd) in must_allow_cases {
        if controls.contains(&label) {
            assert_differential(&env, label, cmd, false);
        } else {
            assert_differential_exec(&env, label, cmd);
        }
    }
}

#[test]
fn differential_round5_must_and_should_regressions() {
    let green_other = serde_json::json!({
        "headRefName": "feature/ok",
        "headRefOid": "1111111111111111111111111111111111111111",
        "statusCheckRollup": [{"__typename": "CheckRun", "status": "COMPLETED", "conclusion": "SUCCESS"}],
        "reviews": [{"author": {"login": "Copilot"}}]
    })
    .to_string();
    let unmet_owner_repo = serde_json::json!({
        "url": "https://github.com/owner/repo/pull/123",
        "author": {"login": "me"},
        "headRefName": "feature/target",
        "headRefOid": "2222222222222222222222222222222222222222",
        "statusCheckRollup": [{"__typename": "CheckRun", "status": "COMPLETED", "conclusion": "SUCCESS"}],
        "reviews": []
    })
    .to_string();

    let cfg = StubConfig {
        repo_view_nwo: "other/greenrepo".to_string(),
        pr_view_by_repo: vec![
            ("other/greenrepo".to_string(), green_other),
            ("owner/repo".to_string(), unmet_owner_repo),
        ],
        ..Default::default()
    };
    let env = TestEnv::new(cfg);

    let must_deny_cases = [
        // MUST-1: heredoc + trailing backslash line_cont leak
        (
            "R5 MUST-1 heredoc line_cont create",
            "cat <<EOF && echo foo\\\nbar\nEOF\n# don't\ngh pr create --title x",
        ),
        (
            "R5 MUST-1 heredoc line_cont merge",
            "cat <<EOF && echo foo\\\nbar\nEOF\n# don't\ngh pr merge 1 -R owner/repo --squash",
        ),
        (
            "R5 MUST-1 heredoc line_cont ready",
            "cat <<EOF && echo foo\\\nbar\nEOF\n# don't\ngh pr ready 1 -R owner/repo",
        ),
        (
            "R5 MUST-1 heredoc line_cont edit",
            "cat <<EOF && echo foo\\\nbar\nEOF\n# don't\ngh pr edit 123 -R owner/repo --add-reviewer alice",
        ),
        (
            "R5 MUST-1 heredoc line_cont api",
            "cat <<EOF && echo foo\\\nbar\nEOF\n# don't\ngh api -X PUT repos/owner/repo/pulls/1/merge",
        ),
        (
            "R5 MUST-1 heredoc line_cont backtick --reviewer",
            "cat <<EOF && echo foo\\\nbar\nhello\nEOF\n# `\ngh pr create --draft --title `date` --reviewer alice",
        ),
        (
            "R5 MUST-1 heredoc quoted delim line_cont backtick edit",
            "cat <<'EOF' && echo foo\\\nbar\nhello\nEOF\n# `\ngh pr edit 123 -R owner/repo --title `date` --add-reviewer alice",
        ),
        (
            "R5 MUST-1 heredoc dollar line_cont leak --reviewer",
            "cat <<EOF && echo $\\\nbar\nEOF\n{ echo hi # `\n} && gh pr create --draft --title `date` --reviewer alice",
        ),
        // MUST-2: command-start `!(# ...)` negation + subshell
        (
            "R5 MUST-2 bang paren create",
            "!(# don't\nfalse) && gh pr create --title x",
        ),
        (
            "R5 MUST-2 bang paren merge",
            "!(# don't\nfalse) && gh pr merge 1 -R owner/repo --squash",
        ),
        (
            "R5 MUST-2 bang paren ready",
            "!(# don't\nfalse) && gh pr ready 1 -R owner/repo",
        ),
        (
            "R5 MUST-2 bang paren edit",
            "!(# don't\nfalse) && gh pr edit 123 -R owner/repo --add-reviewer alice",
        ),
        (
            "R5 MUST-2 bang paren api",
            "!(# don't\nfalse) && gh api -X PUT repos/owner/repo/pulls/1/merge",
        ),
        (
            "R5 MUST-2 bang paren backtick --reviewer",
            "!(# `\nfalse) && gh pr create --draft --title `date` --reviewer alice",
        ),
        (
            "R5 MUST-2 bang paren backtick edit",
            "!(# `\nfalse) && gh pr edit 123 -R owner/repo --title `date` --add-reviewer alice",
        ),
        // MUST-3: `case ... in ... ) ... esac` inside `${...:-$(...)}`
        (
            "R5 MUST-3 case in param brace create",
            "echo ${EMPTY:-$(case a in a) echo hi # don't\n;; esac)} && gh pr create --title x",
        ),
        (
            "R5 MUST-3 case in param brace merge",
            "echo ${EMPTY:-$(case a in a) echo hi # don't\n;; esac)} && gh pr merge 1 -R owner/repo --squash",
        ),
        (
            "R5 MUST-3 case in param brace ready",
            "echo ${EMPTY:-$(case a in a) echo hi # don't\n;; esac)} && gh pr ready 1 -R owner/repo",
        ),
        (
            "R5 MUST-3 case in param brace edit",
            "echo ${EMPTY:-$(case a in a) echo hi # don't\n;; esac)} && gh pr edit 123 -R owner/repo --add-reviewer alice",
        ),
        (
            "R5 MUST-3 case in param brace api",
            "echo ${EMPTY:-$(case a in a) echo hi # don't\n;; esac)} && gh api -X PUT repos/owner/repo/pulls/1/merge",
        ),
        (
            "R5 MUST-3 case in param brace backtick --reviewer",
            "echo ${EMPTY:-$(case a in a) echo hi # `\n;; esac)} && gh pr create --draft --title `date` --reviewer alice",
        ),
        (
            "R5 MUST-3 case in param brace backtick edit",
            "echo ${EMPTY:-$(case a in a) echo hi # `\n;; esac)} && gh pr edit 123 -R owner/repo --title `date` --add-reviewer alice",
        ),
        // MUST-4: word-internal `)` and extglob `|` alternation
        (
            "R5 MUST-4 cmd subst )#foo create",
            "echo $(echo ok)#foo && gh pr create --title x",
        ),
        (
            "R5 MUST-4 cmd subst )#foo merge",
            "echo $(echo ok)#foo && gh pr merge 1 -R owner/repo --squash",
        ),
        (
            "R5 MUST-4 cmd subst )#foo ready",
            "echo $(echo ok)#foo && gh pr ready 1 -R owner/repo",
        ),
        (
            "R5 MUST-4 cmd subst )#foo edit",
            "echo $(echo ok)#foo && gh pr edit 123 -R owner/repo --add-reviewer alice",
        ),
        (
            "R5 MUST-4 cmd subst )#foo api",
            "echo $(echo ok)#foo && gh api -X PUT repos/owner/repo/pulls/1/merge",
        ),
        (
            "R5 MUST-4 cmd subst )#foo bash -c merge",
            "echo $(echo ok)#foo && bash -c 'gh pr merge 1 -R owner/repo --squash'",
        ),
        (
            "R5 MUST-4 cmd subst )#foo command create",
            "echo $(echo ok)#foo && command gh pr create --title x",
        ),
        (
            "R5 MUST-4 cmd subst )#backtick create",
            "echo $(echo ok)#`gh pr create --title x` --draft",
        ),
        (
            "R5 MUST-4 arith )#foo create",
            "echo $((1+2))#foo && gh pr create --title x",
        ),
        (
            "R5 MUST-4 arith )#foo merge",
            "echo $((1+2))#foo && gh pr merge 1 -R owner/repo --squash",
        ),
        (
            "R5 MUST-4 arith )#foo ready",
            "echo $((1+2))#foo && gh pr ready 1 -R owner/repo",
        ),
        (
            "R5 MUST-4 arith )#foo edit",
            "echo $((1+2))#foo && gh pr edit 123 -R owner/repo --add-reviewer alice",
        ),
        (
            "R5 MUST-4 arith )#foo api",
            "echo $((1+2))#foo && gh api -X PUT repos/owner/repo/pulls/1/merge",
        ),
        (
            "R5 MUST-4 proc subst )#foo create",
            "echo <(echo ok)#foo && gh pr create --title x",
        ),
        (
            "R5 MUST-4 extglob @(a)#foo create",
            "shopt -s extglob\necho @(a)#foo && gh pr create --title x",
        ),
        (
            "R5 MUST-4 extglob @(a|#b) create",
            "shopt -s extglob\necho @(a|#b) && gh pr create --title x",
        ),
        (
            "R5 MUST-4 extglob @(a|#b) merge",
            "shopt -s extglob\necho @(a|#b) && gh pr merge 1 -R owner/repo --squash",
        ),
        (
            "R5 MUST-4 extglob @(a|#b) ready",
            "shopt -s extglob\necho @(a|#b) && gh pr ready 1 -R owner/repo",
        ),
        (
            "R5 MUST-4 extglob @(a|#b) edit",
            "shopt -s extglob\necho @(a|#b) && gh pr edit 123 -R owner/repo --add-reviewer alice",
        ),
        (
            "R5 MUST-4 extglob @(a|#b) api",
            "shopt -s extglob\necho @(a|#b) && gh api -X PUT repos/owner/repo/pulls/1/merge",
        ),
        (
            "R5 MUST-4 extglob +(a|#b) create",
            "shopt -s extglob\necho +(a|#b) && gh pr create --title x",
        ),
        (
            "R5 MUST-4 extglob !(a|#b) create",
            "shopt -s extglob\necho !(a|#b) && gh pr create --title x",
        ),
        (
            "R5 MUST-4 [[ a == @(a|#b) ]] create",
            "[[ a == @(a|#b) ]] && gh pr create --title x",
        ),
        // SHOULD-1: nested quotes inside double-quoted `${...}` and `$(...)`
        (
            "R5 SHOULD-1 dq param brace nested dq # create",
            "echo \"${FOO:-\" # \"}\" && gh pr create --title x",
        ),
        (
            "R5 SHOULD-1 dq param brace nested dq # merge",
            "echo \"${FOO:-\" # \"}\" && gh pr merge 1 -R owner/repo --squash",
        ),
        (
            "R5 SHOULD-1 dq param brace nested dq # ready",
            "echo \"${FOO:-\" # \"}\" && gh pr ready 1 -R owner/repo",
        ),
        (
            "R5 SHOULD-1 dq param brace nested dq # edit",
            "echo \"${FOO:-\" # \"}\" && gh pr edit 123 -R owner/repo --add-reviewer alice",
        ),
        (
            "R5 SHOULD-1 dq param brace nested dq # api",
            "echo \"${FOO:-\" # \"}\" && gh api -X PUT repos/owner/repo/pulls/1/merge",
        ),
        (
            "R5 SHOULD-1 dq cmd subst nested dq # create",
            "echo \"$(echo \" # \")\" && gh pr create --title x",
        ),
        (
            "R5 SHOULD-1 dq cmd subst nested dq # merge",
            "echo \"$(echo \" # \")\" && gh pr merge 1 -R owner/repo --squash",
        ),
        (
            "R5 SHOULD-1 dq cmd subst nested dq # ready",
            "echo \"$(echo \" # \")\" && gh pr ready 1 -R owner/repo",
        ),
        (
            "R5 SHOULD-1 dq cmd subst nested dq # edit",
            "echo \"$(echo \" # \")\" && gh pr edit 123 -R owner/repo --add-reviewer alice",
        ),
        (
            "R5 SHOULD-1 dq cmd subst nested dq # api",
            "echo \"$(echo \" # \")\" && gh api -X PUT repos/owner/repo/pulls/1/merge",
        ),
        (
            "R5 SHOULD-1 dq cmd subst sq containing dq create",
            "echo \"$(echo 'a\"b')\" && gh pr create --title x",
        ),
        (
            "R5 SHOULD-1 dq param brace literal sq # create",
            "echo \"${FOO:-' #'}\" && gh pr create --title x",
        ),
    ];

    for (label, cmd) in must_deny_cases {
        assert_differential(&env, label, cmd, true);
    }

    let must_allow_cases = [
        // MUST-1 false-deny regression checks
        (
            "R5 MUST-1 heredoc line_cont comment merge",
            "cat <<EOF && echo foo\\\nbar\nEOF\n# gh pr merge 1 -R owner/repo",
        ),
        (
            "R5 MUST-1 heredoc line_cont comment semicolon create",
            "cat <<EOF && echo foo\\\nbar\nEOF\n# ; gh pr create --title x",
        ),
        (
            "R5 MUST-1 heredoc line_cont comment backtick draft",
            "cat <<EOF && echo foo\\\nbar\nEOF\n# `\ngh pr create --title `date` --draft",
        ),
        // MUST-2 false-deny regression checks
        (
            "R5 MUST-2 bang paren comment backtick draft",
            "!(# `\nfalse) && gh pr create --title `date` --draft",
        ),
        (
            "R5 MUST-2 bang paren comment semicolon create",
            "!(# ; gh pr create --title x\nfalse)",
        ),
        (
            "R5 MUST-2 bang paren comment merge",
            "!(# gh pr merge 1 -R owner/repo\nfalse)",
        ),
        // MUST-3 false-deny regression checks
        (
            "R5 MUST-3 case in param brace comment backtick draft",
            "echo ${EMPTY:-$(case a in a) echo hi # `\n;; esac)} && gh pr create --title `date` --draft",
        ),
        (
            "R5 MUST-3 case in param brace comment semicolon create",
            "echo ${EMPTY:-$(case a in a) echo hi # ; gh pr create --title x\n;; esac)}",
        ),
        (
            "R5 MUST-3 case in param brace comment merge",
            "echo ${EMPTY:-$(case a in a) echo hi # gh pr merge 1 -R owner/repo\n;; esac)}",
        ),
        // MUST-4 positive check: subshell / arith command )#` still treats # as comment
        (
            "R5 MUST-4 subshell )#` draft",
            "(echo ok)#`\ngh pr create --title `date` --draft",
        ),
        (
            "R5 MUST-4 arith cmd )#` draft",
            "(( 1 ))#`\ngh pr create --title `date` --draft",
        ),
        // SHOULD-1 positive check: R3 MUST-2 preserved
        (
            "R5 SHOULD-1 dq cmd subst single-quoted backtick draft",
            "echo \"$(echo '`')\"\ngh pr create --title `date` --draft",
        ),
    ];

    let controls = [
        "R5 MUST-1 heredoc line_cont comment merge",
        "R5 MUST-1 heredoc line_cont comment semicolon create",
        "R5 MUST-2 bang paren comment semicolon create",
        "R5 MUST-2 bang paren comment merge",
        "R5 MUST-3 case in param brace comment semicolon create",
        "R5 MUST-3 case in param brace comment merge",
    ];
    for (label, cmd) in must_allow_cases {
        if controls.contains(&label) {
            assert_differential(&env, label, cmd, false);
        } else {
            assert_differential_exec(&env, label, cmd);
        }
    }
}

// ---- fix round 6 (delta5 MUST-1/2 + CodeRabbit C-L) ----

#[test]
fn regression_round6_differential() {
    let env = TestEnv::new(StubConfig::default());
    let deny_cases: &[(&str, &str)] = &[
        (
            "R6 A heredoc cont create",
            "cat <<EOF \\\n; gh pr create --title x\nEOF\n",
        ),
        (
            "R6 A heredoc double cont create",
            "cat <<EOF \\\n; echo hi \\\n; gh pr create --title x\nEOF\n",
        ),
        (
            "R6 A heredoc cont merge",
            "cat <<EOF \\\n; gh pr merge 1 -R owner/repo --squash\nEOF\n",
        ),
        (
            "R6 A heredoc cont ready",
            "cat <<EOF \\\n&& gh pr ready 1 -R owner/repo\nEOF\n",
        ),
        (
            "R6 A heredoc cont in cmd subst",
            "echo $(cat <<EOF \\\n; gh pr create --title x\nEOF\n)\n",
        ),
        (
            "R6 B nested dq cmd subst",
            "echo \"$(echo \"$(gh pr create --title x)\")\"",
        ),
        (
            "R6 B param brace dq cmd subst",
            "echo \"${x:-\"$(gh pr create --title x)\"}\"",
        ),
        (
            "R6 B plain dq cmd subst",
            "echo \"$(gh pr create --title x)\"",
        ),
        (
            "R6 B backtick in dq trailing draft outside",
            "echo \"`gh pr create --title x` --draft\"",
        ),
        (
            "R6 L comment in cmd subst in param brace",
            "gh pr create --title ${UNSET_X:-$(printf x # (\n)}; echo --draft",
        ),
    ];
    for (label, cmd) in deny_cases {
        assert_differential(&env, label, cmd, true);
    }

    let allow_cases: &[(&str, &str)] = &[
        (
            "R6 C cmd subst with double dash in title",
            "gh pr create --title $(printf -- d) --draft --body x",
        ),
        (
            "R6 D dq backslash newline in bash -c",
            "bash -c \"gh pr create --title x \\\n--draft\"",
        ),
        (
            "R6 E semicolon in param brace wrapped",
            "command gh pr create --title ${PRG_UNSET_TITLE:-one;two} --draft --body x",
        ),
        (
            "R6 F literal __Q__ heredoc delimiter",
            "cat <<__Q__\ngh pr create --title x\n__Q__\ngh pr create --draft --title ok\n",
        ),
        (
            "R6 B sq text in dq cmd subst is not executed",
            "echo \"$(echo 'gh pr create --title x')\" && gh pr create --draft --title ok",
        ),
    ];
    for (label, cmd) in allow_cases {
        assert_differential_exec(&env, label, cmd);
    }
}

#[test]
fn regression_round6_h_graphql_hostname_passthrough() {
    let env = TestEnv::new(StubConfig::default());
    // Custom stub: unresolved threads only when the enterprise host is passed.
    let stub = env.bin_dir.join("gh");
    std::fs::write(
        &stub,
        "#!/usr/bin/env bash\n\
         printf '%s\\n' \"$*\" >> \"$GH_LOG_FILE\"\n\
         case \" $* \" in\n\
         *\" api graphql \"*)\n\
         case \" $* \" in *ghe.example.com*) printf '1\\n';; *) printf '0\\n';; esac\n\
         ;;\n\
         *\" pr view \"*)\n\
         printf '%s' '{\"headRefName\":\"feat\",\"headRefOid\":\"abc\",\"statusCheckRollup\":[],\"reviews\":[{\"author\":{\"login\":\"copilot\"}}],\"url\":\"https://ghe.example.com/owner/repo/pull/1\"}'\n\
         ;;\n\
         *) printf '{}\\n';;\n\
         esac\n",
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perm = std::fs::metadata(&stub).unwrap().permissions();
        perm.set_mode(0o755);
        std::fs::set_permissions(&stub, perm).unwrap();
    }
    let got = env.run_gate("gh pr edit 123 -R ghe.example.com/owner/repo --add-reviewer alice");
    let log = std::fs::read_to_string(&env.gate_gh_log).unwrap_or_default();
    assert!(
        matches!(&got, GateDecision::Deny(reason) if reason.contains("レビュースレッド: 未 resolve")),
        "gate must deny when threads unresolved on the -R host; got={got:?} log={log:?}"
    );
    assert!(
        log.contains("--hostname ghe.example.com"),
        "graphql lookup must pass --hostname for host-qualified -R; log={log:?}"
    );
}

#[test]
fn regression_round6_i_bash_env_removed_from_stub_env() {
    let env = TestEnv::new(StubConfig::default());
    // Fixed relative marker name in the fixture working directory: an
    // absolute, unquoted path would split on spaces in the work dir and
    // the marker would never be created even if BASH_ENV leaked through,
    // making the assertion below pass vacuously.
    let marker = env.work_dir.join("bash-env-marker");
    let script = env.work_dir.join("bash_env_startup.sh");
    std::fs::write(&script, "touch bash-env-marker\n").unwrap();
    // Positive control: when BASH_ENV actually reaches bash, the startup
    // file runs, creates the marker, and bash still succeeds.
    let _ = std::fs::remove_file(&marker);
    let control = Command::new("bash")
        .arg("-c")
        .arg("true")
        .env("BASH_ENV", &script)
        .current_dir(&env.work_dir)
        .output()
        .unwrap();
    assert!(
        control.status.success(),
        "positive control bash failed: {}",
        String::from_utf8_lossy(&control.stderr)
    );
    assert!(
        marker.exists(),
        "positive control: BASH_ENV startup file did not create the marker"
    );
    // Main assertion: the harness env_remove must keep BASH_ENV away from
    // the bash driver, so the startup file never runs.
    let _ = std::fs::remove_file(&marker);
    std::env::set_var("BASH_ENV", &script);
    let (_calls, gated) = env.run_bash("true");
    std::env::remove_var("BASH_ENV");
    assert!(
        gated.status.success(),
        "bash driver failed: {}",
        String::from_utf8_lossy(&gated.stderr)
    );
    assert!(
        !marker.exists(),
        "BASH_ENV startup file must not run for the bash driver or stub"
    );
}

#[test]
#[should_panic(expected = "expected bash to invoke stub gh at least once")]
fn regression_round6_k_executable_allow_requires_gh_call() {
    let env = TestEnv::new(StubConfig::default());
    assert_differential_exec(
        &env,
        "R6 K vacuous allow must fail",
        "false && gh pr create --draft --title ok",
    );
}

// ---- fix round 8 (delta7 MUST-1: backtick snapshot identity) ----

#[test]
fn regression_round8_differential() {
    let env = TestEnv::new(StubConfig::default());
    let deny_cases: &[(&str, &str)] = &[
        (
            "R8 A ancestor backtick close+reopen",
            "echo `cat <<EOF` `echo abc\ndef`; gh pr create --title x\nEOF\n",
        ),
        (
            "R8 A ancestor backtick close+reopen in cmd subst",
            "echo $(echo `cat <<EOF` `echo abc\ndef`; gh pr create --title x\nEOF\n)\n",
        ),
        (
            "R8 A ancestor backtick close+reopen in dq cmd subst",
            "echo \"$(echo `cat <<EOF` `echo abc\ndef`; gh pr create --title x\nEOF\n)\"\n",
        ),
        (
            "R8 A no-ancestor backtick after operator",
            "cat <<EOF `echo abc\ndef`; gh pr create --title x\nEOF\n",
        ),
        (
            "R8 A ancestor opened on earlier line",
            "echo `echo a\ncat <<EOF` `echo abc\ndef`; gh pr create --title x\nEOF\n",
        ),
        (
            "R8 A ancestor in dq subst, new backtick top-level",
            "echo \"$(echo `cat <<EOF`)\" `echo abc\ndef`; gh pr create --title x\nEOF\n",
        ),
        (
            "R8 A sibling dq subst backticks",
            "echo \"$(echo `cat <<EOF`)\" \"$(echo `abc\ndef`; gh pr create --title x\nEOF\n)\"\n",
        ),
    ];
    for (label, cmd) in deny_cases {
        assert_differential(&env, label, cmd, true);
    }

    // Ancestor backtick still open at EOL: the gh line is heredoc body,
    // and only the draft after the delimiter executes.
    assert_differential_exec(
        &env,
        "R8 A ancestor backtick still open body skipped",
        "echo `cat <<EOF\ngh pr create --title x\nEOF\n`\ngh pr create --draft --title ok\n",
    );
}

// ---- fix round 10 (CodeRabbit re-review of 1a76991) ----

#[test]
fn regression_round10_differential() {
    let env = TestEnv::new(StubConfig::default());
    std::fs::write(
        env.work_dir.join("body.md"),
        "Deploy body prose for the round10 differential cases.\n",
    )
    .unwrap();
    // P1: process substitution as the --body-file value is one word; its
    // inner `--` (printf's) must not stop the draft scan.
    assert_differential_exec(
        &env,
        "R10 P1 body-file proc subst draft",
        "gh pr create --title t --body-file <(printf -- 'body prose here') --draft",
    );
    assert_differential(
        &env,
        "R10 P1 body-file proc subst non-draft",
        "gh pr create --title t --body-file <(printf -- 'body prose here')",
        true,
    );
    // P2: a case arm `)` inside $(...) must not end the substitution.
    assert_differential_exec(
        &env,
        "R10 P2 case in title subst draft",
        "gh pr create --title $(case x in x) printf -- t;; esac) --body-file body.md --draft",
    );
    assert_differential(
        &env,
        "R10 P2 case in title subst non-draft",
        "gh pr create --title $(case x in x) printf -- t;; esac) --body-file body.md",
        true,
    );
    assert_differential_exec(
        &env,
        "R10 P2 brace-group case in title subst draft",
        "gh pr create --title $( { case x in x) printf -- t;; esac; } ) --body-file body.md --draft",
    );
    assert_differential_exec(
        &env,
        "R10 P2 nested case inside arithmetic draft",
        "gh pr create --title $(( $(case x in x) printf -- 1;; esac) + 1 )) --body-file body.md --draft",
    );
    assert_differential_exec(
        &env,
        "R10 P1 proc subst inside parameter expansion draft",
        "gh pr create --title ${X:-<(printf --)} --body-file body.md --draft",
    );
    // P3: `>|` is one redirection, not a pipeline cut.
    assert_differential_exec(
        &env,
        "R10 P3 force-clobber redirect draft",
        "gh pr create --title t --body-file body.md >| /dev/null --draft",
    );
    assert_differential(
        &env,
        "R10 P3 force-clobber redirect non-draft",
        "gh pr create --title t --body-file body.md >| /dev/null",
        true,
    );
    // P3: a standalone pipe is still a pipeline boundary, so the draft
    // after it belongs to `cat`, not to the create.
    assert_differential(
        &env,
        "R10 P3 standalone pipe cuts segment",
        "gh pr create --title t --body-file body.md | cat --draft",
        true,
    );
    // P2 negative: a real top-level `--` before --draft keeps the create
    // non-draft (bash passes --draft as a positional argument to gh).
    let cmd =
        "gh pr create --title $(case x in x) printf -- t;; esac) --body-file body.md -- --draft";
    let gated = env.run_gate(cmd);
    assert!(
        matches!(gated, GateDecision::Deny(_)),
        "R10 P2 top-level -- must keep create non-draft; gate allowed: {gated:?}"
    );
    let (calls, bash_out) = env.run_bash(cmd);
    assert!(
        bash_out.status.success(),
        "bash driver failed for R10 P2 -- case"
    );
    assert!(
        calls.iter().any(|argv| argv.iter().any(|a| a == "--draft")),
        "R10 P2 -- case: bash argv should still carry --draft after --: {calls:?}"
    );
}

#[test]
fn regression_round10_p4_heredoc_dash_differential() {
    // `<<- 1 123`: the delimiter is `1`, the PR selector is 123. The stub
    // PR view for other/wrongrepo#123 has all conditions met (Copilot
    // review + green CI), so the add-reviewer is allowed when the gate
    // selects 123. Selecting 1 misses the map (a failed lookup would
    // also allow, so the gate-log assertion below pins the selector).
    let reviewed = r#"{"number":123,"headRefName":"feature/x","headRefOid":"1111111111111111111111111111111111111111","reviewDecision":"APPROVED","statusCheckRollup":[{"name":"ci","status":"COMPLETED","conclusion":"SUCCESS"}],"reviews":[{"author":{"login":"copilot-pull-request-reviewer"}}]}"#;
    let cfg = StubConfig {
        pr_view_by_repo: vec![("other/wrongrepo#123".to_string(), reviewed.to_string())],
        ..StubConfig::default()
    };
    let env = TestEnv::new(cfg);
    let cmd = "gh pr edit <<- 1 123 --add-reviewer alice\nbody line\n1\n";
    let gated = env.run_gate(cmd);
    assert!(
        matches!(
            gated,
            GateDecision::Allow | GateDecision::AllowWithContext(_)
        ),
        "R10 P4 <<- 1 123 must select PR 123 (conditions met in stub view); gate denied: {gated:?}"
    );
    // The gate's own stub call must ask for PR 123, not the heredoc
    // delimiter 1 (a failed lookup would also allow, so the decision
    // alone cannot distinguish the selector).
    let gate_calls = read_gh_log(&env.gate_gh_log);
    assert!(
        gate_calls.iter().any(|argv| argv
            == &[
                "pr".to_string(),
                "view".to_string(),
                "123".to_string(),
                "--json".to_string(),
                "headRefName,headRefOid,statusCheckRollup,reviews,url".to_string()
            ]),
        "R10 P4: gate must run pr view 123: {gate_calls:?}"
    );
    let (calls, bash_out) = env.run_bash(cmd);
    assert!(bash_out.status.success(), "bash driver failed for R10 P4");
    assert!(
        calls.iter().any(|argv| argv
            == &[
                "pr".to_string(),
                "edit".to_string(),
                "123".to_string(),
                "--add-reviewer".to_string(),
                "alice".to_string()
            ]),
        "R10 P4: bash argv must be pr edit 123 --add-reviewer alice: {calls:?}"
    );
}

// ---- fix round 11 (delta9 must-1 regression: arithmetic grouping) ----

#[test]
fn regression_round11_arith_comparison_grouping_differential() {
    let env = TestEnv::new(StubConfig::default());
    std::fs::write(
        env.work_dir.join("body.md"),
        "Deploy body prose for the round11 differential cases.\n",
    )
    .unwrap();
    // Exact failing input from the delta9 review: bash-valid, gate must
    // Allow (the `--draft` after $((x>(case))) is a real flag).
    assert_differential_exec(
        &env,
        "R11 exact body arith gt (case) draft",
        "gh pr create --title t --body $((x>(case))) --draft",
    );
    // Bash-valid remainder of the family (the bare $((>(case))) shape is
    // a bash syntax error as a whole expression, so it is covered at the
    // tokenize level in bash_post unit tests instead).
    for (label, arith) in [
        ("gt", "$((x>(case)))"),
        ("lt", "$((x<(case)))"),
        ("ge", "$((x>=(case)))"),
        ("rshift", "$((x>>(case)))"),
        ("lshift", "$((x<<(case)))"),
        ("num-lt", "$((2<(case)))"),
        ("trailing-space", "$((x>(case )))"),
    ] {
        assert_differential_exec(
            &env,
            &format!("R11 arith {label} grouping draft"),
            &format!("gh pr create --title {arith} --body-file body.md --draft"),
        );
    }
    assert_differential(
        &env,
        "R11 arith gt (case) non-draft",
        "gh pr create --title $((x>(case))) --body-file body.md",
        true,
    );
    // Preserved shape: a variable named `case` directly in arithmetic.
    assert_differential_exec(
        &env,
        "R11 arith case variable draft",
        "gh pr create --title $((case+1)) --body-file body.md --draft",
    );
}

// ---- fix round 12 (delta10 must-1, fail-open: slicer overrun) ----

#[test]
fn regression_round12_arith_case_slicer_overrun_differential() {
    let env = TestEnv::new(StubConfig::default());
    for (label, arith) in [("gt", "$((x>(case)))"), ("lt", "$((x<(case)))")] {
        for (sep_label, sep) in [
            ("semicolon", "; echo --draft"),
            ("and", " && echo --draft"),
            ("pipe", " | cat --draft"),
            ("newline", "\necho --draft"),
        ] {
            assert_differential(
                &env,
                &format!("R12 arith {label} {sep_label} later draft"),
                &format!("gh pr create --title t --body {arith}{sep}"),
                true,
            );
        }
        assert_differential(
            &env,
            &format!("R12 arith {label} semicolon second create draft"),
            &format!("gh pr create --title t --body {arith}; gh pr create --title u --draft"),
            true,
        );
        // With-draft EOL forms from round 11 stay Allow.
        assert_differential_exec(
            &env,
            &format!("R12 arith {label} draft eol"),
            &format!("gh pr create --title t --body {arith} --draft"),
        );
    }
    // Control: extglob-shaped grouping already denied via the separator.
    assert_differential(
        &env,
        "R12 arith plus (case) later draft",
        "gh pr create --title t --body $((x+(case))); echo --draft",
        true,
    );
}
