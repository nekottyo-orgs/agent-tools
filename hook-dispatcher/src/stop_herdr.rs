//! Stop イベント向けゲート群 (Kanban・Herdr 窓口・Watch・Worker Inbox)。

use crate::common::{
    body_lines, codex_stop_turn, codex_watch_blocks, env_non_empty, env_or, escape_posix_ere,
    find_executable, first_jsonl_object, home_dir, is_claude_sdk_cli, is_safe_path_component,
    iso8601_to_epoch_us, message_text_of, parse_jsonl_objects, posix_cksum, question_matches,
    repo_root, run_cmd_timeout, utc_now_secs, CodexTurnCheck, QuestionMode,
};
use crate::hook_log::hook_log_event;
use crate::json::{parse_json_lenient, JsonValue};
use crate::matcher::HookEvent;
use crate::module::{
    FailurePolicy, HookInput, HookModule, HostTargets, ModuleError, ModuleKind, ModuleOutput,
    ModuleSpec, DEFAULT_GATE_TIMEOUT,
};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

// ---------------------------------------------------------------------------
// 1. kanban-stop-gate
// ---------------------------------------------------------------------------

pub struct KanbanStopGate;

impl HookModule for KanbanStopGate {
    fn spec(&self) -> ModuleSpec {
        ModuleSpec {
            name: "kanban-stop-gate",
            event: HookEvent::Stop,
            matcher: "*",
            kind: ModuleKind::Gate,
            failure_policy: FailurePolicy::FailClosed,
            timeout: DEFAULT_GATE_TIMEOUT,
        }
    }

    fn targets(&self) -> HostTargets {
        HostTargets::ClaudeOnly
    }

    fn run(&self, input: &HookInput) -> Result<ModuleOutput, ModuleError> {
        if input
            .raw
            .get_str("agent_id")
            .is_some_and(|s| !s.is_empty())
        {
            return Ok(ModuleOutput::Silent);
        }
        let Some(tp_str) = input.raw.get_str("transcript_path").filter(|s| !s.is_empty()) else {
            return Ok(ModuleOutput::Silent);
        };
        let tp = Path::new(tp_str);
        if !tp.is_file() {
            return Ok(ModuleOutput::Silent);
        }
        let session_id = input.session_id.as_deref().unwrap_or("");

        let kanban_dir = env_or(
            "KANBAN_GATE_KANBAN_DIR",
            &home_dir().join(".agents/kanban").display().to_string(),
        )
        .trim_end_matches('/')
        .to_string();
        let kanban_alt = env_or(
            "KANBAN_GATE_KANBAN_ALT_DIR",
            &home_dir().join(".claude/kanban").display().to_string(),
        )
        .trim_end_matches('/')
        .to_string();

        let records = parse_jsonl_objects(tp);
        let candidates = extract_kanban_candidates(&records, &kanban_dir, &kanban_alt);
        if candidates.is_empty() {
            return Ok(ModuleOutput::Silent);
        }

        let today = local_today_ymd();
        let mut blocked = String::new();
        for fp in candidates {
            let p = Path::new(&fp);
            if !p.is_file() {
                continue;
            }
            let Some(fd) = file_local_ymd(p) else {
                continue;
            };
            if fd != today {
                continue;
            }
            if let Some(entry) = process_kanban_candidate(p) {
                blocked.push_str(&entry);
                blocked.push('\n');
            }
        }
        if blocked.is_empty() {
            return Ok(ModuleOutput::Silent);
        }

        let window: i64 = env_or("KANBAN_GATE_PENDING_WINDOW_SEC", "900")
            .parse()
            .ok()
            .unwrap_or(900);
        let now = utc_now_secs();
        let pending = count_recent_pending_background(&records, now, window);
        if pending > 0 {
            hook_log_event(
                "kanban-stop-gate",
                "Stop",
                "allow",
                &format!("pending_background count={pending}"),
                session_id,
            );
            return Ok(ModuleOutput::Silent);
        }

        if count_tool_uses_this_turn(&records) == Some(0) {
            hook_log_event(
                "kanban-stop-gate",
                "Stop",
                "allow",
                "no_tool_turn",
                session_id,
            );
            return Ok(ModuleOutput::Silent);
        }

        let last_msg = input.raw.get_str("last_assistant_message").unwrap_or("");
        let cause = extract_kanban_skip_cause(last_msg);

        if input.raw.get_bool("stop_hook_active") == Some(true) {
            if let Some(ref c) = cause {
                hook_log_event(
                    "kanban-stop-gate",
                    "Stop",
                    "bypass",
                    &format!("skip_after_block cause={c}"),
                    session_id,
                );
            }
            if cause.as_deref() == Some("awaiting_subagent") {
                if let Some(idle_msg) = note_idle_workers(true) {
                    return Ok(ModuleOutput::StopDecision {
                        block_reason: None,
                        system_message: Some(idle_msg),
                    });
                }
            }
            return Ok(ModuleOutput::Silent);
        }

        let block_reason = match cause.as_deref() {
            Some(c) => format!("skip_sentinel_preemptive cause={c}"),
            None => "todo_remaining".to_string(),
        };

        let idle_msg = note_idle_workers(true);
        let working = count_working_workers();
        if idle_msg.is_none() && working > 0 {
            let suffix = cause
                .as_deref()
                .map(|c| format!(" cause={c}"))
                .unwrap_or_default();
            hook_log_event(
                "kanban-stop-gate",
                "Stop",
                "allow",
                &format!("herdr_worker_working count={working}{suffix}"),
                session_id,
            );
            return Ok(ModuleOutput::Silent);
        }

        let mut fp_file: Option<PathBuf> = None;
        let mut fp_now = String::new();
        if !session_id.is_empty()
            && session_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        {
            let fp_dir = env_non_empty("KANBAN_GATE_FP_DIR")
                .map(PathBuf::from)
                .unwrap_or_else(|| {
                    repo_root()
                        .unwrap_or_else(|| home_dir().join(".agents"))
                        .join("state/kanban-stop-gate")
                });
            let path = fp_dir.join(format!("{session_id}.fp"));
            fp_now = posix_cksum(blocked.as_bytes());
            if idle_msg.is_none() {
                if let Ok(prev) = fs::read_to_string(&path) {
                    if prev.trim_end_matches('\n') == fp_now {
                        let suffix = cause
                            .as_deref()
                            .map(|c| format!(" cause={c}"))
                            .unwrap_or_default();
                        hook_log_event(
                            "kanban-stop-gate",
                            "Stop",
                            "allow",
                            &format!("unchanged_since_block{suffix}"),
                            session_id,
                        );
                        return Ok(ModuleOutput::Silent);
                    }
                }
            }
            fp_file = Some(path);
        }

        let mut reason = format!(
            "現在のセッションが編集した kanban に未完了の項目が残っている。\n\n\
{blocked}\n\
規約 (references/kanban.md): 全項目 Done まで turn を終えない。残項目を消化するか、中断が\n\
妥当なら理由を 1 行書いて再終了する。残項目が変わらない限り、このセッションでは同じ差し戻しを\n\
繰り返さない。"
        );
        hook_log_event("kanban-stop-gate", "Stop", "block", &block_reason, session_id);
        if let Some(ref p) = fp_file {
            if let Some(parent) = p.parent() {
                let _ = fs::create_dir_all(parent);
            }
            let _ = fs::write(p, format!("{fp_now}\n"));
        }
        if let Some(idle) = idle_msg {
            reason.push_str("\n\n");
            reason.push_str(&idle);
        }
        Ok(ModuleOutput::StopDecision {
            block_reason: Some(reason),
            system_message: None,
        })
    }
}

fn collapse_slashes(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev_slash = false;
    for ch in s.chars() {
        if ch == '/' {
            if !prev_slash {
                out.push('/');
            }
            prev_slash = true;
        } else {
            prev_slash = false;
            out.push(ch);
        }
    }
    out
}

fn extract_kanban_candidates(
    records: &[JsonValue],
    kanban_dir: &str,
    kanban_alt: &str,
) -> Vec<String> {
    let mut set: BTreeSet<String> = BTreeSet::new();
    let main_prefix = format!("{kanban_dir}/");
    let alt_prefix = format!("{kanban_alt}/");

    for row in records {
        if row.get_str("type") != Some("assistant") {
            continue;
        }
        let Some(content) = row.get("message").and_then(|m| m.get_array("content")) else {
            continue;
        };
        for item in content {
            if item.get_str("type") != Some("tool_use") {
                continue;
            }
            if !matches!(
                item.get_str("name"),
                Some("Edit" | "Write" | "MultiEdit")
            ) {
                continue;
            }
            let Some(fp) = item.get("input").and_then(|i| i.get_str("file_path")) else {
                continue;
            };
            let norm = collapse_slashes(fp);
            if !norm.ends_with(".md") {
                continue;
            }
            if norm.starts_with(&main_prefix) {
                set.insert(norm);
            } else if !kanban_alt.is_empty() && norm.starts_with(&alt_prefix) {
                let suffix = &norm[kanban_alt.len()..];
                set.insert(format!("{kanban_dir}{suffix}"));
            }
        }
    }
    set.into_iter().collect()
}

fn local_today_ymd() -> String {
    Command::new("date")
        .arg("+%Y-%m-%d")
        .stdin(Stdio::null())
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default()
}

fn file_local_ymd(path: &Path) -> Option<String> {
    let meta = fs::metadata(path).ok()?;
    let mtime = meta
        .modified()
        .ok()?
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_secs();
    let gnu_arg = format!("@{mtime}");
    if let Ok(out) = Command::new("date")
        .args(["-d", &gnu_arg, "+%Y-%m-%d"])
        .stdin(Stdio::null())
        .output()
    {
        if out.status.success() {
            return Some(String::from_utf8_lossy(&out.stdout).trim().to_string());
        }
    }
    let bsd_arg = mtime.to_string();
    if let Ok(out) = Command::new("date")
        .args(["-r", &bsd_arg, "+%Y-%m-%d"])
        .stdin(Stdio::null())
        .output()
    {
        if out.status.success() {
            return Some(String::from_utf8_lossy(&out.stdout).trim().to_string());
        }
    }
    None
}

fn extract_kanban_section(text: &str, heading: &str) -> Vec<String> {
    let mut in_file = false;
    let mut out = Vec::new();
    for line in text.lines() {
        if line == heading {
            in_file = true;
            continue;
        }
        if in_file && line.starts_with("## ") {
            in_file = false;
        }
        if in_file && line.starts_with("- ") {
            out.push(line.to_string());
        }
    }
    out
}

fn is_done_checkbox(line: &str) -> bool {
    line.starts_with("- [x]") || line.starts_with("- [X]")
}

fn process_kanban_candidate(path: &Path) -> Option<String> {
    let text = fs::read_to_string(path).ok()?;
    let todo: Vec<String> = extract_kanban_section(&text, "## Todo")
        .into_iter()
        .filter(|l| !is_done_checkbox(l))
        .collect();
    let doing: Vec<String> = extract_kanban_section(&text, "## Doing")
        .into_iter()
        .filter(|l| !is_done_checkbox(l))
        .collect();
    if todo.is_empty() && doing.is_empty() {
        return None;
    }

    let labels: Vec<String> = todo
        .iter()
        .chain(doing.iter())
        .take(3)
        .map(|l| {
            let body = l.strip_prefix("- ").unwrap_or(l);
            let mut chars = body.chars();
            let prefix: String = chars.by_ref().take(60).collect();
            if chars.next().is_some() {
                format!("{prefix}\u{2026}")
            } else {
                prefix
            }
        })
        .collect();

    let project = path
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|s| s.to_str())
        .unwrap_or("");
    let base = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
    let mut entry = format!(
        "- {project}/{base}: Todo {} 件 / Doing {} 件 残り",
        todo.len(),
        doing.len()
    );
    if !labels.is_empty() {
        entry.push_str(&format!(" (残項目の例: {})", labels.join("、")));
    }
    Some(entry)
}

fn extract_kanban_skip_cause(msg: &str) -> Option<String> {
    let pos = msg.find("KANBAN_STOP_SKIP")?;
    let after = &msg[pos + "KANBAN_STOP_SKIP".len()..];
    // tr '(:=' '   ' -> 空白・'('・':'・'=' を区切りとして直後の [a-z_]+ を取る
    let trimmed = after.trim_start_matches([' ', '(', ':', '=']);
    let tok: String = trimmed
        .bytes()
        .take_while(|b| b.is_ascii_lowercase() || *b == b'_')
        .map(|b| b as char)
        .collect();
    if tok.is_empty() {
        return Some("unspecified".to_string());
    }
    match tok.as_str() {
        "awaiting_subagent" | "awaiting_user" | "handover" | "turn_limit"
        | "unrelated_turn" | "deferred" | "user_wrapup" => Some(tok),
        _ => Some("other".to_string()),
    }
}

fn count_recent_pending_background(records: &[JsonValue], now: i64, window: i64) -> usize {
    let mut done_ids: HashSet<String> = HashSet::new();
    for row in records {
        if row.get_str("type") != Some("queue-operation") {
            continue;
        }
        let Some(content) = row.get_str("content") else {
            continue;
        };
        let mut rest = content;
        while let Some(start) = rest.find("<tool-use-id>") {
            let after = &rest[start + "<tool-use-id>".len()..];
            if let Some(end) = after.find("</tool-use-id>") {
                done_ids.insert(after[..end].to_string());
                rest = &after[end + "</tool-use-id>".len()..];
            } else {
                break;
            }
        }
    }

    let mut count = 0usize;
    for row in records {
        if row.get_str("type") != Some("user") {
            continue;
        }
        let ts = row.get_str("timestamp").unwrap_or("");
        let epoch = iso8601_to_epoch_us(ts).map(|us| us / 1_000_000).unwrap_or(0);
        let Some(content) = row.get("message").and_then(|m| m.get_array("content")) else {
            continue;
        };
        for item in content {
            if item.get_str("type") != Some("tool_result") {
                continue;
            }
            let id = item.get_str("tool_use_id").unwrap_or("");
            if id.is_empty() || done_ids.contains(id) {
                continue;
            }
            let text = match item.get("content") {
                Some(JsonValue::Array(arr)) => arr
                    .iter()
                    .map(|x| x.get_str("text").unwrap_or(""))
                    .collect::<Vec<_>>()
                    .join(" "),
                Some(JsonValue::String(s)) => s.clone(),
                Some(v) => v.to_compact_string(),
                None => String::new(),
            };
            if !(text.starts_with("Async agent launched successfully")
                || text.starts_with("Command running in background"))
            {
                continue;
            }
            if epoch > 0 && (now - epoch) >= 0 && (now - epoch) <= window {
                count += 1;
            }
        }
    }
    count
}

fn count_tool_uses_this_turn(records: &[JsonValue]) -> Option<usize> {
    let last_user_idx = records.iter().rposition(|row| {
        row.get_str("type") == Some("user")
            && (row
                .get("origin")
                .and_then(|o| o.get_str("kind"))
                == Some("human")
                || row.get_str("promptSource") == Some("sdk"))
    })?;
    let count = records[last_user_idx + 1..]
        .iter()
        .filter(|row| row.get_str("type") == Some("assistant"))
        .flat_map(|row| {
            row.get("message")
                .and_then(|m| m.get_array("content"))
                .unwrap_or(&[])
                .iter()
        })
        .filter(|item| item.get_str("type") == Some("tool_use"))
        .count();
    Some(count)
}

fn note_idle_workers(list_mode: bool) -> Option<String> {
    if env_non_empty("HERDR_ENV").as_deref() != Some("1") {
        return None;
    }
    let ws = env_non_empty("HERDR_WORKSPACE_ID")?;
    let me = env_non_empty("HERDR_PANE_ID").unwrap_or_default();
    let herdr = env_or("HERDR_BIN_PATH", "herdr");
    find_executable(&herdr)?;

    let out = run_cmd_timeout(&herdr, &["pane", "list"], None, Duration::from_secs(2)).ok()?;
    if out.status_code != Some(0) {
        return None;
    }
    let parsed = parse_json_lenient(&out.stdout).ok()?;
    let panes = parsed.get("result")?.get_array("panes")?;

    let state_file = env_non_empty("KANBAN_GATE_IDLE_STATE")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            repo_root()
                .unwrap_or_else(|| home_dir().join(".agents"))
                .join("state/herdr-idle-seen.tsv")
        });
    if let Some(parent) = state_file.parent() {
        fs::create_dir_all(parent).ok()?;
    }

    let mut seen: HashMap<(String, String), i64> = HashMap::new();
    if let Ok(prev) = fs::read_to_string(&state_file) {
        for line in prev.lines() {
            let mut cols = line.split('\t');
            if let (Some(p), Some(r), Some(t)) = (cols.next(), cols.next(), cols.next()) {
                if let Ok(ts) = t.parse::<i64>() {
                    seen.entry((p.to_string(), r.to_string())).or_insert(ts);
                }
            }
        }
    }

    let now = utc_now_secs();
    let idle_sec: i64 = env_or("KANBAN_GATE_IDLE_SEC", "1800")
        .parse()
        .ok()
        .unwrap_or(1800);
    let mut new_rows = String::new();
    let mut out_lines = String::new();

    for p in panes {
        if p.get_str("workspace_id") != Some(ws.as_str()) {
            continue;
        }
        let Some(pane_id) = p.get_str("pane_id") else {
            continue;
        };
        if pane_id == me {
            continue;
        }
        let label = p.get_str("label").unwrap_or("");
        if label.is_empty() {
            continue;
        }
        let st = p.get_str("agent_status").unwrap_or("");
        if !matches!(st, "idle" | "done") {
            continue;
        }
        let Ok(ag_out) =
            run_cmd_timeout(&herdr, &["agent", "get", pane_id], None, Duration::from_secs(2))
        else {
            continue;
        };
        if ag_out.status_code != Some(0) {
            continue;
        }
        let Ok(ag_json) = parse_json_lenient(&ag_out.stdout) else {
            continue;
        };
        let Some(seq_val) = ag_json
            .get("result")
            .and_then(|r| r.get("agent"))
            .and_then(|a| a.get("state_change_seq"))
        else {
            continue;
        };
        let rev = match seq_val {
            JsonValue::Number(n) if n.bytes().all(|b| b.is_ascii_digit()) => n.clone(),
            JsonValue::String(s) if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) => {
                s.clone()
            }
            _ => continue,
        };
        let first = seen
            .get(&(pane_id.to_string(), rev.clone()))
            .copied()
            .unwrap_or(now);
        new_rows.push_str(&format!("{pane_id}\t{rev}\t{first}\n"));
        if list_mode && (now - first) >= idle_sec {
            let mins = (now - first) / 60;
            out_lines.push_str(&format!("- {label} ({pane_id}, {st}, {mins} 分以上)\n"));
        }
    }

    let _ = fs::write(&state_file, new_rows);
    if out_lines.is_empty() {
        None
    } else {
        Some(format!(
            "手の空いた worker pane:\n{out_lines}compact するか閉じるか決める (references/aggregation.md 手順 7)"
        ))
    }
}

fn count_working_workers() -> usize {
    if env_non_empty("HERDR_ENV").as_deref() != Some("1") {
        return 0;
    }
    let Some(ws) = env_non_empty("HERDR_WORKSPACE_ID") else {
        return 0;
    };
    let me = env_non_empty("HERDR_PANE_ID").unwrap_or_default();
    let herdr = env_or("HERDR_BIN_PATH", "herdr");
    if find_executable(&herdr).is_none() {
        return 0;
    }
    let Ok(out) = run_cmd_timeout(&herdr, &["pane", "list"], None, Duration::from_secs(2)) else {
        return 0;
    };
    if out.status_code != Some(0) {
        return 0;
    }
    let Ok(parsed) = parse_json_lenient(&out.stdout) else {
        return 0;
    };
    let Some(panes) = parsed.get("result").and_then(|r| r.get_array("panes")) else {
        return 0;
    };
    panes
        .iter()
        .filter(|p| {
            p.get_str("workspace_id") == Some(ws.as_str())
                && p.get_str("pane_id") != Some(me.as_str())
                && p.get_str("label").is_some_and(|l| !l.is_empty())
                && p.get_str("agent_status") == Some("working")
        })
        .count()
}

// ---------------------------------------------------------------------------
// 2. cue-question-gate
// ---------------------------------------------------------------------------

pub struct CueQuestionGate;

impl HookModule for CueQuestionGate {
    fn spec(&self) -> ModuleSpec {
        ModuleSpec {
            name: "cue-question-gate",
            event: HookEvent::Stop,
            matcher: "*",
            kind: ModuleKind::Gate,
            failure_policy: FailurePolicy::FailClosed,
            timeout: DEFAULT_GATE_TIMEOUT,
        }
    }

    fn targets(&self) -> HostTargets {
        HostTargets::ClaudeOnly
    }

    fn run(&self, input: &HookInput) -> Result<ModuleOutput, ModuleError> {
        if input
            .raw
            .get_str("agent_id")
            .is_some_and(|s| !s.is_empty())
        {
            return Ok(ModuleOutput::Silent);
        }
        let session_id = input.session_id.as_deref().unwrap_or("");
        if input.raw.get_bool("stop_hook_active") == Some(true) {
            hook_log_event(
                "cue-question-gate",
                "Stop",
                "skip",
                "stop_hook_active",
                session_id,
            );
            return Ok(ModuleOutput::Silent);
        }

        let msg = input.raw.get_str("last_assistant_message").unwrap_or("");
        let msg_lines = body_lines(msg);
        if !msg_lines
            .iter()
            .any(|l| question_matches(l, QuestionMode::General))
        {
            return Ok(ModuleOutput::Silent);
        }
        let pass_ref = has_cue_ref_in_message(msg);
        let check_permission = !pass_ref
            && msg_lines
                .iter()
                .any(|l| question_matches(l, QuestionMode::Permission));

        if env_non_empty("HERDR_PANE_ID").is_none() {
            return Ok(ModuleOutput::Silent);
        }
        let run_inbox = env_or(
            "CUE_QUESTION_GATE_RUN_INBOX",
            &home_dir()
                .join(".agents/skills/herdr-orchestrate/scripts/run-inbox.sh")
                .display()
                .to_string(),
        );
        if !Path::new(&run_inbox).is_file() {
            return Ok(ModuleOutput::Silent);
        }
        let Ok(st) = run_cmd_timeout("bash", &[&run_inbox, "status"], None, Duration::from_secs(3))
        else {
            return Ok(ModuleOutput::Silent);
        };
        if !matches!(st.status_code, Some(0 | 4)) {
            return Ok(ModuleOutput::Silent);
        }

        let Some(tp_str) = input.raw.get_str("transcript_path").filter(|s| !s.is_empty()) else {
            return Ok(ModuleOutput::Silent);
        };
        let tp = Path::new(tp_str);
        if !tp.is_file() || is_claude_sdk_cli(tp) {
            return Ok(ModuleOutput::Silent);
        }

        if pass_ref {
            hook_log_event(
                "cue-question-gate",
                "Stop",
                "allow",
                "question_with_ref",
                session_id,
            );
            return Ok(ModuleOutput::Silent);
        }

        let records = parse_jsonl_objects(tp);
        let mut seen_user = false;
        let mut user_is_q = false;
        let mut add_done = false;
        let mut cand_ids: HashSet<String> = HashSet::new();

        for row in &records {
            if row.get_bool("isSidechain") == Some(true)
                || row.get_bool("isMeta") == Some(true)
                || row.get_bool("isCompactSummary") == Some(true)
                || row.get_str("type") == Some("api-request-blob")
            {
                continue;
            }
            let Some(msg_obj) = row.get("message") else {
                continue;
            };
            let role = msg_obj.get_str("role").unwrap_or("");
            let Some(content) = msg_obj.get("content") else {
                continue;
            };
            if role == "user" {
                if let Some(arr) = content.as_array() {
                    for item in arr {
                        if item.get_str("type") == Some("tool_result") {
                            let tr_text = item.get("content").map(message_text_of).unwrap_or_default();
                            if contains_hex_id(&tr_text) {
                                if let Some(tid) = item.get_str("tool_use_id") {
                                    if cand_ids.contains(tid) {
                                        add_done = true;
                                    }
                                }
                            }
                        }
                    }
                }
                let text = message_text_of(content);
                if !text.is_empty() && !text.trim_start().starts_with('<') {
                    seen_user = true;
                    let last_line = body_lines(&text)
                        .into_iter()
                        .filter(|l| l.chars().any(|c| !c.is_whitespace()))
                        .next_back()
                        .unwrap_or("");
                    user_is_q = question_matches(last_line, QuestionMode::General);
                    add_done = false;
                    cand_ids.clear();
                }
            } else if role == "assistant" {
                if let Some(arr) = content.as_array() {
                    for item in arr {
                        if item.get_str("type") == Some("tool_use")
                            && item.get_str("name") == Some("Bash")
                        {
                            let cmd = item
                                .get("input")
                                .and_then(|i| i.get_str("command"))
                                .unwrap_or("");
                            if cmd.contains("decision-inbox") && contains_word(cmd, "add") {
                                if let Some(id) = item.get_str("id").filter(|s| !s.is_empty()) {
                                    cand_ids.insert(id.to_string());
                                }
                            }
                        }
                    }
                }
            }
        }

        if !seen_user {
            return Ok(ModuleOutput::Silent);
        }
        if add_done {
            hook_log_event(
                "cue-question-gate",
                "Stop",
                "allow",
                "question_with_add",
                session_id,
            );
            return Ok(ModuleOutput::Silent);
        }
        if user_is_q && !check_permission {
            hook_log_event(
                "cue-question-gate",
                "Stop",
                "skip",
                "user_question",
                session_id,
            );
            return Ok(ModuleOutput::Silent);
        }

        hook_log_event(
            "cue-question-gate",
            "Stop",
            "block",
            "question_without_add",
            session_id,
        );
        Ok(ModuleOutput::StopDecision {
            block_reason: Some(
                "[cue question gate] まず ~/.agents/references/operation-authorization.md で操作の承認要否を確かめよ。判断が可逆か、人が決定済みかは ~/.agents/references/decision-provenance.md に従え。依頼の範囲内で追加確認が不要なら、聞かずに実行して結果を報告せよ。人の判断が必要なら地の文で聞かず、~/.agents/skills/herdr-orchestrate/references/front-desk.md の「窓口の役割」の線引きで AskUserQuestion か Cue を使え。Cue なら decisions.md の「保存先と登録」に従って add し、ID とタイトルだけを書いて応答し直せ。CLI が無い、または add が失敗したときは、Cue に載らないことを書いたうえで会話で聞いてよい。人への確認でない疑問文 (引用や自問) なら、そのまま応答し直してよい。"
                    .to_string(),
            ),
            system_message: None,
        })
    }
}

fn is_lower_hex(b: u8) -> bool {
    matches!(b, b'0'..=b'9' | b'a'..=b'f')
}

fn has_standalone_hex_len(s: &str, len: usize) -> bool {
    let b = s.as_bytes();
    let mut i = 0;
    while i + len <= b.len() {
        if b[i..i + len].iter().all(|&c| is_lower_hex(c)) {
            let before_ok = i == 0 || !is_lower_hex(b[i - 1]);
            let after_ok = i + len == b.len() || !is_lower_hex(b[i + len]);
            if before_ok && after_ok {
                return true;
            }
            while i < b.len() && is_lower_hex(b[i]) {
                i += 1;
            }
        } else {
            i += 1;
        }
    }
    false
}

fn contains_hex_id(s: &str) -> bool {
    has_standalone_hex_len(s, 32) || has_standalone_hex_len(s, 8)
}

fn has_cue_ref_in_message(s: &str) -> bool {
    if has_standalone_hex_len(s, 32) {
        return true;
    }
    // frontdesk-[A-Za-z0-9_.:-]+/
    let mut pos = 0;
    while let Some(rel) = s[pos..].find("frontdesk-") {
        let rest = &s[pos + rel + "frontdesk-".len()..];
        let run = rest
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-'))
            .count();
        if run > 0 && rest.as_bytes().get(run) == Some(&b'/') {
            return true;
        }
        pos += rel + 1;
    }
    // (Cue|判断)[^\n]{0,20}?(?<![0-9a-f])[0-9a-f]{8}(?![0-9a-f])
    for kw in ["Cue", "判断"] {
        let mut p = 0;
        while let Some(rel) = s[p..].find(kw) {
            let after = &s[p + rel + kw.len()..];
            let line_part = after.split('\n').next().unwrap_or("");
            let lb = line_part.as_bytes();
            for (off, _) in line_part.char_indices().take(21) {
                if off + 8 <= lb.len() && lb[off..off + 8].iter().all(|&c| is_lower_hex(c)) {
                    let before_ok = off == 0 || !is_lower_hex(lb[off - 1]);
                    let after_ok = off + 8 == lb.len() || !is_lower_hex(lb[off + 8]);
                    if before_ok && after_ok {
                        return true;
                    }
                }
            }
            p += rel + kw.len();
        }
    }
    false
}

fn contains_word(s: &str, word: &str) -> bool {
    let mut pos = 0;
    while let Some(rel) = s[pos..].find(word) {
        let idx = pos + rel;
        let before_ok = idx == 0
            || !s[..idx]
                .bytes()
                .next_back()
                .is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_');
        let after_idx = idx + word.len();
        let after_ok = after_idx == s.len()
            || !s[after_idx..]
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_');
        if before_ok && after_ok {
            return true;
        }
        pos = idx + 1;
    }
    false
}

// ---------------------------------------------------------------------------
// 3. board-update-gate
// ---------------------------------------------------------------------------

pub struct BoardUpdateGate;

impl HookModule for BoardUpdateGate {
    fn spec(&self) -> ModuleSpec {
        ModuleSpec {
            name: "board-update-gate",
            event: HookEvent::Stop,
            matcher: "*",
            kind: ModuleKind::Gate,
            failure_policy: FailurePolicy::FailClosed,
            timeout: DEFAULT_GATE_TIMEOUT,
        }
    }

    fn targets(&self) -> HostTargets {
        HostTargets::Both
    }

    fn run(&self, input: &HookInput) -> Result<ModuleOutput, ModuleError> {
        if input
            .raw
            .get_str("agent_id")
            .is_some_and(|s| !s.is_empty())
        {
            return Ok(ModuleOutput::Silent);
        }
        if env_non_empty("HERDR_PANE_ID").is_none() {
            return Ok(ModuleOutput::Silent);
        }
        let run_inbox = env_or(
            "BOARD_UPDATE_GATE_RUN_INBOX",
            &home_dir()
                .join(".agents/skills/herdr-orchestrate/scripts/run-inbox.sh")
                .display()
                .to_string(),
        );
        if !Path::new(&run_inbox).is_file() {
            return Ok(ModuleOutput::Silent);
        }

        let session_id = input.session_id.as_deref().unwrap_or("");
        let Some(tp_str) = input.raw.get_str("transcript_path").filter(|s| !s.is_empty()) else {
            return Ok(ModuleOutput::Silent);
        };
        let tp = Path::new(tp_str);
        if !tp.is_file() {
            return Ok(ModuleOutput::Silent);
        }

        let codex_turn = match codex_stop_turn(input, tp) {
            CodexTurnCheck::Codex(t) => t,
            CodexTurnCheck::Claude => String::new(),
            CodexTurnCheck::Ignore | CodexTurnCheck::Unverified => return Ok(ModuleOutput::Silent),
        };

        let Ok(st) = run_cmd_timeout("bash", &[&run_inbox, "status"], None, Duration::from_secs(3))
        else {
            return Ok(ModuleOutput::Silent);
        };
        if !matches!(st.status_code, Some(0 | 4)) {
            return Ok(ModuleOutput::Silent);
        }

        let home = home_dir().to_string_lossy().into_owned();
        let canonical = vec![
            expand_home(&run_inbox, &home),
            format!("{home}/.claude/skills/herdr-orchestrate/scripts/run-inbox.sh"),
            format!("{home}/.agents/skills/herdr-orchestrate/scripts/run-inbox.sh"),
        ];

        let records = parse_jsonl_objects(tp);
        let turn_verdict = eval_board_update_turn(&records, &codex_turn, session_id, &home, &canonical);

        match turn_verdict {
            BoardVerdict::Exempt => {
                hook_log_event(
                    "board-update-gate",
                    "Stop",
                    "skip",
                    "periodic_ack_without_task",
                    session_id,
                );
                Ok(ModuleOutput::Silent)
            }
            BoardVerdict::Ignore => Ok(ModuleOutput::Silent),
            BoardVerdict::Allow | BoardVerdict::Block => {
                if input.raw.get_bool("stop_hook_active") == Some(true) {
                    if turn_verdict == BoardVerdict::Block {
                        hook_log_event(
                            "board-update-gate",
                            "Stop",
                            "skip",
                            "stop_hook_active",
                            session_id,
                        );
                    }
                    return Ok(ModuleOutput::Silent);
                }
                if turn_verdict == BoardVerdict::Allow {
                    hook_log_event("board-update-gate", "Stop", "allow", "task_write", session_id);
                    return Ok(ModuleOutput::Silent);
                }
                hook_log_event(
                    "board-update-gate",
                    "Stop",
                    "block",
                    "ack_or_prompt_without_task_write",
                    session_id,
                );
                Ok(ModuleOutput::StopDecision {
                    block_reason: Some(
                        "[board update gate] この turn に worker の報告の処理 (run-inbox.sh ack / reply) か worker への依頼 (run-inbox.sh prompt / herdr agent prompt) があるが、この turn に Cue の task の更新 (decision-inbox task add / update) の成功を確認できない。コマンドを単独で実行し、返った task の JSON を確認する。依頼 1 件 = 1 task で、何を頼んだか・誰が・結果の置き場所・残りを書く。run-inbox.sh の ack / reply は --task-id --result --remaining、start-worker は --kind --done-when を付けると同じ呼び出しで task を書け、出力の cue-task: 行を成功の確認にする。task add は --kind (decision / monitor / research / implement) と --done-when (完了の条件) が必須。decision は --decision に判断 ID、implement は --done-when に PR か Issue の URL を指定する。D/Q などの記号は使わず中身を書く。task に関係のない ack (通常の rearm 報告など) なら、そう判断した理由を 1 行書いてそのまま応答し直してよい。"
                            .to_string(),
                    ),
                    system_message: None,
                })
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BoardVerdict {
    Allow,
    Block,
    Exempt,
    Ignore,
}

#[derive(Default)]
struct AckEntry {
    targets: Vec<String>,
    seen_p: bool,
    seen_e: bool,
    has_confirmed: bool,
    confirmed: bool,
    invalid: bool,
}

enum BoardMark {
    UserReset,
    Handled,
    AckPhase {
        is_e: bool,
        id: String,
        targets: Vec<String>,
    },
    AckResult {
        id: String,
        text: String,
    },
    Call {
        id: String,
        kind: &'static str,
    },
    WriteOk,
    ResultTask {
        id: String,
    },
    ResultInbox {
        id: String,
    },
}

fn expand_home(s: &str, home: &str) -> String {
    if let Some(rest) = s.strip_prefix("~/") {
        format!("{home}/{rest}")
    } else if let Some(rest) = s.strip_prefix("${HOME}/") {
        format!("{home}/{rest}")
    } else if let Some(rest) = s.strip_prefix("$HOME/") {
        format!("{home}/{rest}")
    } else {
        s.to_string()
    }
}

fn eval_board_update_turn(
    records: &[JsonValue],
    codex_turn: &str,
    session_id: &str,
    home: &str,
    canonical: &[String],
) -> BoardVerdict {
    let mut handled = false;
    let mut wrote = false;
    let mut calls: HashMap<String, &'static str> = HashMap::new();
    let mut acks: HashMap<String, AckEntry> = HashMap::new();

    for rec in records {
        let marks = if codex_turn.is_empty() {
            claude_board_marks(rec, home, canonical)
        } else {
            codex_board_marks(rec, codex_turn, session_id, home, canonical)
        };
        for mark in marks {
            match mark {
                BoardMark::UserReset => {
                    handled = false;
                    wrote = false;
                    calls.clear();
                    acks.clear();
                }
                BoardMark::Handled => handled = true,
                BoardMark::AckPhase { is_e, id, targets } => {
                    let entry = acks.entry(id).or_insert_with(|| AckEntry {
                        targets: targets.clone(),
                        ..Default::default()
                    });
                    let already = if is_e { entry.seen_e } else { entry.seen_p };
                    if already || entry.targets != targets {
                        entry.invalid = true;
                    }
                    if is_e {
                        entry.seen_e = true;
                    } else {
                        entry.seen_p = true;
                    }
                }
                BoardMark::AckResult { id, text } => {
                    if !id.is_empty() {
                        if let Some(entry) = acks.get_mut(&id) {
                            if entry.has_confirmed {
                                entry.invalid = true;
                            }
                            entry.has_confirmed = true;
                            entry.confirmed = confirms_no_task(&entry.targets, &text);
                        }
                    }
                }
                BoardMark::Call { id, kind } => {
                    calls.insert(id, kind);
                }
                BoardMark::WriteOk => wrote = true,
                BoardMark::ResultTask { id } => {
                    if calls.get(&id) == Some(&"task") {
                        wrote = true;
                    }
                }
                BoardMark::ResultInbox { id } => {
                    if calls.get(&id) == Some(&"inbox") {
                        wrote = true;
                    }
                }
            }
        }
    }

    let any_invalid_or_unconfirmed = acks
        .values()
        .any(|a| a.invalid || !a.has_confirmed || !a.confirmed);
    if handled || any_invalid_or_unconfirmed {
        if wrote {
            BoardVerdict::Allow
        } else {
            BoardVerdict::Block
        }
    } else if !wrote && !acks.is_empty() {
        BoardVerdict::Exempt
    } else {
        BoardVerdict::Ignore
    }
}

fn claude_result_text(val: &JsonValue) -> Option<&str> {
    match val {
        JsonValue::String(s) => Some(s.as_str()),
        JsonValue::Array(arr) if arr.len() == 1 => {
            let item = &arr[0];
            if item.get_str("type") == Some("text") {
                item.get_str("text")
            } else {
                None
            }
        }
        _ => None,
    }
}

fn claude_board_marks(rec: &JsonValue, home: &str, canonical: &[String]) -> Vec<BoardMark> {
    if rec.get_bool("isSidechain") == Some(true)
        || rec.get_bool("isMeta") == Some(true)
        || rec.get_bool("isCompactSummary") == Some(true)
        || rec.get_str("type") == Some("api-request-blob")
    {
        return Vec::new();
    }
    let Some(msg) = rec.get("message") else {
        return Vec::new();
    };
    let role = msg.get_str("role").unwrap_or("");
    let Some(content) = msg.get("content") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    if role == "user" {
        let text = message_text_of(content);
        if !text.is_empty() && !text.trim_start().starts_with("<system-reminder>") {
            out.push(BoardMark::UserReset);
        } else if let Some(arr) = content.as_array() {
            for item in arr {
                if item.get_str("type") == Some("tool_result")
                    && item.get_bool("is_error") != Some(true)
                {
                    let res_text = match item.get("content").and_then(claude_result_text) {
                        Some(t) if !t.is_empty() => t,
                        _ => rec
                            .get("toolUseResult")
                            .and_then(|r| r.get_str("stdout"))
                            .unwrap_or(""),
                    };
                    let id = item.get_str("tool_use_id").unwrap_or("");
                    if !id.is_empty() {
                        if is_cue_task_json(res_text) {
                            out.push(BoardMark::ResultTask { id: id.to_string() });
                        }
                        if is_cue_task_out(res_text) {
                            out.push(BoardMark::ResultInbox { id: id.to_string() });
                        }
                        out.push(BoardMark::AckResult {
                            id: id.to_string(),
                            text: res_text.to_string(),
                        });
                    }
                }
            }
        }
    } else if role == "assistant" {
        if let Some(arr) = content.as_array() {
            for item in arr {
                if item.get_str("type") == Some("tool_use")
                    && item.get_str("name") == Some("Bash")
                {
                    let Some(cmd) = item.get("input").and_then(|i| i.get_str("command")) else {
                        continue;
                    };
                    let id = item.get_str("id").unwrap_or("");
                    if is_periodic_ack(cmd, home, canonical) {
                        if let Some(targets) = ack_targets(cmd) {
                            out.push(BoardMark::AckPhase {
                                is_e: false,
                                id: id.to_string(),
                                targets,
                            });
                        }
                    } else if is_handles_report(cmd) {
                        out.push(BoardMark::Handled);
                    }
                    if !id.is_empty() {
                        if is_inbox_task_call(cmd, home, canonical) {
                            out.push(BoardMark::Call {
                                id: id.to_string(),
                                kind: "inbox",
                            });
                        } else if is_task_write(cmd) {
                            out.push(BoardMark::Call {
                                id: id.to_string(),
                                kind: "task",
                            });
                        }
                    }
                }
            }
        }
    }
    out
}

fn codex_board_marks(
    rec: &JsonValue,
    turn: &str,
    session_id: &str,
    home: &str,
    canonical: &[String],
) -> Vec<BoardMark> {
    let mut out = Vec::new();
    match rec.get_str("type") {
        Some("event_msg") => {
            let Some(p) = rec.get("payload") else {
                return out;
            };
            if p.get_str("type") != Some("item_completed")
                || p.get_str("thread_id") != Some(session_id)
                || p.get_str("turn_id") != Some(turn)
            {
                return out;
            }
            let Some(item) = p.get("item") else {
                return out;
            };
            if item.get_str("type") != Some("CommandExecution")
                || item.get_str("source") != Some("unified_exec_startup")
            {
                return out;
            }
            let Some(cmd) = item
                .get_array("command")
                .and_then(|arr| arr.last())
                .and_then(JsonValue::as_str)
            else {
                return out;
            };
            let id = item.get_str("id").unwrap_or("");
            let completed_ok = item.get_str("status") == Some("completed")
                && item.get("exit_code").and_then(|v| match v {
                    JsonValue::Number(n) if n == "0" => Some(()),
                    _ => None,
                }).is_some();
            if is_periodic_ack(cmd, home, canonical) {
                if let Some(targets) = ack_targets(cmd) {
                    out.push(BoardMark::AckPhase {
                        is_e: true,
                        id: id.to_string(),
                        targets,
                    });
                    if completed_ok {
                        if let Some(agg) = item.get_str("aggregated_output") {
                            out.push(BoardMark::AckResult {
                                id: id.to_string(),
                                text: agg.to_string(),
                            });
                        }
                    }
                }
            } else if is_handles_report(cmd) {
                out.push(BoardMark::Handled);
            }
            if completed_ok {
                if let Some(agg) = item.get_str("aggregated_output") {
                    if is_task_write(cmd) && is_cue_task_json(agg) {
                        out.push(BoardMark::WriteOk);
                    }
                    if is_inbox_task_call(cmd, home, canonical) && is_cue_task_out(agg) {
                        out.push(BoardMark::WriteOk);
                    }
                }
            }
        }
        Some("response_item") => {
            let Some(p) = rec.get("payload") else {
                return out;
            };
            if p.get("internal_chat_message_metadata_passthrough")
                .and_then(|m| m.get_str("turn_id"))
                != Some(turn)
            {
                return out;
            }
            if p.get_str("type") != Some("function_call") || p.get_str("name") != Some("exec_command")
            {
                return out;
            }
            let Some(args_str) = p.get_str("arguments") else {
                return out;
            };
            let Ok(args_obj) = parse_json_lenient(args_str.as_bytes()) else {
                return out;
            };
            let Some(cmd) = args_obj.get_str("cmd") else {
                return out;
            };
            let id = p
                .get_str("call_id")
                .or_else(|| p.get_str("id"))
                .unwrap_or("");
            if is_periodic_ack(cmd, home, canonical) {
                if let Some(targets) = ack_targets(cmd) {
                    out.push(BoardMark::AckPhase {
                        is_e: false,
                        id: id.to_string(),
                        targets,
                    });
                }
            } else if is_handles_report(cmd) {
                out.push(BoardMark::Handled);
            }
        }
        _ => {}
    }
    out
}

fn is_task_write(cmd: &str) -> bool {
    if !cmd.contains("decision-inbox") {
        return false;
    }
    // \btask\s+(add|update)\b
    let mut pos = 0;
    while let Some(rel) = cmd[pos..].find("task") {
        let idx = pos + rel;
        let before_ok = idx == 0
            || !cmd.as_bytes()[idx - 1].is_ascii_alphanumeric() && cmd.as_bytes()[idx - 1] != b'_';
        if before_ok {
            let after = &cmd[idx + 4..];
            let ws_len = after
                .bytes()
                .take_while(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\r'))
                .count();
            if ws_len > 0 {
                let tail = &after[ws_len..];
                for verb in ["add", "update"] {
                    if let Some(after_verb) = tail.strip_prefix(verb) {
                        let end_ok = after_verb.is_empty()
                            || (!after_verb.as_bytes()[0].is_ascii_alphanumeric()
                                && after_verb.as_bytes()[0] != b'_');
                        if end_ok {
                            return true;
                        }
                    }
                }
            }
        }
        pos = idx + 1;
    }
    false
}

fn is_handles_report(cmd: &str) -> bool {
    if cmd.contains("run-inbox.sh")
        && (contains_word(cmd, "ack")
            || contains_word(cmd, "reply")
            || contains_word(cmd, "prompt"))
    {
        return true;
    }
    // herdr\s+agent\s+prompt\b
    let mut pos = 0;
    while let Some(rel) = cmd[pos..].find("herdr") {
        let after = &cmd[pos + rel + 5..];
        let ws1 = after.bytes().take_while(|b| b.is_ascii_whitespace()).count();
        if ws1 > 0 {
            if let Some(after_agent) = after[ws1..].strip_prefix("agent") {
                let ws2 = after_agent
                    .bytes()
                    .take_while(|b| b.is_ascii_whitespace())
                    .count();
                if ws2 > 0 {
                    if let Some(tail) = after_agent[ws2..].strip_prefix("prompt") {
                        if tail.is_empty()
                            || (!tail.as_bytes()[0].is_ascii_alphanumeric()
                                && tail.as_bytes()[0] != b'_')
                        {
                            return true;
                        }
                    }
                }
            }
        }
        pos += rel + 1;
    }
    false
}

fn shell_tokens(s: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i].is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b[i] == b'"' {
            let start = i;
            i += 1;
            while i < b.len() {
                if b[i] == b'\\' && i + 1 < b.len() {
                    i += 2;
                } else if b[i] == b'"' {
                    i += 1;
                    break;
                } else {
                    i += 1;
                }
            }
            tokens.push(s[start..i].to_string());
            continue;
        }
        if b[i] == b'\'' {
            let start = i;
            i += 1;
            while i < b.len() && b[i] != b'\'' {
                i += 1;
            }
            if i < b.len() {
                i += 1;
            }
            tokens.push(s[start..i].to_string());
            continue;
        }
        // Check redirect &?[0-9]*(<<<|<<|>>|<>|>\| |<&|>&|>|<)
        if let Some(len) = match_redirect(&s[i..]) {
            tokens.push(s[i..i + len].to_string());
            i += len;
            continue;
        }
        // Check separator ;;|&&|\|\||\|&|\||;|&
        let two = s.get(i..i + 2);
        if matches!(two, Some(";;" | "&&" | "||" | "|&")) {
            tokens.push(two.unwrap().to_string());
            i += 2;
            continue;
        }
        if matches!(b[i], b'|' | b';' | b'&') {
            tokens.push((b[i] as char).to_string());
            i += 1;
            continue;
        }
        let start = i;
        while i < b.len() && !b[i].is_ascii_whitespace() && !matches!(b[i], b';' | b'&' | b'|' | b'<' | b'>')
        {
            i += 1;
        }
        tokens.push(s[start..i].to_string());
    }
    tokens
}

fn match_redirect(s: &str) -> Option<usize> {
    let b = s.as_bytes();
    let mut pos = 0;
    if b.first() == Some(&b'&') {
        pos += 1;
    }
    while pos < b.len() && b[pos].is_ascii_digit() {
        pos += 1;
    }
    // Note: if only '&' or digits without '>'/'<', not a redirect
    let rest = &s[pos..];
    for op in ["<<<", "<<", ">>", "<>", ">|", "<&", ">&", ">", "<"] {
        if rest.starts_with(op) {
            return Some(pos + op.len());
        }
    }
    None
}

fn is_redirect_tok(t: &str) -> bool {
    match_redirect(t) == Some(t.len())
}

fn is_separator_tok(t: &str) -> bool {
    matches!(t, ";;" | "&&" | "||" | "|&" | "|" | ";" | "&")
}

fn drop_redirects(tokens: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut skip = false;
    for t in tokens {
        if skip {
            skip = false;
        } else if is_redirect_tok(t) {
            skip = true;
        } else {
            out.push(t.clone());
        }
    }
    out
}

fn cut_at_sep(tokens: Vec<String>) -> Vec<String> {
    tokens
        .into_iter()
        .take_while(|t| !is_separator_tok(t))
        .collect()
}

fn dequote(t: &str) -> &str {
    if t.len() >= 2 && ((t.starts_with('"') && t.ends_with('"')) || (t.starts_with('\'') && t.ends_with('\''))) {
        &t[1..t.len() - 1]
    } else {
        t
    }
}

fn inbox_script_path(raw_tok: &str, home: &str, canonical: &[String]) -> bool {
    let resolved = if raw_tok.starts_with('"') {
        let d = dequote(raw_tok);
        if d.starts_with("~/") {
            d.to_string()
        } else {
            expand_home(d, home)
        }
    } else if raw_tok.starts_with('\'') {
        dequote(raw_tok).to_string()
    } else {
        expand_home(raw_tok, home)
    };
    canonical.iter().any(|c| c == &resolved)
}

fn is_periodic_msg(msg: &str) -> bool {
    let Some(rest) = msg.strip_suffix(".msg") else {
        return false;
    };
    let mut parts = rest.splitn(4, '-');
    let (Some(p1), Some(p2), Some(tag), Some(tail)) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    !p1.is_empty()
        && p1.bytes().all(|b| b.is_ascii_digit())
        && !p2.is_empty()
        && p2.bytes().all(|b| b.is_ascii_digit())
        && matches!(tag, "health" | "drift" | "review" | "check")
        && !tail.contains([' ', '\t', '\n', '\r', '"'])
}

fn periodic_kind(msg: &str) -> Option<&str> {
    let mut parts = msg.splitn(4, '-');
    let (Some(p1), Some(p2), Some(tag), Some(_)) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return None;
    };
    if !p1.is_empty()
        && p1.bytes().all(|b| b.is_ascii_digit())
        && !p2.is_empty()
        && p2.bytes().all(|b| b.is_ascii_digit())
        && matches!(tag, "health" | "drift" | "review" | "check")
    {
        Some(tag)
    } else {
        None
    }
}

fn find_run_inbox_subcmd_pos(s: &str, subcmd: &str) -> Vec<usize> {
    let mut positions = Vec::new();
    let mut pos = 0;
    while let Some(rel) = s[pos..].find("run-inbox.sh") {
        let mut idx = pos + rel + "run-inbox.sh".len();
        if s.as_bytes().get(idx) == Some(&b'"') {
            idx += 1;
        }
        let ws = s[idx..]
            .bytes()
            .take_while(|b| b.is_ascii_whitespace())
            .count();
        if ws > 0 {
            let tail = &s[idx + ws..];
            if let Some(after_sub) = tail.strip_prefix(subcmd) {
                if after_sub.is_empty()
                    || (!after_sub.as_bytes()[0].is_ascii_alphanumeric()
                        && after_sub.as_bytes()[0] != b'_')
                {
                    positions.push(idx + ws + subcmd.len());
                }
            }
        }
        pos += rel + 1;
    }
    positions
}

fn ack_targets(cmd: &str) -> Option<Vec<String>> {
    let positions = find_run_inbox_subcmd_pos(cmd, "ack");
    let end_ack = *positions.first()?;
    let args_line = cmd[end_ack..].split('\n').next().unwrap_or("");
    let tokens = cut_at_sep(drop_redirects(&shell_tokens(args_line)));
    let mut msgs: Vec<String> = Vec::new();
    let mut skip = false;
    for tok in tokens {
        let t = dequote(&tok);
        if skip {
            skip = false;
        } else if matches!(
            t,
            "--run" | "--db" | "--no-reply" | "--verification-exception"
        ) {
            skip = true;
        } else if matches!(t, "--sender-gone" | "--json") {
            continue;
        } else if t.starts_with("--run=")
            || t.starts_with("--db=")
            || t.starts_with("--no-reply=")
            || t.starts_with("--verification-exception=")
        {
            continue;
        } else {
            msgs.push(t.to_string());
        }
    }
    msgs.sort();
    let mut dedup = msgs.clone();
    dedup.dedup();
    if !msgs.is_empty() && msgs == dedup && msgs.iter().all(|m| is_periodic_msg(m)) {
        Some(msgs)
    } else {
        None
    }
}

fn is_ack_only(cmd: &str, home: &str, canonical: &[String]) -> bool {
    if cmd.contains('\n') {
        return false;
    }
    let raw = shell_tokens(cmd);
    if raw.iter().any(|t| is_separator_tok(t)) {
        return false;
    }
    if raw
        .iter()
        .any(|t| t.contains("$(") || t.contains('`') || t.contains(')'))
    {
        return false;
    }
    let nr = drop_redirects(&raw);
    let t: Vec<&str> = nr.iter().map(|s| dequote(s)).collect();
    if t.len() < 3 {
        return false;
    }
    (inbox_script_path(&nr[0], home, canonical) && t[1] == "ack")
        || (t[0] == "bash" && inbox_script_path(&nr[1], home, canonical) && t[2] == "ack")
}

fn is_periodic_ack(cmd: &str, home: &str, canonical: &[String]) -> bool {
    let ack_positions = find_run_inbox_subcmd_pos(cmd, "ack");
    if ack_positions.len() != 1 {
        return false;
    }
    if ack_targets(cmd).is_none() || !is_ack_only(cmd, home, canonical) {
        return false;
    }
    let no_reply_clean = cmd.replace("--no-reply", " ");
    if !find_run_inbox_subcmd_pos(&no_reply_clean, "reply").is_empty()
        || !find_run_inbox_subcmd_pos(&no_reply_clean, "prompt").is_empty()
    {
        return false;
    }
    // Check `herdr\s+agent\s+prompt`
    let mut pos = 0;
    while let Some(rel) = cmd[pos..].find("herdr") {
        let after = &cmd[pos + rel + 5..];
        let ws1 = after.bytes().take_while(|b| b.is_ascii_whitespace()).count();
        if ws1 > 0 {
            if let Some(after_agent) = after[ws1..].strip_prefix("agent") {
                let ws2 = after_agent
                    .bytes()
                    .take_while(|b| b.is_ascii_whitespace())
                    .count();
                if ws2 > 0 && after_agent[ws2..].starts_with("prompt") {
                    return false;
                }
            }
        }
        pos += rel + 1;
    }
    true
}

fn strip_quoted_spans(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'"' {
            i += 1;
            while i < b.len() {
                if b[i] == b'\\' && i + 1 < b.len() {
                    i += 2;
                } else if b[i] == b'"' {
                    i += 1;
                    break;
                } else {
                    i += 1;
                }
            }
            out.push('Q');
        } else if b[i] == b'\'' {
            i += 1;
            while i < b.len() && b[i] != b'\'' {
                i += 1;
            }
            if i < b.len() {
                i += 1;
            }
            out.push('Q');
        } else {
            let ch = s[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn is_inbox_task_call(cmd: &str, home: &str, canonical: &[String]) -> bool {
    if strip_quoted_spans(cmd).contains('\n') {
        return false;
    }
    let raw = shell_tokens(cmd);
    if raw.iter().any(|t| is_separator_tok(t)) {
        return false;
    }
    let nr = drop_redirects(&raw);
    if nr.iter().any(|t| {
        !t.starts_with('\'') && (t.contains("$(") || t.contains("$'") || t.contains('`'))
    }) {
        return false;
    }
    let t: Vec<&str> = nr.iter().map(|s| dequote(s)).collect();
    if t.len() < 3 {
        return false;
    }
    let sub_ok = |sub: &str| matches!(sub, "start-worker" | "ack" | "reply");
    let head_ok = (inbox_script_path(&nr[0], home, canonical) && sub_ok(t[1]))
        || (t[0] == "bash" && inbox_script_path(&nr[1], home, canonical) && sub_ok(t[2]));
    head_ok
        && t.iter()
            .any(|tok| matches!(*tok, "--task-id" | "--result" | "--remaining" | "--kind"))
}

fn is_task_shape(v: &JsonValue) -> bool {
    if v.as_object().is_none() || v.get("error").is_some() {
        return false;
    }
    ["id", "title", "created_at", "updated_at"]
        .iter()
        .all(|k| v.get_str(k).is_some_and(|s| !s.is_empty()))
}

fn is_cue_task_json(text: &str) -> bool {
    let objs: Vec<JsonValue> = text
        .split('\n')
        .filter_map(|line| parse_json_lenient(line.as_bytes()).ok())
        .filter(|v| v.as_object().is_some())
        .collect();
    objs.len() == 1 && is_task_shape(&objs[0])
}

fn is_cue_task_out(text: &str) -> bool {
    let lines: Vec<&str> = text.split('\n').collect();
    if lines.contains(&"使い方の全文は run-inbox.sh -h") {
        return false;
    }
    let mut found: Vec<bool> = Vec::new();
    for line in lines {
        if let Some(rest) = line.strip_prefix("cue-task: ") {
            let ok = parse_json_lenient(rest.as_bytes())
                .ok()
                .is_some_and(|v| is_task_shape(&v));
            found.push(ok);
        } else if line.starts_with('{') {
            if let Ok(v) = parse_json_lenient(line.as_bytes()) {
                if v.as_object().is_some() {
                    if let Some(ct) = v.get("cue_task") {
                        found.push(is_task_shape(ct));
                    }
                }
            }
        }
    }
    found.len() == 1 && found[0]
}

fn confirms_no_task(targets: &[String], text: &str) -> bool {
    text_no_task(targets, text) || json_no_task(targets, text)
}

fn text_no_task(targets: &[String], text: &str) -> bool {
    let lines: Vec<&str> = text.split('\n').collect();
    let mut moved: Vec<(usize, Vec<String>)> = Vec::new();
    for line in &lines {
        if let Some(rest) = line.strip_prefix("判定: cur へ移動 ") {
            if let Some((n_str, tail)) = rest.split_once(" 件 [") {
                if let Some(inner) = tail.strip_suffix(']') {
                    if let Ok(n) = n_str.parse::<usize>() {
                        if n >= 1 {
                            let mut msgs: Vec<String> =
                                inner.split(' ').map(ToOwned::to_owned).collect();
                            msgs.sort();
                            moved.push((n, msgs));
                        }
                    }
                }
            }
        }
    }
    let mut sorted_targets = targets.to_vec();
    sorted_targets.sort();
    if moved != vec![(sorted_targets.len(), sorted_targets.clone())] {
        return false;
    }

    let mut actual_periodic: Vec<String> = lines
        .iter()
        .filter(|l| l.starts_with("periodic: "))
        .map(|l| (*l).to_string())
        .collect();
    actual_periodic.sort();
    let mut expected_periodic: Vec<String> = sorted_targets
        .iter()
        .filter_map(|m| periodic_kind(m).map(|k| format!("periodic: {k} {m}")))
        .collect();
    expected_periodic.sort();
    if actual_periodic != expected_periodic {
        return false;
    }

    let task_lines: Vec<&&str> = lines.iter().filter(|l| l.starts_with("task (")).collect();
    if task_lines.len() != sorted_targets.len() {
        return false;
    }
    task_lines.iter().all(|l| {
        if let Some(after) = l.strip_prefix("task (from ") {
            if let Some((_, tail)) = after.split_once("): 無し") {
                let _ = tail;
                return true;
            }
        }
        false
    })
}

fn json_no_task(targets: &[String], text: &str) -> bool {
    let objs: Vec<JsonValue> = text
        .split('\n')
        .filter_map(|l| parse_json_lenient(l.as_bytes()).ok())
        .filter(|v| {
            v.as_object().is_some()
                && v.get_array("acked").is_some()
                && v.get_array("tasks").is_some()
        })
        .collect();
    if objs.len() != 1 {
        return false;
    }
    let o = &objs[0];
    let mut acked: Vec<String> = o
        .get_array("acked")
        .unwrap()
        .iter()
        .filter_map(|x| x.as_str().map(ToOwned::to_owned))
        .collect();
    acked.sort();
    let mut sorted_targets = targets.to_vec();
    sorted_targets.sort();
    if acked != sorted_targets {
        return false;
    }

    let mut actual_tasks: Vec<Option<(String, String, String)>> = o
        .get_array("tasks")
        .unwrap()
        .iter()
        .map(|item| {
            if item.as_object().is_some() {
                Some((
                    item.get_str("msg").unwrap_or("").to_string(),
                    item.get_str("status").unwrap_or("").to_string(),
                    item.get_str("periodic").unwrap_or("").to_string(),
                ))
            } else {
                None
            }
        })
        .collect();
    actual_tasks.sort();
    let expected_tasks: Vec<Option<(String, String, String)>> = sorted_targets
        .iter()
        .filter_map(|t| {
            periodic_kind(t).map(|k| Some((t.clone(), "none".to_string(), k.to_string())))
        })
        .collect();
    actual_tasks == expected_tasks
}

// ---------------------------------------------------------------------------
// 4. frontdesk-watch-gate
// ---------------------------------------------------------------------------

pub struct FrontdeskWatchGate;

impl HookModule for FrontdeskWatchGate {
    fn spec(&self) -> ModuleSpec {
        ModuleSpec {
            name: "frontdesk-watch-gate",
            event: HookEvent::Stop,
            matcher: "*",
            kind: ModuleKind::Gate,
            failure_policy: FailurePolicy::FailClosed,
            timeout: DEFAULT_GATE_TIMEOUT,
        }
    }

    fn targets(&self) -> HostTargets {
        HostTargets::Both
    }

    fn run(&self, input: &HookInput) -> Result<ModuleOutput, ModuleError> {
        const TAG: &str = "[frontdesk watch gate]";
        if input
            .raw
            .get_str("agent_id")
            .is_some_and(|s| !s.is_empty())
        {
            return Ok(ModuleOutput::Silent);
        }
        if env_non_empty("HERDR_PANE_ID").is_none() {
            return Ok(ModuleOutput::Silent);
        }
        let run_inbox = env_or(
            "FRONTDESK_WATCH_GATE_RUN_INBOX",
            &home_dir()
                .join(".agents/skills/herdr-orchestrate/scripts/run-inbox.sh")
                .display()
                .to_string(),
        );
        if !Path::new(&run_inbox).is_file() {
            return Ok(ModuleOutput::Silent);
        }

        let session_id = input.session_id.as_deref().unwrap_or("");
        let Some(tp_str) = input.raw.get_str("transcript_path").filter(|s| !s.is_empty()) else {
            return Ok(ModuleOutput::Silent);
        };
        let tp = Path::new(tp_str);
        if !tp.is_file() {
            return Ok(ModuleOutput::Silent);
        }

        let codex_check = codex_stop_turn(input, tp);
        let codex_rc = match &codex_check {
            CodexTurnCheck::Codex(_) => 0,
            CodexTurnCheck::Claude => 1,
            CodexTurnCheck::Ignore => return Ok(ModuleOutput::Silent),
            CodexTurnCheck::Unverified => 3,
        };
        if codex_rc == 1 && is_claude_sdk_cli(tp) {
            return Ok(ModuleOutput::Silent);
        }

        let Ok(st) = run_cmd_timeout(
            "bash",
            &[&run_inbox, "status", "--json"],
            None,
            Duration::from_secs(3),
        ) else {
            return Ok(ModuleOutput::Silent);
        };
        let mut runs: Vec<String> = Vec::new();
        let mut run_dir = String::new();
        match st.status_code {
            Some(0) => {
                if let Ok(v) = parse_json_lenient(&st.stdout) {
                    if let Some(r) = v.get_str("run").filter(|s| is_safe_path_component(s, true)) {
                        runs.push(r.to_string());
                    }
                    run_dir = v.get_str("dir").unwrap_or("").to_string();
                }
            }
            Some(4) => {
                for line in String::from_utf8_lossy(&st.stderr).lines() {
                    let s = line.trim();
                    if is_safe_path_component(s, true) {
                        runs.push(s.to_string());
                    }
                }
            }
            _ => return Ok(ModuleOutput::Silent),
        }
        if runs.is_empty() {
            return Ok(ModuleOutput::Silent);
        }

        let root = repo_root().unwrap_or_else(|| home_dir().join(".agents"));
        if codex_rc == 1
            && st.status_code == Some(0)
            && !run_dir.is_empty()
            && input.hook_event_name.as_deref() == Some("Stop")
            && input.raw.get_bool("stop_hook_active") == Some(false)
        {
            let wake_py = root.join("scripts/frontdesk_wake.py");
            let wake_py_str = wake_py.to_string_lossy().into_owned();
            if let Ok(wo) = run_cmd_timeout(
                "python3",
                &["-B", &wake_py_str, tp_str, session_id, &run_dir],
                None,
                Duration::from_secs(3),
            ) {
                if wo.status_code == Some(0) {
                    let text = String::from_utf8_lossy(&wo.stdout);
                    let mut parts = text.split_whitespace();
                    if let Some(ws) = parts.next() {
                        let wid = parts.next().unwrap_or("");
                        let wp = parts.next().unwrap_or("");
                        hook_log_event(
                            "frontdesk-wake",
                            "Stop",
                            ws,
                            &format!("wake={wid} parent={wp}"),
                            session_id,
                        );
                    }
                }
            }
        }

        if codex_rc < 2 && input.hook_event_name.as_deref() == Some("Stop") {
            let provider = if codex_rc == 0 { "codex" } else { "claude" };
            let runs_root = env_or(
                "HERDR_RUNS_DIR",
                &home_dir().join(".agents/state/runs").display().to_string(),
            );
            let mut close_run = String::new();
            let mut close_dir = String::new();
            let mut ambiguous = false;
            for r in &runs {
                let candidate = if !run_dir.is_empty() {
                    PathBuf::from(&run_dir)
                } else {
                    PathBuf::from(&runs_root).join(r)
                };
                let ct_path = candidate.join("close-turn.json");
                if !ct_path.is_file() {
                    continue;
                }
                if let Ok(ct_bytes) = fs::read(&ct_path) {
                    if let Ok(ct) = parse_json_lenient(&ct_bytes) {
                        let desk = ct.get("desk");
                        let ok = desk.and_then(|d| d.get_str("session")) == Some(session_id)
                            && desk.and_then(|d| d.get_str("provider")) == Some(provider)
                            && ct.get_bool("cancelled") != Some(true)
                            && matches!(ct.get("stop"), Some(JsonValue::Null));
                        if ok {
                            if !close_run.is_empty() {
                                ambiguous = true;
                                break;
                            }
                            close_run = r.clone();
                            close_dir = candidate.to_string_lossy().into_owned();
                        }
                    }
                }
            }
            if ambiguous {
                return Ok(ModuleOutput::StopDecision {
                    block_reason: None,
                    system_message: Some(
                        "同じ窓口に終了準備が複数ある。一つを残して取り消し、通常応答を返すこと。"
                            .to_string(),
                    ),
                });
            }
            if !close_run.is_empty() {
                if let Some(inbox_dir) = Path::new(&run_inbox).parent() {
                    let close_py = inbox_dir.join("frontdesk-close-turn.py");
                    let close_py_str = close_py.to_string_lossy().into_owned();
                    let fallback_bytes;
                    let stdin_b: &[u8] = if !input.raw_bytes.is_empty() {
                        &input.raw_bytes
                    } else {
                        fallback_bytes = input.raw.to_compact_string().into_bytes();
                        &fallback_bytes
                    };
                    if let Ok(co) = run_cmd_timeout(
                        "python3",
                        &[&close_py_str, "observe", &close_dir, provider],
                        Some(stdin_b),
                        Duration::from_secs(3),
                    ) {
                        if co.status_code == Some(0) {
                            let witness =
                                String::from_utf8_lossy(&co.stdout).trim_end().to_string();
                            hook_log_event(
                                "frontdesk-watch-gate",
                                "Stop",
                                "block",
                                &format!("close_stop_observed run={close_run}"),
                                session_id,
                            );
                            return Ok(ModuleOutput::StopDecision {
                                block_reason: Some(format!(
                                    "[frontdesk close gate] {witness} 窓口 {close_run} の終了準備に対応する Stop を受け取った。共通の窓口終了手順に従って run-inbox.sh check-close --run {close_run} を実行し、必要な振り返りを終えてから close を実行せよ。終了が確認できたら通常応答を返し、pane や CLI を応答の途中で閉じないこと。"
                                )),
                                system_message: None,
                            });
                        }
                    }
                }
            }
        }

        let pgrep = env_or("FRONTDESK_WATCH_GATE_PGREP", "pgrep");
        for r in &runs {
            let escaped = escape_posix_ere(r);
            let pat = format!(r"run-inbox\.sh watch --run {escaped}( |$)");
            if Command::new(&pgrep)
                .args(["-f", &pat])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success())
            {
                return Ok(ModuleOutput::Silent);
            }
        }

        let run1 = &runs[0];
        let max_blocks: usize = env_or("FRONTDESK_WATCH_GATE_MAX", "3")
            .parse()
            .unwrap_or(3);
        let n: usize;
        if codex_rc != 1 {
            let counted = if let CodexTurnCheck::Codex(ref turn) = codex_check {
                codex_watch_blocks(tp, turn, TAG)
            } else {
                None
            };
            if codex_rc == 3
                || (counted.unwrap_or(0) == 0
                    && input.raw.get_bool("stop_hook_active") == Some(true))
            {
                hook_log_event(
                    "frontdesk-watch-gate",
                    "Stop",
                    "skip",
                    &format!("unverified_codex_stop run={run1}"),
                    session_id,
                );
                return Ok(ModuleOutput::StopDecision {
                    block_reason: None,
                    system_message: Some(format!(
                        "{TAG} run {run1} の受信待ちがなく、Codex Stop の入力または差し戻し履歴を確認できなかった。未処理を確認し、受信待ちを張り直してほしい。"
                    )),
                });
            }
            let Some(val) = counted else {
                return Ok(ModuleOutput::Silent);
            };
            n = val;
        } else {
            let records = parse_jsonl_objects(tp);
            let mut cnt = 0usize;
            for row in &records {
                if row.get_bool("isSidechain") == Some(true)
                    || row.get_str("type") == Some("api-request-blob")
                {
                    continue;
                }
                if row.get_str("type") == Some("system")
                    && row.get_str("subtype") == Some("turn_duration")
                {
                    cnt = 0;
                    continue;
                }
                if row.get_str("type") == Some("user") {
                    let msg_content = row.get("message").and_then(|m| m.get("content"));
                    if let Some(s) = msg_content.and_then(JsonValue::as_str) {
                        if s.starts_with("Stop hook feedback:") {
                            if s.contains(TAG) {
                                cnt += 1;
                            }
                            continue;
                        }
                    }
                    if row.get_bool("isMeta") != Some(true) {
                        let text = msg_content.map(message_text_of).unwrap_or_default();
                        if !text.is_empty() && !text.trim_start().starts_with("<system-reminder>") {
                            cnt = 0;
                        }
                    }
                }
            }
            n = cnt;
        }

        if n >= max_blocks {
            hook_log_event(
                "frontdesk-watch-gate",
                "Stop",
                "skip",
                &format!("max_blocks run={run1}"),
                session_id,
            );
            return Ok(ModuleOutput::StopDecision {
                block_reason: None,
                system_message: Some(format!(
                    "{TAG} run {run1} の受信待ちが無いまま {n} 回差し戻したので通した。この後に届く報告は、人の発言か次の張り直しまで new/ に残る。run-inbox.sh status で未処理を見て、受信待ちを張り直してほしい。"
                )),
            });
        }

        hook_log_event(
            "frontdesk-watch-gate",
            "Stop",
            "block",
            &format!("no_watch run={run1}"),
            session_id,
        );
        Ok(ModuleOutput::StopDecision {
            block_reason: Some(format!(
                "{TAG} run {run1} の受信待ち (wait-first-line.sh … run-inbox.sh watch --run {run1}) が動いていないまま turn を終えようとしている。watch が無いと、この後に届く worker の報告は人が発言するまで new/ に残る。run-inbox.sh status で未処理を見て、front-desk.md の手順で張り直す。Claude Code は ack、reply、hold の出力に張り直しの command が出たら、残りの処理に入る前にその command を background で起動する。"
            )),
            system_message: None,
        })
    }
}

// ---------------------------------------------------------------------------
// 5. watch-escalation-gate
// ---------------------------------------------------------------------------

pub struct WatchEscalationGate;

impl HookModule for WatchEscalationGate {
    fn spec(&self) -> ModuleSpec {
        ModuleSpec {
            name: "watch-escalation-gate",
            event: HookEvent::Stop,
            matcher: "*",
            kind: ModuleKind::Gate,
            failure_policy: FailurePolicy::FailClosed,
            timeout: DEFAULT_GATE_TIMEOUT,
        }
    }

    fn targets(&self) -> HostTargets {
        HostTargets::ClaudeOnly
    }

    fn run(&self, input: &HookInput) -> Result<ModuleOutput, ModuleError> {
        const TAG: &str = "[watch escalation gate]";
        let Some(pane_id) = env_non_empty("HERDR_PANE_ID") else {
            return Ok(ModuleOutput::Silent);
        };
        if input
            .raw
            .get_str("agent_id")
            .is_some_and(|s| !s.is_empty())
            || input.raw.get("turn_id").is_some_and(|v| {
                !matches!(v, JsonValue::Null) && v.as_str() != Some("")
            })
        {
            return Ok(ModuleOutput::Silent);
        }
        let session_id = input.session_id.as_deref().unwrap_or("");
        let Some(tp_str) = input.raw.get_str("transcript_path").filter(|s| !s.is_empty()) else {
            return Ok(ModuleOutput::Silent);
        };
        let tp = Path::new(tp_str);
        if !tp.is_file() {
            return Ok(ModuleOutput::Silent);
        }

        if env_non_empty("WATCH_ESCALATION_GATE_DISABLE").as_deref() == Some("1") {
            hook_log_event(
                "watch-escalation-gate",
                "Stop",
                "bypass",
                "disabled_by_env",
                session_id,
            );
            return Ok(ModuleOutput::Silent);
        }

        let msg = input.raw.get_str("last_assistant_message").unwrap_or("");
        let asks = body_lines(msg)
            .into_iter()
            .any(|l| question_matches(l, QuestionMode::General) || is_decision_heading(l));
        if !asks {
            return Ok(ModuleOutput::Silent);
        }

        let Ok(tp_text) = fs::read_to_string(tp) else {
            return Ok(ModuleOutput::Silent);
        };
        if !(tp_text.contains("<command-message>watch-") || tp_text.contains("/skills/watch-")) {
            return Ok(ModuleOutput::Silent);
        }
        if is_claude_sdk_cli(tp) {
            return Ok(ModuleOutput::Silent);
        }

        let mut watch = false;
        let mut kind = '-';
        let mut start_us: i64 = 0;
        let mut own = 0usize;
        let mut other = 0usize;

        for line in tp_text.lines() {
            let Ok(row) = parse_json_lenient(line.as_bytes()) else {
                continue;
            };
            if row.get_bool("isSidechain") == Some(true)
                || row.get_bool("isCompactSummary") == Some(true)
                || row.get_str("type") == Some("api-request-blob")
            {
                continue;
            }
            let Some(m) = row.get("message") else {
                continue;
            };
            if m.get_str("role") != Some("user") {
                continue;
            }
            let t = m.get("content").map(message_text_of).unwrap_or_default();
            if t.is_empty() {
                continue;
            }
            if t.starts_with("Stop hook feedback:") {
                if t.contains(TAG) {
                    own += 1;
                } else {
                    other += 1;
                }
                continue;
            }
            if is_watch_trace(&t) {
                watch = true;
            }
            if row.get_bool("isMeta") != Some(true) && !t.trim_start().starts_with("<system-reminder>")
            {
                let is_task_notif = row
                    .get("origin")
                    .and_then(|o| o.get_str("kind"))
                    == Some("task-notification")
                    || t.trim_start().starts_with("<task-notification>");
                kind = if is_task_notif {
                    if t.contains("<summary>Monitor event:") {
                        'N'
                    } else {
                        'O'
                    }
                } else {
                    'H'
                };
                start_us = row
                    .get_str("timestamp")
                    .and_then(iso8601_to_epoch_us)
                    .unwrap_or(0);
                own = 0;
                other = 0;
            }
        }

        if !watch || kind != 'N' {
            return Ok(ModuleOutput::Silent);
        }
        let max_blocks: usize = env_or("WATCH_ESCALATION_GATE_MAX", "1")
            .parse()
            .unwrap_or(1);
        if own >= max_blocks {
            hook_log_event(
                "watch-escalation-gate",
                "Stop",
                "skip",
                "max_blocks",
                session_id,
            );
            return Ok(ModuleOutput::Silent);
        }
        if input.raw.get_bool("stop_hook_active") == Some(true) && own == 0 && other == 0 {
            hook_log_event(
                "watch-escalation-gate",
                "Stop",
                "skip",
                "stop_hook_active",
                session_id,
            );
            return Ok(ModuleOutput::Silent);
        }

        let run_inbox = env_or(
            "WATCH_ESCALATION_GATE_RUN_INBOX",
            &home_dir()
                .join(".agents/skills/herdr-orchestrate/scripts/run-inbox.sh")
                .display()
                .to_string(),
        );
        if !Path::new(&run_inbox).is_file() {
            return Ok(ModuleOutput::Silent);
        }
        let Ok(act) = run_cmd_timeout("bash", &[&run_inbox, "active"], None, Duration::from_secs(3))
        else {
            return Ok(ModuleOutput::Silent);
        };
        let run = match act.status_code {
            Some(0) => String::from_utf8_lossy(&act.stdout)
                .lines()
                .next()
                .unwrap_or("")
                .to_string(),
            Some(3) => {
                hook_log_event(
                    "watch-escalation-gate",
                    "Stop",
                    "skip",
                    "no_frontdesk",
                    session_id,
                );
                return Ok(ModuleOutput::Silent);
            }
            Some(4) => {
                hook_log_event(
                    "watch-escalation-gate",
                    "Stop",
                    "skip",
                    "ambiguous_frontdesk",
                    session_id,
                );
                return Ok(ModuleOutput::Silent);
            }
            other_rc => {
                let rc_str = other_rc.map(|c| c.to_string()).unwrap_or_else(|| "1".into());
                hook_log_event(
                    "watch-escalation-gate",
                    "Stop",
                    "skip",
                    &format!("active_failed rc={rc_str}"),
                    session_id,
                );
                return Ok(ModuleOutput::Silent);
            }
        };
        if run.is_empty()
            || run.starts_with('.')
            || !run
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
        {
            return Ok(ModuleOutput::Silent);
        }

        let runs_dir = PathBuf::from(env_or(
            "HERDR_RUNS_DIR",
            &home_dir().join(".agents/state/runs").display().to_string(),
        ));
        if let Ok(run_md) = fs::read_to_string(runs_dir.join(&run).join("run.md")) {
            let orch = run_md
                .lines()
                .find_map(|l| l.strip_prefix("orchestrator_pane: "))
                .unwrap_or("");
            if orch == pane_id {
                return Ok(ModuleOutput::Silent);
            }
        }

        let pane_key: String = pane_id
            .bytes()
            .filter(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'_' | b'.'))
            .map(|b| b as char)
            .collect();
        let start_sec = start_us - start_us % 1_000_000;

        if let Ok(run_entries) = fs::read_dir(&runs_dir) {
            for r_entry in run_entries.flatten() {
                let r_path = r_entry.path();
                if !r_path.is_dir() {
                    continue;
                }
                for box_name in ["new", "hold", "cur"] {
                    let box_dir = r_path.join("inbox").join(box_name);
                    let Ok(files) = fs::read_dir(&box_dir) else {
                        continue;
                    };
                    for f_entry in files.flatten() {
                        let f_path = f_entry.path();
                        if !f_path.is_file() {
                            continue;
                        }
                        let Some(bname) = f_path.file_name().and_then(|s| s.to_str()) else {
                            continue;
                        };
                        if !bname.ends_with(".msg") {
                            continue;
                        }
                        let matches_tag = bname.contains(&format!("-escalation-{pane_key}-"))
                            || bname.contains(&format!("-info-{pane_key}-"));
                        if !matches_tag {
                            continue;
                        }
                        let Some((_, rest)) = bname.split_once('-') else {
                            continue;
                        };
                        let Some((micros_str, _)) = rest.split_once('-') else {
                            continue;
                        };
                        let Ok(m) = micros_str.parse::<i64>() else {
                            continue;
                        };
                        if m >= start_us || (m % 1_000_000 == 0 && m >= start_sec) {
                            let r_name = r_path
                                .file_name()
                                .and_then(|s| s.to_str())
                                .unwrap_or("");
                            hook_log_event(
                                "watch-escalation-gate",
                                "Stop",
                                "allow",
                                &format!("sent run={r_name}"),
                                session_id,
                            );
                            return Ok(ModuleOutput::Silent);
                        }
                    }
                }
            }
        }

        hook_log_event(
            "watch-escalation-gate",
            "Stop",
            "block",
            &format!("ask_without_send run={run}"),
            session_id,
        );
        Ok(ModuleOutput::StopDecision {
            block_reason: Some(format!(
                "{TAG} watch pane が Monitor 通知の turn で人に判断を求めたが、この turn に窓口 inbox (run {run}) への [escalation] / [info] の送信が無い。この pane の会話に人は居ない。先に ~/.agents/skills/herdr-orchestrate/references/decisions.md の「登録前に聞くか確かめる」4 確認を通す。当たれば (推奨) で自決し、聞かずに決めた件として報告する。人待ちの理由に当たるものだけ、~/.agents/skills/_shared/watch-human-decisions.md の書式で run-inbox.sh send --run <brief の run-id、無ければ {run}> により [escalation] を送る。人への確認でない文 (引用・自問・送信済みの論点の再掲) は、質問形をやめて「送信済み・返答待ち」と書き直す。"
            )),
            system_message: None,
        })
    }
}

fn is_decision_heading(line: &str) -> bool {
    let mut r = line.trim_start();
    if r.starts_with('#') {
        r = r.trim_start_matches('#').trim_start();
    } else if r.starts_with("- ") || r.starts_with("* ") {
        r = r[1..].trim_start();
    } else if let Some(after) = r.strip_prefix("**") {
        r = after;
    }
    let Some(after) = r.strip_prefix("判断してほしいこと") else {
        return false;
    };
    let after = after.strip_prefix("**").unwrap_or(after).trim_start();
    after.starts_with(':') || after.starts_with('：')
}

fn is_watch_trace(t: &str) -> bool {
    for line in t.split('\n') {
        if line.starts_with("<command-message>watch-") {
            return true;
        }
        if let Some(after) = line.strip_prefix("Base directory for this skill: ") {
            if after.contains("/skills/watch-") {
                return true;
            }
        }
        let trimmed = line.trim_start();
        if let Some(after) = trimmed.strip_prefix("pane-supervisor が監視プロセスの不在を検知した。")
        {
            if after.contains("/skills/watch-") {
                return true;
            }
        }
    }
    false
}

// ---------------------------------------------------------------------------
// 6. worker-inbox-stop
// ---------------------------------------------------------------------------

pub struct WorkerInboxStop;

impl HookModule for WorkerInboxStop {
    fn spec(&self) -> ModuleSpec {
        ModuleSpec {
            name: "worker-inbox-stop",
            event: HookEvent::Stop,
            matcher: "*",
            kind: ModuleKind::Gate,
            failure_policy: FailurePolicy::FailClosed,
            timeout: DEFAULT_GATE_TIMEOUT,
        }
    }

    fn targets(&self) -> HostTargets {
        HostTargets::ClaudeOnly
    }

    fn run(&self, input: &HookInput) -> Result<ModuleOutput, ModuleError> {
        if find_executable("python3").is_none() {
            return Ok(ModuleOutput::Silent);
        }
        if input
            .raw
            .get_str("agent_id")
            .is_some_and(|s| !s.is_empty())
        {
            return Ok(ModuleOutput::Silent);
        }
        let Some(pane_id) = env_non_empty("HERDR_PANE_ID") else {
            return Ok(ModuleOutput::Silent);
        };
        if env_non_empty("CODEX_THREAD_ID").is_some()
            || env_non_empty("CODEX_SANDBOX").is_some()
            || input.raw.get("turn_id").is_some()
        {
            return Ok(ModuleOutput::Silent);
        }

        let mut session_id = input.session_id.clone().unwrap_or_default();
        if session_id.is_empty() {
            session_id = env_non_empty("CLAUDE_CODE_SESSION_ID").unwrap_or_default();
        }
        if session_id.is_empty() {
            return Ok(ModuleOutput::Silent);
        }

        if let Some(tp_str) = input.raw.get_str("transcript_path").filter(|s| !s.is_empty()) {
            let tp = Path::new(tp_str);
            if tp.is_file() {
                if first_jsonl_object(tp).and_then(|h| h.get_str("type").map(ToOwned::to_owned))
                    == Some("session_meta".to_string())
                {
                    return Ok(ModuleOutput::Silent);
                }
                if is_claude_sdk_cli(tp) {
                    return Ok(ModuleOutput::Silent);
                }
            }
        }

        let runs_dir = PathBuf::from(env_or(
            "HERDR_RUNS_DIR",
            &home_dir().join(".agents/state/runs").display().to_string(),
        ));
        let mut run_dir = env_non_empty("WORKER_INBOX_RUN_DIR").unwrap_or_default();
        let mut req_id = env_non_empty("WORKER_INBOX_REQ").unwrap_or_default();

        // 2. Cue sessions 表から解決
        if run_dir.is_empty() || req_id.is_empty() {
            let di_bin = env_or("DECISION_INBOX_BIN", "decision-inbox");
            if find_executable(&di_bin).is_some() {
                if let Ok(out) = run_cmd_timeout(
                    &di_bin,
                    &["session", "list", "--open-only", "--cli", "claude"],
                    None,
                    Duration::from_secs(3),
                ) {
                    if out.status_code == Some(0) {
                        if let Ok(v) = parse_json_lenient(&out.stdout) {
                            if let Some(sessions) = v.get_array("sessions") {
                                let matches: Vec<(&str, &str)> = sessions
                                    .iter()
                                    .filter(|s| {
                                        matches!(s.get_str("role"), Some("worker" | "cue_worker"))
                                            && s.get_str("native_session_id")
                                                == Some(session_id.as_str())
                                            && s.get_str("run_id").is_some_and(|x| !x.is_empty())
                                            && s.get_str("req_id").is_some_and(|x| !x.is_empty())
                                    })
                                    .map(|s| {
                                        (
                                            s.get_str("run_id").unwrap(),
                                            s.get_str("req_id").unwrap(),
                                        )
                                    })
                                    .collect();
                                if matches.len() == 1 {
                                    let (m_run, m_req) = matches[0];
                                    if run_dir.is_empty() {
                                        run_dir = runs_dir.join(m_run).to_string_lossy().into_owned();
                                    }
                                    req_id = m_req.to_string();
                                }
                            }
                        }
                    }
                }
            }
        }

        // 3. worker-inbox claimed 記録から一意特定
        if run_dir.is_empty() || req_id.is_empty() {
            let scan_roots: Vec<PathBuf> = if !run_dir.is_empty() {
                vec![PathBuf::from(&run_dir)]
            } else {
                fs::read_dir(&runs_dir)
                    .into_iter()
                    .flatten()
                    .flatten()
                    .map(|e| e.path())
                    .collect()
            };
            let mut match_count = 0usize;
            let mut found_run = PathBuf::new();
            let mut found_req = String::new();
            for cand_run in scan_roots {
                let wi = cand_run.join("worker-inbox");
                let Ok(req_dirs) = fs::read_dir(&wi) else {
                    continue;
                };
                for req_entry in req_dirs.flatten() {
                    let cand_req_dir = req_entry.path();
                    let claimed_dir = cand_req_dir.join("claimed");
                    let Ok(claim_files) = fs::read_dir(&claimed_dir) else {
                        continue;
                    };
                    for cf in claim_files.flatten() {
                        let p = cf.path();
                        if !p.is_file()
                            || !p
                                .file_name()
                                .and_then(|n| n.to_str())
                                .is_some_and(|n| n.ends_with(".claim.json"))
                        {
                            continue;
                        }
                        if let Ok(bytes) = fs::read(&p) {
                            if let Ok(v) = parse_json_lenient(&bytes) {
                                if v.get_str("native_session_id") == Some(session_id.as_str()) {
                                    match_count += 1;
                                    found_run = cand_run.clone();
                                    found_req = cand_req_dir
                                        .file_name()
                                        .and_then(|n| n.to_str())
                                        .unwrap_or("")
                                        .to_string();
                                    break;
                                }
                            }
                        }
                    }
                }
            }
            if match_count == 1 {
                run_dir = found_run.to_string_lossy().into_owned();
                req_id = found_req;
            }
        }

        if run_dir.is_empty() || req_id.is_empty() {
            return Ok(ModuleOutput::Silent);
        }
        if !Path::new(&run_dir)
            .join("worker-inbox")
            .join(&req_id)
            .join("new")
            .is_dir()
        {
            return Ok(ModuleOutput::Silent);
        }

        let root = repo_root().unwrap_or_else(|| home_dir().join(".agents"));
        let worker_wakeup = env_or(
            "WORKER_INBOX_WAKEUP_BIN",
            &root
                .join("skills/herdr-orchestrate/scripts/worker-wakeup.py")
                .display()
                .to_string(),
        );
        if !Path::new(&worker_wakeup).is_file() {
            return Ok(ModuleOutput::Silent);
        }

        let Ok(out) = run_cmd_timeout(
            "python3",
            &[
                &worker_wakeup,
                "claude-stop-check",
                "--run-dir",
                &run_dir,
                "--req",
                &req_id,
                "--native-session-id",
                &session_id,
                "--pane",
                &pane_id,
                "--json",
            ],
            None,
            Duration::from_secs(5),
        ) else {
            return Ok(ModuleOutput::Silent);
        };
        if out.status_code != Some(0) {
            return Ok(ModuleOutput::Silent);
        }
        let Ok(v) = parse_json_lenient(&out.stdout) else {
            return Ok(ModuleOutput::Silent);
        };
        if v.get_str("decision") == Some("block") {
            let reason = v.get_str("reason").unwrap_or("");
            if !reason.is_empty() {
                let attempt_id = v.get_str("attempt_id").unwrap_or("");
                hook_log_event(
                    "worker-inbox-stop",
                    "Stop",
                    "block",
                    &format!("req={req_id} attempt_id={attempt_id}"),
                    &session_id,
                );
                return Ok(ModuleOutput::StopDecision {
                    block_reason: Some(reason.to_string()),
                    system_message: None,
                });
            }
        }

        Ok(ModuleOutput::Silent)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn has_cue_ref_in_message_handles_multibyte_boundaries_without_panic() {
        assert!(!has_cue_ref_in_message("判断基準は何ですか？"));
        assert!(!has_cue_ref_in_message("Cue基準は何ですか？"));
        assert!(!has_cue_ref_in_message("判断1234567あ"));
        assert!(has_cue_ref_in_message("判断 12345678"));
        assert!(has_cue_ref_in_message(&format!(
            "判断{}abcdef01",
            "あ".repeat(20)
        )));
        assert!(!has_cue_ref_in_message(&format!(
            "判断{}abcdef01",
            "あ".repeat(21)
        )));
    }
}
