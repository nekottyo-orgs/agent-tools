//! 既存 shell notice を子プロセスとして実行する汎用モジュール (S6 #1639)。
//!
//! 設計 (why):
//! - S3 (#1636) の notice-bundle.sh (shell の束ね入口) を dispatcher へ吸収し、
//!   旧 entry .sh を撤去する。notice 子の本体・状態ファイル・記録は無変更で、
//!   gate_exec (S5) と同じ「Rust dispatcher + shell 子 exec」の形に揃える。
//! - 出力契約は notice-bundle と同じ: 子の exit 0 + stdout JSON の
//!   hookSpecificOutput.additionalContext だけを拾い、登録順に合成する。
//!   子の非 0 終了・壊れた出力・timeout はその子だけ無視する (fail-open)。
//! - 唯一の例外は UserPromptSubmit の turn-limit-notice が hard 上限超過時に
//!   意図して返す exit 2 (stderr あり・stdout 空) で、ADR-064 の強制停止を保つため
//!   ExitBlock として素通しする。
//! - hooks ディレクトリの env 上書きは受け付けない (gate_exec と同じ理由:
//!   環境変数 1 つで全 notice の実体を差し替えられる経路を作らない)。

use crate::common::run_cmd_timeout;
use crate::gate_exec::resolve_hooks_dir;
use crate::json::parse_json;
use crate::matcher::HookEvent;
use crate::module::{
    FailurePolicy, HookInput, HookModule, HostTargets, ModuleError, ModuleKind, ModuleOutput,
    ModuleSpec,
};
use std::sync::Arc;
use std::time::Duration;

/// shell notice 1 本 (event 1 件分) に対応する exec モジュール。
#[derive(Debug, Clone)]
pub struct NoticeExec {
    pub name: &'static str,
    pub event: HookEvent,
    pub matcher: &'static str,
    pub targets: HostTargets,
    pub script: &'static str,
    pub arg: Option<&'static str>,
    pub timeout: Duration,
    /// exit 2 + stderr (stdout 空) を ExitBlock として素通しするか (turn-limit のみ)。
    pub block_on_exit2: bool,
    #[cfg(test)]
    pub hooks_dir_override: Option<std::path::PathBuf>,
}

impl HookModule for NoticeExec {
    fn spec(&self) -> ModuleSpec {
        ModuleSpec {
            name: self.name,
            event: self.event,
            matcher: self.matcher,
            kind: ModuleKind::Notice,
            failure_policy: FailurePolicy::FailOpen,
            timeout: self.timeout,
        }
    }

    fn targets(&self) -> HostTargets {
        self.targets
    }

    fn run(&self, input: &HookInput) -> Result<ModuleOutput, ModuleError> {
        #[cfg(test)]
        let hooks_dir = match &self.hooks_dir_override {
            Some(dir) => dir.clone(),
            None => resolve_hooks_dir(self.script)?,
        };
        #[cfg(not(test))]
        let hooks_dir = resolve_hooks_dir(self.script)?;
        let script_path = hooks_dir.join(self.script);
        if !script_path.is_file() {
            return Err(ModuleError::ExecutionFailed(format!(
                "notice スクリプトが見つかりません: {}",
                script_path.display()
            )));
        }
        let script_arg = script_path.to_string_lossy().into_owned();
        let mut args: Vec<&str> = vec!["--", script_arg.as_str()];
        if let Some(arg) = self.arg {
            args.push(arg);
        }
        let budget = input.timeout_override.unwrap_or(self.timeout);
        // 子の timeout はモジュール timeout より余裕を残して短くする (gate_exec と同じ)。
        let child_timeout = if budget >= Duration::from_secs(2) {
            budget - Duration::from_secs(1)
        } else {
            let ms = (budget.as_millis() as u64 * 9 / 10).max(1);
            Duration::from_millis(ms).min(budget)
        };
        let out = run_cmd_timeout("bash", &args, Some(&input.raw_bytes), child_timeout).map_err(
            |e| {
                ModuleError::ExecutionFailed(format!(
                    "notice の起動に失敗しました ({}): {e}",
                    self.script
                ))
            },
        )?;
        if out.timed_out {
            return Err(ModuleError::ExecutionFailed(format!(
                "notice が timeout しました ({})",
                self.script
            )));
        }
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        match out.status_code {
            Some(0) => Ok(map_notice_output(&stdout, self.event)),
            Some(2) if self.block_on_exit2 && stdout.trim().is_empty() && !stderr.trim().is_empty() => {
                Ok(ModuleOutput::ExitBlock {
                    stderr: stderr.trim_end().to_string(),
                })
            }
            // notice-bundle と同じく、子の非 0 終了はその子だけ無視する (fail-open)。
            _ => Ok(ModuleOutput::Silent),
        }
    }
}

/// exit 0 の stdout から additionalContext だけを取り出す (notice-bundle の jq と同等)。
/// JSON でない・単一オブジェクトでない・additionalContext が空文字列の場合は Silent。
/// PreToolUse は Context が validate_and_convert で不整合になるため、
/// decision 無しの PreToolUse 出力へ正規化する (review-learnings-notice)。
fn map_notice_output(stdout: &str, event: HookEvent) -> ModuleOutput {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return ModuleOutput::Silent;
    }
    let Ok(value) = parse_json(trimmed.as_bytes()) else {
        return ModuleOutput::Silent;
    };
    let ctx = value
        .get("hookSpecificOutput")
        .and_then(|h| h.get_str("additionalContext"))
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    match ctx {
        Some(additional_context) if event == HookEvent::PreToolUse => ModuleOutput::PreToolUse {
            decision: None,
            reason: None,
            additional_context: Some(additional_context),
            system_message: None,
        },
        Some(additional_context) => ModuleOutput::Context {
            additional_context: Some(additional_context),
            system_message: None,
        },
        None => ModuleOutput::Silent,
    }
}

fn notice(
    name: &'static str,
    event: HookEvent,
    matcher: &'static str,
    targets: HostTargets,
    script: &'static str,
    arg: Option<&'static str>,
    timeout: Duration,
    block_on_exit2: bool,
) -> NoticeExec {
    NoticeExec {
        name,
        event,
        matcher,
        targets,
        script,
        arg,
        timeout,
        block_on_exit2,
        #[cfg(test)]
        hooks_dir_override: None,
    }
}

/// S3 の notice-bundle CHILD_SPECS をそのまま移した一覧 (登録順を保持)。
/// timeout は bundle の子 timeout (大半 10 秒、frontdesk-health のみ 15 秒)。
fn notice_execs() -> Vec<NoticeExec> {
    use HookEvent::{PostToolUse, PreToolUse, SessionStart, Stop, SubagentStart, UserPromptSubmit};
    use HostTargets::{ClaudeOnly, CodexOnly};
    const T10: Duration = Duration::from_secs(10);
    const T15: Duration = Duration::from_secs(15);
    vec![
        // --- PreToolUse / claude ---
        notice("review-learnings-notice", PreToolUse, "Edit|Write|MultiEdit|NotebookEdit", ClaudeOnly, "review-learnings-notice.sh", None, T10, false),
        // --- SessionStart / claude (matcher は source) ---
        notice("handover-miss-notice", SessionStart, "*", ClaudeOnly, "handover-miss-notice.sh", None, T10, false),
        notice("compaction-recovery-notice", SessionStart, "clear|compact", ClaudeOnly, "compaction-recovery-notice.sh", None, T10, false),
        notice("ci-red-notice", SessionStart, "*", ClaudeOnly, "ci-red-notice.sh", None, T10, false),
        notice("kanban-activity-notice", SessionStart, "*", ClaudeOnly, "kanban-activity-notice.sh", None, T10, false),
        notice("worktree-staleness-notice", SessionStart, "*", ClaudeOnly, "worktree-staleness-notice.sh", None, T10, false),
        notice("worktree-isolation-notice", SessionStart, "*", ClaudeOnly, "worktree-isolation-notice.sh", None, T10, false),
        notice("loop-staleness-notice", SessionStart, "*", ClaudeOnly, "loop-staleness-notice.sh", None, T10, false),
        notice("gate-fuzz-regression-notice", SessionStart, "*", ClaudeOnly, "gate-fuzz-regression-notice.sh", None, T10, false),
        notice("herdr-worker-handover-notice", SessionStart, "clear|compact", ClaudeOnly, "herdr-worker-handover-notice.sh", None, T10, false),
        // --- SessionStart / codex (matcher は source、--codex 引数つき) ---
        notice("compaction-recovery-notice", SessionStart, "^compact$", CodexOnly, "compaction-recovery-notice.sh", Some("--codex"), T10, false),
        // --- PostToolUse / claude (matcher は tool_name) ---
        notice("worktree-isolation-notice", PostToolUse, "EnterWorktree", ClaudeOnly, "worktree-isolation-notice.sh", None, T10, false),
        notice("ci-red-notice", PostToolUse, "Bash", ClaudeOnly, "ci-red-notice.sh", None, T10, false),
        notice("handover-phase-notice", PostToolUse, "Bash", ClaudeOnly, "handover-phase-notice.sh", None, T10, false),
        notice("kanban-create-gate", PostToolUse, "Edit|Write", ClaudeOnly, "kanban-create-gate.sh", None, T10, false),
        notice("herdr-worker-handover-notice", PostToolUse, "Write", ClaudeOnly, "herdr-worker-handover-notice.sh", None, T10, false),
        // --- SubagentStart / claude ---
        notice("worktree-isolation-notice", SubagentStart, "*", ClaudeOnly, "worktree-isolation-notice.sh", None, T10, false),
        // --- Stop / claude ---
        notice("open-question-notice", Stop, "*", ClaudeOnly, "open-question-notice.sh", None, T10, false),
        notice("loop-staleness-notice", Stop, "*", ClaudeOnly, "loop-staleness-notice.sh", None, T10, false),
        // --- UserPromptSubmit / claude ---
        notice("turn-limit-notice", UserPromptSubmit, "*", ClaudeOnly, "turn-limit-notice.sh", None, T10, true),
        notice("compact-prep-notice", UserPromptSubmit, "*", ClaudeOnly, "compact-prep-notice.sh", None, T10, false),
        notice("frontdesk-health-notice", UserPromptSubmit, "*", ClaudeOnly, "frontdesk-health-notice.sh", None, T15, false),
        notice("worktree-staleness-notice", UserPromptSubmit, "*", ClaudeOnly, "worktree-staleness-notice.sh", None, T10, false),
        notice("advisor-budget-notice", UserPromptSubmit, "*", ClaudeOnly, "advisor-budget-notice.sh", None, T10, false),
        notice("plan-reject-notice", UserPromptSubmit, "*", ClaudeOnly, "plan-reject-notice.sh", None, T10, false),
    ]
}

/// S6 (#1639) で dispatcher へ吸収する notice 群のモジュール一覧。
pub fn modules() -> Vec<Arc<dyn HookModule>> {
    notice_execs()
        .into_iter()
        .map(|n| Arc::new(n) as Arc<dyn HookModule>)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn notice_output_extracts_additional_context_only() {
        let out = map_notice_output(
            "{\"hookSpecificOutput\":{\"hookEventName\":\"SessionStart\",\"additionalContext\":\"ctx\"},\"systemMessage\":\"sys\"}\n",
            HookEvent::SessionStart,
        );
        assert_eq!(
            out,
            ModuleOutput::Context {
                additional_context: Some("ctx".to_string()),
                system_message: None,
            }
        );
    }

    #[test]
    fn notice_output_pre_tool_use_normalizes_to_pre_tool_use() {
        // PreToolUse の Context は validate_and_convert で不整合になり
        // FailOpen で捨てられるため、decision 無しの PreToolUse 出力にする。
        let out = map_notice_output(
            "{\"hookSpecificOutput\":{\"hookEventName\":\"PreToolUse\",\"additionalContext\":\"ctx\"}}\n",
            HookEvent::PreToolUse,
        );
        assert_eq!(
            out,
            ModuleOutput::PreToolUse {
                decision: None,
                reason: None,
                additional_context: Some("ctx".to_string()),
                system_message: None,
            }
        );
    }

    #[test]
    fn notice_output_broken_or_empty_is_silent() {
        for stdout in [
            "",
            "  \n",
            "not json",
            "[1,2]",
            "{\"hookSpecificOutput\":{\"additionalContext\":\"\"}}",
            "{\"hookSpecificOutput\":{\"additionalContext\":123}}",
            "{\"decision\":\"block\",\"reason\":\"x\"}",
        ] {
            assert_eq!(
                map_notice_output(stdout, HookEvent::SessionStart),
                ModuleOutput::Silent,
                "{stdout}"
            );
            assert_eq!(
                map_notice_output(stdout, HookEvent::PreToolUse),
                ModuleOutput::Silent,
                "{stdout}"
            );
        }
    }

    fn fixture_notice(dir: &std::path::Path, script_body: &str, block_on_exit2: bool) -> NoticeExec {
        std::fs::write(dir.join("fixture-notice.sh"), script_body).unwrap();
        NoticeExec {
            name: "fixture-notice",
            event: HookEvent::UserPromptSubmit,
            matcher: "*",
            targets: HostTargets::ClaudeOnly,
            script: "fixture-notice.sh",
            arg: None,
            timeout: Duration::from_secs(10),
            block_on_exit2,
            hooks_dir_override: Some(dir.to_path_buf()),
        }
    }

    fn fixture_input() -> HookInput {
        let raw = crate::json::parse_json(
            br#"{"hook_event_name":"UserPromptSubmit","session_id":"s","prompt":"hi"}"#,
        )
        .unwrap();
        HookInput::from_json(raw).unwrap()
    }

    #[test]
    fn notice_run_propagates_context_and_isolates_child_failure() {
        let dir = std::env::temp_dir().join(format!("notice-exec-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let input = fixture_input();

        // 非空 additionalContext がそのまま伝達される
        let ok = fixture_notice(
            &dir,
            "#!/usr/bin/env bash\ncat >/dev/null\nprintf '%s\\n' '{\"hookSpecificOutput\":{\"additionalContext\":\"hello\"}}'\n",
            false,
        );
        assert_eq!(
            ok.run(&input).unwrap(),
            ModuleOutput::Context {
                additional_context: Some("hello".to_string()),
                system_message: None,
            }
        );

        // 子の非 0 終了はその子だけ無視する (fail-open)
        let failing = fixture_notice(&dir, "#!/usr/bin/env bash\ncat >/dev/null\nexit 3\n", false);
        assert_eq!(failing.run(&input).unwrap(), ModuleOutput::Silent);

        // block_on_exit2=false の exit 2 も素通ししない
        let exit2 = fixture_notice(
            &dir,
            "#!/usr/bin/env bash\ncat >/dev/null\necho stop >&2\nexit 2\n",
            false,
        );
        assert_eq!(exit2.run(&input).unwrap(), ModuleOutput::Silent);

        // block_on_exit2=true の exit 2 (stdout 空・stderr あり) は ExitBlock
        let blocker = fixture_notice(
            &dir,
            "#!/usr/bin/env bash\ncat >/dev/null\necho stop >&2\nexit 2\n",
            true,
        );
        assert_eq!(
            blocker.run(&input).unwrap(),
            ModuleOutput::ExitBlock {
                stderr: "stop".to_string()
            }
        );

        // block_on_exit2=true でも stdout 混在・stderr 空は素通ししない
        let mixed = fixture_notice(
            &dir,
            "#!/usr/bin/env bash\ncat >/dev/null\necho out\necho stop >&2\nexit 2\n",
            true,
        );
        assert_eq!(mixed.run(&input).unwrap(), ModuleOutput::Silent);
        let no_stderr = fixture_notice(
            &dir,
            "#!/usr/bin/env bash\ncat >/dev/null\nexit 2\n",
            true,
        );
        assert_eq!(no_stderr.run(&input).unwrap(), ModuleOutput::Silent);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn notice_execs_cover_bundle_specs() {
        let execs = notice_execs();
        assert_eq!(execs.len(), 25);
        // turn-limit だけが exit 2 素通しを持つ
        let blockers: Vec<&str> = execs
            .iter()
            .filter(|n| n.block_on_exit2)
            .map(|n| n.name)
            .collect();
        assert_eq!(blockers, vec!["turn-limit-notice"]);
        // codex 対象は compaction-recovery の --codex だけ
        let codex: Vec<&str> = execs
            .iter()
            .filter(|n| n.targets == HostTargets::CodexOnly)
            .map(|n| n.name)
            .collect();
        assert_eq!(codex, vec!["compaction-recovery-notice"]);
        for n in &execs {
            let spec = n.spec();
            assert_eq!(spec.kind, ModuleKind::Notice, "{}", n.name);
            assert_eq!(spec.failure_policy, FailurePolicy::FailOpen, "{}", n.name);
        }
    }
}
