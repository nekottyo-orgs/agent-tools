//! S2 骨格検証用のダミーモジュール群 (`--profile dummy` でのみ有効)。
//!
//! 1 event (`PreToolUse`) に gate 系 (fail-closed) と notice 系 (fail-open) を並置し、
//! matcher 照合・出力合成・異常終了/timeout 時の挙動分離を end-to-end に検証する。

use crate::matcher::HookEvent;
use crate::module::{
    FailurePolicy, HookInput, HookModule, ModuleError, ModuleKind, ModuleOutput, ModuleSpec,
    PermissionDecision, DEFAULT_GATE_TIMEOUT, DEFAULT_NOTICE_TIMEOUT,
};
use std::sync::Arc;
use std::time::Duration;

const MAX_TEST_SLEEP_MS: u64 = 5_000;

pub fn dummy_modules() -> Vec<Arc<dyn HookModule>> {
    vec![Arc::new(DummyGate), Arc::new(DummyNotice)]
}

struct DummyGate;

impl HookModule for DummyGate {
    fn spec(&self) -> ModuleSpec {
        ModuleSpec {
            name: "dummy-gate",
            event: HookEvent::PreToolUse,
            matcher: "Bash",
            kind: ModuleKind::Gate,
            failure_policy: FailurePolicy::FailClosed,
            timeout: DEFAULT_GATE_TIMEOUT,
        }
    }

    fn run(&self, input: &HookInput) -> Result<ModuleOutput, ModuleError> {
        let Some(cmd) = input.tool_input().and_then(|ti| ti.get_str("command")) else {
            return Ok(ModuleOutput::Silent);
        };
        if let Some(ms) = extract_sleep_ms(cmd, "__DISPATCHER_DUMMY_SLEEP_MS=") {
            std::thread::sleep(Duration::from_millis(ms));
        }
        if cmd.contains("__DISPATCHER_DUMMY_PANIC__") {
            panic!("simulated dummy-gate panic");
        }
        if cmd.contains("__DISPATCHER_DUMMY_FAIL__") {
            return Err(ModuleError::ExecutionFailed(
                "simulated dummy-gate failure".to_string(),
            ));
        }
        if cmd.contains("__DISPATCHER_DUMMY_INVALID_OUT__") {
            return Ok(ModuleOutput::PreToolUse {
                decision: Some(PermissionDecision::Deny),
                reason: Some(String::new()),
                additional_context: None,
                system_message: None,
            });
        }
        if cmd.contains("__DISPATCHER_DUMMY_DENY__") {
            return Ok(ModuleOutput::PreToolUse {
                decision: Some(PermissionDecision::Deny),
                reason: Some("[dummy gate] 禁止パターンを検出した".to_string()),
                additional_context: None,
                system_message: None,
            });
        }
        Ok(ModuleOutput::Silent)
    }
}

struct DummyNotice;

impl HookModule for DummyNotice {
    fn spec(&self) -> ModuleSpec {
        ModuleSpec {
            name: "dummy-notice",
            event: HookEvent::PreToolUse,
            matcher: "Bash|Edit",
            kind: ModuleKind::Notice,
            failure_policy: FailurePolicy::FailOpen,
            timeout: DEFAULT_NOTICE_TIMEOUT,
        }
    }

    fn run(&self, input: &HookInput) -> Result<ModuleOutput, ModuleError> {
        let target = input
            .tool_input()
            .and_then(|ti| ti.get_str("command").or_else(|| ti.get_str("file_path")))
            .unwrap_or("");
        if let Some(ms) = extract_sleep_ms(target, "__DISPATCHER_DUMMY_NOTICE_SLEEP_MS=") {
            std::thread::sleep(Duration::from_millis(ms));
        }
        if target.contains("__DISPATCHER_DUMMY_NOTICE_PANIC__") {
            panic!("simulated dummy-notice panic");
        }
        if target.contains("__DISPATCHER_DUMMY_NOTICE_FAIL__") {
            return Err(ModuleError::ExecutionFailed(
                "simulated dummy-notice failure".to_string(),
            ));
        }
        if target.contains("__DISPATCHER_DUMMY_NOTICE__") {
            return Ok(ModuleOutput::PreToolUse {
                decision: None,
                reason: None,
                additional_context: Some("[dummy notice] テスト通知コンテキスト".to_string()),
                system_message: None,
            });
        }
        Ok(ModuleOutput::Silent)
    }
}

fn extract_sleep_ms(text: &str, prefix: &str) -> Option<u64> {
    let idx = text.find(prefix)?;
    let rest = &text[idx + prefix.len()..];
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        return None;
    }
    digits
        .parse::<u64>()
        .ok()
        .map(|ms| ms.min(MAX_TEST_SLEEP_MS))
}
