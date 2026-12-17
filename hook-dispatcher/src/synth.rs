//! 複数モジュールの実行結果を Claude Code / Codex hook の出力契約へ合成する。

use crate::json::JsonValue;
use crate::matcher::HookEvent;
use crate::module::{ModuleOutcome, PermissionDecision};

/// dispatcher の最終プロセス出力。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DispatchResult {
    pub exit_code: i32,
    pub stdout: Option<String>,
    pub stderr: Option<String>,
}

fn join_reasons(items: &[(&str, &str)]) -> String {
    let mut uniq: Vec<(&str, &str)> = Vec::new();
    for &(name, reason) in items {
        if !uniq.iter().any(|&(_, existing)| existing == reason) {
            uniq.push((name, reason));
        }
    }
    if uniq.len() == 1 {
        return uniq[0].1.to_string();
    }
    uniq.iter()
        .map(|&(name, reason)| format!("[{name}]\n{reason}"))
        .collect::<Vec<_>>()
        .join("\n\n")
}

fn join_non_empty(parts: impl Iterator<Item = String>) -> Option<String> {
    let collected: Vec<String> = parts.filter(|s| !s.is_empty()).collect();
    if collected.is_empty() {
        None
    } else {
        Some(collected.join("\n\n"))
    }
}

fn unexpected_outcome_detail(event_name: &str, outcome: &ModuleOutcome) -> (String, String) {
    let (name, variant) = match outcome {
        ModuleOutcome::PreToolUse { name, .. } => (name.as_str(), "PreToolUse"),
        ModuleOutcome::StopDecision { name, .. } => (name.as_str(), "StopDecision"),
        ModuleOutcome::Context { .. } => ("hook-dispatcher", "Context"),
        ModuleOutcome::ExitBlock { name, .. } => (name.as_str(), "ExitBlock"),
        ModuleOutcome::ExitStatus { .. } => ("hook-dispatcher", "ExitStatus"),
        ModuleOutcome::Silent => ("hook-dispatcher", "Silent"),
    };
    (
        name.to_string(),
        format!("[{name}] {event_name} と不整合な出力 ({variant}) を検出したため遮断する"),
    )
}

/// event ごとの現行仕様に従って結果を合成する。
pub fn synthesize(event: HookEvent, outcomes: Vec<ModuleOutcome>) -> DispatchResult {
    match event {
        HookEvent::PreToolUse => synthesize_pre_tool_use(outcomes),
        HookEvent::Stop | HookEvent::SubagentStop => synthesize_stop(event, outcomes),
        HookEvent::SessionStart
        | HookEvent::UserPromptSubmit
        | HookEvent::PostToolUse
        | HookEvent::SubagentStart => synthesize_context_event(event, outcomes),
    }
}

fn synthesize_pre_tool_use(outcomes: Vec<ModuleOutcome>) -> DispatchResult {
    let mut denies: Vec<(String, String)> = Vec::new();
    let mut asks: Vec<(String, String)> = Vec::new();
    let mut contexts: Vec<String> = Vec::new();
    let mut sys_msgs: Vec<String> = Vec::new();

    for outcome in outcomes {
        match outcome {
            ModuleOutcome::Silent => {}
            ModuleOutcome::PreToolUse {
                name,
                decision,
                reason,
                additional_context,
                system_message,
            } => {
                match decision {
                    Some(PermissionDecision::Deny) => denies.push((name, reason)),
                    Some(PermissionDecision::Ask) => asks.push((name, reason)),
                    None => {}
                }
                if let Some(c) = additional_context {
                    contexts.push(c);
                }
                if let Some(s) = system_message {
                    sys_msgs.push(s);
                }
            }
            other @ (ModuleOutcome::StopDecision { .. }
            | ModuleOutcome::Context { .. }
            | ModuleOutcome::ExitBlock { .. }
            | ModuleOutcome::ExitStatus { .. }) => {
                let (name, detail) = unexpected_outcome_detail("PreToolUse", &other);
                denies.push((name, detail));
            }
        }
    }

    let ctx_joined = join_non_empty(contexts.into_iter());
    let sys_joined = join_non_empty(sys_msgs.into_iter());

    if denies.is_empty() && asks.is_empty() && ctx_joined.is_none() && sys_joined.is_none() {
        return DispatchResult {
            exit_code: 0,
            stdout: None,
            stderr: None,
        };
    }

    let mut hook_obj: Vec<(String, JsonValue)> = vec![(
        "hookEventName".to_string(),
        JsonValue::String("PreToolUse".to_string()),
    )];

    if !denies.is_empty() {
        let refs: Vec<(&str, &str)> = denies
            .iter()
            .map(|(n, r)| (n.as_str(), r.as_str()))
            .collect();
        hook_obj.push((
            "permissionDecision".to_string(),
            JsonValue::String("deny".to_string()),
        ));
        hook_obj.push((
            "permissionDecisionReason".to_string(),
            JsonValue::String(join_reasons(&refs)),
        ));
    } else if !asks.is_empty() {
        let refs: Vec<(&str, &str)> = asks.iter().map(|(n, r)| (n.as_str(), r.as_str())).collect();
        hook_obj.push((
            "permissionDecision".to_string(),
            JsonValue::String("ask".to_string()),
        ));
        hook_obj.push((
            "permissionDecisionReason".to_string(),
            JsonValue::String(join_reasons(&refs)),
        ));
    }

    if let Some(ctx) = ctx_joined {
        hook_obj.push(("additionalContext".to_string(), JsonValue::String(ctx)));
    }

    let mut root: Vec<(String, JsonValue)> = Vec::new();
    if hook_obj.len() > 1 {
        root.push((
            "hookSpecificOutput".to_string(),
            JsonValue::Object(hook_obj),
        ));
    }
    if let Some(sys) = sys_joined {
        root.push(("systemMessage".to_string(), JsonValue::String(sys)));
    }

    let mut json = JsonValue::Object(root).to_compact_string();
    json.push('\n');
    DispatchResult {
        exit_code: 0,
        stdout: Some(json),
        stderr: None,
    }
}

fn synthesize_stop(event: HookEvent, outcomes: Vec<ModuleOutcome>) -> DispatchResult {
    let mut blocks: Vec<(String, String)> = Vec::new();
    let mut contexts: Vec<String> = Vec::new();
    let mut sys_msgs: Vec<String> = Vec::new();

    for outcome in outcomes {
        match outcome {
            ModuleOutcome::Silent => {}
            ModuleOutcome::StopDecision {
                name,
                block_reason,
                system_message,
            } => {
                if let Some(r) = block_reason {
                    blocks.push((name, r));
                }
                if let Some(s) = system_message {
                    sys_msgs.push(s);
                }
            }
            // Stop の notice additionalContext (旧 notice-bundle の出力形を維持する)。
            // SubagentStop の Context は module.rs の許可リストに無い不整合出力として
            // 下の other 側で遮断する (fail-closed 防御を弱めない)。
            ModuleOutcome::Context {
                additional_context,
                system_message,
            } if event == HookEvent::Stop => {
                if let Some(c) = additional_context {
                    contexts.push(c);
                }
                if let Some(s) = system_message {
                    sys_msgs.push(s);
                }
            }
            other @ (ModuleOutcome::PreToolUse { .. }
            | ModuleOutcome::Context { .. }
            | ModuleOutcome::ExitBlock { .. }
            | ModuleOutcome::ExitStatus { .. }) => {
                let (name, detail) = unexpected_outcome_detail(event.as_str(), &other);
                blocks.push((name, detail));
            }
        }
    }

    let ctx_joined = join_non_empty(contexts.into_iter());
    let sys_joined = join_non_empty(sys_msgs.into_iter());
    if blocks.is_empty() && ctx_joined.is_none() && sys_joined.is_none() {
        return DispatchResult {
            exit_code: 0,
            stdout: None,
            stderr: None,
        };
    }

    let mut root: Vec<(String, JsonValue)> = Vec::new();
    if !blocks.is_empty() {
        let refs: Vec<(&str, &str)> = blocks
            .iter()
            .map(|(n, r)| (n.as_str(), r.as_str()))
            .collect();
        root.push((
            "decision".to_string(),
            JsonValue::String("block".to_string()),
        ));
        root.push(("reason".to_string(), JsonValue::String(join_reasons(&refs))));
    }
    if let Some(ctx) = ctx_joined {
        let hook_obj = vec![
            (
                "hookEventName".to_string(),
                JsonValue::String(event.as_str().to_string()),
            ),
            ("additionalContext".to_string(), JsonValue::String(ctx)),
        ];
        root.push((
            "hookSpecificOutput".to_string(),
            JsonValue::Object(hook_obj),
        ));
    }
    if let Some(sys) = sys_joined {
        root.push(("systemMessage".to_string(), JsonValue::String(sys)));
    }

    let mut json = JsonValue::Object(root).to_compact_string();
    json.push('\n');
    DispatchResult {
        exit_code: 0,
        stdout: Some(json),
        stderr: None,
    }
}

fn synthesize_context_event(event: HookEvent, outcomes: Vec<ModuleOutcome>) -> DispatchResult {
    let mut exit_blocks: Vec<(String, String)> = Vec::new();
    let mut exit_status: Option<i32> = None;
    let mut contexts: Vec<String> = Vec::new();
    let mut sys_msgs: Vec<String> = Vec::new();

    for outcome in outcomes {
        match outcome {
            ModuleOutcome::Silent => {}
            ModuleOutcome::ExitBlock { name, stderr } => exit_blocks.push((name, stderr)),
            ModuleOutcome::ExitStatus { code } => {
                if exit_status.is_none() && code != 0 {
                    exit_status = Some(code);
                }
            }
            ModuleOutcome::Context {
                additional_context,
                system_message,
            } => {
                if let Some(c) = additional_context {
                    contexts.push(c);
                }
                if let Some(s) = system_message {
                    sys_msgs.push(s);
                }
            }
            other @ (ModuleOutcome::PreToolUse { .. } | ModuleOutcome::StopDecision { .. }) => {
                let (name, detail) = unexpected_outcome_detail(event.as_str(), &other);
                exit_blocks.push((name, detail));
            }
        }
    }

    if !exit_blocks.is_empty() {
        let refs: Vec<(&str, &str)> = exit_blocks
            .iter()
            .map(|(n, r)| (n.as_str(), r.as_str()))
            .collect();
        let mut msg = join_reasons(&refs);
        msg.push('\n');
        return DispatchResult {
            exit_code: 2,
            stdout: None,
            stderr: Some(msg),
        };
    }

    let ctx_joined = join_non_empty(contexts.into_iter());
    let sys_joined = join_non_empty(sys_msgs.into_iter());
    if ctx_joined.is_none() && sys_joined.is_none() {
        return DispatchResult {
            exit_code: exit_status.unwrap_or(0),
            stdout: None,
            stderr: None,
        };
    }
    // context / systemMessage を出すときは exit 0 にする。旧構成では notice 群が
    // 別 entry で exit 0 のまま届いており、同一入口へ統合したことで他モジュールの
    // ExitStatus に巻き込まれて復旧通知等が失敗扱いになるのを避ける (S6 #1639)。
    let exit_code = 0;

    let mut root: Vec<(String, JsonValue)> = Vec::new();
    if let Some(ctx) = ctx_joined {
        let hook_obj = vec![
            (
                "hookEventName".to_string(),
                JsonValue::String(event.as_str().to_string()),
            ),
            ("additionalContext".to_string(), JsonValue::String(ctx)),
        ];
        root.push((
            "hookSpecificOutput".to_string(),
            JsonValue::Object(hook_obj),
        ));
    }
    if let Some(sys) = sys_joined {
        root.push(("systemMessage".to_string(), JsonValue::String(sys)));
    }

    let mut json = JsonValue::Object(root).to_compact_string();
    json.push('\n');
    DispatchResult {
        exit_code,
        stdout: Some(json),
        stderr: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unexpected_outcome_variants_fail_closed_instead_of_dropping() {
        let mismatches = [
            ModuleOutcome::PreToolUse {
                name: "m-pre".into(),
                decision: None,
                reason: String::new(),
                additional_context: Some("ctx".into()),
                system_message: None,
            },
            ModuleOutcome::StopDecision {
                name: "m-stop".into(),
                block_reason: None,
                system_message: Some("sys".into()),
            },
            ModuleOutcome::Context {
                additional_context: Some("ctx".into()),
                system_message: None,
            },
            ModuleOutcome::ExitBlock {
                name: "m-exit".into(),
                stderr: "err".into(),
            },
        ];

        // PreToolUse rejects StopDecision, Context, ExitBlock -> deny
        for out in &mismatches[1..] {
            let res = synthesize(HookEvent::PreToolUse, vec![out.clone()]);
            assert_eq!(res.exit_code, 0);
            let stdout = res.stdout.expect("PreToolUse mismatch must emit deny JSON");
            let v = crate::json::parse_json(stdout.as_bytes()).unwrap();
            assert_eq!(
                v.get("hookSpecificOutput")
                    .and_then(|h| h.get_str("permissionDecision")),
                Some("deny")
            );
        }

        // Stop rejects PreToolUse, ExitBlock -> block
        // (Context は Stop notice の additionalContext として S6 で正規化した)
        for out in [&mismatches[0], &mismatches[3]] {
            let res = synthesize(HookEvent::Stop, vec![out.clone()]);
            assert_eq!(res.exit_code, 0);
            let stdout = res.stdout.expect("Stop mismatch must emit block JSON");
            let v = crate::json::parse_json(stdout.as_bytes()).unwrap();
            assert_eq!(v.get_str("decision"), Some("block"));
        }

        // SubagentStop rejects PreToolUse, Context, ExitBlock -> block
        // (Context の許可は Stop 限定。module.rs の許可リストと契約を揃える)
        for out in [&mismatches[0], &mismatches[2], &mismatches[3]] {
            let res = synthesize(HookEvent::SubagentStop, vec![out.clone()]);
            assert_eq!(res.exit_code, 0);
            let stdout = res.stdout.expect("SubagentStop mismatch must emit block JSON");
            let v = crate::json::parse_json(stdout.as_bytes()).unwrap();
            assert_eq!(v.get_str("decision"), Some("block"));
        }

        // Stop の Context は additionalContext として合成される (block と併用可)
        let res = synthesize(HookEvent::Stop, vec![mismatches[2].clone()]);
        assert_eq!(res.exit_code, 0);
        let stdout = res.stdout.expect("Stop context must emit JSON");
        let v = crate::json::parse_json(stdout.as_bytes()).unwrap();
        assert_eq!(
            v.get("hookSpecificOutput")
                .and_then(|h| h.get_str("additionalContext")),
            Some("ctx")
        );
        assert_eq!(v.get_str("decision"), None);

        // Context events reject PreToolUse, StopDecision -> exit 2 + stderr
        for ev in [
            HookEvent::SessionStart,
            HookEvent::UserPromptSubmit,
            HookEvent::PostToolUse,
            HookEvent::SubagentStart,
        ] {
            for out in [&mismatches[0], &mismatches[1]] {
                let res = synthesize(ev, vec![out.clone()]);
                assert_eq!(res.exit_code, 2);
                assert!(res.stdout.is_none());
                assert!(res.stderr.as_deref().is_some_and(|s| !s.is_empty()));
            }
        }

        // Silent remains no-op across all events
        for ev in [
            HookEvent::PreToolUse,
            HookEvent::Stop,
            HookEvent::SessionStart,
        ] {
            let res = synthesize(ev, vec![ModuleOutcome::Silent]);
            assert_eq!(res.exit_code, 0);
            assert!(res.stdout.is_none());
            assert!(res.stderr.is_none());
        }
    }

    #[test]
    fn context_event_exit_status_does_not_poison_context_output() {
        // ExitStatus 単独はそのまま返す
        let res = synthesize(
            HookEvent::SessionStart,
            vec![ModuleOutcome::ExitStatus { code: 6 }],
        );
        assert_eq!(res.exit_code, 6);
        assert!(res.stdout.is_none());

        // Context と併存したら context を exit 0 で届ける (旧独立 entry と等価)
        let res = synthesize(
            HookEvent::SessionStart,
            vec![
                ModuleOutcome::ExitStatus { code: 6 },
                ModuleOutcome::Context {
                    additional_context: Some("ctx".into()),
                    system_message: None,
                },
            ],
        );
        assert_eq!(res.exit_code, 0);
        let stdout = res.stdout.expect("context must emit JSON");
        let v = crate::json::parse_json(stdout.as_bytes()).unwrap();
        assert_eq!(
            v.get("hookSpecificOutput")
                .and_then(|h| h.get_str("additionalContext")),
            Some("ctx")
        );
    }
}
