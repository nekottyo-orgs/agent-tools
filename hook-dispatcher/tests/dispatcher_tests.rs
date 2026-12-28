use hook_dispatcher::json::parse_json;
use hook_dispatcher::matcher::HookEvent;
use hook_dispatcher::module::{
    effective_module_timeout, execute_modules_with_deadline, FailurePolicy, HookInput, HookModule,
    ModuleError, ModuleKind, ModuleOutput, ModuleSpec, PermissionDecision, DEFAULT_DISPATCH_DEADLINE,
    DEFAULT_GATE_TIMEOUT, DEFAULT_NOTICE_TIMEOUT,
};
use hook_dispatcher::synth::synthesize;
use hook_dispatcher::{dispatch_bytes, registry_for, DispatchConfig, Profile};
use std::sync::Arc;
use std::time::Duration;

fn cfg(event: Option<HookEvent>) -> DispatchConfig {
    DispatchConfig {
        event_override: event,
        profile: Profile::Prod,
        module_filter: None,
        timeout_override: None,
        ..Default::default()
    }
}

mod dummy {
    //! テスト用のダミーモジュール群。
    //!
    //! 1 event (`PreToolUse`) に gate 系 (fail-closed) と notice 系 (fail-open) を並置し、
    //! matcher 照合・出力合成・異常終了/timeout 時の挙動分離を end-to-end に検証する。

    use hook_dispatcher::matcher::HookEvent;
    use hook_dispatcher::module::{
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
}

use dummy::dummy_modules;

struct StubModule {
    spec: ModuleSpec,
    behavior: fn(&HookInput) -> Result<ModuleOutput, ModuleError>,
}

impl HookModule for StubModule {
    fn spec(&self) -> ModuleSpec {
        self.spec.clone()
    }

    fn run(&self, input: &HookInput) -> Result<ModuleOutput, ModuleError> {
        (self.behavior)(input)
    }
}

#[test]
fn boundary_empty_and_broken_stdin_are_fail_closed() {
    let mods = dummy_modules();
    let c = cfg(Some(HookEvent::PreToolUse));

    for bad in [
        b"".as_slice(),
        b"   \n\t ",
        b"{broken",
        b"{\"hook_event_name\":\"PreToolUse\"",
        b"\xff\xfe",
        b"[]",
        b"\"string\"",
        b"123",
        b"null",
        br#"{"hook_event_name":123}"#,
    ] {
        let res = dispatch_bytes(bad, &c, &mods);
        assert_eq!(res.exit_code, 2, "bad input should exit 2: {bad:?}");
        assert!(
            res.stdout.is_none(),
            "fail-closed input must not emit stdout"
        );
        assert!(res.stderr.as_deref().is_some_and(|s| !s.is_empty()));
    }
}

#[test]
fn boundary_unknown_or_mismatched_event_is_fail_closed() {
    let mods = dummy_modules();

    let res_unknown = dispatch_bytes(
        br#"{"hook_event_name":"UnknownEvent","tool_name":"Bash"}"#,
        &cfg(None),
        &mods,
    );
    assert_eq!(res_unknown.exit_code, 2);
    assert!(res_unknown.stdout.is_none());
    assert!(res_unknown.stderr.as_deref().is_some_and(|s| !s.is_empty()));

    let res_missing = dispatch_bytes(br#"{"tool_name":"Bash"}"#, &cfg(None), &mods);
    assert_eq!(res_missing.exit_code, 2);
    assert!(res_missing.stdout.is_none());
    assert!(res_missing.stderr.as_deref().is_some_and(|s| !s.is_empty()));

    let res_mismatch = dispatch_bytes(
        br#"{"hook_event_name":"Stop"}"#,
        &cfg(Some(HookEvent::PreToolUse)),
        &mods,
    );
    assert_eq!(res_mismatch.exit_code, 2);
    assert!(res_mismatch.stdout.is_none());
    assert!(res_mismatch.stderr.as_deref().is_some_and(|s| !s.is_empty()));
}

#[test]
fn matcher_mismatch_is_silent_allow() {
    let mods = dummy_modules();
    let res = dispatch_bytes(
        br#"{"hook_event_name":"PreToolUse","tool_name":"Read","tool_input":{"command":"__DISPATCHER_DUMMY_DENY__ __DISPATCHER_DUMMY_NOTICE__"}}"#,
        &cfg(None),
        &mods,
    );
    assert_eq!(res.exit_code, 0);
    assert!(res.stdout.is_none());
    assert!(res.stderr.is_none());
}

#[test]
fn dummy_event_synthesizes_gate_deny_and_notice_context() {
    let mods = dummy_modules();
    let res = dispatch_bytes(
        br#"{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"__DISPATCHER_DUMMY_DENY__ __DISPATCHER_DUMMY_NOTICE__"}}"#,
        &cfg(None),
        &mods,
    );
    assert_eq!(res.exit_code, 0);
    let out = res.stdout.expect("stdout expected");
    let v = parse_json(out.as_bytes()).unwrap();
    let h = v.get("hookSpecificOutput").unwrap();
    assert_eq!(h.get_str("hookEventName"), Some("PreToolUse"));
    assert_eq!(h.get_str("permissionDecision"), Some("deny"));
    assert_eq!(
        h.get_str("permissionDecisionReason"),
        Some("[dummy gate] 禁止パターンを検出した")
    );
    assert_eq!(
        h.get_str("additionalContext"),
        Some("[dummy notice] テスト通知コンテキスト")
    );
}

#[test]
fn edit_matches_only_dummy_notice_without_permission_decision() {
    let mods = dummy_modules();
    let res = dispatch_bytes(
        br#"{"hook_event_name":"PreToolUse","tool_name":"Edit","tool_input":{"file_path":"__DISPATCHER_DUMMY_NOTICE__"}}"#,
        &cfg(None),
        &mods,
    );
    assert_eq!(res.exit_code, 0);
    let out = res.stdout.expect("stdout expected");
    let v = parse_json(out.as_bytes()).unwrap();
    let h = v.get("hookSpecificOutput").unwrap();
    assert!(h.get("permissionDecision").is_none());
    assert_eq!(
        h.get_str("additionalContext"),
        Some("[dummy notice] テスト通知コンテキスト")
    );
}

#[test]
fn failure_policies_gate_fail_closed_and_notice_fail_open() {
    let mods = dummy_modules();

    // Gate error -> fail-closed deny
    let res_gate_err = dispatch_bytes(
        br#"{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"__DISPATCHER_DUMMY_FAIL__"}}"#,
        &cfg(None),
        &mods,
    );
    assert_eq!(res_gate_err.exit_code, 0);
    let v = parse_json(res_gate_err.stdout.unwrap().as_bytes()).unwrap();
    assert_eq!(
        v.get("hookSpecificOutput")
            .unwrap()
            .get_str("permissionDecision"),
        Some("deny")
    );

    // Gate panic -> fail-closed deny
    let res_gate_panic = dispatch_bytes(
        br#"{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"__DISPATCHER_DUMMY_PANIC__"}}"#,
        &cfg(None),
        &mods,
    );
    assert_eq!(res_gate_panic.exit_code, 0);
    let v = parse_json(res_gate_panic.stdout.unwrap().as_bytes()).unwrap();
    assert_eq!(
        v.get("hookSpecificOutput")
            .unwrap()
            .get_str("permissionDecision"),
        Some("deny")
    );

    // Gate invalid output -> fail-closed deny
    let res_gate_invalid = dispatch_bytes(
        br#"{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"__DISPATCHER_DUMMY_INVALID_OUT__"}}"#,
        &cfg(None),
        &mods,
    );
    assert_eq!(res_gate_invalid.exit_code, 0);
    let v = parse_json(res_gate_invalid.stdout.unwrap().as_bytes()).unwrap();
    assert_eq!(
        v.get("hookSpecificOutput")
            .unwrap()
            .get_str("permissionDecision"),
        Some("deny")
    );

    // Notice error / panic -> fail-open silent
    for cmd in [
        r#"{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"__DISPATCHER_DUMMY_NOTICE_FAIL__"}}"#,
        r#"{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"__DISPATCHER_DUMMY_NOTICE_PANIC__"}}"#,
    ] {
        let res = dispatch_bytes(cmd.as_bytes(), &cfg(None), &mods);
        assert_eq!(res.exit_code, 0);
        assert!(res.stdout.is_none());
    }
}

#[test]
fn timeout_respects_per_module_failure_policy() {
    let mods = dummy_modules();
    let mut c = cfg(None);
    c.timeout_override = Some(Duration::from_millis(30));

    // Gate timeout -> fail-closed deny mentioning timeout
    let res_gate_to = dispatch_bytes(
        br#"{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"__DISPATCHER_DUMMY_SLEEP_MS=200"}}"#,
        &c,
        &mods,
    );
    assert_eq!(res_gate_to.exit_code, 0);
    let out = res_gate_to.stdout.unwrap();
    let v = parse_json(out.as_bytes()).unwrap();
    let h = v.get("hookSpecificOutput").unwrap();
    assert_eq!(h.get_str("permissionDecision"), Some("deny"));
    assert!(h
        .get_str("permissionDecisionReason")
        .unwrap()
        .contains("timeout"));

    // Notice timeout -> fail-open silent
    let res_notice_to = dispatch_bytes(
        br#"{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"__DISPATCHER_DUMMY_NOTICE_SLEEP_MS=200"}}"#,
        &c,
        &mods,
    );
    assert_eq!(res_notice_to.exit_code, 0);
    assert!(res_notice_to.stdout.is_none());
}

#[test]
fn stop_and_session_start_events_synthesize_and_fail_closed_correctly() {
    let mods: Vec<Arc<dyn HookModule>> = vec![
        Arc::new(StubModule {
            spec: ModuleSpec {
                name: "stop-gate-err",
                event: HookEvent::Stop,
                matcher: "*",
                kind: ModuleKind::Gate,
                failure_policy: FailurePolicy::FailClosed,
                timeout: Duration::from_secs(5),
            },
            behavior: |_| Err(ModuleError::ExecutionFailed("boom".into())),
        }),
        Arc::new(StubModule {
            spec: ModuleSpec {
                name: "session-notice-ok",
                event: HookEvent::SessionStart,
                matcher: "clear|compact",
                kind: ModuleKind::Notice,
                failure_policy: FailurePolicy::FailOpen,
                timeout: Duration::from_secs(5),
            },
            behavior: |_| {
                Ok(ModuleOutput::Context {
                    additional_context: Some("復旧コンテキスト".into()),
                    system_message: None,
                })
            },
        }),
        Arc::new(StubModule {
            spec: ModuleSpec {
                name: "session-gate-err",
                event: HookEvent::SessionStart,
                matcher: "^compact$",
                kind: ModuleKind::Gate,
                failure_policy: FailurePolicy::FailClosed,
                timeout: Duration::from_secs(5),
            },
            behavior: |_| Err(ModuleError::ExecutionFailed("session gate failed".into())),
        }),
    ];

    let c = DispatchConfig::default();

    // Stop gate failure -> {"decision":"block","reason":...}
    let stop_res = dispatch_bytes(br#"{"hook_event_name":"Stop"}"#, &c, &mods);
    assert_eq!(stop_res.exit_code, 0);
    let sv = parse_json(stop_res.stdout.unwrap().as_bytes()).unwrap();
    assert_eq!(sv.get_str("decision"), Some("block"));
    assert!(sv.get_str("reason").unwrap().contains("stop-gate-err"));

    // SessionStart clear -> matches only session-notice-ok
    let clear_res = dispatch_bytes(
        br#"{"hook_event_name":"SessionStart","source":"clear"}"#,
        &c,
        &mods,
    );
    assert_eq!(clear_res.exit_code, 0);
    let cv = parse_json(clear_res.stdout.unwrap().as_bytes()).unwrap();
    assert_eq!(
        cv.get("hookSpecificOutput")
            .unwrap()
            .get_str("additionalContext"),
        Some("復旧コンテキスト")
    );

    // SessionStart compact -> matches both notice and failing gate -> exit 2 fail-closed
    let compact_res = dispatch_bytes(
        br#"{"hook_event_name":"SessionStart","source":"compact"}"#,
        &c,
        &mods,
    );
    assert_eq!(compact_res.exit_code, 2);
    assert!(compact_res.stdout.is_none());
    assert!(compact_res.stderr.unwrap().contains("session-gate-err"));
}

#[test]
fn synthesis_deduplicates_identical_reasons_and_joins_distinct_reasons() {
    let mods: Vec<Arc<dyn HookModule>> = vec![
        Arc::new(StubModule {
            spec: ModuleSpec {
                name: "g1",
                event: HookEvent::PreToolUse,
                matcher: "Bash",
                kind: ModuleKind::Gate,
                failure_policy: FailurePolicy::FailClosed,
                timeout: Duration::from_secs(5),
            },
            behavior: |_| {
                Ok(ModuleOutput::PreToolUse {
                    decision: Some(PermissionDecision::Deny),
                    reason: Some("同じ理由".into()),
                    additional_context: None,
                    system_message: None,
                })
            },
        }),
        Arc::new(StubModule {
            spec: ModuleSpec {
                name: "g2",
                event: HookEvent::PreToolUse,
                matcher: "Bash",
                kind: ModuleKind::Gate,
                failure_policy: FailurePolicy::FailClosed,
                timeout: Duration::from_secs(5),
            },
            behavior: |input| {
                let r = if input
                    .tool_input()
                    .and_then(|t| t.get_str("command"))
                    .unwrap_or("")
                    .contains("dup")
                {
                    "同じ理由"
                } else {
                    "別の理由"
                };
                Ok(ModuleOutput::PreToolUse {
                    decision: Some(PermissionDecision::Deny),
                    reason: Some(r.into()),
                    additional_context: None,
                    system_message: None,
                })
            },
        }),
    ];

    let c = DispatchConfig::default();
    let res_dup = dispatch_bytes(
        br#"{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"dup"}}"#,
        &c,
        &mods,
    );
    let vd = parse_json(res_dup.stdout.unwrap().as_bytes()).unwrap();
    assert_eq!(
        vd.get("hookSpecificOutput")
            .unwrap()
            .get_str("permissionDecisionReason"),
        Some("同じ理由")
    );

    let res_diff = dispatch_bytes(
        br#"{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"diff"}}"#,
        &c,
        &mods,
    );
    let vf = parse_json(res_diff.stdout.unwrap().as_bytes()).unwrap();
    assert_eq!(
        vf.get("hookSpecificOutput")
            .unwrap()
            .get_str("permissionDecisionReason"),
        Some("[g1]\n同じ理由\n\n[g2]\n別の理由")
    );
}

#[test]
fn preserves_registration_order_across_invalid_matchers_and_out_of_order_completion() {
    let mods: Vec<Arc<dyn HookModule>> = vec![
        Arc::new(StubModule {
            spec: ModuleSpec {
                name: "g1-slow",
                event: HookEvent::PreToolUse,
                matcher: "Bash",
                kind: ModuleKind::Gate,
                failure_policy: FailurePolicy::FailClosed,
                timeout: Duration::from_secs(5),
            },
            behavior: |_| {
                std::thread::sleep(Duration::from_millis(40));
                Ok(ModuleOutput::PreToolUse {
                    decision: Some(PermissionDecision::Deny),
                    reason: Some("理由1".into()),
                    additional_context: None,
                    system_message: None,
                })
            },
        }),
        Arc::new(StubModule {
            spec: ModuleSpec {
                name: "m-bad-matcher",
                event: HookEvent::PreToolUse,
                matcher: "[unclosed",
                kind: ModuleKind::Notice,
                failure_policy: FailurePolicy::FailOpen,
                timeout: Duration::from_secs(2),
            },
            behavior: |_| Ok(ModuleOutput::Silent),
        }),
        Arc::new(StubModule {
            spec: ModuleSpec {
                name: "g2-fast",
                event: HookEvent::PreToolUse,
                matcher: "Bash",
                kind: ModuleKind::Gate,
                failure_policy: FailurePolicy::FailClosed,
                timeout: Duration::from_secs(5),
            },
            behavior: |_| {
                Ok(ModuleOutput::PreToolUse {
                    decision: Some(PermissionDecision::Deny),
                    reason: Some("理由2".into()),
                    additional_context: None,
                    system_message: None,
                })
            },
        }),
    ];

    let res = dispatch_bytes(
        br#"{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"ls"}}"#,
        &DispatchConfig::default(),
        &mods,
    );
    assert_eq!(res.exit_code, 0);
    let v = parse_json(res.stdout.unwrap().as_bytes()).unwrap();
    let h = v.get("hookSpecificOutput").unwrap();
    assert_eq!(h.get_str("permissionDecision"), Some("deny"));
    let reason = h.get_str("permissionDecisionReason").unwrap();
    let p1 = reason.find("[g1-slow]").expect("g1-slow missing");
    let p2 = reason.find("[m-bad-matcher]").expect("m-bad-matcher missing");
    let p3 = reason.find("[g2-fast]").expect("g2-fast missing");
    assert!(
        p1 < p2 && p2 < p3,
        "登録順が維持されていない: {reason}"
    );
}

#[test]
fn default_timeouts_and_dispatcher_deadline_stay_below_host_10s_limit() {
    assert!(DEFAULT_GATE_TIMEOUT <= Duration::from_secs(7));
    assert!(DEFAULT_NOTICE_TIMEOUT <= Duration::from_secs(2));
    assert!(DEFAULT_DISPATCH_DEADLINE < Duration::from_secs(10));

    for m in dummy_modules() {
        let s = m.spec();
        match s.kind {
            ModuleKind::Gate => assert!(s.timeout <= DEFAULT_GATE_TIMEOUT),
            ModuleKind::Notice => assert!(s.timeout <= DEFAULT_NOTICE_TIMEOUT),
        }
    }

    assert_eq!(
        effective_module_timeout(Duration::from_secs(10), None, DEFAULT_DISPATCH_DEADLINE),
        DEFAULT_DISPATCH_DEADLINE
    );
    assert_eq!(
        effective_module_timeout(Duration::from_secs(2), None, DEFAULT_DISPATCH_DEADLINE),
        Duration::from_secs(2)
    );
    assert_eq!(
        effective_module_timeout(
            Duration::from_secs(10),
            Some(Duration::from_millis(30)),
            DEFAULT_DISPATCH_DEADLINE
        ),
        Duration::from_millis(30)
    );

    // Gate の spec.timeout が 10s でも dispatcher 全体 deadline で強制遮断される
    let mods: Vec<Arc<dyn HookModule>> = vec![
        Arc::new(StubModule {
            spec: ModuleSpec {
                name: "slow-gate",
                event: HookEvent::PreToolUse,
                matcher: "Bash",
                kind: ModuleKind::Gate,
                failure_policy: FailurePolicy::FailClosed,
                timeout: Duration::from_secs(10),
            },
            behavior: |_| {
                std::thread::sleep(Duration::from_millis(200));
                Ok(ModuleOutput::Silent)
            },
        }),
        Arc::new(StubModule {
            spec: ModuleSpec {
                name: "slow-notice",
                event: HookEvent::PreToolUse,
                matcher: "Bash",
                kind: ModuleKind::Notice,
                failure_policy: FailurePolicy::FailOpen,
                timeout: Duration::from_secs(10),
            },
            behavior: |_| {
                std::thread::sleep(Duration::from_millis(200));
                Ok(ModuleOutput::PreToolUse {
                    decision: None,
                    reason: None,
                    additional_context: Some("late notice".into()),
                    system_message: None,
                })
            },
        }),
    ];
    let raw = parse_json(br#"{"hook_event_name":"PreToolUse","tool_name":"Bash"}"#).unwrap();
    let input = HookInput::from_json(raw).unwrap();
    let outcomes = execute_modules_with_deadline(
        &mods,
        HookEvent::PreToolUse,
        &input,
        None,
        Duration::from_millis(30),
    );
    let res = synthesize(HookEvent::PreToolUse, outcomes);
    let v = parse_json(res.stdout.unwrap().as_bytes()).unwrap();
    let h = v.get("hookSpecificOutput").unwrap();
    assert_eq!(h.get_str("permissionDecision"), Some("deny"));
    assert!(h.get("additionalContext").is_none());
}

#[test]
fn prod_registry_registers_s4_session_start_and_stop_modules_with_expected_targets() {
    use hook_dispatcher::module::HostTarget;

    let mods = registry_for(Profile::Prod);
    let ss: Vec<_> = mods
        .iter()
        .filter(|m| m.spec().event == HookEvent::SessionStart)
        .collect();
    let stop: Vec<_> = mods
        .iter()
        .filter(|m| m.spec().event == HookEvent::Stop)
        .collect();

    assert_eq!(
        ss.iter().map(|m| m.spec().name).collect::<Vec<_>>(),
        vec![
            "sed-shim-path",
            "telemetry-stack-autostart",
            "pane-turn-watch-ensure",
            "cue-session-record",
            // S6 (#1639): notice-bundle 吸収分 (登録順)
            "handover-miss-notice",
            "compaction-recovery-notice",
            "ci-red-notice",
            "kanban-activity-notice",
            "worktree-staleness-notice",
            "worktree-isolation-notice",
            "loop-staleness-notice",
            "gate-fuzz-regression-notice",
            "herdr-worker-handover-notice",
            "compaction-recovery-notice",
        ]
    );
    assert_eq!(
        stop.iter().map(|m| m.spec().name).collect::<Vec<_>>(),
        vec![
            "kanban-stop-gate",
            "skill-outcome-gate",
            "session-dirty-commit-gate",
            "japanese-reply-gate",
            "cue-question-gate",
            "board-update-gate",
            "frontdesk-watch-gate",
            "watch-escalation-gate",
            "cue-session-record",
            "bare-issue-ref-gate",
            "ask-before-check-gate",
            "worker-inbox-stop",
            // S6 (#1639): notice-bundle 吸収分
            "open-question-notice",
            "loop-staleness-notice",
        ]
    );

    let codex_ss: Vec<_> = ss
        .iter()
        .filter(|m| m.targets().matches(HostTarget::Codex))
        .map(|m| m.spec().name)
        .collect();
    assert_eq!(
        codex_ss,
        vec!["cue-session-record", "compaction-recovery-notice"]
    );

    let codex_stop: Vec<_> = stop
        .iter()
        .filter(|m| m.targets().matches(HostTarget::Codex))
        .map(|m| m.spec().name)
        .collect();
    assert_eq!(
        codex_stop,
        vec![
            "board-update-gate",
            "frontdesk-watch-gate",
            "cue-session-record"
        ]
    );

    for m in stop {
        if matches!(
            m.spec().name,
            "cue-session-record" | "open-question-notice" | "loop-staleness-notice"
        ) {
            assert_eq!(m.spec().kind, ModuleKind::Notice);
            assert_eq!(m.spec().failure_policy, FailurePolicy::FailOpen);
        } else {
            assert_eq!(m.spec().kind, ModuleKind::Gate);
            assert_eq!(m.spec().failure_policy, FailurePolicy::FailClosed);
        }
    }
}

#[test]
fn prod_unknown_module_fails_closed_and_host_isolation_holds() {
    use hook_dispatcher::module::HostTarget;

    let mods = registry_for(Profile::Prod);

    // 存在しない --module 名はサイレント allow ではなく exit 2 (fail-closed)
    let bad_mod_cfg = DispatchConfig {
        event_override: Some(HookEvent::Stop),
        profile: Profile::Prod,
        module_filter: Some("missing-stop-gate".to_string()),
        ..Default::default()
    };
    let bad_res = dispatch_bytes(br#"{"hook_event_name":"Stop"}"#, &bad_mod_cfg, &mods);
    assert_eq!(bad_res.exit_code, 2);
    assert!(bad_res.stdout.is_none());
    assert!(bad_res
        .stderr
        .as_deref()
        .is_some_and(|s| s.contains("missing-stop-gate")));

    // Claude host では英語応答が japanese-reply-gate により block されるが、Codex host では除外される
    let en_payload = br#"{"hook_event_name":"Stop","last_assistant_message":"All checks passed cleanly and every invariant holds without issue."}"#;
    let claude_res = dispatch_bytes(
        en_payload,
        &DispatchConfig {
            profile: Profile::Prod,
            host: HostTarget::Claude,
            module_filter: Some("japanese-reply-gate".to_string()),
            ..Default::default()
        },
        &mods,
    );
    assert_eq!(claude_res.exit_code, 0);
    let cv = parse_json(claude_res.stdout.unwrap().as_bytes()).unwrap();
    assert_eq!(cv.get_str("decision"), Some("block"));

    let codex_cfg = DispatchConfig {
        profile: Profile::Prod,
        host: HostTarget::Codex,
        ..Default::default()
    };
    let codex_res = dispatch_bytes(en_payload, &codex_cfg, &mods);
    assert_eq!(codex_res.exit_code, 0);
    assert!(
        codex_res.stdout.is_none(),
        "Codex host must not run Claude-only japanese-reply-gate"
    );
}

#[test]
fn module_event_mismatch_fails_closed_instead_of_silent_allow() {
    let mods = registry_for(Profile::Prod);

    let mismatch_cfg = DispatchConfig {
        event_override: Some(HookEvent::SessionStart),
        profile: Profile::Prod,
        module_filter: Some("kanban-stop-gate".to_string()),
        ..Default::default()
    };
    let res = dispatch_bytes(br#"{"hook_event_name":"SessionStart"}"#, &mismatch_cfg, &mods);
    assert_eq!(res.exit_code, 2);
    assert!(res.stdout.is_none());
    assert!(res
        .stderr
        .as_deref()
        .is_some_and(|s| s.contains("kanban-stop-gate") && s.contains("SessionStart")));

    let multi_event_mismatch_cfg = DispatchConfig {
        event_override: Some(HookEvent::PreToolUse),
        profile: Profile::Prod,
        module_filter: Some("cue-session-record".to_string()),
        ..Default::default()
    };
    let res2 = dispatch_bytes(
        br#"{"hook_event_name":"PreToolUse","tool_name":"Bash"}"#,
        &multi_event_mismatch_cfg,
        &mods,
    );
    assert_eq!(res2.exit_code, 2);
    assert!(res2.stdout.is_none());
}

#[test]
fn cue_question_gate_does_not_panic_on_japanese_after_handan() {
    let mods = registry_for(Profile::Prod);
    let payload = serde_escaped_stop_payload("判断基準は何ですか？");
    let cfg = DispatchConfig {
        profile: Profile::Prod,
        module_filter: Some("cue-question-gate".to_string()),
        ..Default::default()
    };
    let res = dispatch_bytes(payload.as_bytes(), &cfg, &mods);
    assert_eq!(res.exit_code, 0);
    assert!(res.stdout.is_none());
}

fn serde_escaped_stop_payload(msg: &str) -> String {
    format!(
        r#"{{"hook_event_name":"Stop","session_id":"s-utf8","last_assistant_message":"{msg}"}}"#
    )
}

#[test]
fn cue_session_record_codex_spawn_failure_returns_nonzero_status() {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let dir = std::env::temp_dir().join(format!(
        "hook_disp_codex_spawn_test_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let codex_home = dir.join("codex-home");
    std::fs::create_dir_all(&codex_home).unwrap();
    // 存在しないコマンドを呼ぶのではなく、PATH から sh を奪って spawn 失敗 (Err) を再現する
    let hook_file = codex_home.join("herdr-agent-state.sh");
    std::fs::write(&hook_file, "#!/bin/sh\nexit 0\n").unwrap();

    let bin = env!("CARGO_BIN_EXE_hook-dispatcher");
    let mut child = Command::new(bin)
        .args(["--event", "SessionStart", "--module", "cue-session-record", "--codex-session-start"])
        .env("HOME", &dir)
        .env("CODEX_HOME", &codex_home)
        .env("PATH", dir.join("empty-bin"))
        .env("DECISION_INBOX_BIN", dir.join("missing-di"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(br#"{"hook_event_name":"SessionStart","session_id":"s-spawn"}"#)
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(1));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn watch_escalation_gate_treats_null_turn_id_as_non_codex() {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let dir = std::env::temp_dir().join(format!(
        "hook_disp_watch_esc_null_turn_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let run_dir = dir.join("runs/r1");
    std::fs::create_dir_all(&run_dir).unwrap();
    std::fs::write(run_dir.join("run.md"), "orchestrator_pane: w9:p9\n").unwrap();

    let tr = dir.join("t.jsonl");
    let tr_lines = concat!(
        "{\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"<command-message>watch-my-pr-reviews</command-message>\\n<command-name>/watch-my-pr-reviews</command-name>\"}}\n",
        "{\"type\":\"user\",\"origin\":{\"kind\":\"task-notification\"},\"timestamp\":\"2026-12-17T00:00:00Z\",\"message\":{\"role\":\"user\",\"content\":\"<task-notification>\\n<task-id>b1</task-id>\\n<summary>Monitor event: \\\"x\\\"</summary>...\"}}\n"
    );
    std::fs::write(&tr, tr_lines).unwrap();

    let inbox = dir.join("inbox.sh");
    std::fs::write(&inbox, "#!/bin/sh\nprintf 'r1\\n'\nexit 0\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(&inbox).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&inbox, perms).unwrap();
    }

    let payload = format!(
        r#"{{"hook_event_name":"Stop","session_id":"s1","transcript_path":"{}","stop_hook_active":false,"turn_id":null,"last_assistant_message":"これでよいですか？"}}"#,
        tr.display()
    );
    let state_dir = dir.join("transcript-state");
    let bin = env!("CARGO_BIN_EXE_hook-dispatcher");
    let mut child = Command::new(bin)
        .args(["--event", "Stop", "--module", "watch-escalation-gate"])
        .env("HOME", &dir)
        .env("HERDR_PANE_ID", "w1:p1")
        .env("WATCH_ESCALATION_GATE_RUN_INBOX", &inbox)
        .env("HERDR_RUNS_DIR", dir.join("runs"))
        .env("HOOK_LOG_FILE", dir.join("hook-events.jsonl"))
        .env("HOOK_DISPATCHER_TRANSCRIPT_STATE_DIR", &state_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(payload.as_bytes()).unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    let v = parse_json(stdout.as_bytes()).unwrap();
    assert_eq!(v.get_str("decision"), Some("block"));
    let state_files: Vec<_> = std::fs::read_dir(&state_dir)
        .expect("transcript state dir should be created inside temp dir")
        .collect();
    assert!(
        !state_files.is_empty(),
        "transcript state should be written inside isolated dir"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn dispatch_deadline_for_isolates_by_event_and_host() {
    use hook_dispatcher::module::{dispatch_deadline_for, HostTarget};

    let mods = registry_for(Profile::Prod);
    // Stop は S6 で notice 子 (10 秒) が入り上限が 10 秒になる
    assert_eq!(
        dispatch_deadline_for(&mods, HookEvent::Stop, HostTarget::Claude),
        Duration::from_secs(10)
    );
    assert_eq!(
        dispatch_deadline_for(&mods, HookEvent::PreToolUse, HostTarget::Claude),
        Duration::from_secs(10)
    );
    assert_eq!(
        dispatch_deadline_for(&mods, HookEvent::PreToolUse, HostTarget::Codex),
        Duration::from_secs(20)
    );
}

#[test]
fn cloned_hook_inputs_share_one_transcript_parse() {
    // 確かめるのは HookInput の共有まで。各 module がこれを使うかは見ていない。
    let path = std::env::temp_dir().join(format!("hook-shared-transcript-{}", std::process::id()));
    std::fs::write(
        &path,
        "{\"type\":\"user\",\"t\":\"日本語 a\\\"b\\n末尾\"}\n壊れた行\n{\"type\":\"assistant\"}\n",
    )
    .unwrap();
    let payload = format!(r#"{{"transcript_path":"{}"}}"#, path.display());
    let input = HookInput::from_json(parse_json(payload.as_bytes()).unwrap()).unwrap();
    let other = input.clone();

    let first = input.transcript_records();
    std::fs::remove_file(&path).unwrap();

    assert_eq!(first.len(), 2, "先頭から末尾まで全行を読む");
    assert_eq!(first[0].get_str("t"), Some("日本語 a\"b\n末尾"));
    assert!(
        std::ptr::eq(first, other.transcript_records()),
        "clone した入力は読み直さず同じ record を共有する"
    );
}

#[test]
fn profile_parse_accepts_only_prod() {
    assert_eq!(Profile::parse("prod"), Ok(Profile::Prod));
    assert!(Profile::parse("dummy").is_err());
    assert!(Profile::parse("").is_err());
    assert!(Profile::parse("unknown").is_err());
}

#[test]
fn cli_print_gate_manifest_matches_bundled_file_and_rejects_bad_args() {
    use std::process::Command;

    let bin = env!("CARGO_BIN_EXE_hook-dispatcher");
    let out = Command::new(bin)
        .arg("--print-gate-manifest")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert!(out.stderr.is_empty());

    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("gate-manifest.json");
    let bundled = std::fs::read_to_string(&path).unwrap_or_else(|e| {
        panic!(
            "gate-manifest.json の読み込みに失敗しました ({}): {e}",
            path.display()
        )
    });
    assert_eq!(String::from_utf8(out.stdout).unwrap(), bundled);

    let bad = Command::new(bin)
        .args(["--print-gate-manifest", "--unknown-flag"])
        .output()
        .unwrap();
    assert_eq!(bad.status.code(), Some(2));
    assert!(bad.stdout.is_empty());

    let conflict = Command::new(bin)
        .args(["--list-modules", "--print-gate-manifest"])
        .output()
        .unwrap();
    assert_eq!(conflict.status.code(), Some(2));
    assert!(conflict.stdout.is_empty());

    for args in [
        &["--print-gate-manifest", "--event", "PreToolUse"][..],
        &["--print-gate-manifest", "--profile", "prod"][..],
        &["--print-gate-manifest", "--module", "worktree-gate"][..],
        &["--print-gate-manifest", "--codex"][..],
        &["--print-gate-manifest", "--codex-session-start"][..],
        &["--print-gate-manifest", "--timeout-ms", "1000"][..],
        &["--codex", "--print-gate-manifest"][..],
    ] {
        let res = Command::new(bin).args(args).output().unwrap();
        assert_eq!(
            res.status.code(),
            Some(2),
            "expected exit 2 for args {args:?}, stderr={}",
            String::from_utf8_lossy(&res.stderr)
        );
        assert!(res.stdout.is_empty(), "expected empty stdout for {args:?}");
        let stderr = String::from_utf8_lossy(&res.stderr);
        assert!(
            stderr.contains("--print-gate-manifest"),
            "expected conflict message for {args:?}, got {stderr}"
        );
    }
}

#[test]
fn missing_watch_does_not_select_first_run() {
    use std::process::{Command, Stdio};
    let dir = std::env::temp_dir().join(format!("watch-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let stub = dir.join("status.sh");
    std::fs::write(&stub, "printf 'old\\ncurrent\\n' >&2\nexit 4\n").unwrap();
    let input = dir.join("input");
    let transcript = dir.join("t.jsonl");
    std::fs::write(&transcript, r#"{"type":"user"}"#).unwrap();
    std::fs::write(
        &input,
        format!(r#"{{"session_id":"s","transcript_path":{transcript:?}}}"#),
    )
    .unwrap();
    let run = |probe: &str| {
        let out = Command::new(env!("CARGO_BIN_EXE_hook-dispatcher"))
            .args(["--event", "Stop", "--module", "frontdesk-watch-gate"])
            .env("HOME", &dir)
            .env("HERDR_PANE_ID", "p1")
            .env("FRONTDESK_WATCH_GATE_RUN_INBOX", &stub)
            .env("FRONTDESK_WATCH_GATE_PGREP", probe)
            .env("DECISION_INBOX_BIN", "false")
            .stdin(Stdio::from(std::fs::File::open(&input).unwrap()))
            .output()
            .unwrap();
        assert!(out.status.success());
        String::from_utf8(out.stdout).unwrap()
    };
    let text = run("false");
    let failed = run("/nonexistent/pgrep");
    std::fs::remove_dir_all(dir).unwrap();
    assert!(
        failed.contains("block") && failed.contains("pgrep"),
        "{failed}"
    );
    assert!(
        text.contains("block")
            && text.contains("current")
            && text.contains("old")
            && !text.contains("watch --run old"),
        "{text}"
    );
}

#[test]
fn frontdesk_gates_pass_only_registered_workers_in_the_same_pane() {
    use std::process::{Command, Stdio};
    let dir = std::env::temp_dir().join(format!("desk-session-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let status = dir.join("run-inbox.sh");
    std::fs::write(&status, "echo '{\"run\":\"r1\"}'\n").unwrap();
    let transcript = dir.join("t.jsonl");
    std::fs::write(
        &transcript,
        concat!(
            r#"{"type":"user","message":{"role":"user","content":"x"}}"#,
            "\n",
            r#"{"type":"assistant","message":{"role":"assistant","content":[{"type":"tool_use","id":"c1","name":"Bash","input":{"command":"herdr agent prompt w1:p1 x"}}]}}"#,
            "\n"
        ),
    )
    .unwrap();
    let cue = |name: &str, body: &str| {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join(name);
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    };
    let listed = cue(
        "cue-ok",
        r#"[ "$*" = "session list --open-only" ] || exit 1
echo '{"sessions":[{"role":"frontdesk","native_session_id":"desk"},{"role":"worker","native_session_id":"w"},{"role":"cue_worker","native_session_id":"cw"}]}'"#,
    );
    // 担当の一覧を出したうえで失敗する。終了コードを見ない判定なら通ってしまう
    let failing = cue(
        "cue-ng",
        r#"echo '{"sessions":[{"role":"worker","native_session_id":"w"}]}'; exit 1"#,
    );
    let run = |module: &str, session: &str, cue: &std::path::Path| {
        let input = dir.join("input");
        std::fs::write(
            &input,
            format!(r#"{{"hook_event_name":"Stop","session_id":"{session}","transcript_path":{transcript:?}}}"#),
        )
        .unwrap();
        let out = Command::new(env!("CARGO_BIN_EXE_hook-dispatcher"))
            .args(["--event", "Stop", "--module", module])
            .env("HOME", &dir)
            .env("HERDR_PANE_ID", "p1")
            .env("HERDR_RUNS_DIR", &dir)
            .env("HOOK_LOG_FILE", dir.join("events.jsonl"))
            .env("FRONTDESK_WATCH_GATE_RUN_INBOX", &status)
            .env("FRONTDESK_WATCH_GATE_PGREP", "false")
            .env("BOARD_UPDATE_GATE_RUN_INBOX", &status)
            .env("DECISION_INBOX_BIN", cue)
            .stdin(Stdio::from(std::fs::File::open(&input).unwrap()))
            .output()
            .unwrap();
        assert!(out.status.success());
        String::from_utf8(out.stdout).unwrap().contains("block")
    };
    let mut got = Vec::new();
    for module in ["frontdesk-watch-gate", "board-update-gate"] {
        for (session, cue) in [
            ("desk", &listed),
            ("w", &listed),
            ("cw", &listed),
            // 登録の無い session と、登録を引けないときは今までどおり差し戻す
            ("unknown", &listed),
            ("w", &failing),
        ] {
            got.push(run(module, session, cue));
        }
    }
    let log = std::fs::read_to_string(dir.join("events.jsonl")).unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    assert_eq!(got, [true, false, false, true, true].repeat(2));
    assert_eq!(log.matches("registered_worker").count(), 4, "{log}");
}

#[test]
fn board_update_gate_reads_acks_as_the_front_desk_writes_them() {
    use std::process::{Command, Stdio};
    let dir = std::env::temp_dir().join(format!("board-ack-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let inbox = dir.join("run-inbox.sh");
    std::fs::write(&inbox, "echo '{\"run\":\"r1\"}'\n").unwrap();
    let inbox = inbox.display().to_string();
    let new = dir.join("inbox/new").display().to_string();
    let drift = "1-1798050064732471-drift-unknown-a.msg";
    let info = "1-1798050064732471-info-w1:p1-a.msg";
    let no_task = format!("判定: cur へ移動 1 件 [{drift}]\nperiodic: drift {drift}\ntask (from unknown): 無し。理由を書く");
    let open_task = no_task.replace("無し。理由を書く", "t1 [worker] x");
    let info_out = format!("判定: cur へ移動 1 件 [{info}]\ntask (from w1:p1): 無し。理由を書く");
    let wrote = format!("判定: cur へ移動 1 件 [{info}]\ncue-task: {{\"id\":\"t\",\"title\":\"t\",\"created_at\":\"c\",\"updated_at\":\"u\"}}");
    let blocked = |cmd: String, out: &str| {
        let transcript = dir.join("t.jsonl");
        std::fs::write(
            &transcript,
            [
                r#"{"type":"user","message":{"role":"user","content":"x"}}"#.to_string(),
                format!(r#"{{"type":"assistant","message":{{"role":"assistant","content":[{{"type":"tool_use","id":"c1","name":"Bash","input":{{"command":{cmd:?}}}}}]}}}}"#),
                format!(r#"{{"type":"user","message":{{"role":"user","content":[{{"type":"tool_result","tool_use_id":"c1","content":{out:?}}}]}}}}"#),
            ]
            .join("\n")
                + "\n",
        )
        .unwrap();
        let input = dir.join("input");
        std::fs::write(
            &input,
            format!(r#"{{"hook_event_name":"Stop","session_id":"desk","transcript_path":{transcript:?}}}"#),
        )
        .unwrap();
        let out = Command::new(env!("CARGO_BIN_EXE_hook-dispatcher"))
            .args(["--event", "Stop", "--module", "board-update-gate"])
            .env("HOME", &dir)
            .env("HERDR_PANE_ID", "p1")
            .env("HOOK_LOG_FILE", dir.join("events.jsonl"))
            .env("BOARD_UPDATE_GATE_RUN_INBOX", &inbox)
            .env("DECISION_INBOX_BIN", "false")
            .stdin(Stdio::from(std::fs::File::open(&input).unwrap()))
            .output()
            .unwrap();
        assert!(out.status.success());
        String::from_utf8(out.stdout).unwrap().contains("block")
    };
    let ack = format!("'{inbox}' ack --run 'r1' --no-reply '停止 (人の操作) の通知' '{new}/{drift}'");
    let cases = [
        ("引用符と full path の ack", ack.clone(), no_task.as_str(), false),
        ("cd を前置した ack", format!("cd '/r' && {ack}"), &no_task, false),
        ("cd を前置した task の書き込み", format!("cd '/r' && '{inbox}' ack --run 'r1' --task-id t --result 'x' '{new}/{info}'"), &wrote, false),
        ("= でつないだ引用符の値", format!("'{inbox}' ack --run r1 --task-id t --result='x y' --remaining PR#1 '{new}/{info}'"), &wrote, false),
        ("二重引用符の中の括弧", format!("'{inbox}' ack --run r1 --no-reply \"停止 (人の操作)\" '{new}/{drift}'"), &no_task, false),
        ("${HOME}/ の展開", format!("'{inbox}' ack --run r1 --task-id t --result \"${{HOME}}/x\" '{new}/{info}'"), &wrote, false),
        // ここから下は今までどおり差し戻す
        ("task が残る通知", ack.clone(), &open_task, true),
        ("担当の報告", ack.replace(drift, info), &info_out, true),
        ("別の msg を移した出力", ack.replace("732471", "732472"), &no_task, true),
        ("後ろに続く command", format!("{ack} && true"), &no_task, true),
        ("cd の後に 2 つの command", format!("cd '/r' && true && {ack}"), &no_task, true),
        ("相対 path の cd", format!("cd r && {ack}"), &no_task, true),
        ("置換を含む cd", format!("cd \"/$(x)\" && {ack}"), &no_task, true),
        ("バッククォートの置換を含む cd", format!("cd \"/`x`\" && {ack}"), &no_task, true),
        ("&& 以外でつないだ cd", format!("cd '/r' || {ack}"), &no_task, true),
        ("置換を含む理由", format!("'{inbox}' ack --run r1 --no-reply \"$(x)\" '{new}/{drift}'"), &no_task, true),
        ("語の途中で開く引用符", format!("'{inbox}' ack --run r1 --no-reply a' >'$(true) '/d'/{drift}"), &no_task, true),
        ("二重引用符の中の単一引用符", format!("'{inbox}' ack --run r1 --no-reply a\"'\"x' >'$(true) '/d'/{drift}"), &no_task, true),
        ("エスケープした引用符", format!("'{inbox}' ack --run r1 --no-reply \\'' >'$(true) '/d'/{drift}"), &no_task, true),
        ("$'' の中の引用符", format!("'{inbox}' ack --run r1 --no-reply $'\\''' >'$(true) '/d'/{drift}"), &no_task, true),
        ("引用符の外の区切り", format!("'{inbox}' ack --run r1 --no-reply a' >'; true '/d'/{drift}"), &no_task, true),
        ("task の書き込みに混ざる置換", format!("'{inbox}' ack --run r1 --task-id t --result a' >'$(true) '{new}/{info}'"), &wrote, true),
        ("バッククォートの置換を含む理由", format!("'{inbox}' ack --run r1 --no-reply `x` '{new}/{drift}'"), &no_task, true),
        ("入れ子の引用符がある展開", format!("'{inbox}' ack --run r1 --no-reply a\"${{x-\"'\"}}\"; true x\\' '{new}/{drift}'"), &no_task, true),
        ("redirect 先の $''", format!("'{inbox}' ack --run r1 --task-id t --result x '{new}/{info}' 2> $'/n/\\'' ; true \\'"), &wrote, true),
        ("エスケープした引用符で隠れる改行", format!("'{inbox}' ack --run r1 --task-id t --result x\\' '{new}/{info}'\ntrue \\'"), &wrote, true),
        ("コメントで隠れる改行", format!("'{inbox}' ack --run r1 --task-id t --result x '{new}/{info}' #'\ntrue #'"), &wrote, true),
        ("偽の script", format!("cd '/r' && {}", ack.replace(&inbox, "/x/run-inbox.sh")), &no_task, true),
    ];
    let got: Vec<_> = cases.iter().map(|(name, cmd, out, _)| (*name, blocked(cmd.clone(), out))).collect();
    std::fs::remove_dir_all(&dir).unwrap();
    let want: Vec<_> = cases.iter().map(|(name, _, _, block)| (*name, *block)).collect();
    assert_eq!(got, want);
}

#[test]
fn kanban_stop_gate_counts_one_file_edited_via_old_and_new_paths_once() {
    use std::process::{Command, Stdio};
    let dir = std::env::temp_dir().join(format!("kanban-state-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let state = dir.join(".agents/state/kanban");
    std::fs::create_dir_all(&state).unwrap();
    std::os::unix::fs::symlink(&state, dir.join(".agents/kanban")).unwrap();
    std::fs::write(state.join("t.md"), "## Todo\n- [ ] a\n").unwrap();
    let transcript = dir.join("t.jsonl");
    let input = dir.join("input");
    std::fs::write(
        &input,
        format!(r#"{{"session_id":"s","transcript_path":{transcript:?}}}"#),
    )
    .unwrap();
    let run = |paths: &[&str], state_dir: Option<&str>| {
        let lines: String = paths
            .iter()
            .map(|p| {
                let file = dir.join(p);
                format!(r#"{{"type":"assistant","message":{{"content":[{{"type":"tool_use","name":"Edit","input":{{"file_path":{file:?}}}}}]}}}}"#) + "\n"
            })
            .collect();
        std::fs::write(&transcript, lines).unwrap();
        // 差し戻しの記録が前の回から残ると同じ内容は黙るので、回ごとに repo root を分ける
        let root = dir.join(format!("repo{}-{}", paths.len(), paths[0].len()));
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_hook-dispatcher"));
        cmd.args(["--event", "Stop", "--module", "kanban-stop-gate"])
            .env("HOME", &dir)
            .env("HOOK_DISPATCHER_REPO_ROOT", root)
            .env_remove("HERDR_ENV")
            .env_remove("KANBAN_GATE_FP_DIR")
            .env_remove("KANBAN_GATE_KANBAN_DIR")
            .env_remove("KANBAN_GATE_KANBAN_STATE_DIR");
        if let Some(state_dir) = state_dir {
            cmd.env("KANBAN_GATE_KANBAN_STATE_DIR", dir.join(state_dir));
        }
        let out = cmd
            .stdin(Stdio::from(std::fs::File::open(&input).unwrap()))
            .output()
            .unwrap();
        assert!(out.status.success());
        String::from_utf8(out.stdout).unwrap()
    };
    let (old, new) = (".agents/kanban/t.md", ".agents/state/kanban/t.md");
    let moved = "moved/kanban/t.md";
    std::fs::create_dir_all(dir.join("moved/kanban")).unwrap();
    std::fs::write(dir.join(moved), "## Todo\n- [ ] a\n").unwrap();
    let outs = [
        run(&[old], None),
        run(&[new], None),
        run(&[old, new], None),
        run(&[moved], Some("moved/kanban")),
    ];
    std::fs::remove_dir_all(&dir).unwrap();
    for out in outs {
        assert_eq!(out.matches("t.md").count(), 1, "{out}");
    }
}

#[test]
fn run_inbox_timeout_is_recorded_by_every_gate_that_asks() {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let dir = std::env::temp_dir().join(format!("run-inbox-timeout-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let inbox = dir.join("run-inbox.sh");
    std::fs::write(&inbox, "exec sleep 10\n").unwrap();
    let transcript = dir.join("t.jsonl");
    // watch-escalation-gate は監視の通知で起きた turn でしか窓口を確かめない
    std::fs::write(
        &transcript,
        concat!(
            "{\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"<command-message>watch-my-pr-reviews</command-message>\\n<command-name>/watch-my-pr-reviews</command-name>\"}}\n",
            "{\"type\":\"user\",\"origin\":{\"kind\":\"task-notification\"},\"timestamp\":\"2026-12-17T00:00:00Z\",\"message\":{\"role\":\"user\",\"content\":\"<task-notification>\\n<task-id>b1</task-id>\\n<summary>Monitor event: \\\"x\\\"</summary>\"}}\n",
        ),
    )
    .unwrap();
    let payload = format!(
        r#"{{"hook_event_name":"Stop","session_id":"s1","transcript_path":{transcript:?},"stop_hook_active":false,"last_assistant_message":"これでよいですか？"}}"#
    );
    let gates = [
        ("cue-question-gate", "CUE_QUESTION_GATE_RUN_INBOX"),
        ("board-update-gate", "BOARD_UPDATE_GATE_RUN_INBOX"),
        ("frontdesk-watch-gate", "FRONTDESK_WATCH_GATE_RUN_INBOX"),
        ("watch-escalation-gate", "WATCH_ESCALATION_GATE_RUN_INBOX"),
    ];
    // 各 gate が時間切れまで待つので、同時に起動する
    let children: Vec<_> = gates
        .iter()
        .map(|(gate, var)| {
            let log = dir.join(format!("{gate}.jsonl"));
            let mut child = Command::new(env!("CARGO_BIN_EXE_hook-dispatcher"))
                .args(["--event", "Stop", "--module", gate])
                .env("HOME", &dir)
                .env("HERDR_PANE_ID", "p1")
                .env(var, &inbox)
                .env("HOOK_LOG_FILE", &log)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            child.stdin.take().unwrap().write_all(payload.as_bytes()).unwrap();
            (*gate, log, child)
        })
        .collect();
    for (gate, log, child) in children {
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success(), "{gate}");
        assert!(!String::from_utf8_lossy(&out.stdout).contains("block"), "{gate}");
        let log = std::fs::read_to_string(log).unwrap_or_default();
        assert!(log.contains(&format!(r#""hook":"{gate}","event":"Stop","decision":"skip","reason":"run_inbox_timeout""#)), "{gate}: {log}");
        assert_eq!(log.lines().count(), 1, "{gate}: {log}");
    }
    std::fs::remove_dir_all(&dir).unwrap();
}
