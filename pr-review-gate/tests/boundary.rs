//! バイナリ境界の確認: 空 stdin・壊れた JSON・tool_input 欠落・巨大 command でも
//! panic せず exit 0 になること。

use std::io::Write;
use std::process::{Command, Output, Stdio};

fn run(input: &[u8]) -> Output {
    let home = std::env::temp_dir().join(format!("prg-bin-home-{}", std::process::id()));
    let mut child = Command::new(env!("CARGO_BIN_EXE_pr-review-gate"))
        .env("HOME", &home)
        .env("HOOK_LOG_FILE", home.join("hook-events.jsonl"))
        .env("HOOK_STATS_DAILY_FILE", home.join("stats.jsonl"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn pr-review-gate");
    child
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(input)
        .expect("write stdin");
    child.wait_with_output().expect("wait")
}

fn assert_allowed(input: &[u8]) {
    let out = run(input);
    assert!(out.status.success(), "status: {:?}", out.status);
    assert!(
        out.stdout.is_empty(),
        "stdout: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(
        out.stderr.is_empty(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn empty_stdin_is_allowed() {
    assert_allowed(b"");
}

#[test]
fn broken_json_is_allowed() {
    assert_allowed(b"{\"tool_name\":");
}

#[test]
fn invalid_utf8_is_allowed() {
    assert_allowed(&[0xff, 0xfe, 0x00]);
}

#[test]
fn missing_tool_input_is_allowed() {
    assert_allowed(br#"{"tool_name":"Bash"}"#);
}

#[test]
fn missing_tool_name_is_allowed() {
    assert_allowed(br#"{"tool_input":{"command":"gh pr create --title x"}}"#);
}

#[test]
fn unknown_tool_is_allowed() {
    assert_allowed(br#"{"tool_name":"Write","tool_input":{}}"#);
}

#[test]
fn huge_command_is_allowed() {
    let command = "x".repeat(10 * 1024 * 1024);
    let input = serde_json::json!({
        "session_id": "s",
        "tool_name": "Bash",
        "tool_input": {"command": command}
    })
    .to_string();
    assert_allowed(input.as_bytes());
}

#[test]
fn deny_is_single_compact_json_line() {
    let input = br#"{"session_id":"ses-1","tool_name":"Bash","tool_input":{"command":"gh pr create --title x"}}"#;
    let out = run(input);
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert_eq!(stdout.lines().count(), 1);
    let parsed: serde_json::Value = serde_json::from_str(stdout.trim_end()).unwrap();
    assert_eq!(parsed["hookSpecificOutput"]["hookEventName"], "PreToolUse");
    assert_eq!(parsed["hookSpecificOutput"]["permissionDecision"], "deny");
    assert!(parsed["hookSpecificOutput"]["permissionDecisionReason"]
        .as_str()
        .unwrap()
        .contains("--draft"));
}
