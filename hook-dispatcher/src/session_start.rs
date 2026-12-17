//! SessionStart (および Cue セッション記録の Stop) 向けモジュール群。

use crate::common::{
    env_non_empty, env_or, file_mtime_secs, find_executable, first_jsonl_object, home_dir,
    is_claude_sdk_cli, is_executable, is_safe_path_component, repo_root, run_cmd_timeout,
    sha256_hex, utc_now_secs,
};
use crate::hook_log::hook_log_event;
use crate::json::{parse_json_lenient, JsonValue};
use crate::matcher::HookEvent;
use crate::module::{
    FailurePolicy, HookInput, HookModule, HostTargets, ModuleError, ModuleKind, ModuleOutput,
    ModuleSpec,
};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

// ---------------------------------------------------------------------------
// 1. sed-shim-path
// ---------------------------------------------------------------------------

pub struct SedShimPath;

impl HookModule for SedShimPath {
    fn spec(&self) -> ModuleSpec {
        ModuleSpec {
            name: "sed-shim-path",
            event: HookEvent::SessionStart,
            matcher: "*",
            kind: ModuleKind::Notice,
            failure_policy: FailurePolicy::FailOpen,
            timeout: Duration::from_secs(2),
        }
    }

    fn targets(&self) -> HostTargets {
        HostTargets::ClaudeOnly
    }

    fn run(&self, _input: &HookInput) -> Result<ModuleOutput, ModuleError> {
        let Some(env_file) = env_non_empty("CLAUDE_ENV_FILE") else {
            return Ok(ModuleOutput::Silent);
        };
        let Some(root) = repo_root() else {
            return Ok(ModuleOutput::Silent);
        };
        let Ok(shim_dir) = fs::canonicalize(root.join("scripts/shims")) else {
            return Ok(ModuleOutput::Silent);
        };
        if !is_executable(&shim_dir.join("sed")) {
            return Ok(ModuleOutput::Silent);
        }
        let line = format!("export PATH=\"{}:$PATH\"", shim_dir.display());
        if let Ok(existing) = fs::read_to_string(&env_file) {
            if existing.lines().any(|l| l == line) {
                return Ok(ModuleOutput::Silent);
            }
        }
        if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&env_file) {
            let _ = writeln!(f, "{line}");
        }
        Ok(ModuleOutput::Silent)
    }
}

// ---------------------------------------------------------------------------
// 2. telemetry-stack-autostart
// ---------------------------------------------------------------------------

pub struct TelemetryStackAutostart;

impl HookModule for TelemetryStackAutostart {
    fn spec(&self) -> ModuleSpec {
        ModuleSpec {
            name: "telemetry-stack-autostart",
            event: HookEvent::SessionStart,
            matcher: "*",
            kind: ModuleKind::Notice,
            failure_policy: FailurePolicy::FailOpen,
            timeout: Duration::from_secs(7),
        }
    }

    fn targets(&self) -> HostTargets {
        HostTargets::ClaudeOnly
    }

    fn run(&self, input: &HookInput) -> Result<ModuleOutput, ModuleError> {
        let Some(session_id) = input.session_id.as_deref().filter(|s| !s.is_empty()) else {
            return Ok(ModuleOutput::Silent);
        };
        if input
            .raw
            .get_str("agent_id")
            .is_some_and(|s| !s.is_empty())
        {
            return Ok(ModuleOutput::Silent);
        }

        let compose_dir = PathBuf::from(env_or(
            "TELEMETRY_STACK_AUTOSTART_DIR",
            &home_dir()
                .join("dotfiles/hack/claude-telemetry")
                .display()
                .to_string(),
        ));
        if !compose_dir.is_dir() {
            return Ok(ModuleOutput::Silent);
        }

        let docker_bin = env_or("TELEMETRY_STACK_AUTOSTART_DOCKER", "docker");
        if find_executable(&docker_bin).is_none() {
            return Ok(ModuleOutput::Silent);
        }

        let default_state = repo_root()
            .unwrap_or_else(|| home_dir().join(".agents"))
            .join("state/telemetry-stack-autostart");
        let state_dir = env_non_empty("TELEMETRY_STACK_AUTOSTART_STATE_DIR")
            .map(PathBuf::from)
            .unwrap_or(default_state);
        let throttle_sec: i64 = env_or("TELEMETRY_STACK_AUTOSTART_THROTTLE", "3600")
            .parse()
            .unwrap_or(3600);
        let timeout_sec: u64 = env_or("TELEMETRY_STACK_AUTOSTART_TIMEOUT", "5")
            .parse()
            .unwrap_or(5);
        let mimir_url = env_or(
            "TELEMETRY_STACK_AUTOSTART_MIMIR_URL",
            "http://localhost:9009/metrics",
        );
        let mimir_stale_sec: i64 = env_or("TELEMETRY_STACK_AUTOSTART_MIMIR_STALE", "2700")
            .parse()
            .unwrap_or(2700);
        let curl_bin = env_or("TELEMETRY_STACK_AUTOSTART_CURL", "curl");
        let curl_timeout: u64 = env_or("TELEMETRY_STACK_AUTOSTART_CURL_TIMEOUT", "3")
            .parse()
            .unwrap_or(3);

        let throttle_marker = state_dir.join("last-check");
        if throttle_marker.is_file() {
            if let Some(last) = file_mtime_secs(&throttle_marker) {
                let now = utc_now_secs();
                if now - (last as i64) < throttle_sec {
                    return Ok(ModuleOutput::Silent);
                }
            }
        }

        let compose_str = compose_dir.to_string_lossy().into_owned();
        let docker_timeout = Duration::from_secs(timeout_sec.max(1));
        let Ok(cfg_out) = run_cmd_timeout(
            &docker_bin,
            &[
                "compose",
                "--project-directory",
                &compose_str,
                "config",
                "--services",
            ],
            None,
            docker_timeout,
        ) else {
            hook_log_event(
                "telemetry-stack-autostart",
                "SessionStart",
                "skip",
                "services=0",
                session_id,
            );
            return Ok(ModuleOutput::Silent);
        };
        let services: Vec<String> = String::from_utf8_lossy(&cfg_out.stdout)
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(ToOwned::to_owned)
            .collect();
        let expected = services.len();
        if expected == 0 {
            hook_log_event(
                "telemetry-stack-autostart",
                "SessionStart",
                "skip",
                "services=0",
                session_id,
            );
            return Ok(ModuleOutput::Silent);
        }

        let ps_res = run_cmd_timeout(
            &docker_bin,
            &[
                "compose",
                "--project-directory",
                &compose_str,
                "ps",
                "--status",
                "running",
                "-q",
            ],
            None,
            docker_timeout,
        );
        let Ok(ps_out) = ps_res else {
            hook_log_event(
                "telemetry-stack-autostart",
                "SessionStart",
                "skip",
                "daemon_unreachable",
                session_id,
            );
            return Ok(ModuleOutput::Silent);
        };
        if ps_out.status_code != Some(0) {
            hook_log_event(
                "telemetry-stack-autostart",
                "SessionStart",
                "skip",
                "daemon_unreachable",
                session_id,
            );
            return Ok(ModuleOutput::Silent);
        }

        let running = String::from_utf8_lossy(&ps_out.stdout)
            .lines()
            .filter(|l| !l.trim().is_empty())
            .count();

        if fs::create_dir_all(&state_dir).is_ok() {
            let _ = File::create(&throttle_marker);
        }

        if running >= expected {
            let stale_age = if !mimir_url.is_empty() && find_executable(&curl_bin).is_some() {
                mimir_stale_age(
                    &curl_bin,
                    &mimir_url,
                    Duration::from_secs(curl_timeout.max(1)),
                    mimir_stale_sec,
                )
            } else {
                None
            };
            let Some(age) = stale_age else {
                hook_log_event(
                    "telemetry-stack-autostart",
                    "SessionStart",
                    "skip",
                    &format!("running={running}/{expected}"),
                    session_id,
                );
                return Ok(ModuleOutput::Silent);
            };
            if !services.iter().any(|s| s == "mimir") {
                hook_log_event(
                    "telemetry-stack-autostart",
                    "SessionStart",
                    "skip",
                    "mimir_not_in_stack",
                    session_id,
                );
                return Ok(ModuleOutput::Silent);
            }
            spawn_detached_log(
                &docker_bin,
                &[
                    "compose",
                    "--project-directory",
                    &compose_str,
                    "restart",
                    "mimir",
                ],
                &state_dir.join("restart.log"),
            );
            hook_log_event(
                "telemetry-stack-autostart",
                "SessionStart",
                "restart",
                &format!("mimir_stale={age}s"),
                session_id,
            );
            let stale_body = format!(
                "Grafana LGTM スタックの mimir は応答しているが、bucket index の更新が\n\
{age} 秒止まっていたため mimir だけをバックグラウンドで再起動した。\n\
この状態の間、24 時間窓の PromQL は staleness 超過で 500 を返す (logs 側は影響を受けない)。\n\
回復は http://localhost:9009/ready が 200 を返すことで確認できる。"
            );
            return Ok(ModuleOutput::Context {
                additional_context: Some(stale_body),
                system_message: None,
            });
        }

        spawn_detached_log(
            &docker_bin,
            &["compose", "--project-directory", &compose_str, "up", "-d"],
            &state_dir.join("up.log"),
        );
        hook_log_event(
            "telemetry-stack-autostart",
            "SessionStart",
            "start",
            &format!("running={running}/{expected}"),
            session_id,
        );
        let body = format!(
            "Claude Code のテレメトリ収集スタック (Grafana LGTM) が停止していたため、\n\
バックグラウンドで起動を開始した ({running}/{expected} コンテナが稼働中だった)。\n\
ダッシュボードは数十秒後に http://localhost:3000 で開ける。\n\
起動に失敗していないかは dotfiles の hack/claude-telemetry で docker compose ps を見る。"
        );
        Ok(ModuleOutput::Context {
            additional_context: Some(body),
            system_message: None,
        })
    }
}

fn mimir_stale_age(curl_bin: &str, url: &str, timeout: Duration, limit: i64) -> Option<i64> {
    let max_t = timeout.as_secs().max(1).to_string();
    let out = run_cmd_timeout(
        curl_bin,
        &["-s", "--max-time", &max_t, url],
        None,
        timeout + Duration::from_secs(1),
    )
    .ok()?;
    if out.stdout.is_empty() {
        return None;
    }
    let now = utc_now_secs() as f64;
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        let mut fields = line.split_whitespace();
        let Some(metric) = fields.next() else {
            continue;
        };
        if metric.starts_with("cortex_bucket_index_last_successful_update_timestamp_seconds") {
            let val: f64 = fields.next()?.parse().ok()?;
            let age = (now - val) as i64;
            if age > limit {
                return Some(age);
            }
            return None;
        }
    }
    None
}

fn spawn_detached_log(program: &str, args: &[&str], log_path: &Path) {
    let stdout = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(log_path)
        .map(Stdio::from)
        .unwrap_or_else(|_| Stdio::null());
    let stderr = OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_path)
        .map(Stdio::from)
        .unwrap_or_else(|_| Stdio::null());
    let _ = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(stdout)
        .stderr(stderr)
        .spawn();
}

// ---------------------------------------------------------------------------
// 3. pane-turn-watch-ensure
// ---------------------------------------------------------------------------

pub struct PaneTurnWatchEnsure;

impl HookModule for PaneTurnWatchEnsure {
    fn spec(&self) -> ModuleSpec {
        ModuleSpec {
            name: "pane-turn-watch-ensure",
            event: HookEvent::SessionStart,
            matcher: "*",
            kind: ModuleKind::Notice,
            failure_policy: FailurePolicy::FailOpen,
            timeout: Duration::from_secs(5),
        }
    }

    fn targets(&self) -> HostTargets {
        HostTargets::ClaudeOnly
    }

    fn run(&self, input: &HookInput) -> Result<ModuleOutput, ModuleError> {
        if env_or("PANE_TURN_WATCH_OFF", "0") == "1" {
            return Ok(ModuleOutput::Silent);
        }
        if env_non_empty("HERDR_ENV").as_deref() != Some("1") {
            return Ok(ModuleOutput::Silent);
        }
        let session_id = input.session_id.as_deref().unwrap_or("");
        if input
            .raw
            .get_str("agent_id")
            .is_some_and(|s| !s.is_empty())
        {
            return Ok(ModuleOutput::Silent);
        }

        let default_watch = repo_root()
            .unwrap_or_else(|| home_dir().join(".agents"))
            .join("skills/watch-pane-turns/scripts/watch-pane-turns.sh");
        let watch_bin = env_non_empty("PANE_TURN_WATCH_BIN")
            .map(PathBuf::from)
            .unwrap_or(default_watch);
        if !is_executable(&watch_bin) {
            hook_log_event(
                "pane-turn-watch-ensure",
                "SessionStart",
                "skip",
                "watch_bin_missing",
                session_id,
            );
            return Ok(ModuleOutput::Silent);
        }

        let state_dir = env_non_empty("PANE_TURN_WATCH_STATE_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| home_dir().join(".agents/state/watch-pane-turns"));
        if fs::create_dir_all(&state_dir).is_err() {
            return Ok(ModuleOutput::Silent);
        }

        let pidfile = state_dir.join("daemon.pid");
        let logfile = state_dir.join("daemon.log");
        let lockdir = state_dir.join("daemon.lock");
        let interval = env_or("PANE_TURN_WATCH_INTERVAL", "60");
        let stale_min: u64 = env_or("PANE_TURN_WATCH_LOCK_STALE_MIN", "2")
            .parse()
            .unwrap_or(2);

        if daemon_alive(&pidfile) {
            hook_log_event(
                "pane-turn-watch-ensure",
                "SessionStart",
                "skip",
                "daemon_alive",
                session_id,
            );
            return Ok(ModuleOutput::Silent);
        }

        if lockdir.is_dir() {
            if let Some(mtime) = file_mtime_secs(&lockdir) {
                let now = utc_now_secs().max(0) as u64;
                if now.saturating_sub(mtime) >= stale_min * 60 {
                    let _ = fs::remove_dir(&lockdir);
                }
            }
        }
        if fs::create_dir(&lockdir).is_err() {
            hook_log_event(
                "pane-turn-watch-ensure",
                "SessionStart",
                "skip",
                "lock_busy",
                session_id,
            );
            return Ok(ModuleOutput::Silent);
        }

        let result = (|| {
            if daemon_alive(&pidfile) {
                hook_log_event(
                    "pane-turn-watch-ensure",
                    "SessionStart",
                    "skip",
                    "daemon_alive_after_lock",
                    session_id,
                );
                return ModuleOutput::Silent;
            }
            let watch_str = watch_bin.to_string_lossy().into_owned();
            let pidfile_str = pidfile.to_string_lossy().into_owned();
            let stdout = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&logfile)
                .map(Stdio::from)
                .unwrap_or_else(|_| Stdio::null());
            let stderr = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&logfile)
                .map(Stdio::from)
                .unwrap_or_else(|_| Stdio::null());

            let mut cmd = if find_executable("setsid").is_some() {
                let mut c = Command::new("setsid");
                c.arg(&watch_str);
                c
            } else {
                Command::new(&watch_str)
            };
            cmd.args([
                "--all-sockets",
                "--auto-rotate",
                "--auto-rotate-hard",
                "--interval",
                &interval,
            ])
            .env("WATCH_PANE_TURNS_PIDFILE", &pidfile_str)
            .stdin(Stdio::null())
            .stdout(stdout)
            .stderr(stderr);

            let Ok(child) = cmd.spawn() else {
                return ModuleOutput::Silent;
            };
            let new_pid = child.id();
            let _ = fs::write(&pidfile, format!("{new_pid}\n"));
            hook_log_event(
                "pane-turn-watch-ensure",
                "SessionStart",
                "start",
                &format!("pid={new_pid}"),
                session_id,
            );
            let body = format!(
                "watch-pane-turns.sh の常駐 daemon (--auto-rotate --auto-rotate-hard) が\n\
見つからなかったためバックグラウンドで起動した (pid={new_pid}, interval={interval}s)。\n\
ログ: {}\n\
生きているかは kill -0 {new_pid} で確認できる。",
                logfile.display()
            );
            ModuleOutput::Context {
                additional_context: Some(body),
                system_message: None,
            }
        })();

        let _ = fs::remove_dir(&lockdir);
        Ok(result)
    }
}

fn daemon_alive(pidfile: &Path) -> bool {
    let Ok(raw) = fs::read_to_string(pidfile) else {
        return false;
    };
    let pid = raw.trim();
    if pid.is_empty() || !pid.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    Command::new("kill")
        .args(["-0", pid])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

// ---------------------------------------------------------------------------
// 4. cue-session-record (SessionStart & Stop)
// ---------------------------------------------------------------------------

pub struct CueSessionRecord {
    pub event: HookEvent,
}

impl HookModule for CueSessionRecord {
    fn spec(&self) -> ModuleSpec {
        ModuleSpec {
            name: "cue-session-record",
            event: self.event,
            matcher: "*",
            kind: ModuleKind::Notice,
            failure_policy: FailurePolicy::FailOpen,
            timeout: Duration::from_secs(7),
        }
    }

    fn targets(&self) -> HostTargets {
        HostTargets::Both
    }

    fn run(&self, input: &HookInput) -> Result<ModuleOutput, ModuleError> {
        let mut herdr_status: i32 = 0;
        if self.event == HookEvent::SessionStart && input.codex_session_start {
            let codex_home = env_non_empty("CODEX_HOME")
                .map(PathBuf::from)
                .unwrap_or_else(|| home_dir().join(".codex"));
            let herdr_hook = codex_home.join("herdr-agent-state.sh");
            if herdr_hook.is_file() {
                let fallback_bytes;
                let bytes: &[u8] = if !input.raw_bytes.is_empty() {
                    &input.raw_bytes
                } else {
                    fallback_bytes = input.raw.to_compact_string().into_bytes();
                    &fallback_bytes
                };
                let hook_str = herdr_hook.to_string_lossy().into_owned();
                match run_cmd_timeout("sh", &[&hook_str, "session"], Some(bytes), Duration::from_secs(5)) {
                    Ok(out) => {
                        let code = out.status_code.unwrap_or(1);
                        if code != 0 {
                            herdr_status = code;
                        }
                    }
                    Err(_) => {
                        herdr_status = 1;
                    }
                }
            }
        }

        run_cue_record(self.event, input);

        if herdr_status != 0 {
            Ok(ModuleOutput::ExitStatus { code: herdr_status })
        } else {
            Ok(ModuleOutput::Silent)
        }
    }
}

fn cue_worker_req_valid(req: &str) -> bool {
    is_safe_path_component(req, false)
}

fn cue_worker_req_from_run(run_id: &str) -> Option<String> {
    if run_id.is_empty() {
        return None;
    }
    let direct = format!("cue-{run_id}");
    if cue_worker_req_valid(&direct) {
        return Some(direct);
    }
    let hash = sha256_hex(run_id.as_bytes());
    let mut safe: String = run_id
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-') {
                b as char
            } else {
                '-'
            }
        })
        .take(120)
        .collect();
    if safe.is_empty() {
        safe = "-".to_string();
    }
    Some(format!("cue_{safe}-{hash}"))
}

fn run_cue_record(event: HookEvent, input: &HookInput) {
    let di_bin = env_or("DECISION_INBOX_BIN", "decision-inbox");
    if find_executable(&di_bin).is_none() {
        return;
    }
    if input
        .raw
        .get_str("agent_id")
        .is_some_and(|s| !s.is_empty())
    {
        return;
    }
    let Some(pane) = env_non_empty("HERDR_PANE_ID") else {
        return;
    };
    let socket = env_or(
        "HERDR_SOCKET_PATH",
        &home_dir()
            .join(".config/herdr/herdr.sock")
            .display()
            .to_string(),
    );

    let mut session_id = input.session_id.clone().unwrap_or_default();
    let transcript_path = input.raw.get_str("transcript_path").unwrap_or("");
    let tp = Path::new(transcript_path);

    let cli: &str;
    if !transcript_path.is_empty() && tp.is_file() {
        let header = first_jsonl_object(tp);
        if header.as_ref().and_then(|h| h.get_str("type")) == Some("session_meta") {
            let payload = header.as_ref().and_then(|h| h.get("payload"));
            let orig = payload.and_then(|p| p.get_str("originator"));
            if orig != Some("codex-tui") {
                return;
            }
            cli = "codex";
            if session_id.is_empty() {
                if let Some(pid) = payload.and_then(|p| p.get_str("id")) {
                    session_id = pid.to_string();
                }
            }
        } else {
            let first_type = header.as_ref().and_then(|h| h.get_str("type")).unwrap_or("");
            if input.raw.get("turn_id").is_some()
                || matches!(
                    first_type,
                    "event_msg"
                        | "response_item"
                        | "world_state"
                        | "turn_context"
                        | "token_usage_record"
                        | "compacted"
                )
            {
                return;
            }
            if is_claude_sdk_cli(tp) {
                return;
            }
            cli = "claude";
        }
    } else {
        if env_non_empty("CLAUDE_CODE_ENTRYPOINT").as_deref() == Some("sdk-cli") {
            return;
        }
        if env_non_empty("CODEX_THREAD_ID").is_some() || env_non_empty("CODEX_SANDBOX").is_some() {
            cli = "codex";
            if session_id.is_empty() {
                session_id = env_non_empty("CODEX_THREAD_ID").unwrap_or_default();
            }
        } else if input.raw.get("turn_id").is_some() {
            cli = "codex";
        } else if transcript_path.contains("/.codex/") || transcript_path.contains("/codex/") {
            cli = "codex";
        } else {
            cli = "claude";
            if session_id.is_empty() {
                session_id = env_non_empty("CLAUDE_CODE_SESSION_ID").unwrap_or_default();
            }
        }
    }

    if session_id.is_empty() {
        return;
    }

    let di_timeout = Duration::from_secs(3);
    let open_sessions = run_cmd_timeout(&di_bin, &["session", "list", "--open-only"], None, di_timeout)
        .ok()
        .filter(|o| o.status_code == Some(0))
        .and_then(|o| parse_json_lenient(&o.stdout).ok());

    if let Some(ref os) = open_sessions {
        if let Some(arr) = os.get_array("sessions") {
            if arr.iter().any(|s| {
                s.get_str("cli") == Some(cli) && s.get_str("native_session_id") == Some(&session_id)
            }) {
                return;
            }
        }
    }

    let mut run_id = String::new();
    let mut role = String::new();
    let mut req_id = String::new();
    let mut old_cli = String::new();
    let mut old_sid = String::new();

    // 1. runs 表
    if let Ok(out) = run_cmd_timeout(
        &di_bin,
        &["run", "show", "--pane", &pane, "--socket", &socket],
        None,
        di_timeout,
    ) {
        if out.status_code == Some(0) {
            if let Ok(v) = parse_json_lenient(&out.stdout) {
                if let Some(runs) = v.get_array("runs") {
                    let active: Vec<&JsonValue> = runs
                        .iter()
                        .filter(|r| matches!(r.get("closed_at"), None | Some(JsonValue::Null)))
                        .collect();
                    if active.len() == 1 {
                        run_id = active[0].get_str("run_id").unwrap_or("").to_string();
                        role = active[0].get_str("role").unwrap_or("").to_string();
                        if role == "orchestrator" {
                            role = "frontdesk".to_string();
                        }
                    }
                }
            }
        }
    }

    // 2. 既存 open session のスロット
    if let Some(ref os) = open_sessions {
        if let Some(arr) = os.get_array("sessions") {
            let matches: Vec<&JsonValue> = arr
                .iter()
                .filter(|s| {
                    s.get_str("pane") == Some(pane.as_str())
                        && s.get_str("socket") == Some(socket.as_str())
                        && (role.is_empty() || s.get_str("role") == Some(role.as_str()))
                })
                .collect();
            if matches.len() == 1 {
                let s = matches[0];
                if run_id.is_empty() {
                    run_id = s.get_str("run_id").unwrap_or("").to_string();
                }
                if role.is_empty() {
                    role = s.get_str("role").unwrap_or("").to_string();
                }
                if req_id.is_empty() {
                    req_id = s.get_str("req_id").unwrap_or("").to_string();
                }
                old_cli = s.get_str("cli").unwrap_or("").to_string();
                old_sid = s.get_str("native_session_id").unwrap_or("").to_string();
            }
        }
    }

    // 3. task list
    if run_id.is_empty() {
        if let Ok(out) = run_cmd_timeout(&di_bin, &["task", "list", "--json"], None, di_timeout) {
            if out.status_code == Some(0) {
                if let Ok(v) = parse_json_lenient(&out.stdout) {
                    if let Some(lanes) = v.get_array("lanes") {
                        let mut found: Vec<(&str, &str)> = Vec::new();
                        for lane in lanes {
                            if lane.get_str("id") == Some("done") {
                                continue;
                            }
                            if let Some(tasks) = lane.get_array("tasks") {
                                for task in tasks {
                                    if task.get_str("pane") == Some(pane.as_str()) {
                                        if let Some(r) =
                                            task.get_str("run").filter(|s| !s.is_empty())
                                        {
                                            found.push((r, task.get_str("id").unwrap_or("")));
                                        }
                                    }
                                }
                            }
                        }
                        if found.len() == 1 {
                            run_id = found[0].0.to_string();
                            req_id = found[0].1.to_string();
                            role = "worker".to_string();
                        }
                    }
                }
            }
        }
    }

    if run_id.is_empty() || role.is_empty() {
        return;
    }
    if role == "cue_worker" && req_id.is_empty() {
        req_id = cue_worker_req_from_run(&run_id).unwrap_or_default();
    }
    if !matches!(role.as_str(), "frontdesk" | "worker" | "cue_worker") {
        return;
    }

    let open_session = || {
        let mut args = vec![
            "session",
            "open",
            "--run-id",
            run_id.as_str(),
            "--role",
            role.as_str(),
            "--cli",
            cli,
            "--session-id",
            session_id.as_str(),
            "--pane",
            pane.as_str(),
            "--socket",
            socket.as_str(),
        ];
        if !req_id.is_empty() {
            args.push("--req");
            args.push(req_id.as_str());
        }
        let _ = run_cmd_timeout(&di_bin, &args, None, di_timeout);
    };

    if event == HookEvent::SessionStart {
        if !old_sid.is_empty() && old_sid != session_id && !old_cli.is_empty() {
            let _ = run_cmd_timeout(
                &di_bin,
                &[
                    "session",
                    "close",
                    "--cli",
                    old_cli.as_str(),
                    "--session-id",
                    old_sid.as_str(),
                    "--reason",
                    "replaced",
                ],
                None,
                di_timeout,
            );
        }
        open_session();
    } else if event == HookEvent::Stop && old_sid.is_empty() {
        open_session();
    }
}
