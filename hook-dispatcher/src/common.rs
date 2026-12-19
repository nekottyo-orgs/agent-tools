//! SessionStart / Stop モジュール間で共有するユーティリティ。

use crate::hook_log::hook_log_event;
use crate::json::{parse_json_lenient, JsonValue};
use crate::module::HookInput;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub fn home_dir() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/"))
}

pub fn env_non_empty(key: &str) -> Option<String> {
    std::env::var(key).ok().filter(|v| !v.is_empty())
}

pub fn env_or(key: &str, default: &str) -> String {
    env_non_empty(key).unwrap_or_else(|| default.to_string())
}

/// 実行バイナリの位置 (hooks/hook-dispatcher/target/release/hook-dispatcher) 等から
/// リポジトリルートを解決する。
pub fn repo_root() -> Option<PathBuf> {
    if let Some(v) = env_non_empty("HOOK_DISPATCHER_REPO_ROOT") {
        let p = PathBuf::from(v);
        return fs::canonicalize(&p).ok().or(Some(p));
    }
    if let Ok(exe) = std::env::current_exe() {
        let canon = fs::canonicalize(&exe).unwrap_or(exe);
        for anc in canon.ancestors().skip(1) {
            if anc.join("hooks").is_dir() && anc.join("scripts").is_dir() {
                return Some(anc.to_path_buf());
            }
        }
    }
    let fallback = home_dir().join(".agents");
    if fallback.join("hooks").is_dir() {
        return fs::canonicalize(&fallback).ok().or(Some(fallback));
    }
    None
}

pub fn is_executable(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    meta.is_file() && (meta.permissions().mode() & 0o111 != 0)
}

/// PATH 上または明示パスでコマンドが実行可能か確認する。
pub fn find_executable(cmd: &str) -> Option<PathBuf> {
    let p = Path::new(cmd);
    if cmd.contains('/') {
        return is_executable(p).then(|| p.to_path_buf());
    }
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let cand = dir.join(cmd);
        if is_executable(&cand) {
            return Some(cand);
        }
    }
    None
}

pub fn file_mtime_secs(path: &Path) -> Option<u64> {
    let meta = fs::metadata(path).ok()?;
    let mod_t = meta.modified().ok()?;
    mod_t
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs())
}

pub fn utc_now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// `YYYY-MM-DDTHH:MM:SS(.ffffff)?Z` を epoch マイクロ秒へ変換する。不正時は None。
pub fn iso8601_to_epoch_us(ts: &str) -> Option<i64> {
    let body = ts.strip_suffix('Z')?;
    let (base, frac) = match body.split_once('.') {
        Some((b, f)) => (b, f),
        None => (body, ""),
    };
    if base.len() != 19 || !base.is_ascii() {
        return None;
    }
    let b = base.as_bytes();
    if b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' || b[16] != b':' {
        return None;
    }
    let year: i64 = base[0..4].parse().ok()?;
    let month: i64 = base[5..7].parse().ok()?;
    let day: i64 = base[8..10].parse().ok()?;
    let hour: i64 = base[11..13].parse().ok()?;
    let min: i64 = base[14..16].parse().ok()?;
    let sec: i64 = base[17..19].parse().ok()?;
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&min)
        || !(0..=60).contains(&sec)
    {
        return None;
    }
    let days = days_from_civil(year, month, day);
    let secs = days * 86_400 + hour * 3_600 + min * 60 + sec;
    if !frac.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let mut us_str = String::with_capacity(6);
    for ch in frac.chars().take(6) {
        us_str.push(ch);
    }
    while us_str.len() < 6 {
        us_str.push('0');
    }
    let us: i64 = us_str.parse().ok()?;
    Some(secs * 1_000_000 + us)
}

pub fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// JSONL ファイルの各行を lenient JSON パースしてオブジェクトを返す。
pub fn parse_jsonl_objects(path: &Path) -> Vec<JsonValue> {
    let Ok(file) = File::open(path) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let reader = BufReader::new(file);
    for line in reader.lines().map_while(Result::ok) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(v) = parse_json_lenient(trimmed.as_bytes()) {
            if v.as_object().is_some() {
                out.push(v);
            }
        }
    }
    out
}

pub fn first_jsonl_object(path: &Path) -> Option<JsonValue> {
    let file = File::open(path).ok()?;
    let mut line = String::new();
    BufReader::new(file).read_line(&mut line).ok()?;
    let v = parse_json_lenient(line.trim().as_bytes()).ok()?;
    if v.as_object().is_some() {
        Some(v)
    } else {
        None
    }
}

/// Claude `sdk-cli` (claude -p 等) の子プロセスか判定する。
pub fn is_claude_sdk_cli(transcript_path: &Path) -> bool {
    let Ok(file) = File::open(transcript_path) else {
        return false;
    };
    for line in BufReader::new(file).lines().take(20).map_while(Result::ok) {
        if let Ok(v) = parse_json_lenient(line.trim().as_bytes()) {
            if let Some(ep) = v.get_str("entrypoint") {
                if !ep.is_empty() {
                    return ep == "sdk-cli";
                }
            }
        }
    }
    false
}

/// Claude 専用モジュールが Codex 入力を受けて誤爆しないためのランタイム判定。
pub fn is_codex_runtime(input: &HookInput) -> bool {
    if env_non_empty("CODEX_THREAD_ID").is_some() || env_non_empty("CODEX_SANDBOX").is_some() {
        return true;
    }
    if input.raw.get("turn_id").is_some() {
        return true;
    }
    if let Some(tp) = input.raw.get_str("transcript_path").filter(|s| !s.is_empty()) {
        if let Some(hdr) = first_jsonl_object(Path::new(tp)) {
            if matches!(
                hdr.get_str("type"),
                Some(
                    "session_meta"
                        | "event_msg"
                        | "response_item"
                        | "world_state"
                        | "turn_context"
                        | "token_usage_record"
                        | "compacted"
                )
            ) {
                return true;
            }
        }
    }
    false
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CodexTurnCheck {
    /// 0: 照合できた対話 Codex の turn
    Codex(String),
    /// 1: Claude
    Claude,
    /// 2: 対象外
    Ignore,
    /// 3: Codex を示す入力はあるが照合不能
    Unverified,
}

/// `hooks/_shared/codex-stop.sh` の `codex_stop_turn` と同等の判定。
pub fn codex_stop_turn(input: &HookInput, transcript_path: &Path) -> CodexTurnCheck {
    let header = first_jsonl_object(transcript_path);
    let is_session_meta = header
        .as_ref()
        .and_then(|h| h.get_str("type"))
        == Some("session_meta");

    if !is_session_meta {
        let first_type = header.as_ref().and_then(|h| h.get_str("type")).unwrap_or("");
        let has_codex_marker = input.raw.get("turn_id").is_some()
            || matches!(
                first_type,
                "event_msg"
                    | "response_item"
                    | "world_state"
                    | "turn_context"
                    | "token_usage_record"
                    | "compacted"
            );
        if has_codex_marker {
            return CodexTurnCheck::Unverified;
        }
        if header.is_some() {
            return CodexTurnCheck::Claude;
        }
        return CodexTurnCheck::Ignore;
    }

    let Some(hdr) = header else {
        return CodexTurnCheck::Ignore;
    };
    let Some(payload) = hdr.get("payload").filter(|p| p.as_object().is_some()) else {
        return CodexTurnCheck::Unverified;
    };
    let Some(pid) = payload.get_str("id").filter(|s| !s.is_empty()) else {
        return CodexTurnCheck::Unverified;
    };
    let Some(orig) = payload.get_str("originator").filter(|s| !s.is_empty()) else {
        return CodexTurnCheck::Unverified;
    };
    if input.session_id.as_deref() != Some(pid) || orig != "codex-tui" {
        return CodexTurnCheck::Ignore;
    }
    if input.hook_event_name.as_deref() != Some("Stop") {
        return CodexTurnCheck::Unverified;
    }
    if input.raw.get_bool("stop_hook_active").is_none() {
        return CodexTurnCheck::Unverified;
    }
    match input.raw.get_str("turn_id").filter(|s| !s.is_empty()) {
        Some(t) => CodexTurnCheck::Codex(t.to_string()),
        None => CodexTurnCheck::Unverified,
    }
}

/// `hooks/_shared/codex-stop.jq` の `codex_watch_blocks($turn; $tag)` と同等の判定。
///
/// `HookInput::transcript_records` は使わない。あちらは読めない行を落とすが、ここでは
/// 該当 turn を数え始めた後の壊れた行を `None` (判定不能) にする必要がある。
pub fn codex_watch_blocks(transcript_path: &Path, turn: &str, tag: &str) -> Option<usize> {
    let file = File::open(transcript_path).ok()?;
    let mut count: Option<usize> = None;
    let prefix = format!("{tag} ");

    for line_res in BufReader::new(file).lines() {
        let Ok(line) = line_res else {
            return None;
        };
        let entry = parse_json_lenient(line.as_bytes()).ok();
        let Some(obj) = entry.as_ref().filter(|v| v.as_object().is_some()) else {
            if count.is_none() {
                continue;
            } else {
                return None;
            }
        };
        if obj.get_str("type") != Some("event_msg") {
            continue;
        }
        let Some(payload) = obj.get("payload") else {
            continue;
        };
        if payload.get_str("turn_id") != Some(turn) {
            continue;
        }
        match payload.get_str("type") {
            Some("task_started") => count = Some(0),
            Some("item_completed") => {
                if count.is_none() {
                    continue;
                }
                let Some(item) = payload.get("item") else {
                    continue;
                };
                if item.get_str("type") != Some("HookPrompt") {
                    continue;
                }
                let Some(fragments) = item.get_array("fragments") else {
                    return None;
                };
                let mut added = 0usize;
                for frag in fragments {
                    let is_stop = frag
                        .get_str("hookRunId")
                        .is_some_and(|s| s.starts_with("stop:"));
                    if !is_stop {
                        continue;
                    }
                    let Some(text) = frag.get_str("text") else {
                        return None;
                    };
                    if text.starts_with(&prefix) {
                        added += 1;
                    }
                }
                if let Some(c) = count.as_mut() {
                    *c += added;
                }
            }
            _ => {}
        }
    }
    count
}

/// `hooks/_shared/background-subagent.sh` の `background_subagent_running` と同等の判定。
pub fn background_subagent_running(input: &HookInput) -> bool {
    let Some(tasks) = input.raw.get_array("background_tasks") else {
        return false;
    };
    if !tasks.is_empty() {
        let sample: String = tasks
            .iter()
            .map(|t| {
                let ty = t.get_str("type").unwrap_or("-");
                let st = t.get_str("status").unwrap_or("-");
                format!("{ty}:{st}")
            })
            .collect::<Vec<_>>()
            .join(",");
        hook_log_event("background-tasks-sample", "Stop", "observe", &sample, "");
    }
    tasks.iter().any(|t| {
        matches!(t.get_str("type"), Some("subagent" | "workflow"))
            && matches!(
                t.get_str("status"),
                Some("running" | "pending" | "in_progress")
            )
    })
}

pub fn message_text_of(val: &JsonValue) -> String {
    match val {
        JsonValue::String(s) => s.clone(),
        JsonValue::Array(arr) => arr
            .iter()
            .filter_map(|item| {
                if item.get_str("type") == Some("text") {
                    item.get_str("text").map(ToOwned::to_owned)
                } else {
                    None
                }
            })
            .collect::<Vec<_>>()
            .join("\n"),
        _ => String::new(),
    }
}

pub struct CmdOutput {
    pub status_code: Option<i32>,
    pub timed_out: bool,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

#[cfg(unix)]
fn validated_process_group_kill_target(
    child_id: u32,
    getpgid_fn: impl FnOnce(i32) -> i32,
) -> Option<i32> {
    let pid = i32::try_from(child_id).ok()?;
    // pid > 1 を必須ガードとし、kill(0) や kill(-1) による呼び出し元巻き込みを構造的に防ぐ。
    if pid <= 1 {
        return None;
    }
    // process_group(0) による分離が成立し、pgid == pid であることを確認できた場合のみ返す (fail-closed)。
    if getpgid_fn(pid) == pid {
        Some(pid)
    } else {
        None
    }
}

/// 子プロセスが自身の PID を PGID とする独立プロセスグループにいることを検証したうえで
/// グループ全体へ SIGKILL を送る。検証失敗時は fail-closed としてグループ signal を送らない。
/// 呼び出し元が `child.wait()` する前に呼ぶこと (未 reap の間は PID 再利用が起きない)。
#[cfg(unix)]
fn kill_child_process_group(child_id: u32) -> bool {
    extern "C" {
        fn getpgid(pid: i32) -> i32;
        fn kill(pid: i32, sig: i32) -> i32;
    }
    const SIGKILL: i32 = 9;
    let Some(pid) = validated_process_group_kill_target(child_id, |p| unsafe { getpgid(p) }) else {
        return false;
    };
    unsafe { kill(-pid, SIGKILL) == 0 }
}

/// タイムアウト付きで外部コマンドを実行し、stdout / stderr / exit code を返す。
pub fn run_cmd_timeout(
    program: &str,
    args: &[&str],
    stdin_bytes: Option<&[u8]>,
    timeout: Duration,
) -> Result<CmdOutput, std::io::Error> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // 子を自身の PID を PGID とする独立プロセスグループへ分離し、親セッションを絶対に巻き込まない。
        cmd.process_group(0);
    }
    if stdin_bytes.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    let mut child = cmd.spawn()?;
    // stdin の書き込みは専用スレッドで行う: 同期書き込みだと、子が読まない大きな
    // 入力で pipe バッファが満ちて write がブロックし、後段の timeout 計測・
    // kill が一切効かず子が残留する (security cross-check 指摘)。
    let stdin_handle = match (stdin_bytes, child.stdin.take()) {
        (Some(bytes), Some(mut stdin_pipe)) => {
            let bytes = bytes.to_vec();
            Some(std::thread::spawn(move || {
                let _ = stdin_pipe.write_all(&bytes);
            }))
        }
        _ => None,
    };
    let mut out_pipe = child.stdout.take();
    let mut err_pipe = child.stderr.take();
    let out_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut p) = out_pipe {
            let _ = p.read_to_end(&mut buf);
        }
        buf
    });
    let err_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut p) = err_pipe {
            let _ = p.read_to_end(&mut buf);
        }
        buf
    });

    let start = Instant::now();
    let mut timed_out = false;
    let status_code = loop {
        match child.try_wait()? {
            Some(status) => break status.code(),
            None => {
                if start.elapsed() >= timeout {
                    timed_out = true;
                    // 以前プロセスグループ kill が呼び出し元セッションを巻き込んだ事故
                    // (killtest) は process_group(0) によるグループ分離なしに送ったため。
                    // ここでは spawn 前に process_group(0) で子を独立グループへ分離し、
                    // pid > 1 かつ getpgid(pid) == pid を確認できた場合のみ kill(-pid, SIGKILL)
                    // を送る (検証失敗時は fail-closed でグループ signal を送らない)。
                    // ただし setsid / setpgid 等で別グループへ離脱した孫はグループ kill の対象外となり
                    // 終了されないため、pipe を保持し続けるケースは後段の join スキップで
                    // 呼び出し側の時間上限も引き続き守る。
                    #[cfg(unix)]
                    {
                        let _ = kill_child_process_group(child.id());
                    }
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    };

    // timeout 時に孫プロセスが pipe を保持していても .join() でマージンを突き抜けないよう
    // pipe スレッドの合流を待たずに即座に返る。
    if timed_out {
        return Ok(CmdOutput {
            status_code: None,
            timed_out: true,
            stdout: Vec::new(),
            stderr: Vec::new(),
        });
    }
    if let Some(h) = stdin_handle {
        let _ = h.join();
    }
    let stdout = out_handle.join().unwrap_or_default();
    let stderr = err_handle.join().unwrap_or_default();
    Ok(CmdOutput {
        status_code,
        timed_out,
        stdout,
        stderr,
    })
}

/// SHA-256 (hex 64 桁、小文字)。
pub fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (slot, val) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *slot = slot.wrapping_add(val);
        }
    }
    let mut out = String::with_capacity(64);
    for word in h {
        use std::fmt::Write;
        let _ = write!(out, "{word:08x}");
    }
    out
}

/// POSIX `cksum` と同じ CRC-32 + バイト長フォーマット (`"<crc> <len>"`)。
pub fn posix_cksum(data: &[u8]) -> String {
    let mut crc: u32 = 0;
    let feed = |crc: &mut u32, byte: u8| {
        *crc ^= u32::from(byte) << 24;
        for _ in 0..8 {
            if (*crc & 0x8000_0000) != 0 {
                *crc = (*crc << 1) ^ 0x04C1_1DB7;
            } else {
                *crc <<= 1;
            }
        }
    };
    for &b in data {
        feed(&mut crc, b);
    }
    let mut len = data.len() as u64;
    while len > 0 {
        feed(&mut crc, (len & 0xff) as u8);
        len >>= 8;
    }
    crc = !crc;
    format!("{crc} {}", data.len())
}

/// `cue-question-gate` / `watch-escalation-gate` 共有のフェンス除外。
/// 行頭空白 + ```` ``` ```` で開閉するブロックを除く。
pub fn body_lines(text: &str) -> Vec<&str> {
    let mut in_fence = false;
    let mut out = Vec::new();
    for line in text.split('\n') {
        let trimmed = line.trim_start();
        if trimmed.starts_with("```") {
            in_fence = !in_fence;
        } else if !in_fence {
            out.push(line);
        }
    }
    out
}

pub fn strip_single_backtick_spans(line: &str) -> String {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'`' {
            if let Some(rel_end) = line[i + 1..].find('`') {
                i = i + 1 + rel_end + 1;
                continue;
            }
        }
        let ch = line[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

pub fn question_matches(line: &str, mode: QuestionMode) -> bool {
    let stripped = strip_single_backtick_spans(line);
    let trimmed_end = stripped.trim_end();
    if trimmed_end.trim_start().starts_with('>') {
        return false;
    }
    match mode {
        QuestionMode::General => {
            if trimmed_end.ends_with('?') || trimmed_end.ends_with('？') {
                return true;
            }
            let base = trimmed_end.strip_suffix('。').unwrap_or(trimmed_end);
            base.ends_with("ますか")
                || base.ends_with("ですか")
                || base.ends_with("でしょうか")
                || base.ends_with("ませんか")
        }
        QuestionMode::Permission => {
            let base = if let Some(s) = trimmed_end.strip_suffix('?') {
                s
            } else if let Some(s) = trimmed_end.strip_suffix('？') {
                s
            } else if let Some(s) = trimmed_end.strip_suffix('。') {
                s
            } else {
                trimmed_end
            };
            let Some(stem) = base.strip_suffix("ですか") else {
                return false;
            };
            let Some(prefix) = stem
                .strip_suffix("よい")
                .or_else(|| stem.strip_suffix("良い"))
                .or_else(|| stem.strip_suffix("いい"))
            else {
                return false;
            };
            let prefix = prefix.strip_suffix('も').unwrap_or(prefix);
            prefix.ends_with('て') || prefix.ends_with('で')
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub enum QuestionMode {
    General,
    Permission,
}

/// パス結合に安全な識別子か検証する (`.` / `..` / 先頭 `.` / 連続 `..` を拒否する)。
pub fn is_safe_path_component(s: &str, allow_colon: bool) -> bool {
    !s.is_empty()
        && !s.starts_with('.')
        && !s.contains("..")
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(b, b'.' | b'_' | b'-')
                || (allow_colon && b == b':')
        })
}

/// POSIX ERE (`pgrep -f` 等) でリテラル一致させるため正規表現メタ文字をエスケープする。
pub fn escape_posix_ere(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if matches!(
            ch,
            '.' | '\\' | '+' | '*' | '?' | '(' | ')' | '[' | ']' | '{' | '}' | '^' | '$' | '|'
        ) {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    fn is_process_alive(pid: i32) -> bool {
        let stat_path = format!("/proc/{pid}/stat");
        if let Ok(stat) = std::fs::read_to_string(&stat_path) {
            // Format: "pid (comm) state ..." — comm may contain spaces or parens.
            if let Some(after) = stat.rsplit_once(')').map(|(_, rest)| rest) {
                if let Some(state) = after.split_whitespace().next() {
                    return state != "Z" && state != "X";
                }
            }
            return true;
        }
        if Path::new("/proc").is_dir() {
            return false;
        }
        Command::new("kill")
            .args(["-0", &pid.to_string()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }

    #[cfg(unix)]
    #[test]
    fn run_cmd_timeout_kills_grandchild_on_timeout() {
        struct TempDirGuard(PathBuf);
        impl Drop for TempDirGuard {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        struct KillOnDrop(i32);
        impl KillOnDrop {
            fn disarm(&mut self) {
                self.0 = 0;
            }
        }
        impl Drop for KillOnDrop {
            fn drop(&mut self) {
                if self.0 > 1 && is_process_alive(self.0) {
                    // /proc が利用可能な環境では対象が sleep のままか確認し、PID 再利用時の誤 kill を防ぐ。
                    // /proc が無い環境では disarm による解除のみでガードする。
                    let looks_like_sleep = !Path::new("/proc").is_dir()
                        || std::fs::read_to_string(format!("/proc/{}/comm", self.0))
                            .is_ok_and(|c| c.trim() == "sleep");
                    if looks_like_sleep {
                        extern "C" {
                            fn kill(pid: i32, sig: i32) -> i32;
                        }
                        unsafe {
                            let _ = kill(self.0, 9);
                        }
                    }
                }
            }
        }

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "hook_disp_pgid_test_{}_{}",
            std::process::id(),
            nanos
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let _dir_guard = TempDirGuard(dir.clone());
        let pid_file = dir.join("grandchild.pid");
        let pid_file_str = pid_file.to_str().unwrap();

        let start = std::time::Instant::now();
        let out = run_cmd_timeout(
            "bash",
            &[
                "-c",
                "sleep 30 & echo $! > \"$1\"; wait",
                "bash",
                pid_file_str,
            ],
            None,
            Duration::from_millis(500),
        )
        .unwrap();
        assert!(out.timed_out);

        let read_deadline = Instant::now() + Duration::from_millis(500);
        let grandchild_pid = loop {
            if let Ok(raw) = std::fs::read_to_string(&pid_file) {
                if let Ok(pid) = raw.trim().parse::<i32>() {
                    if pid > 1 {
                        break pid;
                    }
                }
            }
            assert!(
                Instant::now() < read_deadline,
                "grandchild pid file did not become ready: {}",
                pid_file.display()
            );
            std::thread::sleep(Duration::from_millis(10));
        };
        let mut cleanup = KillOnDrop(grandchild_pid);

        let wait_deadline = Instant::now() + Duration::from_secs(3);
        let mut dead = false;
        while Instant::now() < wait_deadline {
            if !is_process_alive(grandchild_pid) {
                dead = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        if dead {
            cleanup.disarm();
        }
        assert!(
            dead,
            "grandchild pid {grandchild_pid} survived timeout (elapsed {:?})",
            start.elapsed()
        );
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "test took too long: {:?}",
            start.elapsed()
        );
    }

    #[cfg(unix)]
    #[test]
    fn validated_process_group_kill_target_enforces_guards() {
        for bad in [0u32, 1, (i32::MAX as u32) + 1, u32::MAX] {
            let mut called = false;
            assert_eq!(
                validated_process_group_kill_target(bad, |_| {
                    called = true;
                    bad as i32
                }),
                None
            );
            assert!(!called, "getpgid must not be called for invalid pid {bad}");
        }
        // 0/1 はライブ helper へ渡さずゲート単体でのみ検証する。
        // オーバーフロー値は i32::try_from で syscall 前に構造的に拒否されるため composed helper でも確認する。
        for overflow in [(i32::MAX as u32) + 1, u32::MAX] {
            assert!(!kill_child_process_group(overflow));
        }
        assert_eq!(validated_process_group_kill_target(4242, |_| -1), None);
        assert_eq!(validated_process_group_kill_target(4242, |_| 4241), None);
        assert_eq!(
            validated_process_group_kill_target(4242, |_| 4242),
            Some(4242)
        );
    }

    #[cfg(unix)]
    #[test]
    fn kill_child_process_group_fails_closed_for_unisolated_child() {
        let mut child = Command::new("sleep")
            .arg("10")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let killed_group = kill_child_process_group(child.id());
        let still_running = child.try_wait().unwrap().is_none();
        let _ = child.kill();
        let _ = child.wait();
        assert!(!killed_group);
        assert!(still_running);
    }

    #[test]
    fn run_cmd_timeout_returns_promptly_when_grandchild_holds_pipe() {
        // 孫プロセスが setsid で別グループへ離脱するとグループ kill では終了できない。
        // その状態で stdout pipe を保持し続けても、timeout 時は pipe スレッドの合流を
        // 待たずに返ることをこのテストで守る (合流を待つと孫の終了まで約 10 秒かかる)。
        let start = std::time::Instant::now();
        let out = run_cmd_timeout(
            "bash",
            &["-c", "(setsid sleep 10 &) ; sleep 10"],
            Some(b"{}"),
            Duration::from_millis(300),
        )
        .unwrap();
        assert!(out.timed_out);
        assert!(
            start.elapsed() < Duration::from_secs(3),
            "pipe 合流スキップが効かず遅延した: {:?}",
            start.elapsed()
        );
    }

    use super::*;

    #[test]
    fn sha256_and_cksum_match_standard_vectors() {
        assert_eq!(
            sha256_hex(b"ops:night"),
            "ac4d5b0a1bdf0074f2cda5d90f9c3e9b4f4a45206af79168c658b5f1cdf02c35"
        );
        assert_eq!(posix_cksum(b""), "4294967295 0");
        assert_eq!(posix_cksum(b"abc\n"), "1112837078 4");
    }

    #[test]
    fn question_matchers_work_like_jq_defs() {
        assert!(question_matches("これでよいですか?", QuestionMode::General));
        assert!(question_matches("これでよいですか?", QuestionMode::Permission));
        assert!(question_matches("進めてもいいですか？", QuestionMode::Permission));
        assert!(!question_matches("> 引用ですか?", QuestionMode::General));
        assert!(!question_matches("コード `foo?` の説明", QuestionMode::General));
    }

    #[test]
    fn path_component_and_ere_escape_and_iso8601_guard_work() {
        assert!(!is_safe_path_component("", false));
        assert!(!is_safe_path_component(".", false));
        assert!(!is_safe_path_component("..", false));
        assert!(!is_safe_path_component(".hidden", false));
        assert!(!is_safe_path_component("a..b", false));
        assert!(!is_safe_path_component("a/b", false));
        assert!(!is_safe_path_component("a:b", false));
        assert!(is_safe_path_component("a:b", true));
        assert!(is_safe_path_component("rT.1_a-b", true));

        assert_eq!(
            escape_posix_ere(r"rT.1|foo+bar(1)[2]{3}^$?\*"),
            r"rT\.1\|foo\+bar\(1\)\[2\]\{3\}\^\$\?\\\*"
        );

        // 19-byte non-ASCII string with separator bytes at 4, 7, 10, 13, 16 must not panic
        assert_eq!(iso8601_to_epoch_us("1234-67-90T\u{00e9}:45:78Z"), None);
    }

    #[test]
    fn codex_watch_blocks_ignores_non_stop_fragments_without_text() {
        let dir = std::env::temp_dir().join(format!(
            "hook_disp_common_test_{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&dir);
        let tp = dir.join("rollout.jsonl");
        let content = concat!(
            "{\"type\":\"event_msg\",\"payload\":{\"turn_id\":\"t1\",\"type\":\"task_started\"}}\n",
            "{\"type\":\"event_msg\",\"payload\":{\"turn_id\":\"t1\",\"type\":\"item_completed\",\"item\":{\"type\":\"HookPrompt\",\"fragments\":[{\"hookRunId\":\"user-prompt:1\",\"text\":null},{\"hookRunId\":\"stop:1\",\"text\":\"[frontdesk watch gate] warn\"}]}}}\n"
        );
        std::fs::write(&tp, content).unwrap();
        assert_eq!(
            codex_watch_blocks(&tp, "t1", "[frontdesk watch gate]"),
            Some(1)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
