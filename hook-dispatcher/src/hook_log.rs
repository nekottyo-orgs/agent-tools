//! 構造化ログ基盤 (`hooks/_shared/hook-log.sh` の Rust 実装)。
//!
//! `state/hook-events.jsonl` への 1 行 append と、上限超過時の日次蒸留・切り詰めを行う。
//! すべてのエラーは握り潰し、呼び出し元 hook の判定を妨げない。

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::json::{parse_json_lenient, JsonValue};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

const DEFAULT_MAX_BYTES: u64 = 52_428_800;
const DEFAULT_KEEP_LINES: usize = 200_000;

fn home_dir() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/"))
}

fn log_file_path() -> PathBuf {
    match std::env::var_os("HOOK_LOG_FILE") {
        Some(v) if !v.is_empty() => PathBuf::from(v),
        _ => home_dir().join(".agents/state/hook-events.jsonl"),
    }
}

fn stats_daily_path() -> PathBuf {
    match std::env::var_os("HOOK_STATS_DAILY_FILE") {
        Some(v) if !v.is_empty() => PathBuf::from(v),
        _ => home_dir().join(".agents/state/hook-stats-daily.jsonl"),
    }
}

fn max_bytes() -> u64 {
    std::env::var("HOOK_LOG_MAX_BYTES")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(DEFAULT_MAX_BYTES)
}

fn keep_lines() -> usize {
    std::env::var("HOOK_LOG_KEEP_LINES")
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(DEFAULT_KEEP_LINES)
}

/// epoch 秒から UTC の (year, month, day, hour, min, sec) を計算する。
pub fn utc_ymdhms(secs: i64) -> (i64, u32, u32, u32, u32, u32) {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400) as u32;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    (year, m as u32, d as u32, hour, min, sec)
}

fn utc_iso_now() -> Option<String> {
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs() as i64;
    let (y, m, d, hh, mm, ss) = utc_ymdhms(secs);
    Some(format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z"))
}

fn sanitize_reason(raw: &str) -> String {
    raw.bytes()
        .filter(|b| {
            b.is_ascii_alphanumeric()
                || matches!(b, b'_' | b'.' | b':' | b'/' | b'=' | b'+' | b' ' | b'-')
        })
        .take(120)
        .map(|b| b as char)
        .collect()
}

fn sanitize_session(raw: &str) -> String {
    raw.bytes()
        .filter(|b| b.is_ascii_alphanumeric() || *b == b'-')
        .take(8)
        .map(|b| b as char)
        .collect()
}

fn sanitize_json_ident(raw: &str) -> String {
    raw.bytes()
        .filter(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':'))
        .map(|b| b as char)
        .collect()
}

fn extract_distill_fields(line: &str) -> Option<(String, String, String, String)> {
    if let Ok(v) = parse_json_lenient(line.as_bytes()) {
        let ts = v.get_str("ts")?;
        let date = ts.get(..10)?;
        let hook = v.get_str("hook")?;
        let event = v.get_str("event")?;
        let decision = v.get_str("decision")?;
        return Some((
            date.to_string(),
            hook.to_string(),
            event.to_string(),
            decision.to_string(),
        ));
    }
    let parts: Vec<&str> = line.split('"').collect();
    if parts.len() >= 17 {
        let ts = parts[3];
        let date = ts.get(..10)?;
        return Some((
            date.to_string(),
            parts[7].to_string(),
            parts[11].to_string(),
            parts[15].to_string(),
        ));
    }
    None
}

fn distill_lines(lines: &[String], daily_path: &Path) {
    if let Some(dir) = daily_path.parent() {
        if fs::create_dir_all(dir).is_err() {
            return;
        }
    }
    let mut counts: BTreeMap<(String, String, String, String), usize> = BTreeMap::new();
    for line in lines {
        if let Some(key) = extract_distill_fields(line) {
            *counts.entry(key).or_insert(0) += 1;
        }
    }
    if counts.is_empty() {
        return;
    }
    let mut buf = String::new();
    for ((date, hook, event, decision), cnt) in counts {
        let obj = JsonValue::Object(vec![
            ("date".to_string(), JsonValue::String(date)),
            ("hook".to_string(), JsonValue::String(hook)),
            ("event".to_string(), JsonValue::String(event)),
            ("decision".to_string(), JsonValue::String(decision)),
            ("count".to_string(), JsonValue::Number(cnt.to_string())),
        ]);
        buf.push_str(&obj.to_compact_string());
        buf.push('\n');
    }
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(daily_path) {
        let _ = f.write_all(buf.as_bytes());
    }
}

fn maybe_rotate(log_path: &Path, max_b: u64, keep: usize) {
    maybe_rotate_with_daily(log_path, max_b, keep, &stats_daily_path());
}

fn maybe_rotate_with_daily(log_path: &Path, max_b: u64, keep: usize, daily_path: &Path) {
    let Ok(meta) = fs::metadata(log_path) else {
        return;
    };
    if meta.len() <= max_b {
        return;
    }
    let lock_path = PathBuf::from(format!("{}.lock", log_path.display()));
    if let Ok(lmeta) = fs::metadata(&lock_path) {
        if let Ok(mtime) = lmeta.modified() {
            if SystemTime::now()
                .duration_since(mtime)
                .unwrap_or(Duration::ZERO)
                > Duration::from_secs(60)
            {
                let _ = fs::remove_dir(&lock_path);
            }
        }
    }
    if fs::create_dir(&lock_path).is_err() {
        return;
    }

    if let Ok(file) = File::open(log_path) {
        let lines: Vec<String> = BufReader::new(file)
            .lines()
            .map_while(Result::ok)
            .collect();
        if lines.len() > keep {
            let discard = lines.len() - keep;
            distill_lines(&lines[..discard], daily_path);
            let pid = std::process::id();
            let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let tmp_path = PathBuf::from(format!("{}.tmp.{pid}.{seq}", log_path.display()));
            if let Ok(mut tmp) = OpenOptions::new().write(true).create_new(true).open(&tmp_path) {
                let mut ok = true;
                for line in &lines[discard..] {
                    if tmp.write_all(line.as_bytes()).is_err() || tmp.write_all(b"\n").is_err() {
                        ok = false;
                        break;
                    }
                }
                if ok && tmp.flush().is_ok() {
                    if fs::rename(&tmp_path, log_path).is_err() {
                        let _ = fs::remove_file(&tmp_path);
                    }
                } else {
                    let _ = fs::remove_file(&tmp_path);
                }
            }
        }
    }

    let _ = fs::remove_dir(&lock_path);
}

/// hook 発火の構造化ログを `state/hook-events.jsonl` へ書き込む。失敗は無視する。
pub fn hook_log_event(hook: &str, event: &str, decision: &str, reason: &str, session_id: &str) {
    let log_path = log_file_path();
    if let Some(dir) = log_path.parent() {
        if fs::create_dir_all(dir).is_err() {
            return;
        }
    }
    maybe_rotate(&log_path, max_bytes(), keep_lines());
    let Some(ts) = utc_iso_now() else {
        return;
    };
    let h = sanitize_json_ident(hook);
    let e = sanitize_json_ident(event);
    let d = sanitize_json_ident(decision);
    let r = sanitize_reason(reason);
    let s = sanitize_session(session_id);
    let line = format!(
        "{{\"ts\":\"{ts}\",\"hook\":\"{h}\",\"event\":\"{e}\",\"decision\":\"{d}\",\"reason\":\"{r}\",\"session\":\"{s}\"}}\n"
    );
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&log_path) {
        let _ = f.write_all(line.as_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distill_lines_handles_utf8_boundaries_and_escapes_json() {
        let dir = std::env::temp_dir().join(format!(
            "hook_disp_log_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let daily = dir.join("hook-stats-daily.jsonl");

        let lines = vec![
            // byte 10 falls inside 'あ' (9..12): must not panic
            r#"{"ts":"123456789あ","hook":"h1","event":"Stop","decision":"allow"}"#.to_string(),
            // multi-byte string > 10 bytes where byte 10 falls inside 'え'
            r#"{"ts":"あいうえお","hook":"h2","event":"Stop","decision":"allow"}"#.to_string(),
            // valid normal row (legacy format compatibility)
            r#"{"ts":"2026-08-02T00:00:00Z","hook":"discarded-hook","event":"Seed","decision":"skip","reason":"r","session":"s"}"#.to_string(),
            // JSON with quotes and backslashes
            r#"{"ts":"2026-08-02T01:00:00Z","hook":"bad\"hook\\x","event":"Stop","decision":"block"}"#.to_string(),
            // malformed non-JSON line falling back to split('"') with raw backslash
            "{\"ts\":\"2026-08-03T00:00:00Z\",\"hook\":\"raw\\\",\"event\":\"Stop\",\"decision\":\"allow\",\"reason\":\"r\",\"session\":\"s\"}".to_string(),
        ];

        distill_lines(&lines, &daily);
        let out = fs::read_to_string(&daily).unwrap();
        let out_lines: Vec<&str> = out.lines().collect();
        assert_eq!(out_lines.len(), 3);
        assert_eq!(
            out_lines[0],
            r#"{"date":"2026-08-02","hook":"bad\"hook\\x","event":"Stop","decision":"block","count":1}"#
        );
        assert_eq!(
            out_lines[1],
            r#"{"date":"2026-08-02","hook":"discarded-hook","event":"Seed","decision":"skip","count":1}"#
        );
        assert_eq!(
            out_lines[2],
            r#"{"date":"2026-08-03","hook":"raw\\","event":"Stop","decision":"allow","count":1}"#
        );
        for l in out_lines {
            assert!(
                crate::json::parse_json(l.as_bytes()).is_ok(),
                "distilled line must be valid JSON: {l}"
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn maybe_rotate_does_not_touch_fixed_tmp_path() {
        let dir = std::env::temp_dir().join(format!(
            "hook_disp_rotate_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let log_path = dir.join("hook-events.jsonl");
        let daily_path = dir.join("hook-stats-daily.jsonl");
        let sentinel_tmp = dir.join("hook-events.jsonl.tmp");
        fs::write(&sentinel_tmp, "keep-sentinel").unwrap();

        let mut initial = String::new();
        for i in 0..5 {
            initial.push_str(&format!(
                "{{\"ts\":\"2026-08-02T00:00:0{i}Z\",\"hook\":\"h\",\"event\":\"Stop\",\"decision\":\"allow\",\"reason\":\"r\",\"session\":\"s\"}}\n"
            ));
        }
        fs::write(&log_path, &initial).unwrap();

        maybe_rotate_with_daily(&log_path, 10, 2, &daily_path);

        assert_eq!(fs::read_to_string(&sentinel_tmp).unwrap(), "keep-sentinel");
        let remaining = fs::read_to_string(&log_path).unwrap();
        assert_eq!(remaining.lines().count(), 2);
        let daily = fs::read_to_string(&daily_path).unwrap();
        assert!(daily.contains("\"count\":3"));

        let _ = fs::remove_dir_all(&dir);
    }
}
