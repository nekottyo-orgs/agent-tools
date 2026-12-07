//! hook-log.sh の hook_log_event の移植 (ADR-017)。
//! ログの失敗はすべて握り潰し、判定には影響させない。

use serde::Serialize;
use std::collections::BTreeMap;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::messages::{EVENT, HOOK_NAME};

#[derive(Clone)]
pub struct LogConfig {
    pub file: PathBuf,
    pub max_bytes: u64,
    pub keep_lines: u64,
    pub stats_file: PathBuf,
}

impl LogConfig {
    pub fn from_env() -> Self {
        let home = env::var("HOME").unwrap_or_default();
        let file = env::var("HOOK_LOG_FILE")
            .ok()
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| format!("{home}/.agents/state/hook-events.jsonl"));
        let stats_file = env::var("HOOK_STATS_DAILY_FILE")
            .ok()
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| format!("{home}/.agents/state/hook-stats-daily.jsonl"));
        let max_bytes = env::var("HOOK_LOG_MAX_BYTES")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(10_485_760);
        let keep_lines = env::var("HOOK_LOG_KEEP_LINES")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(40_000);
        Self {
            file: PathBuf::from(file),
            max_bytes,
            keep_lines,
            stats_file: PathBuf::from(stats_file),
        }
    }
}

pub trait EventLog {
    fn log(&self, decision: &str, reason: &str, session: &str);
}

pub struct FileLog {
    pub config: LogConfig,
}

impl EventLog for FileLog {
    fn log(&self, decision: &str, reason: &str, session: &str) {
        let _ = write_event(&self.config, decision, reason, session);
    }
}

pub struct NullLog;

impl EventLog for NullLog {
    fn log(&self, _decision: &str, _reason: &str, _session: &str) {}
}

fn sanitize_reason(reason: &str) -> String {
    reason
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || "_.:/=+ -".contains(*c))
        .take(120)
        .collect()
}

fn sanitize_session(session: &str) -> String {
    session
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
        .take(8)
        .collect()
}

fn write_event(
    config: &LogConfig,
    decision: &str,
    reason: &str,
    session: &str,
) -> std::io::Result<()> {
    if let Some(parent) = config.file.parent() {
        let _ = fs::create_dir_all(parent);
    }
    rotate_if_needed(config);
    let line = format!(
        r#"{{"ts":"{}","hook":"{}","event":"{}","decision":"{}","reason":"{}","session":"{}"}}"#,
        utc_now(),
        HOOK_NAME,
        EVENT,
        decision,
        sanitize_reason(reason),
        sanitize_session(session)
    );
    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&config.file)?;
    f.write_all(format!("{line}\n").as_bytes())
}

fn rotate_if_needed(config: &LogConfig) {
    let _ = try_rotate(config);
}

fn try_rotate(config: &LogConfig) -> std::io::Result<()> {
    let metadata = match fs::metadata(&config.file) {
        Ok(m) => m,
        Err(_) => return Ok(()),
    };
    if metadata.len() <= config.max_bytes {
        return Ok(());
    }

    let lock = PathBuf::from(format!("{}.lock", config.file.display()));
    if let Ok(m) = fs::metadata(&lock) {
        if let Ok(modified) = m.modified() {
            if modified.elapsed().unwrap_or_default() > Duration::from_secs(60) {
                let _ = fs::remove_dir_all(&lock);
            }
        }
    }
    if fs::create_dir(&lock).is_err() {
        return Ok(());
    }

    let result = rotate_locked(config);
    let _ = fs::remove_dir(&lock);
    result
}

fn rotate_locked(config: &LogConfig) -> std::io::Result<()> {
    let bytes = fs::read(&config.file)?;
    let total = bytes.iter().filter(|&&b| b == b'\n').count() as u64;
    let discard = total.saturating_sub(config.keep_lines);
    if discard == 0 {
        return Ok(());
    }

    let mut seen = 0u64;
    let mut discard_end = bytes.len();
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b'\n' {
            seen += 1;
            if seen == discard {
                discard_end = idx + 1;
                break;
            }
        }
    }
    let head_text = String::from_utf8_lossy(&bytes[..discard_end]);
    let head_lines: Vec<&str> = head_text.lines().collect();
    distill(&head_lines, &config.stats_file);

    // distill 中に入った並行 O_APPEND を失わないよう、蒸留後に再読み取りして .tmp 経由で置換する。
    let latest = fs::read(&config.file)?;
    let mut seen_latest = 0u64;
    let mut tail_start = latest.len();
    for (idx, &b) in latest.iter().enumerate() {
        if b == b'\n' {
            seen_latest += 1;
            if seen_latest == discard {
                tail_start = idx + 1;
                break;
            }
        }
    }
    let tmp = PathBuf::from(format!("{}.tmp", config.file.display()));
    if let Err(e) = fs::write(&tmp, &latest[tail_start..]) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = fs::rename(&tmp, &config.file) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

#[derive(Serialize)]
struct StatLine {
    date: String,
    hook: String,
    event: String,
    decision: String,
    count: u64,
}

fn distill(lines: &[&str], stats_file: &Path) {
    let mut counts: BTreeMap<(String, String, String, String), u64> = BTreeMap::new();
    for line in lines {
        let parts: Vec<&str> = line.split('"').collect();
        if parts.len() < 16 {
            continue;
        }
        let date: String = parts[3].chars().take(10).collect();
        let key = (
            date,
            parts[7].to_string(),
            parts[11].to_string(),
            parts[15].to_string(),
        );
        *counts.entry(key).or_insert(0) += 1;
    }
    if counts.is_empty() {
        return;
    }
    if let Some(parent) = stats_file.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let mut buf = String::new();
    for ((date, hook, event, decision), count) in counts {
        if let Ok(s) = serde_json::to_string(&StatLine {
            date,
            hook,
            event,
            decision,
            count,
        }) {
            buf.push_str(&s);
            buf.push('\n');
        }
    }
    if let Ok(mut f) = OpenOptions::new()
        .create(true)
        .append(true)
        .open(stats_file)
    {
        let _ = f.write_all(buf.as_bytes());
    }
}

fn utc_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    format_epoch(secs)
}

fn format_epoch(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    let hh = rem / 3_600;
    let mm = (rem % 3_600) / 60;
    let ss = rem % 60;
    format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z")
}

// Howard Hinnant の civil_from_days。
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (y + i64::from(m <= 2), m as u32, d as u32)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn temp_dir(tag: &str) -> PathBuf {
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "prg-log-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn config(dir: &Path, max: u64, keep: u64) -> LogConfig {
        LogConfig {
            file: dir.join("hook-events.jsonl"),
            max_bytes: max,
            keep_lines: keep,
            stats_file: dir.join("hook-stats-daily.jsonl"),
        }
    }

    fn line(ts: &str, decision: &str) -> String {
        format!(
            r#"{{"ts":"{ts}","hook":"pr-review-request-gate","event":"PreToolUse","decision":"{decision}","reason":"x","session":"s"}}"#
        )
    }

    #[test]
    fn timestamp_format() {
        assert_eq!(format_epoch(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_epoch(1_700_000_000), "2023-11-14T22:13:20Z");
    }

    #[test]
    fn sanitizers() {
        assert_eq!(
            sanitize_reason("a b/c:d_e.f+g=h-iこんにちは"),
            "a b/c:d_e.f+g=h-i"
        );
        assert_eq!(sanitize_session("ses_ABC-123456789"), "sesABC-1");
        let long = "a".repeat(300);
        assert_eq!(sanitize_reason(&long).len(), 120);
    }

    #[test]
    fn appends_without_rotation() {
        let dir = temp_dir("append");
        let cfg = config(&dir, 1_000_000, 10);
        FileLog {
            config: cfg.clone(),
        }
        .log("allow", "ok", "session-1");
        let text = fs::read_to_string(&cfg.file).unwrap();
        assert_eq!(text.lines().count(), 1);
        assert!(text.contains(r#""hook":"pr-review-request-gate""#));
        assert!(text.contains(r#""event":"PreToolUse""#));
        assert!(text.contains(r#""decision":"allow""#));
        assert!(text.contains(r#""session":"session-""#));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rotation_keeps_tail_and_distills() {
        let dir = temp_dir("rotate");
        let cfg = config(&dir, 10, 2);
        let mut original = String::new();
        for i in 0..5 {
            original.push_str(&line(&format!("2026-12-0{}T00:00:00Z", i + 1), "deny"));
            original.push('\n');
        }
        fs::write(&cfg.file, original).unwrap();
        FileLog {
            config: cfg.clone(),
        }
        .log("allow", "ok", "s");
        let text = fs::read_to_string(&cfg.file).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 3);
        assert!(lines[0].contains("2026-12-04"));
        assert!(lines[1].contains("2026-12-05"));
        assert!(lines[2].contains(r#""decision":"allow""#));
        let stats = fs::read_to_string(&cfg.stats_file).unwrap();
        assert_eq!(stats.lines().count(), 3);
        assert!(stats.contains(r#""date":"2026-12-01""#));
        assert!(stats.contains(r#""count":1"#));
        assert!(!stats.contains("2026-12-04"));
        assert!(!stats.contains("2026-12-05"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn held_lock_skips_rotation() {
        let dir = temp_dir("lock");
        let cfg = config(&dir, 10, 1);
        let mut original = String::new();
        for _ in 0..3 {
            original.push_str(&line("2026-12-01T00:00:00Z", "deny"));
            original.push('\n');
        }
        fs::write(&cfg.file, &original).unwrap();
        fs::create_dir(format!("{}.lock", cfg.file.display())).unwrap();
        FileLog {
            config: cfg.clone(),
        }
        .log("allow", "ok", "s");
        let text = fs::read_to_string(&cfg.file).unwrap();
        assert_eq!(text.lines().count(), 4);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn log_failure_is_swallowed() {
        let cfg = LogConfig {
            file: PathBuf::from("/proc/definitely/not/writable/hook-events.jsonl"),
            max_bytes: 10,
            keep_lines: 1,
            stats_file: PathBuf::from("/proc/definitely/not/writable/stats.jsonl"),
        };
        FileLog { config: cfg }.log("deny", "x", "s");
    }

    #[cfg(unix)]
    #[test]
    fn rotation_noop_when_discard_is_zero() {
        use std::os::unix::fs::MetadataExt;

        let dir = temp_dir("noop-zero");
        let cfg = config(&dir, 10, 5);
        let mut original = String::new();
        for _ in 0..3 {
            original.push_str(&line("2026-12-01T00:00:00Z", "deny"));
            original.push('\n');
        }
        fs::write(&cfg.file, &original).unwrap();
        let ino_before = fs::metadata(&cfg.file).unwrap().ino();

        FileLog {
            config: cfg.clone(),
        }
        .log("allow", "ok", "s");

        let ino_after = fs::metadata(&cfg.file).unwrap().ino();
        assert_eq!(ino_before, ino_after);
        assert!(!cfg.stats_file.exists());
        assert!(!PathBuf::from(format!("{}.tmp", cfg.file.display())).exists());
        assert_eq!(fs::read_to_string(&cfg.file).unwrap().lines().count(), 4);
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn rotation_replaces_inode_atomically_via_tmp() {
        use std::os::unix::fs::MetadataExt;

        let dir = temp_dir("atomic-ino");
        let cfg = config(&dir, 10, 2);
        let mut original = String::new();
        for i in 0..5 {
            original.push_str(&line(&format!("2026-12-0{}T00:00:00Z", i + 1), "deny"));
            original.push('\n');
        }
        fs::write(&cfg.file, original).unwrap();
        let ino_before = fs::metadata(&cfg.file).unwrap().ino();

        FileLog {
            config: cfg.clone(),
        }
        .log("allow", "ok", "s");

        let ino_after = fs::metadata(&cfg.file).unwrap().ino();
        assert_ne!(ino_before, ino_after);
        assert!(!PathBuf::from(format!("{}.tmp", cfg.file.display())).exists());
        let _ = fs::remove_dir_all(&dir);
    }
}
