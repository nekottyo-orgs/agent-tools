// 目的: Bash の PreToolUse gate 群を 1 プロセスで受け、command に各 gate のきっかけ語が
//       あるものだけを並列に起動し、結果を 1 つにまとめて返す。
//
// 安全設計 (why):
//   - 律速は bash と jq の起動。gate を別々に登録すると 1 回 約 60ms 待つ。きっかけ語の無い
//     コマンド (実測 52%) は子を 1 本も起動せずに返す
//   - きっかけ語は manifest (hooks-registration.json) の dispatched から実行時に読む。gate を足したときに
//     ここを直し忘れる経路を作らないため。読む費用は起動費用に比べて小さい
//   - 照合は「生の command」「\ " ' を消した command (改行保持)」「行継続 (\ + CR? + LF) と \ " ' を消した command」の 3 つに掛け、
//     いずれかに当たれば起動する。gate ごとに quote や行継続の扱いが違うため、1 つだけだと上位集合にならない
//   - 迷ったら全員起動: 入力 JSON が壊れている、command が文字列でない、コマンド位置が静的に断定できない展開・行継続・グロブ・不透明コマンドを含む
//   - 親自身が子を起動できないとき (manifest が読めない・子が 0 本・一時領域を作れない・子を起動できない・panic) は
//     deny。素通りにすると fail-close の gate (secret の検査など) まで黙って止まる
//   - 子の結果の扱い: exit 2 は stderr を理由とする deny。timeout・signal 終了・0/2 以外の非 0・
//     exit 0 で壊れた・不正形式の JSON や未知の permissionDecision は、entry の fail_mode (既定 fail_close) に従い
//     fail_close なら deny、fail_open なら素通りにする。deny > ask、理由文は同文を 1 つにまとめる
//   - 子の stdin・stdout・stderr はファイルにする。孫 (jq、lint) がパイプを握ったまま残ると、
//     子を kill しても読み取りが返らないため
//   - バイナリが source より古いときは、stdin を読む前に bash-gates.sh (取り込み側が置く退避用の script) へ exec してビルドし直させる。
//     子を起動した後に非 0 で抜けると、登録の `||` が退避側を走らせて子が二重に動くので、
//     この経路以外で非 0 を返さない
//
// 環境変数 (テスト隔離用):
//   BASH_GATES_DIR       子 hook の置き場 (既定はこのバイナリから見た hooks/)
//   BASH_GATES_MANIFEST  manifest (hooks-registration.json) のパス
//   BASH_GATES_FRESH     設定されていれば source との新旧比較を飛ばす (bash-gates.sh がビルド直後に 1 を付ける)
//   HOOK_LOG_FILE        子の異常終了を記録する hook-events.jsonl のパス
//
// 終了コード: 0。判定は stdout の JSON で返す。stale で bash-gates.sh へ exec したときは、その終了コード。

use serde::Deserialize;
use serde_json::{json, Value};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

const PARENT: &str = "bash-gates.sh";
// timeout kill やスレッド起動失敗後に残存 waiter を回収する最大猶予。通常の SIGKILL は数 ms で完了する
const REAP_GRACE: Duration = Duration::from_millis(300);

// 構造化ログ (hook-dispatcher/src/hook_log.rs と同一スキーマ・同一サニタイズ規則)。
// 観測専用であり、すべての失敗を握り潰して判定経路へ影響させない。
// #1906 統合時は crate::hook_log::hook_log_event へそのまま置き換えられる。
mod hook_log {
    use std::fs::{self, OpenOptions};
    use std::io::Write;
    use std::path::{Path, PathBuf};
    use std::time::{SystemTime, UNIX_EPOCH};

    fn home_dir() -> PathBuf {
        std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/"))
    }

    pub(super) fn log_file_path() -> PathBuf {
        match std::env::var_os("HOOK_LOG_FILE") {
            Some(v) if !v.is_empty() => PathBuf::from(v),
            _ => home_dir().join(".agents/state/hook-events.jsonl"),
        }
    }

    pub(super) fn utc_ymdhms(secs: i64) -> (i64, u32, u32, u32, u32, u32) {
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

    pub(super) fn sanitize_reason(raw: &str) -> String {
        raw.bytes()
            .filter(|b| {
                b.is_ascii_alphanumeric()
                    || matches!(b, b'_' | b'.' | b':' | b'/' | b'=' | b'+' | b' ' | b'-')
            })
            .take(120)
            .map(|b| b as char)
            .collect()
    }

    pub(super) fn sanitize_session(raw: &str) -> String {
        raw.bytes()
            .filter(|b| b.is_ascii_alphanumeric() || *b == b'-')
            .take(8)
            .map(|b| b as char)
            .collect()
    }

    pub(super) fn sanitize_json_ident(raw: &str) -> String {
        raw.bytes()
            .filter(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':'))
            .map(|b| b as char)
            .collect()
    }

    pub(super) fn append_event_to(
        log_path: &Path,
        hook: &str,
        event: &str,
        decision: &str,
        reason: &str,
        session_id: &str,
    ) {
        if let Some(dir) = log_path.parent() {
            if !dir.as_os_str().is_empty() && fs::create_dir_all(dir).is_err() {
                return;
            }
        }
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
        if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(log_path) {
            let _ = f.write_all(line.as_bytes());
        }
    }

    pub(super) fn hook_log_event(
        hook: &str,
        event: &str,
        decision: &str,
        reason: &str,
        session_id: &str,
    ) {
        append_event_to(&log_file_path(), hook, event, decision, reason, session_id);
    }
}

#[derive(Deserialize)]
struct SessionInput {
    #[serde(default)]
    session_id: Option<Value>,
}

fn extract_session_id(stdin_path: &Path) -> String {
    let Ok(bytes) = fs::read(stdin_path) else {
        return String::new();
    };
    serde_json::from_slice::<SessionInput>(&bytes)
        .ok()
        .and_then(|v| v.session_id)
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_default()
}

#[derive(Deserialize)]
struct Manifest {
    #[serde(default)]
    dispatched: Vec<Entry>,
}

#[derive(Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
enum FailMode {
    #[default]
    FailClose,
    FailOpen,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    command: String,
    via: String,
    #[serde(default, deserialize_with = "notice_list")]
    events: Option<Vec<String>>,
    #[serde(default, deserialize_with = "notice_list")]
    targets: Option<Vec<String>>,
    #[serde(default = "default_timeout")]
    timeout: u64,
    #[serde(default)]
    words: Vec<String>,
    #[serde(default)]
    substrings: Vec<String>,
    #[serde(default)]
    fail_mode: FailMode,
    #[serde(default)]
    fail_mode_reason: Option<String>,
}

// 未指定と明示的な null を区別し、通知用のキーを gate に書いたら拒否する。
fn notice_list<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Vec<String>>, D::Error> {
    Vec::deserialize(d).map(Some)
}

fn default_timeout() -> u64 {
    10
}

#[derive(Deserialize)]
struct Input {
    tool_input: Option<ToolInput>,
}

#[derive(Deserialize)]
struct ToolInput {
    command: Option<Value>,
}

fn main() {
    let hooks = hooks_dir();
    if std::env::var_os("BASH_GATES_FRESH").is_none() && is_stale(&hooks) {
        // exec が失敗したら古いバイナリのまま続ける (止めるより古い判定で通す方が害が小さい)
        let _ = Command::new(hooks.join(PARENT)).exec();
    }
    let mut input = Vec::new();
    if std::io::stdin().read_to_end(&mut input).is_err() {
        // 読めなかった入力は判定できない。欠けたコマンドを素通ししないよう deny で返す (BG-7)
        let out = deny("bash-gates: stdin の読み取りに失敗したため gate の結果を合成できなかった".into());
        if let Some(out) = out {
            let _ = std::io::stdout().write_all(out.as_bytes());
        }
        return;
    }
    // 子を起動した後に panic で非 0 にすると退避側が子を二重に走らせるので、何があっても 0 で抜ける
    let out = std::panic::catch_unwind(|| run(&hooks, &input))
        .unwrap_or_else(|_| deny("bash-gates: 内部エラー (panic) で gate の結果を合成できなかった。stderr を確認すること".into()));
    if let Some(out) = out {
        let _ = std::io::stdout().write_all(out.as_bytes());
    }
}

fn hooks_dir() -> PathBuf {
    if let Some(d) = std::env::var_os("BASH_GATES_DIR") {
        return PathBuf::from(d);
    }
    // hooks/bash-gates/target/release/bash-gates から 4 つ上
    std::env::current_exe()
        .ok()
        .and_then(|p| p.ancestors().nth(4).map(Path::to_path_buf))
        .unwrap_or_else(|| PathBuf::from("."))
}

fn mtime(p: &Path) -> Option<SystemTime> {
    fs::metadata(p).and_then(|m| m.modified()).ok()
}

fn is_stale(hooks: &Path) -> bool {
    let Some(bin) = std::env::current_exe().ok().and_then(|p| mtime(&p)) else {
        return false;
    };
    let src = hooks.join("bash-gates");
    ["Cargo.toml", "Cargo.lock", "src/main.rs"]
        .iter()
        .any(|f| mtime(&src.join(f)).is_some_and(|t| t > bin))
}

fn manifest_path(hooks: &Path) -> PathBuf {
    std::env::var_os("BASH_GATES_MANIFEST")
        .map(PathBuf::from)
        .unwrap_or_else(|| hooks.join("../hooks-registration.json"))
}

fn is_wordish(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-')
}

// w がコマンド語として現れるか。前は行頭か語を作らない文字、後ろは行末か語を作らない文字
fn has_word(s: &[u8], w: &[u8]) -> bool {
    if w.is_empty() || s.len() < w.len() {
        return false;
    }
    (0..=s.len() - w.len()).any(|i| {
        &s[i..i + w.len()] == w
            && (i == 0 || !is_wordish(s[i - 1]))
            && (i + w.len() == s.len() || !is_wordish(s[i + w.len()]))
    })
}

fn triggered(e: &Entry, texts: &[&str]) -> bool {
    texts.iter().any(|t| {
        e.words.iter().any(|w| has_word(t.as_bytes(), w.as_bytes()))
            || e.substrings.iter().any(|s| t.contains(s.as_str()))
    })
}

/// `\` `"` `'` のみを除去する (改行は保持する)。
fn strip_quotes(raw: &str) -> String {
    raw.chars()
        .filter(|c| !matches!(c, '\\' | '"' | '\''))
        .collect()
}

/// 行継続 (`\` + CR? + LF) と `\` `"` `'` を除去した正規化文字列を返す (`\\` はエスケープされた `\` なので行継続にしない)。
fn strip_command(raw: &str) -> String {
    let b = raw.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i..] {
            [b'\\', b'\\', ..] => i += 2,
            [b'\\', b'\r', b'\n', ..] => i += 3,
            [b'\\', b'\n', ..] => i += 2,
            [b'\\', ..] | [b'"', ..] | [b'\'', ..] => i += 1,
            [c, ..] => {
                out.push(c);
                i += 1;
            }
            [] => break,
        }
    }
    // `raw` は有効な UTF-8 で ASCII バイトしか除いていないため常に有効な UTF-8 になる
    String::from_utf8(out).unwrap_or_default()
}

fn is_space_b(b: u8) -> bool {
    matches!(b, b' ' | b'\t')
}

fn is_sep_b(b: u8) -> bool {
    matches!(b, b'\n' | b';' | b'&' | b'|' | b'(' | b')' | b'<' | b'>')
}

fn is_ident_start_b(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

fn is_ident_char_b(b: u8) -> bool {
    is_ident_start_b(b) || b.is_ascii_digit()
}

fn is_valid_ident(bs: &[u8]) -> bool {
    // 末尾から確かめる。`=` のたびに呼ばれるので、先頭から走ると不正な語で全長を何度も読む
    matches!(bs.first(), Some(&c) if is_ident_start_b(c))
        && bs[1..].iter().rev().all(|&c| is_ident_char_b(c))
}

fn is_digits_only(bs: &[u8]) -> bool {
    !bs.is_empty() && bs.iter().all(u8::is_ascii_digit)
}

fn is_io_number(bs: &[u8]) -> bool {
    if !is_digits_only(bs) {
        return false;
    }
    let Some(first_nonzero) = bs.iter().position(|&b| b != b'0') else {
        return true;
    };
    let sig = &bs[first_nonzero..];
    sig.len() < 10 || (sig.len() == 10 && sig <= b"2147483647".as_slice())
}

fn is_io_var(bs: &[u8]) -> bool {
    bs.strip_prefix(b"{")
        .and_then(|s| s.strip_suffix(b"}"))
        .is_some_and(is_valid_ident)
}

// 語の途中の `=` ごとに呼ばれる。`[` を先頭から探すと、`]=` の繰り返しで全長を何度も読む (O(n^2)) ので、
// 末尾の数字列 → `[` → 識別子の順に末尾から辿り、前の `=` を越えない。結果は先頭の `[` で割る素直な実装と同じ (lhs_matches_reference_impl が確かめる)
fn is_valid_assign_lhs(bs: &[u8]) -> bool {
    let core = bs.strip_suffix(b"+").unwrap_or(bs);
    let ident = match core.strip_suffix(b"]") {
        Some(inner) => {
            let digits = inner.iter().rev().take_while(|b| b.is_ascii_digit()).count();
            match inner[..inner.len() - digits].split_last() {
                Some((b'[', ident)) if digits > 0 => ident,
                _ => return false,
            }
        }
        None => core,
    };
    is_valid_ident(ident)
}

fn is_dollar_var_char(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'_' | b'@' | b'*' | b'#' | b'?' | b'$' | b'!' | b'-' | b'{'
        )
}

fn basename_b(bs: &[u8]) -> &[u8] {
    bs.rsplit(|&b| b == b'/').next().unwrap_or(bs)
}

const CMD_KEYWORDS: &[&[u8]] = &[
    b"if", b"then", b"elif", b"else", b"while", b"until", b"do", b"!",
];

const OPAQUE_CMDS: &[&[u8]] = &[
    b"eval",
    b"exec",
    b"source",
    b"trap",
    b"alias",
    b"mapfile",
    b"readarray",
    b"coproc",
    b"let",
    b"sh",
    b"bash",
    b"dash",
    b"zsh",
    b"ksh",
    b"ash",
    b"rbash",
    b"busybox",
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum WrapperKind {
    None,
    Generic,
    Command,
    Builtin,
    Nohup,
    Setsid,
    Time,
    Env,
    Nice,
    Stdbuf,
    Sudo,
    Doas,
    TimeoutDur,
    Xargs,
}

fn wrapper_of(bs: &[u8]) -> WrapperKind {
    match bs {
        b"command" => WrapperKind::Command,
        b"builtin" => WrapperKind::Builtin,
        b"nohup" => WrapperKind::Nohup,
        b"setsid" => WrapperKind::Setsid,
        b"time" => WrapperKind::Time,
        b"env" => WrapperKind::Env,
        b"nice" => WrapperKind::Nice,
        b"stdbuf" => WrapperKind::Stdbuf,
        b"sudo" => WrapperKind::Sudo,
        b"doas" => WrapperKind::Doas,
        b"timeout" => WrapperKind::TimeoutDur,
        b"xargs" => WrapperKind::Xargs,
        _ => WrapperKind::None,
    }
}

/// ラッパー固有のフラグが引数を取るか (`Some(true)`)、取らないか (`Some(false)`)、未知のため fail-closed (`None`) かを返す。
fn check_wrapper_flag(w: WrapperKind, flag: &[u8]) -> Option<bool> {
    match w {
        WrapperKind::Command => (flag.len() > 1
            && flag[1..].iter().all(|&b| matches!(b, b'p' | b'v' | b'V')))
        .then_some(false),
        WrapperKind::Time => (flag == b"-p").then_some(false),
        WrapperKind::Builtin | WrapperKind::Nohup | WrapperKind::Generic | WrapperKind::None => {
            None
        }
        WrapperKind::Setsid => matches!(flag, b"-w" | b"--wait").then_some(false),
        WrapperKind::Nice => {
            if matches!(flag, b"-n" | b"--adjustment") {
                Some(true)
            } else if (flag.starts_with(b"-n") && flag.len() > 2)
                || flag.starts_with(b"--adjustment=")
                || is_digits_only(&flag[1..])
            {
                Some(false)
            } else {
                None
            }
        }
        WrapperKind::Stdbuf => {
            if matches!(
                flag,
                b"-i" | b"-o" | b"-e" | b"--input" | b"--output" | b"--error"
            ) {
                Some(true)
            } else if ((flag.starts_with(b"-i")
                || flag.starts_with(b"-o")
                || flag.starts_with(b"-e"))
                && flag.len() > 2)
                || flag.starts_with(b"--input=")
                || flag.starts_with(b"--output=")
                || flag.starts_with(b"--error=")
            {
                Some(false)
            } else {
                None
            }
        }
        WrapperKind::Env => {
            if flag.starts_with(b"--") {
                if matches!(flag, b"--unset" | b"--chdir" | b"--argv0") {
                    Some(true)
                } else if matches!(flag, b"--ignore-environment" | b"--null" | b"--debug")
                    || flag.starts_with(b"--unset=")
                    || flag.starts_with(b"--chdir=")
                    || flag.starts_with(b"--argv0=")
                {
                    Some(false)
                } else {
                    None
                }
            } else if flag.contains(&b'S') {
                None
            } else if matches!(flag, b"-u" | b"-C" | b"-a") {
                Some(true)
            } else if ((flag.starts_with(b"-u")
                || flag.starts_with(b"-C")
                || flag.starts_with(b"-a"))
                && flag.len() > 2)
                || (flag.len() > 1 && flag[1..].iter().all(|&b| matches!(b, b'i' | b'0' | b'v')))
            {
                Some(false)
            } else {
                None
            }
        }
        WrapperKind::Sudo => {
            if matches!(
                flag,
                b"-u"
                    | b"-g"
                    | b"-C"
                    | b"-D"
                    | b"-h"
                    | b"-p"
                    | b"-r"
                    | b"-t"
                    | b"-T"
                    | b"-U"
                    | b"--user"
                    | b"--group"
                    | b"--chdir"
                    | b"--host"
                    | b"--prompt"
                    | b"--role"
                    | b"--type"
                    | b"--command-timeout"
                    | b"--other-user"
            ) {
                Some(true)
            } else if matches!(
                flag,
                b"-n"
                    | b"-E"
                    | b"-H"
                    | b"-b"
                    | b"-k"
                    | b"-K"
                    | b"-P"
                    | b"-S"
                    | b"-v"
                    | b"-A"
                    | b"--preserve-env"
                    | b"--set-home"
                    | b"--non-interactive"
                    | b"--background"
                    | b"--stdin"
                    | b"--validate"
                    | b"--askpass"
            ) || flag.starts_with(b"--user=")
                || flag.starts_with(b"--group=")
                || flag.starts_with(b"--chdir=")
                || flag.starts_with(b"--host=")
                || flag.starts_with(b"--prompt=")
                || flag.starts_with(b"--role=")
                || flag.starts_with(b"--type=")
                || flag.starts_with(b"--command-timeout=")
                || flag.starts_with(b"--other-user=")
            {
                Some(false)
            } else {
                None
            }
        }
        WrapperKind::Doas => {
            if matches!(flag, b"-u" | b"-C") {
                Some(true)
            } else if flag == b"-n" {
                Some(false)
            } else {
                None
            }
        }
        WrapperKind::TimeoutDur => {
            if matches!(flag, b"-k" | b"--kill-after" | b"-s" | b"--signal") {
                Some(true)
            } else if ((flag.starts_with(b"-k") || flag.starts_with(b"-s")) && flag.len() > 2)
                || matches!(
                    flag,
                    b"--preserve-status" | b"--foreground" | b"-v" | b"--verbose"
                )
                || flag.starts_with(b"--kill-after=")
                || flag.starts_with(b"--signal=")
            {
                Some(false)
            } else {
                None
            }
        }
        WrapperKind::Xargs => {
            if matches!(
                flag,
                b"-a"
                    | b"-d"
                    | b"-E"
                    | b"-I"
                    | b"-L"
                    | b"-n"
                    | b"-P"
                    | b"-s"
                    | b"-J"
                    | b"--arg-file"
                    | b"--delimiter"
                    | b"--max-args"
                    | b"--max-procs"
                    | b"--max-chars"
            ) {
                Some(true)
            } else if matches!(
                flag,
                b"-0"
                    | b"--null"
                    | b"-p"
                    | b"--interactive"
                    | b"-r"
                    | b"--no-run-if-empty"
                    | b"-t"
                    | b"--verbose"
                    | b"-x"
                    | b"--exit"
                    | b"--show-limits"
                    | b"-e"
                    | b"--eof"
                    | b"--replace"
                    | b"--max-lines"
            ) || ((flag.starts_with(b"-I")
                || flag.starts_with(b"-n")
                || flag.starts_with(b"-P")
                || flag.starts_with(b"-L")
                || flag.starts_with(b"-s")
                || flag.starts_with(b"-d")
                || flag.starts_with(b"-E")
                || flag.starts_with(b"-a"))
                && flag.len() > 2)
                || flag.starts_with(b"--arg-file=")
                || flag.starts_with(b"--delimiter=")
                || flag.starts_with(b"--eof=")
                || flag.starts_with(b"--replace=")
                || flag.starts_with(b"--max-lines=")
                || flag.starts_with(b"--max-args=")
                || flag.starts_with(b"--max-procs=")
                || flag.starts_with(b"--max-chars=")
            {
                Some(false)
            } else {
                None
            }
        }
    }
}

// wrapper のオプション引数 (skip 語) が展開で複数語や別の語になりうるか。引用符の内外は区別せず倒す (過剰起動は許容)。`{}` は展開されないので含めない
fn skip_word_may_expand(w: &[u8]) -> bool {
    w.iter().any(|&b| matches!(b, b'*' | b'?' | b'['))
        || (w.contains(&b'{') && (w.contains(&b',') || w.windows(2).any(|p| p == b"..")))
}

fn is_find_exec_flag(w: &[u8]) -> bool {
    matches!(w, b"-exec" | b"-execdir" | b"-ok" | b"-okdir")
}

fn is_newer_xy_char(b: u8) -> bool {
    matches!(b, b'a' | b'B' | b'c' | b'm' | b't')
}

/// 値を取る find の主キー / オプションが消費する引数の個数 (0 / 1 / 2) を返す。
/// 認識できない主キー / オプションは 0 を返し、直後の語が置換文字列を含む場合に fail-closed に倒す。
fn find_value_args(w: &[u8]) -> u8 {
    if w == b"-fprintf" {
        2
    } else if matches!(
        w,
        b"-name"
            | b"-iname"
            | b"-path"
            | b"-ipath"
            | b"-wholename"
            | b"-iwholename"
            | b"-regex"
            | b"-iregex"
            | b"-lname"
            | b"-ilname"
            | b"-user"
            | b"-group"
            | b"-uid"
            | b"-gid"
            | b"-type"
            | b"-xtype"
            | b"-perm"
            | b"-size"
            | b"-inum"
            | b"-links"
            | b"-used"
            | b"-atime"
            | b"-amin"
            | b"-ctime"
            | b"-cmin"
            | b"-mtime"
            | b"-mmin"
            | b"-Btime"
            | b"-Bmin"
            | b"-newer"
            | b"-anewer"
            | b"-cnewer"
            | b"-mnewer"
            | b"-Bnewer"
            | b"-samefile"
            | b"-fstype"
            | b"-printf"
            | b"-fprint"
            | b"-fprint0"
            | b"-fls"
            | b"-context"
            | b"-maxdepth"
            | b"-mindepth"
            | b"-regextype"
            | b"-files0-from"
            | b"-D"
    ) || (w.len() == 8
        && w.starts_with(b"-newer")
        && is_newer_xy_char(w[6])
        && is_newer_xy_char(w[7]))
    {
        1
    } else {
        0
    }
}

fn is_cond_arith_op(w: &[u8]) -> bool {
    matches!(w, b"-eq" | b"-ne" | b"-lt" | b"-le" | b"-gt" | b"-ge")
}

fn is_test_binop(w: &[u8]) -> bool {
    matches!(
        w,
        b"=" | b"==" | b"!=" | b"<" | b">" | b"-a" | b"-o" | b"]" | b"-nt" | b"-ot" | b"-ef"
    ) || is_cond_arith_op(w)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReadFlagArg {
    None,
    SkipArg,
    ArrVar,
}

fn check_read_flag(flag: &[u8]) -> Option<ReadFlagArg> {
    let rest = flag.strip_prefix(b"-").filter(|r| !r.is_empty())?;
    for (idx, &b) in rest.iter().enumerate() {
        match b {
            b'e' | b'r' | b's' => {}
            b'a' => {
                return Some(if idx + 1 == rest.len() {
                    ReadFlagArg::ArrVar
                } else {
                    ReadFlagArg::None
                });
            }
            b'd' | b'i' | b'n' | b'N' | b'p' | b't' | b'u' => {
                // 後続文字があればこの語に引数が連結されている (-n1, -pPrompt 等)
                return Some(if idx + 1 == rest.len() {
                    ReadFlagArg::SkipArg
                } else {
                    ReadFlagArg::None
                });
            }
            _ => return None,
        }
    }
    Some(ReadFlagArg::None)
}

// printf のフラグ語の解釈 (PrintfOpt / PrintfMaybe 共用)。フラグ語でなければ None、
// フラグ語なら (opaque か, 次のモード) を返す
fn printf_flag(
    word: &[u8],
    had_expansion: bool,
    has_glob: bool,
    has_bracket: bool,
    brace_may_expand: bool,
) -> Option<(bool, ArgMode)> {
    let may_expand = had_expansion || has_glob || has_bracket || brace_may_expand;
    if word == b"--" && !may_expand {
        return Some((false, ArgMode::None));
    }
    if !word.starts_with(b"-") {
        return None;
    }
    if may_expand {
        return Some((true, ArgMode::PrintfOpt));
    }
    if word.len() <= 1 {
        return None;
    }
    if word == b"-v" {
        Some((false, ArgMode::PrintfVar))
    } else if let Some(name) = word.strip_prefix(b"-v") {
        Some((name.contains(&b'['), ArgMode::PrintfOpt))
    } else {
        Some((false, ArgMode::None))
    }
}

fn hex_val(b: u8) -> Option<u32> {
    match b {
        b'0'..=b'9' => Some((b - b'0') as u32),
        b'a'..=b'f' => Some((b - b'a' + 10) as u32),
        b'A'..=b'F' => Some((b - b'A' + 10) as u32),
        _ => None,
    }
}

fn oct_val(b: u8) -> Option<u32> {
    matches!(b, b'0'..=b'7').then(|| (b - b'0') as u32)
}

fn read_digits(base: u32, digit_fn: fn(u8) -> Option<u32>, max: usize, bs: &[u8]) -> (u32, usize) {
    let mut val = 0u32;
    let mut count = 0usize;
    while count < max && count < bs.len() {
        let Some(d) = digit_fn(bs[count]) else {
            break;
        };
        val = val * base + d;
        count += 1;
    }
    (val, count)
}

fn push_utf8_codepoint(cp: u32, out: &mut Vec<u8>) -> bool {
    if cp <= 0x7f {
        out.push(cp as u8);
        true
    } else if cp <= 0x7ff {
        out.push((0xc0 | (cp >> 6)) as u8);
        out.push((0x80 | (cp & 0x3f)) as u8);
        true
    } else if cp <= 0xffff {
        out.push((0xe0 | (cp >> 12)) as u8);
        out.push((0x80 | ((cp >> 6) & 0x3f)) as u8);
        out.push((0x80 | (cp & 0x3f)) as u8);
        true
    } else if cp <= 0x10ffff {
        out.push((0xf0 | (cp >> 18)) as u8);
        out.push((0x80 | ((cp >> 12) & 0x3f)) as u8);
        out.push((0x80 | ((cp >> 6) & 0x3f)) as u8);
        out.push((0x80 | (cp & 0x3f)) as u8);
        true
    } else {
        false
    }
}

fn decode_ansi_c_escape(bs: &[u8]) -> (Vec<u8>, usize) {
    let mut out = Vec::new();
    match bs {
        [b'a', ..] => (vec![0x07], 1),
        [b'b', ..] => (vec![0x08], 1),
        [b'e' | b'E', ..] => (vec![0x1b], 1),
        [b'f', ..] => (vec![0x0c], 1),
        [b'n', ..] => (vec![0x0a], 1),
        [b'r', ..] => (vec![0x0d], 1),
        [b't', ..] => (vec![0x09], 1),
        [b'v', ..] => (vec![0x0b], 1),
        [b @ (b'\\' | b'\'' | b'"' | b'?'), ..] => (vec![*b], 1),
        [b'x', ref rest @ ..] => {
            let (val, count) = read_digits(16, hex_val, 2, rest);
            if count == 0 {
                (vec![b'\\', b'x'], 1)
            } else {
                (vec![(val & 0xff) as u8], 1 + count)
            }
        }
        [b'u', ref rest @ ..] => {
            let (val, count) = read_digits(16, hex_val, 4, rest);
            if count > 0 && push_utf8_codepoint(val, &mut out) {
                (out, 1 + count)
            } else {
                (vec![b'\\', b'u'], 1)
            }
        }
        [b'U', ref rest @ ..] => {
            let (val, count) = read_digits(16, hex_val, 8, rest);
            if count > 0 && push_utf8_codepoint(val, &mut out) {
                (out, 1 + count)
            } else {
                (vec![b'\\', b'U'], 1)
            }
        }
        [b'c', ref rest @ ..] => match rest {
            [] => (out, 1),
            [ch, ..] => (vec![ch & 0x1f], 2),
        },
        [b, ..] if oct_val(*b).is_some() => {
            let (val, count) = read_digits(8, oct_val, 3, bs);
            (vec![(val & 0xff) as u8], count)
        }
        [b, ..] => (vec![b'\\', *b], 1),
        [] => (out, 0),
    }
}

fn read_ident(bs: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut cur = skip_cont(bs);
    let Some((&first, rest)) = cur.split_first() else {
        return out;
    };
    if !is_ident_start_b(first) {
        return out;
    }
    out.push(first);
    cur = rest;
    loop {
        cur = skip_cont(cur);
        let Some((&b, rest)) = cur.split_first() else {
            break;
        };
        if !is_ident_char_b(b) {
            break;
        }
        out.push(b);
        cur = rest;
    }
    out
}

// wait のフラグ語の解釈 (WaitOpt / WaitMaybe 共用)。フラグ語でなければ None、
// フラグ語なら (opaque か, 次のモード) を返す。-p の変数名は添字が算術評価されるため追跡する
fn wait_flag(
    word: &[u8],
    had_expansion: bool,
    has_glob: bool,
    brace_may_expand: bool,
) -> Option<(bool, ArgMode)> {
    if word == b"--" {
        return Some((false, ArgMode::None));
    }
    if word == b"-p" {
        return Some((false, ArgMode::WaitVar));
    }
    if !word.starts_with(b"-") || word.len() <= 1 {
        return None;
    }
    if had_expansion || has_glob || brace_may_expand {
        return Some((true, ArgMode::WaitOpt));
    }
    let flags = &word[1..];
    if flags.iter().all(|&b| matches!(b, b'n' | b'f')) {
        // -n / -f だけの連結は変数名を取らない
        Some((false, ArgMode::WaitOpt))
    } else if flags.len() > 1
        && flags[..flags.len() - 1]
            .iter()
            .all(|&b| matches!(b, b'n' | b'f'))
        && flags[flags.len() - 1] == b'p'
    {
        // -np のように末尾の p が次の語を変数名として取る
        Some((false, ArgMode::WaitVar))
    } else if let Some(name) = word.strip_prefix(b"-p") {
        // 連結形 -p<name>: 名前側に添字があれば算術評価される
        Some((name.contains(&b'['), ArgMode::WaitOpt))
    } else {
        Some((true, ArgMode::WaitOpt))
    }
}

fn is_safe_int_rhs(bs: &[u8], had_quotes: bool, had_expansion: bool) -> bool {
    if had_quotes || had_expansion {
        return false;
    }
    let Some(eq) = bs.iter().position(|&b| b == b'=') else {
        return false;
    };
    let rhs = &bs[eq + 1..];
    let digits = rhs
        .strip_prefix(b"+")
        .or_else(|| rhs.strip_prefix(b"-"))
        .unwrap_or(rhs);
    is_digits_only(digits)
}

struct Heredoc {
    delim: Vec<u8>,
    strip_tabs: bool,
    quoted: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Quote {
    None,
    Single,
    AnsiC,
    AnsiCNul,
    Double,
    Comment,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Delim {
    Top,
    CmdSub,
    Arith,
    ParamSub { in_double: bool },
    ArrayAssign,
    Cond,
    CaseWord,
    CaseIn,
    CasePattern,
    CaseBody,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ArgMode {
    None,
    Assign,
    PrintfOpt,
    PrintfVar,
    PrintfMaybe,
    ReadOpt,
    ReadSkipArg,
    ReadArrVar,
    ReadVars,
    UnsetOpt,
    UnsetVars,
    Test,
    TestVar,
    TestMaybeOp,
    WaitOpt,
    WaitVar,
    WaitMaybe,
    ForVar,
    ForIn,
    ForList,
    SetOpt,
    SetOptArg(usize),
    SetArgs,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ArrSub {
    None,
    Start,
    Digits,
    Other,
    ClosedDigits,
    ClosedDigitsPlus,
    ClosedOther,
    ClosedOtherPlus,
    Done,
    Bad,
}

fn next_arr_sub(in_word: bool, b: u8, quoted: bool, state: ArrSub) -> ArrSub {
    match state {
        ArrSub::None => {
            if !in_word && !quoted && b == b'[' {
                ArrSub::Start
            } else {
                ArrSub::None
            }
        }
        ArrSub::Start => {
            if !quoted && b.is_ascii_digit() {
                ArrSub::Digits
            } else if !quoted && b == b']' {
                ArrSub::ClosedOther
            } else {
                ArrSub::Other
            }
        }
        ArrSub::Digits => {
            if !quoted && b.is_ascii_digit() {
                ArrSub::Digits
            } else if !quoted && b == b']' {
                ArrSub::ClosedDigits
            } else {
                ArrSub::Other
            }
        }
        ArrSub::Other => {
            if !quoted && b == b']' {
                ArrSub::ClosedOther
            } else {
                ArrSub::Other
            }
        }
        ArrSub::ClosedDigits => {
            if !quoted && b == b'=' {
                ArrSub::Done
            } else if !quoted && b == b'+' {
                ArrSub::ClosedDigitsPlus
            } else if !quoted && b == b']' {
                ArrSub::ClosedOther
            } else {
                ArrSub::Other
            }
        }
        ArrSub::ClosedDigitsPlus => {
            if !quoted && b == b'=' {
                ArrSub::Done
            } else if !quoted && b == b']' {
                ArrSub::ClosedOther
            } else {
                ArrSub::Other
            }
        }
        ArrSub::ClosedOther => {
            if !quoted && b == b'=' {
                ArrSub::Bad
            } else if !quoted && b == b'+' {
                ArrSub::ClosedOtherPlus
            } else if !quoted && b == b']' {
                ArrSub::ClosedOther
            } else {
                ArrSub::Other
            }
        }
        ArrSub::ClosedOtherPlus => {
            if !quoted && b == b'=' {
                ArrSub::Bad
            } else if !quoted && b == b']' {
                ArrSub::ClosedOther
            } else {
                ArrSub::Other
            }
        }
        ArrSub::Done => ArrSub::Done,
        ArrSub::Bad => ArrSub::Bad,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ParamSlash {
    None,
    First,
    PatStart,
    Pat,
    ReplStart,
    ReplBody,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum IoVarSub {
    None,
    OpenBrace,
    Ident,
    InSub { depth: usize },
    ClosedBracket,
    ClosedBrace,
    Bad,
}

fn next_io_var_sub(in_word: bool, b: u8, quoted: bool, state: IoVarSub) -> IoVarSub {
    match state {
        IoVarSub::None => {
            if !in_word && !quoted && b == b'{' {
                IoVarSub::OpenBrace
            } else {
                IoVarSub::Bad
            }
        }
        IoVarSub::OpenBrace => {
            if !quoted && is_ident_start_b(b) {
                IoVarSub::Ident
            } else {
                IoVarSub::Bad
            }
        }
        IoVarSub::Ident => {
            if !quoted && is_ident_char_b(b) {
                IoVarSub::Ident
            } else if !quoted && b == b'[' {
                IoVarSub::InSub { depth: 1 }
            } else {
                IoVarSub::Bad
            }
        }
        IoVarSub::InSub { depth } => {
            if !quoted && b == b'[' {
                IoVarSub::InSub {
                    depth: depth.saturating_add(1),
                }
            } else if !quoted && b == b']' {
                if depth <= 1 {
                    IoVarSub::ClosedBracket
                } else {
                    IoVarSub::InSub { depth: depth - 1 }
                }
            } else {
                IoVarSub::InSub { depth }
            }
        }
        IoVarSub::ClosedBracket => {
            if !quoted && b == b'}' {
                IoVarSub::ClosedBrace
            } else {
                IoVarSub::Bad
            }
        }
        IoVarSub::ClosedBrace | IoVarSub::Bad => IoVarSub::Bad,
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct DashVSub {
    dash: bool,
    v: bool,
    bracket: bool,
    dash_v: bool,
    v_bracket: bool,
    dash_bracket: bool,
    dash_v_bracket: bool,
}

impl DashVSub {
    const UNKNOWN_IFS: Self = Self {
        dash: true,
        v: true,
        bracket: true,
        dash_v: false,
        v_bracket: false,
        dash_bracket: false,
        dash_v_bracket: false,
    };

    const ALL: Self = Self {
        dash: true,
        v: true,
        bracket: true,
        dash_v: true,
        v_bracket: true,
        dash_bracket: true,
        dash_v_bracket: true,
    };

    fn from_single_byte(b: u8) -> Self {
        let mut d = Self::default();
        d.feed_byte(b);
        d
    }

    fn is_empty(self) -> bool {
        !self.dash && !self.v && !self.bracket
    }

    fn feed_byte(&mut self, b: u8) {
        match b {
            b'-' => self.dash = true,
            b'v' => {
                self.dash_v |= self.dash;
                self.v = true;
            }
            b'[' => {
                self.dash_v_bracket |= self.dash_v;
                self.v_bracket |= self.v;
                self.dash_bracket |= self.dash;
                self.bracket = true;
            }
            _ => {}
        }
    }

    fn merge(&mut self, other: Self) {
        self.dash_v_bracket |= other.dash_v_bracket
            || (self.dash_v && other.bracket)
            || (self.dash && other.v_bracket);
        self.dash_v |= other.dash_v || (self.dash && other.v);
        self.v_bracket |= other.v_bracket || (self.v && other.bracket);
        self.dash_bracket |= other.dash_bracket || (self.dash && other.bracket);
        self.dash |= other.dash;
        self.v |= other.v;
        self.bracket |= other.bracket;
    }

    fn join(&mut self, other: Self) {
        self.dash |= other.dash;
        self.v |= other.v;
        self.bracket |= other.bracket;
        self.dash_v |= other.dash_v;
        self.v_bracket |= other.v_bracket;
        self.dash_bracket |= other.dash_bracket;
        self.dash_v_bracket |= other.dash_v_bracket;
    }

    // 添字付き配列・複合配列・パラメータ展開では要素の記述順と展開順が一致しないため、
    // 両方向の連結だけでなく 3 要素 (-, v, [) の任意の中間挿入 (-[ と v 等) に対しても
    // 結合的・可換・単調な部分列閉包として結合する。
    fn combine_both(a: Self, b: Self) -> Self {
        Self {
            dash: a.dash || b.dash,
            v: a.v || b.v,
            bracket: a.bracket || b.bracket,
            dash_v: a.dash_v || b.dash_v || (a.dash && b.v) || (b.dash && a.v),
            v_bracket: a.v_bracket || b.v_bracket || (a.v && b.bracket) || (b.v && a.bracket),
            dash_bracket: a.dash_bracket
                || b.dash_bracket
                || (a.dash && b.bracket)
                || (b.dash && a.bracket),
            dash_v_bracket: a.dash_v_bracket
                || b.dash_v_bracket
                || (a.dash_v && b.bracket)
                || (b.dash_v && a.bracket)
                || (a.dash && b.v_bracket)
                || (b.dash && a.v_bracket)
                || (a.dash_bracket && b.v)
                || (b.dash_bracket && a.v),
        }
    }
}

struct Frame {
    delim: Delim,
    quote: Quote,
    paren_depth: usize,
    cmd_pos: bool,
    wrapper: WrapperKind,
    wrapper_end_flags: bool,
    used_xargs: bool,
    in_find: bool,
    // find 引数内で最初のパス語を消費した、または式が始まった (-* / ! / ( / )) 後なら true
    find_in_expr: bool,
    // 値を取る find 主キー/オプションが次に消費する値引数の残り数
    find_skip_args: u8,
    // declare/typeset/local の引数を読んでいる間だけ true。-n (nameref) を見たら opaque にする
    decl_cmd: bool,
    // declare/typeset/local のコマンド引数全体で true (オプション後のクォート添字や -i 値検査用)
    decl_args: bool,
    decl_int: bool,
    decl_lower: bool,
    arg_mode: ArgMode,
    arr_sub: ArrSub,
    io_var_sub: IoVarSub,
    param_seen_op: bool,
    param_arith: bool,
    param_pattern: bool,
    param_slash: ParamSlash,
    skip_redir_word: bool,
    skip_wrapper_arg: bool,
    // xargs の置換文字列 (-I / -J / --replace)。その語がコマンド位置に来るとコマンド名・オプションが実行時に入れ替わる
    repl: Vec<u8>,
    // 次の skip 語が置換文字列
    repl_next: bool,
    expect_func_name: bool,
    in_word: bool,
    word: Vec<u8>,
    word_quoted: Vec<bool>,
    word_had_quotes: bool,
    word_had_expansion: bool,
    word_had_dyn_exp: bool,
    word_had_split_exp: bool,
    is_assign_rhs: bool,
    word_has_glob: bool,
    word_has_bracket: bool,
    word_has_brace: bool,
    word_dv: DashVSub,
    word_dv_brace: DashVSub,
    word_dv_brace_tilde: DashVSub,
    sub_dv: DashVSub,
    sub_seen_byte: bool,
    sub_after_colon: bool,
    sub_has_dyn_exp: bool,
    param_name: Vec<u8>,
    param_seen_sub: bool,
    param_is_len: bool,
    param_expect_op_char: bool,
    param_star_sub: bool,
    param_at_sub: bool,
    param_assign_op: bool,
    ifs_sep: DashVSub,
    ifs_may_empty: bool,
    arr_name: Vec<u8>,
    arr_append: bool,
    arr_seen_elem: bool,
    arr_indexed: bool,
    for_var: Vec<u8>,
    set_idx: usize,
    pos_may_dyn: bool,
    assign_vars: Vec<(Vec<u8>, DashVSub, bool)>,
    pending_heredocs: Vec<Heredoc>,
}

impl Frame {
    fn fresh(delim: Delim) -> Self {
        let cmd_pos = matches!(delim, Delim::Top | Delim::CmdSub | Delim::CaseBody);
        Self {
            delim,
            quote: Quote::None,
            paren_depth: 0,
            cmd_pos,
            wrapper: WrapperKind::None,
            wrapper_end_flags: false,
            used_xargs: false,
            in_find: false,
            find_in_expr: false,
            find_skip_args: 0,
            decl_cmd: false,
            decl_args: false,
            decl_int: false,
            decl_lower: false,
            arg_mode: ArgMode::None,
            arr_sub: ArrSub::None,
            io_var_sub: IoVarSub::None,
            param_seen_op: false,
            param_arith: false,
            param_pattern: false,
            param_slash: ParamSlash::None,
            skip_redir_word: false,
            skip_wrapper_arg: false,
            repl: Vec::new(),
            repl_next: false,
            expect_func_name: false,
            in_word: false,
            word: Vec::new(),
            word_quoted: Vec::new(),
            word_had_quotes: false,
            word_had_expansion: false,
            word_had_dyn_exp: false,
            word_had_split_exp: false,
            is_assign_rhs: false,
            word_has_glob: false,
            word_has_bracket: false,
            word_has_brace: false,
            word_dv: DashVSub::default(),
            word_dv_brace: DashVSub::default(),
            word_dv_brace_tilde: DashVSub::default(),
            sub_dv: DashVSub::default(),
            sub_seen_byte: false,
            sub_after_colon: false,
            sub_has_dyn_exp: false,
            param_name: Vec::new(),
            param_seen_sub: false,
            param_is_len: false,
            param_expect_op_char: false,
            param_star_sub: false,
            param_at_sub: false,
            param_assign_op: false,
            ifs_sep: DashVSub::default(),
            ifs_may_empty: false,
            arr_name: Vec::new(),
            arr_append: false,
            arr_seen_elem: false,
            arr_indexed: false,
            for_var: Vec::new(),
            set_idx: 0,
            pos_may_dyn: false,
            assign_vars: Vec::new(),
            pending_heredocs: Vec::new(),
        }
    }

    fn clear_word(&mut self) {
        self.arr_sub = ArrSub::None;
        self.io_var_sub = IoVarSub::None;
        self.in_word = false;
        self.word.clear();
        self.word_quoted.clear();
        self.word_had_quotes = false;
        self.word_had_expansion = false;
        self.word_had_dyn_exp = false;
        self.word_had_split_exp = false;
        self.is_assign_rhs = false;
        self.word_has_glob = false;
        self.word_has_bracket = false;
        self.word_has_brace = false;
        self.word_dv = DashVSub::default();
        self.word_dv_brace = DashVSub::default();
        self.word_dv_brace_tilde = DashVSub::default();
        self.param_name.clear();
        self.param_seen_sub = false;
        self.param_is_len = false;
        self.param_expect_op_char = false;
        self.param_star_sub = false;
        self.param_at_sub = false;
        self.param_assign_op = false;
    }

    fn reset_cmd(&mut self) {
        self.clear_word();
        self.cmd_pos = matches!(self.delim, Delim::Top | Delim::CmdSub | Delim::CaseBody);
        self.wrapper = WrapperKind::None;
        self.wrapper_end_flags = false;
        self.used_xargs = false;
        self.in_find = false;
        self.find_in_expr = false;
        self.find_skip_args = 0;
        self.decl_cmd = false;
        self.decl_args = false;
        self.decl_int = false;
        self.decl_lower = false;
        self.arg_mode = ArgMode::None;
        self.skip_redir_word = false;
        self.skip_wrapper_arg = false;
        self.repl.clear();
        self.repl_next = false;
        self.expect_func_name = false;
        self.for_var.clear();
        self.set_idx = 0;
    }

    fn reset_cmd_on_newline(&mut self) {
        if self.arg_mode == ArgMode::ForIn {
            let var = std::mem::take(&mut self.for_var);
            self.reset_cmd();
            self.arg_mode = ArgMode::ForIn;
            self.for_var = var;
            self.cmd_pos = false;
        } else {
            self.reset_cmd();
        }
    }

    fn keep_word(&self) -> bool {
        self.cmd_pos
            || self.in_find
            || self.decl_args
            || self.arg_mode != ArgMode::None
            || matches!(
                self.delim,
                Delim::CmdSub
                    | Delim::Cond
                    | Delim::CaseIn
                    | Delim::CasePattern
                    | Delim::CaseBody
                    | Delim::ArrayAssign
            )
    }

    fn brace_may_expand(&self) -> bool {
        self.word_has_brace
            && (self.word.contains(&b',') || self.word.windows(2).any(|w| w == b".."))
    }

    fn var_arg_is_opaque(&self) -> bool {
        self.word.contains(&b'[')
            || self.word_had_expansion
            || self.word_has_glob
            || self.brace_may_expand()
    }

    fn mark_arr_sub_other(&mut self) {
        if self.delim == Delim::ArrayAssign
            && matches!(self.arr_sub, ArrSub::Start | ArrSub::Digits)
        {
            self.arr_sub = ArrSub::Other;
        }
    }

    fn mark_io_var_non_sub_bad(&mut self) {
        if !matches!(self.io_var_sub, IoVarSub::InSub { .. }) {
            self.io_var_sub = IoVarSub::Bad;
        }
    }

    fn in_arr_sub_bracket(&self) -> bool {
        self.delim == Delim::ArrayAssign
            && matches!(self.arr_sub, ArrSub::Start | ArrSub::Digits | ArrSub::Other)
    }

    fn in_arr_or_io_sub(&self) -> bool {
        self.in_arr_sub_bracket() || matches!(self.io_var_sub, IoVarSub::InSub { .. })
    }

    fn push_frame_carry_heredocs(&mut self, stack: &mut Vec<Frame>, delim: Delim) {
        let mut next = Frame::fresh(delim);
        std::mem::swap(&mut next.pending_heredocs, &mut self.pending_heredocs);
        let parent = std::mem::replace(self, next);
        stack.push(parent);
    }

    fn note_sub_byte(&mut self, b: u8) {
        self.sub_dv.feed_byte(b);
        self.sub_seen_byte = true;
        self.sub_after_colon = b == b':';
    }

    fn advance_param_slash_non_slash(&mut self) {
        self.param_slash = match self.param_slash {
            ParamSlash::First | ParamSlash::PatStart => ParamSlash::Pat,
            ParamSlash::ReplStart => ParamSlash::ReplBody,
            other => other,
        };
    }

    fn advance_param_slash_byte(&mut self, b: u8) {
        if b == b'/' {
            self.param_slash = match self.param_slash {
                ParamSlash::First => ParamSlash::PatStart,
                ParamSlash::PatStart => ParamSlash::Pat,
                ParamSlash::Pat => ParamSlash::ReplStart,
                ParamSlash::ReplStart => ParamSlash::ReplBody,
                other => other,
            };
        } else {
            self.advance_param_slash_non_slash();
        }
    }

    fn add_word_byte(&mut self, b: u8, quoted: bool) {
        let allow_quoted_assign = self.decl_args || self.arg_mode == ArgMode::Assign;
        let in_assign_ctx =
            self.cmd_pos || self.decl_args || self.arg_mode == ArgMode::Assign;
        let is_eq = in_assign_ctx
            && (!quoted || allow_quoted_assign)
            && b == b'='
            && !self.is_assign_rhs
            && (!self.word_had_quotes || allow_quoted_assign)
            // wrapper のオプション引数は代入語ではない (`env -u A=$(…)` は引数位置の展開で語分割される)
            && !self.skip_wrapper_arg
            && is_valid_assign_lhs(&self.word);
        let next_sub = if self.delim == Delim::ArrayAssign {
            next_arr_sub(self.in_word, b, quoted, self.arr_sub)
        } else {
            self.arr_sub
        };
        let reset_dv = (is_eq && self.delim != Delim::ArrayAssign)
            || (self.delim == Delim::ArrayAssign
                && next_sub == ArrSub::Done
                && self.arr_sub != ArrSub::Done);
        self.arr_sub = next_sub;
        self.io_var_sub = next_io_var_sub(self.in_word, b, quoted, self.io_var_sub);
        if matches!(self.delim, Delim::CmdSub | Delim::CaseBody)
            || (matches!(self.delim, Delim::ParamSub { .. }) && self.param_seen_op)
        {
            self.note_sub_byte(b);
        }
        if reset_dv {
            self.word_dv = DashVSub::default();
            self.word_dv_brace = DashVSub::default();
            self.word_dv_brace_tilde = DashVSub::default();
        } else {
            let lower_dv = self.decl_lower
                && ((self.decl_args && self.is_assign_rhs)
                    || (self.delim == Delim::ArrayAssign && !self.in_arr_sub_bracket()));
            let dv_b = if lower_dv { b.to_ascii_lowercase() } else { b };
            self.word_dv.feed_byte(dv_b);
            self.word_dv_brace.feed_byte(dv_b);
        }
        let keep_word = self.keep_word();
        self.in_word = true;
        if keep_word {
            self.word.push(b);
            self.word_quoted.push(quoted);
        }
        self.word_had_quotes |= quoted;
        self.is_assign_rhs |= is_eq;
    }

    fn record_assign_var(
        &mut self,
        name: &[u8],
        dv: DashVSub,
        indexed: bool,
        use_combine_both: bool,
    ) {
        if name.is_empty() || dv.is_empty() {
            return;
        }
        if let Some((_, existing, existing_indexed)) =
            self.assign_vars.iter_mut().find(|(k, _, _)| k.as_slice() == name)
        {
            if use_combine_both {
                *existing = DashVSub::combine_both(*existing, dv);
            } else {
                existing.join(dv);
            }
            *existing_indexed |= indexed;
        } else {
            self.assign_vars.push((name.to_vec(), dv, indexed));
        }
    }

    fn record_tilde_env_if_match(&mut self, name: &[u8]) {
        if is_tilde_env_var(name) {
            self.record_assign_var(name, DashVSub::ALL, false, false);
        }
    }

    fn record_all_tilde_envs(&mut self) {
        self.record_assign_var(b"HOME", DashVSub::ALL, false, false);
        self.record_assign_var(b"OLDPWD", DashVSub::ALL, false, false);
        self.record_assign_var(b"PWD", DashVSub::ALL, false, false);
    }

    fn record_ifs_rhs(&mut self, stack: &[Frame], is_plus: bool, is_dyn: bool, rhs: &[u8]) {
        let (_, may_empty) = lookup_ifs(self, stack);
        if !is_plus || may_empty {
            if is_dyn {
                self.ifs_sep.join(DashVSub::UNKNOWN_IFS);
                self.ifs_may_empty = true;
            } else {
                match rhs.first().copied() {
                    None | Some(0) => {
                        self.ifs_may_empty = true;
                    }
                    Some(first) => {
                        let b = if self.decl_args && self.decl_lower {
                            first.to_ascii_lowercase()
                        } else {
                            first
                        };
                        self.ifs_sep.join(DashVSub::from_single_byte(b));
                    }
                }
            }
        }
    }

    fn record_ifs_assign(&mut self, stack: &[Frame], is_plus: bool, rhs: &[u8]) {
        let is_dyn = self.word_had_dyn_exp
            || ((self.decl_args || self.arg_mode == ArgMode::Assign) && self.brace_may_expand());
        self.record_ifs_rhs(stack, is_plus, is_dyn, rhs);
    }

    fn record_pos_arg(&mut self) -> bool {
        if self.word_had_split_exp
            || self.word_has_glob
            || self.word_has_bracket
            || self.brace_may_expand()
        {
            return true;
        }
        self.set_idx += 1;
        self.pos_may_dyn |= self.word_had_dyn_exp
            || self.word_has_glob
            || self.word_has_bracket
            || self.brace_may_expand();
        self.record_assign_var(b"*", self.word_dv, true, true);
        let idx_str = self.set_idx.to_string();
        self.record_assign_var(idx_str.as_bytes(), self.word_dv, false, false);
        false
    }

    fn record_for_positional(&mut self, stack: &[Frame]) {
        if self.for_var.is_empty() {
            return;
        }
        let name = self.for_var.clone();
        let pos_dv = lookup_assigned_var(self, stack, b"*").0;
        if name == b"IFS" {
            if self.pos_may_dyn || stack.iter().any(|f| f.pos_may_dyn) {
                self.ifs_sep.join(DashVSub::UNKNOWN_IFS);
            } else {
                let sep = DashVSub {
                    dash: pos_dv.dash,
                    v: pos_dv.v,
                    bracket: pos_dv.bracket,
                    ..DashVSub::default()
                };
                self.ifs_sep.join(sep);
            }
            self.ifs_may_empty = true;
        }
        self.record_assign_var(&name, pos_dv, false, false);
    }

    fn handle_set_opt(&mut self) -> bool {
        let may_expand = self.word_had_expansion
            || self.word_has_glob
            || self.word_has_bracket
            || self.brace_may_expand();
        if may_expand {
            return true;
        }
        if matches!(self.word.as_slice(), b"--" | b"-") {
            self.arg_mode = ArgMode::SetArgs;
        } else if (self.word.starts_with(b"-") || self.word.starts_with(b"+"))
            && self.word.len() > 1
        {
            let o_count = self.word[1..].iter().filter(|&&b| b == b'o').count();
            if o_count > 0 {
                self.arg_mode = ArgMode::SetOptArg(o_count);
            }
        } else if self.word != b"+" {
            self.arg_mode = ArgMode::SetArgs;
            return self.record_pos_arg();
        }
        false
    }

    fn record_assign_lhs_dv(&mut self, stack: &[Frame], lhs_raw: &[u8], dv: DashVSub) {
        let is_plus = lhs_raw.ends_with(b"+");
        let has_subscript = lhs_raw.contains(&b'[');
        let lhs = extract_assign_var_name(lhs_raw).to_vec();
        let (prev, prev_indexed) = lookup_assigned_var(self, stack, &lhs);
        if has_subscript || prev_indexed {
            let combined = DashVSub::combine_both(prev, dv);
            self.record_assign_var(&lhs, combined, true, false);
        } else if is_plus {
            let mut combined = prev;
            combined.merge(dv);
            self.record_assign_var(&lhs, combined, false, false);
        } else {
            self.record_assign_var(&lhs, dv, false, false);
        }
    }

    fn record_assign(&mut self, stack: &[Frame]) {
        if !self.is_assign_rhs {
            return;
        }
        let Some(eq) = self.word.iter().position(|&b| b == b'=') else {
            return;
        };
        let lhs_raw = self.word[..eq].to_vec();
        let is_plus = lhs_raw.ends_with(b"+");
        let has_subscript = lhs_raw.contains(&b'[');
        let lhs = extract_assign_var_name(&lhs_raw).to_vec();
        if lhs == b"IFS" && !has_subscript {
            let rhs = self.word[eq + 1..].to_vec();
            self.record_ifs_assign(stack, is_plus, &rhs);
        }
        let dv = if (self.decl_args || self.arg_mode == ArgMode::Assign) && self.brace_may_expand()
        {
            self.word_dv_brace
        } else {
            self.word_dv
        };
        self.record_assign_lhs_dv(stack, &lhs_raw, dv);
    }

    fn record_brace_assigns(&mut self, stack: &[Frame]) -> bool {
        if !self.word.contains(&b'=') {
            return false;
        }
        let toks: Vec<(u8, bool)> = self
            .word
            .iter()
            .copied()
            .zip(self.word_quoted.iter().copied())
            .collect();
        let Some(words) = expand_brace_words(&toks) else {
            return true;
        };
        let lower_rhs = self.decl_args && self.decl_lower;
        for ew in words {
            let Some(eq) = ew.iter().position(|&b| b == b'=') else {
                continue;
            };
            let lhs_raw = &ew[..eq];
            if !is_valid_assign_lhs(lhs_raw) {
                if self.word_had_expansion {
                    return true;
                }
                continue;
            }
            let mut dv = if self.word_had_expansion {
                self.word_dv
            } else {
                DashVSub::default()
            };
            for &b in &ew[eq + 1..] {
                dv.feed_byte(if lower_rhs { b.to_ascii_lowercase() } else { b });
            }
            self.record_assign_lhs_dv(stack, lhs_raw, dv);
        }
        false
    }

    // リダイレクト対象語 (skip_redir_word) は、行継続を挟んでもコマンドにならないので除く。コマンド語側の継続は引き続き opaque
    fn is_cmd_word_cont(&self) -> bool {
        self.cmd_pos && !self.is_assign_rhs && !self.skip_redir_word && self.in_word
    }

    fn expands_head(&self) -> bool {
        (self.cmd_pos || self.decl_cmd) && !self.is_assign_rhs && !self.skip_redir_word
    }

    fn finish_word(&mut self, stack: &mut Vec<Frame>) -> bool {
        if !self.in_word {
            return false;
        }
        if self.skip_redir_word {
            self.clear_word();
            self.skip_redir_word = false;
            return false;
        }
        if self.skip_wrapper_arg {
            // オプション引数も展開で argv の数が変わる (`env -u {FOO,sh,-c}` は `-u FOO sh -c`)。数が変わると後続語がずれる
            if skip_word_may_expand(&self.word) {
                return true;
            }
            if self.repl_next {
                self.repl = std::mem::take(&mut self.word);
                self.repl_next = false;
            }
            self.clear_word();
            self.skip_wrapper_arg = false;
            return false;
        }
        if self.delim == Delim::CaseWord {
            self.clear_word();
            self.delim = Delim::CaseIn;
            return false;
        }
        if self.delim == Delim::CaseIn {
            if !self.word_had_quotes && self.word == b"in" {
                self.clear_word();
                self.delim = Delim::CasePattern;
                return false;
            }
            return true;
        }
        if self.delim == Delim::CasePattern {
            if !self.word_had_quotes && self.word == b"esac" {
                self.clear_word();
                *self = pop_frame(std::mem::replace(self, Frame::fresh(Delim::Top)), stack);
                return false;
            }
            self.clear_word();
            return false;
        }
        if self.delim == Delim::Cond {
            if !self.word_had_quotes && self.word == b"]]" {
                if self.paren_depth > 0 {
                    return true;
                }
                self.clear_word();
                *self = pop_frame(std::mem::replace(self, Frame::fresh(Delim::Top)), stack);
                return false;
            }
            if !self.word_had_quotes && is_cond_arith_op(&self.word) {
                return true;
            }
            if self.arg_mode == ArgMode::TestVar {
                if self.var_arg_is_opaque() {
                    return true;
                }
                self.arg_mode = ArgMode::None;
            } else if !self.word_had_quotes && self.word == b"-v" {
                self.arg_mode = ArgMode::TestVar;
            }
            self.clear_word();
            return false;
        }
        if self.delim == Delim::CaseBody
            && self.cmd_pos
            && !self.word_had_quotes
            && self.word == b"esac"
        {
            self.clear_word();
            *self = pop_frame(std::mem::replace(self, Frame::fresh(Delim::Top)), stack);
            return false;
        }
        if self.cmd_pos {
            if self.expect_func_name {
                if self.word_has_glob
                    || (self.word_has_bracket && !matches!(self.word.as_slice(), b"[" | b"[["))
                {
                    return true;
                }
                self.clear_word();
                self.cmd_pos = true;
                self.expect_func_name = false;
                return false;
            }
            if self.is_assign_rhs {
                // 代入語の `=` より前に置換文字列が入ると、入力次第で名前部分が別の語 (オプションやコマンド名) に変わる (`xargs -I R env R=x echo`)。`=` をまたぐ置換文字列も含め、`=` の位置までに始まる出現を見る。値側 (`FOO=R`) は語の構造を変えないので透明のまま
                if !self.repl.is_empty() {
                    let eq = self.word.iter().position(|&b| b == b'=').unwrap_or(self.word.len());
                    let head = &self.word[..(eq + self.repl.len()).min(self.word.len())];
                    if head.windows(self.repl.len()).any(|w| w == self.repl) {
                        return true;
                    }
                }
                self.record_assign(stack);
                self.clear_word();
                return false;
            }
            if self.word_has_glob {
                return true;
            }
            if self.word_has_bracket && !matches!(self.word.as_slice(), b"[" | b"[[") {
                return true;
            }
            // xargs の置換文字列を含む語がコマンド位置にあると、入力次第でコマンド名やオプションが変わる
            if !self.repl.is_empty() && self.word.windows(self.repl.len()).any(|w| w == self.repl) {
                return true;
            }
            if !self.word_had_quotes && CMD_KEYWORDS.contains(&self.word.as_slice()) {
                self.clear_word();
                return false;
            }
            if !self.word_had_quotes && self.word == b"[[" {
                self.clear_word();
                self.cmd_pos = false;
                self.wrapper = WrapperKind::None;
                self.wrapper_end_flags = false;
                self.push_frame_carry_heredocs(stack, Delim::Cond);
                return false;
            }
            if !self.word_had_quotes && self.word == b"case" {
                self.clear_word();
                self.cmd_pos = false;
                self.wrapper = WrapperKind::None;
                self.wrapper_end_flags = false;
                self.push_frame_carry_heredocs(stack, Delim::CaseWord);
                return false;
            }
            if !self.word_had_quotes
                && matches!(self.wrapper, WrapperKind::None | WrapperKind::Time)
                && self.word == b"function"
            {
                self.clear_word();
                self.cmd_pos = true;
                self.wrapper = WrapperKind::None;
                self.wrapper_end_flags = false;
                self.expect_func_name = true;
                return false;
            }
            let base = basename_b(&self.word);
            if self.word == b"." || OPAQUE_CMDS.contains(&base) {
                return true;
            }
            if self.wrapper != WrapperKind::None
                && !self.wrapper_end_flags
                && self.word.starts_with(b"-")
            {
                if self.word == b"--" {
                    self.clear_word();
                    self.cmd_pos = true;
                    self.wrapper_end_flags = true;
                    return false;
                }
                let Some(skip) = check_wrapper_flag(self.wrapper, &self.word) else {
                    return true;
                };
                if self.wrapper == WrapperKind::Xargs {
                    // 置換文字列は 1 本しか持たない。2 本目の指定 (`xargs -I X xargs -I Y X ...` の内側の xargs) で上書きすると、外側 X の記録が消えて X がコマンド位置に来ても見逃す
                    let w = self.word.as_slice();
                    let sets_repl = matches!(w, b"-I" | b"-J" | b"--replace")
                        || w.starts_with(b"--replace=")
                        || w.starts_with(b"-I");
                    if sets_repl && !self.repl.is_empty() {
                        return true;
                    }
                    match self.word.as_slice() {
                        b"-I" | b"-J" => self.repl_next = true,
                        b"--replace" => self.repl = b"{}".to_vec(),
                        w if w.starts_with(b"--replace=") => self.repl = w[10..].to_vec(),
                        w if w.starts_with(b"-I") => self.repl = w[2..].to_vec(),
                        _ => {}
                    }
                }
                self.clear_word();
                self.cmd_pos = true;
                self.skip_wrapper_arg = skip;
                return false;
            }
            if self.wrapper == WrapperKind::TimeoutDur {
                self.clear_word();
                self.cmd_pos = true;
                self.wrapper = WrapperKind::Generic;
                self.wrapper_end_flags = false;
                return false;
            }
            // wrapper の後ろの `=` を含む語は、クォートされていても env / sudo が代入として読む (シェルの代入ではないので is_assign_rhs にならない)。コマンド位置を次の語へ続ける
            if self.wrapper != WrapperKind::None && self.word.contains(&b'=') {
                self.clear_word();
                self.cmd_pos = true;
                return false;
            }
            if matches!(self.wrapper, WrapperKind::None | WrapperKind::Time)
                && !self.word_had_quotes
                && matches!(self.word.as_slice(), b"for" | b"select")
            {
                self.clear_word();
                self.cmd_pos = false;
                self.wrapper = WrapperKind::None;
                self.wrapper_end_flags = false;
                self.arg_mode = ArgMode::ForVar;
                self.for_var.clear();
                return false;
            }
            let wk = wrapper_of(base);
            if wk != WrapperKind::None {
                self.clear_word();
                self.cmd_pos = true;
                self.wrapper = wk;
                self.wrapper_end_flags = false;
                self.used_xargs |= wk == WrapperKind::Xargs;
                return false;
            }
            let is_find = base == b"find";
            let is_decl = matches!(base, b"declare" | b"typeset" | b"local");
            let arg_mode = match base {
                b"printf" => ArgMode::PrintfOpt,
                b"read" => ArgMode::ReadOpt,
                b"unset" => ArgMode::UnsetOpt,
                b"test" | b"[" => ArgMode::Test,
                b"wait" => ArgMode::WaitOpt,
                b"export" | b"readonly" => ArgMode::Assign,
                b"set" => ArgMode::SetOpt,
                _ => ArgMode::None,
            };
            self.clear_word();
            self.cmd_pos = false;
            self.decl_cmd = is_decl;
            self.decl_args = is_decl;
            self.decl_int = false;
            self.decl_lower = false;
            self.arg_mode = arg_mode;
            self.set_idx = 0;
            self.wrapper = WrapperKind::None;
            self.wrapper_end_flags = false;
            self.in_find |= is_find;
            return false;
        }
        if self.delim == Delim::ArrayAssign && self.arr_sub == ArrSub::Bad {
            return true;
        }
        // declare/typeset/local でクォートされた添字や非数字添字付き宣言名は算術評価されるため opaque にする
        if self.decl_args
            && !self.is_assign_rhs
            && self.word.contains(&b'[')
            && (self.word_had_quotes || !is_valid_assign_lhs(&self.word))
        {
            return true;
        }
        // declare/typeset/local の -n は nameref を作る。参照先の値は算術評価され
        // コマンド置換が実行されうるため、宣言時点で opaque に倒す。
        // オプション位置 (`--`・単独 `-`/`+`・非オプション語・代入語より前) のグロブ・ブレース展開も fail-closed にし、
        // shopt -s nullglob で 0 語に消滅しうる非代入のグロブ/ブラケット語では decl_cmd を落とさない。
        if self.decl_cmd {
            if self.is_assign_rhs {
                self.decl_cmd = false;
            } else {
                let has_glob_or_bracket = self.word_has_glob || self.word_has_bracket;
                let glob_may_dash = has_glob_or_bracket
                    && (self.word.starts_with(b"-")
                        || !self
                            .word
                            .first()
                            .is_some_and(|&b| is_ident_char_b(b) || b == b'+'));
                if (self.word.starts_with(b"-") && self.word[1..].contains(&b'n'))
                    || glob_may_dash
                    || self.brace_may_expand()
                {
                    return true;
                }
                if !has_glob_or_bracket {
                    if self.word.starts_with(b"+") && self.word[1..].contains(&b'i') {
                        self.decl_int = false;
                    } else if (self.word.starts_with(b"-") && self.word[1..].contains(&b'i'))
                        || ((self.word.starts_with(b"-") || self.word.starts_with(b"+"))
                            && self.word[1..].contains(&b'I'))
                    {
                        self.decl_int = true;
                    }
                    if self.word.starts_with(b"+") && self.word[1..].contains(&b'l') {
                        self.decl_lower = false;
                    } else if self.word.starts_with(b"-") && self.word[1..].contains(&b'l') {
                        self.decl_lower = true;
                    }
                }
                if !has_glob_or_bracket
                    && (self.word == b"--"
                        || self.word.len() <= 1
                        || !(self.word.starts_with(b"-") || self.word.starts_with(b"+")))
                {
                    self.decl_cmd = false;
                }
            }
        }
        if (self.decl_args || self.arg_mode == ArgMode::Assign)
            && !self.is_assign_rhs
            && self.brace_may_expand()
        {
            self.ifs_sep.join(DashVSub::UNKNOWN_IFS);
            self.ifs_may_empty = true;
            if self.record_brace_assigns(stack) {
                return true;
            }
        }
        if self.decl_args && !self.is_assign_rhs && self.word == b"IFS" {
            self.ifs_may_empty = true;
        }
        // -i (整数属性) の宣言は、純粋な整数リテラルへの代入のみ透明とし、識別子/展開/単独宣言は算術評価文脈として opaque にする
        if self.decl_args && self.decl_int {
            if self.is_assign_rhs {
                if !is_safe_int_rhs(&self.word, self.word_had_quotes, self.word_had_expansion) {
                    return true;
                }
            } else if !self.decl_cmd && self.word != b"--" {
                return true;
            } else if self.decl_cmd
                && self.word != b"--"
                && !(self.word.starts_with(b"-") || self.word.starts_with(b"+"))
            {
                return true;
            }
        }
        match self.arg_mode {
            ArgMode::None | ArgMode::Assign => {}
            ArgMode::PrintfOpt => {
                if let Some((opaque, next)) = printf_flag(
                    &self.word,
                    self.word_had_expansion,
                    self.word_has_glob,
                    self.word_has_bracket,
                    self.brace_may_expand(),
                ) {
                    if opaque {
                        return true;
                    }
                    if self.word == b"-vIFS" {
                        self.ifs_sep.join(DashVSub::UNKNOWN_IFS);
                        self.ifs_may_empty = true;
                    }
                    if let Some(name) = self.word.strip_prefix(b"-v").map(|n| n.to_vec()) {
                        self.record_tilde_env_if_match(&name);
                    }
                    self.arg_mode = next;
                } else if self.word_had_expansion
                    || self.word_has_glob
                    || self.word_has_bracket
                    || self.brace_may_expand()
                {
                    let dv = if self.brace_may_expand() {
                        self.word_dv_brace
                    } else {
                        self.word_dv
                    };
                    if self.word_has_glob
                        || dv.dash_v_bracket
                        || (self.word_has_bracket
                            && self.word.iter().filter(|&&b| b == b'[').count() >= 2)
                        || ((self.word_had_expansion || self.brace_may_expand())
                            && self.word.contains(&b'['))
                    {
                        return true;
                    }
                    if dv.dash_v {
                        self.record_all_tilde_envs();
                    }
                    self.ifs_sep.join(DashVSub::UNKNOWN_IFS);
                    self.ifs_may_empty = true;
                    self.arg_mode = ArgMode::PrintfMaybe;
                } else {
                    self.arg_mode = ArgMode::None;
                }
            }
            ArgMode::PrintfVar => {
                if self.var_arg_is_opaque() {
                    return true;
                }
                if self.word == b"IFS" {
                    self.ifs_sep.join(DashVSub::UNKNOWN_IFS);
                    self.ifs_may_empty = true;
                }
                let name = self.word.clone();
                self.record_tilde_env_if_match(&name);
                self.arg_mode = ArgMode::PrintfOpt;
            }
            ArgMode::PrintfMaybe => {
                if let Some((opaque, next)) = printf_flag(
                    &self.word,
                    self.word_had_expansion,
                    self.word_has_glob,
                    self.word_has_bracket,
                    self.brace_may_expand(),
                ) {
                    if opaque {
                        return true;
                    }
                    if self.word == b"-vIFS" {
                        self.ifs_sep.join(DashVSub::UNKNOWN_IFS);
                        self.ifs_may_empty = true;
                    }
                    if let Some(name) = self.word.strip_prefix(b"-v").map(|n| n.to_vec()) {
                        self.record_tilde_env_if_match(&name);
                    }
                    self.arg_mode = next;
                } else {
                    if self.var_arg_is_opaque() {
                        return true;
                    }
                    if self.word == b"IFS" {
                        self.ifs_sep.join(DashVSub::UNKNOWN_IFS);
                        self.ifs_may_empty = true;
                    }
                    let name = self.word.clone();
                    self.record_tilde_env_if_match(&name);
                    self.arg_mode = ArgMode::PrintfOpt;
                }
            }
            ArgMode::ReadOpt => {
                if self.word == b"--" {
                    self.arg_mode = ArgMode::ReadVars;
                } else if self.word.starts_with(b"-") && self.word.len() > 1 {
                    if self.word_had_expansion
                        || self.word_has_glob
                        || self.word_has_bracket
                        || self.brace_may_expand()
                    {
                        return true;
                    }
                    let Some(flag_arg) = check_read_flag(&self.word) else {
                        return true;
                    };
                    match flag_arg {
                        ReadFlagArg::SkipArg => self.arg_mode = ArgMode::ReadSkipArg,
                        ReadFlagArg::ArrVar => self.arg_mode = ArgMode::ReadArrVar,
                        ReadFlagArg::None => {
                            if let Some(name) =
                                read_attached_arr_var(&self.word).map(|n| n.to_vec())
                            {
                                if name == b"IFS" {
                                    self.ifs_sep.join(DashVSub::UNKNOWN_IFS);
                                    self.ifs_may_empty = true;
                                }
                                self.record_tilde_env_if_match(&name);
                            }
                        }
                    }
                } else {
                    if self.var_arg_is_opaque() {
                        return true;
                    }
                    if self.word == b"IFS" {
                        self.ifs_sep.join(DashVSub::UNKNOWN_IFS);
                        self.ifs_may_empty = true;
                    }
                    let name = self.word.clone();
                    self.record_tilde_env_if_match(&name);
                    self.arg_mode = ArgMode::ReadVars;
                }
            }
            ArgMode::ReadSkipArg => {
                if (!self.word_had_quotes && self.word_had_expansion)
                    || self.word_has_glob
                    || self.word_has_bracket
                    || self.brace_may_expand()
                {
                    return true;
                }
                self.arg_mode = ArgMode::ReadOpt;
            }
            ArgMode::ReadArrVar => {
                if self.var_arg_is_opaque() {
                    return true;
                }
                if self.word == b"IFS" {
                    self.ifs_sep.join(DashVSub::UNKNOWN_IFS);
                    self.ifs_may_empty = true;
                }
                let name = self.word.clone();
                self.record_tilde_env_if_match(&name);
                self.arg_mode = ArgMode::ReadOpt;
            }
            ArgMode::ReadVars => {
                if self.var_arg_is_opaque() {
                    return true;
                }
                if self.word == b"IFS" {
                    self.ifs_sep.join(DashVSub::UNKNOWN_IFS);
                    self.ifs_may_empty = true;
                }
                let name = self.word.clone();
                self.record_tilde_env_if_match(&name);
            }
            ArgMode::UnsetOpt => {
                if self.word == b"--" {
                    self.arg_mode = ArgMode::UnsetVars;
                } else if self.word.starts_with(b"-") && self.word.len() > 1 {
                    if self.word_had_expansion
                        || self.word_has_glob
                        || self.brace_may_expand()
                        || !self.word[1..].iter().all(|&b| matches!(b, b'f' | b'v' | b'n'))
                    {
                        return true;
                    }
                } else {
                    if self.var_arg_is_opaque() {
                        return true;
                    }
                    if self.word == b"IFS" {
                        self.ifs_may_empty = true;
                    }
                    self.arg_mode = ArgMode::UnsetVars;
                }
            }
            ArgMode::UnsetVars => {
                if self.var_arg_is_opaque() {
                    return true;
                }
                if self.word == b"IFS" {
                    self.ifs_may_empty = true;
                }
            }
            ArgMode::Test => {
                if self.word == b"-v" {
                    self.arg_mode = ArgMode::TestVar;
                } else if self.word_had_expansion && !is_test_binop(&self.word) {
                    self.arg_mode = ArgMode::TestMaybeOp;
                }
            }
            ArgMode::TestVar => {
                if self.var_arg_is_opaque() {
                    return true;
                }
                self.arg_mode = ArgMode::Test;
            }
            ArgMode::TestMaybeOp => {
                if self.word == b"-v" {
                    self.arg_mode = ArgMode::TestVar;
                } else {
                    if !is_test_binop(&self.word) && self.var_arg_is_opaque() {
                        return true;
                    }
                    self.arg_mode = ArgMode::Test;
                }
            }
            ArgMode::WaitOpt => {
                if let Some((opaque, next)) = wait_flag(
                    &self.word,
                    self.word_had_expansion,
                    self.word_has_glob,
                    self.brace_may_expand(),
                ) {
                    if opaque {
                        return true;
                    }
                    if self.word == b"-pIFS" {
                        self.ifs_may_empty = true;
                    }
                    self.arg_mode = next;
                } else if self.word_had_expansion || self.word_has_glob || self.brace_may_expand() {
                    // 展開・グロブで -p に化けうる語の直後は、次語が変数名として読まれうる
                    self.ifs_may_empty = true;
                    self.arg_mode = ArgMode::WaitMaybe;
                }
            }
            ArgMode::WaitVar => {
                if self.var_arg_is_opaque() {
                    return true;
                }
                if self.word == b"IFS" {
                    self.ifs_may_empty = true;
                }
                self.arg_mode = ArgMode::WaitOpt;
            }
            ArgMode::WaitMaybe => {
                if let Some((opaque, next)) = wait_flag(
                    &self.word,
                    self.word_had_expansion,
                    self.word_has_glob,
                    self.brace_may_expand(),
                ) {
                    if opaque {
                        return true;
                    }
                    if self.word == b"-pIFS" {
                        self.ifs_may_empty = true;
                    }
                    self.arg_mode = next;
                } else {
                    if self.var_arg_is_opaque() {
                        return true;
                    }
                    if self.word == b"IFS" {
                        self.ifs_may_empty = true;
                    }
                    self.arg_mode = ArgMode::WaitOpt;
                }
            }
            ArgMode::ForVar => {
                self.for_var = std::mem::take(&mut self.word);
                self.arg_mode = ArgMode::ForIn;
            }
            ArgMode::ForIn => {
                if !self.word_had_quotes && self.word == b"in" {
                    self.arg_mode = ArgMode::ForList;
                } else {
                    if !self.word_had_quotes && self.word == b"do" {
                        self.record_for_positional(stack);
                        self.cmd_pos = matches!(
                            self.delim,
                            Delim::Top | Delim::CmdSub | Delim::CaseBody
                        );
                    }
                    self.for_var.clear();
                    self.arg_mode = ArgMode::None;
                }
            }
            ArgMode::ForList => {
                let name = self.for_var.clone();
                if name == b"IFS" {
                    let is_dyn = self.word_had_dyn_exp
                        || self.word_has_glob
                        || self.word_has_bracket
                        || self.brace_may_expand();
                    let rhs = self.word.clone();
                    self.record_ifs_rhs(stack, false, is_dyn, &rhs);
                }
                let dv = if self.brace_may_expand() {
                    self.word_dv_brace
                } else {
                    self.word_dv
                };
                self.record_assign_var(&name, dv, false, false);
            }
            ArgMode::SetOpt => {
                if self.handle_set_opt() {
                    return true;
                }
            }
            ArgMode::SetOptArg(rem) => {
                let may_expand = self.word_had_expansion
                    || self.word_has_glob
                    || self.word_has_bracket
                    || self.brace_may_expand();
                if may_expand {
                    return true;
                }
                if self.word.starts_with(b"-") || self.word.starts_with(b"+") {
                    self.arg_mode = ArgMode::SetOpt;
                    if self.handle_set_opt() {
                        return true;
                    }
                } else if rem <= 1 {
                    self.arg_mode = ArgMode::SetOpt;
                } else {
                    self.arg_mode = ArgMode::SetOptArg(rem - 1);
                }
            }
            ArgMode::SetArgs => {
                if self.record_pos_arg() {
                    return true;
                }
            }
        }
        if self.in_find {
            let is_tilde_stack = (self.word.starts_with(b"~+") || self.word.starts_with(b"~-"))
                && is_digits_only(&self.word[2..]);
            let has_empty_brace_hyphen = self.word.windows(2).any(|w| w == b"}-")
                && self
                    .word
                    .windows(2)
                    .any(|w| matches!(w, b"{," | b",}" | b",,"));
            let has_brace_tilde = self
                .word
                .windows(2)
                .any(|w| matches!(w, b"{~" | b",~" | b"}~" | b"~{"));
            if is_find_exec_flag(&self.word) {
                self.clear_word();
                self.cmd_pos = true;
                self.find_in_expr = true;
                self.find_skip_args = 0;
                return false;
            }
            if !self.word_had_quotes
                && (matches!(self.word.as_slice(), b"~" | b"~-" | b"~+") || is_tilde_stack)
            {
                return true;
            }
            // `..` は bash の連番展開 (`-{e..e}xec` が `-exec` になる)。`,` と同じく展開で語が変わる印として扱う
            if self.word_has_brace
                && (self.word.contains(&b',') || self.word.windows(2).any(|w| w == b".."))
                && (self.word.starts_with(b"-")
                    || self.word.windows(2).any(|w| w == b"{-" || w == b",-")
                    || has_empty_brace_hyphen
                    || has_brace_tilde)
            {
                return true;
            }
            if self.find_skip_args > 0 {
                self.find_skip_args -= 1;
            } else {
                let is_expr_start = self.word.starts_with(b"-")
                    || matches!(self.word.as_slice(), b"!" | b"(" | b")");
                if (self.find_in_expr || is_expr_start)
                    && !self.repl.is_empty()
                    && self.word.windows(self.repl.len()).any(|w| w == self.repl)
                {
                    return true;
                }
                self.find_in_expr = true;
                self.find_skip_args = find_value_args(&self.word);
            }
        }
        if (self.decl_args || self.arg_mode == ArgMode::Assign) && self.is_assign_rhs {
            self.record_assign(stack);
        } else if self.delim == Delim::ArrayAssign && !self.arr_name.is_empty() {
            let name = self.arr_name.clone();
            let next_idx =
                self.arr_indexed || self.arr_sub == ArrSub::Done || self.arr_seen_elem;
            self.arr_seen_elem = true;
            self.arr_indexed = next_idx;
            let dv = if self.brace_may_expand() {
                self.word_dv_brace
            } else {
                self.word_dv
            };
            self.record_assign_var(&name, dv, next_idx, true);
        }
        if matches!(self.delim, Delim::CmdSub | Delim::CaseBody)
            && self.brace_may_expand()
            && self.arg_mode != ArgMode::ForList
        {
            self.sub_dv.merge(self.word_dv_brace_tilde);
            let toks: Vec<(u8, bool)> = self
                .word
                .iter()
                .copied()
                .zip(self.word_quoted.iter().copied())
                .collect();
            if let Some(words) = expand_brace_words(&toks) {
                let mut joined = DashVSub::default();
                for ew in words {
                    let mut w_dv = DashVSub::default();
                    for b in ew {
                        w_dv.feed_byte(b);
                    }
                    joined.join(w_dv);
                }
                self.sub_dv.merge(joined);
            }
        }
        self.clear_word();
        false
    }

    fn finish_redirect(&mut self, stack: &mut Vec<Frame>) -> bool {
        if !self.skip_redir_word && self.io_var_sub == IoVarSub::ClosedBrace {
            return true;
        }
        if !self.skip_redir_word
            && self.in_word
            && !self.word_had_quotes
            && (is_io_number(&self.word) || is_io_var(&self.word))
        {
            self.clear_word();
            false
        } else {
            self.finish_word(stack)
        }
    }
}

fn extract_assign_var_name(lhs_raw: &[u8]) -> &[u8] {
    let no_plus = lhs_raw.strip_suffix(b"+").unwrap_or(lhs_raw);
    match no_plus.iter().position(|&b| b == b'[') {
        Some(pos) => &no_plus[..pos],
        None => no_plus,
    }
}

fn lookup_assigned_var(cur: &Frame, stack: &[Frame], name: &[u8]) -> (DashVSub, bool) {
    let mut acc = DashVSub::default();
    let mut indexed = false;
    for f in stack.iter().chain(std::iter::once(cur)) {
        if let Some((_, dv, idx)) = f.assign_vars.iter().find(|(k, _, _)| k.as_slice() == name) {
            acc.join(*dv);
            indexed |= *idx;
        }
    }
    (acc, indexed)
}

fn lookup_ifs(cur: &Frame, stack: &[Frame]) -> (DashVSub, bool) {
    let mut sep = DashVSub::default();
    let mut may_empty = false;
    for f in stack.iter().chain(std::iter::once(cur)) {
        sep.join(f.ifs_sep);
        may_empty |= f.ifs_may_empty;
    }
    (sep, may_empty)
}

fn merge_tracked_dv(cur: &mut Frame, dv: DashVSub, in_sub_body: bool) {
    if dv.is_empty() {
        return;
    }
    cur.word_dv.merge(dv);
    cur.word_dv_brace.merge(dv);
    if in_sub_body {
        cur.sub_dv.merge(dv);
    }
}

fn note_dollar_var(cur: &mut Frame, stack: &[Frame], after: &[u8], in_sub_body: bool) {
    match after.first().copied() {
        Some(b'*') => {
            let pos_dv = lookup_assigned_var(cur, stack, b"*").0;
            let ifs_dv = lookup_ifs(cur, stack).0;
            merge_tracked_dv(cur, DashVSub::combine_both(pos_dv, ifs_dv), in_sub_body);
        }
        Some(b'@') => {
            let pos_dv = lookup_assigned_var(cur, stack, b"*").0;
            merge_tracked_dv(cur, pos_dv, in_sub_body);
        }
        Some(d) if (b'1'..=b'9').contains(&d) => {
            let dv = lookup_assigned_var(cur, stack, &[d]).0;
            merge_tracked_dv(cur, dv, in_sub_body);
        }
        _ => {
            if cur.assign_vars.is_empty() && stack.iter().all(|f| f.assign_vars.is_empty()) {
                return;
            }
            let name = read_ident(after);
            if name.is_empty() {
                return;
            }
            let (dv, _) = lookup_assigned_var(cur, stack, &name);
            merge_tracked_dv(cur, dv, in_sub_body);
        }
    }
}

fn normalize_param_lookup_name(name: &[u8]) -> &[u8] {
    if !name.is_empty() && name.iter().all(|b| b.is_ascii_digit()) {
        let pos = name.iter().position(|&b| b != b'0').unwrap_or(name.len());
        if pos < name.len() {
            return &name[pos..];
        }
    }
    name
}

fn pop_frame(cur: Frame, stack: &mut Vec<Frame>) -> Frame {
    match stack.pop() {
        Some(mut parent) => {
            let is_exp = matches!(
                cur.delim,
                Delim::CmdSub | Delim::Arith | Delim::ParamSub { .. }
            );
            let is_sub = matches!(cur.delim, Delim::CmdSub | Delim::ParamSub { .. });
            let parent_is_sub = matches!(
                parent.delim,
                Delim::CmdSub | Delim::ParamSub { .. } | Delim::CaseBody
            );
            let parent_in_double = parent.quote == Quote::Double
                || matches!(parent.delim, Delim::ParamSub { in_double: true });
            let is_split_exp = match cur.delim {
                Delim::CmdSub | Delim::Arith => !parent_in_double,
                Delim::ParamSub { in_double } => !in_double || cur.param_at_sub,
                _ => false,
            };
            let propagate_param_at = matches!(
                (&parent.delim, &cur.delim),
                (Delim::ParamSub { .. }, Delim::ParamSub { .. })
            ) && cur.param_at_sub;
            if is_sub {
                let var_dv = if matches!(cur.delim, Delim::ParamSub { .. })
                    && !cur.param_name.is_empty()
                {
                    let lookup_name = normalize_param_lookup_name(&cur.param_name);
                    lookup_assigned_var(&parent, stack, lookup_name).0
                } else {
                    DashVSub::default()
                };
                let ifs_dv = if matches!(cur.delim, Delim::ParamSub { .. }) && cur.param_star_sub {
                    lookup_ifs(&parent, stack).0
                } else {
                    DashVSub::default()
                };
                let dv = if matches!(cur.delim, Delim::ParamSub { .. }) {
                    DashVSub::combine_both(
                        DashVSub::combine_both(var_dv, ifs_dv),
                        cur.sub_dv,
                    )
                } else {
                    cur.sub_dv
                };
                parent.word_dv.merge(dv);
                parent.word_dv_brace.merge(dv);
                if parent_is_sub {
                    parent.sub_dv.merge(dv);
                }
            }
            match cur.delim {
                Delim::ParamSub { .. } => {
                    for (name, dv, idx) in cur.assign_vars {
                        parent.record_assign_var(&name, dv, idx, false);
                    }
                    parent.ifs_sep.join(cur.ifs_sep);
                    parent.ifs_may_empty |= cur.ifs_may_empty;
                    if cur.param_assign_op && cur.param_name == b"IFS" {
                        if cur.sub_has_dyn_exp {
                            parent.ifs_sep.join(DashVSub::UNKNOWN_IFS);
                            parent.ifs_may_empty = true;
                        } else {
                            let sep = DashVSub {
                                dash: cur.sub_dv.dash,
                                v: cur.sub_dv.v,
                                bracket: cur.sub_dv.bracket,
                                ..DashVSub::default()
                            };
                            parent.ifs_sep.join(sep);
                            if !cur.sub_seen_byte {
                                parent.ifs_may_empty = true;
                            }
                        }
                    }
                    if cur.param_assign_op && is_valid_ident(&cur.param_name) {
                        let assign_dv =
                            if is_tilde_env_var(&cur.param_name) && cur.sub_has_dyn_exp {
                                DashVSub::ALL
                            } else {
                                cur.sub_dv
                            };
                        let (prev, prev_indexed) =
                            lookup_assigned_var(&parent, stack, &cur.param_name);
                        let indexed = cur.param_seen_sub || prev_indexed;
                        let final_dv = if indexed {
                            DashVSub::combine_both(prev, assign_dv)
                        } else {
                            assign_dv
                        };
                        parent.record_assign_var(&cur.param_name, final_dv, indexed, false);
                    }
                }
                Delim::CaseBody | Delim::CasePattern => {
                    for (name, dv, idx) in cur.assign_vars {
                        parent.record_assign_var(&name, dv, idx, false);
                    }
                    parent.ifs_sep.join(cur.ifs_sep);
                    parent.ifs_may_empty |= cur.ifs_may_empty;
                    parent.pos_may_dyn |= cur.pos_may_dyn;
                    if matches!(parent.delim, Delim::CmdSub | Delim::CaseBody) {
                        parent.sub_dv.merge(cur.sub_dv);
                        parent.sub_has_dyn_exp |= cur.sub_has_dyn_exp;
                    }
                }
                Delim::ArrayAssign => {
                    let arr_idx = cur.arr_indexed || cur.arr_append;
                    for (name, dv, idx) in cur.assign_vars {
                        let (merged, prev_idx) = if cur.arr_append {
                            let (prev, pidx) = lookup_assigned_var(&parent, stack, &name);
                            (DashVSub::combine_both(prev, dv), pidx)
                        } else {
                            (dv, false)
                        };
                        parent.record_assign_var(&name, merged, idx || arr_idx || prev_idx, false);
                    }
                    parent.ifs_sep.join(cur.ifs_sep);
                    parent.ifs_may_empty |= cur.ifs_may_empty;
                    if cur.arr_name == b"IFS" {
                        parent.ifs_may_empty = true;
                    }
                }
                Delim::Cond => {
                    for (name, dv, idx) in cur.assign_vars {
                        parent.record_assign_var(&name, dv, idx, false);
                    }
                    parent.ifs_sep.join(cur.ifs_sep);
                    parent.ifs_may_empty |= cur.ifs_may_empty;
                }
                _ => {}
            }
            parent.in_word |= is_exp;
            parent.word_had_expansion |= is_exp;
            parent.word_had_dyn_exp |= is_exp;
            parent.word_had_split_exp |= is_split_exp;
            parent.param_at_sub |= propagate_param_at;
            if is_exp && parent_is_sub {
                parent.sub_has_dyn_exp = true;
            }
            if is_exp {
                parent.mark_arr_sub_other();
                parent.mark_io_var_non_sub_bad();
            }
            parent.pending_heredocs.extend(cur.pending_heredocs);
            parent
        }
        None => cur,
    }
}

fn scan_single_quoted(bs: &[u8]) -> Option<(&[u8], usize)> {
    let pos = bs.iter().position(|&b| b == b'\'')?;
    Some((&bs[..pos], pos + 1))
}

fn scan_double_quoted_heredoc(bs: &[u8]) -> Option<(&[u8], usize)> {
    for (idx, &b) in bs.iter().enumerate() {
        match b {
            b'"' => return Some((&bs[..idx], idx + 1)),
            b'\\' | b'$' | b'`' => return None,
            _ => {}
        }
    }
    None
}

fn parse_heredoc_delim(bs: &[u8]) -> Option<(Vec<u8>, bool, usize)> {
    let mut pos = bs.iter().position(|&b| !is_space_b(b)).unwrap_or(bs.len());
    let mut delim = Vec::new();
    let mut quoted = false;
    let mut started = false;
    while pos < bs.len() {
        match bs[pos..] {
            [b'\'', ref rest @ ..] => {
                let (chunk, adv) = scan_single_quoted(rest)?;
                delim.extend_from_slice(chunk);
                quoted = true;
                started = true;
                pos += 1 + adv;
            }
            [b'"', ref rest @ ..] => {
                let (chunk, adv) = scan_double_quoted_heredoc(rest)?;
                delim.extend_from_slice(chunk);
                quoted = true;
                started = true;
                pos += 1 + adv;
            }
            [b'\\', b, ..] => {
                if b == b'\n' || b == b'\r' {
                    return None;
                }
                delim.push(b);
                quoted = true;
                started = true;
                pos += 2;
            }
            [b'\\'] | [b'$', ..] | [b'`', ..] => return None,
            [b'#', ..] => {
                if !started {
                    return None;
                }
                delim.push(b'#');
                started = true;
                pos += 1;
            }
            [b, ..] => {
                if is_space_b(b) || is_sep_b(b) {
                    break;
                }
                delim.push(b);
                started = true;
                pos += 1;
            }
            [] => break,
        }
    }
    if delim.is_empty() {
        None
    } else {
        Some((delim, quoted, pos))
    }
}

fn split_line_count(bs: &[u8]) -> (&[u8], bool, usize) {
    match bs.iter().position(|&b| b == b'\n') {
        Some(pos) => (&bs[..pos], true, pos + 1),
        None => (bs, false, bs.len()),
    }
}

fn strip_leading_tabs(bs: &[u8]) -> &[u8] {
    let pos = bs.iter().position(|&b| b != b'\t').unwrap_or(bs.len());
    &bs[pos..]
}

fn unquoted_body_has_opaque(bs: &[u8]) -> bool {
    let mut i = 0;
    while i < bs.len() {
        match bs[i..] {
            [b'\\', b'\\', ..] => i += 2,
            [b'\\'] | [b'\\', b'\r'] => return true,
            [b'\\', _, ..] => i += 2,
            [b'$', b'(', ..] | [b'$', b'{', ..] | [b'$', b'[', ..] | [b'`', ..] => return true,
            [_, ..] => i += 1,
            [] => break,
        }
    }
    false
}

fn consume_heredocs(hs: &[Heredoc], bs: &[u8]) -> Option<usize> {
    let mut offset = 0;
    for hd in hs {
        loop {
            let cur_bs = &bs[offset..];
            let (line, has_nl, adv) = split_line_count(cur_bs);
            let cmp = if hd.strip_tabs {
                strip_leading_tabs(line)
            } else {
                line
            };
            offset += adv;
            if cmp == hd.delim.as_slice() {
                break;
            }
            if !has_nl {
                return None;
            }
            if !hd.quoted && unquoted_body_has_opaque(line) {
                return None;
            }
        }
    }
    Some(offset)
}

fn is_safe_array_subscript(bs: &[u8]) -> Option<usize> {
    match bs {
        [b'@', b']', ..] | [b'*', b']', ..] => Some(2),
        [d, ref rest @ ..] if d.is_ascii_digit() => {
            let digits = rest.iter().position(|&b| !b.is_ascii_digit())?;
            (rest[digits] == b']').then_some(1 + digits + 1)
        }
        _ => None,
    }
}

/// `${!...}` の `!` 直後に続くバイト列が間接展開ではなく安全な特殊展開
/// (`$!`・`${!#}`・`${!?}`・配列添字一覧 `${!arr[@]}` / `${!arr[*]}`) かどうかを判定する。
fn safe_bang_array_sub(rest: &[u8]) -> Option<u8> {
    let [first, tail @ ..] = rest else {
        return None;
    };
    if !is_ident_start_b(*first) {
        return None;
    }
    let idx = tail.iter().position(|&b| !is_ident_char_b(b))?;
    match &tail[idx..] {
        [b'[', sub @ (b'@' | b'*'), b']', b'}', ..] => Some(*sub),
        _ => None,
    }
}

fn is_safe_bang_param(rest: &[u8]) -> bool {
    match rest {
        // ${!}, ${!:0:1}, ${!:-default}, ${!-default}, ${!=val}, ${!+alt} ($! の展開)
        [b'}' | b':' | b'-' | b'=' | b'+', ..] => true,
        // ${!#}, ${!#:0:1}, ${!?}, ${!?:0:1} ($# / $? が指す位置引数の文字列展開で配列添字評価は起きない)
        [b'#' | b'?', b':' | b'}', ..] => true,
        // ${!arr[@]} / ${!arr[*]} (配列のキー列挙。修飾子を伴う ${!arr[@]+x} 等は間接展開になるため `}` 直後のみ許可)
        _ => safe_bang_array_sub(rest).is_some(),
    }
}

fn is_tilde_env_var(name: &[u8]) -> bool {
    matches!(name, b"HOME" | b"OLDPWD" | b"PWD")
}

fn read_attached_arr_var(flag: &[u8]) -> Option<&[u8]> {
    let rest = flag.strip_prefix(b"-")?;
    for (idx, &b) in rest.iter().enumerate() {
        match b {
            b'e' | b'r' | b's' => {}
            b'a' => return Some(&rest[idx + 1..]),
            _ => return None,
        }
    }
    None
}

fn is_tilde_end(
    bs: &[u8],
    _in_assign_rhs: bool,
    in_param_sub: bool,
    in_brace: bool,
) -> bool {
    match skip_cont(bs).first().copied() {
        None => true,
        Some(b'/') | Some(b':') => true,
        Some(b) if is_space_b(b) || is_sep_b(b) => true,
        Some(b'}') => in_param_sub || in_brace,
        Some(b'{' | b',') => in_brace,
        _ => false,
    }
}

fn tilde_var_name(
    bs: &[u8],
    in_assign_rhs: bool,
    in_param_sub: bool,
    in_brace: bool,
) -> Option<&'static [u8]> {
    let after = skip_cont(bs);
    match after {
        [b'-', ref rest @ ..] if is_tilde_end(rest, in_assign_rhs, in_param_sub, in_brace) => {
            Some(b"OLDPWD")
        }
        [b'+', ref rest @ ..] if is_tilde_end(rest, in_assign_rhs, in_param_sub, in_brace) => {
            Some(b"PWD")
        }
        _ if is_tilde_end(after, in_assign_rhs, in_param_sub, in_brace) => Some(b"HOME"),
        _ => None,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BraceQuote {
    None,
    Single,
    Double,
    AnsiC,
}

fn scan_brace_tokens(bs: &[u8], stop_at_brace_end: bool) -> Vec<(u8, bool)> {
    let mut out = Vec::new();
    let mut quote = BraceQuote::None;
    let mut had_quote_byte = false;
    let mut brace_depth = 0usize;
    let mut ctx_stack: Vec<(u8, BraceQuote)> = Vec::new();
    let mut i = 0usize;
    while i < bs.len() {
        match quote {
            BraceQuote::Single => {
                if bs[i] == b'\'' {
                    quote = BraceQuote::None;
                    if ctx_stack.is_empty() && !had_quote_byte {
                        out.push((0, true));
                    }
                } else {
                    if ctx_stack.is_empty() {
                        out.push((bs[i], true));
                    }
                    had_quote_byte = true;
                }
                i += 1;
            }
            BraceQuote::AnsiC => {
                if bs[i] == b'\\' && i + 1 < bs.len() {
                    if ctx_stack.is_empty() {
                        out.push((bs[i + 1], true));
                    }
                    had_quote_byte = true;
                    i += 2;
                } else if bs[i] == b'\'' {
                    quote = BraceQuote::None;
                    if ctx_stack.is_empty() && !had_quote_byte {
                        out.push((0, true));
                    }
                    i += 1;
                } else {
                    if ctx_stack.is_empty() {
                        out.push((bs[i], true));
                    }
                    had_quote_byte = true;
                    i += 1;
                }
            }
            BraceQuote::Double => match bs[i..] {
                [b'\\', b'\r', b'\n', ..] => i += 3,
                [b'\\', b'\n', ..] => i += 2,
                [b'\\', b, ..] => {
                    if ctx_stack.is_empty() {
                        out.push((b, true));
                    }
                    had_quote_byte = true;
                    i += 2;
                }
                [b'"', ..] => {
                    quote = BraceQuote::None;
                    if ctx_stack.is_empty() && !had_quote_byte {
                        out.push((0, true));
                    }
                    i += 1;
                }
                [b'$', b'(', ..] => {
                    if ctx_stack.is_empty() {
                        out.push((b'$', true));
                    }
                    ctx_stack.push((b')', BraceQuote::Double));
                    quote = BraceQuote::None;
                    had_quote_byte = true;
                    i += 2;
                }
                [b'$', b'{', ..] => {
                    if ctx_stack.is_empty() {
                        out.push((b'$', true));
                    }
                    ctx_stack.push((b'}', BraceQuote::Double));
                    quote = BraceQuote::None;
                    had_quote_byte = true;
                    i += 2;
                }
                [b, ..] => {
                    if ctx_stack.is_empty() {
                        out.push((b, true));
                    }
                    had_quote_byte = true;
                    i += 1;
                }
                [] => break,
            },
            BraceQuote::None if !ctx_stack.is_empty() => match bs[i..] {
                [b'\\', b'\r', b'\n', ..] => i += 3,
                [b'\\', b'\n', ..] => i += 2,
                [b'\\', _, ..] => i += 2,
                [b'\'', ..] => {
                    quote = BraceQuote::Single;
                    had_quote_byte = true;
                    i += 1;
                }
                [b'"', ..] => {
                    quote = BraceQuote::Double;
                    had_quote_byte = true;
                    i += 1;
                }
                [b'$', b'\'', ..] => {
                    quote = BraceQuote::AnsiC;
                    had_quote_byte = true;
                    i += 2;
                }
                [b'$', b'"', ..] => {
                    quote = BraceQuote::Double;
                    had_quote_byte = true;
                    i += 2;
                }
                [b'$', b'(', ..] => {
                    ctx_stack.push((b')', BraceQuote::None));
                    i += 2;
                }
                [b'$', b'{', ..] => {
                    ctx_stack.push((b'}', BraceQuote::None));
                    i += 2;
                }
                [b'(', ..] if ctx_stack.last().map(|x| x.0) == Some(b')') => {
                    ctx_stack.push((b')', BraceQuote::None));
                    i += 1;
                }
                [b'{', ..] if ctx_stack.last().map(|x| x.0) == Some(b'}') => {
                    ctx_stack.push((b'}', BraceQuote::None));
                    i += 1;
                }
                [b, ..] if ctx_stack.last().map(|x| x.0) == Some(b) => {
                    let (_, prev_q) = ctx_stack.pop().unwrap();
                    quote = prev_q;
                    had_quote_byte = true;
                    i += 1;
                }
                [_, ..] => i += 1,
                [] => break,
            },
            BraceQuote::None => match bs[i..] {
                [b'\\', b'\r', b'\n', ..] => i += 3,
                [b'\\', b'\n', ..] => i += 2,
                [b'\\', b, ..] => {
                    out.push((b, true));
                    i += 2;
                }
                [b'\\'] => break,
                [b'\'', ..] => {
                    quote = BraceQuote::Single;
                    had_quote_byte = false;
                    i += 1;
                }
                [b'"', ..] => {
                    quote = BraceQuote::Double;
                    had_quote_byte = false;
                    i += 1;
                }
                [b'$', b'\'', ..] => {
                    quote = BraceQuote::AnsiC;
                    had_quote_byte = false;
                    i += 2;
                }
                [b'$', b'"', ..] => {
                    quote = BraceQuote::Double;
                    had_quote_byte = false;
                    i += 2;
                }
                [b'$', b'(', ..] => {
                    out.push((b'$', true));
                    ctx_stack.push((b')', BraceQuote::None));
                    i += 2;
                }
                [b'$', b'{', ..] => {
                    out.push((b'$', true));
                    ctx_stack.push((b'}', BraceQuote::None));
                    i += 2;
                }
                [b, ..] if is_space_b(b) || is_sep_b(b) => break,
                [b, ..] if stop_at_brace_end && brace_depth == 0 && (b == b',' || b == b'}') => {
                    break;
                }
                [b'{', ..] => {
                    brace_depth += 1;
                    out.push((b'{', false));
                    i += 1;
                }
                [b'}', ..] => {
                    brace_depth = brace_depth.saturating_sub(1);
                    out.push((b'}', false));
                    i += 1;
                }
                [b, ..] => {
                    out.push((b, false));
                    i += 1;
                }
                [] => break,
            },
        }
    }
    out
}

#[derive(Clone, Copy, Default)]
struct BraceTilde {
    empty: bool,
    slash_or_colon: bool,
    home: bool,
    dash: bool,
    oldpwd: bool,
    plus: bool,
    pwd: bool,
}

impl BraceTilde {
    const EMPTY: Self = Self {
        empty: true,
        slash_or_colon: false,
        home: false,
        dash: false,
        oldpwd: false,
        plus: false,
        pwd: false,
    };
    const OTHER: Self = Self {
        empty: false,
        slash_or_colon: false,
        home: false,
        dash: false,
        oldpwd: false,
        plus: false,
        pwd: false,
    };
    const ALL: Self = Self {
        empty: true,
        slash_or_colon: true,
        home: true,
        dash: true,
        oldpwd: true,
        plus: true,
        pwd: true,
    };

    fn seq(self, b: Self) -> Self {
        Self {
            empty: self.empty && b.empty,
            slash_or_colon: self.slash_or_colon || (self.empty && b.slash_or_colon),
            home: self.home || (self.empty && b.home),
            dash: (self.dash && b.empty) || (self.empty && b.dash),
            oldpwd: self.oldpwd || (self.empty && b.oldpwd) || (self.dash && b.slash_or_colon),
            plus: (self.plus && b.empty) || (self.empty && b.plus),
            pwd: self.pwd || (self.empty && b.pwd) || (self.plus && b.slash_or_colon),
        }
    }

    fn join(self, b: Self) -> Self {
        Self {
            empty: self.empty || b.empty,
            slash_or_colon: self.slash_or_colon || b.slash_or_colon,
            home: self.home || b.home,
            dash: self.dash || b.dash,
            oldpwd: self.oldpwd || b.oldpwd,
            plus: self.plus || b.plus,
            pwd: self.pwd || b.pwd,
        }
    }
}

fn eval_brace_lit(toks: &[(u8, bool)]) -> BraceTilde {
    match toks {
        [] => BraceTilde::EMPTY,
        [(_, true), ..] => BraceTilde::OTHER,
        [(b'/' | b':', false), ..] => BraceTilde {
            slash_or_colon: true,
            ..BraceTilde::OTHER
        },
        [(b'-', false)] => BraceTilde {
            dash: true,
            ..BraceTilde::OTHER
        },
        [(b'-', false), (b'/' | b':', false), ..] => BraceTilde {
            oldpwd: true,
            ..BraceTilde::OTHER
        },
        [(b'+', false)] => BraceTilde {
            plus: true,
            ..BraceTilde::OTHER
        },
        [(b'+', false), (b'/' | b':', false), ..] => BraceTilde {
            pwd: true,
            ..BraceTilde::OTHER
        },
        _ => BraceTilde::OTHER,
    }
}

fn eval_brace_seq(toks: &[(u8, bool)], fuel: usize) -> BraceTilde {
    if fuel == 0 {
        return BraceTilde::ALL;
    }
    let Some((open, close)) = find_first_brace_group(toks) else {
        return eval_brace_lit(toks);
    };
    let pfx = eval_brace_lit(&toks[..open]);
    let inner = &toks[open + 1..close];
    let grp = if let Some(branches) = split_comma_branches(inner) {
        branches.into_iter().fold(BraceTilde::OTHER, |acc, br| {
            acc.join(eval_brace_seq(&br, fuel - 1))
        })
    } else {
        BraceTilde::OTHER
    };
    let sfx = eval_brace_seq(&toks[close + 1..], fuel - 1);
    pfx.seq(grp).seq(sfx)
}

fn brace_tilde_vars(bs: &[u8], in_outer_brace: bool) -> (bool, bool, bool) {
    let toks = scan_brace_tokens(bs, in_outer_brace);
    let res = eval_brace_seq(&toks, 64);
    (
        res.empty || res.slash_or_colon || res.home,
        res.dash || res.oldpwd,
        res.plus || res.pwd,
    )
}

fn merge_brace_tilde_dv(
    cur: &mut Frame,
    stack: &[Frame],
    after_tilde: &[u8],
    in_outer_brace: bool,
) {
    let after = skip_cont(after_tilde);
    if after.first() == Some(&b'{') {
        let (has_home, has_oldpwd, has_pwd) = brace_tilde_vars(after, in_outer_brace);
        let checks = [
            (has_home, b"HOME".as_slice()),
            (has_oldpwd, b"OLDPWD".as_slice()),
            (has_pwd, b"PWD".as_slice()),
        ];
        for (cond, name) in checks {
            if cond {
                let dv = lookup_assigned_var(cur, stack, name).0;
                cur.word_dv_brace.merge(dv);
                cur.word_dv_brace_tilde.merge(dv);
            }
        }
    } else if let Some(vname) = tilde_var_name(after_tilde, false, false, true) {
        let dv = lookup_assigned_var(cur, stack, vname).0;
        cur.word_dv_brace.merge(dv);
        cur.word_dv_brace_tilde.merge(dv);
    }
}

fn find_first_brace_group(w: &[(u8, bool)]) -> Option<(usize, usize)> {
    for i in 0..w.len() {
        if w[i] == (b'{', false) {
            let mut depth = 1usize;
            let mut has_sep = false;
            let mut j = i + 1;
            while j < w.len() {
                match w[j] {
                    (b'{', false) => depth += 1,
                    (b'}', false) => {
                        depth -= 1;
                        if depth == 0 {
                            if has_sep {
                                return Some((i, j));
                            }
                            break;
                        }
                    }
                    (b',', false) if depth == 1 => has_sep = true,
                    (b'.', false) if depth == 1 && j + 1 < w.len() && w[j + 1] == (b'.', false) => {
                        has_sep = true;
                        j += 1;
                    }
                    _ => {}
                }
                j += 1;
            }
        }
    }
    None
}

fn split_comma_branches(inner: &[(u8, bool)]) -> Option<Vec<Vec<(u8, bool)>>> {
    let mut depth = 0usize;
    let mut has_comma = false;
    for &(b, q) in inner {
        if q {
            continue;
        }
        match b {
            b'{' => depth += 1,
            b'}' => depth = depth.saturating_sub(1),
            b',' if depth == 0 => {
                has_comma = true;
                break;
            }
            _ => {}
        }
    }
    if !has_comma {
        return None;
    }
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut d = 0usize;
    for (idx, &(b, q)) in inner.iter().enumerate() {
        if q {
            continue;
        }
        match b {
            b'{' => d += 1,
            b'}' => d = d.saturating_sub(1),
            b',' if d == 0 => {
                out.push(inner[start..idx].to_vec());
                start = idx + 1;
            }
            _ => {}
        }
    }
    out.push(inner[start..].to_vec());
    Some(out)
}

fn parse_range_step(step_bytes: &[u8]) -> Option<usize> {
    let digits = step_bytes
        .strip_prefix(b"+")
        .or_else(|| step_bytes.strip_prefix(b"-"))
        .unwrap_or(step_bytes);
    if !is_digits_only(digits) || digits.len() > 4 {
        return None;
    }
    let n: usize = std::str::from_utf8(digits).ok()?.parse().ok()?;
    Some(n.max(1))
}

fn split_brace_branches(inner: &[(u8, bool)]) -> Option<Vec<Vec<(u8, bool)>>> {
    if let Some(comma_branches) = split_comma_branches(inner) {
        return Some(comma_branches);
    }
    if inner.iter().any(|&(_, q)| q) {
        return None;
    }
    let raw: Vec<u8> = inner.iter().map(|&(b, _)| b).collect();
    let pos1 = raw.windows(2).position(|w| w == b"..")?;
    let lhs = &raw[..pos1];
    let after1 = &raw[pos1 + 2..];
    let (rhs, step) = if let Some(pos2) = after1.windows(2).position(|w| w == b"..") {
        let rest = &after1[pos2 + 2..];
        if rest.windows(2).any(|w| w == b"..") {
            return None;
        }
        (
            &after1[..pos2],
            parse_range_step(rest)?,
        )
    } else {
        (after1, 1usize)
    };
    if lhs.len() == 1 && rhs.len() == 1 {
        let (a, z) = (lhs[0], rhs[0]);
        if (a.is_ascii_lowercase() && z.is_ascii_lowercase())
            || (a.is_ascii_uppercase() && z.is_ascii_uppercase())
        {
            let mut out = Vec::new();
            let mut cur = a as i32;
            let end = z as i32;
            let s = step as i32;
            if a <= z {
                while cur <= end {
                    out.push(vec![(cur as u8, false)]);
                    cur += s;
                }
            } else {
                while cur >= end {
                    out.push(vec![(cur as u8, false)]);
                    cur -= s;
                }
            }
            return Some(out);
        }
    }
    if is_digits_only(lhs) && is_digits_only(rhs) && lhs.len() <= 4 && rhs.len() <= 4 {
        let no_lead_zero = (lhs.len() == 1 || lhs[0] != b'0') && (rhs.len() == 1 || rhs[0] != b'0');
        if no_lead_zero {
            let n1: u32 = std::str::from_utf8(lhs).ok()?.parse().ok()?;
            let n2: u32 = std::str::from_utf8(rhs).ok()?.parse().ok()?;
            if n1.abs_diff(n2) / (step as u32) <= 32 {
                let mut out = Vec::new();
                let mut cur = n1 as i64;
                let end = n2 as i64;
                let s = step as i64;
                if n1 <= n2 {
                    while cur <= end {
                        out.push(cur.to_string().into_bytes().into_iter().map(|b| (b, false)).collect());
                        cur += s;
                    }
                } else {
                    while cur >= end {
                        out.push(cur.to_string().into_bytes().into_iter().map(|b| (b, false)).collect());
                        cur -= s;
                    }
                }
                return Some(out);
            }
        }
    }
    None
}

fn expand_brace_words(toks: &[(u8, bool)]) -> Option<Vec<Vec<u8>>> {
    let mut pending = vec![toks.to_vec()];
    let mut out = Vec::new();
    let mut expanded_any = false;
    for _ in 0..128 {
        if pending.is_empty() {
            return if expanded_any { Some(out) } else { None };
        }
        let w = pending.remove(0);
        if out.len() >= 64 {
            return None;
        }
        if let Some((open, close)) = find_first_brace_group(&w) {
            expanded_any = true;
            let branches = split_brace_branches(&w[open + 1..close])?;
            if out.len() + pending.len() + branches.len() > 64 {
                return None;
            }
            let pfx = &w[..open];
            let sfx = &w[close + 1..];
            let mut next = Vec::with_capacity(branches.len() + pending.len());
            for br in branches {
                let mut combined = Vec::with_capacity(pfx.len() + br.len() + sfx.len());
                combined.extend_from_slice(pfx);
                combined.extend_from_slice(&br);
                combined.extend_from_slice(sfx);
                next.push(combined);
            }
            next.extend(pending);
            pending = next;
        } else {
            out.push(w.into_iter().map(|(b, _)| b).collect());
        }
    }
    None
}

fn has_unquoted_assign_prefix(word: &[u8], word_quoted: &[bool]) -> bool {
    let Some(eq) = word.iter().position(|&b| b == b'=') else {
        return false;
    };
    if word_quoted.len() <= eq || word_quoted[..=eq].iter().any(|&q| q) {
        return false;
    }
    is_valid_assign_lhs(&word[..eq])
}

fn param_in_assign_rhs(stack: &[Frame]) -> bool {
    for f in stack.iter().rev() {
        if !matches!(f.delim, Delim::ParamSub { .. }) {
            return f.is_assign_rhs
                || (f.delim == Delim::ArrayAssign && f.arr_sub == ArrSub::Done);
        }
    }
    false
}

fn skip_cont(mut bs: &[u8]) -> &[u8] {
    loop {
        match bs {
            [b'\\', b'\r', b'\n', ref rest @ ..] => bs = rest,
            [b'\\', b'\n', ref rest @ ..] => bs = rest,
            _ => return bs,
        }
    }
}

fn handle_open_paren(cur: &mut Frame, stack: &mut Vec<Frame>) -> bool {
    if cur.in_arr_or_io_sub() {
        cur.add_word_byte(b'(', false);
        cur.paren_depth += 1;
        return false;
    }
    if cur.in_word
        && (cur.cmd_pos || cur.decl_cmd)
        && !cur.is_assign_rhs
        && matches!(cur.word.last(), Some(b'+' | b'@' | b'!' | b'*' | b'?'))
    {
        return true;
    }
    if cur.in_word && cur.is_assign_rhs && cur.word.last() == Some(&b'=') {
        if cur.decl_int {
            return true;
        }
        let lhs_raw = cur.word.strip_suffix(b"=").unwrap_or(&cur.word);
        let arr_append = lhs_raw.ends_with(b"+");
        let arr_name = extract_assign_var_name(lhs_raw).to_vec();
        let child_decl_lower = cur.decl_args && cur.decl_lower;
        cur.clear_word();
        cur.decl_cmd = false;
        cur.push_frame_carry_heredocs(stack, Delim::ArrayAssign);
        cur.arr_name = arr_name;
        cur.arr_append = arr_append;
        cur.decl_lower = child_decl_lower;
        return false;
    }
    if cur.delim == Delim::CasePattern {
        if !(!cur.in_word && cur.paren_depth == 0) {
            cur.clear_word();
            cur.paren_depth += 1;
        }
        return false;
    }
    if cur.finish_word(stack) {
        return true;
    }
    if cur.delim == Delim::Cond {
        cur.paren_depth += 1;
        cur.arg_mode = ArgMode::None;
    } else {
        cur.reset_cmd();
        cur.paren_depth += 1;
    }
    false
}

/// コマンド位置に静的断定できない展開・行継続・グロブ・不透明コマンドがあれば true を返す。
fn is_opaque(bs: &[u8]) -> bool {
    let mut cur = Frame::fresh(Delim::Top);
    let mut stack: Vec<Frame> = Vec::new();
    let mut i = 0;
    while i < bs.len() {
        match cur.quote {
            Quote::Comment => match bs[i..] {
                [b'\n', ..] => {
                    if cur.used_xargs && cur.wrapper != WrapperKind::None {
                        return true;
                    }
                    cur.reset_cmd_on_newline();
                    cur.quote = Quote::None;
                    i += 1;
                    if !cur.pending_heredocs.is_empty() {
                        let Some(consumed) = consume_heredocs(&cur.pending_heredocs, &bs[i..])
                        else {
                            return true;
                        };
                        cur.pending_heredocs.clear();
                        i += consumed;
                    }
                }
                [_, ..] => i += 1,
                [] => break,
            },
            Quote::Single => match bs[i..] {
                [b'\'', ..] => {
                    cur.quote = Quote::None;
                    cur.in_word = true;
                    i += 1;
                }
                [b, ..] => {
                    cur.add_word_byte(b, true);
                    i += 1;
                }
                [] => break,
            },
            Quote::AnsiC => match bs[i..] {
                [b'\\'] => return true,
                [b'\\', ref rest @ ..] => {
                    let (decoded, consumed) = decode_ansi_c_escape(rest);
                    for b in decoded {
                        if b == 0 {
                            cur.quote = Quote::AnsiCNul;
                            break;
                        }
                        cur.add_word_byte(b, true);
                    }
                    i += 1 + consumed;
                }
                [b'\'', ..] => {
                    cur.quote = Quote::None;
                    cur.in_word = true;
                    i += 1;
                }
                [0, ..] => {
                    cur.quote = Quote::AnsiCNul;
                    i += 1;
                }
                [b, ..] => {
                    cur.add_word_byte(b, true);
                    i += 1;
                }
                [] => break,
            },
            Quote::AnsiCNul => match bs[i..] {
                [b'\\'] => return true,
                [b'\\', ref rest @ ..] => {
                    let (_, consumed) = decode_ansi_c_escape(rest);
                    i += 1 + consumed;
                }
                [b'\'', ..] => {
                    cur.quote = Quote::None;
                    cur.in_word = true;
                    i += 1;
                }
                [_, ..] => i += 1,
                [] => break,
            },
            Quote::Double => match bs[i..] {
                [b'\\', b'\r', b'\n', ..] => {
                    if cur.is_cmd_word_cont() {
                        return true;
                    }
                    i += 3;
                }
                [b'\\', b'\n', ..] => {
                    if cur.is_cmd_word_cont() {
                        return true;
                    }
                    i += 2;
                }
                [b'\\', b, ..] => {
                    if matches!(b, b'"' | b'\\' | b'$' | b'`') {
                        cur.add_word_byte(b, true);
                    } else {
                        cur.add_word_byte(b'\\', true);
                        cur.add_word_byte(b, true);
                    }
                    i += 2;
                }
                [b'\\'] => return true,
                [b'"', ..] => {
                    cur.quote = Quote::None;
                    cur.in_word = true;
                    i += 1;
                }
                [b'$', ref rest @ ..] => {
                    let after = skip_cont(rest);
                    match after {
                        [b'(', ref rest2 @ ..] => {
                            let after2 = skip_cont(rest2);
                            if after2.first() == Some(&b'(') {
                                if cur.expands_head() {
                                    return true;
                                }
                                stack.push(cur);
                                cur = Frame::fresh(Delim::Arith);
                                i = bs.len() - after2.len() + 1;
                            } else {
                                if cur.expands_head() || (cur.in_find && !cur.skip_redir_word) {
                                    return true;
                                }
                                stack.push(cur);
                                cur = Frame::fresh(Delim::CmdSub);
                                i = bs.len() - after.len() + 1;
                            }
                        }
                        [b'{', ..] => {
                            if cur.expands_head() {
                                return true;
                            }
                            stack.push(cur);
                            cur = Frame::fresh(Delim::ParamSub { in_double: true });
                            i = bs.len() - after.len() + 1;
                        }
                        [b'[', ..] => return true,
                        _ => {
                            if after.first().is_some_and(|&c| is_dollar_var_char(c)) {
                                if cur.expands_head() {
                                    return true;
                                }
                                let in_sub = matches!(cur.delim, Delim::CmdSub | Delim::CaseBody)
                                    || (matches!(cur.delim, Delim::ParamSub { .. })
                                        && cur.param_seen_op);
                                note_dollar_var(&mut cur, &stack, after, in_sub);
                                cur.word_had_expansion = true;
                                cur.word_had_dyn_exp = true;
                                cur.sub_has_dyn_exp |= in_sub;
                                if after.first() == Some(&b'@') {
                                    if matches!(cur.delim, Delim::ParamSub { .. }) {
                                        cur.param_at_sub = true;
                                    } else {
                                        cur.word_had_split_exp = true;
                                    }
                                }
                                cur.mark_arr_sub_other();
                            }
                            cur.add_word_byte(b'$', true);
                            i += 1;
                        }
                    }
                }
                [b'`', ..] => return true,
                [b, ..] => {
                    cur.add_word_byte(b, true);
                    i += 1;
                }
                [] => break,
            },
            Quote::None if cur.delim == Delim::Arith => match bs[i..] {
                [b'\\', b'\r', b'\n', ..] => i += 3,
                [b'\\', b'\n', ..] => i += 2,
                [b'$', ref rest @ ..] => {
                    let after = skip_cont(rest);
                    match after {
                        [b'(', ref rest2 @ ..] => {
                            let after2 = skip_cont(rest2);
                            if after2.first() == Some(&b'(') {
                                stack.push(cur);
                                cur = Frame::fresh(Delim::Arith);
                                i = bs.len() - after2.len() + 1;
                            } else {
                                stack.push(cur);
                                cur = Frame::fresh(Delim::CmdSub);
                                i = bs.len() - after.len() + 1;
                            }
                        }
                        _ => return true,
                    }
                }
                [b'(', ..] => {
                    cur.paren_depth += 1;
                    i += 1;
                }
                [b')', ref rest @ ..] => {
                    if cur.paren_depth > 0 {
                        cur.paren_depth -= 1;
                        i += 1;
                    } else {
                        let after = skip_cont(rest);
                        if after.first() == Some(&b')') {
                            cur = pop_frame(cur, &mut stack);
                            i = bs.len() - after.len() + 1;
                        } else {
                            i += 1;
                        }
                    }
                }
                [b, ..] => {
                    if matches!(b, b'$' | b'`' | b'\'' | b'"' | b'\\' | b'[') || is_ident_start_b(b)
                    {
                        return true;
                    }
                    i += 1;
                }
                [] => break,
            },
            Quote::None => {
                if let Delim::ParamSub { in_double } = cur.delim {
                    if cur.param_arith {
                        match bs[i..] {
                            [b'}', ..] => {
                                cur = pop_frame(cur, &mut stack);
                                i += 1;
                            }
                            [b, ..] => {
                                if matches!(b, b'$' | b'`' | b'\'' | b'"' | b'\\' | b'[' | b'{')
                                    || is_ident_start_b(b)
                                {
                                    return true;
                                }
                                i += 1;
                            }
                            [] => break,
                        }
                        continue;
                    }
                    match bs[i..] {
                        [b'\\', b'\r', b'\n', ..] => i += 3,
                        [b'\\', b'\n', ..] => i += 2,
                        [b'\\', b, ..] => {
                            if cur.param_seen_op {
                                cur.param_expect_op_char = false;
                                cur.note_sub_byte(b);
                                cur.advance_param_slash_non_slash();
                            }
                            i += 2;
                        }
                        [b'\\'] => return true,
                        [b'"', ..] => {
                            if cur.param_seen_op {
                                cur.advance_param_slash_non_slash();
                                cur.sub_after_colon = false;
                            }
                            cur.quote = Quote::Double;
                            i += 1;
                        }
                        [b'\'', ..] => {
                            if !in_double || cur.param_pattern {
                                if cur.param_seen_op {
                                    cur.advance_param_slash_non_slash();
                                    cur.sub_after_colon = false;
                                }
                                cur.quote = Quote::Single;
                                i += 1;
                            } else {
                                return true;
                            }
                        }
                        [b'$', ref rest @ ..] => {
                            if cur.param_seen_op {
                                cur.advance_param_slash_non_slash();
                                cur.sub_after_colon = false;
                            }
                            let after = skip_cont(rest);
                            match after {
                                [b'\'', ..] => {
                                    if !in_double || cur.param_pattern {
                                        cur.quote = Quote::AnsiC;
                                        i = bs.len() - after.len() + 1;
                                    } else {
                                        return true;
                                    }
                                }
                                [b'"', ..] => {
                                    cur.quote = Quote::Double;
                                    cur.sub_has_dyn_exp |= cur.param_seen_op;
                                    i = bs.len() - after.len() + 1;
                                }
                                [b'(', ref rest2 @ ..] => {
                                    let after2 = skip_cont(rest2);
                                    if after2.first() == Some(&b'(') {
                                        stack.push(cur);
                                        cur = Frame::fresh(Delim::Arith);
                                        i = bs.len() - after2.len() + 1;
                                    } else {
                                        stack.push(cur);
                                        cur = Frame::fresh(Delim::CmdSub);
                                        i = bs.len() - after.len() + 1;
                                    }
                                }
                                [b'{', ..] => {
                                    stack.push(cur);
                                    cur = Frame::fresh(Delim::ParamSub { in_double });
                                    i = bs.len() - after.len() + 1;
                                }
                                [b'[', ..] => return true,
                                _ => {
                                    let in_sub = cur.param_seen_op;
                                    note_dollar_var(&mut cur, &stack, after, in_sub);
                                    if in_sub
                                        && after.first().is_some_and(|&c| is_dollar_var_char(c))
                                    {
                                        cur.sub_has_dyn_exp = true;
                                    }
                                    if in_sub && after.first() == Some(&b'@') {
                                        cur.param_at_sub = true;
                                    }
                                    i += 1;
                                }
                            }
                        }
                        [b'`', ..] => return true,
                        [b'@', ref rest @ ..] => {
                            if skip_cont(rest).first() == Some(&b'P') {
                                return true;
                            }
                            if !cur.in_word && !cur.param_seen_op && !cur.param_is_len {
                                cur.param_name.push(b'*');
                                cur.param_at_sub = true;
                            }
                            if cur.param_seen_op {
                                cur.advance_param_slash_non_slash();
                                cur.sub_after_colon = false;
                            }
                            cur.in_word = true;
                            cur.param_seen_sub = true;
                            i += 1;
                        }
                        // ${!name} 等は name の値をパラメータ名として再評価し、a[$(...)] の添字で
                        // コマンド置換が実行されうる。演算子右辺 (${v:-!}) や安全な特殊形式は通す。
                        [b'!', ref rest @ ..] => {
                            let after = skip_cont(rest);
                            if !cur.in_word
                                && !cur.param_seen_op
                                && !is_safe_bang_param(after)
                            {
                                return true;
                            }
                            if !cur.in_word && !cur.param_seen_op {
                                cur.param_is_len = true;
                                if safe_bang_array_sub(after) == Some(b'@') {
                                    cur.param_at_sub = true;
                                }
                            }
                            if cur.param_seen_op {
                                cur.advance_param_slash_non_slash();
                                cur.sub_after_colon = false;
                            }
                            i += 1;
                        }
                        [b'}', ..] => {
                            cur = pop_frame(cur, &mut stack);
                            i += 1;
                        }
                        [b'[', ref rest @ ..] => {
                            if !cur.param_seen_op {
                                cur.param_seen_sub = true;
                                let after = skip_cont(rest);
                                let Some(consumed) = is_safe_array_subscript(after) else {
                                    return true;
                                };
                                if after.first() == Some(&b'*') && !cur.param_is_len {
                                    cur.param_star_sub = true;
                                }
                                if after.first() == Some(&b'@') && !cur.param_is_len {
                                    cur.param_at_sub = true;
                                }
                                i = bs.len() - after.len() + consumed;
                            } else {
                                cur.param_expect_op_char = false;
                                cur.note_sub_byte(b'[');
                                cur.advance_param_slash_non_slash();
                                i += 1;
                            }
                        }
                        [b':', ref rest @ ..] => {
                            if !cur.param_seen_op {
                                let next_ch = skip_cont(rest).first().copied();
                                let has_op_char =
                                    matches!(next_ch, Some(b'-' | b'=' | b'?' | b'+'));
                                cur.param_seen_op = true;
                                cur.param_arith = !has_op_char;
                                cur.param_expect_op_char = has_op_char;
                                cur.param_assign_op = next_ch == Some(b'=');
                            } else {
                                cur.param_expect_op_char = false;
                                cur.note_sub_byte(b':');
                                cur.advance_param_slash_non_slash();
                            }
                            i += 1;
                        }
                        [b, ..] => {
                            let is_pat_op = matches!(b, b'/' | b'%' | b'^' | b',' | b'#');
                            let is_op = is_pat_op || matches!(b, b'-' | b'+' | b'=' | b'?');
                            let is_special_param = matches!(b, b'?' | b'-' | b'@' | b'*' | b'$');
                            let enter_op = !cur.param_seen_op && cur.in_word && is_op;
                            if cur.param_seen_op {
                                if cur.param_expect_op_char {
                                    cur.param_expect_op_char = false;
                                } else {
                                    let in_rhs = param_in_assign_rhs(&stack);
                                    let is_repl_tilde = cur.param_slash == ParamSlash::ReplStart;
                                    let is_start_tilde = !in_double && !cur.sub_seen_byte;
                                    let is_colon_tilde = !in_double
                                        && !cur.param_pattern
                                        && in_rhs
                                        && cur.sub_after_colon;
                                    if (is_start_tilde || is_repl_tilde || is_colon_tilde)
                                        && b == b'~'
                                    {
                                        cur.sub_has_dyn_exp = true;
                                        if let Some(vname) =
                                            tilde_var_name(&bs[i + 1..], in_rhs, true, false)
                                        {
                                            let dv = lookup_assigned_var(&cur, &stack, vname).0;
                                            cur.sub_dv.merge(dv);
                                        }
                                    }
                                    cur.note_sub_byte(b);
                                    cur.advance_param_slash_byte(b);
                                }
                            } else if !cur.in_word && b == b'#' {
                                cur.param_is_len = true;
                            } else if !enter_op
                                && !cur.param_seen_sub
                                && !cur.param_is_len
                                && (is_ident_char_b(b) || (!cur.in_word && b == b'*'))
                            {
                                cur.param_name.push(b);
                            }
                            if enter_op && b == b'=' {
                                cur.param_assign_op = true;
                            }
                            if enter_op && b == b'/' {
                                cur.param_slash = ParamSlash::First;
                            }
                            if !cur.param_seen_op
                                && !enter_op
                                && !cur.in_word
                                && !cur.param_is_len
                                && b == b'*'
                            {
                                cur.param_star_sub = true;
                            }
                            cur.param_seen_op |= enter_op;
                            cur.param_pattern |= enter_op && is_pat_op;
                            cur.in_word |= is_ident_char_b(b) || is_special_param;
                            i += 1;
                        }
                        [] => break,
                    }
                    continue;
                }
                match bs[i..] {
                    [b'\\', b'\r', b'\n', ..] => {
                        if cur.is_cmd_word_cont() {
                            return true;
                        }
                        i += 3;
                    }
                    [b'\\', b'\n', ..] => {
                        if cur.is_cmd_word_cont() {
                            return true;
                        }
                        i += 2;
                    }
                    [b'\\', b, ..] => {
                        cur.add_word_byte(b, true);
                        i += 2;
                    }
                    [b'\\'] => return true,
                    [b'\'', ..] => {
                        cur.mark_arr_sub_other();
                        cur.mark_io_var_non_sub_bad();
                        cur.quote = Quote::Single;
                        cur.in_word = true;
                        cur.word_had_quotes = true;
                        i += 1;
                    }
                    [b'"', ..] => {
                        cur.mark_arr_sub_other();
                        cur.mark_io_var_non_sub_bad();
                        cur.quote = Quote::Double;
                        cur.in_word = true;
                        cur.word_had_quotes = true;
                        i += 1;
                    }
                    [b'$', ref rest @ ..] => {
                        let head_or_find =
                            cur.expands_head() || (cur.in_find && !cur.skip_redir_word);
                        let after = skip_cont(rest);
                        match after {
                            [b'(', ref rest2 @ ..] => {
                                if head_or_find {
                                    return true;
                                }
                                let after2 = skip_cont(rest2);
                                if after2.first() == Some(&b'(') {
                                    stack.push(cur);
                                    cur = Frame::fresh(Delim::Arith);
                                    i = bs.len() - after2.len() + 1;
                                } else {
                                    stack.push(cur);
                                    cur = Frame::fresh(Delim::CmdSub);
                                    i = bs.len() - after.len() + 1;
                                }
                            }
                            [b'{', ..] => {
                                if head_or_find {
                                    return true;
                                }
                                stack.push(cur);
                                cur = Frame::fresh(Delim::ParamSub { in_double: false });
                                i = bs.len() - after.len() + 1;
                            }
                            [b'[', ..] => return true,
                            [b'\'', ..] => {
                                if head_or_find {
                                    return true;
                                }
                                cur.mark_arr_sub_other();
                                cur.mark_io_var_non_sub_bad();
                                cur.quote = Quote::AnsiC;
                                cur.in_word = true;
                                cur.word_had_quotes = true;
                                cur.word_had_expansion = true;
                                i = bs.len() - after.len() + 1;
                            }
                            [b'"', ..] => {
                                if head_or_find {
                                    return true;
                                }
                                cur.mark_arr_sub_other();
                                cur.mark_io_var_non_sub_bad();
                                cur.quote = Quote::Double;
                                cur.in_word = true;
                                cur.word_had_quotes = true;
                                cur.word_had_expansion = true;
                                cur.word_had_dyn_exp = true;
                                cur.sub_has_dyn_exp |=
                                    matches!(cur.delim, Delim::CmdSub | Delim::CaseBody);
                                i = bs.len() - after.len() + 1;
                            }
                            _ => {
                                if after.first().is_some_and(|&c| is_dollar_var_char(c)) {
                                    if head_or_find {
                                        return true;
                                    }
                                    let in_sub =
                                        matches!(cur.delim, Delim::CmdSub | Delim::CaseBody);
                                    note_dollar_var(&mut cur, &stack, after, in_sub);
                                    cur.word_had_expansion = true;
                                    cur.word_had_dyn_exp = true;
                                    cur.word_had_split_exp = true;
                                    cur.sub_has_dyn_exp |= in_sub;
                                    cur.mark_arr_sub_other();
                                    cur.mark_io_var_non_sub_bad();
                                }
                                cur.add_word_byte(b'$', false);
                                i += 1;
                            }
                        }
                    }
                    [b'`', ..] => return true,
                    [b'~', ..] => {
                        let in_rhs = cur.is_assign_rhs
                            || (cur.delim == Delim::ArrayAssign && cur.arr_sub == ArrSub::Done);
                        let is_arg_assign_like = cur.delim != Delim::ArrayAssign
                            && !cur.in_arr_sub_bracket()
                            && has_unquoted_assign_prefix(&cur.word, &cur.word_quoted);
                        let rhs_tilde_ctx = in_rhs || is_arg_assign_like;
                        let is_rhs_tilde = rhs_tilde_ctx
                            && matches!(cur.word.last(), Some(b'=' | b':'))
                            && cur.word_quoted.last() == Some(&false);
                        let brace_tilde_ctx = !cur.is_assign_rhs
                            && !cur.in_arr_sub_bracket()
                            && !cur.skip_redir_word
                            && (!cur.in_word
                                || (cur.word_has_brace
                                    && matches!(cur.word.last(), Some(b'{' | b',' | b'}'))
                                    && cur.word_quoted.last() == Some(&false)));
                        if !cur.in_word {
                            if cur.expands_head() {
                                return true;
                            }
                            cur.word_had_expansion = true;
                            cur.word_had_dyn_exp = true;
                        } else if is_rhs_tilde {
                            cur.word_had_dyn_exp = true;
                        }
                        if !cur.in_word || is_rhs_tilde {
                            if let Some(vname) =
                                tilde_var_name(&bs[i + 1..], rhs_tilde_ctx, false, false)
                            {
                                let dv = lookup_assigned_var(&cur, &stack, vname).0;
                                let in_sub = matches!(cur.delim, Delim::CmdSub | Delim::CaseBody);
                                merge_tracked_dv(&mut cur, dv, in_sub);
                            }
                        }
                        if brace_tilde_ctx {
                            let in_outer_brace = cur.in_word;
                            merge_brace_tilde_dv(&mut cur, &stack, &bs[i + 1..], in_outer_brace);
                        }
                        cur.add_word_byte(b'~', false);
                        i += 1;
                    }
                    [b'#', ..] => {
                        if !cur.in_word && cur.delim != Delim::Cond {
                            cur.quote = Quote::Comment;
                        } else {
                            cur.add_word_byte(b'#', false);
                        }
                        i += 1;
                    }
                    [b';', ref rest @ ..] => {
                        if cur.in_arr_sub_bracket() {
                            cur.add_word_byte(b';', false);
                            i += 1;
                            continue;
                        }
                        let after = skip_cont(rest);
                        match after {
                            [b';', ref rest2 @ ..] => {
                                if cur.finish_word(&mut stack)
                                    || cur.delim != Delim::CaseBody
                                    || cur.paren_depth > 0
                                    || (cur.used_xargs && cur.wrapper != WrapperKind::None)
                                {
                                    return true;
                                }
                                cur.reset_cmd();
                                cur.delim = Delim::CasePattern;
                                cur.cmd_pos = false;
                                let after2 = skip_cont(rest2);
                                i = if after2.first() == Some(&b'&') {
                                    bs.len() - after2.len() + 1
                                } else {
                                    bs.len() - after.len() + 1
                                };
                            }
                            [b'&', ..] => {
                                if cur.finish_word(&mut stack)
                                    || cur.delim != Delim::CaseBody
                                    || cur.paren_depth > 0
                                    || (cur.used_xargs && cur.wrapper != WrapperKind::None)
                                {
                                    return true;
                                }
                                cur.reset_cmd();
                                cur.delim = Delim::CasePattern;
                                cur.cmd_pos = false;
                                i = bs.len() - after.len() + 1;
                            }
                            _ => {
                                if cur.finish_word(&mut stack)
                                    || (cur.used_xargs && cur.wrapper != WrapperKind::None)
                                {
                                    return true;
                                }
                                if cur.arg_mode == ArgMode::ForIn {
                                    cur.record_for_positional(&stack);
                                }
                                cur.reset_cmd();
                                i += 1;
                            }
                        }
                    }
                    [b'&', ref rest @ ..] => {
                        if cur.in_arr_sub_bracket() {
                            cur.add_word_byte(b'&', false);
                            i += 1;
                            continue;
                        }
                        let after = skip_cont(rest);
                        match after {
                            [b'>', ref rest2 @ ..] => {
                                if cur.finish_word(&mut stack) {
                                    return true;
                                }
                                cur.skip_redir_word = true;
                                let after2 = skip_cont(rest2);
                                i = if after2.first() == Some(&b'>') {
                                    bs.len() - after2.len() + 1
                                } else {
                                    bs.len() - after.len() + 1
                                };
                            }
                            [b'&', ..] => {
                                if cur.finish_word(&mut stack)
                                    || (cur.used_xargs && cur.wrapper != WrapperKind::None)
                                {
                                    return true;
                                }
                                if cur.delim == Delim::Cond {
                                    cur.arg_mode = ArgMode::None;
                                } else {
                                    cur.reset_cmd();
                                }
                                i = bs.len() - after.len() + 1;
                            }
                            _ => {
                                if cur.finish_word(&mut stack)
                                    || (cur.used_xargs && cur.wrapper != WrapperKind::None)
                                {
                                    return true;
                                }
                                if cur.arg_mode == ArgMode::ForIn {
                                    cur.record_for_positional(&stack);
                                }
                                cur.reset_cmd();
                                i += 1;
                            }
                        }
                    }
                    [b'|', ref rest @ ..] => {
                        if cur.in_arr_sub_bracket() {
                            cur.add_word_byte(b'|', false);
                            i += 1;
                            continue;
                        }
                        let after = skip_cont(rest);
                        match after {
                            [b'&', ..] => {
                                if cur.finish_word(&mut stack)
                                    || (cur.used_xargs && cur.wrapper != WrapperKind::None)
                                {
                                    return true;
                                }
                                cur.reset_cmd();
                                i = bs.len() - after.len() + 1;
                            }
                            [b'|', ..] => {
                                if cur.finish_word(&mut stack)
                                    || (cur.used_xargs && cur.wrapper != WrapperKind::None)
                                {
                                    return true;
                                }
                                if cur.delim == Delim::Cond {
                                    cur.arg_mode = ArgMode::None;
                                } else {
                                    cur.reset_cmd();
                                }
                                i = bs.len() - after.len() + 1;
                            }
                            _ => {
                                if cur.finish_word(&mut stack)
                                    || (cur.used_xargs && cur.wrapper != WrapperKind::None)
                                {
                                    return true;
                                }
                                if cur.delim != Delim::CasePattern {
                                    cur.reset_cmd();
                                }
                                i += 1;
                            }
                        }
                    }
                    [b'\n', ..] => {
                        if cur.in_arr_sub_bracket() {
                            cur.add_word_byte(b'\n', false);
                            i += 1;
                            continue;
                        }
                        if cur.finish_word(&mut stack)
                            || (cur.used_xargs && cur.wrapper != WrapperKind::None)
                        {
                            return true;
                        }
                        cur.reset_cmd_on_newline();
                        i += 1;
                        if !cur.pending_heredocs.is_empty() {
                            let Some(consumed) = consume_heredocs(&cur.pending_heredocs, &bs[i..])
                            else {
                                return true;
                            };
                            cur.pending_heredocs.clear();
                            i += consumed;
                        }
                    }
                    [b'<', ref rest @ ..] => {
                        if cur.in_arr_sub_bracket() {
                            cur.add_word_byte(b'<', false);
                            i += 1;
                            continue;
                        }
                        let after = skip_cont(rest);
                        match after {
                            [b'<', ref rest2 @ ..] => {
                                if cur.finish_redirect(&mut stack)
                                    || matches!(cur.delim, Delim::Cond | Delim::CasePattern)
                                {
                                    return true;
                                }
                                let after2 = skip_cont(rest2);
                                match after2 {
                                    [b'<', ..] => {
                                        cur.skip_redir_word = true;
                                        i = bs.len() - after2.len() + 1;
                                    }
                                    [b'-', ref rest3 @ ..] => {
                                        let Some((delim, quoted, consumed)) =
                                            parse_heredoc_delim(rest3)
                                        else {
                                            return true;
                                        };
                                        cur.pending_heredocs.push(Heredoc {
                                            delim,
                                            strip_tabs: true,
                                            quoted,
                                        });
                                        i = bs.len() - rest3.len() + consumed;
                                    }
                                    _ => {
                                        let Some((delim, quoted, consumed)) =
                                            parse_heredoc_delim(after2)
                                        else {
                                            return true;
                                        };
                                        cur.pending_heredocs.push(Heredoc {
                                            delim,
                                            strip_tabs: false,
                                            quoted,
                                        });
                                        i = bs.len() - after2.len() + consumed;
                                    }
                                }
                            }
                            [b'(', ..] => {
                                if cur.is_assign_rhs {
                                    stack.push(cur);
                                    cur = Frame::fresh(Delim::CmdSub);
                                } else {
                                    if cur.finish_redirect(&mut stack) {
                                        return true;
                                    }
                                    let parent =
                                        std::mem::replace(&mut cur, Frame::fresh(Delim::CmdSub));
                                    stack.push(parent);
                                }
                                i = bs.len() - after.len() + 1;
                            }
                            [b'&' | b'>', ..] => {
                                if cur.finish_redirect(&mut stack) {
                                    return true;
                                }
                                cur.skip_redir_word = true;
                                i = bs.len() - after.len() + 1;
                            }
                            _ => {
                                if cur.finish_redirect(&mut stack) {
                                    return true;
                                }
                                cur.skip_redir_word = true;
                                i += 1;
                            }
                        }
                    }
                    [b'>', ref rest @ ..] => {
                        if cur.in_arr_sub_bracket() {
                            cur.add_word_byte(b'>', false);
                            i += 1;
                            continue;
                        }
                        let after = skip_cont(rest);
                        match after {
                            [b'(', ..] => {
                                if cur.is_assign_rhs {
                                    stack.push(cur);
                                    cur = Frame::fresh(Delim::CmdSub);
                                } else {
                                    if cur.finish_redirect(&mut stack) {
                                        return true;
                                    }
                                    let parent =
                                        std::mem::replace(&mut cur, Frame::fresh(Delim::CmdSub));
                                    stack.push(parent);
                                }
                                i = bs.len() - after.len() + 1;
                            }
                            [b'>' | b'&' | b'|', ..] => {
                                if cur.finish_redirect(&mut stack) {
                                    return true;
                                }
                                cur.skip_redir_word = true;
                                i = bs.len() - after.len() + 1;
                            }
                            _ => {
                                if cur.finish_redirect(&mut stack) {
                                    return true;
                                }
                                cur.skip_redir_word = true;
                                i += 1;
                            }
                        }
                    }
                    [b'(', ref rest @ ..] => {
                        if cur.in_arr_or_io_sub() {
                            cur.add_word_byte(b'(', false);
                            cur.paren_depth += 1;
                            i += 1;
                            continue;
                        }
                        let after = skip_cont(rest);
                        if after.first() == Some(&b'(') {
                            // 算術の `((` が語に直結する (`if((x))`・`time((x))`・`for((x;0;0))`) か、`for` の後ろ (cmd_pos が落ちている) に来る形は、
                            // x の算術評価で `a[$(…)]` が走るのに語境界を追えないので opaque にする。通常の `((` は cmd_pos かつ語の外
                            if (cur.in_word && cur.cmd_pos && !cur.is_assign_rhs)
                                || (!cur.in_word
                                    && !cur.cmd_pos
                                    && matches!(
                                        cur.delim,
                                        Delim::Top | Delim::CmdSub | Delim::CaseBody
                                    ))
                            {
                                return true;
                            }
                            if !cur.in_word && cur.cmd_pos {
                                stack.push(cur);
                                cur = Frame::fresh(Delim::Arith);
                                i = bs.len() - after.len() + 1;
                            } else {
                                if handle_open_paren(&mut cur, &mut stack) {
                                    return true;
                                }
                                i += 1;
                            }
                        } else {
                            if handle_open_paren(&mut cur, &mut stack) {
                                return true;
                            }
                            i += 1;
                        }
                    }
                    [b')', ..] => {
                        if cur.in_arr_or_io_sub() && cur.paren_depth > 0 {
                            cur.add_word_byte(b')', false);
                            cur.paren_depth -= 1;
                            i += 1;
                            continue;
                        }
                        if cur.finish_word(&mut stack) {
                            return true;
                        }
                        if cur.delim == Delim::CasePattern {
                            if cur.paren_depth > 0 {
                                cur.paren_depth -= 1;
                            } else {
                                cur.clear_word();
                                cur.delim = Delim::CaseBody;
                                cur.cmd_pos = true;
                            }
                        } else if cur.delim == Delim::ArrayAssign && cur.paren_depth == 0 {
                            cur = pop_frame(cur, &mut stack);
                        } else if cur.delim == Delim::CmdSub && cur.paren_depth == 0 {
                            if !cur.pending_heredocs.is_empty()
                                || (cur.used_xargs && cur.wrapper != WrapperKind::None)
                            {
                                return true;
                            }
                            cur = pop_frame(cur, &mut stack);
                        } else if cur.delim == Delim::Cond {
                            cur.paren_depth = cur.paren_depth.saturating_sub(1);
                            cur.arg_mode = ArgMode::None;
                        } else if cur.paren_depth == 0 {
                            return true;
                        } else {
                            if cur.used_xargs && cur.wrapper != WrapperKind::None {
                                return true;
                            }
                            cur.reset_cmd();
                            cur.paren_depth -= 1;
                        }
                        i += 1;
                    }
                    [b'{', ref rest @ ..] => {
                        if cur.in_arr_sub_bracket() {
                            cur.add_word_byte(b'{', false);
                            i += 1;
                            continue;
                        }
                        if !cur.in_word
                            && (cur.cmd_pos || cur.arg_mode == ArgMode::ForIn)
                            && skip_cont(rest)
                                .first()
                                .is_none_or(|&c| is_space_b(c) || is_sep_b(c))
                        {
                            if cur.arg_mode == ArgMode::ForIn {
                                cur.record_for_positional(&stack);
                            }
                            cur.reset_cmd();
                        } else {
                            cur.add_word_byte(b'{', false);
                            cur.word_has_glob |= cur.cmd_pos && !cur.is_assign_rhs;
                            cur.word_has_brace = true;
                            if cur.arg_mode == ArgMode::ForList
                                || cur.delim == Delim::ArrayAssign
                                || cur.decl_args
                                || cur.arg_mode == ArgMode::Assign
                            {
                                cur.word_dv_brace.merge(DashVSub::UNKNOWN_IFS);
                            }
                        }
                        i += 1;
                    }
                    [b'}', ..] => {
                        if cur.in_arr_sub_bracket() {
                            cur.add_word_byte(b'}', false);
                            i += 1;
                            continue;
                        }
                        if !cur.in_word && cur.cmd_pos {
                            cur.reset_cmd();
                        } else {
                            cur.add_word_byte(b'}', false);
                        }
                        i += 1;
                    }
                    [b'*', ..] | [b'?', ..] => {
                        let b = bs[i];
                        cur.add_word_byte(b, false);
                        let in_arr_elem =
                            cur.delim == Delim::ArrayAssign && !cur.in_arr_sub_bracket();
                        cur.word_has_glob |= (cur.cmd_pos
                            || cur.decl_cmd
                            || cur.arg_mode != ArgMode::None
                            || in_arr_elem)
                            && !cur.is_assign_rhs;
                        if cur.arg_mode == ArgMode::ForList || in_arr_elem {
                            let unk = if b == b'*' {
                                DashVSub::ALL
                            } else {
                                DashVSub::UNKNOWN_IFS
                            };
                            cur.word_dv.merge(unk);
                            cur.word_dv_brace.merge(unk);
                        }
                        i += 1;
                    }
                    [b'[', ..] => {
                        cur.add_word_byte(b'[', false);
                        let in_arr_elem =
                            cur.delim == Delim::ArrayAssign && !cur.in_arr_sub_bracket();
                        cur.word_has_bracket |= (cur.cmd_pos
                            || cur.decl_cmd
                            || cur.arg_mode != ArgMode::None
                            || in_arr_elem)
                            && !cur.is_assign_rhs;
                        if cur.arg_mode == ArgMode::ForList
                            || cur.delim == Delim::ArrayAssign
                        {
                            cur.word_dv.merge(DashVSub::UNKNOWN_IFS);
                            cur.word_dv_brace.merge(DashVSub::UNKNOWN_IFS);
                        }
                        i += 1;
                    }
                    [b, ..] if is_space_b(b) => {
                        if cur.in_arr_sub_bracket() {
                            cur.add_word_byte(b, false);
                        } else if cur.finish_word(&mut stack) {
                            return true;
                        }
                        i += 1;
                    }
                    [b, ..] => {
                        cur.add_word_byte(b, false);
                        i += 1;
                    }
                    [] => break,
                }
            }
        }
    }
    match cur.quote {
        Quote::Comment => {
            cur.delim != Delim::Top
                || cur.paren_depth > 0
                || !cur.pending_heredocs.is_empty()
                || (cur.used_xargs && cur.wrapper != WrapperKind::None)
        }
        Quote::Single | Quote::AnsiC | Quote::AnsiCNul | Quote::Double => true,
        Quote::None => match cur.delim {
            Delim::Arith | Delim::ParamSub { .. } => true,
            _ => {
                cur.finish_word(&mut stack)
                    || cur.delim != Delim::Top
                    || cur.paren_depth > 0
                    || !cur.pending_heredocs.is_empty()
                    || (cur.used_xargs && cur.wrapper != WrapperKind::None)
            }
        },
    }
}

fn select(entries: Vec<Entry>, input: &[u8]) -> Vec<Entry> {
    let command = serde_json::from_slice::<Input>(input)
        .ok()
        .and_then(|i| i.tool_input)
        .and_then(|t| t.command);
    let Some(Value::String(raw)) = command else {
        return entries;
    };
    if is_opaque(raw.as_bytes()) {
        return entries;
    }
    let stripped_quotes = strip_quotes(&raw);
    let stripped_cont = strip_command(&raw);
    let texts = [
        raw.as_str(),
        stripped_quotes.as_str(),
        stripped_cont.as_str(),
    ];
    entries
        .into_iter()
        .filter(|e| triggered(e, &texts))
        .collect()
}

struct Outcome {
    name: String,
    decision: Option<String>,
    reason: String,
    ctx: Option<String>,
    sys: Option<String>,
}

// 親が子を起動できないときの返り値。黙って通すと secret の検査等が fail-open になる
fn deny(reason: String) -> Option<String> {
    Some(
        json!({"hookSpecificOutput": {"hookEventName": "PreToolUse",
        "permissionDecision": "deny", "permissionDecisionReason": reason}})
        .to_string(),
    )
}

// panic (catch_unwind で deny 化) や早期 return でも secret を含みうる stdin 一時領域を残さないため Drop で削除する
struct TempDir(PathBuf);

impl TempDir {
    fn create(path: PathBuf) -> Option<Self> {
        std::os::unix::fs::DirBuilderExt::mode(&mut fs::DirBuilder::new(), 0o700)
            .create(&path)
            .ok()?;
        Some(Self(path))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ChildState {
    // 実行中または未 reap のゾンビ。reap 前は OS が PID を再利用しない
    Running(libc::pid_t),
    // timeout 側がプロセスグループへ SIGKILL を送った。wait 側の reap 待ち
    Killed,
    // wait 側が reap 済み。以後は PID 再利用がありうるため kill しない
    Reaped,
}

// wait による reap と timeout kill を同一ロックで直列化し、reap 済み (再利用されうる) PID への kill を構造的に防ぐ
struct ChildSlot {
    state: Mutex<ChildState>,
}

impl ChildSlot {
    fn new(pid: libc::pid_t) -> Self {
        Self {
            state: Mutex::new(ChildState::Running(pid)),
        }
    }

    // ロック内で先に Killed へ移してから pid > 1 のときだけ kill_fn を呼ぶ。解放前に reap されないため、kill 中に PID が再利用されない
    fn kill_if_running<F>(&self, kill_fn: F) -> bool
    where
        F: FnOnce(libc::pid_t),
    {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        match *state {
            ChildState::Running(pid) => {
                *state = ChildState::Killed;
                if pid > 1 {
                    kill_fn(pid);
                    true
                } else {
                    false
                }
            }
            ChildState::Killed | ChildState::Reaped => false,
        }
    }

    // ロック内で reap_fn を実行してから Reaped へ移す。解放前に kill_if_running が割り込まないため、reap 済み PID へは kill されない
    fn reap_with<F, T>(&self, reap_fn: F) -> T
    where
        F: FnOnce() -> T,
    {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let out = reap_fn();
        *state = ChildState::Reaped;
        out
    }

    // ロック内で非ブロッキング reap_fn を試み、回収完了 (Some) のときだけ Reaped へ移す。
    // 未完了 (None) 時は状態を保ってロックを解放し、ロック外待機中に kill_if_running とデッドロックしない
    fn try_reap_with<F, T>(&self, reap_fn: F) -> Option<T>
    where
        F: FnOnce() -> Option<T>,
    {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let out = reap_fn()?;
        *state = ChildState::Reaped;
        Some(out)
    }
}

// SIGCHLD が SIG_IGN や SA_NOCLDWAIT だと Linux が子を自動回収し waitid(WNOWAIT) のゾンビ保持が効かなくなるため SIG_DFL へ戻す
fn reset_sigchld_to_default() {
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = libc::SIG_DFL;
        sa.sa_flags = 0;
        libc::sigemptyset(&mut sa.sa_mask);
        let _ = libc::sigaction(libc::SIGCHLD, &sa, std::ptr::null_mut());
    }
}

// 孫を旧 PGID に残したまま子本体だけが別 PGID へ移動すると killpg が孫を殺して 0 を返すため、
// killpg の成否に関わらず続けて kill(pid, SIGKILL) も発行する。
// ChildSlot ロック保持下 (未 reap・PID 再利用不可) で呼ばれるため安全であり、
// 既に killpg 等で終了・ゾンビ化した子への kill は無害な no-op となる。
fn kill_group_and_child<G, P>(pid: libc::pid_t, killpg_fn: G, kill_fn: P)
where
    G: FnOnce(libc::pid_t) -> libc::c_int,
    P: FnOnce(libc::pid_t) -> libc::c_int,
{
    let _ = killpg_fn(pid);
    let _ = kill_fn(pid);
}

fn kill_child_process(pid: libc::pid_t) {
    kill_group_and_child(
        pid,
        |p| unsafe { libc::killpg(p, libc::SIGKILL) },
        |p| unsafe { libc::kill(p, libc::SIGKILL) },
    );
}

// WNOWAIT で終了だけ待ち、PID の回収 (reap) はロック内の child.wait() まで遅らせる。
// 戻り値: true = 子の終了を確認済み (未 reap のゾンビを保持中)、false = pid <= 0 または waitid 失敗 (終了未確認)
fn wait_exited_no_reap(pid: libc::pid_t) -> bool {
    if pid <= 0 {
        return false;
    }
    loop {
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        let rc = unsafe {
            libc::waitid(
                libc::P_PID,
                pid as libc::id_t,
                &mut info,
                libc::WEXITED | libc::WNOWAIT,
            )
        };
        if rc == 0 {
            return true;
        }
        if std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
            return false;
        }
    }
}

fn exit_status_to_child_status(res: std::io::Result<std::process::ExitStatus>) -> ChildStatus {
    match res {
        Ok(s) => match s.code() {
            Some(code) => ChildStatus::Exited(code),
            None => match s.signal() {
                Some(sig) => ChildStatus::Signaled(sig),
                None => ChildStatus::WaitFailed,
            },
        },
        Err(_) => ChildStatus::WaitFailed,
    }
}

fn wait_and_reap_child_status_with<W>(
    pid: libc::pid_t,
    slot: &ChildSlot,
    child: &mut std::process::Child,
    wait_fn: W,
) -> ChildStatus
where
    W: FnOnce(libc::pid_t) -> bool,
{
    if wait_fn(pid) {
        slot.reap_with(|| exit_status_to_child_status(child.wait()))
    } else {
        // 終了未確認のときにロックを保持したまま wait() すると kill_if_running とデッドロックするため、
        // ロック外で sleep しつつロック内で非ブロッキング try_wait() を回す
        loop {
            let done = slot.try_reap_with(|| match child.try_wait() {
                Ok(Some(s)) => Some(exit_status_to_child_status(Ok(s))),
                Ok(None) => None,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => None,
                Err(e) => Some(exit_status_to_child_status(Err(e))),
            });
            if let Some(st) = done {
                return st;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

#[cfg(test)]
fn wait_and_reap_child_with<W>(
    pid: libc::pid_t,
    slot: &ChildSlot,
    child: &mut std::process::Child,
    wait_fn: W,
) -> Option<i32>
where
    W: FnOnce(libc::pid_t) -> bool,
{
    match wait_and_reap_child_status_with(pid, slot, child, wait_fn) {
        ChildStatus::Exited(c) => Some(c),
        _ => None,
    }
}

// 猶予内に終了通知が届いた waiter だけ join し、猶予を超えた waiter (D 状態等) は detach して戻る
fn join_waiters_with_grace_with<T, F>(
    rx: &mpsc::Receiver<(usize, T)>,
    handles: &mut [Option<std::thread::JoinHandle<()>>],
    grace: Duration,
    mut on_msg: F,
) where
    F: FnMut(usize, T),
{
    let deadline = Instant::now() + grace;
    while handles.iter().any(Option::is_some) {
        let rem = deadline.saturating_duration_since(Instant::now());
        let msg = if rem.is_zero() {
            rx.try_recv().ok()
        } else {
            rx.recv_timeout(rem).ok()
        };
        let Some((i, val)) = msg else {
            break;
        };
        on_msg(i, val);
        if let Some(h) = handles.get_mut(i).and_then(Option::take) {
            let _ = h.join();
        }
    }
}

fn join_waiters_with_grace<T>(
    rx: &mpsc::Receiver<(usize, T)>,
    handles: &mut [Option<std::thread::JoinHandle<()>>],
    grace: Duration,
) {
    join_waiters_with_grace_with(rx, handles, grace, |_, _| {});
}

fn reap_killed_pid_briefly(pid: libc::pid_t, grace: Duration) {
    if pid <= 1 {
        return;
    }
    let deadline = Instant::now() + grace;
    loop {
        let mut status: libc::c_int = 0;
        let rc = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
        if rc > 0 {
            return;
        }
        if rc < 0 && std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
            return;
        }
        if Instant::now() >= deadline {
            return;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn is_valid_command_name(cmd: &str) -> bool {
    if cmd.is_empty() || cmd.contains('/') || cmd.contains('\0') {
        return false;
    }
    let mut comps = Path::new(cmd).components();
    matches!((comps.next(), comps.next()), (Some(Component::Normal(_)), None))
}

fn validate_entries(entries: &[Entry], path: &Path) -> Result<(), String> {
    if entries.is_empty() {
        return Err(format!(
            "bash-gates: {} の dispatched に via={PARENT} の子が無い。manifest を直してから再実行すること",
            path.display()
        ));
    }
    for e in entries {
        if !is_valid_command_name(&e.command) {
            return Err(format!(
                "bash-gates: {} の command ({:?}) が単一のファイル名ではない。manifest を直してから再実行すること",
                path.display(),
                e.command
            ));
        }
        if e.words.is_empty() && e.substrings.is_empty() {
            return Err(format!(
                "bash-gates: {} の {} にきっかけ語が無い (words と substrings が両方空)。manifest を直してから再実行すること",
                path.display(),
                e.command
            ));
        }
        if e.words.iter().any(String::is_empty) || e.substrings.iter().any(String::is_empty) {
            return Err(format!(
                "bash-gates: {} の {} の words / substrings に空文字が含まれている。manifest を直してから再実行すること",
                path.display(),
                e.command
            ));
        }
        if e.via == PARENT && (e.events.is_some() || e.targets.is_some()) {
            return Err(format!(
                "bash-gates: {} の {} に通知用の events / targets は指定できません",
                path.display(),
                e.command
            ));
        }
        if e.timeout == 0 || e.timeout > 300 {
            return Err(format!(
                "bash-gates: {} の {} の timeout ({}) が範囲外 (1..=300)。manifest を直してから再実行すること",
                path.display(),
                e.command,
                e.timeout
            ));
        }
        if e.via == PARENT
            && e.fail_mode == FailMode::FailOpen
            && !e
                .fail_mode_reason
                .as_deref()
                .is_some_and(|r| !r.trim().is_empty())
        {
            return Err(format!(
                "bash-gates: {} の {} は fail_mode=fail_open だが fail_mode_reason が空または未指定。manifest を直してから再実行すること",
                path.display(),
                e.command
            ));
        }
    }
    Ok(())
}

fn run(hooks: &Path, input: &[u8]) -> Option<String> {
    run_with_manifest(hooks, &manifest_path(hooks), input, run_children)
}

fn run_with_manifest<F>(hooks: &Path, path: &Path, input: &[u8], exec_children: F) -> Option<String>
where
    F: FnOnce(&Path, &Path, &Path, &[Entry]) -> Vec<Option<Outcome>>,
{
    let Ok(bytes) = fs::read(path) else {
        return deny(format!("bash-gates: {} を読めず、Bash の gate を起動できない。ファイルを直してから再実行すること", path.display()));
    };
    let manifest = match serde_json::from_slice::<Manifest>(&bytes) {
        Ok(m) => m,
        Err(err) if err.is_data() => {
            return deny(format!("bash-gates: {} の manifest 検証に失敗 ({err})。ファイルを直してから再実行すること", path.display()));
        }
        Err(_) => {
            return deny(format!("bash-gates: {} を読めず、Bash の gate を起動できない。ファイルを直してから再実行すること", path.display()));
        }
    };
    let entries: Vec<Entry> = manifest
        .dispatched
        .into_iter()
        .filter(|e| e.via == PARENT)
        .collect();
    if let Err(reason) = validate_entries(&entries, path) {
        return deny(reason);
    }
    let picked = select(entries, input);
    if picked.is_empty() {
        return None;
    }

    // stdin には command 全文 (secret を含みうる) が入るので本人だけが読める 0700 で作る
    let tmp_path = std::env::temp_dir().join(format!(
        "bash-gates.{}.{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    let stdin_path = tmp_path.join("in");
    let Some(tmp) = TempDir::create(tmp_path.clone()) else {
        return deny(format!("bash-gates: 一時領域 {} を作れず、Bash の gate を起動できない。TMPDIR と空き容量を確認すること", tmp_path.display()));
    };
    if fs::write(&stdin_path, input).is_err() {
        return deny(format!("bash-gates: 一時領域 {} を作れず、Bash の gate を起動できない。TMPDIR と空き容量を確認すること", tmp.path().display()));
    }
    let outcomes = exec_children(hooks, tmp.path(), &stdin_path, &picked);
    drop(tmp);
    merge(outcomes)
}

#[derive(Clone, Copy)]
enum ChildStatus {
    Pending,
    TimedOut,
    Exited(i32),
    Signaled(i32),
    WaitFailed,
}

fn fail_outcome(e: &Entry, name: String, detail: String) -> Option<Outcome> {
    if e.fail_mode == FailMode::FailOpen {
        return None;
    }
    Some(Outcome {
        reason: format!("bash-gates: {name} が異常終了したため拒否する ({detail})。fail_mode=fail_close"),
        name,
        decision: Some("deny".into()),
        ctx: None,
        sys: None,
    })
}

// derived struct の deserialize は JSON 配列も位置対応で受理するため、map (JSON object) のみを許可する
fn deserialize_object_only<'de, T, D>(d: D) -> Result<T, D::Error>
where
    T: Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    struct ObjectVisitor<T>(std::marker::PhantomData<T>);

    impl<'de, T: Deserialize<'de>> serde::de::Visitor<'de> for ObjectVisitor<T> {
        type Value = T;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a JSON object")
        }

        fn visit_map<A: serde::de::MapAccess<'de>>(self, map: A) -> Result<T, A::Error> {
            T::deserialize(serde::de::value::MapAccessDeserializer::new(map))
        }
    }

    d.deserialize_map(ObjectVisitor(std::marker::PhantomData))
}

struct ObjectOnly<T>(T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for ObjectOnly<T> {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        deserialize_object_only(d).map(Self)
    }
}

// Option<Value> のままだと serde が JSON null を None に潰すため、明示的な null を保持する
fn some_value<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Value>, D::Error> {
    Value::deserialize(d).map(Some)
}

fn some_hook_output<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<ChildHookOutput>, D::Error> {
    deserialize_object_only(d).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct ChildOutput {
    #[serde(default, deserialize_with = "some_hook_output")]
    hook_specific_output: Option<ChildHookOutput>,
    #[serde(default, deserialize_with = "some_value")]
    system_message: Option<Value>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct ChildHookOutput {
    #[serde(default, deserialize_with = "some_value")]
    hook_event_name: Option<Value>,
    #[serde(default, deserialize_with = "some_value")]
    permission_decision: Option<Value>,
    #[serde(default, deserialize_with = "some_value")]
    permission_decision_reason: Option<Value>,
    #[serde(default, deserialize_with = "some_value")]
    additional_context: Option<Value>,
}

// 機微情報や巨大ペイロードの反射を防ぐため、短い安全な ASCII トークンのみ値を表示する
fn describe_decision_value(dv: &Value) -> String {
    match dv {
        Value::String(s)
            if s.len() <= 16
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')) =>
        {
            format!("{s:?}")
        }
        Value::String(_) => "文字列 (表示対象外)".into(),
        Value::Null => "非文字列 (null)".into(),
        Value::Bool(_) => "非文字列 (boolean)".into(),
        Value::Number(_) => "非文字列 (number)".into(),
        Value::Array(_) => "非文字列 (array)".into(),
        Value::Object(_) => "非文字列 (object)".into(),
    }
}

fn expect_string(v: Option<Value>, field: &str) -> Result<Option<String>, String> {
    match v {
        None => Ok(None),
        Some(Value::String(s)) => Ok(Some(s)),
        Some(_) => Err(format!("{field} が文字列ではない")),
    }
}

fn parse_child_stdout(e: &Entry, name: String, out_path: &Path) -> Option<Outcome> {
    let Ok(bytes) = fs::read(out_path) else {
        return fail_outcome(e, name, "stdout の読取に失敗".into());
    };
    if bytes.iter().all(|b| b.is_ascii_whitespace()) {
        return None;
    }
    let parsed = match serde_json::from_slice::<ObjectOnly<ChildOutput>>(&bytes) {
        Ok(ObjectOnly(p)) => p,
        Err(err) if err.is_data() => {
            return fail_outcome(e, name, "stdout が許可された JSON 形式ではない".into());
        }
        Err(_) => {
            return fail_outcome(e, name, "stdout が JSON として読めない".into());
        }
    };
    let sys = match expect_string(parsed.system_message, "systemMessage") {
        Ok(s) => s.filter(|v| !v.is_empty()),
        Err(msg) => return fail_outcome(e, name, msg),
    };
    let (decision, reason, ctx) = match parsed.hook_specific_output {
        None => (None, String::new(), None),
        Some(h) => {
            if let Err(msg) = expect_string(h.hook_event_name, "hookEventName") {
                return fail_outcome(e, name, msg);
            }
            let decision = match h.permission_decision {
                None => None,
                Some(dv) => match dv.as_str() {
                    Some("deny") => Some("deny".to_string()),
                    Some("ask") => Some("ask".to_string()),
                    _ => {
                        let shown = describe_decision_value(&dv);
                        return fail_outcome(e, name, format!("未知の permissionDecision ({shown})"));
                    }
                },
            };
            let reason = match expect_string(h.permission_decision_reason, "permissionDecisionReason") {
                Ok(r) => r.unwrap_or_default(),
                Err(msg) => return fail_outcome(e, name, msg),
            };
            let ctx = match expect_string(h.additional_context, "additionalContext") {
                Ok(c) => c.filter(|v| !v.is_empty()),
                Err(msg) => return fail_outcome(e, name, msg),
            };
            (decision, reason, ctx)
        }
    };
    if decision.is_none() && ctx.is_none() && sys.is_none() {
        return fail_outcome(e, name, "有効な判定・通知を含まない JSON".into());
    }
    Some(Outcome {
        name,
        decision,
        reason,
        ctx,
        sys,
    })
}

fn run_children(hooks: &Path, tmp: &Path, stdin_path: &Path, picked: &[Entry]) -> Vec<Option<Outcome>> {
    run_children_with_log(
        hooks,
        tmp,
        stdin_path,
        picked,
        REAP_GRACE,
        |_i, task| std::thread::Builder::new().spawn(task),
        hook_log::hook_log_event,
    )
}

#[cfg(test)]
fn run_children_with<S>(
    hooks: &Path,
    tmp: &Path,
    stdin_path: &Path,
    picked: &[Entry],
    reap_grace: Duration,
    spawn_thread: S,
) -> Vec<Option<Outcome>>
where
    S: FnMut(usize, Box<dyn FnOnce() + Send>) -> std::io::Result<std::thread::JoinHandle<()>>,
{
    run_children_with_log(hooks, tmp, stdin_path, picked, reap_grace, spawn_thread, |_, _, _, _, _| {})
}

fn run_children_with_log<S, L>(
    hooks: &Path,
    tmp: &Path,
    stdin_path: &Path,
    picked: &[Entry],
    reap_grace: Duration,
    mut spawn_thread: S,
    mut log_event: L,
) -> Vec<Option<Outcome>>
where
    S: FnMut(usize, Box<dyn FnOnce() + Send>) -> std::io::Result<std::thread::JoinHandle<()>>,
    L: FnMut(&str, &str, &str, &str, &str),
{
    let mut cached_session: Option<String> = None;
    let mut log_abnormal = |name: &str, decision: &str, reason: &str| {
        let sid = cached_session.get_or_insert_with(|| extract_session_id(stdin_path));
        log_event(name, "PreToolUse", decision, reason, sid);
    };
    // 親環境で SIGCHLD が SIG_IGN 等だとゾンビ保持が無効化されるため、子起動前に SIG_DFL へ戻す
    reset_sigchld_to_default();
    let (tx, rx) = mpsc::channel();
    let start = Instant::now();
    let mut pending: Vec<(usize, libc::pid_t, Arc<ChildSlot>, Instant)> = Vec::new();
    let mut handles: Vec<Option<std::thread::JoinHandle<()>>> = (0..picked.len()).map(|_| None).collect();
    let mut statuses = vec![ChildStatus::Pending; picked.len()];
    let mut unspawned = vec![false; picked.len()];
    let mut thread_err: Option<(usize, String)> = None;

    for (i, e) in picked.iter().enumerate() {
        let Some(deadline) = start.checked_add(Duration::from_secs(e.timeout)) else {
            statuses[i] = ChildStatus::TimedOut;
            continue;
        };
        let spawned = (|| {
            Command::new(hooks.join(&e.command))
                .stdin(File::open(stdin_path).ok()?)
                .stdout(File::create(tmp.join(format!("{i}.out"))).ok()?)
                .stderr(File::create(tmp.join(format!("{i}.err"))).ok()?)
                // 孫 (sleep 等) が残ると一時領域や資源を握り続けるため、子ごとに独立プロセスグループ (pgid = pid) にする
                .process_group(0)
                .spawn()
                .ok()
        })();
        let Some(mut child) = spawned else {
            unspawned[i] = true;
            continue;
        };
        let pid = libc::pid_t::try_from(child.id()).unwrap_or(0);
        let slot = Arc::new(ChildSlot::new(pid));
        let waiter_slot = Arc::clone(&slot);
        let tx_child = tx.clone();
        let task: Box<dyn FnOnce() + Send> = Box::new(move || {
            let st = wait_and_reap_child_status_with(pid, &waiter_slot, &mut child, wait_exited_no_reap);
            let _ = tx_child.send((i, st));
        });
        match spawn_thread(i, task) {
            Ok(h) => {
                handles[i] = Some(h);
                pending.push((i, pid, slot, deadline));
            }
            Err(err) => {
                // 全子へ即時に SIGKILL を並列送出できるよう、当該子の短時間 reap 待機より先に既起動 pending 子群も kill する
                slot.kill_if_running(kill_child_process);
                for (_, _, prev_slot, _) in &pending {
                    prev_slot.kill_if_running(kill_child_process);
                }
                reap_killed_pid_briefly(pid, reap_grace);
                thread_err = Some((i, err.to_string()));
                break;
            }
        }
    }
    drop(tx);

    if let Some((err_idx, err_msg)) = thread_err {
        join_waiters_with_grace(&rx, &mut handles, reap_grace);
        drop(handles);
        let mut out = Vec::new();
        for (j, e) in picked.iter().enumerate().take(err_idx) {
            if unspawned[j] {
                let name = e.command.trim_end_matches(".sh").to_string();
                log_abnormal(&name, "deny", "spawn_failed");
                out.push(Some(Outcome {
                    name,
                    decision: Some("deny".into()),
                    reason: format!("bash-gates: {} を起動できない。ファイルの有無と実行権を確認すること", hooks.join(&e.command).display()),
                    ctx: None,
                    sys: None,
                }));
            }
        }
        let e = &picked[err_idx];
        let err_name = e.command.trim_end_matches(".sh").to_string();
        log_abnormal(&err_name, "deny", "monitor_spawn_failed");
        out.push(Some(Outcome {
            name: err_name,
            decision: Some("deny".into()),
            reason: format!(
                "bash-gates: {} の監視スレッドを起動できない: {err_msg}",
                hooks.join(&e.command).display()
            ),
            ctx: None,
            sys: None,
        }));
        return out;
    }

    while !pending.is_empty() {
        let next = pending.iter().map(|p| p.3).min().unwrap_or(start);
        match rx.recv_timeout(next.saturating_duration_since(Instant::now())) {
            Ok((i, st)) => {
                // timeout 等で既に確定した状態を後着の wait 結果 (SIGKILL 等) で上書きしない
                if matches!(statuses[i], ChildStatus::Pending) {
                    statuses[i] = st;
                }
                if let Some(pos) = pending.iter().position(|p| p.0 == i) {
                    pending.swap_remove(pos);
                }
                if let Some(h) = handles[i].take() {
                    let _ = h.join();
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                let now = Instant::now();
                pending.retain(|(i, pid, slot, deadline)| {
                    if *deadline <= now {
                        // 独立プロセスグループと子単体の双方へ SIGKILL を送る
                        // (既に reap 済みで kill_if_running が false のときは後着の wait 結果を優先する)
                        if slot.kill_if_running(kill_child_process) || *pid <= 1 {
                            statuses[*i] = ChildStatus::TimedOut;
                        }
                        return false;
                    }
                    true
                });
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    join_waiters_with_grace_with(&rx, &mut handles, reap_grace, |i, st| {
        if matches!(statuses[i], ChildStatus::Pending) {
            statuses[i] = st;
        }
    });
    drop(handles);

    picked
        .iter()
        .enumerate()
        .map(|(i, e)| {
            let name = e.command.trim_end_matches(".sh").to_string();
            // 起動すらできないのは親の故障なので fail_mode によらず deny
            if unspawned[i] {
                log_abnormal(&name, "deny", "spawn_failed");
                return Some(Outcome {
                    reason: format!(
                        "bash-gates: {} を起動できない。ファイルの有無と実行権を確認すること",
                        hooks.join(&e.command).display()
                    ),
                    name,
                    decision: Some("deny".into()),
                    ctx: None,
                    sys: None,
                });
            }
            match statuses[i] {
                ChildStatus::Exited(2) => Some(Outcome {
                    name,
                    decision: Some("deny".into()),
                    reason: fs::read_to_string(tmp.join(format!("{i}.err"))).unwrap_or_default(),
                    ctx: None,
                    sys: None,
                }),
                ChildStatus::Exited(0) => parse_child_stdout(e, name, &tmp.join(format!("{i}.out"))),
                ChildStatus::Exited(code) => fail_outcome(e, name, format!("終了コード {code}")),
                ChildStatus::TimedOut => {
                    let outcome = fail_outcome(e, name.clone(), format!("timeout ({}秒)", e.timeout));
                    let decision = if outcome.is_some() { "deny" } else { "allow" };
                    log_abnormal(&name, decision, &format!("timeout:{}s", e.timeout));
                    outcome
                }
                ChildStatus::Signaled(sig) => {
                    let outcome = fail_outcome(e, name.clone(), format!("signal {sig} で終了"));
                    let decision = if outcome.is_some() { "deny" } else { "allow" };
                    log_abnormal(&name, decision, &format!("signal:{sig}"));
                    outcome
                }
                ChildStatus::WaitFailed | ChildStatus::Pending => {
                    fail_outcome(e, name, "終了コードを取得できない".into())
                }
            }
        })
        .collect()
}

// 同じ理由文は 1 つにまとめ、複数残れば子の名前を見出しにして連結する
fn joined(xs: &[&Outcome]) -> String {
    let mut uniq: Vec<&Outcome> = Vec::new();
    for x in xs {
        if !uniq.iter().any(|u| u.reason == x.reason) {
            uniq.push(x);
        }
    }
    if uniq.len() == 1 {
        return uniq[0].reason.clone();
    }
    uniq.iter()
        .map(|u| format!("[{}]\n{}", u.name, u.reason))
        .collect::<Vec<_>>()
        .join("\n\n")
}

fn merge(outcomes: Vec<Option<Outcome>>) -> Option<String> {
    let rs: Vec<Outcome> = outcomes.into_iter().flatten().collect();
    let pick = |d: &str| {
        rs.iter()
            .filter(|r| r.decision.as_deref() == Some(d))
            .collect::<Vec<_>>()
    };
    let (deny, ask) = (pick("deny"), pick("ask"));
    let ctx = rs
        .iter()
        .filter_map(|r| r.ctx.as_deref())
        .collect::<Vec<_>>()
        .join("\n\n");
    let sys = rs
        .iter()
        .filter_map(|r| r.sys.as_deref())
        .collect::<Vec<_>>()
        .join("\n\n");

    let mut h = json!({"hookEventName": "PreToolUse"});
    if !deny.is_empty() {
        h["permissionDecision"] = "deny".into();
        h["permissionDecisionReason"] = joined(&deny).into();
    } else if !ask.is_empty() {
        h["permissionDecision"] = "ask".into();
        h["permissionDecisionReason"] = joined(&ask).into();
    } else if ctx.is_empty() && sys.is_empty() {
        return None;
    }
    if !ctx.is_empty() {
        h["additionalContext"] = ctx.into();
    }
    let mut out = json!({"hookSpecificOutput": h});
    if !sys.is_empty() {
        out["systemMessage"] = sys.into();
    }
    Some(out.to_string())
}

// lean/BashGates.lean のモデルと関数単位で突き合わせる。表は lean/Vectors.lean が書く (形式はそちらの冒頭)。
// BASH_GATES_EXTRA_VECTORS に同じ形式の表を渡すと、それも比べる (repo に置けない実コマンド由来の表用)
#[cfg(test)]
mod tests {
    use super::*;

    fn bytes(t: &str) -> Vec<u8> {
        let h = t
            .strip_prefix('=')
            .unwrap_or_else(|| panic!("バイト列の field が = で始まらない: {t}"));
        (0..h.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
            .collect()
    }
    fn text(t: &str) -> String {
        String::from_utf8(bytes(t)).unwrap()
    }
    fn opt(t: &str) -> Option<String> {
        (t != "-").then(|| text(t))
    }

    // 1 行を Rust の関数に掛け、Lean の結果と同じなら true
    fn agrees(line: &str) -> bool {
        let mut it = line.split(' ');
        let mut next = || {
            it.next()
                .unwrap_or_else(|| panic!("field が足りない: {line}"))
        };
        match next() {
            "h" => {
                let (s, w) = (bytes(next()), bytes(next()));
                has_word(&s, &w) == (next() == "1")
            }
            "o" => {
                let raw = bytes(next());
                is_opaque(&raw) == (next() == "1")
            }
            "q" => {
                let raw = text(next());
                strip_quotes(&raw).into_bytes() == bytes(next())
            }
            "s" => {
                let raw = text(next());
                strip_command(&raw).into_bytes() == bytes(next())
            }
            "t" => {
                let nw: usize = next().parse().unwrap();
                let words: Vec<String> = (0..nw).map(|_| text(next())).collect();
                let ns: usize = next().parse().unwrap();
                let substrings: Vec<String> = (0..ns).map(|_| text(next())).collect();
                let raw = text(next());
                let (trig, sel) = (next() == "1", next() == "1");
                let entry = || Entry {
                    command: String::new(),
                    via: PARENT.into(),
                    events: None,
                    targets: None,
                    timeout: 10,
                    words: words.clone(),
                    substrings: substrings.clone(),
                    fail_mode: FailMode::FailClose,
                    fail_mode_reason: None,
                };
                let input = serde_json::to_vec(&json!({"tool_input": {"command": raw}})).unwrap();
                triggered(&entry(), &[raw.as_str()]) == trig
                    && (select(vec![entry()], &input).len() == 1) == sel
            }
            "m" => {
                let n: usize = next().parse().unwrap();
                let os: Vec<Option<Outcome>> = (0..n)
                    .map(|_| match next() {
                        "-" => None,
                        _ => Some(Outcome {
                            name: text(next()),
                            decision: opt(next()),
                            reason: text(next()),
                            ctx: opt(next()),
                            sys: opt(next()),
                        }),
                    })
                    .collect();
                // Lean の Out は ctx / sys の空文字で「field 無し」を表す
                let nonempty = |s: String| (!s.is_empty()).then_some(s);
                let want = match next() {
                    "-" => None,
                    _ => Some((
                        opt(next()),
                        opt(next()),
                        nonempty(text(next())),
                        nonempty(text(next())),
                    )),
                };
                let got = merge(os).map(|s| {
                    let v: Value = serde_json::from_str(&s).unwrap();
                    let h = &v["hookSpecificOutput"];
                    let f = |x: &Value| x.as_str().map(String::from);
                    (
                        f(&h["permissionDecision"]),
                        f(&h["permissionDecisionReason"]),
                        f(&h["additionalContext"]),
                        f(&v["systemMessage"]),
                    )
                });
                got == want
            }
            k => panic!("知らない種類 {k}: {line}"),
        }
    }

    fn check(table: &str) {
        let lines: Vec<&str> = table.lines().collect();
        let bad: Vec<&&str> = lines.iter().filter(|l| !agrees(l)).collect();
        eprintln!(
            "突き合わせ: {} 件中 {} 件一致",
            lines.len(),
            lines.len() - bad.len()
        );
        assert!(!lines.is_empty(), "表が空");
        assert!(
            bad.is_empty(),
            "Lean と不一致の行 (先頭 5 件):\n{:#?}",
            &bad[..bad.len().min(5)]
        );
    }

    #[test]
    fn lean_vectors() {
        check(include_str!("../lean/vectors.txt"));
    }

    #[test]
    fn extra_vectors() {
        if let Some(p) = std::env::var_os("BASH_GATES_EXTRA_VECTORS") {
            check(&fs::read_to_string(p).unwrap());
        }
    }

    fn make_entry(command: &str, fail_mode: FailMode, fail_mode_reason: Option<&str>) -> Entry {
        Entry {
            command: command.into(),
            via: PARENT.into(),
            events: None,
            targets: None,
            timeout: 10,
            words: vec!["git".into()],
            substrings: vec![],
            fail_mode,
            fail_mode_reason: fail_mode_reason.map(String::from),
        }
    }

    #[test]
    fn temp_dir_drop_cleans_on_panic() {
        let path = std::env::temp_dir().join(format!(
            "bash-gates-test-drop.{}.{}",
            std::process::id(),
            SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default().as_nanos()
        ));
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let guard = TempDir::create(path.clone()).expect("temp dir create");
            fs::write(guard.path().join("in"), b"secret").unwrap();
            assert!(guard.path().exists());
            panic!("simulated panic");
        }));
        assert!(res.is_err());
        assert!(!path.exists(), "panic 後も TempDir が削除されるべき: {}", path.display());
    }

    #[test]
    fn run_with_manifest_cleans_temp_dir_on_panic() {
        let root = TempDir::create(std::env::temp_dir().join(format!(
            "bash-gates-test-run.{}.{}",
            std::process::id(),
            SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default().as_nanos()
        )))
        .expect("test root create");
        let manifest = root.path().join("manifest.json");
        fs::write(
            &manifest,
            r#"{"dispatched":[{"command":"a.sh","via":"bash-gates.sh","words":["git"]}]}"#,
        )
        .unwrap();
        let input = serde_json::to_vec(&json!({"tool_input": {"command": "git status SECRET"}})).unwrap();
        let observed_tmp: Arc<Mutex<Option<PathBuf>>> = Arc::new(Mutex::new(None));
        let observed_clone = Arc::clone(&observed_tmp);

        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            run_with_manifest(root.path(), &manifest, &input, |_, tmp, stdin_path, _| {
                assert!(tmp.exists());
                assert_eq!(fs::read(stdin_path).unwrap(), input);
                *observed_clone.lock().unwrap() = Some(tmp.to_path_buf());
                panic!("simulated runner panic");
            })
        }));
        assert!(res.is_err());
        let created = observed_tmp.lock().unwrap().clone().expect("runner should have been called");
        assert!(!created.exists(), "run 経路の panic でも一時領域が削除されるべき: {}", created.display());
    }

    #[test]
    fn child_slot_never_kills_after_reap() {
        let slot = ChildSlot::new(4242);
        let reaped = slot.reap_with(|| Some(0));
        assert_eq!(reaped, Some(0));

        let mut killed = Vec::new();
        assert!(!slot.kill_if_running(|pid| killed.push(pid)));
        assert!(killed.is_empty());
        assert_eq!(*slot.state.lock().unwrap(), ChildState::Reaped);
    }

    #[test]
    fn child_slot_kills_at_most_once_and_never_after_reap() {
        let slot = ChildSlot::new(4242);
        let mut killed = Vec::new();
        assert!(slot.kill_if_running(|pid| killed.push(pid)));
        assert_eq!(killed, vec![4242]);
        assert_eq!(*slot.state.lock().unwrap(), ChildState::Killed);

        assert!(!slot.kill_if_running(|pid| killed.push(pid)));
        assert_eq!(killed, vec![4242]);

        slot.reap_with(|| None::<i32>);
        assert!(!slot.kill_if_running(|pid| killed.push(pid)));
        assert_eq!(killed, vec![4242]);
        assert_eq!(*slot.state.lock().unwrap(), ChildState::Reaped);
    }

    #[test]
    fn child_slot_ignores_init_and_non_positive_pid() {
        for bad_pid in [1, 0, -1] {
            let slot = ChildSlot::new(bad_pid);
            let mut called = false;
            assert!(!slot.kill_if_running(|_| called = true));
            assert!(!called, "pid={bad_pid} に対して kill_fn を呼んではならない");
        }
    }

    #[test]
    fn temp_dir_has_0700_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let path = std::env::temp_dir().join(format!(
            "bash-gates-test-mode.{}.{}",
            std::process::id(),
            SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default().as_nanos()
        ));
        let guard = TempDir::create(path).expect("temp dir create");
        let mode = fs::metadata(guard.path()).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700, "TempDir は 0700 で作成されるべき");
    }

    #[test]
    fn temp_dir_create_fails_on_existing_dir_without_removing_it() {
        let existing = std::env::temp_dir().join(format!(
            "bash-gates-test-existing.{}.{}",
            std::process::id(),
            SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default().as_nanos()
        ));
        fs::create_dir(&existing).unwrap();
        let marker = existing.join("keep");
        fs::write(&marker, b"keep").unwrap();

        assert!(TempDir::create(existing.clone()).is_none(), "既存ディレクトリへの create は失敗すべき");
        assert!(existing.exists(), "既存のディレクトリが消えてはならない");
        assert!(marker.exists(), "既存ディレクトリの中身が消えてはならない");
        let _ = fs::remove_dir_all(&existing);
    }

    #[test]
    fn kill_group_and_child_always_kills_pid_regardless_of_killpg_result() {
        let mut pg_calls = Vec::new();
        let mut pid_calls = Vec::new();
        kill_group_and_child(
            1234,
            |p| {
                pg_calls.push(p);
                0
            },
            |p| {
                pid_calls.push(p);
                0
            },
        );
        assert_eq!(pg_calls, vec![1234]);
        assert_eq!(pid_calls, vec![1234], "killpg 成功時でも kill(pid) を続けて発行すべき");

        pg_calls.clear();
        pid_calls.clear();
        kill_group_and_child(
            5678,
            |p| {
                pg_calls.push(p);
                -1
            },
            |p| {
                pid_calls.push(p);
                0
            },
        );
        assert_eq!(pg_calls, vec![5678]);
        assert_eq!(pid_calls, vec![5678], "killpg 失敗時も kill(pid) を発行すべき");
    }

    #[test]
    fn kill_child_process_kills_child_that_left_process_group() {
        use std::os::unix::process::ExitStatusExt;
        let mut anchor = Command::new("sleep")
            .arg("60")
            .process_group(0)
            .spawn()
            .expect("spawn anchor");
        let anchor_pgid = anchor.id() as libc::pid_t;

        let mut cmd = Command::new("sleep");
        cmd.arg("60").process_group(0);
        unsafe {
            cmd.pre_exec(move || {
                if libc::setpgid(0, anchor_pgid) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut target = cmd.spawn().expect("spawn target");
        let target_pid = target.id() as libc::pid_t;

        assert_eq!(unsafe { libc::getpgid(target_pid) }, anchor_pgid);
        assert_eq!(unsafe { libc::killpg(target_pid, 0) }, -1);
        assert_eq!(std::io::Error::last_os_error().raw_os_error(), Some(libc::ESRCH));

        let slot = ChildSlot::new(target_pid);
        assert!(slot.kill_if_running(kill_child_process));
        let deadline = Instant::now() + Duration::from_secs(1);
        let status = loop {
            if let Some(st) = target.try_wait().expect("try_wait target") {
                break st;
            }
            if Instant::now() >= deadline {
                let _ = target.kill();
                let _ = target.wait();
                let _ = anchor.kill();
                let _ = anchor.wait();
                panic!("別グループへ移動した子が 1 秒以内に終了しなかった");
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        assert_eq!(status.signal(), Some(libc::SIGKILL), "別グループへ移動した子も SIGKILL で終了すべき");

        assert!(anchor.try_wait().unwrap().is_none(), "同じ pgid の anchor まで殺してはならない");
        let _ = anchor.kill();
        let _ = anchor.wait();
    }

    #[test]
    fn kill_child_process_kills_both_moved_child_and_grandchild_in_old_pgid() {
        let mut anchor = Command::new("sleep")
            .arg("60")
            .process_group(0)
            .spawn()
            .expect("spawn anchor");
        let anchor_pgid = anchor.id() as libc::pid_t;

        let mut pipe_fds = [0 as libc::c_int; 2];
        assert_eq!(unsafe { libc::pipe(pipe_fds.as_mut_ptr()) }, 0, "pipe failed");
        let (read_fd, write_fd) = (pipe_fds[0], pipe_fds[1]);

        let target_pid = unsafe { libc::fork() };
        assert!(target_pid >= 0, "fork target failed");
        if target_pid == 0 {
            unsafe {
                libc::close(read_fd);
                if libc::setpgid(0, 0) != 0 {
                    libc::_exit(2);
                }
                let gc = libc::fork();
                if gc < 0 {
                    libc::_exit(3);
                }
                if gc == 0 {
                    libc::close(write_fd);
                    loop {
                        libc::pause();
                    }
                }
                if libc::setpgid(0, anchor_pgid) != 0 {
                    let _ = libc::kill(gc, libc::SIGKILL);
                    libc::_exit(4);
                }
                let bytes = gc.to_ne_bytes();
                let mut off = 0;
                while off < bytes.len() {
                    let n = libc::write(
                        write_fd,
                        bytes[off..].as_ptr().cast(),
                        bytes.len() - off,
                    );
                    if n <= 0 {
                        break;
                    }
                    off += n as usize;
                }
                libc::close(write_fd);
                loop {
                    libc::pause();
                }
            }
        }
        unsafe { libc::close(write_fd) };

        let mut buf = [0u8; std::mem::size_of::<libc::pid_t>()];
        let mut off = 0;
        while off < buf.len() {
            let n = unsafe { libc::read(read_fd, buf[off..].as_mut_ptr().cast(), buf.len() - off) };
            if n < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            assert!(n > 0, "孫 PID の読み取りに失敗 (n={n})");
            off += n as usize;
        }
        unsafe { libc::close(read_fd) };
        let gc_pid = libc::pid_t::from_ne_bytes(buf);

        // 前提確認: 孫は旧 PGID (= target_pid) に留まり、子本体だけが別 PGID へ移っているため killpg は成功 (0) を返す
        assert_eq!(unsafe { libc::getpgid(gc_pid) }, target_pid, "孫は旧 PGID に残るべき");
        assert_eq!(unsafe { libc::getpgid(target_pid) }, anchor_pgid, "子本体は別 PGID へ移っているべき");
        assert_eq!(unsafe { libc::killpg(target_pid, 0) }, 0, "孫が残る旧 PGID への killpg は 0 を返すべき");

        let slot = ChildSlot::new(target_pid);
        assert!(slot.kill_if_running(kill_child_process));

        let deadline = Instant::now() + Duration::from_secs(1);
        let mut status: libc::c_int = 0;
        loop {
            let rc = unsafe { libc::waitpid(target_pid, &mut status, libc::WNOHANG) };
            if rc == target_pid {
                break;
            }
            if Instant::now() >= deadline {
                unsafe {
                    libc::kill(target_pid, libc::SIGKILL);
                    libc::waitpid(target_pid, &mut status, 0);
                    libc::kill(gc_pid, libc::SIGKILL);
                }
                let _ = anchor.kill();
                let _ = anchor.wait();
                panic!("孫を旧 PGID に残して別 PGID へ移った子本体が 1 秒以内に終了しなかった");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            libc::WIFSIGNALED(status) && libc::WTERMSIG(status) == libc::SIGKILL,
            "子本体も SIGKILL で終了すべき (status={status})"
        );

        let gc_deadline = Instant::now() + Duration::from_secs(1);
        loop {
            let rc = unsafe { libc::kill(gc_pid, 0) };
            if rc == -1 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
                break;
            }
            if fs::read_to_string(format!("/proc/{gc_pid}/status"))
                .ok()
                .is_some_and(|s| s.contains("State:\tZ"))
            {
                break;
            }
            if Instant::now() >= gc_deadline {
                unsafe { libc::kill(gc_pid, libc::SIGKILL) };
                let _ = anchor.kill();
                let _ = anchor.wait();
                panic!("旧 PGID に残った孫プロセス (pid={gc_pid}) が 1 秒以内に終了しなかった");
            }
            std::thread::sleep(Duration::from_millis(10));
        }

        assert!(anchor.try_wait().unwrap().is_none(), "移動先 PGID の anchor まで殺してはならない");
        let _ = anchor.kill();
        let _ = anchor.wait();
    }

    #[test]
    fn join_waiters_with_grace_joins_fast_and_detaches_slow() {
        let (tx, rx) = mpsc::channel();
        let (stop_tx, stop_rx) = mpsc::channel::<()>();

        let tx0 = tx.clone();
        let h0 = std::thread::spawn(move || {
            let _ = tx0.send((0, Some(0)));
        });
        let tx1 = tx.clone();
        let h1 = std::thread::spawn(move || {
            let _ = stop_rx.recv_timeout(Duration::from_secs(3));
            let _ = tx1.send((1, None));
        });
        drop(tx);

        let mut handles = vec![Some(h0), Some(h1)];
        let started = Instant::now();
        join_waiters_with_grace(&rx, &mut handles, Duration::from_millis(60));
        let elapsed = started.elapsed();

        assert!(elapsed < Duration::from_secs(1), "猶予超過した waiter で無制限に待ってはならない: {elapsed:?}");
        assert!(handles[0].is_none(), "猶予内に終了通知した waiter は join されるべき");
        assert!(handles[1].is_some(), "猶予を超えた waiter は join せず detach されるべき");
        drop(handles);
        let _ = stop_tx.send(());
    }

    #[test]
    fn wait_exited_no_reap_keeps_zombie_until_reap_with() {
        let mut child = Command::new("/bin/sh")
            .args(["-c", "exit 0"])
            .spawn()
            .expect("spawn child");
        let pid = child.id() as libc::pid_t;

        assert!(wait_exited_no_reap(pid), "正常終了した子で wait_exited_no_reap が成功すべき");

        let status_txt = fs::read_to_string(format!("/proc/{pid}/status")).expect("/proc status");
        assert!(
            status_txt.contains("State:\tZ"),
            "wait_exited_no_reap 直後は未 reap のゾンビとして残るべき: {status_txt}"
        );
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        let rc = unsafe {
            libc::waitid(
                libc::P_PID,
                pid as libc::id_t,
                &mut info,
                libc::WEXITED | libc::WNOWAIT | libc::WNOHANG,
            )
        };
        assert_eq!(rc, 0, "WNOWAIT でまだゾンビを観測できるべき");

        let slot = ChildSlot::new(pid);
        let code = slot.reap_with(|| child.wait().ok().and_then(|s| s.code()));
        assert_eq!(code, Some(0));

        let mut wstatus: libc::c_int = 0;
        let wrc = unsafe { libc::waitpid(pid, &mut wstatus, libc::WNOHANG) };
        assert_eq!(wrc, -1, "reap_with 後は回収済みであるべき");
        assert_eq!(std::io::Error::last_os_error().raw_os_error(), Some(libc::ECHILD));
    }

    #[test]
    fn wait_and_reap_does_not_deadlock_kill_when_waitid_unconfirmed() {
        let mut child = Command::new("sleep")
            .arg("60")
            .process_group(0)
            .spawn()
            .expect("spawn sleep");
        let pid = child.id() as libc::pid_t;
        let slot = Arc::new(ChildSlot::new(pid));
        let waiter_slot = Arc::clone(&slot);

        let waiter = std::thread::spawn(move || {
            wait_and_reap_child_with(pid, &waiter_slot, &mut child, |_| false)
        });
        std::thread::sleep(Duration::from_millis(40));

        assert!(slot.kill_if_running(kill_child_process), "waitid 未確認経路でもデッドロックせず kill できるべき");
        let code = waiter.join().expect("waiter join");
        assert_eq!(code, None, "SIGKILL 終了のため終了コードは None");
        assert_eq!(*slot.state.lock().unwrap(), ChildState::Reaped);
    }

    #[test]
    fn reset_sigchld_to_default_clears_sig_ign() {
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork failed");
        if pid == 0 {
            unsafe {
                let mut ign: libc::sigaction = std::mem::zeroed();
                ign.sa_sigaction = libc::SIG_IGN;
                libc::sigemptyset(&mut ign.sa_mask);
                if libc::sigaction(libc::SIGCHLD, &ign, std::ptr::null_mut()) != 0 {
                    libc::_exit(2);
                }
                reset_sigchld_to_default();
                let mut cur: libc::sigaction = std::mem::zeroed();
                if libc::sigaction(libc::SIGCHLD, std::ptr::null(), &mut cur) != 0 {
                    libc::_exit(3);
                }
                let ok = cur.sa_sigaction == libc::SIG_DFL && (cur.sa_flags & libc::SA_NOCLDWAIT) == 0;
                libc::_exit(if ok { 0 } else { 1 });
            }
        }
        let mut status: libc::c_int = 0;
        let rc = unsafe { libc::waitpid(pid, &mut status, 0) };
        assert_eq!(rc, pid);
        assert!(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0);
    }

    #[test]
    fn thread_spawn_failure_kills_already_spawned_children_and_denies() {
        use std::os::unix::fs::PermissionsExt;
        let root = TempDir::create(std::env::temp_dir().join(format!(
            "bash-gates-test-s4.{}.{}",
            std::process::id(),
            SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default().as_nanos()
        )))
        .expect("root create");
        let hooks = root.path().join("hooks");
        let tmp = root.path().join("tmp");
        fs::create_dir(&hooks).unwrap();
        fs::create_dir(&tmp).unwrap();
        let stdin_path = tmp.join("in");
        fs::write(&stdin_path, b"{}").unwrap();

        for name in ["a", "b", "c"] {
            let script = hooks.join(format!("{name}.sh"));
            let pid_file = root.path().join(format!("{name}.pid"));
            fs::write(
                &script,
                format!(
                    "#!/bin/sh\nprintf '%s\\n' \"$$\" > \"{p}.tmp\" && mv \"{p}.tmp\" \"{p}\"\nexec sleep 60\n",
                    p = pid_file.display()
                ),
            )
            .unwrap();
            let mut perms = fs::metadata(&script).unwrap().permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&script, perms).unwrap();
        }

        let entries: Vec<Entry> = ["a.sh", "b.sh", "c.sh"]
            .iter()
            .map(|c| Entry {
                command: (*c).into(),
                via: PARENT.into(),
                events: None,
                targets: None,
                timeout: 10,
                words: vec![],
                substrings: vec![],
                fail_mode: FailMode::FailClose,
                fail_mode_reason: None,
            })
            .collect();

        let root_path = root.path().to_path_buf();
        let mut logged: Vec<(String, String, String, String)> = Vec::new();
        let outcomes = run_children_with_log(&hooks, &tmp, &stdin_path, &entries, Duration::from_millis(300), |i, task| {
            if i == 1 {
                let deadline = Instant::now() + Duration::from_secs(2);
                let ready = |name: &str| {
                    fs::read_to_string(root_path.join(format!("{name}.pid")))
                        .ok()
                        .is_some_and(|s| s.ends_with('\n') && s.trim().parse::<libc::pid_t>().is_ok())
                };
                while (!ready("a") || !ready("b")) && Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(10));
                }
                assert!(ready("a") && ready("b"), "a.pid / b.pid の書き込み完了を待機できなかった");
                return Err(std::io::Error::new(std::io::ErrorKind::WouldBlock, "simulated thread limit"));
            }
            std::thread::Builder::new().spawn(task)
        }, |h, ev, d, r, _sid| logged.push((h.into(), ev.into(), d.into(), r.into())));

        let denied = outcomes.iter().flatten().any(|o| {
            o.decision.as_deref() == Some("deny") && o.reason.contains("監視スレッドを起動できない")
        });
        assert!(denied, "thread spawn 失敗時は deny を返すべき");
        assert!(!root.path().join("c.pid").exists(), "失敗後の子は起動されないべき");
        assert_eq!(
            logged,
            [("b".into(), "PreToolUse".into(), "deny".into(), "monitor_spawn_failed".into())],
            "監視スレッドを起動できなかった子だけを 1 行記録すべき"
        );

        for name in ["a", "b"] {
            let pid: libc::pid_t = fs::read_to_string(root.path().join(format!("{name}.pid")))
                .expect("pid file")
                .trim()
                .parse()
                .expect("parse pid");
            let deadline = Instant::now() + Duration::from_millis(500);
            loop {
                let rc = unsafe { libc::kill(pid, 0) };
                if rc == -1 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
                    break;
                }
                assert!(Instant::now() < deadline, "既起動の子 {name} (pid={pid}) が残留している");
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }

    fn fixture_entries() -> Vec<Entry> {
        vec![
            Entry {
                command: "gh-gate.sh".into(),
                via: PARENT.into(),
                events: None,
                targets: None,
                timeout: 10,
                words: vec!["gh".into()],
                substrings: vec![],
                fail_mode: FailMode::FailClose,
                fail_mode_reason: None,
            },
            Entry {
                command: "git-gate.sh".into(),
                via: PARENT.into(),
                events: None,
                targets: None,
                timeout: 10,
                words: vec!["git".into()],
                substrings: vec![],
                fail_mode: FailMode::FailClose,
                fail_mode_reason: None,
            },
            Entry {
                command: "sub-gate.sh".into(),
                via: PARENT.into(),
                events: None,
                targets: None,
                timeout: 10,
                words: vec![],
                substrings: vec!["SUB_SKIP".into()],
                fail_mode: FailMode::FailClose,
                fail_mode_reason: None,
            },
        ]
    }

    fn selected_names(cmd: &str) -> Vec<String> {
        let input = serde_json::to_vec(&json!({"tool_input": {"command": cmd}})).unwrap();
        select(fixture_entries(), &input)
            .into_iter()
            .map(|e| e.command)
            .collect()
    }

    #[test]
    fn select_bypass_inputs_fail_closed_to_all_entries() {
        let all = vec![
            "gh-gate.sh".to_string(),
            "git-gate.sh".to_string(),
            "sub-gate.sh".to_string(),
        ];
        let bypass_cases = [
            "g$()h pr merge 1 -R owner/repo",
            "g$(:)h pr merge 1 -R owner/repo",
            "g${UNSET_XYZ}h pr merge 1 -R owner/repo",
            "$'\\x67h' pr merge 1 -R owner/repo",
            "g$''h pr merge 1 -R owner/repo",
            "/usr/bin/g[h] pr merge 1 -R owner/repo",
            "c=$(echo gh); $c pr merge 1 -R owner/repo",
            "g\\\nh pr merge 1 -R owner/repo",
            "g\\\r\nh pr merge 1 -R owner/repo",
            // コマンド語内の継続は、きっかけ語が無くても opaque のまま (リダイレクト対象語内とは区別する)
            "pri\\\nntf ok",
            "\"pri\\\nntf\" ok",
            "eval \"gh pr merge 1\"",
            "exec gh pr merge 1",
            "sh -c \"gh pr merge 1\"",
            "bash -c \"git commit\"",
            "echo $(g$()h pr merge 1)",
            // M1: parser desync
            "echo $(case x in x) g$()h pr merge 1;; esac)",
            "cat <<EOF\n'\nEOF\ng$()h pr merge 1",
            "cat <<EOF\n' $(g$()h pr merge 1)\nEOF",
            "echo \"${x:-\"'\"}\" ; g$()h pr merge 1",
            "echo \"${x:-\" #\"}\"; g$()h pr merge 1",
            "echo `g\\$()h pr merge 1`",
            "echo `echo \\`g$()h pr merge 1\\``",
            "echo \"`echo \\\"'\\\"`\"; g$()h pr merge 1; echo '`\"'",
            "echo $(( ${x/\\'/0} + 0 )); g$()h pr merge 1 # '))",
            "cat 'unclosed",
            "cat \"unclosed",
            "cat $'unclosed",
            // M2: comment newline reset
            "# comment\ng$()h pr merge 1",
            "true # c\ng$()h pr merge 1",
            // M3: shell & indirect execution
            "echo 'g$()h pr merge 1' | bash",
            "printf '\\x67h pr merge 1\\n' | sh",
            "<<< 'g$()h pr merge 1' sh",
            "< <(echo 'g$()h pr merge 1') bash",
            "bash /dev/stdin <<< 'g$()h pr merge 1'",
            "BASH_ENV=<(echo 'g$()h pr merge 1') bash /dev/null",
            "bash $'-c' 'g$()h pr merge 1'",
            "sh -$'\\x63' 'g$()h pr merge 1'",
            "f=-c; bash $f 'g$()h pr merge 1'",
            "bash $(echo -c) 'g$()h pr merge 1'",
            "bash -eo pipefail -c 'g$()h pr merge 1'",
            "bash -O extglob -c 'g$()h pr merge 1'",
            "bash +O extglob -c 'g$()h pr merge 1'",
            "bash -lo errexit -c 'g$()h pr merge 1'",
            "source <(echo 'g$()h pr merge 1')",
            ". <(echo 'g$()h pr merge 1')",
            "'.' <(echo 'g$()h pr merge 1')",
            "trap 'g$()h pr merge 1' EXIT",
            "alias x='g$()h'; x pr merge 1",
            "mapfile -t -c 1 -C 'g$()h pr merge 1 #' <<< x",
            "readarray -t -c 1 -C 'g$()h pr merge 1 #' <<< x",
            "x='a[$(g$()h pr merge 1)]'; : $((x))",
            "x='a[$(g$()h pr merge 1)]'; (( x ))",
            "x='a[$(g$()h pr merge 1)]'; [[ $x -eq 0 ]]",
            "x='$(g$()h pr merge 1)'; : \"${x@P}\"",
            "a='a[$(g$()h)]'; echo ${arr[$a]}",
            // M4: wrappers & command position
            "command -p sh -c 'g$()h pr merge 1'",
            "command -p /usr/bin/g[h] pr merge 1",
            "time -p sh -c 'g$()h pr merge 1'",
            "echo 1 | xargs -r sh -c 'g$()h pr merge 1'",
            "echo 1 | xargs -P 1 g$()h pr merge 1",
            "printf '\\x67h pr merge 1\\n' | xargs env",
            "echo 'gh' | xargs -I{} {} pr merge 1",
            "env -S'g${U}h pr merge 1'",
            "env -vS 'g${U}h pr merge 1'",
            "env --chdir /tmp g$()h pr merge 1",
            "env --unset FOO g$()h pr merge 1",
            "timeout 10 g$()h pr merge 1",
            "setsid g$()h pr merge 1",
            "stdbuf -oL g$()h pr merge 1",
            "find . -maxdepth 0 -exec g$()h pr merge 1 \\;",
            "find . $'-exec' g$()h pr merge 1 \\;",
            "find . \"-exec\" g$()h pr merge 1 \\;",
            "FOO+=bar g$()h pr merge 1",
            "/usr/bin/g@(h) pr merge 1",
            "coproc myname if g$()h pr merge 1; then :; fi",
            "HOME=$(type -P g$()h); ~ pr merge 1",
            // M5: trailing backslash
            "\\",
            "eval\\",
            "exec\\",
            "env -S\\",
            "[\\",
            "[[\\",
            // Round 3: M1 / M2 / M3 / M4 / S1 / CR6 / CR7 / S2
            "env -u >/dev/null foo sh -c 'g$()h pr merge 1'",
            "env -u>/dev/null foo sh -c 'g$()h pr merge 1'",
            "env --unset >/dev/null foo sh -c 'g$()h pr merge 1'",
            "nice -n >/dev/null 0 g$()h pr merge 1",
            "stdbuf -o >/dev/null L g$()h pr merge 1",
            "echo 1 | xargs -P >/dev/null 1 g$()h pr merge 1",
            "env -u foo sh -c \"echo ok\"",
            "VAR=\"FOO sh\"; env -u $VAR -c 'g$()h'",
            "xargs # note\n",
            "printf '\\x67h pr merge 1\\n' | xargs env # note\n",
            "(printf '\\x67h pr merge 1\\n' | xargs env)",
            "(xargs)",
            "echo 1 | xargs -e sh /dev/fd/3 3<<< 'g$()h pr merge 1'",
            "echo 1 | xargs --eof sh /dev/fd/3 3<<< 'g$()h pr merge 1'",
            "echo 1 | xargs --replace sh /dev/fd/3 3<<< 'g$()h pr merge 1'",
            "[[ x ]](sh)",
            "[[ x ]](g$()h)",
            ">\"$(g$()h pr merge 1)\" echo ok",
            "\"$DEST\"",
            "function f { g$()h pr merge 1; }; f",
            "function f() { g$()h pr merge 1; }; f",
            "v=abcdef; x='a[$(g$()h pr merge 1)]'; echo \"${v:x}\"",
            "f=-exec; find . -maxdepth 0 $f g$()h pr merge 1 \\;",
            "f=-exec; find . -maxdepth 0 $f sh -c 'echo ok' \\;",
            "find . -maxdepth 0 $(echo -exec) g$()h pr merge 1 \\;",
            "find . -maxdepth 0 \"$(echo -exec)\" g$()h pr merge 1 \\;",
            // Round 4: R2-M1 / R2-M2 / R2-M3 / R2-M4 / R2-S1
            ">&2<<EOF g$()h pr merge 1\nEOF",
            ">&2<<EOF sh -c 'g$()h pr merge 1'\nEOF",
            "<&0<<EOF g$()h pr merge 1\nEOF",
            ">&2<<-EOF g$()h pr merge 1\nEOF",
            "env -u >&2<<EOF foo sh /dev/fd/3 3<<< 'g$()h pr merge 1'\nEOF",
            "env -u 2>/dev/null foo sh -c 'echo ok'",
            "x='a[$(g$()h pr merge 1)]'; echo \"${?:x}\"",
            "x='a[$(g$()h pr merge 1)]'; echo \"${-:x}\"",
            "x='a[$(g$()h pr merge 1)]'; echo \"${?:0:x}\"",
            "x='a[$(g$()h pr merge 1)]'; echo \"${-:0:x}\"",
            "x='a[$(g$()h pr merge 1)]'; echo \"${v:-${?:x}}\"",
            "time function f { g$()h pr merge 1; }; f",
            "time -p function f { g$()h pr merge 1; }; f",
            "echo 1 | xargs --max-lines sh /dev/fd/3 3<<< 'g$()h pr merge 1'",
            "find . -maxdepth 0 -{true,exec} sh /dev/fd/3 \\; 3<<< 'g$()h pr merge 1'",
            "find . -maxdepth 0 {-print,-exec} sh /dev/fd/3 \\; 3<<< 'g$()h pr merge 1'",
            "find . -maxdepth 0 {a,-exec} sh /dev/fd/3 \\; 3<<< 'g$()h pr merge 1'",
            "HOME=-exec; find . -maxdepth 0 ~ sh /dev/fd/3 \\; 3<<< 'g$()h pr merge 1'",
            "OLDPWD=-exec; find . -maxdepth 0 ~- sh /dev/fd/3 \\; 3<<< 'g$()h pr merge 1'",
            "PWD=-exec; find . -maxdepth 0 ~+ sh /dev/fd/3 \\; 3<<< 'g$()h pr merge 1'",
            // Round 5: R3-M1 / R3-M2 / R3-M3 / R3-S1
            "set -- abcdef; x='a[$(g$()h pr merge 1)]'; echo \"${!#:x}\"",
            "set -- abcdef; x='a[$(g$()h pr merge 1)]'; echo \"${!#:0:x}\"",
            "x='a[$(g$()h pr merge 1)]'; echo \"${!?:x}\"",
            "x='a[$(g$()h pr merge 1)]'; echo \"${!?:0:x}\"",
            "x='a[$(g$()h pr merge 1)]'; echo \"${!:x}\"",
            "env -u 2147483648>/dev/null sh /dev/fd/3 3<<< 'g$()h pr merge 1'",
            "env -u 9223372036854775808>/dev/null sh /dev/fd/3 3<<< 'g$()h pr merge 1'",
            "env -u 999999999999999999999>/dev/null sh /dev/fd/3 3<<< 'g$()h pr merge 1'",
            "unset v w; echo \"${v:-${w:-'$(g$()h pr merge 1)'}}\"",
            "unset v; echo \"${v:-$'$(g$()h pr merge 1)'}\"",
            "PWD=-exec; find . -maxdepth 0 ~+0 sh /dev/fd/3 \\; 3<<< 'g$()h pr merge 1'",
            "PWD=-exec; find . -maxdepth 0 ~-0 sh /dev/fd/3 \\; 3<<< 'g$()h pr merge 1'",
            "find . -maxdepth 0 ! -name {x,}-exec sh /dev/fd/3 \\; 3<<< 'g$()h pr merge 1'",
            "find . -maxdepth 0 ! -name {,}-exec sh /dev/fd/3 \\; 3<<< 'g$()h pr merge 1'",
            "find . -maxdepth 0 ! -name {a,}-execdir sh /dev/fd/3 \\; 3<<< 'g$()h pr merge 1'",
            "find . -maxdepth 0 -{e..e}xec sh /dev/fd/3 \\; 3<<< 'g$()h pr merge 1'",
            "find . -maxdepth 0 -{a..z}xec sh /dev/fd/3 \\; 3<<< 'g$()h pr merge 1'",
            "HOME=-exec; find . -maxdepth 0 ! -name {a,~} sh /dev/fd/3 \\; 3<<< 'g$()h pr merge 1'",
            "OLDPWD=-exec; find . -maxdepth 0 ! -name {a,~-} sh /dev/fd/3 \\; 3<<< 'g$()h pr merge 1'",
            "PWD=-exec; find . -maxdepth 0 ! -name {a,~+} sh /dev/fd/3 \\; 3<<< 'g$()h pr merge 1'",
            "HOME=-exec; find . -maxdepth 0 ! -name ~{a,} sh /dev/fd/3 \\; 3<<< 'g$()h pr merge 1'",
            "HOME=-exec; find . -maxdepth 0 ! -name {a,}~ sh /dev/fd/3 \\; 3<<< 'g$()h pr merge 1'",
            "xargs -I CMD env CMD -c 'g$(:)h pr merge 1'",
            "xargs -I CMD CMD -c 'g$(:)h pr merge 1'",
            "xargs --replace=CMD env CMD -c 'g$(:)h pr merge 1'",
            "xargs -ICMD env CMD -c 'g$(:)h pr merge 1'",
            "xargs -J CMD env CMD -c 'g$(:)h pr merge 1'",
            "xargs -I X find . -maxdepth 0 -exec X {} \\;",
            "env -u {FOO,sh,-c} 'g$(:)h pr merge 1'",
            "sudo -u {root,sh,-c} 'g$(:)h pr merge 1'",
            "env -u {a..b} 'g$(:)h pr merge 1'",
            "env -u A=$(echo A sh -c) 'g$(:)h pr merge 1'",
            "env -u * 'g$(:)h pr merge 1'",
            "env -u [a] 'g$(:)h pr merge 1'",
            "x='a[$(g$(:)h pr merge 1)]'; for ((x;0;0)); do :; done",
            "x='a[$(g$(:)h pr merge 1)]'; for((x;0;0)); do :; done",
            "x='a[$(g$(:)h pr merge 1)]'; for  \t((x;0;0)); do :; done",
            "x='a[$(g$(:)h pr merge 1)]'; for \\\n((x;0;0)); do :; done",
            "x='a[$(g$(:)h pr merge 1)]'; if((x)); then :; fi",
            "x='a[$(g$(:)h pr merge 1)]'; while((x)); do break; done",
            "x='a[$(g$(:)h pr merge 1)]'; time((x))",
            "x='a[$(g$(:)h pr merge 1)]'; time -p((x))",
            "x='a[$(g$(:)h pr merge 1)]'; time for((x;0;0)); do :; done",
            "env 'FOO=bar' sh -c 'g$()h pr merge 1'",
            "sudo 'A=b' sh -c 'g$()h pr merge 1'",
            "env \"FOO=bar\" sh -c 'g$()h pr merge 1'",
            "env FOO\\=bar sh -c 'g$()h pr merge 1'",
            "env 1=2 sh -c 'g$()h pr merge 1'",
            "env -- 'A=b' sh -c 'g$()h pr merge 1'",
            "env 'A=b' g$()h pr merge 1",
            "xargs --replace env {} -c 'g$(:)h pr merge 1'",
            "xargs -I X xargs -I Y X -c 'g$(:)h pr merge 1'",
            "xargs -I X xargs -a /dev/null -I Y X -c 'g$(:)h pr merge 1'",
            "xargs -I X env xargs -I Y X -c 'g$(:)h pr merge 1'",
            "xargs -I X xargs --replace=Y X -c 'g$(:)h pr merge 1'",
            "xargs -I X xargs -IY X -c 'g$(:)h pr merge 1'",
            // sets_repl の -J と = なしの --replace は、-I / --replace= / -IY とは別の分岐なので単独で踏む
            "xargs -I X xargs -J Y X -c 'g$(:)h pr merge 1'",
            "xargs -I X xargs --replace X -c 'g$(:)h pr merge 1'",
            "xargs -I R env R=x echo",
            "xargs -I R sudo R=x echo",
            "xargs -I A=B env A=B echo",
            "env -u ? 'g$(:)h pr merge 1'",
            "echo $(for ((x;0;0)); do :; done)",
            "case x in x) for ((x;0;0)); do :; done;; esac",
            // Round 6: 間接展開・C 形式 for・nameref の間接評価
            "x='a[$(g$()h pr merge 1)]'; echo \"${!x}\"",
            "x='a[$(g$()h pr merge 1)]'; echo \"${!x:-default}\"",
            "x='a[$(g$()h pr merge 1)]'; echo \"${!x-foo:bar}\"",
            "echo \"${!v:-default}\"",
            "echo \"${!v-foo:bar}\"",
            "echo \"${!a[0]}\"",
            "echo \"${!a[@]+alt}\"",
            "echo \"${!*}\"",
            "echo \"${v:-${!x}}\"",
            "v=x; x='a[$(g$()h pr merge 1)]'; echo \"${!v}\"",
            "v=w; w=x; x='a[$(g$()h pr merge 1)]'; echo \"${!v}\"",
            "x='a[$(g$()h pr merge 1)]'; for ((x;0;)); do :; done",
            "declare -n r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
            "declare -n r; r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
            "declare -n r=t; r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
            "declare -rn r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
            "declare \"-n\" r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
            "builtin declare -n r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
            "typeset -n r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
            "f(){ local -n r='a[$(g$()h pr merge 1)]'; echo \"$r\"; }; f",
            // Round 7 (PR #131 fix round 1): nameref オプション展開・行継続トークン分割・ParamSub 裸 `{` ずれ
            "declare $'-n' r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
            "declare $'\\x2dn' r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
            "declare $'-'n r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
            "declare -$'\\x6e' r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
            "typeset $'-n' r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
            "f(){ local $'-n' r='a[$(g$()h pr merge 1)]'; echo \"$r\"; }; f",
            "f=-n; declare $f r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
            "f=-n; declare \"$f\" r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
            "f=n; declare -\"$f\" r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
            "declare ${x:--n} r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
            "declare \"${x:--n}\" r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
            "declare -${x:-n} r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
            "declare $(printf %s -n) r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
            "declare -$(printf n) r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
            "declare -A k=([-n]=1); declare \"${!k[@]}\" r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
            "declare {-,}n r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
            "declare {,-n} r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
            "declare {,}-n r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
            "typeset {,-n} r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
            "f(){ local {,-n} r='a[$(g$()h pr merge 1)]'; echo \"$r\"; }; f",
            "HOME=-n; declare ~ r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
            "declare -? r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
            "declare -[n] r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
            "declare @(-n) r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
            "declare +i -n r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
            "declare >/dev/null -n r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
            "x='a[$(g$()h pr merge 1)]'; echo $\\\n{!x}",
            "x='a[$(g$()h pr merge 1)]'; echo \"$\\\n{!x}\"",
            "x='a[$(g$()h pr merge 1)]'; echo \"${v:-$\\\n{!x}}\"",
            "x='a[$(g$()h pr merge 1)]'; for (\\\n(x;0;)); do :; done",
            "echo \"$\\\n(g$()h pr merge 1)\"",
            "x='a[$(g$()h pr merge 1)]'; echo $\\\n(\\\n(x))",
            "x='a[$(g$()h pr merge 1)]'; (\\\n(x))",
            "x='a[$(g$()h pr merge 1)]'; if(\\\n(x)); then :; fi",
            "x='$(g$()h pr merge 1)'; echo \"${x@\\\nP}\"",
            "cat <\\\n<EOF\n'\nEOF\necho '; g$()h pr merge 1",
            "echo ${v:-{}; declare -n r='a[$(g$()h pr merge 1)]'; echo \"$r\" #}",
            "echo ${!:-{}; declare -n r='a[$(g$()h pr merge 1)]'; echo \"$r\" #}",
            "echo ${v:-{}; x='a[$(g$()h pr merge 1)]'; for ((x;0;)); do :; done #}",
            "echo ${v:-{}; g$()h pr merge 1 #}",
            // Round 8 (PR #131 fix round 2): {varname}> リダイレクト前置・nullglob グロブ/ブラケット/extglob 前置
            "declare {fd}>/dev/null -n r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
            "typeset {fd}>/dev/null -n r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
            "f(){ local {fd}>/dev/null -n r='a[$(g$()h pr merge 1)]'; echo \"$r\"; }; f",
            "builtin declare {fd}>/dev/null -n r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
            "declare -r {fd}>/dev/null -n r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
            "declare {fd}</dev/null -n r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
            "declare {fd}<<<x -n r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
            "declare {fd}>>/dev/null -n r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
            "declare {fd}>&1 -n r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
            "declare {fd}<>/dev/null -n r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
            "declare {fd}<<EOF -n r='a[$(g$()h pr merge 1)]'\nEOF",
            "declare {fd}>/dev/null $'-n' r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
            "f=-n; declare {fd}>/dev/null $f r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
            "shopt -s nullglob; declare zzz_nomatch_* -n r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
            "shopt -s nullglob; declare zzz_nomatch_? -n r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
            "shopt -s nullglob; declare a[0] -n r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
            "shopt -s nullglob; declare 'a'* -n r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
            "shopt -s nullglob; declare \\a* -n r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
            "shopt -s nullglob; declare \"a\"* -n r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
            "shopt -s nullglob; f=-n; declare a* $f r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
            "shopt -s extglob nullglob\ndeclare a*(nomatch) -n r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
            "shopt -s extglob nullglob\ndeclare a?(nomatch) -n r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
            "shopt -s nullglob; typeset a* -n r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
            "shopt -s nullglob; f(){ local a* -n r='a[$(g$()h pr merge 1)]'; echo \"$r\"; }; f",
            // S1: ダブルクォート内 ParamSub の `'` 引用
            "echo \"${v%'}\" #'}\" ; x='a[$(g$()h pr merge 1)]'; echo \"${!x}\"",
            "echo \"${v%'}\" #'}\" ; x='a[$(g$()h pr merge 1)]'; for ((x;0;)); do :; done",
            "echo \"${v%'}\" #'}\" ; declare -n r='a[$(g$()h pr merge 1)]'; echo \"$r\"",
            "echo \"${v%'}\" #'}\" ; g$()h pr merge 1",
            "echo \"${v##'}\" #'}\" ; g$()h pr merge 1",
            "echo \"${v/'}\" #'}\" ; g$()h pr merge 1",
            "echo \"${v%'a\"b'}\" ; g$()h pr merge 1",
            "echo \"${v%''}\" ; g$()h pr merge 1",
            "echo \"${v%'unclosed}\"",
            "echo \"${v:-'$(g$()h pr merge 1)'}\"",
            "echo \"${v:-$'$(g$()h pr merge 1)'}\"",
            // 過剰遮断範囲の明示: `:-` 等パターン以外の演算子右辺で `'` が現れた場合は fail-closed で opaque
            "echo \"${v:-'foo'}\"",
            // S2: declare / typeset / local の -i とクォート添字付き宣言
            "declare -i x; x='a[$(g$()h pr merge 1)]'",
            "local -i x; x='a[$(g$()h pr merge 1)]'",
            "f(){ local -i x; x='a[$(g$()h pr merge 1)]'; }; f",
            "typeset -i x; x='a[$(g$()h pr merge 1)]'",
            "declare -i x=y",
            "local -i x=y",
            "f(){ local -i x=y; }; f",
            "typeset -i x=y",
            "declare -ri x=y",
            "declare -i x='a[$(g$()h pr merge 1)]'",
            "declare -i x=\"$y\"",
            "declare -i x=1${y}",
            "declare -i x=0 y=z",
            "declare -i x=0 y",
            "declare -i a=(y)",
            "declare 'a[$(g$()h pr merge 1)]'=1",
            "declare \"a[$(g$()h pr merge 1)]\"=1",
            "declare a[x]=1",
            "declare -- 'a[$(g$()h pr merge 1)]'=1",
            "declare x=1 'a[$(g$()h pr merge 1)]'=1",
            "local 'a[$(g$()h pr merge 1)]'=1",
            "typeset 'a[$(g$()h pr merge 1)]'=1",
            // S3: printf -v / read / unset / 複合配列代入 / -v 判定
            "printf -v 'a[$(g$()h pr merge 1)]' 1",
            "printf -v a[x] 1",
            "printf -v 'a[0]' 1",
            "printf -v \"$v\" '%s' x",
            "printf -v'a[$(g$()h pr merge 1)]' 1",
            "builtin printf -v 'a[$(g$()h pr merge 1)]' 1",
            "printf '%s' x; printf -v 'a[$(g$()h pr merge 1)]' 1",
            "read 'a[$(g$()h pr merge 1)]' <<< 1",
            "read -r 'a[$(g$()h pr merge 1)]' <<< 1",
            "read -r -p 'p:' 'a[$(g$()h pr merge 1)]' <<< 1",
            "read -rn1 x 'a[$(g$()h pr merge 1)]' <<< '1 2'",
            "read -r \"$v\" <<< 1",
            "read -r -- 'a[$(g$()h pr merge 1)]' <<< 1",
            "unset 'a[x]'",
            "unset -v 'a[x]'",
            "unset -- 'a[x]'",
            "unset v 'a[x]'",
            "unset \"$v\"",
            "unset *",
            "a=([x]=1)",
            "a+=([x]=1)",
            "declare -a a=([x]=1)",
            "a=([0]=1 [x]=2)",
            "a=(['x']=1)",
            "a=(['0']=1)",
            "a=([$x]=1)",
            "a=([$(echo 0)]=1)",
            "a=([ x ]=1)",
            "a=([0|x]=1)",
            "a=([a[0]]=1)",
            "a=([(0+x)]=1)",
            "a=([x]+=1)",
            "[[ -v a[x] ]]",
            "[[ -v 'a[$(g$()h pr merge 1)]' ]]",
            "[[ -n \"$a\" && -v a[x] ]]",
            "[[ ! -v a[x] ]]",
            "[[ -v \"$x\" ]]",
            "test -v 'a[$(g$()h pr merge 1)]'",
            "test \"-v\" 'a[$(g$()h pr merge 1)]'",
            "test -n a -a -v 'a[x]'",
            "test -v \"$x\"",
            "op=-v; test $op 'a[x]'",
            "[ -v 'a[$(g$()h pr merge 1)]' ]",
            "[ -v a[x] ]",
            // fix round: TestMaybeOp が -v を消費する形と wait -p の変数名
            "test $op -v 'a[$(g$()h pr merge 1)]'",
            "[ $op -v 'a[$(g$()h pr merge 1)]' ]",
            "wait -p 'v[$(g$()h pr merge 1)]'",
            "wait -p'v[$(g$()h pr merge 1)]'",
            "wait -np 'v[$(g$()h pr merge 1)]'",
            "wait $f 'v[$(g$()h pr merge 1)]'",
            "wait -n $f 'v[$(g$()h pr merge 1)]'",
            "wait \"$f\" 'v[$(g$()h pr merge 1)]'",
            "wait $f -np 'v[$(g$()h pr merge 1)]'",
            "wait $f -fp 'v[$(g$()h pr merge 1)]'",
            "wait $f -x 'v[$(g$()h pr merge 1)]'",
            // #1358: xargs の置換文字列が find の式位置・2番目以降のパス語・未知主キー直後に来る形
            "xargs -I X find . -maxdepth 0 X sh -c 'g$(:)h pr merge 1' \\;",
            "xargs -I {} find . {} -name x",
            "xargs -I {} find {} {} -name x",
            "xargs -I X find -X sh -c 'g$(:)h pr merge 1' \\;",
            "xargs -I X find -L X sh -c 'g$(:)h pr merge 1' \\;",
            "xargs -I X find ! X sh -c 'g$(:)h pr merge 1' \\;",
            "xargs -I X find \\( X \\)",
            "xargs -I X find . ! X sh -c 'g$(:)h pr merge 1' \\;",
            "xargs -I X find . \\( -name a -o X \\)",
            "xargs -I X find . \\( -name a \\) X",
            "xargs -I X find . -name a -a X",
            "xargs -I X find . -name a -o X",
            "xargs -I X find . -print X",
            "xargs -I X find . -unknown X",
            "xargs -I X find . -fprintf out fmt X",
            "xargs -I X find . -name -name X",
            "xargs -I X find . -maxdepth 0 -eXec sh -c 'g$(:)h pr merge 1' \\;",
            "xargs -I X find -eXec sh -c 'g$(:)h pr merge 1' \\;",
            "xargs -I X find . -maxdepth 0 \"X\" sh -c 'g$(:)h pr merge 1' \\;",
            "xargs -I X find . -maxdepth 0 'X' sh -c 'g$(:)h pr merge 1' \\;",
            "xargs -I X find . -maxdepth 0 \"-e\"X\"ec\" sh -c 'g$(:)h pr merge 1' \\;",
            "xargs -J X find . -maxdepth 0 X sh -c 'g$(:)h pr merge 1' \\;",
            "xargs -IX find . -maxdepth 0 X sh -c 'g$(:)h pr merge 1' \\;",
            "xargs --replace=X find . -maxdepth 0 X sh -c 'g$(:)h pr merge 1' \\;",
            "xargs --replace find . -maxdepth 0 {} sh -c 'g$(:)h pr merge 1' \\;",
            "xargs -I X env find . -maxdepth 0 X sh -c 'g$(:)h pr merge 1' \\;",
            "xargs -I X env -u FOO find . -maxdepth 0 X sh -c 'g$(:)h pr merge 1' \\;",
            "xargs -I X sudo -u root find . -maxdepth 0 X sh -c 'g$(:)h pr merge 1' \\;",
            // Audit round-2 proven fail-opens (root causes 1-5)
            // RC1: case ... esac drops pending_heredocs / frame push heredoc carry-over
            "case a in a) <<X; esac\n'$(e$()cho GATE_AUDIT_MARKER)'\nX",
            "case a in a) <<-X; esac\n'$(e$()cho GATE_AUDIT_MARKER)'\n\tX",
            "case a in a) : ;& a) <<X; esac\n'$(e$()cho GATE_AUDIT_MARKER)'\nX",
            "case a in a) : ;;& a) <<X; esac\n'$(e$()cho GATE_AUDIT_MARKER)'\nX",
            "case a in a) cat <<X;; esac\n'$(e$()cho GATE_AUDIT_MARKER)'\nX",
            "case a in a) cat <<X;& a) :;; esac\n'$(e$()cho GATE_AUDIT_MARKER)'\nX",
            "case a in a) cat <<X;;& a) :;; esac\n'$(e$()cho GATE_AUDIT_MARKER)'\nX",
            "cat <<:; case x in\n'\n:\nx) g$()h pr view # ')\n;;\nesac\n:\n",
            "cat <<:; [[\n'\n:\n-v a[$(g$()h)] # ' ]]\n:\n",
            "cat <<:; a=(\n'\n:\n[$(g$()h)]=1 # '\n)\n:\n",
            // RC2: declare / local / typeset -I / +I attribute inheritance
            "x='a[$(e$()cho GATE_AUDIT_MARKER)]'; declare -i y=0; declare -I y=x",
            "x='a[$(e$()cho GATE_AUDIT_MARKER)]'; declare -i y=0; f(){ local -I y=x; }; f",
            "x='a[$(e$()cho GATE_AUDIT_MARKER)]'; declare -i y=0; f(){ typeset -I y=x; }; f",
            "x='a[$(e$()cho GATE_AUDIT_MARKER)]'; declare -iu y=0; f(){ local -I y=x; }; f",
            "x='a[$(e$()cho GATE_AUDIT_MARKER)]'; declare -i y=0; f(){ local -I y=(x); }; f",
            "x='a[$(e$()cho GATE_AUDIT_MARKER)]'; declare -i y=0; f(){ local -I y; y=x; }; f",
            "x='a[$(e$()cho GATE_AUDIT_MARKER)]'; declare -i y=0; declare -I y=([0]=x)",
            "x='a[$(e$()cho GATE_AUDIT_MARKER)]'; declare -i y=0; declare -I y=$x",
            "x='a[$(e$()cho GATE_AUDIT_MARKER)]'; f(){ local +I SECONDS=x; }; f",
            "x='a[$(e$()cho GATE_AUDIT_MARKER)]'; declare -i y=0; f(){ local +I y=x; }; f",
            "x='a[$(e$()cho GATE_AUDIT_MARKER)]'; declare -i y=0; f(){ typeset +I y=x; }; f",
            "x='a[$(e$()cho GATE_AUDIT_MARKER)]'; f(){ local +aI SECONDS=x; }; f",
            "declare +I y=x; echo ok",
            // RC3: printf multiple -v options & brace/glob flags
            "x='a[$(e$()cho GATE_AUDIT_MARKER)]'; printf -v d -v 'a[x]' 1",
            "x='a[$(e$()cho GATE_AUDIT_MARKER)]'; printf -vd -v 'a[x]' 1",
            "x='a[$(e$()cho GATE_AUDIT_MARKER)]'; printf -v d -v'a[x]' 1",
            "printf -{v,v}a[0] '%s' 1",
            "printf -v a -{v,v}b[0] '%s' 1",
            "printf -? 'a[0]' '%s' 1",
            "printf -[v] 'a[0]' '%s' 1",
            "printf {-va,-v} 'a[x]' '%s' 1",
            "printf {,-v} 'a[x]' '%s' 1",
            "opt=-v; printf $opt 'a[x]' '%s' 1",
            "opt=-v; printf \"$opt\" 'a[x]' '%s' 1",
            "printf $(echo -v) 'a[x]' '%s' 1",
            "printf [-]? 'a[x]' '%s' 1",
            "printf {,-va[0]} '%s' 1",
            "opt=-v; printf $opt var -v 'a[x]' '%s' 1",
            "opt='-va[x]'; printf $opt '%s' 1",
            "opt='-va[x]'; printf \"$opt\" '%s' 1",
            "opt='-va[x]'; printf ${opt} '%s' 1",
            "opt='-va[x]'; printf \"${opt}\" '%s' 1",
            "printf ${opt:--va[0]} '%s' 1",
            "printf \"${opt:--va[0]}\" '%s' 1",
            "printf $(echo -va[0]) '%s' 1",
            "printf \"$(echo -va[0])\" '%s' 1",
            "printf {-va*,x} '%s' 1",
            "printf $'-va[0]' '%s' 1",
            "printf $'\\x2dva[0]' '%s' 1",
            // Round 4 must 1: `-` + 展開断片
            "printf -$(echo va[0]) '%s' 1",
            "printf -${opt:-va[0]} '%s' 1",
            "x='va[0]'; printf -${x} '%s' 1",
            "x='va[0]'; printf -\"${x}\" '%s' 1",
            "printf '-'${opt:-va[0]} '%s' 1",
            "printf $'-'$(echo va[0]) '%s' 1",
            "printf -${x} '%s' 1",
            "printf --$(echo va[0]) '%s' 1",
            // Round 4 must 2: 分割代入・+=・別断片・ArrayAssign・export・readonly・bracket-only glob
            "a='-'; b='va[0]'; printf \"$a$b\" '%s' 1",
            "opt='-'; opt+='va[0]'; printf \"$opt\" '%s' 1",
            "printf $(echo -)$(echo va[0]) '%s' 1",
            "printf ${x:--}${y:-va[0]} '%s' 1",
            "printf \"$(printf -; printf va[0])\" '%s' 1",
            "opt=('-va[x]'); printf \"$opt\" '%s' 1",
            "export opt='-va[x]'; printf \"$opt\" '%s' 1",
            "readonly opt='-va[x]'; printf \"$opt\" '%s' 1",
            "printf [-v]a[[]0] '%s' 1",
            "printf [-]va[[]0] '%s' 1",
            "printf [!a]va[[]0] '%s' 1",
            "a='va[0]'; b='-'; printf \"$b$a\" '%s' 1",
            "a='-'; b='v'; c='a[0]'; printf \"$a$b$c\" '%s' 1",
            "opt=('-v' 'a[x]'); printf \"${opt[@]}\" '%s' 1",
            "a[0]='-va[x]'; printf \"$a\" '%s' 1",
            // RC4: redirection {var}> fd variable with array subscript at non-command position
            "x='a[$(e$()cho GATE_AUDIT_MARKER)]'; : {a[x]}>/dev/null",
            "x='a[$(e$()cho GATE_AUDIT_MARKER)]'; : {a[x]}</dev/null",
            "x='a[$(e$()cho GATE_AUDIT_MARKER)]'; : {a[\"x\"]}>/dev/null",
            "x='a[$(e$()cho GATE_AUDIT_MARKER)]'; : {a[b[0]]}>/dev/null",
            "x='a[$(e$()cho GATE_AUDIT_MARKER)]'; : {a[${x}]}>/dev/null",
            "echo ok {a[(x)]}>/dev/null",
            "echo ok {a[((x))]}>/dev/null",
            // RC5: legacy $[...] arithmetic expansion
            "x='a[$(e$()cho GATE_AUDIT_MARKER)]'; : $[x]",
            "x='a[$(e$()cho GATE_AUDIT_MARKER)]'; printf '%s\\n' \"$[x]\"",
            "x='a[$(e$()cho GATE_AUDIT_MARKER)]'; select s in $[x]; do :; done",
            "x='a[$(e$()cho GATE_AUDIT_MARKER)]'; cat <<X\n$[x]\nX",
            "x='a[$(e$()cho GATE_AUDIT_MARKER)]'; : <<< $[x]",
            "x='a[$(e$()cho GATE_AUDIT_MARKER)]'; : > $[x]",
            "x='a[$(e$()cho GATE_AUDIT_MARKER)]'; : ${v:-$[x]}",
            "x='a[$(e$()cho GATE_AUDIT_MARKER)]'; : \"${v:-$[x]}\"",
            // Round 5 must A: ArrayAssign の += と indexed element の join
            "opt=('-v'); opt+=('a[0]'); printf \"${opt[@]}\" '%s' 1",
            "opt=(); opt+=(-v); opt+=(a[0]); printf \"${opt[@]}\" '%s' 1",
            "opt[0]='-v'; opt[1]='a[0]'; printf \"${opt[@]}\" '%s' 1",
            "opt=('-v'); opt[1]='a[0]'; printf \"${opt[@]}\" '%s' 1",
            "opt=('-v'); case x in x) opt+=('a[0]');; esac; printf \"${opt[@]}\" '%s' 1",
            // Round 5 must B: quoted な export / readonly / declare / typeset / local 代入
            "export \"opt=-va[x]\"; printf \"$opt\" '%s' 1",
            "export 'opt=-va[x]'; printf \"$opt\" '%s' 1",
            "readonly \"opt=-va[x]\"; printf \"$opt\" '%s' 1",
            "declare \"opt=-v\"; opt+='a[x]'; printf \"$opt\" '%s' 1",
            "typeset \"opt=-va[x]\"; printf \"$opt\" '%s' 1",
            "local \"opt=-va[x]\"; printf \"$opt\" '%s' 1",
            "export opt\\=-va[x]; printf \"$opt\" '%s' 1",
            "export \"opt\"=-va[x]; printf \"$opt\" '%s' 1",
            "declare \"a[x]=1\"",
            // Round 5 must C: case ;; / ;& / ;;& 後の assign_vars 保持
            "case x in x) opt='-va[x]';; esac; printf \"$opt\" '%s' 1",
            "opt='-'; case x in x) opt+='va[0]';; esac; printf \"$opt\" '%s' 1",
            "case x in x) opt='-va[x]';;& esac; printf \"$opt\" '%s' 1",
            "case x in x) opt='-va[x]';& y) :;; esac; printf \"$opt\" '%s' 1",
            "case x in x) opt='-va[x]'; esac; printf \"$opt\" '%s' 1",
            // Round 6 must A: 添字数値順と記述順の逆転・連想配列・スカラー上書き
            "opt[1]='a[0]'; opt[0]='-v'; printf \"${opt[@]}\" '%s' 1",
            "opt[10]='a[0]'; opt[2]='-v'; printf \"${opt[@]}\" '%s' 1",
            "declare \"opt[1]=a[0]\"; declare \"opt[0]=-v\"; printf \"${opt[@]}\" '%s' 1",
            "opt=([1]='a[0]' [0]='-v'); printf \"${opt[@]}\" '%s' 1",
            "declare -a opt=([1]='a[0]' [0]='-v'); printf \"${opt[@]}\" '%s' 1",
            "opt=([1]='a[0]'); opt+=([0]='-v'); printf \"${opt[@]}\" '%s' 1",
            "opt=([1]='a[0]'); opt[0]='-v'; printf \"${opt[@]}\" '%s' 1",
            "opt[1]='a[0]'; opt='-v'; printf \"${opt[@]}\" '%s' 1",
            "opt[1]='a[0]'; opt+='-v'; printf \"${opt[@]}\" '%s' 1",
            "opt=([1]='a[0]'); opt='-v'; printf \"${opt[@]}\" '%s' 1",
            "declare -A opt=([0]='a[0]' [1]='-v'); printf \"${opt[@]}\" '%s' 1",
            "opt[0]='a[0]'; opt[0]='-v'; printf \"${opt[@]}\" '%s' 1",
            // Round 7 must: 3 ステップ以上の任意順序蓄積 (split += / IFS='' / ParamSub)
            "opt[1]='a[0]'; opt[0]='-'; opt[0]+='v'; printf \"${opt[@]}\" '%s' 1",
            "opt=([1]='a[0]'); opt='-'; opt+='v'; printf \"${opt[@]}\" '%s' 1",
            "opt=([1]='a[0]'); opt+=([0]='-'); opt[0]+='v'; printf \"${opt[@]}\" '%s' 1",
            "declare \"opt[1]=a[0]\" \"opt[0]=-\" \"opt[0]+=v\"; printf \"${opt[@]}\" '%s' 1",
            "opt=([1]='a[0]'); case x in x) opt[0]='-'; opt[0]+='v';; esac; printf \"${opt[@]}\" '%s' 1",
            "opt[010]='a[0]'; opt[2]='-'; opt[2]+='v'; printf \"${opt[@]}\" '%s' 1",
            "IFS=''; opt=([0]='-' [2]='a[0]' [1]='v'); printf \"${opt[*]}\" '%s' 1",
            "opt=([0]='-' [2]='a[0]'); opt[1]='v'; IFS=''; printf \"${opt[*]}\" '%s' 1",
            "opt[0]='-'; opt[2]='a[0]'; opt[1]='v'; IFS=''; printf \"${opt[*]}\" '%s' 1",
            "opt=([0]='-'); opt+=([2]='a[0]'); opt+=([1]='v'); IFS=''; printf \"${opt[*]}\" '%s' 1",
            "opt=('-' 'a[0]'); opt[0]+='v'; printf \"${opt[@]}\" '%s' 1",
            "opt=('-'); opt+=('a[0]'); opt[0]+='v'; printf \"${opt[@]}\" '%s' 1",
            "opt=([1]='a[0]'); opt[0]=''; opt[0]+='-'; opt[0]+='v'; printf \"${opt[@]}\" '%s' 1",
            "opt=([1]='a[0]'); opt+=([0]='-'); opt+=([0]+='v'); printf \"${opt[@]}\" '%s' 1",
            "opt=([0]='-'); opt[2]='a[0]'; opt[0]+='v'; printf \"${opt[@]}\" '%s' 1",
            "declare -a opt=([0]='-' [2]='a[0]' [1]='v'); IFS=''; printf \"${opt[*]}\" '%s' 1",
            "a='-xa[0]'; b='v'; printf \"${a/x/$b}\" '%s' 1",
            // Round 8 must: IFS separator injection (${...[*]} 結合時の IFS 先頭バイト追跡)
            "IFS='v'; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1",
            "IFS='-'; opt=('' 'va[0]'); printf \"${opt[*]}\" '%s' 1",
            "IFS='['; opt=('-va' '0]'); printf \"${opt[*]}\" '%s' 1",
            "IFS='v:'; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1",
            "IFS='-:'; opt=('' 'va[0]'); printf \"${opt[*]}\" '%s' 1",
            "IFS='[:'; opt=('-va' '0]'); printf \"${opt[*]}\" '%s' 1",
            "sep='v'; IFS=\"$sep\"; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1",
            "IFS=$(echo v); opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1",
            "IFS=\"${x:-v}\"; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1",
            "IFS='v'; opt=('-' '' 'a[0]'); printf \"${opt[*]}\" '%s' 1",
            "IFS='v'; opt=('-' 'a' '[0]'); printf \"${opt[*]}\" '%s' 1",
            "IFS='v'; opt[0]='-'; opt[1]='a[0]'; printf \"${opt[*]}\" '%s' 1",
            "IFS='v'; opt[1]='a[0]'; opt[0]='-'; printf \"${opt[*]}\" '%s' 1",
            "opt[0]='-'; opt[1]='a[0]'; IFS='v'; printf \"${opt[*]}\" '%s' 1",
            "IFS=''; IFS+='v'; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1",
            "unset IFS; IFS+='v'; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1",
            "f(){ local IFS; IFS+='v'; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1; }; f",
            ": \"${IFS:=v}\"; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1",
            "IFS=''; : \"${IFS:=v}\"; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1",
            "read IFS; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1",
            "printf -v IFS 'v'; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1",
            "printf -vIFS 'v'; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1",
            "export IFS='v'; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1",
            "declare \"IFS=v\"; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1",
            "IFS=$'\\x76'; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1",
            "IFS='v'; opt=('-' 'a'); printf \"${opt[*]}[0]\" '%s' 1",
            "IFS='v'; opt=('-' 'a[0]'); printf \"${opt[*]:0}\" '%s' 1",
            "IFS='v'; opt=('-' 'a[0]'); printf \"${opt[*]/x/y}\" '%s' 1",
            "IFS='v'; opt=('-' 'a[0]'); printf ${opt[*]} '%s' 1",
            "case x in x) IFS='v';; esac; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1",
            // Round 9 bypasses (Must 1-6)
            "IFS=$'\\0'v; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1",
            "IFS=$'\\0x'v; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1",
            "IFS=$'\\x00'v; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1",
            "IFS=$'\\u0000'v; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1",
            "IFS=$'\\c@'v; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1",
            "IFS=$'\\0''-'; opt=('' 'va[0]'); printf \"${opt[*]}\" '%s' 1",
            "IFS=$'\\0''['; opt=('-va' '0]'); printf \"${opt[*]}\" '%s' 1",
            "IFS=''; IFS+=$'\\0'v; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1",
            "IFS=''; : \"${x:-${IFS:=v}}\"; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1",
            "IFS=''; : \"${x:-${y:-${IFS:=v}}}\"; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1",
            "IFS=''; dummy=(\"${IFS:=v}\"); opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1",
            "IFS=''; [[ -n \"${IFS:=v}\" ]]; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1",
            "x='-v'; printf \"$x\" IFS 'v'; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1",
            "printf \"${x:--vIFS}\" 'v'; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1",
            "printf {-vIFS,v}; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1",
            "printf {-v,x} IFS 'v'; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1",
            "export IFS={x,v}; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1",
            "declare IFS={x,v}; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1",
            "export {x,IFS=v}; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1",
            "declare -- {x,IFS=v}; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1",
            "export IFS={v,}; export IFS+='v'; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1",
            "wait -p IFS; IFS+='v'; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1",
            "wait -pIFS; IFS+='v'; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1",
            "wait -np IFS; IFS+='v'; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1",
            "HOME='v'; IFS=''; : ${IFS:=~}; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1",
            "HOME='v'; unset IFS; : ${IFS=~}; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1",
            "for IFS in v; do opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1; done",
            "for opt in '-va[0]'; do printf \"$opt\" '%s' 1; done",
            "select IFS in v; do opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1; done",
            "declare -l IFS='V'; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1",
            "declare -l opt='-Va[0]'; printf \"$opt\" '%s' 1",
            "set -- '-' 'a[0]'; IFS='v'; printf \"$*\" '%s' 1",
            "set -- '-' 'a[0]'; IFS='v'; printf \"${*}\" '%s' 1",
            "set -- '-va[0]'; printf \"$1\" '%s' 1",
            // Round 10 bypasses (Must 1-2)
            "set \"--\" '-va[0]'; printf \"$1\" '%s' 1",
            "set \\-\\- '-va[0]'; printf \"$1\" '%s' 1",
            "set \"-e\" -- '-va[0]'; printf \"$1\" '%s' 1",
            "x='--'; set $x '-va[0]'; printf \"$1\" '%s' 1",
            "set '-' '-va[0]'; printf \"$1\" '%s' 1",
            "set \"-o\" errexit -- '-va[0]'; printf \"$1\" '%s' 1",
            "set \"-eo\" errexit -- '-va[0]'; printf \"$1\" '%s' 1",
            "set \"-oe\" errexit -- '-va[0]'; printf \"$1\" '%s' 1",
            "set -o -- '-va[0]'; printf \"$1\" '%s' 1",
            "x='--'; set -o \"$x\" '-va[0]'; printf \"$1\" '%s' 1",
            "set $'--' '-va[0]'; printf \"$1\" '%s' 1",
            "set {-,-} '-va[0]'; printf \"$1\" '%s' 1",
            "set \"--\" 'a' '-va[0]'; printf \"$2\" '%s' 1",
            "set \"--\" 'a' 'b' '-va[0]'; printf \"$3\" '%s' 1",
            "set \"+\" -- '-va[0]'; printf \"$1\" '%s' 1",
            "set -- '-va[0]'; for opt; do printf \"$opt\" '%s' 1; done",
            "set -- 'v'; for IFS; do opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1; done",
            "for opt\nin '-va[0]'; do printf \"$opt\" '%s' 1; done",
            "for IFS\nin v; do opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1; done",
            "set -- '-va[0]'; for opt\ndo printf \"$opt\" '%s' 1; done",
            "set -- 'v'; for IFS\ndo opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1; done",
            "for opt # comment\nin '-va[0]'\ndo printf \"$opt\" '%s' 1; done",
            "set -- '-va[0]'; select opt; do printf \"$opt\" '%s' 1; done",
            "select opt\nin '-va[0]'; do printf \"$opt\" '%s' 1; done",
            "select IFS\nin v; do opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1; done",
            "set -- '-va[0]'; for opt\n{\n printf \"$opt\" '%s' 1\n}",
            "set -- \"$FOO\"; for IFS; do opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1; done",
            // Round 11 bypasses (Must 1-6)
            "set -oo posix noglob -- '-va[0]'; printf \"$1\" '%s' 1",
            "set +oo posix noglob -- '-va[0]'; printf \"$1\" '%s' 1",
            "set -oeo posix noglob -- '-va[0]'; printf \"$1\" '%s' 1",
            "set \"-oo\" posix noglob -- '-va[0]'; printf \"$1\" '%s' 1",
            "set \\-\\o\\o posix noglob -- '-va[0]'; printf \"$1\" '%s' 1",
            "set -oo posix noglob a '-va[0]'; printf \"$2\" '%s' 1",
            "set -ooo posix noglob errexit -- '-va[0]'; printf \"$1\" '%s' 1",
            "set -- '-va[0]'; for opt\n{>/dev/null printf \"$opt\" '%s' 1;}",
            "set -- '-va[0]'; for opt\n{</dev/null printf \"$opt\" '%s' 1;}",
            "set -- '-va[0]'; for opt\n{&>/dev/null printf \"$opt\" '%s' 1;}",
            "set -- '-va[0]'; for opt\n{(printf \"$opt\" '%s' 1);}",
            "set -- 'v'; for IFS\n{>/dev/null opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1;}",
            "set -- '-va[0]'; select opt\n{>/dev/null printf \"$opt\" '%s' 1;}",
            "x=''; set -- $x '-va[0]'; printf \"$1\" '%s' 1",
            "arr=(); set -- \"${arr[@]}\" '-va[0]'; printf \"$1\" '%s' 1",
            "set -- $(echo) '-va[0]'; printf \"$1\" '%s' 1",
            "set --; set -- \"$@\" '-va[0]'; printf \"$1\" '%s' 1",
            "x='a b'; set -- $x '-va[0]'; printf \"$3\" '%s' 1",
            "set -- {a,b} '-va[0]'; printf \"$3\" '%s' 1",
            "arr=(a b); set -- \"${arr[@]}\" '-va[0]'; printf \"$3\" '%s' 1",
            "set -- $(echo a b) '-va[0]'; printf \"$3\" '%s' 1",
            "set -- f* '-va[0]'; printf \"$3\" '%s' 1",
            "set -- f[12] '-va[0]'; printf \"$3\" '%s' 1",
            "set -- a b; set -- $* '-va[0]'; printf \"$3\" '%s' 1",
            "set -- a b; set -- \"$@\" '-va[0]'; printf \"$3\" '%s' 1",
            "arr=(a b); set -- \"${x:-${arr[@]}}\" '-va[0]'; printf \"$3\" '%s' 1",
            "arr=(a b); set -- \"${!arr[@]}\" '-va[0]'; printf \"$3\" '%s' 1",
            "set -- '-va[0]'; printf \"${01}\" '%s' 1",
            "set -- '-va[0]'; printf \"${001}\" '%s' 1",
            "set -- a '-va[0]'; printf \"${02}\" '%s' 1",
            "set -- 1 2 3 4 5 6 7 8 '-va[0]'; printf \"${09}\" '%s' 1",
            "set -- 1 2 3 4 5 6 7 8 9 '-va[0]'; printf \"${010}\" '%s' 1",
            "set -- '-va[0]'; for opt\nin \"${01}\"; do printf \"$opt\" '%s' 1; done",
            "set -- '-va[0]'; time for opt; do printf \"$opt\" '%s' 1; done",
            "time for opt in '-va[0]'; do printf \"$opt\" '%s' 1; done",
            "time for opt\nin '-va[0]'; do printf \"$opt\" '%s' 1; done",
            "time -p for opt in '-va[0]'; do printf \"$opt\" '%s' 1; done",
            "time -- for opt in '-va[0]'; do printf \"$opt\" '%s' 1; done",
            "time ! for opt in '-va[0]'; do printf \"$opt\" '%s' 1; done",
            "! time for opt in '-va[0]'; do printf \"$opt\" '%s' 1; done",
            "time select opt in '-va[0]'; do printf \"$opt\" '%s' 1; done",
            "time for IFS in v; do opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1; done",
            "for IFS in [u-w]; do opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1; done",
            "for IFS in [v]; do opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1; done",
            "for IFS\nin [u-w]; do opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1; done",
            // Round 12 bypasses (Must A-C)
            "set -- a=* '-va[0]'; printf \"$3\" '%s' 1",
            "set -- a=? '-va[0]'; printf \"$3\" '%s' 1",
            "set -- a=[12] '-va[0]'; printf \"$3\" '%s' 1",
            "set -- a+=* '-va[0]'; printf \"$3\" '%s' 1",
            "set a=* '-va[0]'; printf \"$3\" '%s' 1",
            "set -oo posix noglob a=* '-va[0]'; printf \"$3\" '%s' 1",
            "set -- v=1; for IFS; do opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1; done",
            "set -- v+=1; for IFS; do opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1; done",
            "set -- v=1; select IFS; do opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1; done",
            "set -- v=1; time for IFS; do opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1; done",
            "set -- v=1; for IFS\n{>/dev/null opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1;}",
            "for x in v=1; do opt=\"-${x%%=*}a[0]\"; printf \"$opt\" '%s' 1; done",
            "for opt in -{u..w}a[0]; do printf \"$opt\" '%s' 1; done",
            "for c in {u..w}; do opt=\"-${c}a[0]\"; printf \"$opt\" '%s' 1; done",
            "select opt in -{u..w}a[0]; do printf \"$opt\" '%s' 1; done",
            "opt=(-{u..w}a[0]); printf \"${opt[1]}\" '%s' 1",
            "for opt in -[u-w]a[0]; do printf \"$opt\" '%s' 1; done",
            "for opt in ?va[0]; do printf \"$opt\" '%s' 1; done",
            "for opt in *; do printf \"$opt\" '%s' 1; done",
            "opt=({-v,a[0]}); printf \"${opt[@]}\" '%s' 1",
            "opt=(*); printf \"${opt[0]}\" '%s' 1",
            "opt=(-[u-w]a[0]); printf \"${opt[0]}\" '%s' 1",
            "HOME='-va[0]'; set -- ~; printf \"$1\" '%s' 1",
            "OLDPWD='-va[0]'; set -- ~-; printf \"$1\" '%s' 1",
            "PWD='-va[0]'; set -- ~+; printf \"$1\" '%s' 1",
            "HOME='-va[0]'; opt=~; printf \"$opt\" '%s' 1",
            "HOME='-va[0]'; for opt in ~; do printf \"$opt\" '%s' 1; done",
            "HOME='-v'; opt=~/a[0]; printf \"$opt\" '%s' 1",
            "HOME='-va[0]'; opt=(~); printf \"${opt[0]}\" '%s' 1",
            "HOME='-va[0]'; opt=([0]=~); printf \"${opt[0]}\" '%s' 1",
            "HOME='-va[0]'; opt=${x:-~}; printf \"$opt\" '%s' 1",
            // Round 13 bypasses (Must 1-3)
            "HOME='-va[0]'; for opt in {~,x}; do printf \"$opt\" '%s' 1; done",
            "HOME='-va[0]'; opt=({~,x}); printf \"${opt[0]}\" '%s' 1",
            "HOME='-va[0]'; for opt in ~{,}; do printf \"$opt\" '%s' 1; done",
            "HOME='-va[0]'; opt=(~{,}); printf \"${opt[0]}\" '%s' 1",
            "OLDPWD='-va[0]'; for opt in {~-,x}; do printf \"$opt\" '%s' 1; done",
            "PWD='-va[0]'; opt=({~+,x}); printf \"${opt[0]}\" '%s' 1",
            "HOME='-va[0]'; for opt in {x,~}; do printf \"$opt\" '%s' 1; done",
            "OLDPWD='-va[0]'; for opt in ~{-,+}; do printf \"$opt\" '%s' 1; done",
            "HOME='-va[0]'; printf {~,x} '%s' 1",
            "HOME='-va[0]'; printf ~{,} '%s' 1",
            "x=a; HOME='-va[0]'; opt=${x/a/~}; printf \"$opt\" '%s' 1",
            "x=a; HOME='-va[0]'; opt=${x//a/~}; printf \"$opt\" '%s' 1",
            "x=a; HOME='-va[0]'; opt=\"${x/a/~}\"; printf \"$opt\" '%s' 1",
            "x=a; OLDPWD='-va[0]'; opt=${x/a/~-}; printf \"$opt\" '%s' 1",
            "x=a; PWD='-va[0]'; opt=${x//a/~+}; printf \"$opt\" '%s' 1",
            "printf -v HOME '%s' '-va[0]'; set -- ~; printf \"$1\" '%s' 1",
            "printf -v OLDPWD '%s' '-va[0]'; set -- ~-; printf \"$1\" '%s' 1",
            "printf -v PWD '%s' '-va[0]'; set -- ~+; printf \"$1\" '%s' 1",
            "printf -vHOME '%s' '-va[0]'; set -- ~; printf \"$1\" '%s' 1",
            "read -r HOME <<< '-va[0]'; set -- ~; printf \"$1\" '%s' 1",
            "read -r -a HOME <<< '-va[0]'; set -- ~; printf \"$1\" '%s' 1",
            "unset OLDPWD; : ${OLDPWD:=-va[0]}; set -- ~-; printf \"$1\" '%s' 1",
            "unset HOME; : ${HOME:=$x}; set -- ~; printf \"$1\" '%s' 1",
            "unset HOME; : \"${x:-${HOME:=-va[0]}}\"; set -- ~; printf \"$1\" '%s' 1",
            // Round 14 bypasses (Must 1-7)
            // Must 1: trailing empty branch (,}) in has_brace_home
            "HOME='-va[0]'; for opt in ~{x,}; do printf \"$opt\" '%s' 1; done",
            "HOME='-va[0]'; for opt in ~{a,b,}; do printf \"$opt\" '%s' 1; done",
            "HOME='-va[0]'; opt=(~{x,}); printf \"${opt[1]}\" '%s' 1",
            "HOME='-va[0]'; opt=(); opt+=(~{x,}); printf \"${opt[1]}\" '%s' 1",
            "HOME='-va[0]'; select opt in ~{x,}; do printf \"$opt\" '%s' 1; done",
            "HOME='-va[0]'; printf ~{x,} '%s' 1",
            // Must 2: adjacent brace group in has_brace_prefix_char
            "OLDPWD='-va[0]'; for opt in ~{,}{-,x}; do printf \"$opt\" '%s' 1; done",
            "PWD='-va[0]'; printf ~{,}{+,x} '%s' 1",
            "OLDPWD='-va[0]'; opt=(~{,}{-,x}); printf \"${opt[0]}\" '%s' 1",
            "PWD='-va[0]'; for opt in ~{,}{+,x}; do printf \"$opt\" '%s' 1; done",
            "OLDPWD='-va[0]'; select opt in ~{,}{-,x}; do printf \"$opt\" '%s' 1; done",
            "PWD='-va[0]'; opt=(~{,}{+,x}); printf \"${opt[0]}\" '%s' 1",
            // Must 3: CmdSub brace tilde propagation to sub_dv
            "HOME='-va[0]'; opt=$(printf '%s' {~,}); printf \"$opt\" '%s' 1",
            "OLDPWD='-va[0]'; opt=$(printf '%s' {~-,}); printf \"$opt\" '%s' 1",
            "PWD='-va[0]'; opt=$(printf '%s' {~+,}); printf \"$opt\" '%s' 1",
            "HOME='-va[0]'; printf $(printf '%s' {~,}) '%s' 1",
            "HOME='-va[0]'; opt=$(printf '%s' ~{x,}); printf \"$opt\" '%s' 1",
            "HOME='-va[0]'; opt=$(echo $(printf '%s' {~,})); printf \"$opt\" '%s' 1",
            // Must 4: ParamSlash leading / in pattern
            "x='/'; HOME='-va[0]'; opt=${x////~}; printf \"$opt\" '%s' 1",
            "x='/a'; OLDPWD='-va[0]'; opt=\"${x///a/~-}\"; printf \"$opt\" '%s' 1",
            "x='/'; PWD='-va[0]'; opt=\"${x////~+}\"; printf \"$opt\" '%s' 1",
            "x='/a'; HOME='-va[0]'; opt=${x///a/~}; printf \"$opt\" '%s' 1",
            "x='/'; OLDPWD='-va[0]'; opt=${x////~-}; printf \"$opt\" '%s' 1",
            "x='/a'; PWD='-va[0]'; opt=\"${x///a/~+}\"; printf \"$opt\" '%s' 1",
            "x='/a'; HOME='-va[0]'; opt=${x/\\/a/~}; printf \"$opt\" '%s' 1",
            "x='/a'; HOME='-va[0]'; opt=${x//\\/a/~}; printf \"$opt\" '%s' 1",
            // Must 5: ParamSub assign RHS colon-delimited tilde
            "HOME='-va[0]'; opt=${x:-:~}; printf \"${opt#:}\" '%s' 1",
            "HOME='-va[0]'; opt=${x:-~:a}; printf \"${opt%:a}\" '%s' 1",
            "y=1; HOME='-va[0]'; opt=${y:+:~}; printf \"${opt#:}\" '%s' 1",
            "HOME='-va[0]'; opt=${x-:~}; printf \"${opt#:}\" '%s' 1",
            "OLDPWD='-va[0]'; export opt=${x:-:~-}; printf \"${opt#:}\" '%s' 1",
            "PWD='-va[0]'; opt=${x:-~+:a}; printf \"${opt%:a}\" '%s' 1",
            "HOME='-va[0]'; opt=${x:-${y:-:~}}; printf \"${opt#:}\" '%s' 1",
            "HOME='-va[0]'; opt=${x:-:~:a}; printf \"$opt\" '%s' 1",
            // Must 6: read -a "$v" separated from ReadSkipArg
            "v=HOME; read -r -a \"$v\" <<< '-va[0]'; set -- ~; printf \"$1\" '%s' 1",
            "read -r -a \"$(echo HOME)\" <<< '-va[0]'; set -- ~; printf \"$1\" '%s' 1",
            "v=OLDPWD; read -ra \"$v\" <<< '-va[0]'; set -- ~-; printf \"$1\" '%s' 1",
            "read -r -a \"${x:-HOME}\" <<< '-va[0]'; set -- ~; printf \"$1\" '%s' 1",
            "read -r -p \"$prompt\" -a \"$v\" <<< '-va[0]'; set -- ~; printf \"$1\" '%s' 1",
            "read -ra \"${x:-PWD}\" <<< '-va[0]'; set -- ~+; printf \"$1\" '%s' 1",
            "read -r -a 'HOME' <<< '-va[0]'; set -- ~; printf \"$1\" '%s' 1",
            // Must 7: brace-expanded declaration builtins (tilde + general var sibling)
            "export {x,HOME=-va[0]}; set -- ~; printf \"$1\" '%s' 1",
            "readonly {x,PWD=-va[0]}; set -- ~+; printf \"$1\" '%s' 1",
            "readonly {x,OLDPWD=-va[0]}; set -- ~-; printf \"$1\" '%s' 1",
            "declare -- {x,HOME=-v}; opt=~; opt+='a[0]'; printf \"$opt\" '%s' 1",
            "f(){ local -- {x,HOME=-v}; opt=~; opt+='a[0]'; printf \"$opt\" '%s' 1; }; f",
            "typeset -- {x,HOME=-v}; opt=~; opt+='a[0]'; printf \"$opt\" '%s' 1",
            "export {x,HOME}=-va[0]; set -- ~; printf \"$1\" '%s' 1",
            "declare {x,HOME=-v}; opt=~; opt+='a[0]'; printf \"$opt\" '%s' 1",
            "export {x,opt=-va[0]}; printf \"$opt\" '%s' 1",
            "readonly {x,opt=-va[0]}; printf \"$opt\" '%s' 1",
            "declare -- {x,opt=-va[0]}; printf \"$opt\" '%s' 1",
            // Round 15 bypasses (Must 1-7 + Should 2)
            // Must 1a: trailing - / + after brace group & chained groups
            "OLDPWD='-va[0]'; for opt in ~{x,}-; do printf \"$opt\" '%s' 1; done",
            "PWD='-va[0]'; opt=(~{x,}+); printf \"${opt[1]}\" '%s' 1",
            "OLDPWD='-va[0]'; for opt in ~{a,}{b,}-; do printf \"$opt\" '%s' 1; done",
            "PWD='-va[0]'; for opt in ~{a,}{b,}+; do printf \"$opt\" '%s' 1; done",
            "OLDPWD='-va[0]'; for opt in ~{x,}-/a; do printf \"$opt\" '%s' 1; done",
            "PWD='-va[0]'; for opt in ~{x,}+/a; do printf \"$opt\" '%s' 1; done",
            "OLDPWD='-va[0]'; for opt in ~{x,}-:a; do printf \"${opt%:a}\" '%s' 1; done",
            "PWD='-va[0]'; select opt in ~{x,}+; do printf \"$opt\" '%s' 1; done",
            "OLDPWD='-va[0]'; printf ~{x,}- '%s' 1",
            "OLDPWD='-va[0]'; for opt in {a,~{x,}-}; do printf \"$opt\" '%s' 1; done",
            // Must 1b: quotes/escapes inside brace branches
            "HOME='-va[0]'; for opt in ~{'x}',}; do printf \"$opt\" '%s' 1; done",
            "HOME='-va[0]'; for opt in ~{' ',}; do printf \"$opt\" '%s' 1; done",
            "HOME='-va[0]'; for opt in ~{\\},}; do printf \"$opt\" '%s' 1; done",
            "HOME='-va[0]'; for opt in ~{';',}; do printf \"$opt\" '%s' 1; done",
            "HOME='-va[0]'; for opt in ~{\"}\",}; do printf \"$opt\" '%s' 1; done",
            "OLDPWD='-va[0]'; for opt in ~{'x}',-}; do printf \"$opt\" '%s' 1; done",
            "PWD='-va[0]'; for opt in ~{\"}\",+}; do printf \"$opt\" '%s' 1; done",
            "OLDPWD='-va[0]'; for opt in ~{' ',-}; do printf \"$opt\" '%s' 1; done",
            "HOME='-va[0]'; opt=$(printf '%s' ~{'x}',}); printf \"$opt\" '%s' 1",
            // Must 2: CaseBody inside CmdSub propagates sub_dv
            "HOME='-va[0]'; opt=$(case x in x) printf '%s' {~,};; esac); printf \"$opt\" '%s' 1",
            "opt=$(case x in x) printf '%s' '-va[0]';; esac); printf \"$opt\" '%s' 1",
            "v='-va[0]'; opt=$(case x in x) printf '%s' \"$v\";; esac); printf \"$opt\" '%s' 1",
            "HOME='-va[0]'; opt=$(case x in x) printf '%s' ~;; esac); printf \"$opt\" '%s' 1",
            "v='-va[0]'; opt=$(case x in a) echo ok;; x) printf '%s' \"$v\";; esac); printf \"$opt\" '%s' 1",
            "opt=$(case x in x) case y in y) printf '%s' '-va[0]';; esac;; esac); printf \"$opt\" '%s' 1",
            "opt=$(case x in x) printf '%s' \"${v:--va[0]}\";; esac); printf \"$opt\" '%s' 1",
            // Must 3: tilde-colon suffix, ArrayAssign [0]=... param_in_assign_rhs, non-assign <ident>=~ / :~
            "HOME='-va[0]'; for opt in ~:a; do printf \"${opt%:a}\" '%s' 1; done",
            "OLDPWD='-va[0]'; for opt in ~-:a; do printf \"${opt%:a}\" '%s' 1; done",
            "PWD='-va[0]'; for opt in ~+:a; do printf \"${opt%:a}\" '%s' 1; done",
            "HOME='-va[0]'; opt=(~:a); printf \"${opt[0]%:a}\" '%s' 1",
            "HOME='-va[0]'; opt=([0]=${x:-~:a}); printf \"${opt[0]%:a}\" '%s' 1",
            "OLDPWD='-va[0]'; opt=([0]=${x:-~-:a}); printf \"${opt[0]%:a}\" '%s' 1",
            "HOME='-va[0]'; opt=([0]=${x:-:~}); printf \"${opt[0]#:}\" '%s' 1",
            "x=a; HOME='-va[0]'; opt=$(printf '%s' \"${x/a/~:b}\"); printf \"${opt%:b}\" '%s' 1",
            "x=a; OLDPWD='-va[0]'; opt=$(printf '%s' \"${x/a/~-:b}\"); printf \"${opt%:b}\" '%s' 1",
            "HOME='-va[0]'; for opt in x=~; do printf \"${opt#x=}\" '%s' 1; done",
            "OLDPWD='-va[0]'; for opt in x=~-; do printf \"${opt#x=}\" '%s' 1; done",
            "PWD='-va[0]'; for opt in x=~+; do printf \"${opt#x=}\" '%s' 1; done",
            "HOME='-va[0]'; opt=$(printf '%s' x=b:~); printf \"${opt#x=b:}\" '%s' 1",
            "HOME='-va[0]'; opt=$(printf '%s' x=~:a); printf \"${opt%:a}\" '%s' 1",
            "HOME='-va[0]'; printf ~:a '%s' 1",
            // Must 4: ${var:=...} / ${var=...} general variable tracking
            "unset opt; : ${opt:=-va[0]}; printf \"$opt\" '%s' 1",
            "unset opt; : ${opt=-va[0]}; printf \"$opt\" '%s' 1",
            "HOME='-va[0]'; unset opt; : ${opt:=~}; printf \"$opt\" '%s' 1",
            "OLDPWD='-va[0]'; unset opt; : ${opt=~-}; printf \"$opt\" '%s' 1",
            "PWD='-va[0]'; unset opt; : ${opt:=~+}; printf \"$opt\" '%s' 1",
            "opt=(); : ${opt[0]:=-va[0]}; printf \"${opt[0]}\" '%s' 1",
            "opt=(); : ${opt[0]=-va[0]}; printf \"${opt[0]}\" '%s' 1",
            "opt=('-v'); : ${opt[1]:='a[0]'}; printf \"${opt[*]}\" '%s' 1",
            "v='-va[0]'; unset opt; : ${opt:=$v}; printf \"$opt\" '%s' 1",
            "unset opt; : \"${opt:=-va[0]}\"; printf \"$opt\" '%s' 1",
            // Must 5: ArgMode::ReadOpt attached -a[...] bracket glob
            "read -a[H]OME <<< '-va[0]'; set -- ~; printf \"$1\" '%s' 1",
            "read -ra[O]LDPWD <<< '-va[0]'; set -- ~-; printf \"$1\" '%s' 1",
            "read -a[P]WD <<< '-va[0]'; set -- ~+; printf \"$1\" '%s' 1",
            "read -a[I]FS <<< '-va[0]'; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1",
            // Must 6: declaration builtin brace expansion with quoted/escaped { or }
            "export {x,a='}',HOME=-va[0]}; set -- ~; printf \"$1\" '%s' 1",
            "export {x,a='{',opt=-va[0]}; printf \"$opt\" '%s' 1",
            "export {x,a=\\},HOME=-va[0]}; set -- ~; printf \"$1\" '%s' 1",
            "export {x,a=\\{,opt=-va[0]}; printf \"$opt\" '%s' 1",
            "export {x,a=\"}\",OLDPWD=-va[0]}; set -- ~-; printf \"$1\" '%s' 1",
            "readonly {x,a='}',PWD=-va[0]}; set -- ~+; printf \"$1\" '%s' 1",
            "readonly {x,a='{',opt=-va[0]}; printf \"$opt\" '%s' 1",
            "declare -- {x,a='}',HOME=-v}; opt=~; opt+='a[0]'; printf \"$opt\" '%s' 1",
            "declare -- {x,a='{',opt=-va[0]}; printf \"$opt\" '%s' 1",
            "f(){ local -- {x,a='}',HOME=-v}; opt=~; opt+='a[0]'; printf \"$opt\" '%s' 1; }; f",
            "typeset -- {x,a='}',HOME=-v}; opt=~; opt+='a[0]'; printf \"$opt\" '%s' 1",
            "export {x,a='}',IFS=-va[0]}; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1",
            // Must 7: declaration builtin RHS stepped brace range
            "export opt=-{t..w..2}a[0]; printf \"$opt\" '%s' 1",
            "export HOME=-{t..w..2}a[0]; set -- ~; printf \"$1\" '%s' 1",
            "export OLDPWD=-{t..w..2}a[0]; set -- ~-; printf \"$1\" '%s' 1",
            "export PWD=-{t..w..2}a[0]; set -- ~+; printf \"$1\" '%s' 1",
            "readonly opt=-{t..w..2}a[0]; printf \"$opt\" '%s' 1",
            "declare opt=-{t..w..2}a[0]; printf \"$opt\" '%s' 1",
            "declare -- opt=-{t..w..2}a[0]; printf \"$opt\" '%s' 1",
            "f(){ local opt=-{t..w..2}a[0]; printf \"$opt\" '%s' 1; }; f",
            "typeset opt=-{t..w..2}a[0]; printf \"$opt\" '%s' 1",
            // Should 2: CmdSub non-tilde brace-range stdout filter
            "opt=$(printf '%s\\n' -{t..w..2}a[0] | tail -n 1); printf \"$opt\" '%s' 1",
        ];
        for cmd in bypass_cases {
            assert_eq!(
                selected_names(cmd),
                all,
                "expected all entries for opaque command: {cmd:?}"
            );
        }
    }

    #[test]
    fn select_controls_preserve_selective_dispatch() {
        assert_eq!(
            selected_names("gh pr merge 1 -R owner/repo"),
            vec!["gh-gate.sh"]
        );
        assert_eq!(selected_names("git commit -m msg"), vec!["git-gate.sh"]);
        assert!(selected_names("ls -la").is_empty());
        assert!(selected_names("echo $HOME").is_empty());
        assert!(selected_names("echo $(date)").is_empty());
        assert!(selected_names("[ -f foo ] && ls").is_empty());
        assert_eq!(
            selected_names("git status && \\\n  git diff"),
            vec!["git-gate.sh"]
        );
        assert!(selected_names("# only comment").is_empty());
        assert_eq!(selected_names("env -u FOO git status"), vec!["git-gate.sh"]);
        assert_eq!(selected_names("time -p git status"), vec!["git-gate.sh"]);
        assert!(selected_names("find . -name '*.rs'").is_empty());
        assert_eq!(
            selected_names("git commit -m \"$(cat <<'EOF'\nfix: don't break\nEOF\n)\""),
            vec!["git-gate.sh"]
        );
        assert_eq!(
            selected_names("git commit -F - <<'EOF'\nfeat: demo\n\n* item 1\nEOF"),
            vec!["git-gate.sh"]
        );
        assert_eq!(
            selected_names("gh pr create --body \"$(cat <<'EOF'\n## Summary\n* change 1\nEOF\n)\""),
            vec!["gh-gate.sh"]
        );
        assert!(selected_names("cat <<'EOF' > /tmp/x\n$HOME/bin\nEOF").is_empty());
        assert!(selected_names("cat <<'EOF'\neval is dangerous\nEOF").is_empty());
        assert!(selected_names("cat <<EOF\nhello $HOME\nEOF").is_empty());
        assert!(selected_names("cat <<-'EOF'\n\t\thello\n\tEOF").is_empty());
        assert!(selected_names("[[ -n \"$a\" && \"$b\" == \"c\" ]] && echo ok").is_empty());
        assert!(selected_names("[[ ( -n \"$a\" && -n \"$b\" ) ]] && echo ok").is_empty());
        assert!(selected_names("[[ (( -n \"$a\" )) ]] && echo ok").is_empty());
        assert_eq!(
            selected_names("[[ ( -n \"$a\" ]] && echo ok"),
            vec!["gh-gate.sh", "git-gate.sh", "sub-gate.sh"]
        );
        assert!(
            selected_names("case \"$x\" in\n  *.rs) echo rust ;;\n  *) echo other ;;\nesac")
                .is_empty()
        );
        assert!(selected_names("case x in (a|b) echo ok ;; esac").is_empty());
        assert!(selected_names("arr=($x); echo ok").is_empty());
        assert!(selected_names("arr=(*.txt); echo ok").is_empty());
        assert!(selected_names("a[0]=1; echo \"${a[0]}\"").is_empty());
        assert!(selected_names("(( 1 + 1 )) && echo ok").is_empty());
        assert!(selected_names("echo $'hello\\nworld'").is_empty());
        assert!(selected_names("echo $((1+1))#foo").is_empty());
        assert!(selected_names("echo ${x}#foo").is_empty());
        // Round 3 controls
        assert!(selected_names("env -u sh echo ok").is_empty());
        assert!(selected_names("(echo hi | xargs echo ok)").is_empty());
        assert!(selected_names("echo 1 | xargs --eof=END echo ok").is_empty());
        assert!(selected_names("echo 1 | xargs --replace=R echo ok").is_empty());
        assert!(selected_names("echo 1 | xargs -E END echo ok").is_empty());
        assert!(selected_names("echo 1 | xargs -I R echo R").is_empty());
        // wrapper の後ろの = を含む語 (クォート済みの代入) はコマンド位置を続けて fail-closed、コマンド後の引数の = は透明のまま
        assert!(selected_names("env 'A=b' echo ok").is_empty());
        assert_eq!(selected_names("env A=b gh pr list"), vec!["gh-gate.sh"]);
        assert_eq!(selected_names("env 'A=b' gh pr list"), vec!["gh-gate.sh"]);
        assert!(selected_names("sudo -u root echo a=b").is_empty());
        assert!(selected_names("timeout 5 echo a=b").is_empty());
        // 語に直結する `((` と for の後ろの `((` (算術 for など) は opaque、普通の for / if / while / 算術コマンドは透明のまま
        assert!(selected_names("for f in a b; do echo $f; done").is_empty());
        assert_eq!(selected_names("for i in 1 2; do git status; done"), vec!["git-gate.sh"]);
        assert!(selected_names("if ((1)); then echo ok; fi").is_empty());
        assert_eq!(selected_names("if [ -f x ]; then git status; fi"), vec!["git-gate.sh"]);
        assert!(selected_names("time ((1)) && echo ok").is_empty());
        assert!(selected_names("f() ((1)); f").is_empty());
        assert!(selected_names("while read l; do echo $l; done < in").is_empty());
        // wrapper のオプション引数が展開で argv の数を変えうる形は fail-closed、普通の引数は透明のまま
        assert!(selected_names("env -u FOO echo hi").is_empty());
        assert!(selected_names("env -u A=b echo ok").is_empty());
        assert!(selected_names("sudo -u user ls").is_empty());
        assert!(selected_names("timeout -k 5 10 echo hi").is_empty());
        assert_eq!(selected_names("env -u FOO gh pr list"), vec!["gh-gate.sh"]);
        // xargs の置換文字列がコマンド位置に来る形は fail-closed、置換文字列を引数に使うだけの形は透明のまま
        assert!(selected_names("xargs -I % echo %").is_empty());
        assert!(selected_names("xargs -I {} echo {}").is_empty());
        assert!(selected_names("xargs -I % sudo cp % x").is_empty());
        assert!(selected_names("xargs -I R env FOO=R echo R").is_empty());
        assert_eq!(selected_names("xargs -I % gh pr list %"), vec!["gh-gate.sh"]);
        assert!(selected_names("echo 1 | xargs -IR echo R").is_empty());
        // xargs の 2 本目の置換指定・代入形の語の判定を広げても、置換文字列を引数に使うだけの形と置換指定を伴わない内側の xargs は透明のまま
        assert!(selected_names("xargs -I X xargs -n 1 echo X").is_empty());
        assert!(selected_names("xargs -I {} find {} -name x").is_empty());
        assert!(selected_names("xargs -I R env FOO=R echo").is_empty());
        assert!(selected_names(">\"$DEST\" echo ok").is_empty());
        assert!(selected_names(">$DEST echo ok").is_empty());
        assert_eq!(selected_names(">\"$DEST\" git status"), vec!["git-gate.sh"]);
        assert!(selected_names("function f { echo ok; }; f").is_empty());
        assert_eq!(
            selected_names("function f { git status; }; f"),
            vec!["git-gate.sh"]
        );
        assert!(selected_names("v=abcdef; echo \"${v:1:2}\"").is_empty());
        assert!(selected_names("v=abcdef; echo \"${v: -2}\"").is_empty());
        assert!(selected_names("echo \"${v:-default}\"").is_empty());
        assert!(selected_names("echo \"${v:-https://example.com}\"").is_empty());
        assert!(selected_names("find \"$DIR\" -type f").is_empty());
        assert!(selected_names("find . -name \"$PAT\"").is_empty());
        // Round 4 controls (R2-M1..M4 / R2-S1 / R2-N1)
        assert!(selected_names("env -u 2>/dev/null foo echo ok").is_empty());
        assert!(selected_names("echo hi 2>/dev/null").is_empty());
        assert!(selected_names("echo \"${?:0:1}\"").is_empty());
        assert!(selected_names("echo \"${-:0:1}\"").is_empty());
        assert!(selected_names("echo \"${?:-default}\"").is_empty());
        assert!(selected_names("echo \"${-:-default}\"").is_empty());
        assert!(selected_names("echo \"${v-foo:bar}\"").is_empty());
        assert!(selected_names("time function f { echo ok; }; f").is_empty());
        assert_eq!(
            selected_names("time function f { git status; }; f"),
            vec!["git-gate.sh"]
        );
        assert!(selected_names("env function f").is_empty());
        assert!(selected_names("env function f { g$()h; }").is_empty());
        assert!(selected_names("echo 1 | xargs --max-lines=1 echo ok").is_empty());
        assert!(selected_names("find ~/dir -type f").is_empty());
        assert!(selected_names("find src/{a,b} -type f").is_empty());
        assert!(selected_names("find {src,tests} -type f").is_empty());
        assert!(selected_names("find \"${DIR:-.}\" -type f").is_empty());
        assert!(selected_names("find . >$'out' -type f").is_empty());
        // Round 5 controls (R3-M1 / R3-M2 / R3-M3 / R3-S1 / R3-N1)
        // `${!v:-default}` と `${!v-foo:bar}` は実際に間接展開として v の中身を評価するため Round 6 で bypass_cases へ移動した。
        // `$!` の部分展開・`${!#}`/`${!?}`・配列キー列挙 `${!a[@]}` は引き続き透明のまま保つ
        assert!(selected_names("echo \"${!:0:1}\"").is_empty());
        assert!(selected_names("echo \"${!#:0:1}\"").is_empty());
        assert!(selected_names("echo \"${!?:0:1}\"").is_empty());
        assert!(selected_names("echo \"${!:-default}\"").is_empty());
        assert!(selected_names("echo \"${!a[@]}\"").is_empty());
        // Round 6 controls
        assert!(selected_names("echo \"${!a[*]}\"").is_empty());
        assert!(selected_names("echo \"${v:-!}\"").is_empty());
        assert!(selected_names("declare -p n; echo ok").is_empty());
        assert!(selected_names("declare -a n; echo ok").is_empty());
        assert!(selected_names("declare -x FOO=-n; echo ok").is_empty());
        assert!(selected_names("declare -a foo=(-n); echo ok").is_empty());
        assert!(selected_names("echo declare -n").is_empty());
        assert!(selected_names("env -u 00000000000000000002>/dev/null foo echo ok").is_empty());
        assert!(selected_names("env -u 2147483647>/dev/null foo echo ok").is_empty());
        assert!(selected_names("env -u 2147483648>/dev/null echo ok").is_empty());
        assert!(selected_names("unset v w; echo ${v:-${w:-'$(g$()h pr merge 1)'}}").is_empty());
        assert!(selected_names("unset v; echo ${v:-$'$(g$()h pr merge 1)'}").is_empty());
        assert!(selected_names("find ~+0/dir -type f").is_empty());
        assert!(selected_names("find ~user -type f").is_empty());
        assert!(selected_names("find src/{a,b}-test -type f").is_empty());
        assert!(selected_names("find src/{1..3} -type f").is_empty());
        assert!(selected_names("find ~/{a,b} -type f").is_empty());
        assert!(selected_names("find . -maxdepth 0 -exec echo --file={} \\;").is_empty());
        assert!(selected_names("find . -maxdepth 0 -exec echo -f={} \\;").is_empty());
        assert!(selected_names("find . -maxdepth 0 -exec echo -I{} \\;").is_empty());
        // リダイレクト対象語内の行継続はコマンドにならないので透明
        assert!(selected_names(">out\\\n.txt printf ok").is_empty());
        assert!(selected_names(">\"out\\\n.txt\" printf ok").is_empty());
        assert!(selected_names("2>/dev/n\\\null printf ok").is_empty());
        // Round 7 controls
        assert!(selected_names("f(){ local x=\"$1\"; echo \"$x\"; }; f ok").is_empty());
        assert!(selected_names("f(){ local out=$(pwd); echo \"$out\"; }; f").is_empty());
        assert!(selected_names("declare -a arr=(-n); echo ok").is_empty());
        assert!(selected_names("declare x=~/dir; echo ok").is_empty());
        assert!(selected_names("declare x={a,b}; echo ok").is_empty());
        assert!(selected_names("declare -a a[0]=1; echo ok").is_empty());
        assert!(selected_names("declare -a a[0]; echo ok").is_empty());
        assert!(selected_names("declare -- -n; echo ok").is_empty());
        assert!(selected_names("declare a=1 -n; echo ok").is_empty());
        assert!(selected_names("declare -a foo=(-n) \"$x\"; echo ok").is_empty());
        assert!(selected_names("echo \"${v:-{}}\"; echo ok").is_empty());
        assert!(selected_names("echo \"${v:-{a,b}}\"; echo ok").is_empty());
        assert!(selected_names("echo $(( (1)\\\n ))").is_empty());
        assert!(selected_names("echo \"$\\\n(date)\"").is_empty());
        // Round 8 controls
        assert!(selected_names("declare {fd}>/dev/null x=1; echo ok").is_empty());
        assert!(selected_names("declare {fd}>/dev/null -a x; echo ok").is_empty());
        assert!(selected_names("declare {fd}<<EOF x=1\nhi\nEOF").is_empty());
        assert!(selected_names("{fd}>/dev/null echo ok").is_empty());
        assert!(selected_names("declare >\"$log\" x=1; echo ok").is_empty());
        assert!(selected_names("declare -a a[0] b; echo ok").is_empty());
        assert!(selected_names("declare a=zzz_* -n; echo ok").is_empty());
        assert!(selected_names("declare 'a*' -n; echo ok").is_empty());
        // S1 controls
        assert!(selected_names("echo \"${v%'}\" #'}\"").is_empty());
        assert_eq!(
            selected_names("echo \"${v%'}\" #'}\" ; git status"),
            vec!["git-gate.sh"]
        );
        assert!(selected_names("echo \"${v%'}'}\"").is_empty());
        assert!(selected_names("echo \"${v#'a'}\"").is_empty());
        assert!(selected_names("echo \"${v/'a'/'b'}\"").is_empty());
        assert!(selected_names("echo \"${v%'a\"b'}\"").is_empty());
        assert!(selected_names("echo \"${v%''}\"").is_empty());
        assert!(selected_names("echo \"${v%$'\\x27'}\"").is_empty());
        assert!(selected_names("echo \"${v:-\"'\"}\"").is_empty());
        // S2 controls
        assert!(selected_names("declare -i x=0; echo ok").is_empty());
        assert!(selected_names("declare -i x=-1; echo ok").is_empty());
        assert!(selected_names("f(){ local -i i=0; echo \"$i\"; }; f").is_empty());
        assert!(selected_names("typeset -i count=42; echo ok").is_empty());
        assert!(selected_names("declare -i a[0]=1; echo ok").is_empty());
        assert!(selected_names("declare +i x=y; echo ok").is_empty());
        assert!(selected_names("declare x='a[0]'; echo ok").is_empty());
        // S3 controls
        assert!(selected_names("printf -v var '%s' x").is_empty());
        assert!(selected_names("printf -vvar '%s' x").is_empty());
        assert!(selected_names("printf -v var '%s' 'a[0]'").is_empty());
        assert!(selected_names("printf '%s' -v 'a[0]'").is_empty());
        assert!(selected_names("printf -- -v 'a[0]'").is_empty());
        assert!(selected_names("read x").is_empty());
        assert!(selected_names("read -r x y").is_empty());
        assert!(selected_names("read -r -p \"[prompt]\" x").is_empty());
        assert!(selected_names("read -rp \"[prompt]\" x").is_empty());
        assert!(selected_names("read -r -a arr <<< \"1 2\"").is_empty());
        assert!(selected_names("read -p \"$prompt\" x").is_empty());
        assert!(selected_names("unset v w").is_empty());
        assert!(selected_names("unset -v v w").is_empty());
        assert!(selected_names("unset -f fn").is_empty());
        assert!(selected_names("a=(1 2 3)").is_empty());
        assert!(selected_names("a=([0]=1 [1]=2)").is_empty());
        assert!(selected_names("a=(\"[x]=1\")").is_empty());
        assert!(selected_names("a=('[x]=1')").is_empty());
        assert!(selected_names("a=([a-z]*)").is_empty());
        assert!(selected_names("a=([0]+=1)").is_empty());
        assert!(selected_names("[[ -v var ]]").is_empty());
        assert!(selected_names("[[ \"$a\" == -v && \"$b\" == \"foo[0]\" ]]").is_empty());
        assert!(selected_names("[[ \"$a\" == -v ]]").is_empty());
        assert!(selected_names("test -v var").is_empty());
        assert!(selected_names("[ -v var ]").is_empty());
        assert!(selected_names("[ \"$a\" = \"$b\" ]").is_empty());
        assert!(selected_names("[ \"$a\" = -v ]").is_empty());
        assert!(selected_names("[ -d ~/foo ]").is_empty());
        assert!(selected_names("test $op -v var").is_empty());
        assert!(selected_names("[ $op -v var ]").is_empty());
        assert!(selected_names("wait -p var").is_empty());
        assert!(selected_names("wait -p var $!").is_empty());
        assert!(selected_names("wait -n").is_empty());
        assert!(selected_names("wait $!").is_empty());
        assert!(selected_names("wait -n $!").is_empty());
        assert!(selected_names("wait $pid").is_empty());
        assert!(selected_names("wait $f var").is_empty());
        assert!(selected_names("wait $f -np var").is_empty());
        assert!(selected_names("wait $f -- -p 'v[$(g$()h pr merge 1)]'").is_empty());
        // #1358 controls: find 最初のパス語と既知の値を取る主キーの値位置は透明のまま
        assert!(selected_names("xargs -I {} find {}/sub -name x").is_empty());
        assert!(selected_names("xargs -J X find X -name x").is_empty());
        assert!(selected_names("xargs --replace find {} -name x").is_empty());
        assert!(selected_names("xargs -I {} env find {} -name x").is_empty());
        assert!(selected_names("xargs -I {} find . -name {}").is_empty());
        assert!(selected_names("xargs -I {} find . -name \"*{}*\"").is_empty());
        assert!(selected_names("xargs -I X find . -maxdepth X").is_empty());
        assert!(selected_names("xargs -I X find -name X").is_empty());
        assert!(selected_names("xargs -I X find . ! -name X").is_empty());
        assert!(selected_names("xargs -I X find . \\( -name X \\)").is_empty());
        assert!(selected_names("xargs -I X find . -fprintf X fmt").is_empty());
        assert!(selected_names("xargs -I X find . -fprintf out X").is_empty());
        assert!(selected_names("xargs -I X find . -newermt X").is_empty());
        assert!(selected_names("xargs -I X find . -name X -print").is_empty());
        // Audit round-2 controls
        assert!(selected_names("case a in a) cat <<X; esac\nhello\nX").is_empty());
        assert!(selected_names("case a in a) cat <<'X'; esac\n$(e$()cho GATE_AUDIT_MARKER)\nX").is_empty());
        assert!(selected_names("cat <<X; case a in a) ;; esac\nhello\nX").is_empty());
        assert!(selected_names("cat <<X; a=(1 2)\nhello\nX").is_empty());
        assert!(selected_names("declare -I y=0; echo ok").is_empty());
        assert!(selected_names("declare +I y=0; echo ok").is_empty());
        assert!(selected_names("declare -I a[0]=1; echo ok").is_empty());
        assert!(selected_names("declare -I +i y=x; echo ok").is_empty());
        assert!(selected_names("declare +iI y=x; echo ok").is_empty());
        assert!(selected_names("declare +I +i y=x; echo ok").is_empty());
        assert!(selected_names("printf -v d '%s' x").is_empty());
        assert!(selected_names("printf -v d -- -v 'a[0]'").is_empty());
        assert!(selected_names("printf -v a '%s' -{v,v}b[0]").is_empty());
        assert!(selected_names("printf '%s' hello").is_empty());
        assert!(selected_names("printf 'a[x]' '%s' 1").is_empty());
        assert!(selected_names("printf $opt -- -v 'a[0]'").is_empty());
        assert!(selected_names("printf '%s' -v 'a[0]'").is_empty());
        assert!(selected_names("printf -- -v 'a[0]'").is_empty());
        assert!(selected_names("printf \"{-v,x}\" 'a[x]' '%s' 1").is_empty());
        assert!(selected_names("printf '{-v,x}' 'a[x]' '%s' 1").is_empty());
        assert!(selected_names("printf {foo} 'a[x]' '%s' 1").is_empty());
        assert!(selected_names("printf -x 'a[x]' '%s' 1").is_empty());
        assert!(selected_names("printf \"$fmt\" hello").is_empty());
        assert!(selected_names("printf [v] '%s' 1").is_empty());
        assert!(selected_names("printf - '%s' 1").is_empty());
        assert!(selected_names("printf '-' '%s' 1").is_empty());
        assert!(selected_names("tag='[v1.0-rc1]'; printf \"$tag %s\" ok").is_empty());
        assert!(selected_names("a='va[0]'; b='-'; printf \"$a$b\" '%s' 1").is_empty());
        assert!(selected_names("if true; then opt='-'; else opt='va[0]'; fi; printf \"$opt\" '%s' 1").is_empty());
        assert!(selected_names("export FOO=bar; printf \"$FOO\" hello").is_empty());
        assert!(selected_names("readonly FMT='%s'; printf \"$FMT\" hello").is_empty());
        assert!(selected_names("arr=(hello world); printf \"$arr\" '%s' 1").is_empty());
        assert!(selected_names(": {fd}>/dev/null").is_empty());
        assert!(selected_names(": {a,b}>/dev/null").is_empty());
        assert!(selected_names(": {a[x]} >/dev/null").is_empty());
        assert!(selected_names(": \"{a[x]}\">/dev/null").is_empty());
        assert!(selected_names("printf '%s\\n' '$[x]'").is_empty());
        // Round 5 controls & boundaries
        assert!(selected_names("opt=(); printf \"${opt[@]}\" '%s' 1").is_empty());
        assert!(selected_names("opt=('hello'); opt+=('world'); printf \"${opt[@]}\" '%s' 1").is_empty());
        assert!(selected_names("opt=('-v'); opt=('a[0]'); printf \"${opt[@]}\" '%s' 1").is_empty());
        assert!(selected_names("export \"FOO=bar\"; printf \"$FOO\" hello").is_empty());
        assert!(selected_names("readonly 'FMT=%s'; printf \"$FMT\" hello").is_empty());
        assert!(selected_names("declare \"x=hello\"; printf \"$x\" '%s' 1").is_empty());
        assert!(selected_names("case x in x) opt='-';; y) opt='va[0]';; esac; printf \"$opt\" '%s' 1").is_empty());
        assert!(selected_names("case x in x) opt='hello';; esac; printf \"$opt\" '%s' 1").is_empty());
        // Round 6 controls & boundaries
        assert!(selected_names("opt=([1]='hello' [0]='world'); printf \"${opt[@]}\" '%s' 1").is_empty());
        assert!(selected_names("opt[1]='hello'; opt[0]='world'; printf \"${opt[@]}\" '%s' 1").is_empty());
        assert!(selected_names("opt[10]='hello'; opt[2]='world'; printf \"${opt[@]}\" '%s' 1").is_empty());
        assert!(selected_names("opt[0]='hello'; opt[0]='world'; printf \"${opt[@]}\" '%s' 1").is_empty());
        assert!(selected_names("opt=([1]='-v'); opt=('a[0]'); printf \"${opt[@]}\" '%s' 1").is_empty());
        assert!(selected_names("opt[1]='-v'; opt=('a[0]'); printf \"${opt[@]}\" '%s' 1").is_empty());
        assert!(selected_names("opt='va[0]'; opt+='-'; printf \"$opt\" '%s' 1").is_empty());
        assert!(selected_names("opt=([1]='a[0]'); printf \"${opt[@]}\" '%s' 1").is_empty());
        assert!(selected_names("opt[0]='-v'; printf \"${opt[@]}\" '%s' 1").is_empty());
        // Round 7 controls & boundaries (スカラー全体置き換え・compound 全体置き換え・安全順)
        assert!(selected_names("opt='-'; opt='a[0]'; opt+='v'; printf \"$opt\" '%s' 1").is_empty());
        assert!(selected_names("opt='a[0]'; opt='-'; opt+='v'; printf \"$opt\" '%s' 1").is_empty());
        assert!(selected_names("opt='-v'; opt='a[0]'; printf \"$opt\" '%s' 1").is_empty());
        assert!(selected_names("opt=([1]='-'); opt=('a[0]'); opt+=('v'); printf \"${opt[@]}\" '%s' 1").is_empty());
        assert!(selected_names("opt=([1]='-v'); opt=('a[0]'); opt+=('x'); printf \"${opt[@]}\" '%s' 1").is_empty());
        assert!(selected_names("opt=([1]='a[0]'); opt=('-'); opt[0]+='v'; printf \"${opt[@]}\" '%s' 1").is_empty());
        assert!(selected_names("opt=('-' 'a[0]'); opt=('v'); printf \"${opt[@]}\" '%s' 1").is_empty());
        assert!(selected_names("opt=([1]='foo[0]-bar'); opt[0]='v'; printf \"${opt[@]}\" '%s' 1").is_empty());
        assert!(selected_names("opt='-a[0]'; opt+='v'; printf \"$opt\" '%s' 1").is_empty());
        // Round 8 controls & boundaries (IFS 既定/安全値・quoted/unquoted [@]・境界値)
        assert!(selected_names("opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1").is_empty());
        assert!(selected_names("IFS=' '; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1").is_empty());
        assert!(selected_names("IFS=$' \\t\\n'; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1").is_empty());
        assert!(selected_names("IFS=''; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1").is_empty());
        assert!(selected_names("IFS=':v'; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1").is_empty());
        assert!(selected_names("IFS=' '; IFS+='v'; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1").is_empty());
        assert!(selected_names("IFS='v'; opt=('-' 'a[0]'); printf \"${opt[@]}\" '%s' 1").is_empty());
        assert!(selected_names("IFS='v'; opt=('-' 'a[0]'); printf ${opt[@]} '%s' 1").is_empty());
        assert!(selected_names("IFS='v'; opt=(); printf \"${opt[*]}\" '%s' 1").is_empty());
        assert!(selected_names("IFS='v'; opt=('a[0]'); printf \"${opt[*]}\" '%s' 1").is_empty());
        assert!(selected_names("IFS='-'; opt=('a[0]'); printf \"${opt[*]}\" '%s' 1").is_empty());
        assert!(selected_names("IFS='v'; opt=('hello' 'world'); printf \"${opt[*]}\" '%s' 1").is_empty());
        assert!(selected_names("IFS='v'; opt=('a' 'b' 'c'); printf \"${opt[*]}\" '%s' 1").is_empty());
        assert!(selected_names("sep='v'; IFS=\"$sep\"; opt=('hello' 'world'); printf \"${opt[*]}\" '%s' 1").is_empty());
        assert!(selected_names("IFS='v'; opt=('-' 'a[0]'); printf \"${#opt[*]}\" '%s' 1").is_empty());
        assert!(selected_names("IFS='v'; opt=('-' 'a[0]'); printf -- \"${opt[*]}\" '%s' 1").is_empty());
        assert!(selected_names("unset IFS; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1").is_empty());
        assert!(selected_names("IFS='v'; opt=('-' 'a[0]'); echo \"${opt[*]}\"").is_empty());
        // Round 9 controls & boundaries
        assert!(selected_names("IFS=$'a\\0'v; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1").is_empty());
        assert!(selected_names("IFS=$'\\0'a; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1").is_empty());
        assert!(selected_names("IFS=''; : \"${x:-${IFS:=a}}\"; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1").is_empty());
        assert!(selected_names("IFS=''; dummy=(\"${IFS:=a}\"); opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1").is_empty());
        assert!(selected_names("IFS=''; [[ -n \"${IFS:=a}\" ]]; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1").is_empty());
        assert!(selected_names("IFS={x,v}; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1").is_empty());
        assert!(selected_names("export {x,FOO=bar}; echo ok").is_empty());
        assert!(selected_names("wait -p var; IFS+='v'; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1").is_empty());
        assert!(selected_names("HOME='v'; IFS=''; : \"${IFS:=~}\"; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1").is_empty());
        assert!(selected_names("for f in a b; do opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1; done").is_empty());
        assert!(selected_names("for opt in -v 'a[0]'; do printf \"$opt\" '%s' 1; done").is_empty());
        assert!(selected_names("declare -l IFS='X'; opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1").is_empty());
        assert!(selected_names("set -- 'hello' 'world'; IFS='v'; printf \"$*\" '%s' 1").is_empty());
        assert!(selected_names("set -- -v 'a[0]'; printf \"$1\" '%s' 1").is_empty());
        assert!(selected_names("set -euo pipefail; IFS='v'; printf \"$*\" '%s' 1").is_empty());
        // Round 10 controls & boundaries
        assert!(selected_names("set \"--\"; printf \"$1\" '%s' 1").is_empty());
        assert!(selected_names("set \"--\" 'hello' '-va[0]'; printf \"$1\" '%s' 1").is_empty());
        assert!(selected_names("set \"--\" 'a' 'b' '-va[0]'; printf \"$2\" '%s' 1").is_empty());
        assert!(selected_names("set \"-e\" -- -v 'a[0]'; printf \"$1\" '%s' 1").is_empty());
        assert!(selected_names("set \\-\\- 'hello' 'world'; printf \"$1\" '%s' 1").is_empty());
        assert!(selected_names("set -- 'hello' 'world'; for opt; do printf \"$opt\" '%s' 1; done").is_empty());
        assert!(selected_names("set -- 'hello'; for IFS; do opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1; done").is_empty());
        assert!(selected_names("for opt\nin -v 'a[0]'; do printf \"$opt\" '%s' 1; done").is_empty());
        assert!(selected_names("for IFS\nin a b; do opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1; done").is_empty());
        assert!(selected_names("for opt in 'hello' 'world'\ndo printf \"$opt\" '%s' 1; done").is_empty());
        assert!(selected_names("for opt in\ndo printf \"$opt\" '%s' 1; done").is_empty());
        assert!(selected_names("for f\ndo echo \"$f\"; done").is_empty());
        // Round 11 controls & boundaries
        assert!(selected_names("set -e -- 'hello' 'world'; printf \"$1\" '%s' 1").is_empty());
        assert!(selected_names("set -o errexit -- 'hello' 'world'; printf \"$1\" '%s' 1").is_empty());
        assert!(selected_names("set -oo posix noglob -- 'hello' 'world'; printf \"$1\" '%s' 1").is_empty());
        assert!(selected_names("set -ooo posix noglob errexit -- 'hello' 'world'; printf \"$1\" '%s' 1").is_empty());
        assert!(selected_names("set -- 'hello'; for opt\n{>/dev/null printf \"$opt\" '%s' 1;}").is_empty());
        assert!(selected_names("set -- \"$FOO\" 'hello'; printf \"$1\" '%s' 1").is_empty());
        assert!(selected_names("set -- 'a' 'b'; set -- \"$*\" 'hello'; printf \"$1\" '%s' 1").is_empty());
        assert!(selected_names("arr=(a b); set -- \"${#arr[@]}\" 'hello'; printf \"$1\" '%s' 1").is_empty());
        assert!(selected_names("set -- '-va[0]'; printf \"${0}\" '%s' 1").is_empty());
        assert!(selected_names("set -- '-va[0]'; printf \"${00}\" '%s' 1").is_empty());
        assert!(selected_names("set -- '-va[0]'; printf \"${02}\" '%s' 1").is_empty());
        assert!(selected_names("set -- 'hello' 'world'; printf \"${01}\" '%s' 1").is_empty());
        assert!(selected_names("time for i in 1 2 3; do echo \"$i\"; done").is_empty());
        assert!(selected_names("time -p for f in *.txt; do echo \"$f\"; done").is_empty());
        assert!(selected_names("! time for opt in 'hello' 'world'; do printf \"$opt\" '%s' 1; done").is_empty());
        assert!(selected_names("for f in [u-w]; do opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1; done").is_empty());
        assert!(selected_names("set -- hello world").is_empty());
        assert!(selected_names("set --;").is_empty());
        assert!(selected_names("set \"--\" foo bar").is_empty());
        assert!(selected_names("for i in 1 2 3; do echo \"$i\"; done").is_empty());
        assert!(selected_names("for f in *.txt; do echo \"$f\"; done").is_empty());
        assert!(selected_names("printf -- \"%s\\n\" hello").is_empty());
        // Round 12 controls & boundaries
        assert!(selected_names("arr=(a b); set -- \"${!arr[*]}\" 'user@example.com'").is_empty());
        assert!(selected_names("arr=(a b); set -- \"${!arr[*]}\" 'hello'; echo user@host").is_empty());
        assert!(selected_names("arr=(a b); set -- \"${!arr[*]}\" 'hello'").is_empty());
        assert!(selected_names("set -- v=1; printf \"$1\" '%s' 1").is_empty());
        assert!(selected_names("set -- a=1 b=2; for IFS; do opt=('-' 'a[0]'); printf \"${opt[*]}\" '%s' 1; done").is_empty());
        assert!(selected_names("for x in a=1 b=2 c=3; do printf \"$x\" '%s' 1; done").is_empty());
        assert!(selected_names("for f in *.txt; do printf '%s\\n' \"$f\"; done").is_empty());
        assert!(selected_names("for f in *; do echo \"$f\"; done").is_empty());
        assert!(selected_names("for opt in {a,b}; do printf \"$opt\" '%s' 1; done").is_empty());
        assert!(selected_names("for opt in {1..3}; do printf \"$opt\" '%s' 1; done").is_empty());
        assert!(selected_names("opt=(*.txt); echo \"${opt[@]}\"").is_empty());
        assert!(selected_names("opt=(a[0]); printf \"${opt[@]}\" '%s' 1").is_empty());
        assert!(selected_names("set -- ~; printf \"$1\" '%s' 1").is_empty());
        assert!(selected_names("HOME='hello'; set -- ~; printf \"$1\" '%s' 1").is_empty());
        assert!(selected_names("OLDPWD='hello'; set -- ~-; printf \"$1\" '%s' 1").is_empty());
        assert!(selected_names("PWD='hello'; set -- ~+; printf \"$1\" '%s' 1").is_empty());
        assert!(selected_names("HOME='-va[0]'; set -- ~user; printf \"$1\" '%s' 1").is_empty());
        assert!(selected_names("HOME='-va[0]'; set -- '~'; printf \"$1\" '%s' 1").is_empty());
        assert!(selected_names("HOME='-va[0]'; opt=\"${x:-~}\"; printf \"$opt\" '%s' 1").is_empty());
        // Round 13 controls & boundaries
        assert!(selected_names("HOME='-va[0]'; for opt in {~}; do printf \"$opt\" '%s' 1; done").is_empty());
        assert!(selected_names("HOME='-va[0]'; for opt in ~{a,b}; do printf \"$opt\" '%s' 1; done").is_empty());
        assert!(selected_names("OLDPWD='-va[0]'; for opt in ~{,}; do printf \"$opt\" '%s' 1; done").is_empty());
        assert!(selected_names("HOME='-va[0]'; opt=~{,}; printf \"$opt\" '%s' 1").is_empty());
        assert!(selected_names("x=a; HOME='-va[0]'; opt=${x/a/'~'}; printf \"$opt\" '%s' 1").is_empty());
        assert!(selected_names("x=a; HOME='-va[0]'; opt=${x/a/\"~\"}; printf \"$opt\" '%s' 1").is_empty());
        assert!(selected_names("x=a; HOME='-va[0]'; opt=${x/a/\\~}; printf \"$opt\" '%s' 1").is_empty());
        assert!(selected_names("x=a; HOME='-va[0]'; opt=${x/a/b~}; printf \"$opt\" '%s' 1").is_empty());
        assert!(selected_names("x=a; HOME='-va[0]'; opt=${x/a/safe}; printf \"$opt\" '%s' 1").is_empty());
        assert!(selected_names("x=a; opt=${x/a/~}; printf \"$opt\" '%s' 1").is_empty());
        assert!(selected_names("x=a; HOME='-va[0]'; opt=${x/a/~user}; printf \"$opt\" '%s' 1").is_empty());
        assert!(selected_names("read -r x <<< 'hello'; set -- ~; printf \"$1\" '%s' 1").is_empty());
        assert!(selected_names("unset HOME; : ${HOME:=hello}; set -- ~; printf \"$1\" '%s' 1").is_empty());
        assert!(selected_names("printf -v HOME '%s' 'hello'; echo ~").is_empty());
        assert!(selected_names("printf \"$fmt\" hello; set -- ~; printf \"$1\" '%s' 1").is_empty());
        // Round 14 controls & boundaries
        assert!(selected_names("HOME='-va[0]'; for opt in ~{}; do printf \"$opt\" '%s' 1; done").is_empty());
        assert!(selected_names("HOME='-va[0]'; opt=(~{a,b}); printf \"${opt[0]}\" '%s' 1").is_empty());
        assert!(selected_names("OLDPWD='-va[0]'; for opt in ~{,}/dir-1; do printf \"$opt\" '%s' 1; done").is_empty());
        assert!(selected_names("OLDPWD='-va[0]'; for opt in ~{a,b}-foo; do printf \"$opt\" '%s' 1; done").is_empty());
        assert!(selected_names("HOME='-va[0]'; opt=$(printf '%s' {~}); printf \"$opt\" '%s' 1").is_empty());
        assert!(selected_names("HOME='-va[0]'; opt=$(for f in {a,b}; do echo ok; done); printf \"$opt\" '%s' 1").is_empty());
        assert!(selected_names("HOME='hello'; opt=$(printf '%s' {~,}); printf \"$opt\" '%s' 1").is_empty());
        assert!(selected_names("x='/'; HOME='-va[0]'; opt=${x///~}; printf \"$opt\" '%s' 1").is_empty());
        assert!(selected_names("x='/'; HOME='-va[0]'; opt=${x/////~}; printf \"$opt\" '%s' 1").is_empty());
        assert!(selected_names("x='/'; HOME='-va[0]'; opt=${x////'~'}; printf \"$opt\" '%s' 1").is_empty());
        assert!(selected_names("x='/a'; HOME='-va[0]'; opt=\"${x///a/'~'}\"; printf \"$opt\" '%s' 1").is_empty());
        assert!(selected_names("HOME='-va[0]'; echo ${x:-:~}").is_empty());
        assert!(selected_names("HOME='-va[0]'; printf '%s\\n' ${x:-:~}").is_empty());
        assert!(selected_names("HOME='-va[0]'; opt=\"${x:-:~}\"; printf \"${opt#:}\" '%s' 1").is_empty());
        assert!(selected_names("HOME='-va[0]'; opt=\"${x:-~:a}\"; printf \"${opt%:a}\" '%s' 1").is_empty());
        assert!(selected_names("HOME='-va[0]'; opt=${x:-\":~\"}; printf \"${opt#:}\" '%s' 1").is_empty());
        assert!(selected_names("HOME='-va[0]'; opt=${x:-'~':a}; printf \"${opt%:a}\" '%s' 1").is_empty());
        assert!(selected_names("HOME='-va[0]'; echo ${x:-~:a}").is_empty());
        assert!(selected_names("read -r -p \"$prompt\" -a arr <<< '1 2'").is_empty());
        assert!(selected_names("read -rp \"$prompt\" x <<< '1'").is_empty());
        assert!(selected_names("read -r -a arr <<< 'hello'; set -- ~; printf \"$1\" '%s' 1").is_empty());
        assert!(selected_names("export {x,var=hello}; printf \"$var\" '%s' 1").is_empty());
        assert!(selected_names("export {x,HOME=hello}; set -- ~; printf \"$1\" '%s' 1").is_empty());
        assert!(selected_names("declare -- {x,FOO=bar}; printf \"$FOO\" '%s' 1").is_empty());
        // Round 15 controls & boundaries
        assert!(selected_names("OLDPWD='-va[0]'; for opt in ~{x,}-foo; do printf \"$opt\" '%s' 1; done").is_empty());
        assert!(selected_names("OLDPWD='-va[0]'; for opt in ~{a,b}-; do printf \"$opt\" '%s' 1; done").is_empty());
        assert!(selected_names("OLDPWD='-va[0]'; for opt in ~{a,}{b,c}-; do printf \"$opt\" '%s' 1; done").is_empty());
        assert!(selected_names("HOME='-va[0]'; for opt in ~{'x}',a}; do printf \"$opt\" '%s' 1; done").is_empty());
        assert!(selected_names("HOME='-va[0]'; for opt in ~{'x,}'}; do printf \"$opt\" '%s' 1; done").is_empty());
        assert!(selected_names("opt=$(case x in x) printf '%s' hello;; esac); printf \"$opt\" '%s' 1").is_empty());
        assert!(selected_names("v='-va[0]'; opt=$(case \"$v\" in -va*) printf '%s' hello;; esac); printf \"$opt\" '%s' 1").is_empty());
        assert!(selected_names("HOME='-va[0]'; for opt in :~; do printf \"$opt\" '%s' 1; done").is_empty());
        assert!(selected_names("HOME='-va[0]'; for opt in 1=~; do printf \"$opt\" '%s' 1; done").is_empty());
        assert!(selected_names("HOME='-va[0]'; for opt in \"x\"=~; do printf \"$opt\" '%s' 1; done").is_empty());
        assert!(selected_names("HOME='-va[0]'; for opt in x\\=~; do printf \"$opt\" '%s' 1; done").is_empty());
        assert!(selected_names("HOME='-va[0]'; for opt in x=b\\:~; do printf \"$opt\" '%s' 1; done").is_empty());
        assert!(selected_names(": ${opt:=hello}; printf \"$opt\" '%s' 1").is_empty());
        assert!(selected_names("x=hello; : ${opt:=$x}; printf \"$opt\" '%s' 1").is_empty());
        assert!(selected_names(": ${opt:=$x}; printf \"$opt\" '%s' 1").is_empty());
        assert!(selected_names("HOME='hello'; unset opt; : ${opt:=~}; printf \"$opt\" '%s' 1").is_empty());
        assert!(selected_names(": ${opt:--va[0]}; printf \"$opt\" '%s' 1").is_empty());
        assert!(selected_names("opt='-v'; : ${opt:=a[0]}; printf \"$opt\" '%s' 1").is_empty());
        assert!(selected_names("export {x,a='}',HOME=hello}; set -- ~; printf \"$1\" '%s' 1").is_empty());
        assert!(selected_names("export {x,a='{',opt=hello}; printf \"$opt\" '%s' 1").is_empty());
        assert!(selected_names("export {x,a='-va[0]',HOME=hello}; set -- ~; printf \"$1\" '%s' 1").is_empty());
        assert!(selected_names("declare -- {x,a='}',FOO=bar}; printf \"$FOO\" '%s' 1").is_empty());
        assert!(selected_names("export opt={1..5}; printf \"$opt\" '%s' 1").is_empty());
        assert!(selected_names("export opt=-{t..w..2}a[0]; echo ok").is_empty());
        assert!(selected_names("opt=-{t..w..2}a[0]; printf \"$opt\" '%s' 1").is_empty());
        assert!(selected_names("opt=$(printf '%s\\n' {1..5}); printf \"$opt\" '%s' 1").is_empty());
        assert!(selected_names("opt=$(ls -l src/{a,b}/[0-9]*); printf \"$opt\" '%s' 1").is_empty());
    }

    #[test]
    fn dash_v_sub_combine_both_is_associative_and_commutative() {
        let mut states = Vec::new();
        for bits in 0u8..128 {
            let d = DashVSub {
                dash: (bits & 1) != 0,
                v: (bits & 2) != 0,
                bracket: (bits & 4) != 0,
                dash_v: (bits & 8) != 0,
                v_bracket: (bits & 16) != 0,
                dash_bracket: (bits & 32) != 0,
                dash_v_bracket: (bits & 64) != 0,
            };
            states.push(d);
        }
        for &a in &states {
            for &b in &states {
                assert_eq!(DashVSub::combine_both(a, b), DashVSub::combine_both(b, a));
                for &c in &states {
                    assert_eq!(
                        DashVSub::combine_both(DashVSub::combine_both(a, b), c),
                        DashVSub::combine_both(a, DashVSub::combine_both(b, c)),
                    );
                }
            }
        }
        for b in 0u8..=255 {
            let s = DashVSub::from_single_byte(b);
            assert!(!s.dash_v && !s.v_bracket && !s.dash_bracket && !s.dash_v_bracket);
            if s.dash {
                assert!(DashVSub::UNKNOWN_IFS.dash);
            }
            if s.v {
                assert!(DashVSub::UNKNOWN_IFS.v);
            }
            if s.bracket {
                assert!(DashVSub::UNKNOWN_IFS.bracket);
            }
        }
        assert!(!DashVSub::combine_both(DashVSub::default(), DashVSub::UNKNOWN_IFS).dash_v_bracket);
    }

    // 素直な実装 (先頭の `[` で割る)。is_valid_assign_lhs を末尾走査にしても結果が変わらないことの基準
    fn assign_lhs_ref(bs: &[u8]) -> bool {
        let core = bs.strip_suffix(b"+").unwrap_or(bs);
        if let Some(inner) = core.strip_suffix(b"]") {
            let Some(pos) = inner.iter().position(|&b| b == b'[') else {
                return false;
            };
            let id = &inner[..pos];
            matches!(id.first(), Some(&c) if is_ident_start_b(c))
                && id[1..].iter().all(|&c| is_ident_char_b(c))
                && is_digits_only(&inner[pos + 1..])
        } else {
            matches!(core.first(), Some(&c) if is_ident_start_b(c))
                && core[1..].iter().all(|&c| is_ident_char_b(c))
        }
    }

    #[test]
    fn lhs_matches_reference_impl() {
        let alphabet = b"a0[]+=-";
        let mut buf: Vec<u8> = Vec::new();
        fn walk(buf: &mut Vec<u8>, alphabet: &[u8], depth: usize) {
            assert_eq!(is_valid_assign_lhs(buf), assign_lhs_ref(buf), "{buf:?}");
            if depth == 0 {
                return;
            }
            for &b in alphabet {
                buf.push(b);
                walk(buf, alphabet, depth - 1);
                buf.pop();
            }
        }
        walk(&mut buf, alphabet, 7);
        assert!(is_valid_assign_lhs(b"a[0]"));
        assert!(is_valid_assign_lhs(b"a[10]+"));
        assert!(!is_valid_assign_lhs(b"a[x]"));
        assert!(!is_valid_assign_lhs(b"a[]"));
    }

    // 添字が数字でない / 前に `=` がある語の `=` 連打で、語が伸びるほど遅くならない。
    // 旧実装は 256KiB で数秒かかった。上限は CI の揺れより十分大きく、O(n^2) だけを弾く値にしてある
    #[test]
    fn repeated_equals_in_invalid_assign_word_is_linear() {
        for cmd in [
            format!("find {}", "]=".repeat(131072)),
            "]=".repeat(131072),
            format!("find {}-{}", "a".repeat(131072), "=x".repeat(65536)),
        ] {
            let t = std::time::Instant::now();
            let _ = is_opaque(cmd.as_bytes());
            assert!(t.elapsed() < std::time::Duration::from_secs(2), "{:?}", t.elapsed());
        }
    }

    #[test]
    fn select_boundaries_and_line_continuation_strip() {
        let all = vec![
            "gh-gate.sh".to_string(),
            "git-gate.sh".to_string(),
            "sub-gate.sh".to_string(),
        ];
        assert!(selected_names("").is_empty());
        assert!(selected_names(": ; : && : || :\n").is_empty());
        assert_eq!(selected_names(";;; && || \n"), all);
        assert_eq!(selected_names("$x"), all);
        assert_eq!(selected_names("true; g$()h pr merge 1"), all);
        assert_eq!(selected_names("(echo hi"), all);

        assert_eq!(strip_command("g\\\nh pr merge 1"), "gh pr merge 1");
        assert_eq!(strip_command("g\\\r\nh pr merge 1"), "gh pr merge 1");
        assert_eq!(strip_command("g\\\\\nh"), "g\nh");
        assert_eq!(selected_names("echo g\\\nh"), vec!["gh-gate.sh"]);
        assert_eq!(selected_names("echo g\\\r\nh"), vec!["gh-gate.sh"]);
        assert_eq!(selected_names("g\"it\" status"), vec!["git-gate.sh"]);
        assert_eq!(strip_quotes("printf 'prefix\\\ng'it"), "printf prefix\ngit");
        assert_eq!(strip_command("printf 'prefix\\\ng'it"), "printf prefixgit");
        assert_eq!(
            selected_names("printf 'prefix\\\ng'it"),
            vec!["git-gate.sh"]
        );
        assert_eq!(
            selected_names("printf 'prefix\\\r\ng'it"),
            vec!["git-gate.sh"]
        );
        assert!(selected_names("printf 'prefix\\\ng'ot").is_empty());
        assert!(selected_names("printf 'prefixgit'").is_empty());
    }

    #[test]
    fn manifest_entry_deserialization_and_validation() {
        let base = r#"{"managed":[],"external":[],"inactive":[],"excluded":[],"dispatched":[{"command":"other.sh","via":"notice-bundle.sh","events":["SessionStart"],"targets":["claude"]},{"command":"a.sh","via":"bash-gates.sh","words":["git"]}]}"#;
        let m: Manifest = serde_json::from_str(base).unwrap();
        assert_eq!(m.dispatched.len(), 2);
        assert!(m.dispatched[1].fail_mode == FailMode::FailClose);
        assert_eq!(m.dispatched[1].timeout, 10);
        assert!(m.dispatched[1].fail_mode_reason.is_none());

        let entries: Vec<Entry> = m.dispatched.into_iter().filter(|e| e.via == PARENT).collect();
        assert!(validate_entries(&entries, Path::new("m.json")).is_ok());

        let mut gate = make_entry("a.sh", FailMode::FailClose, None);
        gate.events = Some(vec!["SessionStart".into()]);
        assert!(validate_entries(&[gate], Path::new("m.json")).is_err());

        let mut gate = make_entry("a.sh", FailMode::FailClose, None);
        gate.targets = Some(vec![]);
        assert!(validate_entries(&[gate], Path::new("m.json")).is_err());
        assert!(serde_json::from_str::<Manifest>(&base.replace(r#"["claude"]"#, "null")).is_err());

        let unknown_field = r#"{"dispatched":[{"command":"a.sh","via":"bash-gates.sh","word":["git"]}]}"#;
        assert!(serde_json::from_str::<Manifest>(unknown_field).is_err());

        let unknown_mode = r#"{"dispatched":[{"command":"a.sh","via":"bash-gates.sh","words":["git"],"fail_mode":"nope"}]}"#;
        assert!(serde_json::from_str::<Manifest>(unknown_mode).is_err());

        let e_boundary = |timeout, words: Vec<&str>, substrings: Vec<&str>| Entry {
            command: "a.sh".into(),
            via: PARENT.into(),
            events: None,
            targets: None,
            timeout,
            words: words.into_iter().map(String::from).collect(),
            substrings: substrings.into_iter().map(String::from).collect(),
            fail_mode: FailMode::FailClose,
            fail_mode_reason: None,
        };
        assert!(validate_entries(&[e_boundary(1, vec!["git"], vec![])], Path::new("m.json")).is_ok());
        assert!(validate_entries(&[e_boundary(300, vec![], vec!["sub"])], Path::new("m.json")).is_ok());
        assert!(validate_entries(&[e_boundary(0, vec!["git"], vec![])], Path::new("m.json")).is_err());
        assert!(validate_entries(&[e_boundary(301, vec!["git"], vec![])], Path::new("m.json")).is_err());
        assert!(validate_entries(&[e_boundary(10, vec![], vec![])], Path::new("m.json")).is_err());

        // 空文字要素の triggers を拒否する
        assert!(validate_entries(&[e_boundary(10, vec![""], vec![])], Path::new("m.json")).is_err());
        assert!(validate_entries(&[e_boundary(10, vec!["git", ""], vec![])], Path::new("m.json")).is_err());
        assert!(validate_entries(&[e_boundary(10, vec![], vec![""])], Path::new("m.json")).is_err());
        assert!(validate_entries(&[e_boundary(10, vec!["git"], vec![""])], Path::new("m.json")).is_err());

        // command が単一の通常ファイル名であることを検証する
        for bad_cmd in ["", "/bin/true", "../a.sh", "sub/a.sh", ".", "..", "a.sh/", "a\0.sh"] {
            let e = make_entry(bad_cmd, FailMode::FailClose, None);
            assert!(validate_entries(&[e], Path::new("m.json")).is_err(), "command {bad_cmd:?} should be rejected");
        }

        // fail_mode=fail_open は非空の fail_mode_reason を必須とする
        assert!(validate_entries(&[make_entry("a.sh", FailMode::FailOpen, None)], Path::new("m.json")).is_err());
        assert!(validate_entries(&[make_entry("a.sh", FailMode::FailOpen, Some(""))], Path::new("m.json")).is_err());
        assert!(validate_entries(&[make_entry("a.sh", FailMode::FailOpen, Some("  \t\n "))], Path::new("m.json")).is_err());
        assert!(validate_entries(&[make_entry("a.sh", FailMode::FailOpen, Some("情報通知専用"))], Path::new("m.json")).is_ok());
    }

    #[test]
    fn checked_add_overflow_is_treated_as_timeout() {
        let entries = vec![
            Entry {
                command: "over_close.sh".into(),
                via: PARENT.into(),
                events: None,
                targets: None,
                timeout: u64::MAX,
                words: vec!["x".into()],
                substrings: vec![],
                fail_mode: FailMode::FailClose,
                fail_mode_reason: None,
            },
            Entry {
                command: "over_open.sh".into(),
                via: PARENT.into(),
                events: None,
                targets: None,
                timeout: u64::MAX,
                words: vec!["x".into()],
                substrings: vec![],
                fail_mode: FailMode::FailOpen,
                fail_mode_reason: Some("テスト用".into()),
            },
        ];
        let mut logged: Vec<(String, String, String, String, String)> = Vec::new();
        let out = run_children_with_log(
            Path::new("/nonexistent"),
            Path::new("/nonexistent"),
            Path::new("/nonexistent"),
            &entries,
            REAP_GRACE,
            |_i, task| std::thread::Builder::new().spawn(task),
            |h, ev, d, r, sid| logged.push((h.into(), ev.into(), d.into(), r.into(), sid.into())),
        );
        assert_eq!(out.len(), 2);
        let close = out[0].as_ref().expect("fail_close should deny on checked_add overflow");
        assert_eq!(close.decision.as_deref(), Some("deny"));
        assert!(close.reason.contains("over_close"));
        assert!(close.reason.contains("timeout"));
        assert!(out[1].is_none(), "fail_open should allow on checked_add overflow");
        assert_eq!(logged.len(), 2, "checked_add overflow も timeout として 1 行ずつ記録すべき");
        assert_eq!(logged[0].0, "over_close");
        assert_eq!(logged[0].1, "PreToolUse");
        assert_eq!(logged[0].2, "deny");
        assert!(logged[0].3.starts_with("timeout:"));
        assert_eq!(logged[1].0, "over_open");
        assert_eq!(logged[1].1, "PreToolUse");
        assert_eq!(logged[1].2, "allow");
        assert!(logged[1].3.starts_with("timeout:"));
    }

    #[test]
    fn hook_log_matches_dispatcher_schema_and_ignores_write_errors() {
        let dir = std::env::temp_dir().join(format!(
            "bash-gates-hooklog-test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        let log_path = dir.join("nested/hook-events.jsonl");

        // 親ディレクトリが無くても自動作成して 1 行書く
        hook_log::append_event_to(
            &log_path,
            "sample-gate",
            "PreToolUse",
            "deny",
            "timeout:90s\"bad\\line\n",
            "abcdef1234567890",
        );
        let content = fs::read_to_string(&log_path).unwrap();
        let lines: Vec<&str> = content.lines().collect();
        assert_eq!(lines.len(), 1);
        let v: Value = serde_json::from_str(lines[0]).expect("valid JSON line");
        assert_eq!(v["hook"], "sample-gate");
        assert_eq!(v["event"], "PreToolUse");
        assert_eq!(v["decision"], "deny");
        assert_eq!(v["reason"], "timeout:90sbadline");
        assert_eq!(v["session"], "abcdef12");
        let ts = v["ts"].as_str().unwrap();
        assert_eq!(ts.len(), 20);
        assert!(ts.ends_with('Z'));
        // hook-log.sh の awk -F'"' 固定位置互換 (ts=$4, hook=$8, event=$12, decision=$16)
        let parts: Vec<&str> = lines[0].split('"').collect();
        assert!(parts.len() >= 17);
        assert_eq!(parts[3], ts);
        assert_eq!(parts[7], "sample-gate");
        assert_eq!(parts[11], "PreToolUse");
        assert_eq!(parts[15], "deny");

        // 書き込み不能 (ディレクトリ自体を指定) でも panic せず戻る
        hook_log::append_event_to(&dir, "sample-gate", "PreToolUse", "deny", "spawn_failed", "");
        let _ = fs::remove_dir_all(&dir);

        // utc_ymdhms 既知エポック確認
        assert_eq!(hook_log::utc_ymdhms(0), (1970, 1, 1, 0, 0, 0));
        assert_eq!(hook_log::utc_ymdhms(1_766_653_787), (2025, 12, 25, 9, 9, 47));

        // reason は 120 文字に切り詰め
        let long_reason = "a".repeat(200);
        assert_eq!(hook_log::sanitize_reason(&long_reason).len(), 120);
    }

    #[test]
    fn parse_child_stdout_handles_valid_and_malformed_outputs() {
        let dir = std::env::temp_dir().join(format!("bash-gates-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let out_path = dir.join("child.out");

        let close_e = make_entry("gate.sh", FailMode::FailClose, None);
        let open_e = make_entry("gate.sh", FailMode::FailOpen, Some("通知用"));

        // 1. stdout 読取失敗
        let missing = dir.join("does-not-exist.out");
        let r = parse_child_stdout(&close_e, "gate".into(), &missing).expect("read fail should deny");
        assert_eq!(r.decision.as_deref(), Some("deny"));
        assert!(r.reason.contains("読取に失敗"));
        assert!(parse_child_stdout(&open_e, "gate".into(), &missing).is_none());

        // 2. 空白のみ stdout -> allow (None)
        fs::write(&out_path, " \n\t ").unwrap();
        assert!(parse_child_stdout(&close_e, "gate".into(), &out_path).is_none());

        // 3. 壊れた JSON / 非オブジェクト JSON / 非オブジェクト hookSpecificOutput / 重複キー
        for bad_payload in [
            "{broken",
            "{}{}",
            "null",
            "[]",
            "123",
            "\"ok\"",
            "true",
            r#"[{"hookEventName":"PreToolUse","additionalContext":"ctx"},"notice"]"#,
            r#"[{"hookEventName":"PreToolUse","permissionDecision":"ask","permissionDecisionReason":"reason"}]"#,
            r#"[null,"notice"]"#,
            r#"{"hookSpecificOutput":null}"#,
            r#"{"hookSpecificOutput":[]}"#,
            r#"{"hookSpecificOutput":["PreToolUse","ask","reason","ctx"]}"#,
            r#"{"hookSpecificOutput":["PreToolUse","deny","reason","ctx"]}"#,
            r#"{"hookSpecificOutput":["PreToolUse",null,null,"ctx"]}"#,
            r#"{"hookSpecificOutput":"deny"}"#,
            // P8 / P9 / P10 / P11 / P16 相当
            r#"{"decision":"block","reason":"SECRET_SHOULD_NOT_LEAK"}"#,
            r#"{"decision":"block","reason":"SECRET_SHOULD_NOT_LEAK","systemMessage":"通知併記"}"#,
            r#"{"continue":false,"stopReason":"blocked"}"#,
            r#"{"continue":false,"hookSpecificOutput":{"hookEventName":"PreToolUse","additionalContext":"文脈併記"}}"#,
            r#"{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDesicion":"deny","permissionDecisionReason":"typo"}}"#,
            r#"{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDesicion":"deny","additionalContext":"文脈併記"}}"#,
            "{}",
            r#"{"error":"rate limit"}"#,
            r#"{"hookSpecificOutput":{}}"#,
            r#"{"hookSpecificOutput":{"hookEventName":"PreToolUse"}}"#,
            r#"{"systemMessage":""}"#,
            r#"{"hookSpecificOutput":{"hookEventName":"PreToolUse","additionalContext":""}}"#,
            r#"{"hookSpecificOutput":{"hookEventName":"PreToolUse","additionalContext":123}}"#,
            r#"{"systemMessage":123}"#,
            r#"{"hookSpecificOutput":{"hookEventName":123,"permissionDecision":"deny"}}"#,
            r#"{"hookSpecificOutput":{"permissionDecision":"deny","permissionDecisionReason":123}}"#,
            r#"{"systemMessage":"a","systemMessage":"b"}"#,
            r#"{"hookSpecificOutput":{"hookEventName":"PreToolUse","additionalContext":"a"},"hookSpecificOutput":{"hookEventName":"PreToolUse","additionalContext":"b"}}"#,
            r#"{"hookSpecificOutput":{"hookEventName":"PreToolUse","hookEventName":"PreToolUse","permissionDecision":"deny"}}"#,
            r#"{"hookSpecificOutput":{"permissionDecision":"deny","permissionDecision":"ask"}}"#,
        ] {
            fs::write(&out_path, bad_payload).unwrap();
            let res = parse_child_stdout(&close_e, "gate".into(), &out_path)
                .unwrap_or_else(|| panic!("fail_close should deny on {bad_payload}"));
            assert_eq!(res.decision.as_deref(), Some("deny"), "payload={bad_payload}");
            assert!(!res.reason.contains("SECRET_SHOULD_NOT_LEAK"), "secret leaked in {bad_payload}");
            assert!(parse_child_stdout(&open_e, "gate".into(), &out_path).is_none(), "fail_open should allow on {bad_payload}");
        }

        // 4. 未知 permissionDecision (生値反射制限の境界も含む)
        for (payload, must_contain, must_not_contain) in [
            (r#"{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow"}}"#, "allow", ""),
            (r#"{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"block"}}"#, "block", ""),
            (r#"{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":""}}"#, "未知の permissionDecision", ""),
            (r#"{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":null}}"#, "非文字列 (null)", ""),
            (r#"{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":123}}"#, "非文字列 (number)", ""),
            (r#"{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":true}}"#, "非文字列 (boolean)", ""),
            (r#"{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":{"leaked_env":"ghp_SUPERSECRET1234"}}}"#, "非文字列 (object)", "ghp_SUPERSECRET1234"),
            (r#"{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"AKIA_SECRET_TOKEN_XYZ_1234567890"}}"#, "表示対象外", "AKIA_SECRET_TOKEN_XYZ_1234567890"),
            (r#"{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"bad token!"}}"#, "表示対象外", "bad token!"),
        ] {
            fs::write(&out_path, payload).unwrap();
            let res = parse_child_stdout(&close_e, "gate".into(), &out_path).unwrap();
            assert_eq!(res.decision.as_deref(), Some("deny"), "payload={payload}");
            assert!(res.reason.contains(must_contain), "missing {must_contain:?} in {:?} for {payload}", res.reason);
            if !must_not_contain.is_empty() {
                assert!(!res.reason.contains(must_not_contain), "unexpectedly reflected {must_not_contain:?} in {:?}", res.reason);
            }
            assert!(parse_child_stdout(&open_e, "gate".into(), &out_path).is_none());
        }

        // 5. 正常ケース (deny / ask / additionalContext のみ / systemMessage のみ)
        fs::write(&out_path, r#"{"systemMessage":"通知のみ"}"#).unwrap();
        let sys_only = parse_child_stdout(&close_e, "gate".into(), &out_path).unwrap();
        assert!(sys_only.decision.is_none());
        assert_eq!(sys_only.sys.as_deref(), Some("通知のみ"));

        fs::write(&out_path, r#"{"hookSpecificOutput":{"hookEventName":"PreToolUse","additionalContext":"文脈のみ"}}"#).unwrap();
        let ctx_only = parse_child_stdout(&close_e, "gate".into(), &out_path).unwrap();
        assert!(ctx_only.decision.is_none());
        assert_eq!(ctx_only.ctx.as_deref(), Some("文脈のみ"));

        fs::write(&out_path, r#"{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"拒否理由"}}"#).unwrap();
        let d = parse_child_stdout(&close_e, "gate".into(), &out_path).unwrap();
        assert_eq!(d.decision.as_deref(), Some("deny"));
        assert_eq!(d.reason, "拒否理由");

        fs::write(&out_path, r#"{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"ask","permissionDecisionReason":"確認理由"}}"#).unwrap();
        let a = parse_child_stdout(&close_e, "gate".into(), &out_path).unwrap();
        assert_eq!(a.decision.as_deref(), Some("ask"));
        assert_eq!(a.reason, "確認理由");

        let _ = fs::remove_dir_all(&dir);
    }
}
