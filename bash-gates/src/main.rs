// 目的: Bash の PreToolUse gate 群を 1 プロセスで受け、command に各 gate のきっかけ語が
//       あるものだけを並列に起動し、結果を 1 つにまとめて返す。
//
// 安全設計 (why):
//   - 律速は bash と jq の起動。gate を別々に登録すると 1 回 約 60ms 待つ。きっかけ語の無い
//     コマンド (実測 52%) は子を 1 本も起動せずに返す
//   - きっかけ語は manifest (hooks-registration.json) の dispatched から実行時に読む。gate を足したときに
//     ここを直し忘れる経路を作らないため。読む費用は起動費用に比べて小さい
//   - 照合は「生の command」と「\ " ' を消した command」の両方に掛け、どちらかに当たれば起動する。
//     gate ごとに quote の外し方が違うので、片方だけだと上位集合にならない
//   - 迷ったら全員起動: 入力 JSON が壊れている、command が文字列でない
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
    let _ = std::io::stdin().read_to_end(&mut input);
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

fn select(entries: Vec<Entry>, input: &[u8]) -> Vec<Entry> {
    let command = serde_json::from_slice::<Input>(input)
        .ok()
        .and_then(|i| i.tool_input)
        .and_then(|t| t.command);
    let Some(Value::String(raw)) = command else {
        return entries;
    };
    let stripped: String = raw.chars().filter(|c| !matches!(c, '\\' | '"' | '\'')).collect();
    let texts = [raw.as_str(), stripped.as_str()];
    entries.into_iter().filter(|e| triggered(e, &texts)).collect()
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
    Some(json!({"hookSpecificOutput": {"hookEventName": "PreToolUse",
        "permissionDecision": "deny", "permissionDecisionReason": reason}}).to_string())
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
        SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default().as_nanos()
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
    run_children_with(
        hooks,
        tmp,
        stdin_path,
        picked,
        REAP_GRACE,
        |_i, task| std::thread::Builder::new().spawn(task),
    )
}

fn run_children_with<S>(
    hooks: &Path,
    tmp: &Path,
    stdin_path: &Path,
    picked: &[Entry],
    reap_grace: Duration,
    mut spawn_thread: S,
) -> Vec<Option<Outcome>>
where
    S: FnMut(usize, Box<dyn FnOnce() + Send>) -> std::io::Result<std::thread::JoinHandle<()>>,
{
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
                out.push(Some(Outcome {
                    name: e.command.trim_end_matches(".sh").to_string(),
                    decision: Some("deny".into()),
                    reason: format!("bash-gates: {} を起動できない。ファイルの有無と実行権を確認すること", hooks.join(&e.command).display()),
                    ctx: None,
                    sys: None,
                }));
            }
        }
        let e = &picked[err_idx];
        out.push(Some(Outcome {
            name: e.command.trim_end_matches(".sh").to_string(),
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
                return Some(Outcome {
                    reason: format!("bash-gates: {} を起動できない。ファイルの有無と実行権を確認すること", hooks.join(&e.command).display()),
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
                ChildStatus::TimedOut => fail_outcome(e, name, format!("timeout ({}秒)", e.timeout)),
                ChildStatus::Signaled(sig) => fail_outcome(e, name, format!("signal {sig} で終了")),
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
    let pick = |d: &str| rs.iter().filter(|r| r.decision.as_deref() == Some(d)).collect::<Vec<_>>();
    let (deny, ask) = (pick("deny"), pick("ask"));
    let ctx = rs.iter().filter_map(|r| r.ctx.as_deref()).collect::<Vec<_>>().join("\n\n");
    let sys = rs.iter().filter_map(|r| r.sys.as_deref()).collect::<Vec<_>>().join("\n\n");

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
        let h = t.strip_prefix('=').unwrap_or_else(|| panic!("バイト列の field が = で始まらない: {t}"));
        (0..h.len()).step_by(2).map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap()).collect()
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
        let mut next = || it.next().unwrap_or_else(|| panic!("field が足りない: {line}"));
        match next() {
            "h" => {
                let (s, w) = (bytes(next()), bytes(next()));
                has_word(&s, &w) == (next() == "1")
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
                    timeout: 10,
                    words: words.clone(),
                    substrings: substrings.clone(),
                    fail_mode: FailMode::FailClose,
                    fail_mode_reason: None,
                };
                let input = serde_json::to_vec(&json!({"tool_input": {"command": raw}})).unwrap();
                triggered(&entry(), &[raw.as_str()]) == trig && (select(vec![entry()], &input).len() == 1) == sel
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
                    _ => Some((opt(next()), opt(next()), nonempty(text(next())), nonempty(text(next())))),
                };
                let got = merge(os).map(|s| {
                    let v: Value = serde_json::from_str(&s).unwrap();
                    let h = &v["hookSpecificOutput"];
                    let f = |x: &Value| x.as_str().map(String::from);
                    (f(&h["permissionDecision"]), f(&h["permissionDecisionReason"]), f(&h["additionalContext"]), f(&v["systemMessage"]))
                });
                got == want
            }
            k => panic!("知らない種類 {k}: {line}"),
        }
    }

    fn check(table: &str) {
        let lines: Vec<&str> = table.lines().collect();
        let bad: Vec<&&str> = lines.iter().filter(|l| !agrees(l)).collect();
        eprintln!("突き合わせ: {} 件中 {} 件一致", lines.len(), lines.len() - bad.len());
        assert!(!lines.is_empty(), "表が空");
        assert!(bad.is_empty(), "Lean と不一致の行 (先頭 5 件):\n{:#?}", &bad[..bad.len().min(5)]);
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
                timeout: 10,
                words: vec![],
                substrings: vec![],
                fail_mode: FailMode::FailClose,
                fail_mode_reason: None,
            })
            .collect();

        let root_path = root.path().to_path_buf();
        let outcomes = run_children_with(&hooks, &tmp, &stdin_path, &entries, Duration::from_millis(300), |i, task| {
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
        });

        let denied = outcomes.iter().flatten().any(|o| {
            o.decision.as_deref() == Some("deny") && o.reason.contains("監視スレッドを起動できない")
        });
        assert!(denied, "thread spawn 失敗時は deny を返すべき");
        assert!(!root.path().join("c.pid").exists(), "失敗後の子は起動されないべき");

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

    #[test]
    fn manifest_entry_deserialization_and_validation() {
        let base = r#"{"managed":[],"external":[],"inactive":[],"excluded":[],"dispatched":[{"command":"other.sh","via":"another.sh"},{"command":"a.sh","via":"bash-gates.sh","words":["git"]}]}"#;
        let m: Manifest = serde_json::from_str(base).unwrap();
        assert_eq!(m.dispatched.len(), 2);
        assert!(m.dispatched[1].fail_mode == FailMode::FailClose);
        assert_eq!(m.dispatched[1].timeout, 10);
        assert!(m.dispatched[1].fail_mode_reason.is_none());

        let entries: Vec<Entry> = m.dispatched.into_iter().filter(|e| e.via == PARENT).collect();
        assert!(validate_entries(&entries, Path::new("m.json")).is_ok());

        let unknown_field = r#"{"dispatched":[{"command":"a.sh","via":"bash-gates.sh","word":["git"]}]}"#;
        assert!(serde_json::from_str::<Manifest>(unknown_field).is_err());

        let unknown_mode = r#"{"dispatched":[{"command":"a.sh","via":"bash-gates.sh","words":["git"],"fail_mode":"nope"}]}"#;
        assert!(serde_json::from_str::<Manifest>(unknown_mode).is_err());

        let e_boundary = |timeout, words: Vec<&str>, substrings: Vec<&str>| Entry {
            command: "a.sh".into(),
            via: PARENT.into(),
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
                timeout: u64::MAX,
                words: vec!["x".into()],
                substrings: vec![],
                fail_mode: FailMode::FailClose,
                fail_mode_reason: None,
            },
            Entry {
                command: "over_open.sh".into(),
                via: PARENT.into(),
                timeout: u64::MAX,
                words: vec!["x".into()],
                substrings: vec![],
                fail_mode: FailMode::FailOpen,
                fail_mode_reason: Some("テスト用".into()),
            },
        ];
        let out = run_children(Path::new("/nonexistent"), Path::new("/nonexistent"), Path::new("/nonexistent"), &entries);
        assert_eq!(out.len(), 2);
        let close = out[0].as_ref().expect("fail_close should deny on checked_add overflow");
        assert_eq!(close.decision.as_deref(), Some("deny"));
        assert!(close.reason.contains("over_close"));
        assert!(close.reason.contains("timeout"));
        assert!(out[1].is_none(), "fail_open should allow on checked_add overflow");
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
