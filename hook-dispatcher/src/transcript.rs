//! transcript の抽出と差分読み (ADR-388、モデルは hook-dispatcher/alloy/transcript.als)。
//!
//! Stop の各 gate が transcript から使う値は、行を先頭から順に畳み込めば作れる。抽出結果と
//! 読み終えた byte 位置を session ごとに保存し、次の Stop は増えた行だけを読む。
//! 保存するのは path・skill 名・tool_use や task の id・時刻・件数・真偽値だけで、本文は写さない。

use crate::common::{
    body_lines, env_non_empty, env_or, home_dir, is_safe_path_component, iso8601_to_epoch_us,
    message_text_of, question_matches, repo_root, QuestionMode,
};
use crate::json::{parse_json, parse_json_lenient, JsonValue};
use crate::module::HookInput;
use crate::stop_herdr::{
    claude_board_marks, contains_hex_id, contains_word, expand_home, is_watch_trace, BoardState,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Seek, SeekFrom};
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

pub const FRONTDESK_TAG: &str = "[frontdesk watch gate]";
pub const ESCALATION_TAG: &str = "[watch escalation gate]";

/// 保存形式や抽出の意味が変わったら上げる。実行バイナリの同一性も鍵に入るので、上げ忘れても
/// build し直せば全行を読み直す。
const VERSION: &str = "1";
/// 直前の内容の照合に使う幅。
const WINDOW: u64 = 4096;
/// 読み直しの途中でも保存する間隔。時間切れで打ち切られても、再試行が続きから進む。
const CHECKPOINT: u64 = 32 * 1024 * 1024;

/// 抽出の述語が依存する設定。変われば保存分は使えないので鍵に入れる。
#[derive(Debug, Clone)]
pub struct FoldConfig {
    pub kanban_dir: String,
    pub kanban_alt: String,
    /// 台帳を state/ 配下へ移した後の置き場所。移行の前後どちらの path で編集しても拾う。
    pub kanban_state: String,
    pub home: String,
    pub canonical: Vec<String>,
}

impl FoldConfig {
    pub fn from_env() -> Self {
        let dir = |key: &str, default: &str| {
            env_or(key, &home_dir().join(default).display().to_string())
                .trim_end_matches('/')
                .to_string()
        };
        let home = home_dir().to_string_lossy().into_owned();
        let run_inbox = env_or(
            "BOARD_UPDATE_GATE_RUN_INBOX",
            &format!("{home}/.agents/skills/herdr-orchestrate/scripts/run-inbox.sh"),
        );
        let canonical = vec![
            expand_home(&run_inbox, &home),
            format!("{home}/.claude/skills/herdr-orchestrate/scripts/run-inbox.sh"),
            format!("{home}/.agents/skills/herdr-orchestrate/scripts/run-inbox.sh"),
        ];
        Self {
            kanban_dir: dir("KANBAN_GATE_KANBAN_DIR", ".agents/kanban"),
            kanban_alt: dir("KANBAN_GATE_KANBAN_ALT_DIR", ".claude/kanban"),
            kanban_state: dir("KANBAN_GATE_KANBAN_STATE_DIR", ".agents/state/kanban"),
            home,
            canonical,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct CueState {
    pub seen_user: bool,
    pub user_is_q: bool,
    pub add_done: bool,
    cand_ids: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct WatchState {
    pub watch: bool,
    pub kind: char,
    pub start_us: i64,
    pub own: usize,
    pub other: usize,
}

impl Default for WatchState {
    fn default() -> Self {
        Self {
            watch: false,
            kind: '-',
            start_us: 0,
            own: 0,
            other: 0,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Summary {
    pub kanban_files: BTreeSet<String>,
    /// background 起動の (tool_use_id, epoch 秒)。
    launches: Vec<(String, i64)>,
    done_ids: BTreeSet<String>,
    pub turn_tool_uses: Option<usize>,
    pub skill_first: BTreeMap<String, String>,
    pub cue: CueState,
    pub board: BoardState,
    pub frontdesk_blocks: usize,
    pub watch: WatchState,
    pub watch_marker: bool,
    /// true は不正な UTF-8 の行で読みを打ち切ったことを表す。保存しない。
    pub invalid_utf8: bool,
}

impl Summary {
    pub fn pending_background(&self, now: i64, window: i64) -> usize {
        self.launches
            .iter()
            .filter(|(id, epoch)| {
                !self.done_ids.contains(id) && (0..=window).contains(&(now - epoch))
            })
            .count()
    }

    /// 改行を含んでよい 1 行を畳み込む。
    pub fn apply_line(&mut self, line: &str, cfg: &FoldConfig) {
        if line.contains("<command-message>watch-") || line.contains("/skills/watch-") {
            self.watch_marker = true;
        }
        let Ok(row) = parse_json_lenient(line.trim().as_bytes()) else {
            return;
        };
        if row.as_object().is_none() {
            return;
        }
        self.kanban(&row, cfg);
        self.background(&row);
        self.turn(&row);
        self.skills(&row);
        self.cue_row(&row);
        for mark in claude_board_marks(&row, &cfg.home, &cfg.canonical) {
            self.board.apply(mark);
        }
        self.frontdesk(&row);
        self.watch_row(&row);
    }

    fn kanban(&mut self, row: &JsonValue, cfg: &FoldConfig) {
        if row.get_str("type") != Some("assistant") {
            return;
        }
        for item in content_items(row) {
            if item.get_str("type") != Some("tool_use")
                || !matches!(item.get_str("name"), Some("Edit" | "Write" | "MultiEdit"))
            {
                continue;
            }
            let Some(fp) = item.get("input").and_then(|i| i.get_str("file_path")) else {
                continue;
            };
            let norm = collapse_slashes(fp);
            if !norm.ends_with(".md") {
                continue;
            }
            if norm.starts_with(&format!("{}/", cfg.kanban_dir))
                || norm.starts_with(&format!("{}/", cfg.kanban_state))
            {
                self.kanban_files.insert(norm);
            } else if !cfg.kanban_alt.is_empty()
                && norm.starts_with(&format!("{}/", cfg.kanban_alt))
            {
                let suffix = &norm[cfg.kanban_alt.len()..];
                self.kanban_files
                    .insert(format!("{}{suffix}", cfg.kanban_dir));
            }
        }
    }

    fn background(&mut self, row: &JsonValue) {
        match row.get_str("type") {
            Some("queue-operation") => {
                let mut rest = row.get_str("content").unwrap_or("");
                while let Some(start) = rest.find("<tool-use-id>") {
                    let after = &rest[start + "<tool-use-id>".len()..];
                    let Some(end) = after.find("</tool-use-id>") else {
                        break;
                    };
                    let id = &after[..end];
                    // 長い本文や文章の引用を state に写さないための足切り。空白の無い短い引用は残る。
                    // 文字種は絞らない (絞った範囲外の id があると pending の判定が変わる)
                    if id.len() <= 128 && !id.contains(char::is_whitespace) {
                        self.done_ids.insert(id.to_string());
                    }
                    rest = &after[end + "</tool-use-id>".len()..];
                }
            }
            Some("user") => {
                let ts = row.get_str("timestamp").unwrap_or("");
                let epoch = iso8601_to_epoch_us(ts).map(|us| us / 1_000_000).unwrap_or(0);
                if epoch <= 0 {
                    return;
                }
                for item in content_items(row) {
                    if item.get_str("type") != Some("tool_result") {
                        continue;
                    }
                    let id = item.get_str("tool_use_id").unwrap_or("");
                    if id.is_empty() {
                        continue;
                    }
                    let text = match item.get("content") {
                        Some(JsonValue::Array(arr)) => arr
                            .iter()
                            .map(|x| x.get_str("text").unwrap_or(""))
                            .collect::<Vec<_>>()
                            .join(" "),
                        Some(JsonValue::String(s)) => s.clone(),
                        Some(v) => v.to_compact_string(),
                        None => String::new(),
                    };
                    if text.starts_with("Async agent launched successfully")
                        || text.starts_with("Command running in background")
                    {
                        self.launches.push((id.to_string(), epoch));
                    }
                }
            }
            _ => {}
        }
    }

    /// 直近の人の発話より後の tool_use の数。
    fn turn(&mut self, row: &JsonValue) {
        if row.get_str("type") == Some("user")
            && (row.get("origin").and_then(|o| o.get_str("kind")) == Some("human")
                || row.get_str("promptSource") == Some("sdk"))
        {
            self.turn_tool_uses = Some(0);
        } else if row.get_str("type") == Some("assistant") {
            if let Some(n) = self.turn_tool_uses.as_mut() {
                *n += content_items(row)
                    .iter()
                    .filter(|item| item.get_str("type") == Some("tool_use"))
                    .count();
            }
        }
    }

    /// skill ごとの最初の起動時刻。
    fn skills(&mut self, row: &JsonValue) {
        if row.get_str("type") == Some("api-request-blob")
            || row.get_bool("isSidechain") == Some(true)
            || row.get("message").and_then(|m| m.get_str("role")) != Some("assistant")
        {
            return;
        }
        let Some(ts) = row.get_str("timestamp").filter(|s| !s.is_empty()) else {
            return;
        };
        for item in content_items(row) {
            if item.get_str("type") != Some("tool_use") || item.get_str("name") != Some("Skill") {
                continue;
            }
            let Some(skill) = item.get("input").and_then(|i| i.get_str("skill")) else {
                continue;
            };
            let first = self
                .skill_first
                .entry(skill.to_string())
                .or_insert_with(|| ts.to_string());
            if ts < first.as_str() {
                *first = ts.to_string();
            }
        }
    }

    fn cue_row(&mut self, row: &JsonValue) {
        if row.get_bool("isSidechain") == Some(true)
            || row.get_bool("isMeta") == Some(true)
            || row.get_bool("isCompactSummary") == Some(true)
            || row.get_str("type") == Some("api-request-blob")
        {
            return;
        }
        let Some(msg) = row.get("message") else {
            return;
        };
        let Some(content) = msg.get("content") else {
            return;
        };
        let cue = &mut self.cue;
        match msg.get_str("role").unwrap_or("") {
            "user" => {
                for item in content.as_array().unwrap_or(&[]) {
                    if item.get_str("type") != Some("tool_result") {
                        continue;
                    }
                    let text = item.get("content").map(message_text_of).unwrap_or_default();
                    if contains_hex_id(&text)
                        && item
                            .get_str("tool_use_id")
                            .is_some_and(|id| cue.cand_ids.contains(id))
                    {
                        cue.add_done = true;
                    }
                }
                let text = message_text_of(content);
                if !text.is_empty() && !text.trim_start().starts_with('<') {
                    cue.seen_user = true;
                    let last_line = body_lines(&text)
                        .into_iter()
                        .filter(|l| l.chars().any(|c| !c.is_whitespace()))
                        .next_back()
                        .unwrap_or("");
                    cue.user_is_q = question_matches(last_line, QuestionMode::General);
                    cue.add_done = false;
                    cue.cand_ids.clear();
                }
            }
            "assistant" => {
                for item in content.as_array().unwrap_or(&[]) {
                    if item.get_str("type") != Some("tool_use")
                        || item.get_str("name") != Some("Bash")
                    {
                        continue;
                    }
                    let cmd = item
                        .get("input")
                        .and_then(|i| i.get_str("command"))
                        .unwrap_or("");
                    if cmd.contains("decision-inbox") && contains_word(cmd, "add") {
                        if let Some(id) = item.get_str("id").filter(|s| !s.is_empty()) {
                            cue.cand_ids.insert(id.to_string());
                        }
                    }
                }
            }
            _ => {}
        }
    }

    /// 直近の人の発話か turn の区切りより後の、窓口 watch gate の差し戻し回数。
    fn frontdesk(&mut self, row: &JsonValue) {
        if row.get_bool("isSidechain") == Some(true)
            || row.get_str("type") == Some("api-request-blob")
        {
            return;
        }
        if row.get_str("type") == Some("system") && row.get_str("subtype") == Some("turn_duration") {
            self.frontdesk_blocks = 0;
            return;
        }
        if row.get_str("type") != Some("user") {
            return;
        }
        let content = row.get("message").and_then(|m| m.get("content"));
        if let Some(s) = content.and_then(JsonValue::as_str) {
            if s.starts_with("Stop hook feedback:") {
                if s.contains(FRONTDESK_TAG) {
                    self.frontdesk_blocks += 1;
                }
                return;
            }
        }
        if row.get_bool("isMeta") != Some(true) {
            let text = content.map(message_text_of).unwrap_or_default();
            if !text.is_empty() && !text.trim_start().starts_with("<system-reminder>") {
                self.frontdesk_blocks = 0;
            }
        }
    }

    fn watch_row(&mut self, row: &JsonValue) {
        if row.get_bool("isSidechain") == Some(true)
            || row.get_bool("isCompactSummary") == Some(true)
            || row.get_str("type") == Some("api-request-blob")
        {
            return;
        }
        let Some(m) = row.get("message") else {
            return;
        };
        if m.get_str("role") != Some("user") {
            return;
        }
        let t = m.get("content").map(message_text_of).unwrap_or_default();
        if t.is_empty() {
            return;
        }
        let w = &mut self.watch;
        if t.starts_with("Stop hook feedback:") {
            if t.contains(ESCALATION_TAG) {
                w.own += 1;
            } else {
                w.other += 1;
            }
            return;
        }
        if is_watch_trace(&t) {
            w.watch = true;
        }
        if row.get_bool("isMeta") != Some(true) && !t.trim_start().starts_with("<system-reminder>") {
            let is_task_notif = row.get("origin").and_then(|o| o.get_str("kind"))
                == Some("task-notification")
                || t.trim_start().starts_with("<task-notification>");
            w.kind = match (is_task_notif, t.contains("<summary>Monitor event:")) {
                (true, true) => 'N',
                (true, false) => 'O',
                (false, _) => 'H',
            };
            w.start_us = row
                .get_str("timestamp")
                .and_then(iso8601_to_epoch_us)
                .unwrap_or(0);
            w.own = 0;
            w.other = 0;
        }
    }

    fn to_json(&self) -> JsonValue {
        obj(vec![
            ("kanban", strings(&self.kanban_files)),
            (
                "launches",
                JsonValue::Array(
                    self.launches
                        .iter()
                        .map(|(id, epoch)| JsonValue::Array(vec![string(id), number(*epoch)]))
                        .collect(),
                ),
            ),
            ("done", strings(&self.done_ids)),
            (
                "turn",
                self.turn_tool_uses
                    .map_or(JsonValue::Null, |n| number(n as i64)),
            ),
            (
                "skills",
                JsonValue::Object(
                    self.skill_first
                        .iter()
                        .map(|(k, v)| (k.clone(), string(v)))
                        .collect(),
                ),
            ),
            (
                "cue",
                obj(vec![
                    ("seen", JsonValue::Bool(self.cue.seen_user)),
                    ("q", JsonValue::Bool(self.cue.user_is_q)),
                    ("add", JsonValue::Bool(self.cue.add_done)),
                    ("cand", strings(&self.cue.cand_ids)),
                ]),
            ),
            ("board", self.board.to_json()),
            ("frontdesk", number(self.frontdesk_blocks as i64)),
            (
                "watch",
                obj(vec![
                    ("watch", JsonValue::Bool(self.watch.watch)),
                    ("kind", string(&self.watch.kind.to_string())),
                    ("start", number(self.watch.start_us)),
                    ("own", number(self.watch.own as i64)),
                    ("other", number(self.watch.other as i64)),
                ]),
            ),
            ("marker", JsonValue::Bool(self.watch_marker)),
        ])
    }

    /// 欠損や型違いが 1 つでもあれば None (全行を読み直す)。
    fn from_json(v: &JsonValue) -> Option<Self> {
        let cue = v.get("cue")?;
        let watch = v.get("watch")?;
        let launches = v
            .get_array("launches")?
            .iter()
            .map(|pair| match pair.as_array()? {
                [id, epoch] => Some((id.as_str()?.to_string(), int(epoch)?)),
                _ => None,
            })
            .collect::<Option<Vec<_>>>()?;
        let turn_tool_uses = match v.get("turn")? {
            JsonValue::Null => None,
            n => Some(usize::try_from(int(n)?).ok()?),
        };
        let skill_first = v
            .get("skills")?
            .as_object()?
            .iter()
            .map(|(k, ts)| Some((k.clone(), ts.as_str()?.to_string())))
            .collect::<Option<BTreeMap<_, _>>>()?;
        Some(Self {
            kanban_files: string_set(v.get("kanban")?)?,
            launches,
            done_ids: string_set(v.get("done")?)?,
            turn_tool_uses,
            skill_first,
            cue: CueState {
                seen_user: cue.get_bool("seen")?,
                user_is_q: cue.get_bool("q")?,
                add_done: cue.get_bool("add")?,
                cand_ids: string_set(cue.get("cand")?)?,
            },
            board: BoardState::from_json(v.get("board")?)?,
            frontdesk_blocks: usize::try_from(int(v.get("frontdesk")?)?).ok()?,
            watch: WatchState {
                watch: watch.get_bool("watch")?,
                kind: watch.get_str("kind")?.chars().next()?,
                start_us: int(watch.get("start")?)?,
                own: usize::try_from(int(watch.get("own")?)?).ok()?,
                other: usize::try_from(int(watch.get("other")?)?).ok()?,
            },
            watch_marker: v.get_bool("marker")?,
            invalid_utf8: false,
        })
    }
}

fn content_items(row: &JsonValue) -> &[JsonValue] {
    row.get("message")
        .and_then(|m| m.get_array("content"))
        .unwrap_or(&[])
}

fn collapse_slashes(s: &str) -> String {
    let mut out = s.to_string();
    while out.contains("//") {
        out = out.replace("//", "/");
    }
    out
}

pub(crate) fn obj(entries: Vec<(&str, JsonValue)>) -> JsonValue {
    JsonValue::Object(
        entries
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect(),
    )
}

pub(crate) fn string(s: &str) -> JsonValue {
    JsonValue::String(s.to_string())
}

fn number(n: i64) -> JsonValue {
    JsonValue::Number(n.to_string())
}

fn int(v: &JsonValue) -> Option<i64> {
    match v {
        JsonValue::Number(n) => n.parse().ok(),
        _ => None,
    }
}

pub(crate) fn strings<'a>(items: impl IntoIterator<Item = &'a String>) -> JsonValue {
    JsonValue::Array(items.into_iter().map(|s| string(s)).collect())
}

pub(crate) fn string_set(v: &JsonValue) -> Option<BTreeSet<String>> {
    v.as_array()?
        .iter()
        .map(|x| x.as_str().map(ToOwned::to_owned))
        .collect()
}

/// 暗号学的な強度は要らない (書き損じと書き換えの検出だけ)。
fn fnv(bytes: &[u8]) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h = (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{h:016x}")
}

/// [0, off) の先頭と末尾それぞれ WINDOW byte の hash。
fn window_hashes(file: &File, off: u64) -> Option<(String, String)> {
    let len = off.min(WINDOW);
    let mut buf = vec![0u8; usize::try_from(len).ok()?];
    file.read_exact_at(&mut buf, 0).ok()?;
    let head = fnv(&buf);
    file.read_exact_at(&mut buf, off - len).ok()?;
    Some((head, fnv(&buf)))
}

struct Store {
    path: PathBuf,
    key: JsonValue,
}

impl Store {
    fn open(input: &HookInput, transcript: &str, cfg: &FoldConfig) -> Option<Self> {
        let dir = env_non_empty("HOOK_DISPATCHER_TRANSCRIPT_STATE_DIR")
            .map(PathBuf::from)
            .or_else(|| repo_root().map(|r| r.join("state/hook-dispatcher/transcript")))?;
        Self::open_in(input, transcript, cfg, &dir)
    }

    fn open_in(input: &HookInput, transcript: &str, cfg: &FoldConfig, dir: &Path) -> Option<Self> {
        if dir.as_os_str().is_empty() {
            return None;
        }
        let session = input
            .session_id
            .as_deref()
            .filter(|s| !s.is_empty() && is_safe_path_component(s, false))?;
        let exe = fs::metadata(std::env::current_exe().ok()?).ok()?;
        let built = exe.modified().ok()?.duration_since(UNIX_EPOCH).ok()?;
        let mut key = vec![
            string(VERSION),
            string(&format!("{}-{}", exe.len(), built.as_nanos())),
            string(transcript),
            string(&cfg.kanban_dir),
            string(&cfg.kanban_alt),
            string(&cfg.kanban_state),
            string(&cfg.home),
        ];
        key.extend(cfg.canonical.iter().map(|s| string(s)));
        Some(Self {
            path: dir.join(format!("{session}-{}.json", fnv(transcript.as_bytes()))),
            key: JsonValue::Array(key),
        })
    }

    /// 保存分が今のファイルの続きとして使えるときだけ (読み終えた位置, 抽出結果) を返す。
    fn load(&self, file: &File) -> Option<(u64, Summary)> {
        let text = fs::read_to_string(&self.path).ok()?;
        let (sum, body) = text.split_once('\n')?;
        let body = body.strip_suffix('\n')?;
        if fnv(body.as_bytes()) != sum {
            return None;
        }
        let v = parse_json(body.as_bytes()).ok()?;
        let meta = file.metadata().ok()?;
        let off = u64::try_from(int(v.get("off")?)?).ok()?;
        if v.get("key")? != &self.key
            || v.get_str("dev")? != meta.dev().to_string()
            || v.get_str("ino")? != meta.ino().to_string()
            || off > meta.len()
        {
            return None;
        }
        let (head, tail) = window_hashes(file, off)?;
        if v.get_str("head")? != head || v.get_str("tail")? != tail {
            return None;
        }
        Some((off, Summary::from_json(v.get("summary")?)?))
    }

    /// 失敗しても判定は変えない (次の Stop が読み直すだけ)。
    fn save(&self, file: &File, off: u64, summary: &Summary) {
        let _ = (|| {
            let meta = file.metadata().ok()?;
            let (head, tail) = window_hashes(file, off)?;
            let body = obj(vec![
                ("key", self.key.clone()),
                ("dev", string(&meta.dev().to_string())),
                ("ino", string(&meta.ino().to_string())),
                ("off", number(i64::try_from(off).ok()?)),
                ("head", string(&head)),
                ("tail", string(&tail)),
                ("summary", summary.to_json()),
            ])
            .to_compact_string();
            let dir = self.path.parent()?;
            fs::create_dir_all(dir).ok()?;
            // 並行する Stop がどの順で rename しても、残る内容はそれぞれ自己完結している
            let tmp = self.path.with_extension(format!("tmp{}", std::process::id()));
            fs::write(&tmp, format!("{}\n{body}\n", fnv(body.as_bytes()))).ok()?;
            fs::rename(&tmp, &self.path).ok()
        })();
    }
}

pub fn load(input: &HookInput) -> Summary {
    let Some(transcript) = input.raw.get_str("transcript_path").filter(|s| !s.is_empty()) else {
        return Summary::default();
    };
    let cfg = FoldConfig::from_env();
    let store = Store::open(input, transcript, &cfg);
    scan(Path::new(transcript), &cfg, store.as_ref(), CHECKPOINT)
}

fn scan(path: &Path, cfg: &FoldConfig, store: Option<&Store>, checkpoint: u64) -> Summary {
    let Ok(file) = File::open(path) else {
        return Summary::default();
    };
    let resumed = store.and_then(|s| s.load(&file));
    let cold = resumed.is_none();
    let (mut off, mut summary) = resumed.unwrap_or_default();
    let mut saved = off;
    let mut reader = BufReader::new(&file);
    if reader.seek(SeekFrom::Start(off)).is_err() {
        return Summary::default();
    }
    let mut buf = Vec::new();
    let mut partial = None;
    let mut invalid_utf8 = false;
    loop {
        buf.clear();
        match reader.read_until(b'\n', &mut buf) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
        let complete = buf.ends_with(b"\n");
        let Ok(line) = std::str::from_utf8(&buf) else {
            invalid_utf8 = true;
            break;
        };
        if !complete {
            partial = Some(line.to_string());
            break;
        }
        summary.apply_line(line, cfg);
        off += buf.len() as u64;
        if off - saved >= checkpoint {
            if let Some(s) = store {
                s.save(&file, off, &summary);
                saved = off;
            }
        }
    }
    if let Some(s) = store {
        if off != saved || cold {
            s.save(&file, off, &summary);
        }
    }
    // 書きかけの最終行は今回の判定にだけ含め、読み終えた扱いにしない
    if let Some(line) = partial {
        summary.apply_line(&line, cfg);
    }
    summary.invalid_utf8 = invalid_utf8;
    summary
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn cfg() -> FoldConfig {
        FoldConfig {
            kanban_dir: "/k".into(),
            kanban_alt: "/alt".into(),
            kanban_state: "/s/kanban".into(),
            home: "/h".into(),
            canonical: vec!["/h/.agents/skills/herdr-orchestrate/scripts/run-inbox.sh".into()],
        }
    }

    fn assistant(n: u64, name: &str, input: &str) -> String {
        format!(
            r#"{{"type":"assistant","timestamp":"2026-01-01T00:00:{:02}Z","message":{{"role":"assistant","content":[{{"type":"tool_use","id":"t{}","name":"{name}","input":{input}}}]}}}}"#,
            n % 60,
            n % 4
        )
    }

    fn user(n: u64, extra: &str, content: &str) -> String {
        format!(
            r#"{{"type":"user","timestamp":"2026-01-01T00:01:{:02}Z"{extra},"message":{{"role":"user","content":{content}}}}}"#,
            n % 60
        )
    }

    /// 各 gate の抽出が反応する行。n で id と時刻を揺らす。
    fn record(kind: u64, n: u64) -> String {
        let id = n % 4;
        let result = |text: &str| {
            format!(r#"[{{"type":"tool_result","tool_use_id":"t{id}","content":"{text}"}}]"#)
        };
        match kind {
            0 => assistant(n, "Edit", &format!(r#"{{"file_path":"/k//p/{id}.md"}}"#)),
            1 => assistant(n, "Write", &format!(r#"{{"file_path":"/alt/p/{id}.md"}}"#)),
            2 => assistant(n, "Skill", r#"{"skill":"review-repo"}"#),
            3 => assistant(n, "Bash", r#"{"command":"decision-inbox add x"}"#),
            4 => assistant(n, "Bash", r#"{"command":"decision-inbox task add x"}"#),
            5 => assistant(
                n,
                "Bash",
                r#"{"command":"bash /h/.agents/skills/herdr-orchestrate/scripts/run-inbox.sh ack 1-2-health-x.msg"}"#,
            ),
            16 => user(
                n,
                "",
                &result(r#"{\"id\":\"1\",\"title\":\"t\",\"created_at\":\"c\",\"updated_at\":\"u\"}"#),
            ),
            6 => user(n, r#","origin":{"kind":"human"}"#, r#""直して。いいですか?""#),
            7 => user(n, "", r#""進めて""#),
            8 => user(n, "", &result("Command running in background")),
            9 => user(n, "", &result("登録した 0123abcd")),
            10 => format!(r#"{{"type":"queue-operation","content":"<tool-use-id>t{id}</tool-use-id>"}}"#),
            11 => user(n, "", &format!(r#""Stop hook feedback:\n{FRONTDESK_TAG}""#)),
            12 => user(n, "", &format!(r#""Stop hook feedback:\n{ESCALATION_TAG}""#)),
            13 => r#"{"type":"system","subtype":"turn_duration"}"#.to_string(),
            14 => user(n, "", r#""<command-message>watch-my-pr-reviews</command-message>""#),
            15 => user(
                n,
                r#","origin":{"kind":"task-notification"}"#,
                r#""<task-notification><summary>Monitor event: x</summary>""#,
            ),
            _ => "壊れた行 {".to_string(),
        }
    }

    struct Fixture {
        dir: PathBuf,
        transcript: PathBuf,
        store: Store,
    }

    impl Fixture {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("hd-transcript-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            Self {
                transcript: dir.join("t.jsonl"),
                store: Store {
                    path: dir.join("state.json"),
                    key: string("k"),
                },
                dir,
            }
        }

        fn append(&self, bytes: &[u8]) {
            let mut f = fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.transcript)
                .unwrap();
            f.write_all(bytes).unwrap();
        }

        /// 差分読みの結果が全行読みと一致することを確かめて返す。
        fn check(&self, step: &str) -> Summary {
            let full = scan(&self.transcript, &cfg(), None, CHECKPOINT);
            let incremental = scan(&self.transcript, &cfg(), Some(&self.store), 700);
            assert_eq!(incremental, full, "{step}");
            full
        }

        fn saved_offset(&self) -> Option<u64> {
            let file = File::open(&self.transcript).unwrap();
            self.store.load(&file).map(|(off, _)| off)
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    #[test]
    fn 追記を任意の位置で区切っても差分読みは全行読みと一致する() {
        let mut seed = 0x2545_f491_4f6c_dd1d_u64;
        let mut rand = move |n: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % n
        };
        let (mut acked, mut wrote) = (false, false);
        for case in 0..40 {
            let fx = Fixture::new(&format!("random{case}"));
            let mut text = String::new();
            for _ in 0..(5 + rand(80)) {
                text.push_str(&record(rand(18), rand(1000)));
                text.push('\n');
            }
            let bytes = text.as_bytes();
            let mut at = 0;
            while at < bytes.len() {
                // 行や多バイト文字の途中でも切る
                let next = (at + 1 + rand(900) as usize).min(bytes.len());
                fx.append(&bytes[at..next]);
                at = next;
                let board = format!("{:?}", fx.check(&format!("case {case} at {at}")).board);
                acked |= board.contains("has_confirmed: true");
                wrote |= board.contains("wrote: true");
                let off = fx.saved_offset().expect("保存分は次回も使える") as usize;
                assert!(off == 0 || bytes[off - 1] == b'\n', "保存位置は行境界");
            }
        }
        assert!(acked && wrote, "board の ack と書き込みの状態も保存を往復する");
    }

    #[test]
    fn 先頭だけ_直前だけの書き換えはそれぞれ全行を読み直す() {
        let fx = Fixture::new("windows");
        let text = (0..200).map(|n| record(2, n) + "\n").collect::<String>();
        assert!(text.len() as u64 > 3 * WINDOW);
        fx.append(text.as_bytes());
        fx.check("初回");
        for (label, at) in [
            ("先頭", text.find("review-repo").unwrap()),
            ("直前", text.rfind("review-repo").unwrap()),
        ] {
            let mut changed = text.clone();
            changed.replace_range(at..=at, "R");
            fs::write(&fx.transcript, changed).unwrap();
            assert_eq!(fx.saved_offset(), None, "{label}");
            fs::write(&fx.transcript, &text).unwrap();
            assert!(fx.saved_offset().is_some(), "{label} を戻せば使える");
        }
    }

    #[test]
    fn 抽出の設定が違えば保存の鍵が変わる() {
        let dir = std::env::temp_dir().join(format!("hd-transcript-key-{}", std::process::id()));
        let input = HookInput::from_json(parse_json(br#"{"session_id":"s"}"#).unwrap()).unwrap();
        let open = |cfg: &FoldConfig| Store::open_in(&input, "/t.jsonl", cfg, &dir).unwrap();
        let base_store = open(&cfg());
        assert_eq!(base_store.path.parent(), Some(dir.as_path()));
        let base = base_store.key;
        assert_eq!(base, open(&cfg()).key);
        let changes: [fn(&mut FoldConfig); 5] = [
            |c| c.kanban_dir.push('x'),
            |c| c.kanban_alt.push('x'),
            |c| c.kanban_state.push('x'),
            |c| c.home.push('x'),
            |c| c.canonical[0].push('x'),
        ];
        for (i, change) in changes.iter().enumerate() {
            let mut other = cfg();
            change(&mut other);
            assert_ne!(base, open(&other).key, "設定 {i}");
        }
    }

    #[test]
    fn open_in_は未作成の保存先ディレクトリでも作成して保存し再利用できる() {
        let root = std::env::temp_dir().join(format!("hd-transcript-open-in-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let transcript = root.join("t.jsonl");
        fs::create_dir_all(&root).unwrap();
        let line = record(0, 1) + "\n";
        fs::write(&transcript, line.as_bytes()).unwrap();

        let state_dir = root.join("nested/state");
        assert!(!state_dir.exists());
        let input = HookInput::from_json(parse_json(br#"{"session_id":"s"}"#).unwrap()).unwrap();
        let cfg = cfg();
        let store = Store::open_in(&input, transcript.to_str().unwrap(), &cfg, &state_dir)
            .expect("dir が未作成でも Store を開ける");
        assert_eq!(store.path.parent(), Some(state_dir.as_path()));
        assert!(store.load(&File::open(&transcript).unwrap()).is_none());

        let seen = scan(&transcript, &cfg, Some(&store), CHECKPOINT);
        assert_eq!(seen.kanban_files.len(), 1);
        assert!(store.path.is_file(), "指定した dir 配下に保存ファイルが作られる");
        let (off, _) = store
            .load(&File::open(&transcript).unwrap())
            .expect("保存分を再利用できる");
        assert_eq!(off, line.len() as u64);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn open_in_は空の保存先を受け付けない() {
        let input = HookInput::from_json(parse_json(br#"{"session_id":"s"}"#).unwrap()).unwrap();
        let cfg = cfg();
        assert!(
            Store::open_in(&input, "/t.jsonl", &cfg, Path::new("")).is_none(),
            "空の dir は保存先を作れないので None を返す"
        );
    }

    #[test]
    fn 書きかけの最終行は判定に含めても読み終えた扱いにしない() {
        let fx = Fixture::new("partial");
        let line = record(0, 1);
        fx.append(line.as_bytes());
        let seen = fx.check("改行なし");
        assert_eq!(seen.kanban_files.len(), 1);
        assert_eq!(fx.saved_offset(), Some(0));
    }

    #[test]
    fn kanban_は移行の前後どちらの_path_でも拾う() {
        let mut seen = Summary::default();
        for path in [
            "/k/a.md",
            "/s/kanban//b.md",
            "/alt/c.md",
            "/s/kanban-old/d.md",
            "/s/kanban/e.txt",
        ] {
            let line = assistant(1, "Edit", &format!(r#"{{"file_path":"{path}"}}"#));
            seen.apply_line(&line, &cfg());
        }
        let files: Vec<_> = seen.kanban_files.iter().map(String::as_str).collect();
        assert_eq!(files, ["/k/a.md", "/k/c.md", "/s/kanban/b.md"]);
    }

    #[test]
    fn 追記でない変化と壊れた保存分は全行を読み直す() {
        let fx = Fixture::new("invalidate");
        let lines = |kinds: &[u64]| {
            kinds
                .iter()
                .map(|&k| record(k, 1) + "\n")
                .collect::<String>()
        };
        let base = lines(&[0, 2, 6]);
        fx.append(base.as_bytes());
        fx.check("初回");
        assert_eq!(fx.saved_offset(), Some(base.len() as u64));

        // 同じ inode のまま縮む
        fs::write(&fx.transcript, lines(&[2])).unwrap();
        assert_eq!(fx.saved_offset(), None);
        assert!(fx.check("切り詰め").kanban_files.is_empty());

        // 同じ inode・同じ長さで直前の内容が変わる
        fs::write(&fx.transcript, lines(&[2]).replace("review-repo", "review-rep0")).unwrap();
        assert_eq!(fx.saved_offset(), None);
        fx.check("書き直し");

        // 別の inode (内容は同じ)
        let copy = fx.dir.join("copy");
        fs::copy(&fx.transcript, &copy).unwrap();
        fs::rename(&copy, &fx.transcript).unwrap();
        assert_eq!(fx.saved_offset(), None);
        fx.check("置き換え");

        // 保存分の破損
        let saved = fs::read_to_string(&fx.store.path).unwrap();
        fs::write(&fx.store.path, saved.replace("review-rep0", "review-repo")).unwrap();
        assert_eq!(fx.saved_offset(), None, "checksum 不一致");
        fx.check("破損");

        // version や設定の違い
        let other = Store {
            path: fx.store.path.clone(),
            key: string("別の version"),
        };
        assert!(other.load(&File::open(&fx.transcript).unwrap()).is_none());
    }

    #[test]
    fn 不正な_utf8_の行で打ち切り位置を進めない() {
        let fx = Fixture::new("utf8");
        let head = record(0, 1) + "\n";
        fx.append(head.as_bytes());
        fx.append(b"\xff\n");
        fx.append((record(2, 1) + "\n").as_bytes());
        for step in ["初回", "再試行"] {
            let seen = fx.check(step);
            assert!(seen.invalid_utf8);
            assert!(seen.skill_first.is_empty());
            assert_eq!(fx.saved_offset(), Some(head.len() as u64));
        }
    }

    #[test]
    fn 保存に本文を写さない() {
        let fx = Fixture::new("secret");
        let text = user(1, r#","origin":{"kind":"human"}"#, r#""SECRET-BODY ですか?""#)
            + "\n"
            + &assistant(2, "Bash", r#"{"command":"decision-inbox add SECRET-CMD"}"#)
            + "\n"
            + r#"{"type":"queue-operation","content":"<tool-use-id>SECRET QUOTE</tool-use-id>"}"#
            + "\n"
            + &assistant(
                3,
                "Bash",
                r#"{"command":"bash /h/.agents/skills/herdr-orchestrate/scripts/run-inbox.sh ack 1-2-health-x.msg"}"#,
            )
            + "\n"
            + &user(4, "", r#"[{"type":"tool_result","tool_use_id":"t3","content":"SECRET-OUTPUT"}]"#)
            + "\n";
        fx.append(text.as_bytes());
        fx.check("初回");
        let saved = fs::read_to_string(&fx.store.path).unwrap();
        assert!(!saved.contains("SECRET"), "{saved}");
        assert!(saved.contains("1-2-health-x.msg"), "ack の対象名は保存する");
    }
}
