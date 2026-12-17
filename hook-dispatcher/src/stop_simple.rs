//! Stop イベント向けゲート群 (テキスト・transcript・dirty-commit 検査)。

use crate::common::{
    background_subagent_running, env_non_empty, env_or, find_executable, home_dir,
    is_codex_runtime, is_safe_path_component, parse_jsonl_objects, repo_root, utc_now_secs,
};
use crate::hook_log::hook_log_event;
use crate::json::{parse_json_lenient, JsonValue};
use crate::matcher::HookEvent;
use crate::module::{
    FailurePolicy, HookInput, HookModule, HostTargets, ModuleError, ModuleKind, ModuleOutput,
    ModuleSpec, DEFAULT_GATE_TIMEOUT,
};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

// ---------------------------------------------------------------------------
// 1. japanese-reply-gate
// ---------------------------------------------------------------------------

pub struct JapaneseReplyGate;

impl HookModule for JapaneseReplyGate {
    fn spec(&self) -> ModuleSpec {
        ModuleSpec {
            name: "japanese-reply-gate",
            event: HookEvent::Stop,
            matcher: "*",
            kind: ModuleKind::Gate,
            failure_policy: FailurePolicy::FailClosed,
            timeout: DEFAULT_GATE_TIMEOUT,
        }
    }

    fn targets(&self) -> HostTargets {
        HostTargets::ClaudeOnly
    }

    fn run(&self, input: &HookInput) -> Result<ModuleOutput, ModuleError> {
        if is_codex_runtime(input) {
            return Ok(ModuleOutput::Silent);
        }
        if input
            .raw
            .get_str("agent_id")
            .is_some_and(|s| !s.is_empty())
        {
            return Ok(ModuleOutput::Silent);
        }
        let session_id = input.session_id.as_deref().unwrap_or("");
        if input.raw.get_bool("stop_hook_active") == Some(true) {
            hook_log_event(
                "japanese-reply-gate",
                "Stop",
                "skip",
                "stop_hook_active",
                session_id,
            );
            return Ok(ModuleOutput::Silent);
        }

        let min_chars: usize = parse_uint_env("JAPANESE_REPLY_MIN_CHARS", 40);
        let min_percent: usize = parse_uint_env("JAPANESE_REPLY_MIN_PERCENT", 8);
        let min_sentence_percent: usize = parse_uint_env("JAPANESE_REPLY_MIN_SENTENCE_PERCENT", 50);

        let msg = input.raw.get_str("last_assistant_message").unwrap_or("");
        if msg.chars().count() < min_chars {
            return Ok(ModuleOutput::Silent);
        }

        let no_code = strip_inline_backticks(&strip_fenced_blocks(msg));
        let body = strip_markdown_headings(&no_code);

        let compacted: String = body.chars().filter(|c| !c.is_whitespace()).collect();
        let total = compacted.chars().count();
        let jp = compacted.chars().filter(|&c| is_jp_char(c)).count();

        let segments = split_sentence_segments(&body);
        let sentence_count = segments.len();
        let mut jp_sentence_count = 0usize;
        let mut jp_sentence_chars = 0usize;
        let mut sentence_chars = 0usize;
        for seg in &segments {
            let slen = seg.chars().count();
            let sjp = seg.chars().filter(|&c| is_jp_char(c)).count();
            sentence_chars += slen;
            if slen >= 10 && sjp >= 6 && sjp * 2 >= slen {
                jp_sentence_count += 1;
                jp_sentence_chars += slen;
            }
        }

        let pass = if total == 0 {
            false
        } else if jp * 100 >= total * min_percent {
            true
        } else {
            jp_sentence_count > 0
                && jp_sentence_count * 100 >= sentence_count * min_sentence_percent
                && jp_sentence_chars * 100 >= sentence_chars * min_sentence_percent
        };

        if pass {
            Ok(ModuleOutput::Silent)
        } else {
            hook_log_event(
                "japanese-reply-gate",
                "Stop",
                "block",
                "low_japanese",
                session_id,
            );
            Ok(ModuleOutput::StopDecision {
                block_reason: Some(
                    "直前の応答が日本語になっていない (コード部分を除いた本文の日本語が少なく、日本語主体の文の割合も低い)。配布用の AGENTS.md の「常に日本語を利用すること」に従い、同じ内容を日本語で書き直して応答し直せ。"
                        .to_string(),
                ),
                system_message: None,
            })
        }
    }
}

fn parse_uint_env(key: &str, default: usize) -> usize {
    match std::env::var(key) {
        Ok(s) if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) => {
            s.parse::<usize>().unwrap_or(default)
        }
        _ => default,
    }
}

/// `japanese-reply-gate.sh` の `strip_fenced` と同等の CommonMark フェンス状態機械。
fn strip_fenced_blocks(s: &str) -> String {
    #[derive(Clone, Copy)]
    struct Fence {
        ch: char,
        len: usize,
    }

    let mut fence: Option<Fence> = None;
    let mut lines: Vec<&str> = Vec::new();
    for line in s.split('\n') {
        if let Some(f) = fence {
            if is_fence_close(line, f.ch, f.len) {
                fence = None;
            }
            lines.push("");
        } else if let Some(fo) = parse_fence_open(line) {
            fence = Some(Fence {
                ch: fo.0,
                len: fo.1,
            });
            lines.push("");
        } else {
            lines.push(line);
        }
    }
    lines.join("\n")
}

fn skip_leading_indent(line: &str) -> &str {
    let mut count = 0usize;
    let mut idx = 0usize;
    for (i, ch) in line.char_indices() {
        if count < 3 && (ch == ' ' || ch == '\t') {
            count += 1;
            idx = i + ch.len_utf8();
        } else {
            break;
        }
    }
    &line[idx..]
}

fn parse_fence_open(line: &str) -> Option<(char, usize)> {
    let rest = skip_leading_indent(line);
    if rest.starts_with("```") {
        let len = rest.bytes().take_while(|&b| b == b'`').count();
        let info = &rest[len..];
        if info.contains('`') {
            return None;
        }
        return Some(('`', len));
    }
    if rest.starts_with("~~~") {
        let len = rest.bytes().take_while(|&b| b == b'~').count();
        return Some(('~', len));
    }
    None
}

fn is_fence_close(line: &str, ch: char, open_len: usize) -> bool {
    let rest = skip_leading_indent(line);
    let len = rest.chars().take_while(|&c| c == ch).count();
    if len < open_len {
        return false;
    }
    let after = &rest[len * ch.len_utf8()..];
    let after = after.strip_suffix('\r').unwrap_or(after);
    after.bytes().all(|b| b == b' ' || b == b'\t')
}

/// `gsub("(?s)(`+)(.*?)\\1"; " ")` と同等のインラインコード除去。
fn strip_inline_backticks(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'`' {
            let run_len = bytes[i..].iter().take_while(|&&b| b == b'`').count();
            let mut matched_end: Option<usize> = None;
            for k in (1..=run_len).rev() {
                if let Some(rel) = find_backtick_run(&s[i + k..], k) {
                    matched_end = Some(i + k + rel + k);
                    break;
                }
            }
            if let Some(end) = matched_end {
                out.push(' ');
                i = end;
                continue;
            }
            out.push_str(&s[i..i + run_len]);
            i += run_len;
        } else {
            let ch = s[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn find_backtick_run(hay: &str, k: usize) -> Option<usize> {
    let needle = "`".repeat(k);
    hay.find(&needle)
}

fn strip_markdown_headings(s: &str) -> String {
    // 1. ATX headings: (?m)^[\t ]{0,3}#{1,6}(?:[\t ]+[^\n]*)?$
    let mut after_atx: Vec<&str> = Vec::new();
    for line in s.split('\n') {
        if is_atx_heading(line) {
            after_atx.push("");
        } else {
            after_atx.push(line);
        }
    }
    // 2. Setext headings: (?m)^[^\n]*\n[\t ]*(?:=+|-+)[\t ]*(?=\n|$)
    let mut out: Vec<&str> = Vec::with_capacity(after_atx.len());
    let mut i = 0usize;
    while i < after_atx.len() {
        if i + 1 < after_atx.len() && is_setext_underline(after_atx[i + 1]) {
            out.push("");
            i += 2;
        } else {
            out.push(after_atx[i]);
            i += 1;
        }
    }
    out.join("\n")
}

fn is_atx_heading(line: &str) -> bool {
    let rest = skip_leading_indent(line);
    let hashes = rest.bytes().take_while(|&b| b == b'#').count();
    if !(1..=6).contains(&hashes) {
        return false;
    }
    let after = &rest[hashes..];
    after.is_empty() || after.starts_with(' ') || after.starts_with('\t')
}

fn is_setext_underline(line: &str) -> bool {
    let trimmed = line.trim_matches(|c| c == ' ' || c == '\t');
    if trimmed.is_empty() {
        return false;
    }
    trimmed.bytes().all(|b| b == b'=') || trimmed.bytes().all(|b| b == b'-')
}

fn is_jp_char(ch: char) -> bool {
    let cp = ch as u32;
    matches!(
        cp,
        0x2E80..=0x2E99
            | 0x2E9B..=0x2EF3
            | 0x2F00..=0x2FD5
            | 0x3005
            | 0x3007
            | 0x3021..=0x3029
            | 0x3038..=0x303B
            | 0x3041..=0x3096
            | 0x309D..=0x309F
            | 0x30A1..=0x30FA
            | 0x30FD..=0x30FF
            | 0x31F0..=0x31FF
            | 0x32D0..=0x32FE
            | 0x3300..=0x3357
            | 0x3400..=0x4DBF
            | 0x4E00..=0x9FFF
            | 0xF900..=0xFA6D
            | 0xFA70..=0xFAD9
            | 0xFF66..=0xFF6F
            | 0xFF71..=0xFF9D
            | 0x1B000..=0x1B122
            | 0x1B132
            | 0x1B150..=0x1B152
            | 0x1B155
            | 0x1B164..=0x1B167
            | 0x1F200
            | 0x20000..=0x2A6DF
            | 0x2A700..=0x2B739
            | 0x2B740..=0x2B81D
            | 0x2B820..=0x2CEA1
            | 0x2CEB0..=0x2EBE0
            | 0x2EBF0..=0x2EE5D
            | 0x2F800..=0x2FA1D
            | 0x30000..=0x3134A
            | 0x31350..=0x323AF
    )
}

fn split_sentence_segments(body: &str) -> Vec<String> {
    let mut out = Vec::new();
    for part in body.split(|c| matches!(c, '。' | '．' | '.' | '!' | '?' | '！' | '？' | '\n')) {
        let trimmed_start = part.trim_start_matches(|c: char| {
            c.is_whitespace() || matches!(c, '*' | '_' | '>' | '#' | '`' | '~' | '-')
        });
        let trimmed = trimmed_start
            .trim_end_matches(|c: char| c.is_whitespace() || matches!(c, '*' | '_'));
        let compact: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
        if !compact.is_empty() {
            out.push(compact);
        }
    }
    out
}

// ---------------------------------------------------------------------------
// 2. bare-issue-ref-gate
// ---------------------------------------------------------------------------

pub struct BareIssueRefGate;

impl HookModule for BareIssueRefGate {
    fn spec(&self) -> ModuleSpec {
        ModuleSpec {
            name: "bare-issue-ref-gate",
            event: HookEvent::Stop,
            matcher: "*",
            kind: ModuleKind::Gate,
            failure_policy: FailurePolicy::FailClosed,
            timeout: DEFAULT_GATE_TIMEOUT,
        }
    }

    fn targets(&self) -> HostTargets {
        HostTargets::ClaudeOnly
    }

    fn run(&self, input: &HookInput) -> Result<ModuleOutput, ModuleError> {
        if is_codex_runtime(input) {
            return Ok(ModuleOutput::Silent);
        }
        if input
            .raw
            .get_str("agent_id")
            .is_some_and(|s| !s.is_empty())
        {
            return Ok(ModuleOutput::Silent);
        }
        let session_id = input.session_id.as_deref().unwrap_or("");
        if input.raw.get_bool("stop_hook_active") == Some(true) {
            hook_log_event(
                "bare-issue-ref-gate",
                "Stop",
                "skip",
                "stop_hook_active",
                session_id,
            );
            return Ok(ModuleOutput::Silent);
        }

        let msg = input.raw.get_str("last_assistant_message").unwrap_or("");
        let stripped = strip_urls(&strip_single_line_inline_backticks(&strip_triple_backtick_blocks(msg)));

        if has_bare_issue_ref(&stripped) {
            hook_log_event(
                "bare-issue-ref-gate",
                "Stop",
                "block",
                "bare_issue_ref",
                session_id,
            );
            return Ok(ModuleOutput::StopDecision {
                block_reason: Some(
                    "直前の応答に裸の issue / PR 番号がある。`PR タイトル#123` / `issue タイトル#123` の形に直して応答し直せ。種別とタイトルは実物から引き、長ければ縮める。"
                        .to_string(),
                ),
                system_message: None,
            });
        }
        Ok(ModuleOutput::Silent)
    }
}

/// `gsub("```[\\s\\S]*?```"; "")` と同等。
fn strip_triple_backtick_blocks(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut pos = 0usize;
    while let Some(rel) = s[pos..].find("```") {
        let start = pos + rel;
        out.push_str(&s[pos..start]);
        if let Some(end_rel) = s[start + 3..].find("```") {
            pos = start + 3 + end_rel + 3;
        } else {
            out.push_str(&s[start..start + 3]);
            pos = start + 3;
        }
    }
    out.push_str(&s[pos..]);
    out
}

/// `gsub("`[^`\n]*`"; "")` と同等。
fn strip_single_line_inline_backticks(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut pos = 0usize;
    while let Some(rel) = s[pos..].find('`') {
        let start = pos + rel;
        out.push_str(&s[pos..start]);
        let rest = &s[start + 1..];
        if let Some(end_rel) = rest.find(['`', '\n']) {
            if rest.as_bytes()[end_rel] == b'`' {
                pos = start + 1 + end_rel + 1;
                continue;
            }
        }
        out.push('`');
        pos = start + 1;
    }
    out.push_str(&s[pos..]);
    out
}

/// `gsub("https?://[^\\s)]+"; "")` と同等。
fn strip_urls(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut i = 0usize;
    while i < s.len() {
        if s[i..].starts_with("http://") || s[i..].starts_with("https://") {
            let scheme_len = if s[i..].starts_with("https://") { 8 } else { 7 };
            let mut j = i + scheme_len;
            while j < s.len() {
                let ch = s[j..].chars().next().unwrap();
                if ch.is_whitespace() || ch == ')' {
                    break;
                }
                j += ch.len_utf8();
            }
            if j > i + scheme_len {
                i = j;
                continue;
            }
        }
        let ch = s[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// `(^|[\s(（\[「、。:：,])#[0-9]+` に一致するか。
fn has_bare_issue_ref(s: &str) -> bool {
    let bytes = s.as_bytes();
    for (idx, b) in bytes.iter().enumerate() {
        if *b == b'#' {
            let preceded_ok = if idx == 0 {
                true
            } else {
                let prev = s[..idx].chars().next_back().unwrap();
                prev.is_whitespace()
                    || matches!(
                        prev,
                        '(' | '（' | '[' | '「' | '、' | '。' | ':' | '：' | ','
                    )
            };
            if preceded_ok && bytes.get(idx + 1).is_some_and(|c| c.is_ascii_digit()) {
                return true;
            }
        }
    }
    false
}

// ---------------------------------------------------------------------------
// 3. ask-before-check-gate
// ---------------------------------------------------------------------------

pub struct AskBeforeCheckGate;

impl HookModule for AskBeforeCheckGate {
    fn spec(&self) -> ModuleSpec {
        ModuleSpec {
            name: "ask-before-check-gate",
            event: HookEvent::Stop,
            matcher: "*",
            kind: ModuleKind::Gate,
            failure_policy: FailurePolicy::FailClosed,
            timeout: DEFAULT_GATE_TIMEOUT,
        }
    }

    fn targets(&self) -> HostTargets {
        HostTargets::ClaudeOnly
    }

    fn run(&self, input: &HookInput) -> Result<ModuleOutput, ModuleError> {
        if is_codex_runtime(input) {
            return Ok(ModuleOutput::Silent);
        }
        if input
            .raw
            .get_str("agent_id")
            .is_some_and(|s| !s.is_empty())
        {
            return Ok(ModuleOutput::Silent);
        }
        let session_id = input.session_id.as_deref().unwrap_or("");
        if input.raw.get_bool("stop_hook_active") == Some(true) {
            hook_log_event(
                "ask-before-check-gate",
                "Stop",
                "skip",
                "stop_hook_active",
                session_id,
            );
            return Ok(ModuleOutput::Silent);
        }
        let raw = input.raw.get_str("last_assistant_message").unwrap_or("");
        if !raw.chars().any(|c| !c.is_whitespace()) {
            return Ok(ModuleOutput::Silent);
        }
        if raw.contains("確認が要る理由:") || raw.contains("確認が要る理由：") {
            log_ask_pass(session_id);
            return Ok(ModuleOutput::Silent);
        }

        let cleaned = strip_single_line_inline_backticks(&strip_triple_backtick_blocks(raw));
        let last = cleaned
            .split('\n')
            .filter(|l| l.chars().any(|c| !c.is_whitespace()))
            .next_back()
            .unwrap_or("");

        let blocks = matches_permission_request(last)
            && !matches_waiting_phrase(last)
            && !matches_external_action_word(last)
            && !is_numbered_q_item(last);

        if blocks {
            hook_log_event(
                "ask-before-check-gate",
                "Stop",
                "block",
                "asks_permission",
                session_id,
            );
            return Ok(ModuleOutput::StopDecision {
                block_reason: Some(
                    "[ask before check gate] 直前の応答は人に許可を求めて終わっている。聞く前に 2 点確かめる: (1) その操作を間違えたとき自分の手で元に戻せるか (2) 判断の材料が直前の出力やファイルに無いか。戻せて材料があるなら、自分で決めて実行し、その結果を報告し直す。戻せない・外へ出る (投稿、PR、merge、共有環境の変更、他人の process) ・人の好みでしか決まらないなら、「確認が要る理由: 〜」の行を 1 行書いて同じ質問を出し直してよい。頼まれていない追加作業の申し出なら、やらずに提案として書き直す。"
                        .to_string(),
                ),
                system_message: None,
            });
        }

        log_ask_pass(session_id);
        Ok(ModuleOutput::Silent)
    }
}

fn log_ask_pass(session_id: &str) {
    if env_non_empty("HERDR_PANE_ID").is_some() {
        hook_log_event(
            "ask-before-check-gate",
            "Stop",
            "allow",
            "no_permission_block",
            session_id,
        );
    }
}

/// `(て|[んい]で)も?(よければ|(よい|いい)(か|ですか|でしょうか)|よろしい(です|でしょう)か)`
fn matches_permission_request(s: &str) -> bool {
    const SUFFIXES: &[&str] = &[
        "よければ",
        "よいですか",
        "よいでしょうか",
        "よいか",
        "いいですか",
        "いいでしょうか",
        "いいか",
        "よろしいですか",
        "よろしいでしょうか",
    ];
    for (idx, ch) in s.char_indices() {
        let mut after_prefix = None;
        if ch == 'て' {
            after_prefix = Some(idx + 'て'.len_utf8());
        } else if ch == 'で' {
            if let Some(prev) = s[..idx].chars().next_back() {
                if prev == 'ん' || prev == 'い' {
                    after_prefix = Some(idx + 'で'.len_utf8());
                }
            }
        }
        if let Some(pos) = after_prefix {
            let rest = &s[pos..];
            let rest = rest.strip_prefix('も').unwrap_or(rest);
            if SUFFIXES.iter().any(|suf| rest.starts_with(suf)) {
                return true;
            }
        }
    }
    false
}

fn matches_waiting_phrase(s: &str) -> bool {
    const PHRASES: &[&str] = &[
        "待って",
        "返事待ち",
        "回答待ち",
        "待ちです",
        "待ちのまま",
        "待ちます",
        "を待ち",
        "返答が",
        "保持して",
        "もらっていない",
        "もらっていません",
        "受け取っていません",
        "もらってから",
        "もらったら",
        "聞いています",
        "確認します",
        "あらためて",
        "返します",
        "再開します",
    ];
    PHRASES.iter().any(|p| s.contains(p))
}

fn matches_external_action_word(s: &str) -> bool {
    const JP_WORDS: &[&str] = &["投稿", "起票", "コメント", "本文", "本番", "共有", "クラスタ"];
    if JP_WORDS.iter().any(|w| s.contains(w)) {
        return true;
    }
    const ASCII_WORDS: &[&str] = &[
        "PR", "reviewer", "ready", "merge", "push", "commit", "issue", "dev", "prod", "deploy",
        "Notion", "Chrome", "Save", "Slack", "routine", "draft",
    ];
    for word in ASCII_WORDS {
        let mut pos = 0usize;
        while let Some(rel) = s[pos..].find(word) {
            let idx = pos + rel;
            let before_ok = idx == 0 || !s[..idx].chars().next_back().unwrap().is_ascii_alphabetic();
            let after_idx = idx + word.len();
            let after_ok =
                after_idx == s.len() || !s[after_idx..].chars().next().unwrap().is_ascii_alphabetic();
            if before_ok && after_ok {
                return true;
            }
            pos = idx + 1;
        }
    }
    false
}

/// `^\s*(\d+\.\s*)?[-*]?\s*(\*\*)?Q\d`
fn is_numbered_q_item(s: &str) -> bool {
    let mut r = s.trim_start();
    let digits = r.bytes().take_while(|b| b.is_ascii_digit()).count();
    if digits > 0 && r[digits..].starts_with('.') {
        let after_dot = &r[digits + 1..];
        r = after_dot.trim_start();
    }
    if r.starts_with('-') || r.starts_with('*') {
        r = &r[1..];
    }
    r = r.trim_start();
    r = r.strip_prefix("**").unwrap_or(r);
    let mut chars = r.chars();
    chars.next() == Some('Q') && chars.next().is_some_and(|c| c.is_ascii_digit())
}

// ---------------------------------------------------------------------------
// 4. skill-outcome-gate
// ---------------------------------------------------------------------------

pub struct SkillOutcomeGate;

impl HookModule for SkillOutcomeGate {
    fn spec(&self) -> ModuleSpec {
        ModuleSpec {
            name: "skill-outcome-gate",
            event: HookEvent::Stop,
            matcher: "*",
            kind: ModuleKind::Gate,
            failure_policy: FailurePolicy::FailClosed,
            timeout: DEFAULT_GATE_TIMEOUT,
        }
    }

    fn targets(&self) -> HostTargets {
        HostTargets::ClaudeOnly
    }

    fn run(&self, input: &HookInput) -> Result<ModuleOutput, ModuleError> {
        if is_codex_runtime(input) {
            return Ok(ModuleOutput::Silent);
        }
        if input
            .raw
            .get_str("agent_id")
            .is_some_and(|s| !s.is_empty())
        {
            return Ok(ModuleOutput::Silent);
        }
        let Some(tp_str) = input.raw.get_str("transcript_path").filter(|s| !s.is_empty()) else {
            return Ok(ModuleOutput::Silent);
        };
        let tp = Path::new(tp_str);
        if !tp.is_file() {
            return Ok(ModuleOutput::Silent);
        }

        let target_skills = env_or("SKILL_OUTCOME_GATE_SKILLS", "review-repo handle-review");
        let metric_file = env_non_empty("SKILL_OUTCOME_GATE_FILE")
            .map(PathBuf::from)
            .unwrap_or_else(|| home_dir().join(".agents/state/skill-outcomes.jsonl"));
        let session_id = input.session_id.as_deref().unwrap_or("");

        let transcript_objs = input.transcript_records();
        let metric_objs = if metric_file.is_file() {
            parse_jsonl_objects(&metric_file)
        } else {
            Vec::new()
        };

        let mut missing: Vec<&str> = Vec::new();
        for skill in target_skills.split_whitespace() {
            let Some(first_ts) = first_skill_ts(transcript_objs, skill) else {
                continue;
            };
            if !has_outcome_since(&metric_objs, skill, &first_ts) {
                missing.push(skill);
            }
        }
        if missing.is_empty() {
            return Ok(ModuleOutput::Silent);
        }

        let missing_space = missing.join(" ");
        let missing_comma = missing.join(",");
        let last_msg = input.raw.get_str("last_assistant_message").unwrap_or("");
        if last_msg.contains("SKILL_OUTCOME_SKIP") {
            hook_log_event(
                "skill-outcome-gate",
                "Stop",
                "bypass",
                &format!("skip_sentinel skills={missing_comma}"),
                session_id,
            );
            return Ok(ModuleOutput::Silent);
        }

        if input.raw.get_bool("stop_hook_active") == Some(true) {
            hook_log_event(
                "skill-outcome-gate",
                "Stop",
                "bypass",
                &format!("skip_after_block skills={missing_comma}"),
                session_id,
            );
            return Ok(ModuleOutput::Silent);
        }

        if background_subagent_running(input) {
            hook_log_event(
                "skill-outcome-gate",
                "Stop",
                "notify",
                &format!("background_subagent skills={missing_comma}"),
                session_id,
            );
            return Ok(ModuleOutput::StopDecision {
                block_reason: None,
                system_message: Some(format!(
                    "skill の outcome が未記録 ({missing_space})。background subagent の hand-back 後に記録する"
                )),
            });
        }

        let reason = format!(
            "このセッションで起動した skill の outcome が記録されていない: {missing_space}\n\n\
ADR-079: skill が「呼ばれた結果その狙った成果を出したか」は skill 自身しか知らない。\n\
turn を終える前に skill ごとに 1 回だけ記録すること。\n\n\
  ~/.claude/skills/_shared/skill-metric.sh <skill> <completed|noop|aborted|error> \"key=value ...\"\n\n\
outcome の語彙と metric の書式は skill-metric.sh の冒頭コメントが正。記録が不要な\n\
終わり方なら、最終応答に SKILL_OUTCOME_SKIP を含めて再終了する。"
        );
        hook_log_event(
            "skill-outcome-gate",
            "Stop",
            "block",
            &format!("missing={missing_comma}"),
            session_id,
        );
        Ok(ModuleOutput::StopDecision {
            block_reason: Some(reason),
            system_message: None,
        })
    }
}

fn first_skill_ts(records: &[JsonValue], skill: &str) -> Option<String> {
    let mut best: Option<String> = None;
    for row in records {
        if row.get_str("type") == Some("api-request-blob") {
            continue;
        }
        if row.get_bool("isSidechain") == Some(true) {
            continue;
        }
        let Some(msg) = row.get("message") else {
            continue;
        };
        if msg.get_str("role") != Some("assistant") {
            continue;
        }
        let Some(content) = msg.get_array("content") else {
            continue;
        };
        let matched = content.iter().any(|item| {
            item.get_str("type") == Some("tool_use")
                && item.get_str("name") == Some("Skill")
                && item.get("input").and_then(|i| i.get_str("skill")) == Some(skill)
        });
        if matched {
            if let Some(ts) = row.get_str("timestamp").filter(|s| !s.is_empty()) {
                if best.as_deref().is_none_or(|b| ts < b) {
                    best = Some(ts.to_string());
                }
            }
        }
    }
    best
}

fn has_outcome_since(records: &[JsonValue], skill: &str, since: &str) -> bool {
    let since_sec = since.get(..19).unwrap_or(since);
    records.iter().any(|row| {
        if row.get_str("skill") != Some(skill) {
            return false;
        }
        let ts = row.get_str("ts").unwrap_or("");
        let ts_sec = ts.get(..19).unwrap_or(ts);
        ts_sec >= since_sec
    })
}

// ---------------------------------------------------------------------------
// 5. session-dirty-commit-gate (Stop 経路のみ、Pre/Post は S5)
// ---------------------------------------------------------------------------

pub struct SessionDirtyCommitStopGate;

impl HookModule for SessionDirtyCommitStopGate {
    fn spec(&self) -> ModuleSpec {
        ModuleSpec {
            name: "session-dirty-commit-gate",
            event: HookEvent::Stop,
            matcher: "*",
            kind: ModuleKind::Gate,
            failure_policy: FailurePolicy::FailClosed,
            timeout: DEFAULT_GATE_TIMEOUT,
        }
    }

    fn targets(&self) -> HostTargets {
        HostTargets::ClaudeOnly
    }

    fn run(&self, input: &HookInput) -> Result<ModuleOutput, ModuleError> {
        if is_codex_runtime(input) {
            return Ok(ModuleOutput::Silent);
        }
        if find_executable("git").is_none() {
            return Ok(ModuleOutput::Silent);
        }
        if input
            .raw
            .get_str("agent_id")
            .is_some_and(|s| !s.is_empty())
        {
            return Ok(ModuleOutput::Silent);
        }
        let Some(session_id) = input.session_id.as_deref().filter(|s| !s.is_empty()) else {
            return Ok(ModuleOutput::Silent);
        };
        if !is_safe_path_component(session_id, false) {
            return Ok(ModuleOutput::Silent);
        }

        let Some(root_input) = env_non_empty("SESSION_DIRTY_COMMIT_REPO_ROOT")
            .map(PathBuf::from)
            .or_else(repo_root)
        else {
            return Ok(ModuleOutput::Silent);
        };
        let Ok(repo_canon) = fs::canonicalize(&root_input) else {
            return Ok(ModuleOutput::Silent);
        };
        if !is_git_worktree_root(&repo_canon) {
            return Ok(ModuleOutput::Silent);
        }

        let state_root = env_non_empty("SESSION_DIRTY_COMMIT_STATE_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| repo_canon.join("state/session-dirty-commit-gate"));

        prune_stale_pending_markers(&state_root);

        let session_dir = state_root.join(session_id);
        let owned_file = session_dir.join("owned.json");
        let owned_lock = session_dir.join("owned.lock");

        if !acquire_owned_lock(&session_dir, &owned_lock) {
            return Ok(ModuleOutput::Silent);
        }

        let res = (|| {
            let Some(owned) = load_owned(&owned_file) else {
                return ModuleOutput::Silent;
            };
            let mut kept: Vec<(String, JsonValue)> = Vec::new();
            let mut candidates = String::new();

            for (raw_rel, saved_val) in &owned {
                let Some(saved) = saved_val.as_str() else {
                    continue;
                };
                if normalize_repo_rel(&repo_canon, &root_input, raw_rel).as_deref()
                    != Some(raw_rel.as_str())
                {
                    continue;
                }
                let Some(current) = git_fingerprint(&repo_canon, raw_rel) else {
                    continue;
                };
                if current != saved {
                    continue;
                }
                match git_is_dirty(&repo_canon, raw_rel) {
                    Some(true) => {}
                    Some(false) => continue,
                    None => return ModuleOutput::Silent,
                }
                kept.push((raw_rel.clone(), JsonValue::String(saved.to_string())));
                candidates.push_str(raw_rel);
                candidates.push('\n');
            }

            if kept.is_empty() {
                let _ = fs::remove_file(&owned_file);
            } else {
                let json = JsonValue::Object(kept).to_compact_string();
                if atomic_write_line(&owned_file, &json).is_err() {
                    return ModuleOutput::Silent;
                }
            }

            if candidates.is_empty() {
                return ModuleOutput::Silent;
            }

            if input.raw.get_bool("stop_hook_active") == Some(true) {
                hook_log_event(
                    "session-dirty-commit-gate",
                    "Stop",
                    "allow",
                    "stop_hook_active",
                    session_id,
                );
                return ModuleOutput::Silent;
            }

            if background_subagent_running(input) {
                hook_log_event(
                    "session-dirty-commit-gate",
                    "Stop",
                    "notify",
                    "background_subagent",
                    session_id,
                );
                return ModuleOutput::StopDecision {
                    block_reason: None,
                    system_message: Some(
                        "このセッションが編集した未 commit の path が残っている。background subagent の hand-back 後に commit する"
                            .to_string(),
                    ),
                };
            }

            let reason = format!(
                "このセッションが編集した未 commit の path が残っている。\n\n\
{candidates}\n\
上記の相対 path だけを意味単位に分けて diff を確認し、conventional-commit の規約に従って commit する。stage と commit の両方で明示 pathspec を使う。hook 自身は push しないため、commit 後はリポジトリの通常規約に従う。"
            );
            hook_log_event(
                "session-dirty-commit-gate",
                "Stop",
                "block",
                "dirty",
                session_id,
            );
            ModuleOutput::StopDecision {
                block_reason: Some(reason),
                system_message: None,
            }
        })();

        release_owned_lock(&owned_lock);
        Ok(res)
    }
}

fn is_git_worktree_root(repo: &Path) -> bool {
    let Ok(in_wt) = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["rev-parse", "--is-inside-work-tree"])
        .stdin(Stdio::null())
        .output()
    else {
        return false;
    };
    if !in_wt.status.success() || String::from_utf8_lossy(&in_wt.stdout).trim() != "true" {
        return false;
    }
    let Ok(top) = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["rev-parse", "--show-toplevel"])
        .stdin(Stdio::null())
        .output()
    else {
        return false;
    };
    top.status.success()
        && Path::new(String::from_utf8_lossy(&top.stdout).trim()) == repo
}

fn prune_stale_pending_markers(state_root: &Path) {
    let Ok(sessions) = fs::read_dir(state_root) else {
        return;
    };
    let now = SystemTime::now();
    // `find -mtime +2` は 3 * 86400 秒以上経過 (2 日超) を削除するが、2 日超で揃える
    let threshold = Duration::from_secs(2 * 86_400);
    for entry in sessions.flatten() {
        let pending_dir = entry.path().join("pending");
        let Ok(files) = fs::read_dir(&pending_dir) else {
            continue;
        };
        for f in files.flatten() {
            let p = f.path();
            if p.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            if let Ok(meta) = fs::metadata(&p) {
                if meta.is_file() {
                    if let Ok(mtime) = meta.modified() {
                        if now.duration_since(mtime).unwrap_or(Duration::ZERO) > threshold {
                            let _ = fs::remove_file(&p);
                        }
                    }
                }
            }
        }
    }
}

fn acquire_owned_lock(session_dir: &Path, owned_lock: &Path) -> bool {
    for _ in 0..40 {
        if fs::create_dir_all(session_dir).is_err() {
            return false;
        }
        if fs::create_dir(owned_lock).is_ok() {
            let now = utc_now_secs();
            if fs::write(owned_lock.join("created_at"), format!("{now}\n")).is_err() {
                let _ = fs::remove_dir(owned_lock);
                return false;
            }
            return true;
        }
        if let Ok(raw) = fs::read_to_string(owned_lock.join("created_at")) {
            if let Ok(created) = raw.trim().parse::<i64>() {
                let now = utc_now_secs();
                if now - created > 15 {
                    let stale = PathBuf::from(format!(
                        "{}.stale.{}",
                        owned_lock.display(),
                        std::process::id()
                    ));
                    if fs::rename(owned_lock, &stale).is_ok() {
                        let _ = fs::remove_file(stale.join("created_at"));
                        let _ = fs::remove_dir(&stale);
                    }
                }
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    false
}

fn release_owned_lock(owned_lock: &Path) {
    let _ = fs::remove_file(owned_lock.join("created_at"));
    let _ = fs::remove_dir(owned_lock);
}

fn load_owned(owned_file: &Path) -> Option<Vec<(String, JsonValue)>> {
    if !owned_file.exists() {
        return Some(Vec::new());
    }
    if !owned_file.is_file() {
        return None;
    }
    let file = File::open(owned_file).ok()?;
    for line in BufReader::new(file).lines().map_while(Result::ok) {
        let trimmed = line.trim();
        if !trimmed.starts_with('{') {
            continue;
        }
        if let Ok(JsonValue::Object(entries)) = parse_json_lenient(trimmed.as_bytes()) {
            return Some(entries);
        }
    }
    None
}

fn atomic_write_line(destination: &Path, data: &str) -> std::io::Result<()> {
    if let Some(dir) = destination.parent() {
        fs::create_dir_all(dir)?;
    }
    let tmp = PathBuf::from(format!("{}.tmp.{}", destination.display(), std::process::id()));
    let mut opts = OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(&tmp)?;
    if let Err(e) = writeln!(f, "{data}").and_then(|_| f.flush()) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    drop(f);
    if let Err(e) = fs::rename(&tmp, destination) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

fn normalize_repo_rel(repo_root: &Path, repo_root_input: &Path, raw: &str) -> Option<String> {
    let root_str = repo_root.to_string_lossy();
    let input_str = repo_root_input.to_string_lossy();
    let relative = if let Some(rest) = raw.strip_prefix(&format!("{root_str}/")) {
        rest
    } else if let Some(rest) = raw.strip_prefix(&format!("{input_str}/")) {
        rest
    } else if raw.starts_with('/') {
        return None;
    } else {
        raw
    };
    if relative.is_empty()
        || relative.contains(['\n', '\r', '\t'])
        || relative.contains("\"file_path\"")
        || relative.contains("\"attributionSkill\":\"handover\"")
        || relative.contains("\"input\":{\"skill\":\"handover\"")
        || relative.contains("\"content\":\"<command-message>handover")
    {
        return None;
    }

    let mut normalized = String::new();
    for component in relative.split('/') {
        match component {
            "" | "." => continue,
            ".." => return None,
            _ => {
                if !normalized.is_empty() {
                    normalized.push('/');
                }
                normalized.push_str(component);
                let meta = fs::symlink_metadata(repo_root.join(&normalized));
                if let Ok(m) = meta {
                    if m.file_type().is_symlink() {
                        return None;
                    }
                }
            }
        }
    }
    (!normalized.is_empty()).then_some(normalized)
}

fn git_fingerprint(repo: &Path, rel: &str) -> Option<String> {
    let path = repo.join(rel);
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() {
            return None;
        }
        if !meta.is_file() {
            return None;
        }
        let out = Command::new("git")
            .arg("-C")
            .arg(repo)
            .args(["hash-object", "--no-filters", "--"])
            .arg(&path)
            .stdin(Stdio::null())
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let blob = String::from_utf8_lossy(&out.stdout).trim().to_string();
        let mode = if meta.permissions().mode() & 0o111 != 0 {
            'x'
        } else {
            'n'
        };
        Some(format!("blob:{blob}:{mode}"))
    } else {
        Some("missing".to_string())
    }
}

fn git_is_dirty(repo: &Path, rel: &str) -> Option<bool> {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["status", "--porcelain=v1", "--untracked-files=all", "--", rel])
        .stdin(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(!String::from_utf8_lossy(&out.stdout).trim().is_empty())
}

#[allow(dead_code)]
fn _epoch_secs(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH).unwrap_or(Duration::ZERO).as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_numbered_q_item_accepts_optional_space_after_dot() {
        assert!(is_numbered_q_item("1.Q1 質問"));
        assert!(is_numbered_q_item("1. Q1 質問"));
        assert!(is_numbered_q_item("2. - **Q2**: 質問"));
        assert!(!is_numbered_q_item("1.2Q1"));
    }
}
