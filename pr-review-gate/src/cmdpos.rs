//! cmdpos.sh の awk 実装の移植。行ごとにヒアドキュメント本文とクォート区間を
//! マスクし、`;` `&` `|` で切った segment の wrapper を剥がして再判定する。

use regex::Regex;
use std::sync::OnceLock;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// 実行位置を問わない (mode=any)。
    Any,
    /// 実行位置にあるものだけ拾う (既定)。
    Execute,
    /// wrapper 剥がしをしない (mode=nopeel)。
    NoPeel,
}

fn re(cell: &'static OnceLock<Regex>, pattern: &str) -> &'static Regex {
    cell.get_or_init(|| Regex::new(pattern).expect("static regex"))
}

fn ws_only_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    re(&R, r"^[[:space:]]*$")
}
fn separator_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    re(&R, r"[;&|(){}`$][[:space:]]*$")
}
fn assignment_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    re(
        &R,
        r"^[[:space:]]*([A-Za-z_][A-Za-z0-9_]*=[^[:space:]]*[[:space:]]*)+$",
    )
}
fn heredoc_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    re(&R, r#"<<-?[ \t]*([^ \t\n;&|()<>$`]+)"#)
}
fn heredoc_prefix_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    re(&R, r#"^<<-?[ \t]*"#)
}
fn peel_passthrough_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    re(&R, r"^(eval|command|exec|env|time|nohup)[ \t]")
}
fn peel_shell_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    re(&R, r"^(sh|bash|zsh|dash|ksh)[ \t]")
}
fn shell_opt_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    re(&R, r"^-[^ \t]*")
}

fn trim(s: &str) -> &str {
    s.trim_matches(|c| c == ' ' || c == '\t')
}

struct MaskedLine {
    masked: String,
    /// `masked` の各バイト位置に対応する `raw_line` 内のバイト位置。
    byte_map: Vec<usize>,
    /// `masked` 内の閉じた `__Q__` の開始バイト位置と内側文字列。
    closed_quotes: Vec<(usize, String)>,
    /// `masked` 内の `__E__` プレースホルダの開始バイト位置とエスケープされた 1 文字。
    escaped_chars: Vec<(usize, char)>,
    /// `raw_line` 内で最初に非クォート状態が始まるバイト位置。
    unquoted_tail_start: usize,
    /// 未クォート `#` コメントを除いた `raw_line` 有効部の長さ。
    active_len: usize,
}

fn push_char_mapped(masked: &mut String, byte_map: &mut Vec<usize>, c: char, orig_byte: usize) {
    let before = masked.len();
    masked.push(c);
    byte_map.resize(before + (masked.len() - before), orig_byte);
}

fn push_str_mapped(masked: &mut String, byte_map: &mut Vec<usize>, s: &str, orig_byte: usize) {
    let before = masked.len();
    masked.push_str(s);
    byte_map.resize(before + s.len(), orig_byte);
}

fn is_word_start_sep(c: char) -> bool {
    matches!(c, ' ' | '\t' | ';' | '&' | '|' | '(' | ')' | '<' | '>')
}

fn is_masked_sep_byte(b: u8) -> bool {
    matches!(
        b,
        b' ' | b'\t' | b';' | b'&' | b'|' | b'(' | b')' | b'<' | b'>'
    )
}

fn is_safe_unquoted_word(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/' | b'=' | b':')
        })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SliceFrame {
    Paren,
    ParamBrace,
}

#[derive(Debug, Clone, Copy, Default)]
struct LineContState {
    at_word_start: bool,
    prev: Option<char>,
}

#[derive(Debug, Clone, Default)]
struct LexState {
    inq: Option<char>,
    in_bt: bool,
    frame_stack: Vec<SliceFrame>,
    line_cont: Option<LineContState>,
}

fn advance_unquoted_char(
    c: char,
    in_bt: bool,
    frame_stack: &mut Vec<SliceFrame>,
    at_word_start: &mut bool,
    prev: &mut Option<char>,
) {
    match c {
        '(' => {
            if !in_bt {
                if frame_stack.last() == Some(&SliceFrame::ParamBrace) {
                    if *prev == Some('$') {
                        frame_stack.push(SliceFrame::Paren);
                    }
                } else {
                    frame_stack.push(SliceFrame::Paren);
                }
            }
            // extglob `@(#)` 等では `(` の直後を語頭とみなさない
            *at_word_start = !matches!(*prev, Some('@' | '+' | '*' | '?' | '!'));
            *prev = Some(c);
        }
        ')' => {
            if !in_bt && frame_stack.last() == Some(&SliceFrame::Paren) {
                frame_stack.pop();
            }
            *at_word_start = true;
            *prev = Some(c);
        }
        '{' => {
            if !in_bt && *prev == Some('$') {
                frame_stack.push(SliceFrame::ParamBrace);
            }
            *at_word_start = false;
            *prev = Some(c);
        }
        '}' => {
            if !in_bt && frame_stack.last() == Some(&SliceFrame::ParamBrace) {
                frame_stack.pop();
            }
            *at_word_start = false;
            *prev = Some(c);
        }
        '$' => {
            *at_word_start = false;
            // `$$` は PID 展開のため後続の `{` / `(` を展開開始とみなさない
            if !in_bt && *prev == Some('$') {
                *prev = None;
            } else {
                *prev = Some('$');
            }
        }
        _ => {
            *at_word_start = is_word_start_sep(c);
            *prev = Some(c);
        }
    }
}

/// 1 パスの文字走査でクォート区間を `__Q__` に置換する。
/// 複数行にまたがるクォート状態・バッククォート状態・`${...}` / `(...)` スタック・行継続を引き継ぐ。
/// 未クォート・非バッククォートかつ `${...}` 外の語頭 `#` 以降はコメントとして無視する。
fn mask_line(raw_line: &str, state: &mut LexState) -> Option<MaskedLine> {
    let mut it = raw_line.char_indices();
    let mut masked = String::with_capacity(raw_line.len());
    let mut byte_map = Vec::with_capacity(raw_line.len());
    let mut closed_quotes = Vec::new();
    let mut escaped_chars = Vec::new();
    let mut quote_inner = String::new();
    let mut quote_orig_start = 0usize;
    let started_in_quote = state.inq.is_some();
    let mut first_close_after: Option<usize> = None;
    let mut active_len = raw_line.len();
    let (mut at_word_start, mut prev) = match state.line_cont.take() {
        Some(cont) => (cont.at_word_start, cont.prev),
        None => (true, None),
    };

    while let Some((idx, c)) = it.next() {
        if let Some(q) = state.inq {
            if q == '"' && c == '\\' {
                if let Some((_, next_c)) = it.next() {
                    quote_inner.push(c);
                    quote_inner.push(next_c);
                } else {
                    quote_inner.push(c);
                }
                continue;
            }
            if c == q {
                let is_multiline_close = started_in_quote && first_close_after.is_none();
                let q_masked_start = masked.len();
                push_str_mapped(&mut masked, &mut byte_map, "__Q__", quote_orig_start);
                if is_multiline_close {
                    // 複数行クォートの閉じ行断片は単一行クォート語として展開しない
                    quote_inner.clear();
                    first_close_after = Some(idx + c.len_utf8());
                } else {
                    closed_quotes.push((q_masked_start, std::mem::take(&mut quote_inner)));
                }
                state.inq = None;
                at_word_start = false;
                prev = Some(c);
            } else {
                quote_inner.push(c);
            }
            continue;
        }

        match c {
            '#' if !state.in_bt
                && at_word_start
                && state.frame_stack.last() != Some(&SliceFrame::ParamBrace) =>
            {
                active_len = idx;
                break;
            }
            '\\' => {
                if let Some((next_idx, next_c)) = it.next() {
                    if matches!(
                        next_c,
                        '"' | '\'' | ';' | '&' | '|' | '(' | ')' | '{' | '}' | '`' | '$' | '<'
                    ) {
                        let e_masked_start = masked.len();
                        push_str_mapped(&mut masked, &mut byte_map, "__E__", idx);
                        escaped_chars.push((e_masked_start, next_c));
                    } else {
                        push_char_mapped(&mut masked, &mut byte_map, c, idx);
                        push_char_mapped(&mut masked, &mut byte_map, next_c, next_idx);
                    }
                } else {
                    push_char_mapped(&mut masked, &mut byte_map, c, idx);
                    state.line_cont = Some(LineContState {
                        at_word_start,
                        prev,
                    });
                }
                at_word_start = false;
                prev = None;
            }
            '"' | '\'' => {
                state.inq = Some(c);
                quote_orig_start = idx;
                quote_inner.clear();
                at_word_start = false;
                prev = Some(c);
            }
            '`' => {
                state.in_bt = !state.in_bt;
                push_char_mapped(&mut masked, &mut byte_map, c, idx);
                at_word_start = false;
                prev = Some(c);
            }
            _ => {
                push_char_mapped(&mut masked, &mut byte_map, c, idx);
                advance_unquoted_char(
                    c,
                    state.in_bt,
                    &mut state.frame_stack,
                    &mut at_word_start,
                    &mut prev,
                );
            }
        }
    }

    if state.inq.is_some() {
        if started_in_quote && masked.is_empty() {
            return None;
        }
        push_str_mapped(&mut masked, &mut byte_map, "__Q__", quote_orig_start);
    }

    let unquoted_tail_start = if started_in_quote {
        first_close_after.unwrap_or(raw_line.len())
    } else {
        0
    };

    Some(MaskedLine {
        masked,
        byte_map,
        closed_quotes,
        escaped_chars,
        unquoted_tail_start,
        active_len,
    })
}

/// 1 パス走査で単一行内のクォート区間を `__Q__` へマスクする。
pub fn mask_pairs(s: &str) -> String {
    let mut state = LexState::default();
    mask_line(s, &mut state)
        .map(|m| m.masked)
        .unwrap_or_default()
}

fn unescape_double_quoted(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        if c == '\\' {
            if let Some(&next) = it.peek() {
                if matches!(next, '"' | '\\' | '$' | '`' | '\n') {
                    out.push(next);
                    it.next();
                    continue;
                }
            }
        }
        out.push(c);
    }
    out
}

fn extract_leading_quoted_arg(s: &str) -> Option<String> {
    let mut chars = s.char_indices();
    let (_, quote) = chars.next()?;
    if quote != '\'' && quote != '"' {
        return None;
    }
    if quote == '\'' {
        for (idx, c) in chars {
            if c == '\'' {
                let tail = &s[idx + 1..];
                if tail.is_empty() || tail.starts_with([' ', '\t']) {
                    return Some(s[1..idx].to_string());
                }
                return None;
            }
        }
        return None;
    }
    while let Some((idx, c)) = chars.next() {
        if c == '\\' {
            let _ = chars.next();
        } else if c == '"' {
            let tail = &s[idx + 1..];
            if tail.is_empty() || tail.starts_with([' ', '\t']) {
                return Some(unescape_double_quoted(&s[1..idx]));
            }
            return None;
        }
    }
    None
}

/// wrapper を剥がせるだけ剥がす。剥がせなければ入力をそのまま返す。
fn peel_wrapper(input: &str) -> String {
    let mut seg = input.to_string();
    loop {
        seg = trim(&seg).to_string();
        if let Some(m) = peel_passthrough_re().find(&seg) {
            seg = trim(&seg[m.end()..]).to_string();
            continue;
        }
        if let Some(m) = peel_shell_re().find(&seg) {
            let mut rest = trim(&seg[m.end()..]).to_string();
            while let Some(opt) = shell_opt_re().find(&rest) {
                rest = trim(&rest[opt.end()..]).to_string();
            }
            if let Some(extracted) = extract_leading_quoted_arg(&rest) {
                seg = extracted;
            } else {
                seg = rest;
            }
            continue;
        }
        let chars: Vec<char> = seg.chars().collect();
        if chars.len() >= 2 {
            let (first, last) = (chars[0], chars[chars.len() - 1]);
            if (first == '(' && last == ')')
                || (first == '{' && last == '}')
                || (first == '\'' && last == '\'')
            {
                seg = chars[1..chars.len() - 1].iter().collect();
                continue;
            }
            if first == '"' && last == '"' {
                let inner: String = chars[1..chars.len() - 1].iter().collect();
                seg = unescape_double_quoted(&inner);
                continue;
            }
        }
        return seg;
    }
}

fn is_redirect_amp(prev: Option<char>, next: Option<char>) -> bool {
    matches!(prev, Some('>' | '<')) || next == Some('>')
}

/// クォート外の `;`, `&`, `|` で文字列を分割する。
/// `2>&1` や `&>` のようなリダイレクトの `&` は区切りとして扱わない。
fn split_unquoted_separators(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut it = s.char_indices().peekable();
    let mut q: Option<char> = None;
    let mut prev: Option<char> = None;
    let mut seg_start = 0usize;

    while let Some((idx, c)) = it.next() {
        if let Some(quote) = q {
            if quote == '"' && c == '\\' {
                if let Some((_, next_c)) = it.next() {
                    prev = Some(next_c);
                } else {
                    prev = Some(c);
                }
                continue;
            } else if c == quote {
                q = None;
            }
            prev = Some(c);
            continue;
        }
        match c {
            '\\' => {
                let _ = it.next();
                prev = None;
                continue;
            }
            '"' | '\'' => q = Some(c),
            '&' => {
                let next_c = it.peek().map(|&(_, nc)| nc);
                if !is_redirect_amp(prev, next_c) {
                    out.push(&s[seg_start..idx]);
                    seg_start = idx + c.len_utf8();
                }
            }
            ';' | '|' => {
                out.push(&s[seg_start..idx]);
                seg_start = idx + c.len_utf8();
            }
            _ => {}
        }
        prev = Some(c);
    }
    out.push(&s[seg_start..]);
    out
}

/// 実行位置照合用に、`mask_line` 結果のコマンド語・サブコマンド語内の
/// バックスラッシュエスケープ (`g\h`) と単語結合クォート (`g""h`, `""gh`, `"gh"`) を展開する。
fn normalize_masked_for_exec(ml: &MaskedLine) -> (String, Vec<usize>) {
    let bytes = ml.masked.as_bytes();
    let len = ml.masked.len();
    let mut norm = String::with_capacity(len);
    let mut norm_map = Vec::with_capacity(len);
    let mut pending_word_start: Option<usize> = None;
    let mut i = 0usize;

    while i < len {
        if ml.masked[i..].starts_with("__Q__") {
            if let Some((_, inner)) = ml.closed_quotes.iter().find(|(pos, _)| *pos == i) {
                if inner.is_empty() {
                    let prev_adj = i > 0 && !is_masked_sep_byte(bytes[i - 1]);
                    let next_adj = i + 5 < len && !is_masked_sep_byte(bytes[i + 5]);
                    if prev_adj || next_adj {
                        if !prev_adj && pending_word_start.is_none() {
                            pending_word_start = Some(ml.byte_map[i]);
                        }
                        i += 5;
                        continue;
                    }
                } else if is_safe_unquoted_word(inner) {
                    let orig = pending_word_start.take().unwrap_or(ml.byte_map[i]);
                    push_str_mapped(&mut norm, &mut norm_map, inner, orig);
                    i += 5;
                    continue;
                }
            }
            pending_word_start = None;
            norm.push_str("__Q__");
            norm_map.extend_from_slice(&ml.byte_map[i..i + 5]);
            i += 5;
            continue;
        }
        if ml.masked[i..].starts_with("__E__") && ml.escaped_chars.iter().any(|(pos, _)| *pos == i)
        {
            pending_word_start = None;
            norm.push_str("__E__");
            norm_map.extend_from_slice(&ml.byte_map[i..i + 5]);
            i += 5;
            continue;
        }
        if bytes[i] == b'\\' {
            if let Some(next_c) = ml.masked[i + 1..].chars().next() {
                if next_c == '\\' || is_word_start_sep(next_c) || next_c == '#' {
                    let orig = pending_word_start.take().unwrap_or(ml.byte_map[i]);
                    push_str_mapped(&mut norm, &mut norm_map, "__E__", orig);
                    i += 1 + next_c.len_utf8();
                    continue;
                }
                if next_c.is_ascii_alphanumeric()
                    || matches!(next_c, '_' | '-' | '.' | '/' | '=' | ':')
                {
                    let orig = pending_word_start.take().unwrap_or(ml.byte_map[i]);
                    push_char_mapped(&mut norm, &mut norm_map, next_c, orig);
                    i += 1 + next_c.len_utf8();
                    continue;
                }
            }
        }
        let c = ml.masked[i..].chars().next().unwrap();
        if is_word_start_sep(c) {
            pending_word_start = None;
            push_char_mapped(&mut norm, &mut norm_map, c, ml.byte_map[i]);
        } else {
            let orig = pending_word_start.take().unwrap_or(ml.byte_map[i]);
            push_char_mapped(&mut norm, &mut norm_map, c, orig);
        }
        i += c.len_utf8();
    }

    (norm, norm_map)
}

fn scan_quote_and_backtick(s: &str, state: &mut LexState) {
    let mut it = s.chars();
    let (mut at_word_start, mut prev) = match state.line_cont.take() {
        Some(cont) => (cont.at_word_start, cont.prev),
        None => (true, None),
    };
    while let Some(c) = it.next() {
        match state.inq {
            Some('\'') => {
                if c == '\'' {
                    state.inq = None;
                    at_word_start = false;
                    prev = Some(c);
                }
            }
            Some('"') => {
                if c == '\\' {
                    let _ = it.next();
                } else if c == '"' {
                    state.inq = None;
                    at_word_start = false;
                    prev = Some(c);
                }
            }
            Some(_) => {}
            None => match c {
                '#' if !state.in_bt
                    && at_word_start
                    && state.frame_stack.last() != Some(&SliceFrame::ParamBrace) =>
                {
                    break;
                }
                '\\' => {
                    if it.next().is_none() {
                        state.line_cont = Some(LineContState {
                            at_word_start,
                            prev,
                        });
                    }
                    at_word_start = false;
                    prev = None;
                }
                '\'' | '"' => {
                    state.inq = Some(c);
                    at_word_start = false;
                    prev = Some(c);
                }
                '`' => {
                    state.in_bt = !state.in_bt;
                    at_word_start = false;
                    prev = Some(c);
                }
                _ => {
                    advance_unquoted_char(
                        c,
                        state.in_bt,
                        &mut state.frame_stack,
                        &mut at_word_start,
                        &mut prev,
                    );
                }
            },
        }
    }
}

fn is_inside_backtick_at(s: &str, pos: usize) -> bool {
    let mut indoc = false;
    let mut delim = String::new();
    let mut state = LexState::default();

    for (line_start, raw_line) in iter_lines_with_offsets(&s[..pos]) {
        let is_complete_line = line_start + raw_line.len() < pos;
        if indoc {
            if is_complete_line && trim(raw_line) == delim {
                indoc = false;
            }
            continue;
        }
        if is_complete_line {
            if let Some(ml) = mask_line(raw_line, &mut state) {
                if let Some(d) = detect_heredoc(&ml) {
                    delim = d;
                    indoc = true;
                }
            }
        } else {
            scan_quote_and_backtick(raw_line, &mut state);
        }
    }
    state.in_bt
}

/// `start` 位置からクォート外の `;`, `&`, `|` , `\n` および外側の `)`, `` ` `` まで単純コマンドを切り出す。
/// `2>&1` や `&>` のようなリダイレクトの `&`、および内側の `$(...)` / `` `...` `` / `${...}` は区切りとして扱わない。
pub fn slice_simple_command(s: &str, start: usize) -> &str {
    let started_in_backtick = is_inside_backtick_at(s, start);
    slice_simple_command_with_backtick(s, start, started_in_backtick)
}

fn slice_simple_command_with_backtick(s: &str, start: usize, started_in_backtick: bool) -> &str {
    let tail = &s[start..];
    let mut it = tail.char_indices().peekable();
    let mut q: Option<char> = None;
    let mut prev: Option<char> = None;
    let mut stack: Vec<SliceFrame> = Vec::new();
    let mut in_inline_backtick = false;

    while let Some((idx, c)) = it.next() {
        if let Some(quote) = q {
            if quote == '"' && c == '\\' {
                if let Some((_, next_c)) = it.next() {
                    prev = Some(next_c);
                } else {
                    prev = Some(c);
                }
                continue;
            } else if c == quote {
                q = None;
            }
            prev = Some(c);
            continue;
        }
        match c {
            '\\' => {
                let _ = it.next();
                prev = None;
                continue;
            }
            '"' | '\'' => q = Some(c),
            '`' => {
                if started_in_backtick && stack.is_empty() {
                    return &tail[..idx];
                }
                in_inline_backtick = !in_inline_backtick;
            }
            '(' if !in_inline_backtick => {
                if stack.last() == Some(&SliceFrame::ParamBrace) {
                    if prev == Some('$') {
                        stack.push(SliceFrame::Paren);
                    }
                } else {
                    stack.push(SliceFrame::Paren);
                }
            }
            ')' if !in_inline_backtick => {
                if stack.last() == Some(&SliceFrame::ParamBrace) {
                    // `${...}` 内のリテラル `)` はパラメータ展開の一部。
                } else if stack.pop() != Some(SliceFrame::Paren) {
                    return &tail[..idx];
                }
            }
            '{' if !in_inline_backtick && prev == Some('$') => {
                stack.push(SliceFrame::ParamBrace);
            }
            '}' if !in_inline_backtick => {
                if stack.last() == Some(&SliceFrame::ParamBrace) {
                    stack.pop();
                }
            }
            '&' if stack.is_empty() && !in_inline_backtick => {
                let next_c = it.peek().map(|&(_, nc)| nc);
                if !is_redirect_amp(prev, next_c) {
                    return &tail[..idx];
                }
            }
            ';' | '|' | '\n' if stack.is_empty() && !in_inline_backtick => {
                return &tail[..idx];
            }
            '$' if prev == Some('$') && !in_inline_backtick => {
                prev = None;
                continue;
            }
            _ => {}
        }
        prev = Some(c);
    }
    tail
}

fn at_exec_position(pre: &str, mode: Mode) -> bool {
    if mode == Mode::Any {
        return true;
    }
    ws_only_re().is_match(pre) || separator_re().is_match(pre) || assignment_re().is_match(pre)
}

/// マッチした部分から実行位置か判定し、該当するコマンド開始位置 (`masked` 内バイトオフセット) を返す。
fn exec_match_in_masked(masked: &str, m: regex::Match<'_>, mode: Mode) -> Option<usize> {
    let first_ch = m.as_str().chars().next()?;
    let (check_end, cmd_masked_start) =
        if !first_ch.is_alphanumeric() && first_ch != '_' && first_ch != '-' {
            let after = m.start() + first_ch.len_utf8();
            let check = if matches!(
                first_ch,
                ';' | '&' | '|' | '(' | ')' | '{' | '}' | '`' | '$'
            ) {
                after
            } else {
                m.start()
            };
            (check, after)
        } else {
            (m.start(), m.start())
        };
    if at_exec_position(&masked[..check_end], mode) {
        Some(cmd_masked_start)
    } else {
        None
    }
}

fn detect_heredoc(ml: &MaskedLine) -> Option<String> {
    let bytes = ml.masked.as_bytes();
    for m in heredoc_re().find_iter(&ml.masked) {
        if m.start() > 0 && bytes[m.start() - 1] == b'<' {
            continue;
        }
        let prefix_len = heredoc_prefix_re()
            .find(&ml.masked[m.start()..m.end()])
            .map(|p| p.end())
            .unwrap_or(0);
        let delim_start = m.start() + prefix_len;
        let delim_end = m.end();
        let mut resolved = String::new();
        let mut i = delim_start;
        let mut valid = true;
        while i < delim_end {
            if ml.masked[i..].starts_with("__Q__") {
                if let Some((_, inner)) = ml.closed_quotes.iter().find(|(pos, _)| *pos == i) {
                    resolved.push_str(inner);
                    i += 5;
                } else {
                    valid = false;
                    break;
                }
            } else if ml.masked[i..].starts_with("__E__") {
                if let Some(&(_, ch)) = ml.escaped_chars.iter().find(|(pos, _)| *pos == i) {
                    resolved.push(ch);
                    i += 5;
                } else {
                    resolved.push('_');
                    i += 1;
                }
            } else if ml.masked.as_bytes()[i] == b'\\' {
                i += 1;
                if i < delim_end {
                    let ch = ml.masked[i..].chars().next().unwrap();
                    resolved.push(ch);
                    i += ch.len_utf8();
                } else {
                    resolved.push('\\');
                }
            } else {
                let ch = ml.masked[i..].chars().next().unwrap();
                resolved.push(ch);
                i += ch.len_utf8();
            }
        }
        if valid {
            return Some(resolved);
        }
    }
    None
}

#[derive(Debug, Clone)]
struct MatchHit {
    line: usize,
    cmd_offset: Option<usize>,
}

enum WalkCtrl {
    Continue,
    Stop,
}

enum WalkEvent<'a> {
    Direct {
        line_nr: usize,
        abs_start: usize,
        started_in_backtick: bool,
    },
    Wrapper {
        line_nr: usize,
        wrapper_abs_start: usize,
        peeled: &'a str,
    },
}

struct PendingQuote {
    start_line: usize,
    abs_start: usize,
    buf: String,
}

fn walk_command(
    command: &str,
    pattern: &Regex,
    mode: Mode,
    mut on_event: impl FnMut(WalkEvent<'_>) -> WalkCtrl,
) {
    let mut indoc = false;
    let mut delim = String::new();
    let mut lex_state = LexState::default();
    let mut pending_quote: Option<PendingQuote> = None;

    for (idx, (line_start, raw_line)) in iter_lines_with_offsets(command).into_iter().enumerate() {
        let line_nr = idx + 1;
        if indoc {
            if trim(raw_line) == delim {
                indoc = false;
            }
            continue;
        }
        let started_in_quote = lex_state.inq.is_some();
        let line_start_state = lex_state.clone();
        let Some(ml) = mask_line(raw_line, &mut lex_state) else {
            if let Some(pq) = pending_quote.as_mut() {
                pq.buf.push('\n');
                pq.buf.push_str(raw_line);
            }
            continue;
        };

        let (exec_masked, exec_byte_map) = normalize_masked_for_exec(&ml);
        for m in pattern.find_iter(&exec_masked) {
            if let Some(masked_cmd_start) = exec_match_in_masked(&exec_masked, m, mode) {
                if let Some(&orig_start) = exec_byte_map.get(masked_cmd_start) {
                    let abs_start = line_start + orig_start;
                    let mut match_state = line_start_state.clone();
                    scan_quote_and_backtick(&raw_line[..orig_start], &mut match_state);
                    if matches!(
                        on_event(WalkEvent::Direct {
                            line_nr,
                            abs_start,
                            started_in_backtick: match_state.in_bt,
                        }),
                        WalkCtrl::Stop
                    ) {
                        return;
                    }
                }
            }
        }

        if mode != Mode::NoPeel {
            let active_line = &raw_line[..ml.active_len];
            let tail_start = ml.unquoted_tail_start.min(ml.active_len);
            let tail = &active_line[tail_start..];
            let segs = split_unquoted_separators(tail);
            let ends_in_quote = lex_state.inq.is_some();
            let complete_count = if ends_in_quote {
                segs.len().saturating_sub(1)
            } else {
                segs.len()
            };

            let mut seg_start_idx = 0usize;
            if started_in_quote {
                if let Some(mut pq) = pending_quote.take() {
                    pq.buf.push('\n');
                    pq.buf.push_str(&raw_line[..ml.unquoted_tail_start]);
                    if let Some(first_tail_seg) = segs.first() {
                        pq.buf.push_str(first_tail_seg);
                    }
                    seg_start_idx = 1;
                    if segs.len() == 1 && ends_in_quote {
                        pending_quote = Some(pq);
                    } else {
                        let trimmed = trim(&pq.buf);
                        if !trimmed.is_empty() {
                            let peeled = peel_wrapper(trimmed);
                            if peeled != trimmed {
                                let trim_lead =
                                    trimmed.as_ptr() as usize - pq.buf.as_ptr() as usize;
                                if matches!(
                                    on_event(WalkEvent::Wrapper {
                                        line_nr: pq.start_line,
                                        wrapper_abs_start: pq.abs_start + trim_lead,
                                        peeled: &peeled,
                                    }),
                                    WalkCtrl::Stop
                                ) {
                                    return;
                                }
                            }
                        }
                    }
                }
            }

            if seg_start_idx < complete_count {
                for wseg in &segs[seg_start_idx..complete_count] {
                    let trimmed = trim(wseg);
                    if trimmed.is_empty() {
                        continue;
                    }
                    let peeled = peel_wrapper(trimmed);
                    if peeled != trimmed {
                        let trimmed_offset = trimmed.as_ptr() as usize - raw_line.as_ptr() as usize;
                        if matches!(
                            on_event(WalkEvent::Wrapper {
                                line_nr,
                                wrapper_abs_start: line_start + trimmed_offset,
                                peeled: &peeled,
                            }),
                            WalkCtrl::Stop
                        ) {
                            return;
                        }
                    }
                }
            }

            if ends_in_quote && pending_quote.is_none() {
                if let Some(last_seg) = segs.last() {
                    let trimmed = last_seg.trim_start_matches([' ', '\t']);
                    let trimmed_offset = trimmed.as_ptr() as usize - raw_line.as_ptr() as usize;
                    pending_quote = Some(PendingQuote {
                        start_line: line_nr,
                        abs_start: line_start + trimmed_offset,
                        buf: trimmed.to_string(),
                    });
                }
            }
        }

        if let Some(d) = detect_heredoc(&ml) {
            delim = d;
            indoc = true;
        }
    }
}

/// 実行位置で最初に一致した行番号 (1 始まり)。
pub fn cmdpos_line(command: &str, pattern: &str, mode: Mode) -> Option<usize> {
    scan_matches(command, pattern, mode, false)
        .into_iter()
        .next()
        .map(|h| h.line)
}

/// 一致した行番号を全部 (同じ行は 1 回だけ)。
pub fn cmdpos_lines(command: &str, pattern: &str, mode: Mode) -> Vec<usize> {
    let mut v: Vec<usize> = scan_matches(command, pattern, mode, true)
        .into_iter()
        .map(|h| h.line)
        .collect();
    v.dedup();
    v
}

/// 実行位置で最初に一致したコマンド先頭 (`gh` 等) の `command` 内バイトオフセットを返す。
pub fn cmdpos_match_offset(command: &str, pattern: &str, mode: Mode) -> Option<usize> {
    scan_matches(command, pattern, mode, false)
        .into_iter()
        .find_map(|h| h.cmd_offset)
}

/// 実行位置で最初に一致した単純コマンドと、その前置文字列 `(seg, prefix)` を返す (wrapper 展開を含む)。
pub fn extract_first_segment_and_prefix(command: &str, pattern: &str) -> Option<(String, String)> {
    let re = Regex::new(pattern).ok()?;
    extract_first_seg_prefix_inner(command, &re, 0)
}

fn extract_first_seg_prefix_inner(
    command: &str,
    pattern: &Regex,
    depth: usize,
) -> Option<(String, String)> {
    if depth > 8 {
        return None;
    }
    let mut found = None;
    walk_command(command, pattern, Mode::Execute, |ev| match ev {
        WalkEvent::Direct {
            abs_start,
            started_in_backtick,
            ..
        } => {
            let seg = slice_simple_command_with_backtick(command, abs_start, started_in_backtick)
                .to_string();
            let prefix = command[..abs_start].to_string();
            found = Some((seg, prefix));
            WalkCtrl::Stop
        }
        WalkEvent::Wrapper {
            wrapper_abs_start,
            peeled,
            ..
        } => {
            if let Some((seg, inner_prefix)) =
                extract_first_seg_prefix_inner(peeled, pattern, depth + 1)
            {
                let outer_prefix = &command[..wrapper_abs_start];
                found = Some((seg, format!("{outer_prefix}{inner_prefix}")));
                return WalkCtrl::Stop;
            }
            WalkCtrl::Continue
        }
    });
    found
}

/// 実行位置にある一致コマンドの単純コマンド文字列をすべて取り出す (wrapper 展開を含む)。
pub fn extract_exec_segments(command: &str, pattern: &str) -> Vec<String> {
    let Ok(re) = Regex::new(pattern) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    extract_exec_segments_inner(command, &re, 0, &mut out);
    out
}

fn extract_exec_segments_inner(
    command: &str,
    pattern: &Regex,
    depth: usize,
    out: &mut Vec<String>,
) {
    if depth > 8 {
        return;
    }
    walk_command(command, pattern, Mode::Execute, |ev| match ev {
        WalkEvent::Direct {
            abs_start,
            started_in_backtick,
            ..
        } => {
            out.push(
                slice_simple_command_with_backtick(command, abs_start, started_in_backtick)
                    .trim_end_matches([' ', '\t'])
                    .to_string(),
            );
            WalkCtrl::Continue
        }
        WalkEvent::Wrapper { peeled, .. } => {
            extract_exec_segments_inner(peeled, pattern, depth + 1, out);
            WalkCtrl::Continue
        }
    });
}

fn iter_lines_with_offsets(command: &str) -> Vec<(usize, &str)> {
    let mut out = Vec::new();
    let mut start = 0usize;
    for (idx, b) in command.bytes().enumerate() {
        if b == b'\n' {
            out.push((start, &command[start..idx]));
            start = idx + 1;
        }
    }
    if start < command.len() || command.is_empty() {
        out.push((start, &command[start..]));
    }
    out
}

fn scan_matches(command: &str, pattern: &str, mode: Mode, all: bool) -> Vec<MatchHit> {
    let Ok(pattern) = Regex::new(pattern) else {
        return Vec::new();
    };
    scan_matches_inner(command, &pattern, mode, 0, all)
}

fn scan_matches_inner(
    command: &str,
    pattern: &Regex,
    mode: Mode,
    depth: usize,
    all: bool,
) -> Vec<MatchHit> {
    if depth > 8 {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut last_emitted_line: Option<usize> = None;
    walk_command(command, pattern, mode, |ev| match ev {
        WalkEvent::Direct {
            line_nr, abs_start, ..
        } => {
            out.push(MatchHit {
                line: line_nr,
                cmd_offset: Some(abs_start),
            });
            last_emitted_line = Some(line_nr);
            if all {
                WalkCtrl::Continue
            } else {
                WalkCtrl::Stop
            }
        }
        WalkEvent::Wrapper {
            line_nr, peeled, ..
        } => {
            if last_emitted_line == Some(line_nr) && all {
                return WalkCtrl::Continue;
            }
            let hits = scan_matches_inner(peeled, pattern, mode, depth + 1, all);
            if !hits.is_empty() {
                if last_emitted_line != Some(line_nr) {
                    out.push(MatchHit {
                        line: line_nr,
                        cmd_offset: None,
                    });
                    last_emitted_line = Some(line_nr);
                }
                if !all {
                    return WalkCtrl::Stop;
                }
            }
            WalkCtrl::Continue
        }
    });
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const CREATE: &str = r"gh[[:space:]]+pr[[:space:]]+create([[:space:]]|$)";
    const MERGE: &str = r"gh[[:space:]]+pr[[:space:]]+merge([[:space:]]|$)";

    #[test]
    fn direct_command() {
        assert_eq!(
            cmdpos_line("gh pr create --draft", CREATE, Mode::Execute),
            Some(1)
        );
    }

    #[test]
    fn heredoc_body_is_ignored() {
        let cmd = "cat <<'EOF' > /tmp/x\ngh pr create --draft\nEOF\n";
        assert_eq!(cmdpos_line(cmd, CREATE, Mode::Execute), None);
        assert_eq!(cmdpos_line(cmd, "cat", Mode::Execute), Some(1));
    }

    #[test]
    fn quoted_command_is_ignored() {
        assert_eq!(
            cmdpos_line("echo \"gh pr create --draft\"", CREATE, Mode::Execute),
            None
        );
        assert_eq!(
            cmdpos_line("echo 'gh pr create --draft'", CREATE, Mode::Execute),
            None
        );
    }

    #[test]
    fn multiline_quote_is_carried_over() {
        let cmd = "echo \"start\ngh pr create --draft\nend\"\n";
        assert_eq!(cmdpos_line(cmd, CREATE, Mode::Execute), None);
    }

    #[test]
    fn multiline_quote_closes_then_matches() {
        let cmd = "echo \"start\nend\" && gh pr create --draft\n";
        assert_eq!(cmdpos_line(cmd, CREATE, Mode::Execute), Some(2));
    }

    #[test]
    fn bash_dash_c_is_peeled() {
        assert_eq!(
            cmdpos_line("bash -c 'gh pr create --draft'", CREATE, Mode::Execute),
            Some(1)
        );
    }

    #[test]
    fn nested_shell_wrappers_are_peeled() {
        let cmd = r#"bash -lc "sh -c 'gh pr create --draft'""#;
        assert_eq!(cmdpos_line(cmd, CREATE, Mode::Execute), Some(1));
    }

    #[test]
    fn eval_and_command_are_peeled() {
        assert_eq!(
            cmdpos_line("eval gh pr create --draft", CREATE, Mode::Execute),
            Some(1)
        );
        assert_eq!(
            cmdpos_line("command gh pr create --draft", CREATE, Mode::Execute),
            Some(1)
        );
    }

    #[test]
    fn escaped_quotes_in_wrapper() {
        let cmd = "bash -c \"gh pr create --title \\\"x\\\"\"";
        assert_eq!(cmdpos_line(cmd, CREATE, Mode::Execute), Some(1));
    }

    #[test]
    fn wrapper_after_separator() {
        let cmd = "git status && bash -c 'gh pr merge 1 -R o/r'";
        assert_eq!(cmdpos_line(cmd, MERGE, Mode::Execute), Some(1));
    }

    #[test]
    fn any_mode_ignores_position() {
        let cmd = "timeout 30 gh pr merge 1 -R o/r";
        assert_eq!(cmdpos_line(cmd, MERGE, Mode::Any), Some(1));
        assert_eq!(cmdpos_line(cmd, MERGE, Mode::Execute), None);
    }

    #[test]
    fn env_assignment_prefix_is_exec_position() {
        assert_eq!(
            cmdpos_line("FOO=1 BAR=2 gh pr create", CREATE, Mode::Execute),
            Some(1)
        );
    }

    #[test]
    fn non_exec_position_is_ignored() {
        assert_eq!(
            cmdpos_line("echo gh pr create --draft", CREATE, Mode::Execute),
            None
        );
    }

    #[test]
    fn nopeel_does_not_unwrap() {
        assert_eq!(
            cmdpos_line("bash -c 'gh pr create --draft'", CREATE, Mode::NoPeel),
            None
        );
    }

    #[test]
    fn all_lines_are_reported_once() {
        let cmd = "gh pr create\necho hi\ngh pr create --draft\n";
        assert_eq!(cmdpos_lines(cmd, CREATE, Mode::Execute), vec![1, 3]);
    }

    #[test]
    fn semicolon_separates_segments() {
        assert_eq!(
            cmdpos_line("echo x; gh pr create --draft", CREATE, Mode::Execute),
            Some(1)
        );
    }

    #[test]
    fn at1_quoted_heredoc_does_not_suppress_next_line() {
        let cmd = "echo \"<<EOF\"\ngh pr merge 1 -R o/r --squash\n";
        assert_eq!(cmdpos_line(cmd, MERGE, Mode::Execute), Some(2));
        assert_eq!(cmdpos_line(cmd, MERGE, Mode::Any), Some(2));
    }

    #[test]
    fn at1_quoted_heredoc_delim_closes_and_resumes_scanning() {
        let cmd = "cat <<'EOF'\ngh pr create --draft\nEOF\ngh pr create --title x\n";
        assert_eq!(cmdpos_line(cmd, CREATE, Mode::Execute), Some(4));
    }

    #[test]
    fn at2_single_quoted_double_quotes_do_not_swallow_command() {
        let cmd = "echo 'a \"' && gh pr create --title \"no draft\" && echo '\" b'";
        assert_eq!(cmdpos_line(cmd, CREATE, Mode::Execute), Some(1));
        assert_eq!(
            extract_exec_segments(cmd, CREATE),
            vec!["gh pr create --title \"no draft\""]
        );
    }

    #[test]
    fn at3_find_iter_detects_second_exec_match_on_same_line() {
        let cmd = "echo gh pr create && gh pr create --title \"no draft\"";
        assert_eq!(cmdpos_line(cmd, CREATE, Mode::Execute), Some(1));
        assert_eq!(
            extract_exec_segments(cmd, CREATE),
            vec!["gh pr create --title \"no draft\""]
        );

        let no_space_semi = "echo gh pr create;gh pr create --title \"no draft\"";
        assert_eq!(cmdpos_line(no_space_semi, CREATE, Mode::Execute), Some(1));
        assert_eq!(
            extract_exec_segments(no_space_semi, CREATE),
            vec!["gh pr create --title \"no draft\""]
        );
    }

    #[test]
    fn quoted_semicolon_inside_echo_is_not_peeled_as_wrapper() {
        let cmd = "echo \"a; eval gh pr create; b\"";
        assert_eq!(cmdpos_line(cmd, CREATE, Mode::Execute), None);
    }

    #[test]
    fn wrapper_with_inner_compound_command_extracts_exec_segment() {
        let cmd = "bash -c 'echo x && gh pr create --title \"no draft\"'";
        assert_eq!(cmdpos_line(cmd, CREATE, Mode::Execute), Some(1));
        assert_eq!(
            extract_exec_segments(cmd, CREATE),
            vec!["gh pr create --title \"no draft\""]
        );
    }

    #[test]
    fn match_offset_skips_quoted_gh() {
        let cmd = "echo \"gh pr create\" && gh pr create --body-file /tmp/b.md";
        let offset = cmdpos_match_offset(cmd, CREATE, Mode::Execute).unwrap();
        assert_eq!(&cmd[offset..], "gh pr create --body-file /tmp/b.md");
        assert_eq!(&cmd[..offset], "echo \"gh pr create\" && ");
    }

    #[test]
    fn escaped_semicolon_is_not_treated_as_separator() {
        assert_eq!(
            cmdpos_line(r"echo \;gh pr create --title x", CREATE, Mode::Execute),
            None
        );
        assert_eq!(
            cmdpos_line(r"echo \; gh pr create --title x", CREATE, Mode::Execute),
            None
        );
    }

    #[test]
    fn descriptor_redirection_keeps_following_flags() {
        let cmd = "gh pr create --title x 2>&1 --draft";
        assert_eq!(
            extract_exec_segments(cmd, CREATE),
            vec!["gh pr create --title x 2>&1 --draft"]
        );
    }

    #[test]
    fn regression_round1_wrapper_redirect_and_slice_and_quotes_and_heredoc() {
        // Logic MUST-1: split_unquoted_separators keeps 2>&1 / &> inside wrapper
        assert_eq!(
            extract_exec_segments("command gh pr create --draft 2>&1 --reviewer alice", CREATE),
            vec!["gh pr create --draft 2>&1 --reviewer alice"]
        );
        assert_eq!(
            extract_exec_segments(
                "env gh pr create --draft &>/dev/null --reviewer alice",
                CREATE
            ),
            vec!["gh pr create --draft &>/dev/null --reviewer alice"]
        );

        // Logic MUST-2: wrapper on line where multiline quote closes
        let mq_wrapper = "echo \"hello\nworld\" && bash -c 'gh pr create --title \"no draft\"'";
        assert_eq!(cmdpos_line(mq_wrapper, CREATE, Mode::Execute), Some(2));
        assert_eq!(
            extract_exec_segments(mq_wrapper, CREATE),
            vec!["gh pr create --title \"no draft\""]
        );

        // Security MUST-2: multiline bash -c '...'
        let ml_bash_c = "bash -c '\ngh pr create --title x\n'";
        assert_eq!(cmdpos_line(ml_bash_c, CREATE, Mode::Execute), Some(1));
        assert_eq!(
            extract_exec_segments(ml_bash_c, CREATE),
            vec!["gh pr create --title x"]
        );

        // Logic MUST-4: partially quoted heredoc delimiter
        let pq_heredoc1 = "cat <<\"\"EOF\nhello\nEOF\ngh pr create --title x";
        assert_eq!(cmdpos_line(pq_heredoc1, CREATE, Mode::Execute), Some(4));
        let pq_heredoc2 = "cat <<'E'OF\nhello\nEOF\ngh pr create --title x";
        assert_eq!(cmdpos_line(pq_heredoc2, CREATE, Mode::Execute), Some(4));
        let pq_heredoc3 = "cat <<E'O'F\nhello\nEOF\ngh pr create --title x";
        assert_eq!(cmdpos_line(pq_heredoc3, CREATE, Mode::Execute), Some(4));
        // Also non-quoted delimiter with hyphen, here-string, escaped <<
        let hyphen_heredoc = "cat <<EOF-1\nhello\nEOF-1\ngh pr create --title x";
        assert_eq!(cmdpos_line(hyphen_heredoc, CREATE, Mode::Execute), Some(4));
        let herestring = "cat <<<EOF\ngh pr create --title x";
        assert_eq!(cmdpos_line(herestring, CREATE, Mode::Execute), Some(2));
        let escaped_lt = "echo \\<<EOF\ngh pr create --title x";
        assert_eq!(cmdpos_line(escaped_lt, CREATE, Mode::Execute), Some(2));

        // Security MUST-1: slice_simple_command stops at ), `, } outside quotes (respecting nesting)
        assert_eq!(
            extract_exec_segments("echo $(gh pr create --title x) --draft", CREATE),
            vec!["gh pr create --title x"]
        );
        assert_eq!(
            extract_exec_segments("echo `gh pr create --title x` --draft", CREATE),
            vec!["gh pr create --title x"]
        );
        assert_eq!(
            extract_exec_segments("cat <(gh pr create --title x) --draft", CREATE),
            vec!["gh pr create --title x"]
        );
        assert_eq!(
            extract_exec_segments("gh pr create --title $(date) --draft", CREATE),
            vec!["gh pr create --title $(date) --draft"]
        );
        assert_eq!(
            extract_exec_segments("gh pr create --title `date` --draft", CREATE),
            vec!["gh pr create --title `date` --draft"]
        );
    }

    #[test]
    fn regression_round2_must1_brace_not_separator() {
        assert_eq!(
            extract_exec_segments("gh pr create --title a{b && echo --draft", CREATE),
            vec!["gh pr create --title a{b"]
        );
        assert_eq!(
            extract_exec_segments("gh pr create --title a{b\necho --draft", CREATE),
            vec!["gh pr create --title a{b"]
        );
        assert_eq!(
            extract_exec_segments("gh pr create --draft --title a}b --reviewer alice", CREATE),
            vec!["gh pr create --draft --title a}b --reviewer alice"]
        );
        assert_eq!(
            extract_exec_segments("gh pr create --title a}b --draft", CREATE),
            vec!["gh pr create --title a}b --draft"]
        );
        // `${...}` still protects inner `)` / `;` inside `$(...)`
        assert_eq!(
            extract_exec_segments("echo $(gh pr create --title ${FOO:-a)b} --draft)", CREATE),
            vec!["gh pr create --title ${FOO:-a)b} --draft"]
        );
    }

    #[test]
    fn regression_round2_must2_literal_e_marker_in_heredoc() {
        assert_eq!(
            cmdpos_line(
                "cat <<__E__\nhello\n__E__\ngh pr create --title x",
                CREATE,
                Mode::Execute
            ),
            Some(4)
        );
        assert_eq!(
            cmdpos_line(
                "cat <<FOO__E__BAR\nhello\nFOO__E__BAR\ngh pr merge 1 -R owner/repo --squash",
                MERGE,
                Mode::Any
            ),
            Some(4)
        );
        // Literal __E__ followed by escaped $ in delimiter
        assert_eq!(
            cmdpos_line(
                "cat <<__E\\$\nhello\n__E$\ngh pr create --title x",
                CREATE,
                Mode::Execute
            ),
            Some(4)
        );
    }

    #[test]
    fn regression_round2_must3_multiline_quote_and_backtick_state() {
        assert_eq!(
            extract_exec_segments(
                "echo 'hello\nworld' && echo '`' && gh pr create --draft --title `date` --reviewer alice",
                CREATE
            ),
            vec!["gh pr create --draft --title `date` --reviewer alice"]
        );
        assert_eq!(
            extract_exec_segments(
                "echo 'hello\nworld' && echo '`' && gh pr create --title `date` --draft",
                CREATE
            ),
            vec!["gh pr create --title `date` --draft"]
        );
        assert_eq!(
            extract_exec_segments(
                "echo 'hello\nworld' && echo `gh pr create --title x` --draft",
                CREATE
            ),
            vec!["gh pr create --title x"]
        );
        assert_eq!(
            extract_exec_segments("echo `\ngh pr create --title x` --draft", CREATE),
            vec!["gh pr create --title x"]
        );
        assert_eq!(
            extract_exec_segments(
                "cat <<'EOF'\n`unclosed\nEOF\ngh pr create --title `date` --draft",
                CREATE
            ),
            vec!["gh pr create --title `date` --draft"]
        );
    }

    #[test]
    fn regression_round2_must4_pending_quote_preserves_tail_flags() {
        assert_eq!(
            extract_exec_segments(
                "command gh pr create --draft --title \"a\nb\" --reviewer alice",
                CREATE
            ),
            vec!["gh pr create --draft --title \"a\nb\" --reviewer alice"]
        );
        assert_eq!(
            extract_exec_segments(
                "command gh pr create --draft --title \"a\nb\" --draft=false",
                CREATE
            ),
            vec!["gh pr create --draft --title \"a\nb\" --draft=false"]
        );
        assert_eq!(
            extract_exec_segments("command gh pr create --title \"a\nb\" --draft", CREATE),
            vec!["gh pr create --title \"a\nb\" --draft"]
        );
        // Two multiline quotes in the same wrapped command
        assert_eq!(
            extract_exec_segments(
                "command gh pr create --draft --title \"a\nb\" --body \"c\nd\" --reviewer alice",
                CREATE
            ),
            vec!["gh pr create --draft --title \"a\nb\" --body \"c\nd\" --reviewer alice"]
        );
    }

    #[test]
    fn regression_round3_must1_comment_backtick_and_word_start() {
        assert_eq!(
            extract_exec_segments(
                "# note: `foo\ngh pr create --draft --title `date` --reviewer alice",
                CREATE
            ),
            vec!["gh pr create --draft --title `date` --reviewer alice"]
        );
        assert_eq!(
            extract_exec_segments("# `\necho `gh pr create --title x` --draft", CREATE),
            vec!["gh pr create --title x"]
        );
        assert_eq!(
            extract_exec_segments("echo ok # `\ngh pr create --title `date` --draft", CREATE),
            vec!["gh pr create --title `date` --draft"]
        );
        // `#` inside backticks is NOT a comment
        assert_eq!(
            extract_exec_segments(
                "echo `echo hi # ` && gh pr create --draft --title `date` --reviewer alice",
                CREATE
            ),
            vec!["gh pr create --draft --title `date` --reviewer alice"]
        );
        assert_eq!(
            extract_exec_segments("echo `#` && gh pr create --title x", CREATE),
            vec!["gh pr create --title x"]
        );
        // `$#`, `${#FOO}`, `foo#bar`, `{#` are NOT comments
        assert_eq!(
            extract_exec_segments("echo $#`gh pr create --title x` --draft", CREATE),
            vec!["gh pr create --title x"]
        );
        assert_eq!(
            extract_exec_segments("echo ${#FOO}`gh pr create --title x` --draft", CREATE),
            vec!["gh pr create --title x"]
        );
        assert_eq!(
            extract_exec_segments("echo foo#bar`gh pr create --title x` --draft", CREATE),
            vec!["gh pr create --title x"]
        );
        assert_eq!(
            extract_exec_segments("echo {#`gh pr create --title x` --draft", CREATE),
            vec!["gh pr create --title x"]
        );
        // Wrapper after `#` comment is ignored
        assert_eq!(
            extract_exec_segments("echo ok # ; command gh pr create --title x", CREATE),
            Vec::<String>::new()
        );
    }

    #[test]
    fn regression_round3_must2_double_quoted_backtick_ignored() {
        assert_eq!(
            extract_exec_segments(
                "echo \"$(echo '`')\"\ngh pr create --draft --title `date` --reviewer alice",
                CREATE
            ),
            vec!["gh pr create --draft --title `date` --reviewer alice"]
        );
        assert_eq!(
            extract_exec_segments(
                "echo \"$(echo '`')\"\necho `gh pr create --title x` --draft",
                CREATE
            ),
            vec!["gh pr create --title x"]
        );
        assert_eq!(
            extract_exec_segments(
                "echo \"$(echo '`')\" && gh pr create --title `date` --draft",
                CREATE
            ),
            vec!["gh pr create --title `date` --draft"]
        );
    }

    #[test]
    fn regression_round3_should1_nested_param_brace_and_paren_stack() {
        assert_eq!(
            extract_exec_segments(
                "gh pr create --draft --title ${FOO:-$(echo a}b)} --reviewer alice",
                CREATE
            ),
            vec!["gh pr create --draft --title ${FOO:-$(echo a}b)} --reviewer alice"]
        );
        assert_eq!(
            extract_exec_segments("gh pr create --title ${FOO:-$(echo a}b)} --draft", CREATE),
            vec!["gh pr create --title ${FOO:-$(echo a}b)} --draft"]
        );
        assert_eq!(
            extract_exec_segments("echo $(gh pr create --title ${FOO:-a)b} --draft)", CREATE),
            vec!["gh pr create --title ${FOO:-a)b} --draft"]
        );
        assert_eq!(
            extract_exec_segments(
                "gh pr create --draft --title ${FOO:-$((1+2))} --reviewer alice",
                CREATE
            ),
            vec!["gh pr create --draft --title ${FOO:-$((1+2))} --reviewer alice"]
        );
    }

    #[test]
    fn regression_round3_escaped_and_quoted_command_names() {
        assert_eq!(
            cmdpos_line(r"g\h pr merge 1 -R owner/repo --squash", MERGE, Mode::Any),
            Some(1)
        );
        assert_eq!(
            cmdpos_line(r"\gh pr merge 1 -R owner/repo --squash", MERGE, Mode::Any),
            Some(1)
        );
        assert_eq!(
            extract_exec_segments(r"g\h pr create --title x", CREATE),
            vec![r"g\h pr create --title x"]
        );
        assert_eq!(
            extract_exec_segments("g''h pr create --title x", CREATE),
            vec!["g''h pr create --title x"]
        );
        assert_eq!(
            extract_exec_segments("g\"\"h pr create --title x", CREATE),
            vec!["g\"\"h pr create --title x"]
        );
        assert_eq!(
            extract_exec_segments("\"\"gh pr create --title x", CREATE),
            vec!["\"\"gh pr create --title x"]
        );
        assert_eq!(
            extract_exec_segments("\"gh\" pr create --title x", CREATE),
            vec!["\"gh\" pr create --title x"]
        );
        assert_eq!(
            extract_exec_segments("gh pr \"create\" --title x", CREATE),
            vec!["gh pr \"create\" --title x"]
        );
        // Non-matching word concatenation / literal backslash / non-exec cases
        assert_eq!(
            extract_exec_segments(r"foo\gh pr create --title x", CREATE),
            Vec::<String>::new()
        );
        assert_eq!(
            extract_exec_segments("\"\" gh pr create --title x", CREATE),
            Vec::<String>::new()
        );
        assert_eq!(
            extract_exec_segments("\"g\\h\" pr create --title x", CREATE),
            Vec::<String>::new()
        );
        assert_eq!(
            extract_exec_segments(r"echo g\h pr create --title x", CREATE),
            Vec::<String>::new()
        );
    }

    #[test]
    fn regression_round4_must1_param_brace_and_extglob_hash_not_comment() {
        assert_eq!(
            extract_exec_segments("echo ${FOO:- #} && gh pr create --title x", CREATE),
            vec!["gh pr create --title x"]
        );
        assert_eq!(
            extract_exec_segments("echo ${FOO:-a #} && gh pr create --title x", CREATE),
            vec!["gh pr create --title x"]
        );
        assert_eq!(
            extract_exec_segments(
                "echo ${FOO/a/ #} && gh pr merge 1 -R owner/repo --squash",
                MERGE
            ),
            vec!["gh pr merge 1 -R owner/repo --squash"]
        );
        assert_eq!(
            extract_exec_segments("echo ${FOO:-;#} && gh pr create --title x", CREATE),
            vec!["gh pr create --title x"]
        );
        assert_eq!(
            extract_exec_segments("echo ${FOO:-(#} && gh pr create --title x", CREATE),
            vec!["gh pr create --title x"]
        );
        assert_eq!(
            extract_exec_segments("echo ${FOO:->#} && gh pr create --title x", CREATE),
            vec!["gh pr create --title x"]
        );
        assert_eq!(
            extract_exec_segments(
                "echo ${EMPTY:-a\n#b} && gh pr merge 1 -R owner/repo --squash",
                MERGE
            ),
            vec!["gh pr merge 1 -R owner/repo --squash"]
        );
        assert_eq!(
            extract_exec_segments("echo ${FOO:- #`gh pr create --title x`} --draft", CREATE),
            vec!["gh pr create --title x"]
        );
        assert_eq!(
            extract_exec_segments("echo ${FOO:- #} && command gh pr create --title x", CREATE),
            vec!["gh pr create --title x"]
        );
        for pat in ["@(#)", "+(#)", "*(#)", "?(#)", "!(#)"] {
            let cmd = format!("shopt -s extglob\necho {pat} && gh pr create --title x");
            assert_eq!(
                extract_exec_segments(&cmd, CREATE),
                vec!["gh pr create --title x"],
                "extglob pattern {pat}"
            );
        }
        // `#` inside `$(...)` nested in `${...}` is still a comment
        assert_eq!(
            extract_exec_segments(
                "echo ${EMPTY:-$(echo hi # `\n)} && gh pr create --title `date` --draft",
                CREATE
            ),
            vec!["gh pr create --title `date` --draft"]
        );
        assert_eq!(
            extract_exec_segments(
                "echo ${EMPTY:-$(echo hi # `\n)} && gh pr create --draft --title `date` --reviewer alice",
                CREATE
            ),
            vec!["gh pr create --draft --title `date` --reviewer alice"]
        );
        // `$$` resets `$` so `$${FOO:- #}` does not push ParamBrace
        assert_eq!(
            extract_exec_segments("echo $${FOO:- #} && gh pr create --title x", CREATE),
            Vec::<String>::new()
        );
        assert_eq!(
            extract_exec_segments("echo ${FOO:-$${BAR}} && gh pr create --title x", CREATE),
            vec!["gh pr create --title x"]
        );
    }

    #[test]
    fn regression_round4_must2_line_continuation_before_hash() {
        assert_eq!(
            extract_exec_segments("echo foo\\\n#bar && gh pr create --title x", CREATE),
            vec!["gh pr create --title x"]
        );
        assert_eq!(
            extract_exec_segments("echo \"a\"\\\n#bar && gh pr create --title x", CREATE),
            vec!["gh pr create --title x"]
        );
        assert_eq!(
            extract_exec_segments(
                "echo 'a'\\\n#bar && gh pr merge 1 -R owner/repo --squash",
                MERGE
            ),
            vec!["gh pr merge 1 -R owner/repo --squash"]
        );
        assert_eq!(
            extract_exec_segments("echo foo\\\\\\\n#bar && gh pr create --title x", CREATE),
            vec!["gh pr create --title x"]
        );
        assert_eq!(
            extract_exec_segments("echo foo\\\n#`gh pr create --title x` --draft", CREATE),
            vec!["gh pr create --title x"]
        );
        assert_eq!(
            extract_exec_segments("echo $\\\n{FOO:- #} && gh pr create --title x", CREATE),
            vec!["gh pr create --title x"]
        );
        // Trailing `\` after word-start separator or even number of `\` preserves comment
        assert_eq!(
            extract_exec_segments("echo \\\n# gh pr create --title x", CREATE),
            Vec::<String>::new()
        );
        assert_eq!(
            extract_exec_segments("echo foo;\\\n# gh pr create --title x", CREATE),
            Vec::<String>::new()
        );
        assert_eq!(
            extract_exec_segments("echo foo\\\\\n# gh pr create --title x", CREATE),
            Vec::<String>::new()
        );
    }

    #[test]
    fn regression_round4_should1_multiline_quote_close_not_expanded() {
        assert_eq!(
            extract_exec_segments("echo \"see\ngh\" pr create --title x", CREATE),
            Vec::<String>::new()
        );
        assert_eq!(
            extract_exec_segments("echo \"see\ngh\" pr create --draft --title x", CREATE),
            Vec::<String>::new()
        );
        assert_eq!(
            extract_exec_segments("echo \"see\n\"gh pr create --title x", CREATE),
            Vec::<String>::new()
        );
        assert_eq!(
            extract_exec_segments("echo \"see\nFOO=1\" gh pr create --title x", CREATE),
            Vec::<String>::new()
        );
        assert_eq!(
            extract_exec_segments("echo 'see\ngh' pr create --title x", CREATE),
            Vec::<String>::new()
        );
        assert_eq!(
            extract_exec_segments(
                "gh pr create --draft --title ok && echo \"see\ngh\" pr merge",
                MERGE
            ),
            Vec::<String>::new()
        );
        assert_eq!(
            extract_exec_segments("echo \"see\n\" && \"gh\" pr create --title x", CREATE),
            vec!["\"gh\" pr create --title x"]
        );
    }

    #[test]
    fn regression_round4_comment_boundaries_and_unclosed() {
        // Non-comment `#` boundaries must stay intact
        assert_eq!(
            extract_exec_segments("echo ${FOO#bar}`gh pr create --title x` --draft", CREATE),
            vec!["gh pr create --title x"]
        );
        assert_eq!(
            extract_exec_segments("echo $((16#ff))`gh pr create --title x` --draft", CREATE),
            vec!["gh pr create --title x"]
        );
        // Separator-adjacent `#` comments must suppress trailing backtick / command
        for cmd in [
            "echo ok;#`\ngh pr create --title `date` --draft",
            "echo ok && #`\ngh pr create --title `date` --draft",
            "(echo ok)#`\ngh pr create --title `date` --draft",
            "echo ok&#`\ngh pr create --title `date` --draft",
            "echo ok|#`\ngh pr create --title `date` --draft",
        ] {
            assert_eq!(
                extract_exec_segments(cmd, CREATE),
                vec!["gh pr create --title `date` --draft"],
                "separator comment failed for {cmd}"
            );
        }
        // Pseudo-heredoc inside `#` comment must not suppress next line
        assert_eq!(
            cmdpos_line(
                "echo ok # <<EOF\ngh pr create --title x",
                CREATE,
                Mode::Execute
            ),
            Some(2)
        );
        // Unclosed syntax with preceding prohibited command still extracts command (fail-closed)
        for cmd in [
            "gh pr create --title x; echo \"unclosed",
            "gh pr create --title x; echo 'unclosed",
            "gh pr create --title x; echo `unclosed",
            "gh pr create --title x; echo ${unclosed",
        ] {
            assert_eq!(
                cmdpos_line(cmd, CREATE, Mode::Execute),
                Some(1),
                "unclosed syntax should fail-closed for {cmd}"
            );
        }
    }
}
