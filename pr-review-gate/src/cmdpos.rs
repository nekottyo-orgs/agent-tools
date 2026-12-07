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
    re(&R, r#"<<-?[ \t]*['"]?[A-Za-z_][A-Za-z0-9_]*"#)
}
fn heredoc_prefix_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    re(&R, r#"^<<-?[ \t]*['"]?"#)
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

/// 1 パスの文字走査でクォート区間を `__Q__` に置換する。
/// 複数行にまたがるクォート状態 `inq` を引き継ぐ。
fn mask_line(raw_line: &str, inq: &mut Option<char>) -> Option<MaskedLine> {
    let mut it = raw_line.char_indices();
    let mut masked = String::with_capacity(raw_line.len());
    let mut byte_map = Vec::with_capacity(raw_line.len());
    let mut closed_quotes = Vec::new();
    let mut quote_inner = String::new();
    let mut quote_orig_start = 0usize;
    let started_in_quote = inq.is_some();

    while let Some((idx, c)) = it.next() {
        if let Some(q) = *inq {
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
                let q_masked_start = masked.len();
                push_str_mapped(&mut masked, &mut byte_map, "__Q__", quote_orig_start);
                closed_quotes.push((q_masked_start, std::mem::take(&mut quote_inner)));
                *inq = None;
            } else {
                quote_inner.push(c);
            }
            continue;
        }

        match c {
            '\\' => {
                if let Some((next_idx, next_c)) = it.next() {
                    if matches!(
                        next_c,
                        '"' | '\'' | ';' | '&' | '|' | '(' | ')' | '{' | '}' | '`' | '$'
                    ) {
                        push_str_mapped(&mut masked, &mut byte_map, "__E__", idx);
                    } else {
                        push_char_mapped(&mut masked, &mut byte_map, c, idx);
                        push_char_mapped(&mut masked, &mut byte_map, next_c, next_idx);
                    }
                } else {
                    push_char_mapped(&mut masked, &mut byte_map, c, idx);
                }
            }
            '"' | '\'' => {
                *inq = Some(c);
                quote_orig_start = idx;
                quote_inner.clear();
            }
            _ => {
                push_char_mapped(&mut masked, &mut byte_map, c, idx);
            }
        }
    }

    if inq.is_some() {
        if started_in_quote && masked.is_empty() {
            return None;
        }
        push_str_mapped(&mut masked, &mut byte_map, "__Q__", quote_orig_start);
    }

    Some(MaskedLine {
        masked,
        byte_map,
        closed_quotes,
    })
}

/// 1 パス走査で単一行内のクォート区間を `__Q__` へマスクする。
pub fn mask_pairs(s: &str) -> String {
    let mut inq = None;
    mask_line(s, &mut inq).map(|m| m.masked).unwrap_or_default()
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
            seg = rest;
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

/// クォート外の `;`, `&`, `|` で文字列を分割する。
fn split_unquoted_separators(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut it = s.char_indices();
    let mut q: Option<char> = None;
    let mut seg_start = 0usize;

    while let Some((idx, c)) = it.next() {
        if let Some(quote) = q {
            if quote == '"' && c == '\\' {
                let _ = it.next();
            } else if c == quote {
                q = None;
            }
            continue;
        }
        match c {
            '\\' => {
                let _ = it.next();
            }
            '"' | '\'' => q = Some(c),
            ';' | '&' | '|' => {
                out.push(&s[seg_start..idx]);
                seg_start = idx + c.len_utf8();
            }
            _ => {}
        }
    }
    out.push(&s[seg_start..]);
    out
}

/// `start` 位置からクォート外の `;`, `&`, `|`, `\n` まで単純コマンドを切り出す。
/// `2>&1` や `&>` のようなリダイレクトの `&` は区切りとして扱わない。
pub fn slice_simple_command(s: &str, start: usize) -> &str {
    let tail = &s[start..];
    let mut it = tail.char_indices().peekable();
    let mut q: Option<char> = None;
    let mut prev: Option<char> = None;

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
                if let Some((_, next_c)) = it.next() {
                    prev = Some(next_c);
                } else {
                    prev = Some(c);
                }
                continue;
            }
            '"' | '\'' => q = Some(c),
            '&' => {
                let is_dup_redir = matches!(prev, Some('>' | '<'));
                let is_both_redir = it.peek().map(|&(_, nc)| nc == '>').unwrap_or(false);
                if !is_dup_redir && !is_both_redir {
                    return &tail[..idx];
                }
            }
            ';' | '|' | '\n' => {
                return &tail[..idx];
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
    for m in heredoc_re().find_iter(&ml.masked) {
        let prefix_len = heredoc_prefix_re()
            .find(&ml.masked[m.start()..m.end()])
            .map(|p| p.end())
            .unwrap_or(0);
        let delim_start = m.start() + prefix_len;
        let d = &ml.masked[delim_start..m.end()];
        if d == "__Q__" {
            if let Some((_, inner)) = ml.closed_quotes.iter().find(|(pos, _)| *pos == delim_start) {
                return Some(inner.clone());
            }
            continue;
        }
        return Some(d.to_string());
    }
    None
}

#[derive(Debug, Clone)]
struct MatchHit {
    line: usize,
    cmd_offset: Option<usize>,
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
    let mut indoc = false;
    let mut delim = String::new();
    let mut inq: Option<char> = None;

    for (line_start, raw_line) in iter_lines_with_offsets(command) {
        if indoc {
            if trim(raw_line) == delim {
                indoc = false;
            }
            continue;
        }
        let started_in_quote = inq.is_some();
        let Some(ml) = mask_line(raw_line, &mut inq) else {
            continue;
        };

        for m in pattern.find_iter(&ml.masked) {
            if let Some(masked_cmd_start) = exec_match_in_masked(&ml.masked, m, Mode::Execute) {
                if let Some(&orig_start) = ml.byte_map.get(masked_cmd_start) {
                    let abs_start = line_start + orig_start;
                    let seg = slice_simple_command(command, abs_start).to_string();
                    let prefix = command[..abs_start].to_string();
                    return Some((seg, prefix));
                }
            }
        }

        if !started_in_quote {
            for wseg in split_unquoted_separators(raw_line) {
                let trimmed = trim(wseg);
                if trimmed.is_empty() {
                    continue;
                }
                let peeled = peel_wrapper(trimmed);
                if peeled != trimmed {
                    if let Some((seg, inner_prefix)) =
                        extract_first_seg_prefix_inner(&peeled, pattern, depth + 1)
                    {
                        let trimmed_offset = trimmed.as_ptr() as usize - raw_line.as_ptr() as usize;
                        let outer_prefix = &command[..line_start + trimmed_offset];
                        return Some((seg, format!("{outer_prefix}{inner_prefix}")));
                    }
                }
            }
        }

        if let Some(d) = detect_heredoc(&ml) {
            delim = d;
            indoc = true;
        }
    }
    None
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
    let mut indoc = false;
    let mut delim = String::new();
    let mut inq: Option<char> = None;

    for (line_start, raw_line) in iter_lines_with_offsets(command) {
        if indoc {
            if trim(raw_line) == delim {
                indoc = false;
            }
            continue;
        }
        let started_in_quote = inq.is_some();
        let Some(ml) = mask_line(raw_line, &mut inq) else {
            continue;
        };

        for m in pattern.find_iter(&ml.masked) {
            if let Some(masked_cmd_start) = exec_match_in_masked(&ml.masked, m, Mode::Execute) {
                if let Some(&orig_start) = ml.byte_map.get(masked_cmd_start) {
                    let abs_start = line_start + orig_start;
                    out.push(
                        slice_simple_command(command, abs_start)
                            .trim_end_matches([' ', '\t'])
                            .to_string(),
                    );
                }
            }
        }

        if !started_in_quote {
            for wseg in split_unquoted_separators(raw_line) {
                let wseg = trim(wseg);
                if wseg.is_empty() {
                    continue;
                }
                let peeled = peel_wrapper(wseg);
                if peeled != wseg {
                    extract_exec_segments_inner(&peeled, pattern, depth + 1, out);
                }
            }
        }

        if let Some(d) = detect_heredoc(&ml) {
            delim = d;
            indoc = true;
        }
    }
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
    let pattern = match Regex::new(pattern) {
        Ok(r) => r,
        Err(_) => return Vec::new(),
    };
    let mut out = Vec::new();
    let mut indoc = false;
    let mut delim = String::new();
    let mut inq: Option<char> = None;

    for (idx, (line_start, raw_line)) in iter_lines_with_offsets(command).into_iter().enumerate() {
        let nr = idx + 1;
        if indoc {
            if trim(raw_line) == delim {
                indoc = false;
            }
            continue;
        }
        let started_in_quote = inq.is_some();
        let Some(ml) = mask_line(raw_line, &mut inq) else {
            continue;
        };

        let mut emitted = false;
        for m in pattern.find_iter(&ml.masked) {
            if let Some(masked_cmd_start) = exec_match_in_masked(&ml.masked, m, mode) {
                let cmd_offset = ml.byte_map.get(masked_cmd_start).map(|o| line_start + *o);
                out.push(MatchHit {
                    line: nr,
                    cmd_offset,
                });
                emitted = true;
                if !all {
                    return out;
                }
            }
        }

        if mode != Mode::NoPeel && !started_in_quote {
            for wseg in split_unquoted_separators(raw_line) {
                let wseg = trim(wseg);
                if wseg.is_empty() {
                    continue;
                }
                let peeled = peel_wrapper(wseg);
                if peeled == wseg {
                    continue;
                }
                let hits = scan_matches(&peeled, pattern.as_str(), mode, all);
                if !hits.is_empty() {
                    if !emitted {
                        out.push(MatchHit {
                            line: nr,
                            cmd_offset: None,
                        });
                    }
                    if !all {
                        return out;
                    }
                    break;
                }
            }
        }

        if let Some(d) = detect_heredoc(&ml) {
            delim = d;
            indoc = true;
        }
    }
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
}
