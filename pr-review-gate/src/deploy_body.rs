//! `check-deploy-pr-body.py` の忠実な移植。
//!
//! 標準入力の PR 本文に `## deploy 後の確認` 節と必須 3 サブセクション
//! (`### 期待する観測結果` / `### デプロイ前後の比較` / `### 事前確認`) があり、
//! プレースホルダー・理由なしの状態語 (`未確認` / `対象外`) でないことを検査する。

use std::borrow::Cow;
use std::collections::HashSet;
use std::sync::OnceLock;

use regex::Regex;

use crate::deploy_body_tables::{CCC_TABLE, CF_RANGES, COMP_TABLE, HTML5_ENTITIES, NFKD_TABLE};

const SECTION: &str = "deploy 後の確認";
const PRECHECK: &str = "事前確認";
const REQUIRED: [&str; 3] = ["期待する観測結果", "デプロイ前後の比較", PRECHECK];
const STRIP_CHARS: &str = " \t\u{3000}\u{00a0}:：=＝-–—|()（）[]。.、,*_`~「」『』\"'!！?？・+";

fn re(cell: &'static OnceLock<Regex>, pattern: &str) -> &'static Regex {
    cell.get_or_init(|| Regex::new(pattern).expect("static regex"))
}

fn reason_prefix_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    re(&R, r"\A理由[はをが:：=＝・\-\s]*")
}

fn toku_ni_prefix_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    re(&R, r"\A特に[\s・]*")
}

fn desu_suffix_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    re(&R, r"です\z")
}

fn no_reason_words_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    re(
        &R,
        r"\A(?:未確認|対象外|なし|無し|ない|無い|ナシ|りゆうなし|りゆう無し|ありません|理由なし|理由は?無し|理由はなし|理由ない|理由はありません|特にない|特に無い|該当ない|該当無い|特に理由なし|不明)\z",
    )
}

fn placeholder_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    re(
        &R,
        r"(?i)\A(?:なし|特になし|該当なし|無し|特に無し|該当無し|未記入|未定|n/?a|todo|tbd|ー+)\z",
    )
}

fn precheck_label_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    re(&R, r"\A[*_`~]*(?:結果|変更前の値)[*_`~]*\s*:\s*(.*)\z")
}

fn bullet_prefix_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    re(&R, r"\A\s*[-*+]\s*")
}

fn heading_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    re(&R, r"\A(#{1,6})[ \t]+(.+?)\s*\z")
}

fn trailing_hashes_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    re(&R, r"[ \t]+#+\z")
}

fn fence_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    re(&R, r"\A {0,3}(`{3,}|~{3,})(.*)\z")
}

fn comment_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    re(&R, r"<!--.*?-->")
}

fn html_tag_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    re(&R, r"</?[a-zA-Z][^>]*>")
}

fn checkbox_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    re(&R, r"\A\s*[-*+]\s+\[[ xX]\]\s*")
}

fn nested_quote_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    re(&R, r"\A {1,3}>")
}

fn strip_quote_prefix_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    re(&R, r"\A(?: {0,3}>[ \t]?)+")
}

fn charref_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    re(
        &R,
        r"&(#[0-9]+;?|#[xX][0-9a-fA-F]+;?|[^\t\n\x0c <&#;]{1,32};?)",
    )
}

fn is_cf(ch: char) -> bool {
    let cp = ch as u32;
    CF_RANGES
        .binary_search_by(|&(start, end)| {
            if cp < start {
                std::cmp::Ordering::Greater
            } else if cp > end {
                std::cmp::Ordering::Less
            } else {
                std::cmp::Ordering::Equal
            }
        })
        .is_ok()
}

/// Unicode カテゴリ Cf (書式文字) をすべて除去する。
pub fn strip_format_chars(text: &str) -> String {
    text.chars().filter(|&c| !is_cf(c)).collect()
}

fn ccc(ch: char) -> u8 {
    let cp = ch as u32;
    CCC_TABLE
        .binary_search_by_key(&cp, |&(c, _)| c)
        .map(|idx| CCC_TABLE[idx].1)
        .unwrap_or(0)
}

fn decompose_nfkd_char(ch: char, out: &mut Vec<char>) {
    let cp = ch as u32;
    if (0xAC00..=0xD7A3).contains(&cp) {
        let s_idx = cp - 0xAC00;
        let l = 0x1100 + s_idx / 588;
        let v = 0x1161 + (s_idx % 588) / 28;
        let t = s_idx % 28;
        out.push(char::from_u32(l).unwrap());
        out.push(char::from_u32(v).unwrap());
        if t > 0 {
            out.push(char::from_u32(0x11A7 + t).unwrap());
        }
        return;
    }
    if let Ok(idx) = NFKD_TABLE.binary_search_by_key(&cp, |&(c, _)| c) {
        out.extend(NFKD_TABLE[idx].1.chars());
    } else {
        out.push(ch);
    }
}

fn compose_pair(a: char, b: char) -> Option<char> {
    let ua = a as u32;
    let ub = b as u32;
    if (0x1100..=0x1112).contains(&ua) && (0x1161..=0x1175).contains(&ub) {
        let l_idx = ua - 0x1100;
        let v_idx = ub - 0x1161;
        return char::from_u32(0xAC00 + (l_idx * 21 + v_idx) * 28);
    }
    if (0xAC00..=0xD7A3).contains(&ua)
        && (ua - 0xAC00).is_multiple_of(28)
        && (0x11A8..=0x11C2).contains(&ub)
    {
        let t_idx = ub - 0x11A7;
        return char::from_u32(ua + t_idx);
    }
    COMP_TABLE
        .binary_search_by_key(&(ua, ub), |&(c1, c2, _)| (c1, c2))
        .ok()
        .and_then(|idx| char::from_u32(COMP_TABLE[idx].2))
}

/// UAX #15 準拠の Unicode NFKC 正規化。
pub fn nfkc(input: &str) -> String {
    let mut decomp = Vec::with_capacity(input.len());
    for ch in input.chars() {
        decompose_nfkd_char(ch, &mut decomp);
    }

    // Canonical ordering: sort contiguous runs of ccc > 0 stably by ccc.
    let mut i = 0;
    while i < decomp.len() {
        if ccc(decomp[i]) == 0 {
            i += 1;
            continue;
        }
        let start = i;
        while i < decomp.len() && ccc(decomp[i]) > 0 {
            i += 1;
        }
        decomp[start..i].sort_by_key(|&c| ccc(c));
    }

    // Canonical composition.
    let mut out: Vec<char> = Vec::with_capacity(decomp.len());
    let mut starter_idx: Option<usize> = None;
    let mut last_ccc: u8 = 0;

    for ch in decomp {
        let ch_ccc = ccc(ch);
        if let Some(s_idx) = starter_idx {
            let not_blocked = (out.len() == s_idx + 1) || (ch_ccc > 0 && last_ccc < ch_ccc);
            if not_blocked {
                if let Some(composed) = compose_pair(out[s_idx], ch) {
                    out[s_idx] = composed;
                    continue;
                }
            }
        }
        if ch_ccc == 0 {
            starter_idx = Some(out.len());
            last_ccc = 0;
        } else {
            last_ccc = ch_ccc;
        }
        out.push(ch);
    }

    out.into_iter().collect()
}

fn invalid_charref(num: u32) -> Option<&'static str> {
    match num {
        0x00 => Some("\u{fffd}"),
        0x0d => Some("\r"),
        0x80 => Some("\u{20ac}"),
        0x81 => Some("\u{0081}"),
        0x82 => Some("\u{201a}"),
        0x83 => Some("\u{0192}"),
        0x84 => Some("\u{201e}"),
        0x85 => Some("\u{2026}"),
        0x86 => Some("\u{2020}"),
        0x87 => Some("\u{2021}"),
        0x88 => Some("\u{02c6}"),
        0x89 => Some("\u{2030}"),
        0x8a => Some("\u{0160}"),
        0x8b => Some("\u{2039}"),
        0x8c => Some("\u{0152}"),
        0x8d => Some("\u{008d}"),
        0x8e => Some("\u{017d}"),
        0x8f => Some("\u{008f}"),
        0x90 => Some("\u{0090}"),
        0x91 => Some("\u{2018}"),
        0x92 => Some("\u{2019}"),
        0x93 => Some("\u{201c}"),
        0x94 => Some("\u{201d}"),
        0x95 => Some("\u{2022}"),
        0x96 => Some("\u{2013}"),
        0x97 => Some("\u{2014}"),
        0x98 => Some("\u{02dc}"),
        0x99 => Some("\u{2122}"),
        0x9a => Some("\u{0161}"),
        0x9b => Some("\u{203a}"),
        0x9c => Some("\u{0153}"),
        0x9d => Some("\u{009d}"),
        0x9e => Some("\u{017e}"),
        0x9f => Some("\u{0178}"),
        _ => None,
    }
}

fn is_invalid_codepoint(num: u32) -> bool {
    (0x01..=0x08).contains(&num)
        || (0x0e..=0x1f).contains(&num)
        || (0x7f..=0x9f).contains(&num)
        || (0xfdd0..=0xfdef).contains(&num)
        || num == 0x0b
        || (num <= 0x10ffff && (num & 0xfffe) == 0xfffe)
}

fn parse_capped_radix(digits: &str, radix: u32) -> u32 {
    let mut acc: u32 = 0;
    for ch in digits.chars() {
        let Some(d) = ch.to_digit(radix) else {
            return 0x110000;
        };
        acc = acc.saturating_mul(radix).saturating_add(d);
        if acc > 0x10FFFF {
            return 0x110000;
        }
    }
    acc
}

fn lookup_html5_entity(name: &str) -> Option<&'static str> {
    HTML5_ENTITIES
        .binary_search_by_key(&name, |&(k, _)| k)
        .ok()
        .map(|idx| HTML5_ENTITIES[idx].1)
}

/// Python `html.unescape` と同一仕様の HTML 文字参照デコード。
pub fn html_unescape(s: &str) -> Cow<'_, str> {
    if !s.contains('&') {
        return Cow::Borrowed(s);
    }
    let replaced = charref_re().replace_all(s, |caps: &regex::Captures| {
        let inner = &caps[1];
        if let Some(after_hash) = inner.strip_prefix('#') {
            let trimmed = after_hash.trim_end_matches(';');
            let num = if let Some(hex) = trimmed.strip_prefix(['x', 'X']) {
                parse_capped_radix(hex, 16)
            } else {
                parse_capped_radix(trimmed, 10)
            };
            if let Some(rep) = invalid_charref(num) {
                return rep.to_string();
            }
            if (0xD800..=0xDFFF).contains(&num) || num > 0x10FFFF {
                return "\u{fffd}".to_string();
            }
            if is_invalid_codepoint(num) {
                return String::new();
            }
            return char::from_u32(num)
                .map(|c| c.to_string())
                .unwrap_or_else(|| "\u{fffd}".to_string());
        }
        if let Some(val) = lookup_html5_entity(inner) {
            return val.to_string();
        }
        let boundaries: Vec<usize> = inner
            .char_indices()
            .map(|(idx, _)| idx)
            .chain(std::iter::once(inner.len()))
            .collect();
        for &end in boundaries.iter().rev() {
            if end < 2 {
                break;
            }
            if let Some(val) = lookup_html5_entity(&inner[..end]) {
                return format!("{val}{}", &inner[end..]);
            }
        }
        format!("&{inner}")
    });
    Cow::Owned(replaced.into_owned())
}

fn has_invalid_precheck_chars(s: &str) -> bool {
    s.chars().any(|c| {
        let u = c as u32;
        u <= 0x08
            || (0x0a..=0x1f).contains(&u)
            || (0x7f..=0x9f).contains(&u)
            || u == 0x2028
            || u == 0x2029
            || u == 0xfffd
    })
}

/// 状態語直後の括弧内文字列と終端文字位置を返す。括弧が無いか閉じていなければ `None`。
fn extract_paren(chars: &[char], start: usize) -> Option<(String, usize)> {
    let first_non_space = chars
        .iter()
        .position(|&c| c != ' ' && c != '\t')
        .unwrap_or(chars.len());
    let is_table = chars.get(first_non_space) == Some(&'|');
    let mut idx = start;
    let n = chars.len();
    while idx < n && matches!(chars[idx], ' ' | '\t' | '\u{3000}' | '\u{00a0}') {
        idx += 1;
    }
    if idx >= n || !matches!(chars[idx], '(' | '（') {
        return None;
    }
    let mut depth = 0usize;
    let open_idx = idx;
    while idx < n {
        let ch = chars[idx];
        if ch == '\\' {
            if idx + 1 < n && matches!(chars[idx + 1], '|' | '`' | '\\') {
                idx += 2;
            } else {
                idx += 1;
            }
            continue;
        }
        if ch == '`' {
            let mut end = idx;
            while end < n && chars[end] == '`' {
                end += 1;
            }
            let tick_len = end - idx;
            let mut search = end;
            let mut closed: Option<usize> = None;
            while search < n {
                if is_table && chars[search] == '\\' {
                    if search + 1 < n && matches!(chars[search + 1], '\\' | '|') {
                        search += 2;
                    } else {
                        search += 1;
                    }
                    continue;
                }
                if is_table && chars[search] == '|' {
                    break;
                }
                if chars[search] == '`' {
                    let mut close_end = search;
                    while close_end < n && chars[close_end] == '`' {
                        close_end += 1;
                    }
                    if close_end - search == tick_len {
                        closed = Some(close_end);
                        break;
                    }
                    search = close_end;
                } else {
                    search += 1;
                }
            }
            if let Some(c) = closed {
                idx = c;
                continue;
            }
            idx = end;
            continue;
        }
        if is_table && ch == '|' {
            return None;
        }
        if matches!(ch, '(' | '（') {
            depth += 1;
        } else if matches!(ch, ')' | '）') {
            depth -= 1;
            if depth == 0 {
                let inner: String = chars[open_idx + 1..idx].iter().collect();
                return Some((inner, idx + 1));
            }
        }
        idx += 1;
    }
    None
}

fn trim_strip_chars(s: &str) -> &str {
    s.trim_matches(|c| STRIP_CHARS.contains(c))
}

fn normalize_reason(raw: &str) -> String {
    let mut reason = trim_strip_chars(&strip_format_chars(&nfkc(raw))).to_string();
    loop {
        let step1 = toku_ni_prefix_re().replace(&reason, "");
        let step1 = trim_strip_chars(&step1);
        let step2 = reason_prefix_re().replace(step1, "");
        let step2 = trim_strip_chars(&step2);
        let step3 = desu_suffix_re().replace(step2, "");
        let updated = trim_strip_chars(&step3).to_string();
        if updated == reason {
            break;
        }
        reason = updated;
    }
    reason
}

fn is_empty_or_no_reason(text: &str) -> bool {
    !text.chars().any(|c| c.is_alphanumeric())
        || placeholder_re().is_match(text)
        || no_reason_words_re().is_match(text)
}

fn starts_with_status(chars: &[char], idx: usize) -> bool {
    matches!(
        chars.get(idx..idx + 3),
        Some(['未', '確', '認']) | Some(['対', '象', '外'])
    )
}

fn reasonless(line: &str) -> bool {
    let line = strip_format_chars(line);
    if has_invalid_precheck_chars(&line) {
        return true;
    }
    let chars: Vec<char> = line.chars().collect();
    let mut pos = 0usize;
    let mut idx = 0usize;
    while idx + 3 <= chars.len() {
        if idx < pos {
            idx += 1;
            continue;
        }
        if starts_with_status(&chars, idx) {
            let Some((raw_reason, next_pos)) = extract_paren(&chars, idx + 3) else {
                return true;
            };
            pos = next_pos;
            if is_empty_or_no_reason(&normalize_reason(&raw_reason)) {
                return true;
            }
            idx = pos;
        } else {
            idx += 1;
        }
    }
    false
}

fn split_line_endings(body: &str) -> Vec<&str> {
    let bytes = body.as_bytes();
    let mut lines = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\r' {
            lines.push(&body[start..i]);
            if i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
                i += 2;
            } else {
                i += 1;
            }
            start = i;
        } else if bytes[i] == b'\n' {
            lines.push(&body[start..i]);
            i += 1;
            start = i;
        } else {
            i += 1;
        }
    }
    lines.push(&body[start..]);
    lines
}

fn match_fence(line: &str) -> Option<(&str, &str)> {
    let caps = fence_re().captures(line)?;
    let ticks = caps.get(1)?.as_str();
    let info = caps.get(2)?.as_str();
    if ticks.starts_with('`') && info.contains('`') {
        return None;
    }
    Some((ticks, info))
}

fn markdown_lines(body: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut fence = String::new();
    let mut in_comment = false;

    for raw_line in split_line_endings(body) {
        if !fence.is_empty() {
            if let Some((ticks, info)) = match_fence(raw_line) {
                if ticks.starts_with(&fence)
                    && info.trim_matches(|c| c == ' ' || c == '\t').is_empty()
                {
                    fence.clear();
                }
            }
            continue;
        }
        let line: &str = if in_comment {
            let Some((_, after)) = raw_line.split_once("-->") else {
                continue;
            };
            after
        } else {
            if let Some((ticks, _)) = match_fence(raw_line) {
                fence = ticks.to_string();
                continue;
            }
            raw_line
        };

        let no_inline_comments = comment_re().replace_all(line, "");
        let visible = match no_inline_comments.split_once("<!--") {
            Some((before, _)) => {
                in_comment = true;
                before
            }
            None => {
                in_comment = false;
                no_inline_comments.as_ref()
            }
        };
        out.push(visible.to_string());
    }
    out
}

fn is_filled_content(subsection: &str, text: &str) -> bool {
    if subsection == PRECHECK {
        let norm = nfkc(text);
        let norm_trimmed = norm.trim();
        let after_bullet = bullet_prefix_re().replace(norm_trimmed, "");
        let stripped =
            after_bullet.trim_matches(|c| matches!(c, ' ' | '\t' | '*' | '_' | '`' | '~'));
        if let Some(caps) = precheck_label_re().captures(stripped) {
            return !is_empty_or_no_reason(&normalize_reason(caps.get(1).unwrap().as_str()));
        }
        return !is_empty_or_no_reason(&normalize_reason(stripped));
    }
    let content = trim_strip_chars(text.trim());
    content.chars().any(|c| c.is_alphanumeric()) && !placeholder_re().is_match(content)
}

/// PR 本文にデプロイ後の確認手順と事前確認が揃っていれば `true`、不足なら `false`。
pub fn has_confirmation(body: &str) -> bool {
    let mut in_section = false;
    let mut no_reason = false;
    let mut ok = false;
    let mut subsection = String::new();
    let mut filled: HashSet<&'static str> = HashSet::new();

    for line in markdown_lines(body) {
        if let Some(caps) = heading_re().captures(&line) {
            let level = caps.get(1).unwrap().as_str().len();
            let raw_title = caps.get(2).unwrap().as_str();
            let title = trailing_hashes_re().replace(raw_title, "").into_owned();
            if level <= 2 {
                in_section = level == 2 && title == SECTION;
                ok = ok && !in_section;
                subsection.clear();
                filled.clear();
                no_reason = false;
            } else if level == 3 {
                subsection = title;
            }
            continue;
        }
        let Some(&req_key) = REQUIRED.iter().find(|&&r| r == subsection) else {
            continue;
        };
        if !in_section {
            continue;
        }
        let is_nested = line.starts_with("    ")
            || line.starts_with('\t')
            || line.starts_with('>')
            || nested_quote_re().is_match(&line);
        if is_nested && req_key != PRECHECK {
            continue;
        }
        let raw_line: Cow<'_, str> = if is_nested {
            strip_quote_prefix_re().replace(&line, "")
        } else {
            Cow::Borrowed(line.as_str())
        };
        let without_cb = checkbox_re().replace(&raw_line, "");
        let without_tags = html_tag_re().replace_all(&without_cb, "");
        let unescaped = html_unescape(&without_tags);
        let text = strip_format_chars(&unescaped);
        if req_key == PRECHECK && reasonless(text.trim_matches(|c| c == ' ' || c == '\t')) {
            no_reason = true;
        } else if !is_nested && is_filled_content(req_key, &text) {
            filled.insert(req_key);
        }
        if filled.len() == REQUIRED.len() && !no_reason {
            ok = true;
        } else if no_reason {
            ok = false;
        }
    }
    ok
}

/// deploy 後確認の本文が欠けていれば `true`。
pub fn deploy_body_is_missing(body: &str) -> bool {
    !has_confirmation(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECTION_H: &str = "## deploy 後の確認";
    const EXPECTED_H: &str = "### 期待する観測結果";
    const COMPARISON_H: &str = "### デプロイ前後の比較";
    const PRECHECK_H: &str = "### 事前確認";
    const OBS: &str = "変更した API の p95 が 1 秒未満になる";
    const METRICS: &str = "Datadog APM のエラー率と ECS タスクの終了数を前後 30 分で比較する";

    fn base() -> String {
        format!("{SECTION_H}\n{EXPECTED_H}\n{OBS}\n{COMPARISON_H}\n{METRICS}")
    }

    fn valid() -> String {
        format!(
            "{}\n{PRECHECK_H}\n- ローカルの再現: 結果 pass、変更前の p95 は 1.8 秒",
            base()
        )
    }

    fn precheck_doc(extra: &str) -> String {
        format!("{}\n{PRECHECK_H}\n{extra}", base())
    }

    #[test]
    fn report_divergent_examples_headings() {
        // 例 1: 正規本文は true
        assert!(has_confirmation(&valid()));
        // 例 2: 旧見出し (変更後の確認 / 変更前の確認) は false
        let old = format!(
            "{SECTION_H}\n{PRECHECK_H}\n- 結果: OK\n\n### 変更後の確認\n- p95: 100ms\n\n### 変更前の確認\n- p95: 120ms\n"
        );
        assert!(!has_confirmation(&old));
    }

    #[test]
    fn report_divergent_examples_precheck_status_and_paren() {
        for line in [
            "- p95: 未確認",
            "- stg にメトリクスが無いため未確認",
            "- p95: 未確認 ()",
            "- p95: 未確認 (理由なし)",
            "- p95: 未確認 (不明)",
            "- p95: 対象外 (特にないです)",
            "- 結果: 監視は未確認",
            "| p95 | 未確認 | (stg に無い) |",
            "> - p95: 未確認",
        ] {
            assert!(
                !has_confirmation(&precheck_doc(line)),
                "should fail: {line}"
            );
        }
    }

    #[test]
    fn report_divergent_examples_precheck_labels() {
        for line in [
            "- 結果: なし",
            "- 結果: 未定",
            "- 変更前の値: ---",
            "- 不明",
        ] {
            assert!(
                !has_confirmation(&precheck_doc(line)),
                "should fail: {line}"
            );
        }
    }

    #[test]
    fn report_divergent_examples_placeholders_and_nesting() {
        for placeholder in [
            "- TODO",
            "- N/A",
            "- なし",
            "- [ ]",
            "<br>",
            "---",
            "> 引用のみ",
            "    4空白インデントのみ",
        ] {
            // 事前確認内
            assert!(
                !has_confirmation(&precheck_doc(placeholder)),
                "precheck should fail: {placeholder}"
            );
            // 期待する観測結果内
            let body = format!(
                "{SECTION_H}\n{EXPECTED_H}\n{placeholder}\n{COMPARISON_H}\n{METRICS}\n{PRECHECK_H}\n- 結果: pass"
            );
            assert!(
                !has_confirmation(&body),
                "expected section should fail: {placeholder}"
            );
        }
    }

    #[test]
    fn report_divergent_examples_heading_syntax_and_sections() {
        // CommonMark 末尾 # と複数空白
        assert!(has_confirmation(&format!(
            "## deploy 後の確認 ##\n{EXPECTED_H}\n{OBS}\n{COMPARISON_H}\n{METRICS}\n{PRECHECK_H}\n- 結果: pass"
        )));
        assert!(has_confirmation(&format!(
            "##  deploy 後の確認\n{EXPECTED_H}\n{OBS}\n{COMPARISON_H}\n{METRICS}\n{PRECHECK_H}\n- 結果: pass"
        )));
        // 4 空白インデント見出しは無効
        assert!(!has_confirmation(&format!(
            "    ## deploy 後の確認\n{EXPECTED_H}\n{OBS}\n{COMPARISON_H}\n{METRICS}\n{PRECHECK_H}\n- 結果: pass"
        )));
        // 2 つ目の ## deploy 後の確認が空なら false
        assert!(!has_confirmation(&format!("{}\n{SECTION_H}", valid())));
        // 1 つ目が空で 2 つ目が正常なら true
        assert!(has_confirmation(&format!("{SECTION_H}\n{}", valid())));
        // H1 でセクション終了
        assert!(!has_confirmation(&format!(
            "{SECTION_H}\n{EXPECTED_H}\n{OBS}\n# 別セクション\n{COMPARISON_H}\n{METRICS}\n{PRECHECK_H}\n- 結果: pass"
        )));
        // H4-H6 はサブセクションを閉じず、見出し自体は内容として数えない
        assert!(!has_confirmation(&format!(
            "{SECTION_H}\n{EXPECTED_H}\n#### 詳細\n{COMPARISON_H}\n{METRICS}\n{PRECHECK_H}\n- 結果: pass"
        )));
        assert!(has_confirmation(&format!(
            "{SECTION_H}\n{EXPECTED_H}\n#### 詳細\n{OBS}\n{COMPARISON_H}\n{METRICS}\n{PRECHECK_H}\n- 結果: pass"
        )));
    }

    #[test]
    fn report_divergent_examples_fences_and_comments() {
        // 閉じない HTML コメント
        assert!(!has_confirmation(&format!("<!--\n{}", valid())));
        // ~~~ フェンス
        assert!(!has_confirmation(&format!("~~~\n{}\n~~~", valid())));
        // 4 バッククォートフェンス内の 3 バッククォート
        assert!(!has_confirmation(&format!(
            "````markdown\n```\n{}\n```\n````",
            valid()
        )));
        // フェンス内の <!-- は閉じないコメントにならず後続に影響しない
        assert!(has_confirmation(&format!(
            "```markdown\n<!--\n```\n{}\n<!-- inline -->",
            valid()
        )));
    }

    #[test]
    fn check_deploy_pr_body_test_suite_parity() {
        let cases: Vec<(bool, &str, String)> = vec![
            (true, "両方の記載がある", valid()),
            (false, "本文が空", String::new()),
            (
                false,
                "二つ目の記載がない",
                format!("{SECTION_H}\n{EXPECTED_H}\n{OBS}\n{PRECHECK_H}\n- 結果 pass"),
            ),
            (false, "事前確認の節がない", base()),
            (false, "事前確認が空", format!("{}\n{PRECHECK_H}", base())),
            (false, "理由なしの未確認", precheck_doc("- 未確認")),
            (
                false,
                "理由なしの対象外が混ざる",
                precheck_doc("- 結果 pass\n- メトリクス: 対象外"),
            ),
            (false, "未確認です", precheck_doc("- 未確認です")),
            (false, "表の理由なし未確認", precheck_doc("| p95 | 未確認 |")),
            (false, "理由が なし の未確認", precheck_doc("- 未確認 (なし)")),
            (
                false,
                "理由なしと書いた未確認",
                precheck_doc("- p95: 未確認 (理由なし)"),
            ),
            (
                false,
                "二つの状態語を並べて理由がない",
                precheck_doc("- Datadog: 未確認 / ECS: 対象外"),
            ),
            (
                false,
                "理由の接頭辞つきのなし",
                precheck_doc("- p95: 未確認 (理由: なし)"),
            ),
            (false, "表に状態語が並ぶ", precheck_doc("| p95 | 未確認 | 対象外 |")),
            (
                true,
                "理由の中に対象外を含む",
                precheck_doc("- 本番 DB: 対象外 (事前確認では本番 DB 接続が禁止されているため対象外)"),
            ),
            (
                true,
                "理由つきの未確認だけ",
                precheck_doc("- p95: 未確認 (stg にメトリクスが無い)"),
            ),
            (
                true,
                "理由つきの対象外",
                precheck_doc("- ログ: 対象外 (docs のみの変更)"),
            ),
            (true, "変更前の値だけ", precheck_doc("- 変更前の値: エラー率 0.2%")),
            (
                false,
                "見出しがセクション外にある",
                format!("{SECTION_H}\n{EXPECTED_H}\n{OBS}\n## その他\n{COMPARISON_H}\n{METRICS}"),
            ),
            (
                false,
                "なしと空のチェックボックスだけ",
                format!("{SECTION_H}\n{EXPECTED_H}\n- なし\n{COMPARISON_H}\n- [x]"),
            ),
            (false, "HTML コメント内のひな型", format!("<!--\n{}\n-->", valid())),
            (
                false,
                "コードフェンス内のひな型",
                format!("~~~markdown\n{}\n~~~", valid()),
            ),
            (
                false,
                "引用のひな型",
                valid()
                    .lines()
                    .map(|l| format!("> {l}"))
                    .collect::<Vec<_>>()
                    .join("\n"),
            ),
            (
                false,
                "二つの subsection にコメントしかない",
                format!("{SECTION_H}\n{EXPECTED_H}\n<!-- 記入 -->\n{COMPARISON_H}\n<!-- 比較を記入 -->"),
            ),
            (
                false,
                "空の HTML は記載に数えない",
                format!("{SECTION_H}\n{EXPECTED_H}\n<br>\n{COMPARISON_H}\n&nbsp;"),
            ),
            (
                true,
                "コードフェンス内のコメント記号は後の本文に影響しない",
                format!("```markdown\n<!--\n```\n{}", valid()),
            ),
            // 事前確認: 状態語と括弧理由・区切り・同名節
            (
                false,
                "スラッシュ区切りで 1 つ目に括弧理由がない",
                precheck_doc("- p95: 未確認 / ログ: 対象外 (docs のみ)"),
            ),
            (
                false,
                "読点区切りで 1 つ目に括弧理由がない",
                precheck_doc("- p95: 未確認、ログ: 対象外 (docs のみ)"),
            ),
            (
                false,
                "表の | 区切りで 1 つ目に括弧理由がない",
                precheck_doc("| p95 | 未確認 | ログ: 対象外 (docs のみ) |"),
            ),
            (
                false,
                "表の | 区切りで 1 つ目に括弧理由がなく 2 つ目だけある",
                precheck_doc("| p95 | 未確認 | 対象外 (docs のみ) |"),
            ),
            (false, "理由=なし", precheck_doc("- p95: 未確認 (理由=なし)")),
            (false, "理由無し", precheck_doc("- p95: 未確認 (理由無し)")),
            (false, "理由は無し", precheck_doc("- p95: 未確認 (理由は無し)")),
            (false, "不明", precheck_doc("- p95: 未確認 (不明)")),
            (
                false,
                "1 つ目に括弧理由があり 2 つ目にない",
                precheck_doc("- p95: 未確認 (stg にメトリクスが無い) / ログ: 対象外"),
            ),
            (
                false,
                "1 つ目に括弧理由があり 2 つ目が なし",
                precheck_doc("- p95: 未確認 (stg にメトリクスが無い) / ログ: 対象外 (なし)"),
            ),
            (
                true,
                "1 行に 2 項目あり両方に括弧理由がある",
                precheck_doc("- p95: 未確認 (stg にメトリクスが無い) / ログ: 対象外 (docs のみ)"),
            ),
            (
                true,
                "1 行に 3 項目ありすべてに括弧理由がある",
                precheck_doc("- p95: 未確認 (stg にメトリクスが無い) / ログ: 対象外 (docs のみ) / ECS: 未確認 (未起動)"),
            ),
            (
                false,
                "1 行に 3 項目あり 3 つ目に括弧理由がない",
                precheck_doc("- p95: 未確認 (stg にメトリクスが無い) / ログ: 対象外 (docs のみ) / ECS: 未確認"),
            ),
            (false, "空の括弧", precheck_doc("- p95: 未確認 ()")),
            (false, "空白だけの括弧", precheck_doc("- p95: 未確認 (   )")),
            (false, "理由だけの括弧", precheck_doc("- p95: 未確認 (理由)")),
            (
                true,
                "全角括弧",
                precheck_doc("- p95: 未確認 （stg にメトリクスが無い）"),
            ),
            (
                false,
                "全角括弧の理由: なし",
                precheck_doc("- p95: 未確認 （理由: なし）"),
            ),
            (
                true,
                "状態語が行頭にある理由つき未確認",
                precheck_doc("未確認 (stg にメトリクスが無い)"),
            ),
            (false, "状態語が行頭にある理由なし", precheck_doc("未確認")),
            (
                false,
                "理由が状態語の前にある",
                precheck_doc("- p95: stg にメトリクスが無いため未確認"),
            ),
            (
                false,
                "括弧なしで後ろに理由",
                precheck_doc("- p95: 未確認 stg にメトリクスが無い"),
            ),
            (
                false,
                "閉じ括弧が欠けた未確認",
                precheck_doc("- p95: 未確認 (stg にメトリクスが無い"),
            ),
            (
                true,
                "ネストした括弧",
                precheck_doc("- 本番 DB: 対象外 (事前確認では本番 DB (prod) 接続が禁止されているため対象外)"),
            ),
            (
                false,
                "U+2028 in reason",
                precheck_doc("- p95: 未確認 (理由\u{2028}なし)"),
            ),
            (
                false,
                "U+2028 before close paren",
                precheck_doc("- p95: 未確認 (stg 確認\u{2028})"),
            ),
            (
                false,
                "U+2028 between status and paren",
                precheck_doc("- p95: 未確認\u{2028}(stg にメトリクスが無い)"),
            ),
            (
                true,
                "同名の事前確認節: 空の後に完全",
                format!("{}\n{PRECHECK_H}\n{PRECHECK_H}\n- 変更前の値: エラー率 0.2%", base()),
            ),
            (
                true,
                "同名の事前確認節: 完全の後に空",
                format!("{}\n{PRECHECK_H}\n- 変更前の値: エラー率 0.2%\n{PRECHECK_H}", base()),
            ),
            (
                false,
                "同名の事前確認節: 理由なしの後に完全",
                format!("{}\n{PRECHECK_H}\n- 未確認\n{PRECHECK_H}\n- 変更前の値: エラー率 0.2%", base()),
            ),
            (
                false,
                "同名の事前確認節: 完全の後に理由なし",
                format!("{}\n{PRECHECK_H}\n- 変更前の値: エラー率 0.2%\n{PRECHECK_H}\n- 未確認", base()),
            ),
            // F1: normalize_reason
            (false, "F1: (**なし**)", precheck_doc("- p95: 未確認 (**なし**)")),
            (false, "F1: (`なし`)", precheck_doc("- p95: 未確認 (`なし`)")),
            (false, "F1: (「なし」)", precheck_doc("- p95: 未確認 (「なし」)")),
            (false, "F1: (なし！)", precheck_doc("- p95: 未確認 (なし！)")),
            (false, "F1: (不明？)", precheck_doc("- p95: 未確認 (不明？)")),
            (false, "F1: (理由: なし!)", precheck_doc("- p95: 未確認 (理由: なし!)")),
            (false, "F1: (特にない)", precheck_doc("- p95: 未確認 (特にない)")),
            (false, "F1: (該当無い)", precheck_doc("- p95: 未確認 (該当無い)")),
            (false, "F1: (特に理由なし)", precheck_doc("- p95: 未確認 (特に理由なし)")),
            (false, "F1: (理由ナシ)", precheck_doc("- p95: 未確認 (理由ナシ)")),
            (false, "F1: (りゆうなし)", precheck_doc("- p95: 未確認 (りゆうなし)")),
            (false, "F1: (理由: 理由: なし)", precheck_doc("- p95: 未確認 (理由: 理由: なし)")),
            (false, "F1: (理由: 理由)", precheck_doc("- p95: 未確認 (理由: 理由)")),
            (false, "F1: (なしですです)", precheck_doc("- p95: 未確認 (なしですです)")),
            (false, "F1: (未確認)", precheck_doc("- p95: 未確認 (未確認)")),
            (false, "F1: (対象外)", precheck_doc("- ログ: 対象外 (対象外)")),
            (false, "F1: zero-width inside なし", precheck_doc("- p95: 未確認 (な\u{200b}し)")),
            (false, "F1: fullwidth TODO", precheck_doc("- p95: 未確認 (ＴＯＤＯ)")),
            (false, "F1: fullwidth N/A", precheck_doc("- p95: 未確認 (Ｎ／Ａ)")),
            (false, "F1: prolonged sound mark", precheck_doc("- p95: 未確認 (ー)")),
            (true, "F1 ok: 無いです", precheck_doc("- p95: 未確認 (stg にメトリクスが無いです)")),
            (true, "F1 ok: docs のみです", precheck_doc("- ログ: 対象外 (docs のみです)")),
            (true, "F1 ok: 変更なし", precheck_doc("- ログ: 対象外 (変更なし)")),
            (true, "F1 ok: API エラー", precheck_doc("- p95: 未確認 (API エラーで取得不可)")),
            // F2: extract_paren
            (
                false,
                "F2: table cell boundary |",
                precheck_doc("| p95 | 未確認 ( | ログ | 対象外 |) |"),
            ),
            (
                false,
                "F2: code span paren",
                precheck_doc("- p95: 未確認 (stg 確認 `(`) / ログ: 対象外 / メモ:)"),
            ),
            (
                false,
                "F2: multi-backtick code span paren",
                precheck_doc("- p95: 未確認 (stg 確認 ``(``) / ログ: 対象外 / メモ:)"),
            ),
            (
                true,
                "F2 ok: code span paren with valid reason",
                precheck_doc("- p95: 未確認 (stg 確認 `(`)"),
            ),
            // F3: line splitting & Cf
            (
                false,
                "F3: U+2028 does not split quote",
                precheck_doc("> 引用\u{2028}- 結果 pass"),
            ),
            (
                false,
                "F3: U+2029 does not split quote",
                format!("{SECTION_H}\n{EXPECTED_H}\n> 引用\u{2029}{OBS}\n{COMPARISON_H}\n{METRICS}\n{PRECHECK_H}\n- 結果 pass"),
            ),
            (
                false,
                "F3: VT does not split quote",
                format!("{SECTION_H}\n{EXPECTED_H}\n> 引用\x0b{OBS}\n{COMPARISON_H}\n{METRICS}\n{PRECHECK_H}\n- 結果 pass"),
            ),
            (
                false,
                "F3: FF does not split quote",
                format!("{SECTION_H}\n{EXPECTED_H}\n> 引用\x0c{OBS}\n{COMPARISON_H}\n{METRICS}\n{PRECHECK_H}\n- 結果 pass"),
            ),
            (
                false,
                "F3: NEL does not split quote",
                format!("{SECTION_H}\n{EXPECTED_H}\n> 引用\u{0085}{OBS}\n{COMPARISON_H}\n{METRICS}\n{PRECHECK_H}\n- 結果 pass"),
            ),
            (
                true,
                "F3 ok: CRLF",
                format!("{SECTION_H}\r\n{EXPECTED_H}\r\n{OBS}\r\n{COMPARISON_H}\r\n{METRICS}\r\n{PRECHECK_H}\r\n- 結果 pass\r\n"),
            ),
            (
                true,
                "F3 ok: CR",
                format!("{SECTION_H}\r{EXPECTED_H}\r{OBS}\r{COMPARISON_H}\r{METRICS}\r{PRECHECK_H}\r- 結果 pass\r"),
            ),
            (false, "F3: U+200B in status", precheck_doc("- p95: 未\u{200b}確認")),
            (false, "F3: U+200C in status", precheck_doc("- p95: 未\u{200c}確認")),
            (false, "F3: U+200D in status", precheck_doc("- p95: 対\u{200d}象外")),
            (false, "F3: U+FEFF in status", precheck_doc("- p95: 未\u{feff}確認")),
            (false, "F3: U+00AD in status", precheck_doc("- p95: 未\u{00ad}確認")),
            (false, "F3: &#8203; in status", precheck_doc("- p95: 未&#8203;確認")),
            (false, "F3: U+2028 in status", precheck_doc("- p95: 未\u{2028}確認")),
            // F4: nested & quoted
            (
                false,
                "F4: 4-space child reasonless",
                precheck_doc("- 確認項目:\n    - p95: 未確認\n    - ログ: 対象外"),
            ),
            (
                false,
                "F4: tab child reasonless",
                precheck_doc("- 結果: pass\n\t- p95: 未確認"),
            ),
            (
                false,
                "F4: quoted child reasonless",
                precheck_doc("- 結果: pass\n> - ログ: 対象外"),
            ),
            (false, "F4: 4-space alone not filled", precheck_doc("    - 結果: pass")),
            (false, "F4: quote alone not filled", precheck_doc("> - 結果: pass")),
            (
                true,
                "F4 ok: parent filled & child valid",
                precheck_doc("- 結果: pass\n    - p95: 未確認 (stg にメトリクスが無い)"),
            ),
            (
                true,
                "F4 ok: 4-space in expected ignored",
                format!("{SECTION_H}\n{EXPECTED_H}\n{OBS}\n    - 未確認\n{COMPARISON_H}\n{METRICS}\n{PRECHECK_H}\n- 結果: pass"),
            ),
            // F5: markdown_lines state machine
            (
                true,
                "F5: --> followed by backticks does not open fence; next line opens fence",
                precheck_doc("- a: 結果 pass\n<!--\n-->```\ncode\n```\n- p95: 未確認"),
            ),
            (
                false,
                "F5: info with backticks does not open fence",
                precheck_doc("- a: 結果 pass\n```foo```\n- p95: 未確認"),
            ),
            // F7
            (false, "F7: なしです", precheck_doc("- p95: 未確認 (なしです)")),
            (false, "F7: 不明です", precheck_doc("- p95: 未確認 (不明です)")),
            (false, "F7: ない", precheck_doc("- p95: 未確認 (ない)")),
            (false, "F7: 無い", precheck_doc("- p95: 未確認 (無い)")),
            (false, "F7: 理由がない", precheck_doc("- p95: 未確認 (理由がない)")),
            (false, "F7: 理由がなし", precheck_doc("- p95: 未確認 (理由がなし)")),
            (false, "F7: 単独行 特に無し", precheck_doc("- 特に無し")),
            (false, "F7: 単独行 該当無し", precheck_doc("- 該当無し")),
            (false, "F7: 括弧 特に無し", precheck_doc("- p95: 未確認 (特に無し)")),
            (false, "F7: 括弧 該当無し", precheck_doc("- ログ: 対象外 (該当無し)")),
            (true, "F7: tab before paren", precheck_doc("- p95: 未確認\t(stg にメトリクスが無い)")),
            (true, "F7: ideographic space before paren", precheck_doc("- p95: 未確認\u{3000}(stg にメトリクスが無い)")),
            (true, "F7: NBSP before paren", precheck_doc("- p95: 未確認\u{00a0}(stg にメトリクスが無い)")),
            (true, "F7: zero spaces before paren", precheck_doc("- p95: 未確認(stg にメトリクスが無い)")),
            (true, "F7: mixed parens ( )", precheck_doc("- p95: 未確認 (stg にメトリクスが無い）")),
            (true, "F7: mixed parens （ )", precheck_doc("- p95: 未確認 （stg にメトリクスが無い)")),
            (false, "F7: punctuation only ???", precheck_doc("- p95: 未確認 (???)")),
            // F8
            (false, "F8: 単独行 不明", precheck_doc("- 不明")),
            (false, "F8: 単独行 理由なし", precheck_doc("- 理由なし")),
            (false, "F8: 単独行 ない", precheck_doc("- ない")),
            (false, "F8: 単独行 無い", precheck_doc("- 無い")),
            (false, "F8: 単独行 なしです", precheck_doc("- なしです")),
            (false, "F8: 結果: empty", precheck_doc("- 結果:")),
            (false, "F8: 結果: placeholder", precheck_doc("- 結果: なし")),
            (false, "F8: 変更前の値: empty", precheck_doc("- 変更前の値:")),
            (false, "F8: 変更前の値: placeholder", precheck_doc("- 変更前の値: 未記入")),
            (true, "F8 ok: - 結果 pass", precheck_doc("- 結果 pass")),
            (true, "F8 ok: 手元の再現は pass", precheck_doc("手元の再現は pass")),
            // R1-R6
            (false, "R1: -->```", precheck_doc("- a: 結果 pass\n<!--\n-->```\n- p95: 未確認")),
            (false, "R1: -->~~~", precheck_doc("- a: 結果 pass\n<!--\n-->~~~\n- p95: 未確認")),
            (false, "R1: ```foo-->", precheck_doc("- a: 結果 pass\n<!--\n```foo-->\n- p95: 未確認")),
            (false, "R2: U+2060 in status", precheck_doc("- p95: 未\u{2060}確認")),
            (false, "R2: &#8288; in status", precheck_doc("- p95: 未&#8288;確認")),
            (false, "R2: U+2060 in reason", precheck_doc("- p95: 未確認 (な\u{2060}し)")),
            (false, "R2: &#10; in reason", precheck_doc("- p95: 未確認 (なし&#10;)")),
            (false, "R2: &#13; in reason", precheck_doc("- p95: 未確認 (なし&#13;)")),
            (false, "R2: &#0; in reason", precheck_doc("- p95: 未確認 (なし&#0;)")),
            (false, "R2: &#10; in status", precheck_doc("- p95: 未&#10;確認")),
            (true, "R2 ok: &#9; in reason", precheck_doc("- p95: 未確認 (stg&#9;確認)")),
            (false, "R3: non-table \\)", precheck_doc("- p95: 未確認 (stg \\) / ログ: 対象外)")),
            (false, "R3: non-table \\) + (なし)", precheck_doc("- p95: 未確認 (stg \\) / ログ: 対象外 (なし))")),
            (true, "R3 ok: non-table pipe", precheck_doc("- p95: 未確認 (kubectl logs deploy/app | grep err で権限エラー)")),
            (true, "R3 ok: non-table code span pipe", precheck_doc("- p95: 未確認 (`kubectl logs deploy/app | grep err` で権限エラー)")),
            (true, "R3 ok: regex code span pipe", precheck_doc("- ログ: 対象外 (正規表現 `foo|bar` は変更していない)")),
            (true, "R3 ok: type code span pipe", precheck_doc("- 型: 対象外 (`string | null` の型定義のみ変更)")),
            (true, "R3 ok: table escaped backtick", precheck_doc("| p95 | 未確認 (typo \\` note) | OK |")),
            (true, "R3 ok: non-table unclosed backtick then pipe", precheck_doc("- p95: 未確認 (typo ` note) | メモ")),
            (false, "R3: table cell boundary |", precheck_doc("| p95 | 未確認 ( | ログ | 対象外 | ) |")),
            (false, "R3: non-table code span ( then 対象外", precheck_doc("- p95: 未確認 (stg 確認 `(`) / ログ: 対象外 / メモ :)")),
            (false, "R3: table code span unescaped |", precheck_doc("| p95 | 未確認 (`a | ログ | 対象外 | b`) |")),
            (true, "R3 ok: table escaped \\|", precheck_doc("| p95 | 未確認 (a \\| b の理由) |")),
            (true, "R3 ok: table code span escaped \\|", precheck_doc("| p95 | 未確認 (`a \\| b` の理由) |")),
            (false, "R3: table \\\\|", precheck_doc("| p95 | 未確認 (a \\\\| ログ: 対象外) |")),
            (true, "R3 ok: non-table \\\\)", precheck_doc("- p95: 未確認 (stg \\\\)")),
            (false, "R4: 特に理由無し", precheck_doc("- p95: 未確認 (特に理由無し)")),
            (false, "R4: 特に理由ない", precheck_doc("- p95: 未確認 (特に理由ない)")),
            (false, "R4: 特に理由無い", precheck_doc("- p95: 未確認 (特に理由無い)")),
            (false, "R4: 特に理由はない", precheck_doc("- p95: 未確認 (特に理由はない)")),
            (false, "R4: 理由はありません", precheck_doc("- p95: 未確認 (理由はありません)")),
            (false, "R4: ありません", precheck_doc("- p95: 未確認 (ありません)")),
            (false, "R4: りゆう無し", precheck_doc("- p95: 未確認 (りゆう無し)")),
            (true, "R4 ok: 特に変更なし", precheck_doc("- ログ: 対象外 (特に変更なし)")),
            (true, "R4 ok: エラーはありません", precheck_doc("- p95: 未確認 (エラーはありません)")),
            (false, "R5: multi-backtick uneven", precheck_doc("- p95: 未確認 (stg 確認 `` ` ( ``) / ログ: 対象外 / メモ :)")),
            (true, "R5 ok: multi-backtick uneven", precheck_doc("- p95: 未確認 (stg 確認 `` ` ( ``)")),
            (false, "R5: table \\)", precheck_doc("| p95 | 未確認 (stg \\) / ログ: 対象外) |")),
            (true, "R5 ok: non-table escaped backtick", precheck_doc("- p95: 未確認 (typo \\` note)")),
            (false, "R5: trailing U+2029", precheck_doc("- p95: 未確認 (stg 確認)\u{2029}")),
            (false, "R5: trailing VT", precheck_doc("- p95: 未確認 (stg 確認)\x0b")),
            (false, "R5: trailing FF", precheck_doc("- p95: 未確認 (stg 確認)\x0c")),
            (false, "R5: trailing U+0085", precheck_doc("- p95: 未確認 (stg 確認)\u{0085}")),
            (false, "R5: indented quote not filled", precheck_doc("  > - 結果: pass")),
            (false, "R5: indented quote reasonless", precheck_doc("- 結果: pass\n  > - p95: 未確認")),
            (false, "R5: quote stripped table", precheck_doc("- 結果: pass\n  > | p95 | 未確認 ( | ログ | 対象外 | ) |")),
            (
                false,
                "R5: indented quote in expected",
                format!("{SECTION_H}\n{EXPECTED_H}\n  > {OBS}\n{COMPARISON_H}\n{METRICS}\n{PRECHECK_H}\n- 結果: pass"),
            ),
            (false, "R5: (該当ない)", precheck_doc("- p95: 未確認 (該当ない)")),
            (false, "R5: - 該当ない", precheck_doc("- 該当ない")),
            (false, "R6: trailing U+2028", precheck_doc("- p95: 未確認 (stg 確認)\u{2028}")),
            (false, "R6: closing fence with NBSP", format!("```\ncode\n```\u{00a0}\n{}", valid())),
            // S-1, S-3, R4-d3
            (true, "S-1 ok: table unclosed backtick next cell", precheck_doc("| p95 | 未確認 (typo ` note) | OK |")),
            (true, "S-1 ok: table unclosed backtick", precheck_doc("| p95 | 未確認 (typo ` note) |")),
            (false, "S-1: table unclosed backtick closes paren early", precheck_doc("| p95 | 未確認 (`a ) | ログ | 対象外 | `) |")),
            (false, "S-3: 2 code spans 3 backticks", precheck_doc("- p95: 未確認 (stg 確認 `` ``` ( ``) / ログ: 対象外 / メモ :)")),
            (false, "S-3: U+0008", precheck_doc("- p95: 未確認 (stg\x08確認)")),
            (false, "S-3: table code span \\\\|", precheck_doc("| p95 | 未確認 (`a \\\\| ログ: 対象外`) |")),
            (true, "S-3 ok: table code span trailing \\", precheck_doc("| p95 | 未確認 (`a\\`) |")),
            (false, "S-3: table code span trailing \\ closes span", precheck_doc("| p95 | 未確認 (`a\\`) / ログ: 対象外 / メモ `) |")),
            (false, "R4-d3: non-table \\`", precheck_doc("- p95: 未確認 (typo \\` ) / ログ: 対象外 / メモ \\`)")),
            (false, "R4-d3: table code span \\|", precheck_doc("| p95 | 未確認 (`a \\| (`) / ログ: 対象外 / メモ ) |")),
            (true, "R4-d3 ok: table code span \\| (", precheck_doc("| p95 | 未確認 (`a \\| (` の理由) |")),
            (false, "R4-d3: non-table code span |", precheck_doc("- p95: 未確認 (`foo | (`) / ログ: 対象外 / メモ )")),
            (true, "R4-d3 ok: non-table code span | (", precheck_doc("- p95: 未確認 (`foo | (` の理由)")),
            // 結果・変更前の値の括弧付き値
            (true, "label-paren: 結果: (HTTP 200)", precheck_doc("- 結果: (HTTP 200)")),
            (true, "label-paren: 変更前の値: (0.2%)", precheck_doc("- 変更前の値: (0.2%)")),
            (true, "label-paren: 結果: （HTTP 200）", precheck_doc("- 結果: （HTTP 200）")),
            (true, "label-paren: 変更前の値: （0.2%）", precheck_doc("- 変更前の値: （0.2%）")),
            (true, "label-paren: table cell paren values", precheck_doc("| p95 | 結果: (HTTP 200) | 変更前の値: (0.2%) |")),
            (true, "label-paren: 結果: (HTTP 200) を確認", precheck_doc("- 結果: (HTTP 200) を確認")),
            (true, "label-paren: 変更前の値: (0.2%) から推移", precheck_doc("- 変更前の値: (0.2%) から推移")),
            (true, "label-paren: 結果: HTTP (200)", precheck_doc("- 結果: HTTP (200)")),
            (true, "label-paren: 変更前の値: 0.2% (エラー率)", precheck_doc("- 変更前の値: 0.2% (エラー率)")),
            (true, "label-paren: normal values", precheck_doc("- 結果: HTTP 200\n- 変更前の値: 0.2%")),
            (false, "label-paren: 結果: ()", precheck_doc("- 結果: ()")),
            (false, "label-paren: 変更前の値: (未記入)", precheck_doc("- 変更前の値: (未記入)")),
        ];

        for (want, name, body) in cases {
            assert_eq!(has_confirmation(&body), want, "case failed: {name}");
        }
    }

    #[test]
    fn nfkc_and_html_unescape_edge_cases() {
        assert_eq!(nfkc("ＴＯＤＯ"), "TODO");
        assert_eq!(nfkc("Ｎ／Ａ"), "N/A");
        assert_eq!(nfkc("\u{1100}\u{1161}\u{11A8}"), "각");
        assert_eq!(nfkc("e\u{0301}"), "é");
        assert_eq!(html_unescape("&nbsp;"), "\u{00a0}");
        assert_eq!(html_unescape("&#8203;"), "\u{200b}");
        assert_eq!(html_unescape("&#0;"), "\u{fffd}");
        assert_eq!(html_unescape("&#x10ffff;"), "");
        assert_eq!(html_unescape("&#x110000;"), "\u{fffd}");
    }
}
