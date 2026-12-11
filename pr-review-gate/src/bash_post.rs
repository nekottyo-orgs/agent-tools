//! `hooks/_shared/github-post-body.sh` のうち `gh pr create` の本文取得・
//! コマンド解析・repo/cwd/draft 解決に必要な処理の移植。

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{ErrorKind, Read};
use std::path::Path;
use std::sync::OnceLock;

use regex::Regex;

use crate::cmdpos::{consume_backtick_end, consume_subst_end, extract_first_segment_and_prefix};

pub const GH_POST_PREFIX: &str = r"(^|[^[:alnum:]_.-])gh([[:space:]]+-[^[:space:]]+([[:space:]]+[^-][^[:space:]]*)?)*[[:space:]]+";

pub const CREATE_VALUE_FLAGS: &[&str] = &[
    "-a",
    "--assignee",
    "--attach",
    "-B",
    "--base",
    "-b",
    "--body",
    "-F",
    "--body-file",
    "-H",
    "--head",
    "--hostname",
    "-l",
    "--label",
    "-m",
    "--milestone",
    "-p",
    "--project",
    "--recover",
    "-R",
    "--repo",
    "-r",
    "--reviewer",
    "-T",
    "--template",
    "-t",
    "--title",
];

pub const EDIT_VALUE_FLAGS: &[&str] = &[
    "--add-assignee",
    "--add-label",
    "--add-project",
    "--add-reviewer",
    "--attach",
    "-B",
    "--base",
    "-b",
    "--body",
    "-F",
    "--body-file",
    "--hostname",
    "-m",
    "--milestone",
    "--remove-assignee",
    "--remove-label",
    "--remove-project",
    "--remove-reviewer",
    "-R",
    "--repo",
    "-t",
    "--title",
];

fn re(cell: &'static OnceLock<Regex>, pattern: &str) -> &'static Regex {
    cell.get_or_init(|| Regex::new(pattern).expect("static regex"))
}

fn var_ref_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    re(
        &R,
        r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)",
    )
}

/// Whether the `|` at `chars[i]` is the second half of a `>|`
/// force-clobber redirection rather than a pipeline operator:
/// directly preceded by an unescaped `>` that is not itself preceded
/// by another `>` (`>>|` is append + pipe).
fn force_clobber_pipe_at(chars: &[char], i: usize) -> bool {
    if i == 0 || chars[i - 1] != '>' || (i >= 2 && chars[i - 2] == '>') {
        return false;
    }
    // An odd run of backslashes escapes the `>`.
    let mut backslashes = 0usize;
    let mut j = i - 1;
    while j > 0 && chars[j - 1] == '\\' {
        backslashes += 1;
        j -= 1;
    }
    backslashes.is_multiple_of(2)
}

/// 単純コマンド文字列をシェル引数トークンへ分解する (`_gh_post_tokenize` の移植)。
pub fn tokenize(s: &str) -> Vec<String> {
    let chars: Vec<char> = s.chars().collect();
    let len = chars.len();
    let mut tokens = Vec::new();
    let mut q: Option<char> = None;
    let mut tok = String::new();
    let mut pre_q = String::new();
    let mut in_q = String::new();
    let mut has = false;
    let mut i = 0;

    while i < len {
        let c = chars[i];
        if let Some(quote) = q {
            if quote == '\'' {
                if c == '\'' {
                    tok = format!("{pre_q}{in_q}");
                    q = None;
                    pre_q.clear();
                    in_q.clear();
                } else {
                    in_q.push(c);
                }
            } else if c == '\\' && i + 1 < len {
                let next = chars[i + 1];
                if next == '\n' {
                    i += 1;
                } else if matches!(next, '"' | '\\' | '$' | '`') {
                    in_q.push(next);
                    i += 1;
                } else {
                    in_q.push(c);
                    in_q.push(next);
                    i += 1;
                }
            } else if c == '$' && matches!(chars.get(i + 1), Some('(') | Some('{')) {
                // Keep substitutions as one word; nested quotes stay inside.
                let end = consume_subst_end(&chars, i);
                in_q.extend(&chars[i..end]);
                i = end.saturating_sub(1);
            } else if c == '`' {
                let end = consume_backtick_end(&chars, i);
                in_q.extend(&chars[i..end]);
                i = end.saturating_sub(1);
            } else if c == '"' {
                tok = format!("{pre_q}{in_q}");
                q = None;
                pre_q.clear();
                in_q.clear();
            } else {
                in_q.push(c);
            }
        } else {
            match c {
                '\\' => {
                    if i + 1 < len {
                        let next = chars[i + 1];
                        i += 1;
                        if next != '\n' {
                            tok.push(next);
                            has = true;
                        }
                    } else {
                        tok.push(c);
                        has = true;
                    }
                }
                '|' if force_clobber_pipe_at(&chars, i) => {
                    tok.push(c);
                    has = true;
                }
                ' ' | '\t' | '\n' | '\r' | ';' | '&' | '|' => {
                    if has {
                        tokens.push(std::mem::take(&mut tok));
                        has = false;
                    }
                }
                '#' if !has => {
                    while i + 1 < len && chars[i + 1] != '\n' {
                        i += 1;
                    }
                }
                '"' | '\'' => {
                    q = Some(c);
                    pre_q = std::mem::take(&mut tok);
                    in_q.clear();
                    has = true;
                }
                '$' if matches!(chars.get(i + 1), Some('(') | Some('{')) => {
                    // One top-level word token; inner `--` etc. stays inside.
                    let end = consume_subst_end(&chars, i);
                    tok.extend(&chars[i..end]);
                    has = true;
                    i = end.saturating_sub(1);
                }
                '<' | '>' if chars.get(i + 1) == Some(&'(') => {
                    // Process substitution <(...) / >(...): one word
                    // component, with the same boundary rules as the
                    // slicer (the `<`/`>` must directly precede `(`).
                    // A real top-level `--` after it stays effective
                    // because the token scan resumes after the `)`.
                    let end = consume_subst_end(&chars, i);
                    tok.extend(&chars[i..end]);
                    has = true;
                    i = end.saturating_sub(1);
                }
                '`' => {
                    let end = consume_backtick_end(&chars, i);
                    tok.extend(&chars[i..end]);
                    has = true;
                    i = end.saturating_sub(1);
                }
                _ => {
                    tok.push(c);
                    has = true;
                }
            }
        }
        i += 1;
    }
    if let Some(quote) = q {
        tok = format!("{pre_q}{quote}{in_q}");
    }
    if has {
        tokens.push(tok);
    }
    tokens
}

/// トークン列から指定フラグの最初の値を取り出す (`--flag val` / `--flag=val`)。
pub fn extract_flag_value(cmd: &str, flag: &str) -> String {
    let tokens = tokenize(cmd);
    let eq_prefix = format!("{flag}=");
    for i in 0..tokens.len() {
        let tok = &tokens[i];
        if tok == flag {
            return tokens.get(i + 1).cloned().unwrap_or_default();
        }
        if let Some(rest) = tok.strip_prefix(&eq_prefix) {
            return rest.to_string();
        }
    }
    String::new()
}

/// 指定されたいずれかのフラグが実トークンとして含まれるか。
pub fn has_any_flag(cmd: &str, flags: &[&str]) -> bool {
    let tokens = tokenize(cmd);
    for tok in &tokens {
        for f in flags {
            if tok == f || (tok.starts_with(f) && tok[f.len()..].starts_with('=')) {
                return true;
            }
        }
    }
    false
}

/// 相対パス・`~` を基準ディレクトリで解決する。
pub fn resolve_path(path: &str, cwd: &str, home: &str) -> String {
    if path == "~" {
        return home.to_string();
    }
    if let Some(rest) = path.strip_prefix("~/") {
        return format!("{home}/{rest}");
    }
    if path.starts_with('/') {
        return path.to_string();
    }
    if !cwd.is_empty() {
        return format!("{cwd}/{path}");
    }
    path.to_string()
}

/// `$NAME` / `${NAME}` を prefix の単独代入と HOME / TMPDIR から展開する。
pub fn expand_assigned_vars(value: &str, prefix: &str, home: &str, tmpdir: &str) -> String {
    let mut current = value.to_string();
    let mut seen: HashSet<String> = HashSet::new();
    for _ in 0..8 {
        let Some(caps) = var_ref_re().captures(&current) else {
            break;
        };
        let tok = caps.get(0).unwrap().as_str().to_string();
        let name = caps
            .get(1)
            .or_else(|| caps.get(2))
            .unwrap()
            .as_str()
            .to_string();
        if !seen.insert(name.clone()) {
            break;
        }
        let escaped_name = regex::escape(&name);
        let assign_count_re = Regex::new(&format!(r"(^|[^[:alnum:]_]){escaped_name}=")).unwrap();
        let n: usize = prefix
            .split('\n')
            .map(|line| assign_count_re.find_iter(line).count())
            .sum();

        let lit: String = if n == 0 {
            let env_val = match name.as_str() {
                "HOME" => home,
                "TMPDIR" => tmpdir,
                _ => break,
            };
            if env_val.is_empty() {
                break;
            }
            env_val.to_string()
        } else if n == 1 {
            let for_read_re = Regex::new(&format!(
                r"(^|[[:space:]])(for|read)([[:space:]].*)?[[:space:]]{escaped_name}([[:space:];]|$)"
            ))
            .unwrap();
            if prefix.split('\n').any(|line| for_read_re.is_match(line)) {
                break;
            }
            let assign_val_re = Regex::new(&format!(
                r#"(^|.*[[:space:];&|])(export[[:space:]]+)?{escaped_name}=("([^"`]*)"|'([^']*)'|([^[:space:];&|"'`()]+))([[:space:];&|]|$).*"#
            ))
            .unwrap();
            let found = prefix.split('\n').find_map(|line| {
                let c = assign_val_re.captures(line)?;
                c.get(4)
                    .or_else(|| c.get(5))
                    .or_else(|| c.get(6))
                    .map(|m| m.as_str().to_string())
            });
            let Some(val) = found else {
                break;
            };
            if val.contains("$(") || val.contains('`') || val.is_empty() {
                break;
            }
            val
        } else {
            break;
        };

        current = current.replacen(&tok, &lit, 1);
    }
    current
}

/// 直書きの値が hook から読める形か。
pub fn inline_readable(value: &str) -> bool {
    !(value.is_empty()
        || value.starts_with('"')
        || value.starts_with('\'')
        || value.contains('$')
        || value.starts_with("<<"))
}

/// `gh` より前のコマンド列の `cd <dir>` を解決して基準ディレクトリを返す。
pub fn effective_cwd(prefix: &str, cur: &str, home: &str, tmpdir: &str) -> String {
    if prefix.chars().all(|c| c.is_whitespace()) {
        return cur.to_string();
    }
    let chars: Vec<char> = prefix.chars().collect();
    let len = chars.len();
    let mut stmts: Vec<String> = Vec::new();
    let mut q: Option<char> = None;
    let mut seg = String::new();
    let mut i = 0;

    while i < len {
        let c = chars[i];
        if let Some(quote) = q {
            if quote == '"' && c == '\\' && i + 1 < len {
                seg.push(c);
                seg.push(chars[i + 1]);
                i += 2;
                continue;
            } else if c == quote {
                q = None;
            }
            seg.push(c);
        } else {
            match c {
                '"' | '\'' => {
                    q = Some(c);
                    seg.push(c);
                }
                '\\' => {
                    if i + 1 < len {
                        seg.push(c);
                        seg.push(chars[i + 1]);
                        i += 2;
                        continue;
                    }
                    seg.push(c);
                }
                '|' if seg.ends_with('>') && !seg.ends_with(">>") && !seg.ends_with("\\>") => {
                    seg.push(c);
                }
                ';' | '&' | '|' | '\n' => {
                    if !seg.chars().all(|ch| ch.is_whitespace()) {
                        stmts.push(std::mem::take(&mut seg));
                    } else {
                        seg.clear();
                    }
                }
                _ => seg.push(c),
            }
        }
        i += 1;
    }
    if !seg.chars().all(|ch| ch.is_whitespace()) {
        stmts.push(seg);
    }

    let mut current = cur.to_string();
    for stmt in stmts {
        let tokens = tokenize(&stmt);
        if tokens.is_empty() {
            continue;
        }
        match tokens[0].as_str() {
            "if" | "for" | "while" | "until" | "case" | "(" | "{" => {
                return cur.to_string();
            }
            "cd" => {
                let mut idx = 1usize;
                while idx < tokens.len() {
                    match tokens[idx].as_str() {
                        "-P" | "-L" => idx += 1,
                        "--" => {
                            idx += 1;
                            break;
                        }
                        _ => break,
                    }
                }
                let raw_target = if idx >= tokens.len() {
                    home.to_string()
                } else {
                    tokens[idx].clone()
                };
                if raw_target == "-" {
                    return cur.to_string();
                }
                let target = expand_assigned_vars(&raw_target, prefix, home, tmpdir);
                if !inline_readable(&target) {
                    return cur.to_string();
                }
                current = resolve_path(&target, &current, home);
            }
            _ => {}
        }
    }
    current
}

fn skip_gh_flags(tokens: &[String], mut idx: usize) -> usize {
    while idx < tokens.len() {
        let tok = tokens[idx].as_str();
        if tok == "-R" || tok == "--repo" || tok == "--hostname" {
            idx += 2;
        } else if tok.starts_with('-') {
            idx += 1;
        } else {
            break;
        }
    }
    idx
}

/// 実行位置にある `gh` コマンドの種別 (`"pr create"` 等) を返す。
pub fn cmd_kind(cmd: &str) -> Option<String> {
    let pattern = format!(r"{GH_POST_PREFIX}(pr|issue|release|api)([[:space:]]|$)");
    let (seg, _) = extract_first_segment_and_prefix(cmd, &pattern)?;
    let tokens = tokenize(&seg);
    let gh_pos = tokens.iter().position(|t| t == "gh")?;
    let group_pos = skip_gh_flags(&tokens, gh_pos + 1);
    let group = tokens.get(group_pos)?.as_str();
    match group {
        "api" => Some("api".to_string()),
        "pr" | "issue" | "release" => {
            let sub_pos = skip_gh_flags(&tokens, group_pos + 1);
            let sub = tokens.get(sub_pos)?.as_str();
            let norm_sub = if group == "pr" && sub == "new" {
                "create"
            } else {
                sub
            };
            Some(format!("{group} {norm_sub}"))
        }
        _ => None,
    }
}

/// 実行位置の `gh` から、その単純コマンドの終わりまで `(seg, prefix)` を返す。
pub fn cmd_segment_and_prefix(cmd: &str) -> (String, String) {
    let pattern = format!(r"{GH_POST_PREFIX}(pr|issue|release|api)([[:space:]]|$)");
    extract_first_segment_and_prefix(cmd, &pattern)
        .unwrap_or_else(|| (cmd.to_string(), String::new()))
}

fn is_short_value_flag(ch: char, value_flags: &[&str]) -> bool {
    ch.is_ascii()
        && value_flags
            .iter()
            .any(|f| f.len() == 2 && f.as_bytes()[0] == b'-' && f.as_bytes()[1] == ch as u8)
}

/// トークン列から `long_flag` / `short_flag` の値を出現順に抽出する。
/// 他の値を取るフラグ (`value_flags`) や結合短縮フラグ (`-fr`, `-fd=false`) を正確に扱う。
pub fn extract_flag_values_tokenized(
    seg: &str,
    long_flag: &str,
    short_flag: Option<&str>,
    value_flags: &[&str],
) -> Vec<String> {
    let tokens = tokenize(seg);
    let long_eq = if long_flag.is_empty() {
        None
    } else {
        Some(format!("{long_flag}="))
    };
    let target_short = short_flag
        .and_then(|sf| sf.strip_prefix('-'))
        .and_then(|s| {
            let mut cs = s.chars();
            let c = cs.next()?;
            cs.next().is_none().then_some(c)
        });
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < tokens.len() {
        let tok = tokens[i].as_str();
        if tok == "--" {
            break;
        }
        if !long_flag.is_empty() && tok == long_flag {
            if let Some(val) = tokens.get(i + 1) {
                out.push(val.clone());
                i += 2;
                continue;
            }
            break;
        }
        if let Some(prefix) = long_eq.as_deref() {
            if let Some(val) = tok.strip_prefix(prefix) {
                out.push(val.to_string());
                i += 1;
                continue;
            }
        }
        if value_flags.contains(&tok) && tok.starts_with("--") {
            i += 2;
            continue;
        }
        if tok.starts_with('-') && !tok.starts_with("--") && tok.len() >= 2 {
            let cluster = &tok[1..];
            let mut step = 1usize;
            for (off, ch) in cluster.char_indices() {
                let rest = &cluster[off + ch.len_utf8()..];
                if target_short == Some(ch) {
                    if rest.is_empty() {
                        if let Some(val) = tokens.get(i + 1) {
                            out.push(val.clone());
                        }
                        step = 2;
                    } else if let Some(val) = rest.strip_prefix('=') {
                        out.push(val.to_string());
                    } else {
                        out.push(rest.to_string());
                    }
                    break;
                }
                if is_short_value_flag(ch, value_flags) {
                    if rest.is_empty() {
                        step = 2;
                    }
                    break;
                }
                if rest.starts_with('=') {
                    break;
                }
            }
            i += step;
            continue;
        }
        i += 1;
    }
    out
}

fn has_escaped_newlines(body: &str) -> bool {
    !body.contains('\n') && body.matches("\\n").count() >= 2
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BashBodyResult {
    /// rc=0: 本文を取れた (`invalid_utf8` のときは `deploy_body_is_missing` 扱い)。
    Ok { body: String, invalid_utf8: bool },
    /// rc=1: 対象外。
    NotTarget,
    /// rc=2: 本文フラグはあるが読めない / JSON エスケープが残る。
    Unreadable { reason: String },
    /// rc=3: 書き込みだが散文を持たない。
    NoProse,
}

fn unreadable_reason(detail: &str, escaped_body: bool) -> String {
    let suffix = if detail.is_empty() {
        String::new()
    } else {
        format!(" [詳細: {detail}]")
    };
    if escaped_body {
        format!(
            "GitHub へ投稿する本文に、JSON 文字列用のエスケープが残っている (改行がリテラルの \\n のままで、実際の改行を 1 つも含まない)。本文中のリテラルの \\n を実際の改行へ戻し (jq -r で元の JSON から取り出すか、printf '%b' でエスケープを解く)、同じ投稿をやり直す。この gate に迂回路は無い。{suffix}"
        )
    } else {
        format!(
            "GitHub へ投稿する本文を hook が読めない形 (ヒアドキュメント・変数展開・stdin・複数行クォート・存在しないファイル) で渡している。本文を一度ファイルに書き出し、gh pr/issue は --body-file <path>、gh api は -F body=@<path> か --input <path> で渡してから、同じ投稿をやり直す。パスはリテラルで書く。変数を使うなら同じ呼び出しの中で gh より前にリテラルを 1 回だけ代入する (hook は展開前のコマンド文字列しか見られない)。gh issue/pr close の --comment はファイルを受け取れないので、gh issue/pr comment <番号> --body-file <path> で先に投稿してから、--comment を付けずに close する。この gate に迂回路は無い。{suffix}"
        )
    }
}

fn read_body_file(path_str: &str, eff_cwd: &str, home: &str) -> Result<(String, bool), String> {
    let resolved = resolve_path(path_str, eff_cwd, home);
    let path = Path::new(&resolved);
    let mut file = File::open(path)
        .map_err(|_| unreadable_reason(&format!("ファイルが読めない: {resolved}"), false))?;
    let mut bytes = Vec::new();
    if let Err(e) = file.read_to_end(&mut bytes) {
        if e.kind() == ErrorKind::IsADirectory || e.raw_os_error() == Some(21) {
            return Ok((String::new(), false));
        }
        // bash `cat "$path" 2>/dev/null || true` returns empty string on read error after `[ -r "$path" ]`.
        return Ok((String::new(), false));
    }
    // bash `[ ! -r "$path" ]` also fails if path exists? Wait: File::open succeeds iff readable.
    let _ = fs::metadata(path);
    match String::from_utf8(bytes) {
        // bash の $(cat "$path") と同じく末尾の連続する \n を除去する。
        Ok(s) => Ok((s.trim_end_matches('\n').to_string(), false)),
        Err(e) => {
            let lossy = String::from_utf8_lossy(e.as_bytes())
                .trim_end_matches('\n')
                .to_string();
            Ok((lossy, true))
        }
    }
}

/// `gh pr create` 用の `_gh_post_body_from_bash_regular` 移植。
pub fn extract_create_body(
    seg: &str,
    prefix: &str,
    cwd: &str,
    home: &str,
    tmpdir: &str,
) -> BashBodyResult {
    if !has_any_flag(
        seg,
        &[
            "--body",
            "-b",
            "--body-file",
            "-F",
            "--comment",
            "-c",
            "--notes",
            "-n",
            "--notes-file",
        ],
    ) {
        return BashBodyResult::NoProse;
    }

    let eff_cwd = effective_cwd(prefix, cwd, home, tmpdir);

    let mut file = extract_flag_value(seg, "--body-file");
    if file.is_empty() {
        file = extract_flag_value(seg, "--notes-file");
    }
    if file.is_empty() {
        file = extract_flag_value(seg, "-F");
    }

    let (body, invalid_utf8) = if !file.is_empty() {
        if file == "-" {
            return BashBodyResult::Unreadable {
                reason: unreadable_reason("stdin (-) は検査不可", false),
            };
        }
        let expanded = expand_assigned_vars(&file, prefix, home, tmpdir);
        if !inline_readable(&expanded) {
            return BashBodyResult::Unreadable {
                reason: unreadable_reason(
                    &format!("ファイルパスを展開できない: {expanded}"),
                    false,
                ),
            };
        }
        match read_body_file(&expanded, &eff_cwd, home) {
            Ok(res) => res,
            Err(reason) => return BashBodyResult::Unreadable { reason },
        }
    } else {
        // bash の value="$(gh_post_extract_flag_value ...)" と同じく末尾の連続する \n を除去する。
        let mut value = extract_flag_value(seg, "--body")
            .trim_end_matches('\n')
            .to_string();
        if value.is_empty() {
            value = extract_flag_value(seg, "-b")
                .trim_end_matches('\n')
                .to_string();
        }
        if value.is_empty() {
            value = extract_flag_value(seg, "--notes")
                .trim_end_matches('\n')
                .to_string();
        }
        if value.is_empty() {
            value = extract_flag_value(seg, "-n")
                .trim_end_matches('\n')
                .to_string();
        }
        if !inline_readable(&value) {
            return BashBodyResult::Unreadable {
                reason: unreadable_reason("直書き本文を展開・解釈できない", false),
            };
        }
        (value, false)
    };

    if body.is_empty() {
        return BashBodyResult::NoProse;
    }
    if has_escaped_newlines(&body) {
        return BashBodyResult::Unreadable {
            reason: unreadable_reason("改行なしでリテラルの \\n が 2 か所以上", true),
        };
    }
    BashBodyResult::Ok { body, invalid_utf8 }
}

fn parse_pflag_bool(val: &str) -> bool {
    matches!(val, "1" | "t" | "T" | "TRUE" | "true" | "True")
}

/// `gh pr create` のトークン列から `--draft` / `-d` (結合短縮フラグ含む) の最後の指定を読む。
pub fn is_draft_command(seg: &str) -> bool {
    let tokens = tokenize(seg);
    let mut draft = false;
    let mut i = 0usize;
    while i < tokens.len() {
        let token = tokens[i].as_str();
        if token == "--" {
            break;
        }
        if token == "--draft" {
            draft = true;
            i += 1;
            continue;
        }
        if let Some(val) = token.strip_prefix("--draft=") {
            draft = parse_pflag_bool(val);
            i += 1;
            continue;
        }
        if CREATE_VALUE_FLAGS.contains(&token) && token.starts_with("--") {
            i += 2;
            continue;
        }
        if token.starts_with('-') && !token.starts_with("--") && token.len() >= 2 {
            let cluster = &token[1..];
            let mut step = 1usize;
            for (off, ch) in cluster.char_indices() {
                let rest = &cluster[off + ch.len_utf8()..];
                if ch == 'd' {
                    if let Some(val) = rest.strip_prefix('=') {
                        draft = parse_pflag_bool(val);
                        break;
                    }
                    draft = true;
                    continue;
                }
                if is_short_value_flag(ch, CREATE_VALUE_FLAGS) {
                    if rest.is_empty() {
                        step = 2;
                    }
                    break;
                }
                if rest.starts_with('=') {
                    break;
                }
            }
            i += step;
            continue;
        }
        i += 1;
    }
    draft
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_draft_command_matches_shell_token_scan() {
        assert!(is_draft_command("gh pr create --draft=false --draft"));
        assert!(!is_draft_command("gh pr create --draft --draft=false"));
        assert!(!is_draft_command("gh pr create --draft=yes"));
        assert!(!is_draft_command(r#"gh pr create --title "x --draft""#));
        assert!(is_draft_command("gh pr create --draft false"));
        assert!(is_draft_command("gh pr create -d=false -d=true"));
        assert!(!is_draft_command("gh pr create -d=true -d=false"));
    }

    #[test]
    fn regression_round6_c_substitution_tokens_are_top_level_only() {
        assert!(is_draft_command(
            "gh pr create --title $(git log -1 --format=%s -- README.md) --draft"
        ));
        assert!(!is_draft_command("gh pr create --title $(printf --draft)"));
        assert_eq!(
            tokenize("gh pr create --title $(git log -1 --format=%s -- README.md) --draft"),
            vec![
                "gh",
                "pr",
                "create",
                "--title",
                "$(git log -1 --format=%s -- README.md)",
                "--draft"
            ]
        );
        assert!(is_draft_command("gh pr create --title `printf --` --draft"));
        assert!(!is_draft_command("gh pr create --title ${X:- --draft}"));
        assert!(is_draft_command(
            "gh pr create --title ${X:-one;two} --draft"
        ));
    }

    #[test]
    fn tokenize_handles_quotes_escapes_and_unclosed() {
        assert_eq!(
            tokenize(r#"gh pr create --title "a \"b\" c" --body 'x --draft'"#),
            vec![
                "gh",
                "pr",
                "create",
                "--title",
                "a \"b\" c",
                "--body",
                "x --draft"
            ]
        );
        assert_eq!(
            tokenize("gh pr create --body \"unclosed"),
            vec!["gh", "pr", "create", "--body", "\"unclosed"]
        );
    }

    #[test]
    fn expand_assigned_vars_handles_quotes_and_rejects_ambiguous() {
        assert_eq!(
            expand_assigned_vars("$GH_REPO", r#"GH_REPO="acme/widget""#, "/home/u", "/tmp"),
            "acme/widget"
        );
        assert_eq!(
            expand_assigned_vars("$GH_HOST", "GH_HOST='github.com'", "/home/u", "/tmp"),
            "github.com"
        );
        // 2 回代入は展開しない
        assert_eq!(
            expand_assigned_vars("$GH_REPO", "GH_REPO=a/b; GH_REPO=c/d", "/home/u", "/tmp"),
            "$GH_REPO"
        );
        // コマンド置換は展開しない
        assert_eq!(
            expand_assigned_vars("$GH_REPO", "GH_REPO=$(echo a/b)", "/home/u", "/tmp"),
            "$GH_REPO"
        );
    }

    #[test]
    fn extract_create_body_strips_trailing_newlines_like_command_substitution() {
        let dir = std::env::temp_dir().join(format!("prg-bash-post-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let escaped = dir.join("escaped.md");
        fs::write(&escaped, "line1\\nline2\\nline3\n\n").unwrap();
        for flag in ["--body-file", "-F"] {
            let cmd = format!("gh pr create -R acme/widget {flag} {}", escaped.display());
            match extract_create_body(&cmd, "", "/tmp", "/home/u", "/tmp") {
                BashBodyResult::Unreadable { reason } => {
                    assert!(
                        reason.contains("改行なしでリテラルの \\n が 2 か所以上"),
                        "{reason}"
                    );
                }
                other => panic!("expected Unreadable for {flag}, got {other:?}"),
            }
        }

        let only_nl = dir.join("only-nl.md");
        fs::write(&only_nl, "\n\n").unwrap();
        let cmd_empty = format!(
            "gh pr create -R acme/widget --body-file {}",
            only_nl.display()
        );
        assert_eq!(
            extract_create_body(&cmd_empty, "", "/tmp", "/home/u", "/tmp"),
            BashBodyResult::NoProse
        );

        let inline_escaped = "gh pr create -R acme/widget --body 'line1\\nline2\\nline3\n\n'";
        match extract_create_body(inline_escaped, "", "/tmp", "/home/u", "/tmp") {
            BashBodyResult::Unreadable { reason } => {
                assert!(
                    reason.contains("改行なしでリテラルの \\n が 2 か所以上"),
                    "{reason}"
                );
            }
            other => panic!("expected Unreadable for inline trailing nl, got {other:?}"),
        }

        let inline_only_nl = "gh pr create -R acme/widget --body '\n'";
        match extract_create_body(inline_only_nl, "", "/tmp", "/home/u", "/tmp") {
            BashBodyResult::Unreadable { reason } => {
                assert!(
                    reason.contains("直書き本文を展開・解釈できない"),
                    "{reason}"
                );
            }
            other => panic!("expected Unreadable for inline only nl, got {other:?}"),
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn at8_cmd_segment_and_prefix_ignores_quoted_gh() {
        let cmd = "echo \"gh pr create\" && gh pr create --body-file /tmp/b.md";
        let (seg, prefix) = cmd_segment_and_prefix(cmd);
        assert_eq!(seg, "gh pr create --body-file /tmp/b.md");
        assert_eq!(prefix, "echo \"gh pr create\" && ");
        assert_eq!(cmd_kind(cmd).as_deref(), Some("pr create"));

        let kind_cmd = "echo \"gh issue list\" && gh pr create --body-file /tmp/b.md";
        assert_eq!(cmd_kind(kind_cmd).as_deref(), Some("pr create"));
    }

    #[test]
    fn draft_flag_skips_value_taking_flag_arguments() {
        assert!(!is_draft_command("gh pr create --title \"--draft\""));
        assert!(!is_draft_command("gh pr create --title \"fix -d bug\""));
        assert!(is_draft_command("gh pr create --title \"--draft\" --draft"));
        assert!(!is_draft_command("gh pr create --title x # --draft"));
        assert!(is_draft_command(
            "gh pr create --title \"#notacomment\" --draft"
        ));
        assert!(is_draft_command("gh pr create --draft=TRUE"));
        assert!(!is_draft_command("gh pr create --draft --draft=FALSE"));
    }

    #[test]
    fn cmd_kind_and_segment_support_wrappers() {
        let cmd_wrapped = "bash -c 'gh pr create -R owner/repo --body-file /tmp/b.md'";
        assert_eq!(cmd_kind(cmd_wrapped).as_deref(), Some("pr create"));
        let (seg, prefix) = cmd_segment_and_prefix(cmd_wrapped);
        assert_eq!(seg, "gh pr create -R owner/repo --body-file /tmp/b.md");
        assert_eq!(prefix, "");

        let cmd_command = "cd /tmp && command gh pr create -R owner/repo --body b";
        assert_eq!(cmd_kind(cmd_command).as_deref(), Some("pr create"));
        let (seg2, prefix2) = cmd_segment_and_prefix(cmd_command);
        assert_eq!(seg2, "gh pr create -R owner/repo --body b");
        assert_eq!(prefix2, "cd /tmp && ");
    }

    #[test]
    fn extract_flag_values_tokenized_handles_combined_and_short_attached() {
        assert_eq!(
            extract_flag_values_tokenized(
                "gh pr create --draft --reviewer copilot -r alice",
                "--reviewer",
                Some("-r"),
                CREATE_VALUE_FLAGS,
            ),
            vec!["copilot".to_string(), "alice".to_string()]
        );
        assert_eq!(
            extract_flag_values_tokenized(
                "gh pr create --draft --title \"-r bob\" -ralice",
                "--reviewer",
                Some("-r"),
                CREATE_VALUE_FLAGS,
            ),
            vec!["alice".to_string()]
        );
        assert_eq!(
            extract_flag_values_tokenized(
                "gh pr edit 123 -R owner/repo --add-reviewer alice",
                "",
                Some("-R"),
                EDIT_VALUE_FLAGS,
            ),
            vec!["owner/repo".to_string()]
        );
    }

    #[test]
    fn regression_round1_attach_and_combined_short_flags_and_pr_new() {
        assert!(!is_draft_command("gh pr create --attach --draft --title x"));
        assert!(!is_draft_command(
            "gh pr create --draft -fd=false --title x"
        ));
        assert!(!is_draft_command("gh pr create -ft --draft --title x"));
        assert_eq!(
            extract_flag_values_tokenized(
                "gh pr create --draft -fr alice",
                "--reviewer",
                Some("-r"),
                CREATE_VALUE_FLAGS,
            ),
            vec!["alice".to_string()]
        );
        assert_eq!(
            extract_flag_values_tokenized(
                "gh pr create --draft -dr alice",
                "--reviewer",
                Some("-r"),
                CREATE_VALUE_FLAGS,
            ),
            vec!["alice".to_string()]
        );
        assert_eq!(
            extract_flag_values_tokenized(
                "gh pr create --draft -fralice",
                "--reviewer",
                Some("-r"),
                CREATE_VALUE_FLAGS,
            ),
            vec!["alice".to_string()]
        );
        assert_eq!(
            extract_flag_values_tokenized(
                "gh pr edit 123 -R owner/repo --attach -Rother/wrongrepo --add-reviewer alice",
                "--repo",
                Some("-R"),
                EDIT_VALUE_FLAGS,
            ),
            vec!["owner/repo".to_string()]
        );
        assert_eq!(
            cmd_kind("gh pr -R owner/repo create --body b").as_deref(),
            Some("pr create")
        );
        assert_eq!(cmd_kind("gh pr new --body b").as_deref(), Some("pr create"));
    }

    #[test]
    fn regression_round10_p1_process_substitution_is_one_word_component() {
        // <(...) / >(...): inner `--` must not stop the draft scan.
        assert!(is_draft_command(
            "gh pr create --body-file <(printf -- x) --draft"
        ));
        assert!(is_draft_command(
            "gh pr create --body-file >(printf -- x) --draft"
        ));
        assert_eq!(
            tokenize("gh pr create --body-file <(printf -- x) --draft"),
            vec![
                "gh",
                "pr",
                "create",
                "--body-file",
                "<(printf -- x)",
                "--draft"
            ]
        );
        assert_eq!(
            tokenize("gh pr create --body-file >(printf -- x) --draft"),
            vec![
                "gh",
                "pr",
                "create",
                "--body-file",
                ">(printf -- x)",
                "--draft"
            ]
        );
        // Nested parens / quoted `)` inside the process substitution.
        assert!(is_draft_command(
            "gh pr create --body-file <(printf -- ')') --draft"
        ));
        assert!(is_draft_command(
            "gh pr create --body-file <(printf -- $(printf -- y)) --draft"
        ));
        // Attached to a word / as a redirect target value.
        assert!(is_draft_command(
            "gh pr create --body-file=<(printf -- x) --draft"
        ));
        assert!(is_draft_command(
            "gh pr create --title x --body-file <(printf -- x) --draft"
        ));
        // A real top-level `--` after the substitution stays effective.
        assert!(!is_draft_command(
            "gh pr create --body-file <(printf x) -- --draft"
        ));
        assert!(!is_draft_command("gh pr create --body-file <(printf -- x)"));
        // Unclosed process substitution stays fail-closed: no draft is seen.
        assert!(!is_draft_command(
            "gh pr create --body-file <(printf -- x --draft"
        ));
        // Inside double quotes `<(` is literal text, not a substitution;
        // the quoted `--` is part of the title value either way.
        assert!(is_draft_command(
            r#"gh pr create --title "<(printf -- x)" --draft"#
        ));
        assert!(!is_draft_command(
            r#"gh pr create --title "<(printf -- x)""#
        ));
    }

    #[test]
    fn regression_round10_p2_case_inside_substitution_is_consumed_whole() {
        // The case arm's `)` must not end the substitution early.
        assert!(is_draft_command(
            "gh pr create --title $(case x in x) printf -- x;; esac) --draft"
        ));
        assert_eq!(
            tokenize("gh pr create --title $(case x in x) printf -- x;; esac) --draft"),
            vec![
                "gh",
                "pr",
                "create",
                "--title",
                "$(case x in x) printf -- x;; esac)",
                "--draft"
            ]
        );
        // Optional leading paren, alternation, fallthrough operators.
        assert!(is_draft_command(
            "gh pr create --title $(case x in (a|b) printf -- x;;& *) printf -- y;; esac) --draft"
        ));
        assert!(is_draft_command(
            "gh pr create --title $(case x in x) printf -- x;& esac) --draft"
        ));
        assert!(is_draft_command(
            "gh pr create --title $(case x in x) printf -- x;;& esac) --draft"
        ));
        // Last arm without `;;`, comment with unbalanced quote in the body.
        assert!(is_draft_command(
            "gh pr create --title $(case x in x) printf -- x\nesac) --draft"
        ));
        assert!(is_draft_command(
            "gh pr create --title $(case a in a) echo hi # don't\n;; esac) --draft"
        ));
        // Nested case in a case body.
        assert!(is_draft_command(
            "gh pr create --title $(case x in x) case y in y) printf --;; esac;; esac) --draft"
        ));
        // Case inside a nested substitution / subshell / parameter expansion.
        assert!(is_draft_command(
            "gh pr create --title $(printf %s \"$(case x in x) printf --;; esac)\") --draft"
        ));
        assert!(is_draft_command(
            "gh pr create --title ${X:-$(case x in x) printf --;; esac)} --draft"
        ));
        assert!(is_draft_command(
            "gh pr create --title $( (case x in x) printf --;; esac) ) --draft"
        ));
        // Case inside a process substitution (P1 x P2 interaction).
        assert!(is_draft_command(
            "gh pr create --body-file <(case x in x) printf --;; esac) --draft"
        ));
        // Extglob pattern in a case arm.
        assert!(is_draft_command(
            "gh pr create --title $(case x in @(a|b)) printf --;; esac) --draft"
        ));
        // A real top-level `--` after the substitution stays effective.
        assert!(!is_draft_command(
            "gh pr create --title $(case x in x) printf -- x;; esac) -- --draft"
        ));
        assert!(!is_draft_command(
            "gh pr create --title $(case x in x) printf -- x;; esac)"
        ));
        // Unterminated case / substitution stays fail-closed: `--` inside
        // is never exposed, and no draft after the construct is invented.
        assert!(!is_draft_command(
            "gh pr create --title $(case x in x) printf -- x;;) --draft"
        ));
        // Argument / redirect-target words named case/esac are not constructs.
        assert!(is_draft_command(
            "gh pr create --title $(echo case esac --) --draft"
        ));
        assert!(is_draft_command(
            "gh pr create --title $(printf -- >case) --draft"
        ));
        assert!(is_draft_command(
            "gh pr create --title $(printf -- >esac) --draft"
        ));
        // Arithmetic: a variable named `case` is not a case construct.
        assert!(is_draft_command("gh pr create --title $((case+1)) --draft"));
        assert!(is_draft_command(
            "gh pr create --title $((case + 1)) --draft"
        ));
        assert!(is_draft_command(
            "gh pr create --title $((x>1?2:3)) --draft"
        ));
        // More valid case/context shapes inside the substitution.
        assert!(is_draft_command(
            "gh pr create --title $(case esac in (esac) printf --;; esac) --draft"
        ));
        assert!(is_draft_command(
            "gh pr create --title $(case x in *) printf --;; esac) --draft"
        ));
        assert!(is_draft_command(
            "gh pr create --title $(case x in x)printf -- x;;esac) --draft"
        ));
        assert!(is_draft_command(
            "gh pr create --title $(case $(printf -- x) in x) printf --;; esac) --draft"
        ));
        assert!(is_draft_command(
            "gh pr create --title $( { case x in x) printf --;; esac; } ) --draft"
        ));
        assert!(is_draft_command(
            "gh pr create --title $(if true; then case x in x) printf --;; esac; fi) --draft"
        ));
        assert!(is_draft_command(
            "gh pr create --title ${X:-<(printf --)} --draft"
        ));
        assert!(is_draft_command(
            "gh pr create --title $(( $(case x in x) printf -- 1;; esac) + 1 )) --draft"
        ));
        assert!(is_draft_command(
            "gh pr create --title $(echo @(a|--b)) --draft"
        ));
        assert!(is_draft_command(
            "gh pr create --title $(printf -- `echo x`) --draft"
        ));
    }

    #[test]
    fn regression_round10_p3_force_clobber_is_one_redirect_token() {
        assert_eq!(
            tokenize("gh pr create --title x >| /dev/null --draft"),
            vec![
                "gh",
                "pr",
                "create",
                "--title",
                "x",
                ">|",
                "/dev/null",
                "--draft"
            ]
        );
        assert_eq!(
            tokenize("gh pr create --title x>|/dev/null --draft"),
            vec!["gh", "pr", "create", "--title", "x>|/dev/null", "--draft"]
        );
        assert!(is_draft_command(
            "gh pr create --title x >| /dev/null --draft"
        ));
        // `>>|` is append + pipe in bash, not force-clobber: the pipe token
        // boundary is preserved (segment slicing cuts there, see cmdpos).
        assert_eq!(
            tokenize("gh pr create --title x >>| cat --draft"),
            vec!["gh", "pr", "create", "--title", "x", ">>", "cat", "--draft"]
        );
    }

    #[test]
    fn regression_round11_arith_comparison_paren_case_variable_is_grouping() {
        // `<` / `>` inside $((...)) are comparison/shift operators; a
        // following `(` is arithmetic grouping, not process substitution.
        // A variable named `case` in the group must not push a Case frame
        // that swallows the closing parens (and the trailing --draft).
        assert_eq!(
            tokenize("gh pr create --title t --body $((x>(case))) --draft"),
            vec![
                "gh",
                "pr",
                "create",
                "--title",
                "t",
                "--body",
                "$((x>(case)))",
                "--draft"
            ]
        );
        for arith in [
            "$((x>(case)))",
            "$((x<(case)))",
            "$((x>=(case)))",
            "$((x>>(case)))",
            "$((x<<(case)))",
            "$((2<(case)))",
            "$((>(case)))",
            "$((x>(case )))",
        ] {
            assert!(
                is_draft_command(&format!("gh pr create --title t --body {arith} --draft")),
                "arithmetic grouping {arith} must expose --draft"
            );
            assert!(
                !is_draft_command(&format!("gh pr create --title t --body {arith}")),
                "arithmetic grouping {arith} without --draft must stay non-draft"
            );
        }
        // Preserved shapes: nested $(...) inside arithmetic and a real
        // case inside that substitution still consume the whole construct.
        assert!(is_draft_command(
            "gh pr create --title $(( $(case x in x) printf -- 1;; esac) + 1 )) --draft"
        ));
        assert!(is_draft_command("gh pr create --title $((case+1)) --draft"));
        // Unterminated arithmetic / grouping stays fail-closed.
        assert!(!is_draft_command(
            "gh pr create --title t --body $((x>(case)) --draft"
        ));
        assert!(!is_draft_command(
            "gh pr create --title t --body $((x>(case) --draft"
        ));
    }
}
