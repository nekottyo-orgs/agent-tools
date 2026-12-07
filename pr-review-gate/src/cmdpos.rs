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

fn dq_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    re(&R, r#""[^"]*""#)
}
fn sq_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    re(&R, r"'[^']*'")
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

fn mask_pairs(s: &str) -> String {
    let a = dq_re().replace_all(s, "__Q__");
    sq_re().replace_all(&a, "__Q__").into_owned()
}

/// wrapper を剥がせるだけ剥がす。剥がせなければ入力をそのまま返す。
fn peel_wrapper(input: &str) -> String {
    let mut seg = input.replace('\\', "");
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
            let wrapped = (first == '(' && last == ')')
                || (first == '{' && last == '}')
                || (first == '"' && last == '"')
                || (first == '\'' && last == '\'');
            if wrapped {
                seg = chars[1..chars.len() - 1].iter().collect();
                continue;
            }
        }
        return seg;
    }
}

fn at_exec_position(pre: &str, mode: Mode) -> bool {
    if mode == Mode::Any {
        return true;
    }
    ws_only_re().is_match(pre) || separator_re().is_match(pre) || assignment_re().is_match(pre)
}

fn first_match_line(masked: &str, pattern: &Regex) -> Option<usize> {
    pattern.find(masked).map(|m| m.start())
}

/// 実行位置で最初に一致した行番号 (1 始まり)。
pub fn cmdpos_line(command: &str, pattern: &str, mode: Mode) -> Option<usize> {
    scan(command, pattern, mode, false)
}

/// 一致した行番号を全部 (同じ行は 1 回だけ)。
pub fn cmdpos_lines(command: &str, pattern: &str, mode: Mode) -> Vec<usize> {
    let mut v = scan_all(command, pattern, mode, true);
    v.dedup();
    v
}

fn scan(command: &str, pattern: &str, mode: Mode, all: bool) -> Option<usize> {
    scan_all(command, pattern, mode, all).into_iter().next()
}

fn scan_all(command: &str, pattern: &str, mode: Mode, all: bool) -> Vec<usize> {
    let pattern = match Regex::new(pattern) {
        Ok(r) => r,
        Err(_) => return Vec::new(),
    };
    let mut lines: Vec<&str> = command.split('\n').collect();
    if command.ends_with('\n') {
        lines.pop();
    }
    let mut out = Vec::new();
    let mut indoc = false;
    let mut delim = String::new();
    let mut inq: Option<char> = None;

    for (idx, raw_line) in lines.iter().enumerate() {
        let nr = idx + 1;
        let mut line = (*raw_line).to_string();
        if indoc {
            let t = trim(&line);
            if t == delim {
                indoc = false;
            }
            continue;
        }
        if let Some(q) = inq {
            match line.find(q) {
                Some(ci) => {
                    line = format!("__Q__{}", &line[ci + q.len_utf8()..]);
                    inq = None;
                }
                None => continue,
            }
        }

        let mut masked = line.replace("\\\"", "__E__");
        masked = mask_pairs(&masked);

        let oq = masked.find('"');
        let sq = masked.find('\'');
        if oq.is_some() || sq.is_some() {
            let (quote, cut) = match (oq, sq) {
                (Some(o), Some(s)) if o < s => ('"', o),
                (Some(o), None) => ('"', o),
                (_, Some(s)) => ('\'', s),
                _ => unreachable!(),
            };
            inq = Some(quote);
            masked = format!("{}__Q__", &masked[..cut]);
        }

        let mut emitted = false;
        if let Some(start) = first_match_line(&masked, &pattern) {
            if at_exec_position(&masked[..start], mode) {
                out.push(nr);
                emitted = true;
                if !all {
                    return out;
                }
            }
        }

        if mode != Mode::NoPeel {
            for wseg in line.split([';', '&', '|']) {
                let wseg = trim(wseg);
                if wseg.is_empty() {
                    continue;
                }
                let peeled = peel_wrapper(wseg);
                if peeled == wseg {
                    continue;
                }
                let wmasked = mask_pairs(&peeled);
                if let Some(start) = first_match_line(&wmasked, &pattern) {
                    if at_exec_position(&wmasked[..start], mode) {
                        if !emitted {
                            out.push(nr);
                        }
                        if !all {
                            return out;
                        }
                        break;
                    }
                }
            }
        }

        if let Some(m) = heredoc_re().find(&line) {
            let d = heredoc_prefix_re().replace(&line[m.start()..m.end()], "");
            delim = d.into_owned();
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
}
