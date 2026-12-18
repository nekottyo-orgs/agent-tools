//! Claude Code / Codex の hook event と matcher を照合する。
//!
//! matcher は `*` を全一致とし、それ以外は Thompson NFA による完全一致正規表現として評価する。

use std::fmt;

const MAX_REGEX_DEPTH: usize = 64;
const MAX_NFA_INSTRS: usize = 4096;

/// サポートする hook event 一覧。未知の event 名は fail-closed で拒否する。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HookEvent {
    SessionStart,
    UserPromptSubmit,
    PreToolUse,
    PostToolUse,
    Stop,
    SubagentStart,
    SubagentStop,
}

impl HookEvent {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "SessionStart" => Ok(Self::SessionStart),
            "UserPromptSubmit" => Ok(Self::UserPromptSubmit),
            "PreToolUse" => Ok(Self::PreToolUse),
            "PostToolUse" => Ok(Self::PostToolUse),
            "Stop" => Ok(Self::Stop),
            "SubagentStart" => Ok(Self::SubagentStart),
            "SubagentStop" => Ok(Self::SubagentStop),
            _ => Err(format!("未知の hook event 名です: {s}")),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::SessionStart => "SessionStart",
            Self::UserPromptSubmit => "UserPromptSubmit",
            Self::PreToolUse => "PreToolUse",
            Self::PostToolUse => "PostToolUse",
            Self::Stop => "Stop",
            Self::SubagentStart => "SubagentStart",
            Self::SubagentStop => "SubagentStop",
        }
    }
}

impl fmt::Display for HookEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// hook 登録の matcher 式。
#[derive(Debug, Clone)]
pub enum Matcher {
    Wildcard,
    Regex(Nfa),
}

impl Matcher {
    pub fn compile(pattern: &str) -> Result<Self, String> {
        if pattern == "*" {
            return Ok(Self::Wildcard);
        }
        Nfa::compile(pattern).map(Self::Regex)
    }

    pub fn matches(&self, target: &str) -> bool {
        match self {
            Self::Wildcard => true,
            Self::Regex(nfa) => nfa.full_match(target),
        }
    }
}

#[derive(Debug, Clone)]
enum CharPred {
    Exact(char),
    AnyNonNewline,
    Class {
        negated: bool,
        ranges: Vec<(char, char)>,
    },
}

impl CharPred {
    fn matches(&self, ch: char) -> bool {
        match self {
            Self::Exact(c) => ch == *c,
            Self::AnyNonNewline => ch != '\n',
            Self::Class { negated, ranges } => {
                let hit = ranges.iter().any(|(lo, hi)| ch >= *lo && ch <= *hi);
                if *negated {
                    !hit
                } else {
                    hit
                }
            }
        }
    }
}

#[derive(Debug, Clone)]
enum Instr {
    Pred(CharPred),
    Split(usize, usize),
    Jump(usize),
    AnchorStart,
    AnchorEnd,
    Match,
}

#[derive(Debug, Clone)]
enum Ast {
    Empty,
    Atom(CharPred),
    AnchorStart,
    AnchorEnd,
    Concat(Vec<Ast>),
    Alt(Vec<Ast>),
    Repeat {
        inner: Box<Ast>,
        min: usize,
        max: Option<usize>,
    },
}

/// 線形時間 O(N * M) で完全一致評価を行う Thompson NFA。
#[derive(Debug, Clone)]
pub struct Nfa {
    prog: Vec<Instr>,
}

impl Nfa {
    pub fn compile(pattern: &str) -> Result<Self, String> {
        let chars: Vec<char> = pattern.chars().collect();
        let mut parser = RegexParser {
            chars: &chars,
            pos: 0,
        };
        let ast = parser.parse_alt(0)?;
        if parser.pos != chars.len() {
            return Err(format!(
                "matcher の構文エラー: 位置 {} に未処理の '{}' があります",
                parser.pos, chars[parser.pos]
            ));
        }
        let mut prog = Vec::new();
        emit_ast(&ast, &mut prog)?;
        push_instr(&mut prog, Instr::Match)?;
        Ok(Self { prog })
    }

    pub fn full_match(&self, input: &str) -> bool {
        let chars: Vec<char> = input.chars().collect();
        let mut current = Vec::new();
        let mut seen = vec![0usize; self.prog.len()];
        let mut gen = 1usize;
        add_state(&self.prog, 0, 0, chars.len(), &mut current, &mut seen, gen);

        for (idx, &ch) in chars.iter().enumerate() {
            gen += 1;
            let mut next = Vec::new();
            for &pc in &current {
                if let Instr::Pred(pred) = &self.prog[pc] {
                    if pred.matches(ch) {
                        add_state(
                            &self.prog,
                            pc + 1,
                            idx + 1,
                            chars.len(),
                            &mut next,
                            &mut seen,
                            gen,
                        );
                    }
                }
            }
            current = next;
            if current.is_empty() {
                return false;
            }
        }
        current
            .iter()
            .any(|&pc| matches!(self.prog[pc], Instr::Match))
    }
}

fn add_state(
    prog: &[Instr],
    start_pc: usize,
    pos: usize,
    len: usize,
    out: &mut Vec<usize>,
    seen: &mut [usize],
    gen: usize,
) {
    let mut stack = vec![start_pc];
    while let Some(pc) = stack.pop() {
        if pc >= prog.len() || seen[pc] == gen {
            continue;
        }
        seen[pc] = gen;
        match prog[pc] {
            Instr::Split(a, b) => {
                stack.push(b);
                stack.push(a);
            }
            Instr::Jump(target) => {
                stack.push(target);
            }
            Instr::AnchorStart => {
                if pos == 0 {
                    stack.push(pc + 1);
                }
            }
            Instr::AnchorEnd => {
                if pos == len {
                    stack.push(pc + 1);
                }
            }
            Instr::Pred(_) | Instr::Match => out.push(pc),
        }
    }
}

fn push_instr(prog: &mut Vec<Instr>, instr: Instr) -> Result<usize, String> {
    if prog.len() >= MAX_NFA_INSTRS {
        return Err(format!(
            "matcher の NFA 命令数が上限 ({MAX_NFA_INSTRS}) を超えました"
        ));
    }
    let idx = prog.len();
    prog.push(instr);
    Ok(idx)
}

fn emit_ast(ast: &Ast, prog: &mut Vec<Instr>) -> Result<(), String> {
    match ast {
        Ast::Empty => Ok(()),
        Ast::Atom(p) => {
            push_instr(prog, Instr::Pred(p.clone()))?;
            Ok(())
        }
        Ast::AnchorStart => {
            push_instr(prog, Instr::AnchorStart)?;
            Ok(())
        }
        Ast::AnchorEnd => {
            push_instr(prog, Instr::AnchorEnd)?;
            Ok(())
        }
        Ast::Concat(items) => {
            for item in items {
                emit_ast(item, prog)?;
            }
            Ok(())
        }
        Ast::Alt(branches) => {
            if branches.is_empty() {
                return Ok(());
            }
            if branches.len() == 1 {
                return emit_ast(&branches[0], prog);
            }
            let mut jump_to_end = Vec::new();
            for (idx, branch) in branches.iter().enumerate() {
                if idx + 1 < branches.len() {
                    let split_pc = push_instr(prog, Instr::Split(0, 0))?;
                    let branch_start = prog.len();
                    emit_ast(branch, prog)?;
                    let jmp_pc = push_instr(prog, Instr::Jump(0))?;
                    jump_to_end.push(jmp_pc);
                    let next_pc = prog.len();
                    prog[split_pc] = Instr::Split(branch_start, next_pc);
                } else {
                    emit_ast(branch, prog)?;
                }
            }
            let end_pc = prog.len();
            for jmp_pc in jump_to_end {
                prog[jmp_pc] = Instr::Jump(end_pc);
            }
            Ok(())
        }
        Ast::Repeat { inner, min, max } => {
            for _ in 0..*min {
                let before = prog.len();
                emit_ast(inner, prog)?;
                // inner が命令を出さないなら残りの繰り返しも出さない (命令数は Ast だけで決まる)。
                // 入れ子の空 Repeat が min の積で膨らむ compile 時ハングを断つ (#1662)
                if prog.len() == before {
                    break;
                }
            }
            match max {
                None => {
                    let loop_start = prog.len();
                    let split_pc = push_instr(prog, Instr::Split(0, 0))?;
                    let body_start = prog.len();
                    emit_ast(inner, prog)?;
                    push_instr(prog, Instr::Jump(loop_start))?;
                    let after = prog.len();
                    prog[split_pc] = Instr::Split(body_start, after);
                }
                Some(max_val) => {
                    for _ in *min..*max_val {
                        let split_pc = push_instr(prog, Instr::Split(0, 0))?;
                        let body_start = prog.len();
                        emit_ast(inner, prog)?;
                        let after = prog.len();
                        prog[split_pc] = Instr::Split(body_start, after);
                    }
                }
            }
            Ok(())
        }
    }
}

enum EscapeUnit {
    Char(char),
    ClassRanges(&'static [(char, char)]),
}

fn decode_escape(esc: char) -> Result<EscapeUnit, String> {
    const DIGITS: &[(char, char)] = &[('0', '9')];
    const WORD: &[(char, char)] = &[('0', '9'), ('A', 'Z'), ('_', '_'), ('a', 'z')];
    const SPACE: &[(char, char)] = &[(' ', ' '), ('\t', '\t'), ('\n', '\n'), ('\r', '\r')];

    match esc {
        'd' => Ok(EscapeUnit::ClassRanges(DIGITS)),
        'w' => Ok(EscapeUnit::ClassRanges(WORD)),
        's' => Ok(EscapeUnit::ClassRanges(SPACE)),
        'n' => Ok(EscapeUnit::Char('\n')),
        'r' => Ok(EscapeUnit::Char('\r')),
        't' => Ok(EscapeUnit::Char('\t')),
        c if c.is_ascii() && !c.is_ascii_alphanumeric() && !c.is_ascii_control() => {
            Ok(EscapeUnit::Char(c))
        }
        c => Err(format!("未対応のエスケープ '\\{c}' です")),
    }
}

struct RegexParser<'a> {
    chars: &'a [char],
    pos: usize,
}

impl<'a> RegexParser<'a> {
    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }

    fn parse_alt(&mut self, depth: usize) -> Result<Ast, String> {
        if depth > MAX_REGEX_DEPTH {
            return Err(format!(
                "matcher の括弧ネストが上限 ({MAX_REGEX_DEPTH}) を超えました"
            ));
        }
        let mut branches = vec![self.parse_concat(depth)?];
        while self.peek() == Some('|') {
            self.pos += 1;
            branches.push(self.parse_concat(depth)?);
        }
        if branches.len() == 1 {
            Ok(branches.pop().unwrap_or(Ast::Empty))
        } else {
            Ok(Ast::Alt(branches))
        }
    }

    fn parse_concat(&mut self, depth: usize) -> Result<Ast, String> {
        let mut items = Vec::new();
        while let Some(ch) = self.peek() {
            if matches!(ch, '|' | ')') {
                break;
            }
            let atom = self.parse_atom(depth)?;
            let quantified = self.parse_quantifier(atom)?;
            items.push(quantified);
        }
        if items.is_empty() {
            Ok(Ast::Empty)
        } else if items.len() == 1 {
            Ok(items.pop().unwrap_or(Ast::Empty))
        } else {
            Ok(Ast::Concat(items))
        }
    }

    fn parse_atom(&mut self, depth: usize) -> Result<Ast, String> {
        let Some(ch) = self.peek() else {
            return Err("matcher が予期せず終了しました".to_string());
        };
        match ch {
            '*' | '+' | '?' | '{' => Err(format!("量指定子 '{ch}' の前に対象がありません")),
            '^' => {
                self.pos += 1;
                Ok(Ast::AnchorStart)
            }
            '$' => {
                self.pos += 1;
                Ok(Ast::AnchorEnd)
            }
            '.' => {
                self.pos += 1;
                Ok(Ast::Atom(CharPred::AnyNonNewline))
            }
            '(' => {
                self.pos += 1;
                if self.chars.get(self.pos..self.pos + 2) == Some(&['?', ':']) {
                    self.pos += 2;
                }
                let inner = self.parse_alt(depth + 1)?;
                if self.peek() != Some(')') {
                    return Err("matcher の括弧 '(' が閉じていません".to_string());
                }
                self.pos += 1;
                Ok(inner)
            }
            '[' => self.parse_class(),
            '\\' => self.parse_escape().map(Ast::Atom),
            _ => {
                self.pos += 1;
                Ok(Ast::Atom(CharPred::Exact(ch)))
            }
        }
    }

    fn parse_escape(&mut self) -> Result<CharPred, String> {
        self.pos += 1;
        let Some(esc) = self.peek() else {
            return Err("matcher 末尾の '\\' が不完全です".to_string());
        };
        self.pos += 1;
        match decode_escape(esc)? {
            EscapeUnit::Char(c) => Ok(CharPred::Exact(c)),
            EscapeUnit::ClassRanges(ranges) => Ok(CharPred::Class {
                negated: false,
                ranges: ranges.to_vec(),
            }),
        }
    }

    fn parse_class_unit(&mut self) -> Result<EscapeUnit, String> {
        let Some(ch) = self.peek() else {
            return Err("文字クラス '[' が閉じていません".to_string());
        };
        self.pos += 1;
        if ch == '\\' {
            let Some(esc) = self.peek() else {
                return Err("文字クラス内のエスケープが不完全です".to_string());
            };
            self.pos += 1;
            decode_escape(esc)
        } else {
            Ok(EscapeUnit::Char(ch))
        }
    }

    fn parse_class(&mut self) -> Result<Ast, String> {
        self.pos += 1;
        let negated = if self.peek() == Some('^') {
            self.pos += 1;
            true
        } else {
            false
        };
        let mut ranges = Vec::new();
        let mut first = true;
        while let Some(ch) = self.peek() {
            if ch == ']' && !first {
                self.pos += 1;
                return Ok(Ast::Atom(CharPred::Class { negated, ranges }));
            }
            first = false;
            match self.parse_class_unit()? {
                EscapeUnit::ClassRanges(rs) => {
                    if self.peek() == Some('-') && self.chars.get(self.pos + 1) != Some(&']') {
                        return Err(
                            "文字クラスの範囲にエスケープクラス (\\d 等) は使えません".to_string()
                        );
                    }
                    ranges.extend_from_slice(rs);
                }
                EscapeUnit::Char(lo) => {
                    if self.peek() == Some('-') && self.chars.get(self.pos + 1) != Some(&']') {
                        self.pos += 1;
                        let hi = match self.parse_class_unit()? {
                            EscapeUnit::Char(c) => c,
                            EscapeUnit::ClassRanges(_) => {
                                return Err(
                                    "文字クラスの範囲にエスケープクラス (\\d 等) は使えません"
                                        .to_string(),
                                )
                            }
                        };
                        if lo > hi {
                            return Err(format!("文字クラスの範囲が逆転しています: {lo}-{hi}"));
                        }
                        ranges.push((lo, hi));
                    } else {
                        ranges.push((lo, lo));
                    }
                }
            }
        }
        Err("文字クラス '[' が閉じていません".to_string())
    }

    fn parse_quantifier(&mut self, atom: Ast) -> Result<Ast, String> {
        let Some(ch) = self.peek() else {
            return Ok(atom);
        };
        match ch {
            '*' => {
                self.pos += 1;
                Ok(Ast::Repeat {
                    inner: Box::new(atom),
                    min: 0,
                    max: None,
                })
            }
            '+' => {
                self.pos += 1;
                Ok(Ast::Repeat {
                    inner: Box::new(atom),
                    min: 1,
                    max: None,
                })
            }
            '?' => {
                self.pos += 1;
                Ok(Ast::Repeat {
                    inner: Box::new(atom),
                    min: 0,
                    max: Some(1),
                })
            }
            '{' => {
                self.pos += 1;
                let min = self.parse_uint()?;
                let max = match self.peek() {
                    Some('}') => {
                        self.pos += 1;
                        Some(min)
                    }
                    Some(',') => {
                        self.pos += 1;
                        if self.peek() == Some('}') {
                            self.pos += 1;
                            None
                        } else {
                            let m = self.parse_uint()?;
                            if self.peek() != Some('}') {
                                return Err("量指定子 '{...}' が閉じていません".to_string());
                            }
                            self.pos += 1;
                            if m < min {
                                return Err("量指定子の範囲が不正です".to_string());
                            }
                            Some(m)
                        }
                    }
                    _ => return Err("量指定子 '{...}' が不正です".to_string()),
                };
                // inner が命令を出さない Ast (Empty 等) では emit 側の MAX_NFA_INSTRS 検査に
                // 触れず巨大な min/max が素通りする。parse 側でも上限を掛け、Nfa::compile
                // 単体で閉じる (#1662)
                if min > MAX_NFA_INSTRS || matches!(max, Some(m) if m > MAX_NFA_INSTRS) {
                    return Err(format!(
                        "量指定子の値が上限 ({MAX_NFA_INSTRS}) を超えています"
                    ));
                }
                Ok(Ast::Repeat {
                    inner: Box::new(atom),
                    min,
                    max,
                })
            }
            _ => Ok(atom),
        }
    }

    fn parse_uint(&mut self) -> Result<usize, String> {
        let start = self.pos;
        while matches!(self.peek(), Some('0'..='9')) {
            self.pos += 1;
        }
        if self.pos == start {
            return Err("量指定子の数値がありません".to_string());
        }
        let s: String = self.chars[start..self.pos].iter().collect();
        s.parse::<usize>()
            .map_err(|_| "量指定子の数値が大きすぎます".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_all_registration_patterns() {
        let m_star = Matcher::compile("*").unwrap();
        assert!(m_star.matches(""));
        assert!(m_star.matches("Bash"));

        let m_edit = Matcher::compile("Edit|Write").unwrap();
        assert!(m_edit.matches("Edit"));
        assert!(m_edit.matches("Write"));
        assert!(!m_edit.matches("MultiEdit"));
        assert!(!m_edit.matches("Bash"));

        let m_mcp = Matcher::compile("mcp__plugin_github_github__.*").unwrap();
        assert!(m_mcp.matches("mcp__plugin_github_github__create_pull_request"));
        assert!(!m_mcp.matches("mcp__claude_ai_Slack__post"));

        let m_anchor = Matcher::compile("^compact$").unwrap();
        assert!(m_anchor.matches("compact"));
        assert!(!m_anchor.matches("clear"));
        assert!(!m_anchor.matches("compact2"));

        let m_combo = Matcher::compile("Edit|Write|MultiEdit|NotebookEdit|mcp__.*").unwrap();
        assert!(m_combo.matches("NotebookEdit"));
        assert!(m_combo.matches("mcp__foo__bar"));
        assert!(!m_combo.matches("Bash"));
    }

    #[test]
    fn rejects_quantifier_above_nfa_limit() {
        assert!(Matcher::compile("a{4097}").is_err());
        assert!(Matcher::compile("(){1000000000}").is_err());
        assert!(Matcher::compile("a{0,4097}").is_err());
        assert!(Matcher::compile("a{4097,}").is_err());
        assert!(Matcher::compile("(){4097,}").is_err());
        // 入れ子の空 Repeat は min の積で膨らまずにコンパイルできる
        assert!(Matcher::compile("(((){4096}){4096}){4096}").is_ok());
        assert!(Matcher::compile("((a{2}){2})").unwrap().matches("aaaa"));
        assert!(Matcher::compile("a{100}").is_ok());
        assert!(Matcher::compile("a{2,5}").is_ok());
    }

    #[test]
    fn rejects_unknown_event() {
        assert!(HookEvent::parse("PreToolUse").is_ok());
        assert!(HookEvent::parse("UnknownEvent").is_err());
    }

    #[test]
    fn empty_pattern_matches_only_empty_string_per_adr_387() {
        let m_empty = Matcher::compile("").unwrap();
        assert!(m_empty.matches(""));
        assert!(!m_empty.matches("Bash"));
        assert!(!m_empty.matches("a"));
    }

    #[test]
    fn handles_class_and_standalone_escapes_without_silent_literalization() {
        let m_digit_cls = Matcher::compile(r"[\d]+").unwrap();
        assert!(m_digit_cls.matches("0129"));
        assert!(!m_digit_cls.matches("d"));

        let m_word_cls = Matcher::compile(r"[\w]+").unwrap();
        assert!(m_word_cls.matches("Az_09"));
        assert!(!m_word_cls.matches("!"));

        let m_space_cls = Matcher::compile(r"[\s]+").unwrap();
        assert!(m_space_cls.matches(" \t\r\n"));
        assert!(!m_space_cls.matches("s"));

        let m_ctrl = Matcher::compile(r"\n\t\r[\n\t]").unwrap();
        assert!(m_ctrl.matches("\n\t\r\n"));
        assert!(!m_ctrl.matches("ntrn"));

        let m_lit = Matcher::compile(r"\.\[\]\-\\").unwrap();
        assert!(m_lit.matches(".[]-\\"));

        let m_trailing_hyphen = Matcher::compile(r"[\d-]+").unwrap();
        assert!(m_trailing_hyphen.matches("1-2"));

        for bad in [
            r"[\d-z]",
            r"[a-\d]",
            r"[\d--]",
            r"\D",
            r"\W",
            r"\S",
            r"\b",
            r"\0",
            r"[\D]",
            r"[\W]",
            r"[\S]",
            r"[\b]",
        ] {
            assert!(
                Matcher::compile(bad).is_err(),
                "unsupported/invalid escape must fail closed: {bad}"
            );
        }
    }

    #[test]
    fn enforces_nesting_and_instruction_limits() {
        let deep = format!("{}a{}", "(".repeat(70), ")".repeat(70));
        assert!(Matcher::compile(&deep).is_err());

        let huge_repeat = "a{5000}";
        assert!(Matcher::compile(huge_repeat).is_err());

        let ok_nested = format!("{}a{}", "(".repeat(10), ")".repeat(10));
        assert!(Matcher::compile(&ok_nested).unwrap().matches("a"));
    }
}
