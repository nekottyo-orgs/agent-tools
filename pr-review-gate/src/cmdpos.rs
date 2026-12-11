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
    /// Double-quote inners eligible for substitution extraction:
    /// (byte offset of the inner text in the raw line, inner text).
    dq_inners: Vec<(usize, String)>,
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
enum CasePhase {
    Header { seen_word: bool },
    Pattern { allow_esac: bool },
    Body,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SliceFrame {
    SubshellParen,
    WordParen,
    ExtglobParen,
    ParamBrace,
    Case(CasePhase),
    /// Arithmetic `$((...))` grouping frame, pushed by
    /// `push_arith_if_present` (consumer) and by the `$(` pending flag
    /// in `advance_char` (slicer/WalkScanner/DQ sub-states). Words
    /// directly inside arithmetic are not commands (a variable named
    /// `case` is not a case construct), mirroring
    /// `ParamBrace`/`ExtglobParen` in `finish_word`.
    ArithParen,
    /// Quote frames for the substitution consumer's shared stack:
    /// single-quote, double-quote and backtick regions. The slicer keeps
    /// quotes in its separate `QuoteFrame` stack and never pushes these.
    SingleQ,
    DoubleQ,
    BacktickQ,
}

#[derive(Debug, Clone, Copy)]
struct LineContState {
    at_word_start: bool,
    at_cmd_start: bool,
    prev: Option<char>,
    bang_at_cmd_start: bool,
    word_buf: [u8; 8],
    word_len: u8,
    word_cmd_start: bool,
    dollar_paren_pending: bool,
}

#[derive(Debug, Clone)]
struct UnquotedState {
    in_bt: bool,
    /// Generation id of the currently open backtick instance, allocated
    /// from the owning `LexState`'s counter when it opens. `Some` iff
    /// `in_bt`; distinguishes an ancestor backtick that is still open
    /// from a different backtick opened later (round 8).
    bt_id: Option<u64>,
    frame_stack: Vec<SliceFrame>,
    line_cont: Option<LineContState>,
    at_word_start: bool,
    at_cmd_start: bool,
    prev: Option<char>,
    bang_at_cmd_start: bool,
    word_buf: [u8; 8],
    word_len: u8,
    word_cmd_start: bool,
    extglob_enabled: bool,
    // True only immediately after a `$(` opener: a following `(` is
    // the arithmetic second paren, not a subshell/process subst.
    dollar_paren_pending: bool,
}

impl Default for UnquotedState {
    fn default() -> Self {
        Self::new(false)
    }
}

impl UnquotedState {
    fn new(extglob_enabled: bool) -> Self {
        Self {
            in_bt: false,
            bt_id: None,
            frame_stack: Vec::new(),
            line_cont: None,
            at_word_start: true,
            at_cmd_start: true,
            prev: None,
            bang_at_cmd_start: false,
            word_buf: [0; 8],
            word_len: 0,
            word_cmd_start: false,
            extglob_enabled,
            dollar_paren_pending: false,
        }
    }

    fn suppress_hash_comment(&self) -> bool {
        matches!(
            self.frame_stack.last(),
            Some(SliceFrame::ParamBrace | SliceFrame::ExtglobParen)
        )
    }

    fn in_non_cmd_frame(&self) -> bool {
        matches!(
            self.frame_stack.last(),
            Some(
                SliceFrame::ParamBrace
                    | SliceFrame::ExtglobParen
                    | SliceFrame::ArithParen
                    | SliceFrame::Case(CasePhase::Header { .. } | CasePhase::Pattern { .. })
            )
        )
    }

    fn taint_word(&mut self) {
        if self.word_len == 0 {
            self.word_cmd_start = self.at_cmd_start;
        }
        self.word_len = u8::MAX;
    }

    fn begin_line(&mut self) {
        if let Some(cont) = self.line_cont.take() {
            self.at_word_start = cont.at_word_start;
            self.at_cmd_start = cont.at_cmd_start;
            self.prev = cont.prev;
            self.bang_at_cmd_start = cont.bang_at_cmd_start;
            self.word_buf = cont.word_buf;
            self.word_len = cont.word_len;
            self.word_cmd_start = cont.word_cmd_start;
            self.dollar_paren_pending = cont.dollar_paren_pending;
        } else {
            self.at_word_start = true;
            self.at_cmd_start = !self.in_non_cmd_frame();
            self.prev = None;
            self.bang_at_cmd_start = false;
            self.word_len = 0;
            self.word_cmd_start = false;
            self.dollar_paren_pending = false;
        }
    }

    fn save_line_cont(&mut self) {
        self.line_cont = Some(LineContState {
            at_word_start: self.at_word_start,
            at_cmd_start: self.at_cmd_start,
            prev: self.prev,
            bang_at_cmd_start: self.bang_at_cmd_start,
            word_buf: self.word_buf,
            word_len: self.word_len,
            word_cmd_start: self.word_cmd_start,
            dollar_paren_pending: self.dollar_paren_pending,
        });
        self.at_word_start = false;
        self.at_cmd_start = false;
        self.prev = None;
        self.bang_at_cmd_start = false;
        self.dollar_paren_pending = false;
    }

    fn after_escape(&mut self) {
        self.taint_word();
        self.at_word_start = false;
        self.at_cmd_start = false;
        self.prev = None;
        self.bang_at_cmd_start = false;
        self.dollar_paren_pending = false;
    }

    fn after_quote_open(&mut self, q: char) {
        self.taint_word();
        self.at_word_start = false;
        self.at_cmd_start = false;
        self.prev = Some(q);
        self.bang_at_cmd_start = false;
        self.dollar_paren_pending = false;
    }

    fn after_quote_close(&mut self, q: char) {
        self.taint_word();
        self.at_word_start = false;
        self.at_cmd_start = false;
        self.prev = Some(q);
        self.bang_at_cmd_start = false;
        self.dollar_paren_pending = false;
    }

    fn toggle_backtick(&mut self, next_bt_id: &mut u64) {
        self.taint_word();
        self.in_bt = !self.in_bt;
        self.bt_id = if self.in_bt {
            let id = *next_bt_id;
            *next_bt_id += 1;
            Some(id)
        } else {
            None
        };
        self.at_word_start = false;
        self.at_cmd_start = false;
        self.prev = Some('`');
        self.bang_at_cmd_start = false;
        self.dollar_paren_pending = false;
    }

    fn finish_word(&mut self) {
        if self.word_len == 0 {
            return;
        }
        let was_cmd_start = self.word_cmd_start;
        let word_bytes = if self.word_len != u8::MAX {
            Some(&self.word_buf[..self.word_len as usize])
        } else {
            None
        };
        let word = word_bytes.and_then(|b| std::str::from_utf8(b).ok());
        self.word_len = 0;
        self.word_cmd_start = false;

        if self.in_bt {
            return;
        }

        match self.frame_stack.last_mut() {
            Some(SliceFrame::ParamBrace | SliceFrame::ExtglobParen | SliceFrame::ArithParen) => {
                return
            }
            Some(SliceFrame::Case(CasePhase::Header { seen_word })) => {
                if *seen_word && word == Some("in") {
                    *self.frame_stack.last_mut().unwrap() =
                        SliceFrame::Case(CasePhase::Pattern { allow_esac: true });
                    self.at_cmd_start = false;
                } else {
                    *seen_word = true;
                }
                return;
            }
            Some(SliceFrame::Case(CasePhase::Pattern { allow_esac })) => {
                if *allow_esac && word == Some("esac") {
                    self.frame_stack.pop();
                    self.at_cmd_start = false;
                } else {
                    *allow_esac = false;
                }
                return;
            }
            Some(SliceFrame::Case(CasePhase::Body)) if was_cmd_start && word == Some("esac") => {
                self.frame_stack.pop();
                self.at_cmd_start = false;
                return;
            }
            _ => {}
        }

        if was_cmd_start {
            if word == Some("case") {
                self.frame_stack
                    .push(SliceFrame::Case(CasePhase::Header { seen_word: false }));
                self.at_cmd_start = false;
            } else if matches!(
                word,
                Some("if" | "elif" | "while" | "until" | "then" | "else" | "do" | "{")
            ) {
                self.at_cmd_start = true;
            }
        }
    }

    fn advance_char(&mut self, c: char) {
        let dollar_paren_pending = std::mem::replace(&mut self.dollar_paren_pending, false);
        match c {
            '!' => {
                if self.word_len == 0 {
                    let is_cmd_bang =
                        self.at_cmd_start && self.prev != Some('!') && !self.in_non_cmd_frame();
                    self.bang_at_cmd_start = is_cmd_bang;
                    self.at_word_start = false;
                    self.at_cmd_start = is_cmd_bang;
                    if let Some(SliceFrame::Case(CasePhase::Pattern { allow_esac })) =
                        self.frame_stack.last_mut()
                    {
                        *allow_esac = false;
                    }
                    self.prev = Some('!');
                } else {
                    self.taint_word();
                    self.at_word_start = false;
                    self.at_cmd_start = false;
                    self.bang_at_cmd_start = false;
                    self.prev = Some('!');
                }
            }
            '(' => {
                self.finish_word();
                let is_negation_subshell =
                    self.prev == Some('!') && self.bang_at_cmd_start && !self.extglob_enabled;
                let is_extglob_prefix = matches!(self.prev, Some('@' | '+' | '*' | '?'))
                    || (self.prev == Some('!') && !is_negation_subshell);
                if !self.in_bt && dollar_paren_pending {
                    // Second `(` of `$((`: arithmetic expansion. Its
                    // words are not commands, so a variable named
                    // `case` behind `<`/`>` (or any other operator)
                    // must not push a Case frame.
                    self.frame_stack.push(SliceFrame::ArithParen);
                    self.at_word_start = false;
                    self.at_cmd_start = false;
                } else if !self.in_bt {
                    match self.frame_stack.last() {
                        Some(SliceFrame::ParamBrace) => {
                            if self.prev == Some('$') {
                                self.frame_stack.push(SliceFrame::WordParen);
                                self.at_word_start = true;
                                self.at_cmd_start = true;
                                self.dollar_paren_pending = true;
                            } else {
                                self.at_word_start = false;
                                self.at_cmd_start = false;
                            }
                        }
                        Some(SliceFrame::ExtglobParen) => {
                            let frame = if is_extglob_prefix {
                                SliceFrame::ExtglobParen
                            } else if matches!(self.prev, Some('$' | '<' | '>')) {
                                SliceFrame::WordParen
                            } else {
                                SliceFrame::SubshellParen
                            };
                            self.frame_stack.push(frame);
                            if self.prev == Some('$') {
                                self.dollar_paren_pending = true;
                            }
                            self.at_word_start = false;
                            self.at_cmd_start = false;
                        }
                        Some(SliceFrame::ArithParen) => {
                            // A nested `$(...)` inside
                            // arithmetic starts a fresh command context;
                            // any other `(` is an arithmetic grouping paren
                            // whose words are not commands. In particular
                            // a `(` after `<`/`>` is grouping behind a
                            // comparison/shift operator, not process
                            // substitution (which does not exist inside
                            // arithmetic: `$(( <(echo 1) ))` is a bash
                            // syntax error).
                            if matches!(self.prev, Some('$')) {
                                self.frame_stack.push(SliceFrame::WordParen);
                                self.at_word_start = true;
                                self.at_cmd_start = true;
                                self.dollar_paren_pending = true;
                            } else {
                                self.frame_stack.push(SliceFrame::ArithParen);
                                self.at_word_start = false;
                                self.at_cmd_start = false;
                            }
                        }
                        _ => {
                            if matches!(self.prev, Some('$' | '<' | '>')) {
                                self.frame_stack.push(SliceFrame::WordParen);
                                self.at_word_start = true;
                                self.at_cmd_start = true;
                                if self.prev == Some('$') {
                                    self.dollar_paren_pending = true;
                                }
                            } else if is_extglob_prefix {
                                self.frame_stack.push(SliceFrame::ExtglobParen);
                                self.at_word_start = false;
                                self.at_cmd_start = false;
                            } else if matches!(
                                self.frame_stack.last(),
                                Some(SliceFrame::Case(CasePhase::Pattern { .. }))
                            ) {
                                // `case x in (pat) ...` の先頭 `(` は単一の `)` で閉じるため frame を積まない
                                if let Some(SliceFrame::Case(CasePhase::Pattern { allow_esac })) =
                                    self.frame_stack.last_mut()
                                {
                                    *allow_esac = false;
                                }
                                self.at_word_start = true;
                                self.at_cmd_start = false;
                            } else {
                                self.frame_stack.push(SliceFrame::SubshellParen);
                                self.at_word_start = true;
                                self.at_cmd_start = true;
                            }
                        }
                    }
                } else {
                    self.at_word_start = !is_extglob_prefix;
                    self.at_cmd_start = self.at_word_start;
                }
                self.prev = Some('(');
                self.bang_at_cmd_start = false;
            }
            ')' => {
                self.finish_word();
                if !self.in_bt {
                    match self.frame_stack.last_mut() {
                        Some(
                            SliceFrame::WordParen
                            | SliceFrame::ExtglobParen
                            | SliceFrame::ArithParen,
                        ) => {
                            self.frame_stack.pop();
                            self.at_word_start = false;
                            self.at_cmd_start = false;
                        }
                        Some(SliceFrame::SubshellParen) => {
                            self.frame_stack.pop();
                            self.at_word_start = true;
                            self.at_cmd_start = false;
                        }
                        Some(SliceFrame::Case(phase @ CasePhase::Pattern { .. })) => {
                            *phase = CasePhase::Body;
                            self.at_word_start = true;
                            self.at_cmd_start = true;
                        }
                        Some(
                            SliceFrame::ParamBrace
                            | SliceFrame::SingleQ
                            | SliceFrame::DoubleQ
                            | SliceFrame::BacktickQ,
                        ) => {
                            // Quote frames are unreachable here in the
                            // slicer (quotes live in QuoteFrame) and in the
                            // consumer (quote tops dispatch separately);
                            // a `)` there is literal text.
                            self.at_word_start = false;
                            self.at_cmd_start = false;
                        }
                        Some(SliceFrame::Case(CasePhase::Header { .. } | CasePhase::Body))
                        | None => {
                            self.at_word_start = true;
                            self.at_cmd_start = false;
                        }
                    }
                } else {
                    self.at_word_start = true;
                    self.at_cmd_start = false;
                }
                self.prev = Some(')');
                self.bang_at_cmd_start = false;
            }
            '{' => {
                if !self.in_bt && self.prev == Some('$') {
                    self.taint_word();
                    self.frame_stack.push(SliceFrame::ParamBrace);
                    self.at_word_start = false;
                    self.at_cmd_start = false;
                } else if self.word_len == 0 && self.at_cmd_start && !self.in_non_cmd_frame() {
                    self.word_cmd_start = true;
                    self.word_buf[0] = b'{';
                    self.word_len = 1;
                    self.at_word_start = false;
                    self.at_cmd_start = false;
                } else {
                    self.taint_word();
                    self.at_word_start = false;
                    self.at_cmd_start = false;
                }
                self.prev = Some('{');
                self.bang_at_cmd_start = false;
            }
            '}' => {
                if !self.in_bt && self.frame_stack.last() == Some(&SliceFrame::ParamBrace) {
                    self.frame_stack.pop();
                }
                self.taint_word();
                self.at_word_start = false;
                self.at_cmd_start = false;
                self.prev = Some('}');
                self.bang_at_cmd_start = false;
            }
            '$' => {
                self.taint_word();
                self.at_word_start = false;
                self.at_cmd_start = false;
                self.bang_at_cmd_start = false;
                // `$$` は PID 展開のため後続の `{` / `(` を展開開始とみなさない
                if !self.in_bt && self.prev == Some('$') {
                    self.prev = None;
                } else {
                    self.prev = Some('$');
                }
            }
            ' ' | '\t' => {
                self.finish_word();
                self.at_word_start = true;
                self.prev = Some(c);
                self.bang_at_cmd_start = false;
            }
            ';' => {
                self.finish_word();
                self.at_word_start = true;
                self.bang_at_cmd_start = false;
                if !self.in_bt
                    && self.prev == Some(';')
                    && self.frame_stack.last() == Some(&SliceFrame::Case(CasePhase::Body))
                {
                    *self.frame_stack.last_mut().unwrap() =
                        SliceFrame::Case(CasePhase::Pattern { allow_esac: true });
                    self.at_cmd_start = false;
                } else {
                    self.at_cmd_start = !self.in_non_cmd_frame();
                }
                self.prev = Some(';');
            }
            '&' => {
                self.finish_word();
                self.at_word_start = true;
                self.bang_at_cmd_start = false;
                if !self.in_bt
                    && self.prev == Some(';')
                    && self.frame_stack.last() == Some(&SliceFrame::Case(CasePhase::Body))
                {
                    *self.frame_stack.last_mut().unwrap() =
                        SliceFrame::Case(CasePhase::Pattern { allow_esac: true });
                    self.at_cmd_start = false;
                } else if matches!(self.prev, Some('<' | '>')) {
                    self.at_cmd_start = false;
                } else {
                    self.at_cmd_start = !self.in_non_cmd_frame();
                }
                self.prev = Some('&');
            }
            '|' => {
                self.finish_word();
                self.at_word_start = true;
                self.bang_at_cmd_start = false;
                if self.prev == Some('>') {
                    self.at_cmd_start = false;
                } else {
                    self.at_cmd_start = !self.in_non_cmd_frame();
                }
                self.prev = Some('|');
            }
            '<' | '>' => {
                self.finish_word();
                self.at_word_start = true;
                self.at_cmd_start = false;
                self.bang_at_cmd_start = false;
                if let Some(SliceFrame::Case(CasePhase::Pattern { allow_esac })) =
                    self.frame_stack.last_mut()
                {
                    *allow_esac = false;
                }
                self.prev = Some(c);
            }
            _ => {
                if self.word_len == 0 {
                    self.word_cmd_start = self.at_cmd_start;
                    if c.is_ascii_alphabetic() {
                        self.word_buf[0] = c as u8;
                        self.word_len = 1;
                    } else {
                        self.word_len = u8::MAX;
                    }
                } else if self.word_len != u8::MAX {
                    if (self.word_len as usize) < self.word_buf.len()
                        && (c.is_ascii_alphanumeric() || c == '_')
                        && self.word_buf[0] != b'{'
                    {
                        self.word_buf[self.word_len as usize] = c as u8;
                        self.word_len += 1;
                    } else {
                        self.word_len = u8::MAX;
                    }
                }
                self.at_word_start = false;
                self.at_cmd_start = false;
                self.bang_at_cmd_start = false;
                self.prev = Some(c);
            }
        }
    }
}

#[derive(Debug, Clone)]
enum QuoteFrame {
    Single,
    Double { prev_dollar: bool },
    DqParamBrace { prev_dollar: bool },
    DqCmdSubst(Box<UnquotedState>),
}

#[derive(Debug, Clone, Default)]
struct LexState {
    quote_stack: Vec<QuoteFrame>,
    unquoted: UnquotedState,
    /// Shared backtick generation counter for every `UnquotedState`
    /// owned by this scan (top-level and nested DQ command
    /// substitutions). Sharing one counter makes ids unique across
    /// sibling/nested states, while clones started from the same
    /// line-start state allocate identical ids for the same opening
    /// characters in the same order — which is what lets a heredoc
    /// snapshot (scanned from a line-start clone) recognize the same
    /// still-open backtick instance at EOL (round 8).
    next_bt_id: u64,
}

fn push_escaped_or_char(
    masked: &mut String,
    byte_map: &mut Vec<usize>,
    escaped_chars: &mut Vec<(usize, char)>,
    idx: usize,
    c: char,
    next: Option<(usize, char)>,
) {
    if let Some((next_idx, next_c)) = next {
        if matches!(
            next_c,
            '"' | '\'' | ';' | '&' | '|' | '(' | ')' | '{' | '}' | '`' | '$' | '<'
        ) {
            let e_masked_start = masked.len();
            push_str_mapped(masked, byte_map, "__E__", idx);
            escaped_chars.push((e_masked_start, next_c));
        } else {
            push_char_mapped(masked, byte_map, c, idx);
            push_char_mapped(masked, byte_map, next_c, next_idx);
        }
    } else {
        push_char_mapped(masked, byte_map, c, idx);
    }
}

enum QuoteStepOutcome {
    Continue,
    ClosedOutermost,
    CommentInCmdSubst,
}

/// Fresh DQ `$(...)` sub-state: a directly following `(` is the
/// arithmetic second paren (see `dollar_paren_pending`).
fn new_dollar_paren_sub(extglob_enabled: bool) -> Box<UnquotedState> {
    let mut sub = UnquotedState::new(extglob_enabled);
    sub.dollar_paren_pending = true;
    Box::new(sub)
}

fn step_quote_stack<I>(
    c: char,
    it: &mut I,
    state: &mut LexState,
    mut quote_buf: Option<&mut String>,
    multiline_newlines: bool,
) -> QuoteStepOutcome
where
    I: Iterator<Item = (usize, char)>,
{
    enum StackStep {
        None,
        Push(QuoteFrame),
        Pop,
        BreakComment,
    }

    let push_buf = |buf: &mut Option<&mut String>, ch: char| {
        if let Some(b) = buf.as_mut() {
            b.push(ch);
        }
    };

    let extglob_enabled = state.unquoted.extglob_enabled;
    let step = match state.quote_stack.last_mut().unwrap() {
        QuoteFrame::Single => {
            if c == '\'' {
                StackStep::Pop
            } else {
                push_buf(&mut quote_buf, c);
                StackStep::None
            }
        }
        QuoteFrame::Double { prev_dollar } | QuoteFrame::DqParamBrace { prev_dollar }
            if c == '\\' =>
        {
            *prev_dollar = false;
            push_buf(&mut quote_buf, c);
            if let Some((_, next_c)) = it.next() {
                push_buf(&mut quote_buf, next_c);
            }
            StackStep::None
        }
        QuoteFrame::Double { prev_dollar } => {
            if c == '"' {
                *prev_dollar = false;
                StackStep::Pop
            } else if c == '$' {
                push_buf(&mut quote_buf, c);
                *prev_dollar = !*prev_dollar;
                StackStep::None
            } else if *prev_dollar && c == '{' {
                *prev_dollar = false;
                push_buf(&mut quote_buf, c);
                StackStep::Push(QuoteFrame::DqParamBrace { prev_dollar: false })
            } else if *prev_dollar && c == '(' {
                *prev_dollar = false;
                push_buf(&mut quote_buf, c);
                StackStep::Push(QuoteFrame::DqCmdSubst(new_dollar_paren_sub(
                    extglob_enabled,
                )))
            } else {
                *prev_dollar = false;
                push_buf(&mut quote_buf, c);
                StackStep::None
            }
        }
        QuoteFrame::DqParamBrace { prev_dollar } => {
            if c == '}' {
                *prev_dollar = false;
                push_buf(&mut quote_buf, c);
                StackStep::Pop
            } else if c == '"' {
                *prev_dollar = false;
                push_buf(&mut quote_buf, c);
                StackStep::Push(QuoteFrame::Double { prev_dollar: false })
            } else if c == '$' {
                push_buf(&mut quote_buf, c);
                *prev_dollar = !*prev_dollar;
                StackStep::None
            } else if *prev_dollar && c == '{' {
                *prev_dollar = false;
                push_buf(&mut quote_buf, c);
                StackStep::Push(QuoteFrame::DqParamBrace { prev_dollar: false })
            } else if *prev_dollar && c == '(' {
                *prev_dollar = false;
                push_buf(&mut quote_buf, c);
                StackStep::Push(QuoteFrame::DqCmdSubst(new_dollar_paren_sub(
                    extglob_enabled,
                )))
            } else {
                *prev_dollar = false;
                push_buf(&mut quote_buf, c);
                StackStep::None
            }
        }
        QuoteFrame::DqCmdSubst(sub) => {
            if multiline_newlines && c == '\n' {
                if sub.line_cont.is_none() {
                    sub.finish_word();
                }
                sub.begin_line();
                StackStep::None
            } else if c == '#' && !sub.in_bt && sub.at_word_start && !sub.suppress_hash_comment() {
                if multiline_newlines {
                    for (_, nc) in it.by_ref() {
                        if nc == '\n' {
                            sub.begin_line();
                            break;
                        }
                    }
                    StackStep::None
                } else {
                    push_buf(&mut quote_buf, c);
                    if let Some(b) = quote_buf.as_mut() {
                        for (_, rest_c) in it.by_ref() {
                            b.push(rest_c);
                        }
                    }
                    StackStep::BreakComment
                }
            } else if c == ')' && !sub.in_bt {
                sub.finish_word();
                push_buf(&mut quote_buf, c);
                if sub.frame_stack.is_empty() {
                    StackStep::Pop
                } else {
                    sub.advance_char(c);
                    StackStep::None
                }
            } else if c == '\\' {
                push_buf(&mut quote_buf, c);
                if let Some((_, next_c)) = it.next() {
                    push_buf(&mut quote_buf, next_c);
                    if multiline_newlines && next_c == '\n' {
                        sub.save_line_cont();
                        sub.begin_line();
                    } else {
                        sub.after_escape();
                    }
                } else {
                    sub.save_line_cont();
                }
                StackStep::None
            } else if c == '\'' {
                push_buf(&mut quote_buf, c);
                sub.after_quote_open('\'');
                StackStep::Push(QuoteFrame::Single)
            } else if c == '"' {
                push_buf(&mut quote_buf, c);
                sub.after_quote_open('"');
                StackStep::Push(QuoteFrame::Double { prev_dollar: false })
            } else if c == '`' {
                push_buf(&mut quote_buf, c);
                sub.toggle_backtick(&mut state.next_bt_id);
                StackStep::None
            } else {
                push_buf(&mut quote_buf, c);
                sub.advance_char(c);
                StackStep::None
            }
        }
    };

    match step {
        StackStep::None => QuoteStepOutcome::Continue,
        StackStep::Push(frame) => {
            state.quote_stack.push(frame);
            QuoteStepOutcome::Continue
        }
        StackStep::Pop => {
            let popped = state.quote_stack.pop();
            if state.quote_stack.is_empty() {
                state.unquoted.after_quote_close(c);
                QuoteStepOutcome::ClosedOutermost
            } else {
                if matches!(popped, Some(QuoteFrame::Single | QuoteFrame::Double { .. })) {
                    push_buf(&mut quote_buf, c);
                }
                if let Some(QuoteFrame::DqCmdSubst(sub)) = state.quote_stack.last_mut() {
                    let closed_char = match popped {
                        Some(QuoteFrame::Single) => '\'',
                        Some(QuoteFrame::Double { .. }) => '"',
                        Some(QuoteFrame::DqParamBrace { .. }) => '}',
                        Some(QuoteFrame::DqCmdSubst(_)) => ')',
                        None => c,
                    };
                    sub.after_quote_close(closed_char);
                }
                QuoteStepOutcome::Continue
            }
        }
        StackStep::BreakComment => QuoteStepOutcome::CommentInCmdSubst,
    }
}

/// 1 パスの文字走査でクォート区間を `__Q__` に置換する (`build_mask = false` 時は状態遷移のみ行う)。
/// 複数行にまたがるクォート状態・二重引用符内 `${...}` / `$(...)` 入れ子・バッククォート状態・
/// `frame_stack` (`case` / `extglob` / `(...)` / `${...}`)・行継続を引き継ぐ。
fn lex_line(raw_line: &str, state: &mut LexState, build_mask: bool) -> Option<MaskedLine> {
    let mut it = raw_line.char_indices();
    let cap = if build_mask { raw_line.len() } else { 0 };
    let mut masked = String::with_capacity(cap);
    let mut byte_map = Vec::with_capacity(cap);
    let mut closed_quotes = Vec::new();
    let mut escaped_chars = Vec::new();
    let mut quote_inner = String::new();
    let mut quote_orig_start = 0usize;
    let mut dq_inners: Vec<(usize, String)> = Vec::new();
    let mut open_quote_start: Option<usize> = None;
    let started_in_quote = !state.quote_stack.is_empty();
    let mut first_close_after: Option<usize> = None;
    let mut active_len = raw_line.len();

    if state.quote_stack.is_empty() {
        state.unquoted.begin_line();
    } else if let Some(QuoteFrame::DqCmdSubst(sub)) = state.quote_stack.last_mut() {
        sub.begin_line();
    }

    let mut broke_on_comment = false;
    while let Some((idx, c)) = it.next() {
        if !state.quote_stack.is_empty() {
            let buf = if build_mask {
                Some(&mut quote_inner)
            } else {
                None
            };
            match step_quote_stack(c, &mut it, state, buf, false) {
                QuoteStepOutcome::Continue => {}
                QuoteStepOutcome::ClosedOutermost => {
                    let is_multiline_close = started_in_quote && first_close_after.is_none();
                    if build_mask {
                        let q_masked_start = masked.len();
                        push_str_mapped(&mut masked, &mut byte_map, "__Q__", quote_orig_start);
                        if c == '"' {
                            let inner_start = if is_multiline_close {
                                0
                            } else {
                                quote_orig_start + 1
                            };
                            dq_inners.push((inner_start, quote_inner.clone()));
                        }
                        open_quote_start = None;
                        if is_multiline_close {
                            // 複数行クォートの閉じ行断片は単一行クォート語として展開しない
                            quote_inner.clear();
                            first_close_after = Some(idx + c.len_utf8());
                        } else {
                            closed_quotes.push((q_masked_start, std::mem::take(&mut quote_inner)));
                        }
                    } else if is_multiline_close {
                        first_close_after = Some(idx + c.len_utf8());
                    }
                }
                QuoteStepOutcome::CommentInCmdSubst => {
                    broke_on_comment = true;
                    break;
                }
            }
            continue;
        }

        match c {
            '#' if !state.unquoted.in_bt
                && state.unquoted.at_word_start
                && !state.unquoted.suppress_hash_comment() =>
            {
                active_len = idx;
                broke_on_comment = true;
                break;
            }
            '\\' => {
                let next = it.next();
                if build_mask {
                    push_escaped_or_char(
                        &mut masked,
                        &mut byte_map,
                        &mut escaped_chars,
                        idx,
                        c,
                        next,
                    );
                }
                if next.is_some() {
                    state.unquoted.after_escape();
                } else {
                    state.unquoted.save_line_cont();
                }
            }
            '"' | '\'' => {
                state.unquoted.after_quote_open(c);
                quote_orig_start = idx;
                open_quote_start = Some(idx);
                quote_inner.clear();
                state.quote_stack.push(if c == '\'' {
                    QuoteFrame::Single
                } else {
                    QuoteFrame::Double { prev_dollar: false }
                });
            }
            '`' => {
                state.unquoted.toggle_backtick(&mut state.next_bt_id);
                if build_mask {
                    push_char_mapped(&mut masked, &mut byte_map, c, idx);
                }
            }
            _ => {
                if build_mask {
                    push_char_mapped(&mut masked, &mut byte_map, c, idx);
                }
                state.unquoted.advance_char(c);
            }
        }
    }

    if !broke_on_comment {
        if state.quote_stack.is_empty() && state.unquoted.line_cont.is_none() {
            state.unquoted.finish_word();
        } else if let Some(QuoteFrame::DqCmdSubst(sub)) = state.quote_stack.last_mut() {
            if sub.line_cont.is_none() {
                sub.finish_word();
            }
        }
    }

    if !build_mask {
        return None;
    }

    if !state.quote_stack.is_empty() {
        if started_in_quote && masked.is_empty() {
            return None;
        }
        if matches!(state.quote_stack.first(), Some(QuoteFrame::Double { .. })) {
            if let Some(s) = open_quote_start {
                dq_inners.push((s + 1, quote_inner.clone()));
            }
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
        dq_inners,
        escaped_chars,
        unquoted_tail_start,
        active_len,
    })
}

fn mask_line(raw_line: &str, state: &mut LexState) -> Option<MaskedLine> {
    lex_line(raw_line, state, true)
}

fn update_extglob_from_line(raw_line: &str, ml: &MaskedLine, state: &mut LexState) {
    if ml.unquoted_tail_start >= ml.active_len {
        return;
    }
    let active_tail = &raw_line[ml.unquoted_tail_start..ml.active_len];
    for seg in split_unquoted_separators(active_tail) {
        let trimmed = trim(seg);
        if trimmed.is_empty() {
            continue;
        }
        let tokens = crate::bash_post::tokenize(trimmed);
        let cmd_tokens = if tokens.first().map(String::as_str) == Some("builtin") {
            tokens.get(1..).unwrap_or(&[])
        } else {
            tokens.as_slice()
        };
        if cmd_tokens.first().map(String::as_str) == Some("shopt")
            && cmd_tokens.iter().any(|t| t == "extglob")
        {
            for tok in &cmd_tokens[1..] {
                if tok.starts_with('-') && !tok.starts_with("--") {
                    if tok[1..].contains('s') {
                        state.unquoted.extglob_enabled = true;
                    } else if tok[1..].contains('u') {
                        state.unquoted.extglob_enabled = false;
                    }
                }
            }
        }
    }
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
                if next == '\n' {
                    // \<newline> is removed entirely by bash.
                    it.next();
                    continue;
                }
                if matches!(next, '"' | '\\' | '$' | '`') {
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

/// End index (exclusive) of the backtick substitution starting at `start`.
pub(crate) fn consume_backtick_end(chars: &[char], start: usize) -> usize {
    if chars.get(start) != Some(&'`') {
        return start;
    }
    let mut i = start + 1;
    while i < chars.len() {
        if chars[i] == '\\' && i + 1 < chars.len() && matches!(chars[i + 1], '$' | '`' | '\\') {
            i += 2;
        } else if chars[i] == '`' {
            return i + 1;
        } else {
            i += 1;
        }
    }
    chars.len()
}

/// Feed a `$(` / `${` opener (or the nested one inside double quotes)
/// through the shared [`UnquotedState`] machine. `advance_char('$')`
/// clears `prev` for `$$` (PID), but for opener recognition the `$`
/// must remain the previous character, so restore it before feeding
/// the bracket.
fn feed_dollar_opener(state: &mut UnquotedState, opener: char) {
    state.advance_char('$');
    state.prev = Some('$');
    state.advance_char(opener);
}

/// After a `$(` opener, a directly following `(` makes this arithmetic
/// expansion `$((...))`: push the [`SliceFrame::ArithParen`] frame
/// instead of letting the frame machine open a subshell whose first
/// word (e.g. a variable named `case`) would be misread as a command.
/// The char-by-char slicer paths get the same frame from
/// `dollar_paren_pending` in `advance_char`; this manual push clears
/// that flag so a grouping `(` next is not mistaken for the opener.
/// Returns the index just past the arithmetic `(`.
fn push_arith_if_present(state: &mut UnquotedState, chars: &[char], i: usize) -> usize {
    if chars.get(i) == Some(&'(') {
        state.frame_stack.push(SliceFrame::ArithParen);
        state.at_word_start = false;
        state.at_cmd_start = false;
        state.prev = Some('(');
        state.bang_at_cmd_start = false;
        state.dollar_paren_pending = false;
        i + 1
    } else {
        i
    }
}

/// End index (exclusive) of the `$(...)` / `${...}` / `<(...)` / `>(...)`
/// starting at `start` (which must point at `$`, `<` or `>` immediately
/// followed by `(` or, for `$`, `{`). Unterminated input consumes to
/// the end (fail-closed: callers then see no tokens past the opener).
///
/// This drives the same [`UnquotedState`] frame machine the slicer
/// uses, with quote frames interleaved on the same stack, so boundary
/// rules are shared rather than duplicated: a case arm's `)` inside
/// `$(case ...)` transitions the case frame instead of popping the
/// substitution, a `)` inside quotes/backticks is literal, and a
/// process substitution `<(...)` / `>(...)` opens a `WordParen` frame
/// exactly like `$(...)` (prev-character rule in `advance_char`).
pub(crate) fn consume_subst_end(chars: &[char], start: usize) -> usize {
    let (Some(&first), Some(&second)) = (chars.get(start), chars.get(start + 1)) else {
        return (start + 1).min(chars.len());
    };
    let is_paren_init = matches!((first, second), ('$', '(') | ('<', '(') | ('>', '('));
    let is_brace_init = first == '$' && second == '{';
    if !is_paren_init && !is_brace_init {
        return (start + 1).min(chars.len());
    }
    let mut state = UnquotedState::new(false);
    let mut next_bt_id: u64 = 0;
    if first == '$' {
        feed_dollar_opener(&mut state, second);
    } else {
        // `<(` / `>(`: feeding `<`/`>` then `(` opens a WordParen
        // command context, like `$(`.
        state.advance_char(first);
        state.advance_char(second);
    }
    let mut i = start + 2;
    if first == '$' && second == '(' {
        i = push_arith_if_present(&mut state, chars, i);
    }
    while i < chars.len() && !state.frame_stack.is_empty() {
        let c = chars[i];
        match state.frame_stack.last().copied() {
            Some(SliceFrame::SingleQ) => {
                if c == '\'' {
                    state.frame_stack.pop();
                    state.after_quote_close('\'');
                }
                i += 1;
            }
            Some(SliceFrame::DoubleQ) => {
                if c == '\\'
                    && i + 1 < chars.len()
                    && matches!(chars[i + 1], '$' | '"' | '\\' | '`' | '\n')
                {
                    i += 2;
                } else if c == '"' {
                    state.frame_stack.pop();
                    state.after_quote_close('"');
                    i += 1;
                } else if c == '$' && chars.get(i + 1) == Some(&'(') {
                    feed_dollar_opener(&mut state, '(');
                    i += 2;
                    i = push_arith_if_present(&mut state, chars, i);
                } else if c == '$' && chars.get(i + 1) == Some(&'{') {
                    feed_dollar_opener(&mut state, '{');
                    i += 2;
                } else if c == '`' {
                    state.toggle_backtick(&mut next_bt_id);
                    state.frame_stack.push(SliceFrame::BacktickQ);
                    i += 1;
                } else {
                    i += 1;
                }
            }
            Some(SliceFrame::BacktickQ) => {
                if c == '\\' && i + 1 < chars.len() && matches!(chars[i + 1], '$' | '`' | '\\') {
                    i += 2;
                } else if c == '`' {
                    state.frame_stack.pop();
                    state.toggle_backtick(&mut next_bt_id);
                    i += 1;
                } else {
                    i += 1;
                }
            }
            _ => {
                if c == '\\' {
                    match chars.get(i + 1) {
                        Some('\n') => {
                            state.save_line_cont();
                            i += 2;
                            state.begin_line();
                        }
                        Some(_) => {
                            state.after_escape();
                            i += 2;
                        }
                        None => {
                            state.after_escape();
                            i += 1;
                        }
                    }
                } else if c == '\'' {
                    state.after_quote_open('\'');
                    state.frame_stack.push(SliceFrame::SingleQ);
                    i += 1;
                } else if c == '"' {
                    state.after_quote_open('"');
                    state.frame_stack.push(SliceFrame::DoubleQ);
                    i += 1;
                } else if c == '`' {
                    state.toggle_backtick(&mut next_bt_id);
                    state.frame_stack.push(SliceFrame::BacktickQ);
                    i += 1;
                } else if c == '#'
                    && !state.in_bt
                    && state.at_word_start
                    && !state.suppress_hash_comment()
                {
                    while i < chars.len() && chars[i] != '\n' {
                        i += 1;
                    }
                } else if c == '\n' {
                    state.finish_word();
                    state.begin_line();
                    i += 1;
                } else if c == '$' && chars.get(i + 1) == Some(&'(') {
                    feed_dollar_opener(&mut state, '(');
                    i += 2;
                    i = push_arith_if_present(&mut state, chars, i);
                } else if c == '$' && chars.get(i + 1) == Some(&'{') {
                    feed_dollar_opener(&mut state, '{');
                    i += 2;
                } else {
                    state.advance_char(c);
                    i += 1;
                }
            }
        }
    }
    i
}

struct DqSubstSpan {
    content_start: usize,
    content_end: usize,
    is_backtick: bool,
}

/// Find `$(...)` / `` `...` `` spans inside double-quoted text `inner`
/// (the raw text between the outer quotes). `${...}` is transparent:
/// substitutions nested in its word are reported. `$((...))` arithmetic
/// is transparent too, via recursion into its interior.
fn find_dq_substitution_spans(inner: &str) -> Vec<DqSubstSpan> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Ctx {
        Dq,
        Brace,
    }
    let chars: Vec<char> = inner.chars().collect();
    let mut byte_of: Vec<usize> = inner.char_indices().map(|(i, _)| i).collect();
    byte_of.push(inner.len());
    let byte_at = |char_idx: usize, byte_of: &[usize]| byte_of[char_idx.min(byte_of.len() - 1)];

    let mut spans = Vec::new();
    let mut stack: Vec<Ctx> = vec![Ctx::Dq];
    let mut i = 0usize;
    while i < chars.len() {
        let c = chars[i];
        // Substitution starts are recognised in both contexts.
        if c == '$' && chars.get(i + 1) == Some(&'(') {
            let arith = chars.get(i + 2) == Some(&'(');
            let end = consume_subst_end(&chars, i);
            if arith {
                let istart = (i + 3).min(chars.len());
                let iend = end.saturating_sub(2).max(istart);
                let sub = &inner[byte_at(istart, &byte_of)..byte_at(iend, &byte_of)];
                let off = byte_at(istart, &byte_of);
                for s in find_dq_substitution_spans(sub) {
                    spans.push(DqSubstSpan {
                        content_start: off + s.content_start,
                        content_end: off + s.content_end,
                        is_backtick: s.is_backtick,
                    });
                }
            } else {
                let cstart = (i + 2).min(chars.len());
                let cend = if end > cstart && chars.get(end - 1) == Some(&')') {
                    end - 1
                } else {
                    end.min(chars.len())
                };
                spans.push(DqSubstSpan {
                    content_start: byte_at(cstart, &byte_of),
                    content_end: byte_at(cend, &byte_of),
                    is_backtick: false,
                });
            }
            i = end.max(i + 1);
            continue;
        }
        if c == '$' && chars.get(i + 1) == Some(&'{') {
            stack.push(Ctx::Brace);
            i += 2;
            continue;
        }
        if c == '`' {
            let end = consume_backtick_end(&chars, i);
            let cstart = (i + 1).min(chars.len());
            let cend = if end > cstart && chars.get(end - 1) == Some(&'`') {
                end - 1
            } else {
                end.min(chars.len())
            };
            spans.push(DqSubstSpan {
                content_start: byte_at(cstart, &byte_of),
                content_end: byte_at(cend, &byte_of),
                is_backtick: true,
            });
            i = end.max(i + 1);
            continue;
        }
        match *stack.last().unwrap() {
            Ctx::Dq => {
                if c == '\\'
                    && i + 1 < chars.len()
                    && matches!(chars[i + 1], '$' | '"' | '\\' | '`' | '\n')
                {
                    i += 2;
                } else if c == '"' && stack.len() > 1 {
                    stack.pop();
                    i += 1;
                } else {
                    i += 1;
                }
            }
            Ctx::Brace => {
                if c == '\\' {
                    // Word escapes: the next character is literal.
                    i += if i + 1 < chars.len() { 2 } else { 1 };
                } else if c == '"' {
                    stack.push(Ctx::Dq);
                    i += 1;
                } else if c == '}' {
                    stack.pop();
                    i += 1;
                } else {
                    // Single quotes inside ${...} do not suppress expansion.
                    i += 1;
                }
            }
        }
    }
    spans
}

/// `>|` (force-clobber redirection) is one redirection operator, not a
/// pipeline `|` preceded by a `>` redirection. The slicer machine has
/// just advanced the `>` (`prev == '>'`); `>>|` is append + pipe, so a
/// `>` that is itself preceded by another `>` does not qualify.
fn is_force_clobber_pipe(prev: Option<char>, before_pipe: &str) -> bool {
    prev == Some('>') && !before_pipe.ends_with(">>")
}

/// クォート外の `;`, `&`, `|` で文字列を分割する。
/// `2>&1` や `&>` のようなリダイレクトの `&` は区切りとして扱わない。
fn split_unquoted_separators(s: &str) -> Vec<&str> {
    // Same shell-boundary rules as command slicing: separators inside
    // quotes, backticks, $(...), ${...} and other frames are inert.
    let mut out = Vec::new();
    let mut it = s.char_indices().peekable();
    let mut state = LexState::default();
    let mut seg_start = 0usize;

    while let Some((idx, c)) = it.next() {
        if !state.quote_stack.is_empty() {
            let _ = step_quote_stack(c, &mut it, &mut state, None, true);
            continue;
        }
        match c {
            '\\' => {
                if let Some((_, nc)) = it.next() {
                    if nc == '\n' {
                        state.unquoted.save_line_cont();
                        state.unquoted.begin_line();
                    } else {
                        state.unquoted.after_escape();
                    }
                } else {
                    state.unquoted.after_escape();
                }
            }
            '"' | '\'' => {
                state.unquoted.after_quote_open(c);
                state.quote_stack.push(if c == '\'' {
                    QuoteFrame::Single
                } else {
                    QuoteFrame::Double { prev_dollar: false }
                });
            }
            '`' => {
                state.unquoted.toggle_backtick(&mut state.next_bt_id);
            }
            '#' if !state.unquoted.in_bt
                && state.unquoted.at_word_start
                && !state.unquoted.suppress_hash_comment() =>
            {
                while let Some(&(_, nc)) = it.peek() {
                    if nc == '\n' {
                        break;
                    }
                    it.next();
                }
            }
            '&' if state.unquoted.frame_stack.is_empty() && !state.unquoted.in_bt => {
                let next_c = it.peek().map(|&(_, nc)| nc);
                if !is_redirect_amp(state.unquoted.prev, next_c) {
                    out.push(&s[seg_start..idx]);
                    seg_start = idx + c.len_utf8();
                }
                state.unquoted.advance_char(c);
            }
            '|' if state.unquoted.frame_stack.is_empty()
                && !state.unquoted.in_bt
                && is_force_clobber_pipe(state.unquoted.prev, &s[..idx]) =>
            {
                state.unquoted.advance_char(c);
            }
            ';' | '|' if state.unquoted.frame_stack.is_empty() && !state.unquoted.in_bt => {
                out.push(&s[seg_start..idx]);
                seg_start = idx + c.len_utf8();
                state.unquoted.advance_char(c);
            }
            ')' => {
                state.unquoted.advance_char(c);
            }
            '\n' => {
                state.unquoted.finish_word();
                state.unquoted.begin_line();
            }
            _ => {
                state.unquoted.advance_char(c);
            }
        }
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
    let _ = lex_line(s, state, false);
}

fn is_inside_backtick_at(s: &str, pos: usize) -> bool {
    let mut indoc = false;
    let mut delim = String::new();
    let mut pending_delims: std::collections::VecDeque<PendingHeredoc> =
        std::collections::VecDeque::new();
    let mut state = LexState::default();

    for (line_start, raw_line) in iter_lines_with_offsets(&s[..pos]) {
        let is_complete_line = line_start + raw_line.len() < pos;
        if indoc {
            if is_complete_line && trim(raw_line) == delim {
                clear_lex_line_cont(&mut state);
                if let Some(next) = pending_delims.pop_front() {
                    delim = next.delim;
                } else {
                    indoc = false;
                }
            }
            continue;
        }
        if is_complete_line {
            let line_start_state = state.clone();
            if let Some(ml) = mask_line(raw_line, &mut state) {
                update_extglob_from_line(raw_line, &ml, &mut state);
                pending_delims.extend(heredoc_pendings(&ml, &line_start_state, raw_line));
                let ready = pending_delims
                    .front()
                    .is_some_and(|pending| heredoc_ready(pending, &state));
                if ready {
                    if let Some(pending) = pending_delims.pop_front() {
                        delim = pending.delim;
                        indoc = true;
                        clear_lex_line_cont(&mut state);
                    }
                }
            }
        } else {
            scan_quote_and_backtick(raw_line, &mut state);
        }
    }
    state.unquoted.in_bt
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
    let mut state = LexState::default();

    while let Some((idx, c)) = it.next() {
        if !state.quote_stack.is_empty() {
            let _ = step_quote_stack(c, &mut it, &mut state, None, true);
            continue;
        }

        match c {
            '\\' => {
                if let Some((_, nc)) = it.next() {
                    if nc == '\n' {
                        state.unquoted.save_line_cont();
                        state.unquoted.begin_line();
                    } else {
                        state.unquoted.after_escape();
                    }
                } else {
                    state.unquoted.after_escape();
                }
                continue;
            }
            '"' | '\'' => {
                state.unquoted.after_quote_open(c);
                state.quote_stack.push(if c == '\'' {
                    QuoteFrame::Single
                } else {
                    QuoteFrame::Double { prev_dollar: false }
                });
            }
            '`' => {
                if started_in_backtick
                    && state.unquoted.frame_stack.is_empty()
                    && !state.unquoted.in_bt
                {
                    return &tail[..idx];
                }
                state.unquoted.toggle_backtick(&mut state.next_bt_id);
            }
            ')' if !state.unquoted.in_bt => {
                state.unquoted.finish_word();
                if state.unquoted.frame_stack.is_empty() {
                    return &tail[..idx];
                }
                state.unquoted.advance_char(c);
            }
            '&' if state.unquoted.frame_stack.is_empty() && !state.unquoted.in_bt => {
                let next_c = it.peek().map(|&(_, nc)| nc);
                if !is_redirect_amp(state.unquoted.prev, next_c) {
                    return &tail[..idx];
                }
                state.unquoted.advance_char(c);
            }
            '|' if state.unquoted.frame_stack.is_empty()
                && !state.unquoted.in_bt
                && is_force_clobber_pipe(state.unquoted.prev, &tail[..idx]) =>
            {
                state.unquoted.advance_char(c);
            }
            ';' | '|' | '\n' if state.unquoted.frame_stack.is_empty() && !state.unquoted.in_bt => {
                return &tail[..idx];
            }
            '#' if !state.unquoted.in_bt
                && state.unquoted.at_word_start
                && !state.unquoted.suppress_hash_comment() =>
            {
                // Comment text must not update nesting frames.
                while let Some(&(_, nc)) = it.peek() {
                    if nc == '\n' {
                        break;
                    }
                    it.next();
                }
            }
            '\n' => {
                state.unquoted.finish_word();
                state.unquoted.begin_line();
            }
            _ => {
                state.unquoted.advance_char(c);
            }
        }
    }
    tail
}

fn at_exec_position(pre: &str, mode: Mode) -> bool {
    if mode == Mode::Any {
        return true;
    }
    // A trailing `>|` is a redirection operator (the following word is
    // its target), not a pipeline separator putting the next word in
    // command position. Escaped/quoted `>` are masked placeholders and
    // do not end with a literal `>`, so they stay separators.
    let trimmed = pre.trim_end();
    let force_clobber = trimmed.ends_with('|')
        && trimmed[..trimmed.len() - 1].ends_with('>')
        && !trimmed[..trimmed.len() - 1].ends_with(">>");
    ws_only_re().is_match(pre)
        || (separator_re().is_match(pre) && !force_clobber)
        || assignment_re().is_match(pre)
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

#[cfg(test)]
fn detect_heredoc(ml: &MaskedLine) -> Option<String> {
    detect_heredocs(ml)
        .into_iter()
        .next()
        .map(|(delim, _)| delim)
}

/// All heredocs opened on one (masked) line, as (delimiter, masked
/// match start) pairs in order. Bash consumes their bodies sequentially.
fn detect_heredocs(ml: &MaskedLine) -> Vec<(String, usize)> {
    let mut found = Vec::new();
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
                } else if i + 5 <= ml.byte_map.len()
                    && ml.byte_map[i..i + 5].iter().all(|&b| b == ml.byte_map[i])
                {
                    // Generated placeholder without a closed entry (e.g. an
                    // unfinished quoted delimiter): stay fail-closed.
                    valid = false;
                    break;
                } else {
                    // Literal "__Q__" text typed in the command.
                    resolved.push('_');
                    i += 1;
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
            found.push((resolved, m.start()));
        }
    }
    found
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

enum OwnedWalkEvent {
    Direct {
        line_nr: usize,
        abs_start: usize,
        started_in_backtick: bool,
    },
    Wrapper {
        line_nr: usize,
        wrapper_abs_start: usize,
        peeled: String,
    },
}

impl OwnedWalkEvent {
    fn order_key(&self) -> usize {
        match *self {
            OwnedWalkEvent::Direct { abs_start, .. } => abs_start,
            OwnedWalkEvent::Wrapper {
                wrapper_abs_start, ..
            } => wrapper_abs_start,
        }
    }

    fn remap(&self, abs_base: usize, line_base: usize, in_bt_or: bool) -> OwnedWalkEvent {
        match self {
            OwnedWalkEvent::Direct {
                line_nr,
                abs_start,
                started_in_backtick,
            } => OwnedWalkEvent::Direct {
                line_nr: line_base + line_nr - 1,
                abs_start: abs_base + abs_start,
                started_in_backtick: *started_in_backtick || in_bt_or,
            },
            OwnedWalkEvent::Wrapper {
                line_nr,
                wrapper_abs_start,
                peeled,
            } => OwnedWalkEvent::Wrapper {
                line_nr: line_base + line_nr - 1,
                wrapper_abs_start: abs_base + wrapper_abs_start,
                peeled: peeled.clone(),
            },
        }
    }
}

fn lex_line_continued(state: &LexState) -> bool {
    if state.unquoted.line_cont.is_some() {
        return true;
    }
    state
        .quote_stack
        .iter()
        .any(|q| matches!(q, QuoteFrame::DqCmdSubst(sub) if sub.line_cont.is_some()))
}

fn clear_lex_line_cont(state: &mut LexState) {
    state.unquoted.line_cont = None;
    for q in state.quote_stack.iter_mut() {
        if let QuoteFrame::DqCmdSubst(sub) = q {
            sub.line_cont = None;
        }
    }
}

/// Counts of lexical (non-grammar) constructs open in a lexer state.
/// A heredoc body starts only after the logical line ends; the logical
/// line continues while a quote, backtick, `$(...)`, `${...}` or similar
/// construct opened *after* the heredoc operator is still unclosed.
/// Grammar frames (subshell, case) do not delay the body in bash, and
/// constructs that were already open at the operator (ancestors, e.g.
/// the `$(...)` a heredoc was opened inside) do not either, so pending
/// heredocs snapshot these counts at the operator position.
///
/// Backticks carry identity (the generation ids of the instances open
/// in the state), not just a count: if an ancestor backtick closes
/// after the operator and a different backtick opened after the
/// operator is still unclosed at EOL, the count is unchanged (1 -> 1)
/// yet the logical line continues inside the *new* backtick. The other
/// kinds stay count-based: their close+reopen shapes are rejected by
/// bash itself (syntax error), so their current decisions must not
/// change (round 8).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct LexCounts {
    single: usize,
    double: usize,
    dq_brace: usize,
    dq_cmd_subst: usize,
    param_brace: usize,
    word_paren: usize,
    extglob_paren: usize,
    backtick_ids: Vec<u64>,
}

impl LexCounts {
    fn add_state(&mut self, state: &UnquotedState) {
        if let Some(id) = state.bt_id {
            self.backtick_ids.push(id);
        }
        for frame in &state.frame_stack {
            match frame {
                SliceFrame::ParamBrace => self.param_brace += 1,
                SliceFrame::WordParen => self.word_paren += 1,
                SliceFrame::ExtglobParen => self.extglob_paren += 1,
                SliceFrame::SubshellParen
                | SliceFrame::Case(_)
                | SliceFrame::ArithParen
                | SliceFrame::SingleQ
                | SliceFrame::DoubleQ
                | SliceFrame::BacktickQ => {}
            }
        }
    }

    fn from_lex_state(state: &LexState) -> Self {
        let mut counts = Self::default();
        counts.add_state(&state.unquoted);
        for frame in &state.quote_stack {
            match frame {
                QuoteFrame::Single => counts.single += 1,
                QuoteFrame::Double { .. } => counts.double += 1,
                QuoteFrame::DqParamBrace { .. } => counts.dq_brace += 1,
                QuoteFrame::DqCmdSubst(sub) => {
                    counts.dq_cmd_subst += 1;
                    counts.add_state(sub);
                }
            }
        }
        counts
    }

    fn exceeds(&self, snapshot: &Self) -> bool {
        self.single > snapshot.single
            || self.double > snapshot.double
            || self.dq_brace > snapshot.dq_brace
            || self.dq_cmd_subst > snapshot.dq_cmd_subst
            || self.param_brace > snapshot.param_brace
            || self.word_paren > snapshot.word_paren
            || self.extglob_paren > snapshot.extglob_paren
            || self.backtick_exceeds(snapshot)
    }

    /// True when a backtick instance open now was not open at the
    /// operator: a new backtick opened after the operator is still
    /// unclosed, even if an ancestor backtick closed in between and
    /// the plain count is unchanged. An ancestor instance still open
    /// (same generation id) does not delay the body.
    fn backtick_exceeds(&self, snapshot: &Self) -> bool {
        self.backtick_ids
            .iter()
            .any(|id| !snapshot.backtick_ids.contains(id))
    }
}

#[derive(Clone, Debug)]
struct PendingHeredoc {
    delim: String,
    counts: LexCounts,
}

/// True when the logical line containing the pending heredoc operator
/// has ended: no trailing-backslash continuation and no lexical
/// construct opened after the operator is still unclosed.
fn heredoc_ready(pending: &PendingHeredoc, state: &LexState) -> bool {
    !lex_line_continued(state) && !LexCounts::from_lex_state(state).exceeds(&pending.counts)
}

fn heredoc_pendings(
    ml: &MaskedLine,
    line_start_state: &LexState,
    raw_line: &str,
) -> Vec<PendingHeredoc> {
    detect_heredocs(ml)
        .into_iter()
        .map(|(delim, masked_start)| {
            let raw_start = ml
                .byte_map
                .get(masked_start)
                .copied()
                .unwrap_or(raw_line.len())
                .min(raw_line.len());
            let mut match_state = line_start_state.clone();
            scan_quote_and_backtick(&raw_line[..raw_start], &mut match_state);
            PendingHeredoc {
                delim,
                counts: LexCounts::from_lex_state(&match_state),
            }
        })
        .collect()
}

fn first_dq_cmd_subst_index(state: &LexState) -> Option<usize> {
    state
        .quote_stack
        .iter()
        .position(|q| matches!(q, QuoteFrame::DqCmdSubst(_)))
}

/// A resumable scan of one command context. A fresh scan runs a whole
/// command string; a scan resumed for a double-quoted `$(...)`
/// substitution carries lexer, wrapper-pending, and heredoc state
/// across the physical lines of that substitution.
struct WalkScanner {
    lex_state: LexState,
    indoc: bool,
    delim: String,
    pending_delims: std::collections::VecDeque<PendingHeredoc>,
    pending_quote: Option<PendingQuote>,
    active_child: Option<ActiveChild>,
}

struct ActiveChild {
    key: usize,
    scanner: Box<WalkScanner>,
}

impl WalkScanner {
    fn new() -> Self {
        Self {
            lex_state: LexState::default(),
            indoc: false,
            delim: String::new(),
            pending_delims: std::collections::VecDeque::new(),
            pending_quote: None,
            active_child: None,
        }
    }

    fn take_child(&mut self, key: usize) -> WalkScanner {
        match self.active_child.take() {
            Some(active) if active.key == key => *active.scanner,
            _ => WalkScanner::new(),
        }
    }

    fn store_child(&mut self, key: usize, scanner: WalkScanner) {
        self.active_child = Some(ActiveChild {
            key,
            scanner: Box::new(scanner),
        });
    }
}

struct DqInnerCtx<'a> {
    pattern: &'a Regex,
    mode: Mode,
    depth: usize,
    events: &'a mut Vec<OwnedWalkEvent>,
    active_child: &'a mut Option<ActiveChild>,
    open_key: Option<usize>,
}

/// Recursively collect events from substitutions inside double-quoted text.
fn collect_dq_inner_events(
    inner: &str,
    inner_abs_base: usize,
    line_nr: usize,
    ctx: &mut DqInnerCtx<'_>,
) {
    if ctx.depth >= 32 {
        return;
    }
    for span in find_dq_substitution_spans(inner) {
        let content = &inner[span.content_start..span.content_end];
        let mut sub_events = Vec::new();
        // A substitution still open at the end of this physical line
        // continues on following lines: resume its scanner so heredoc
        // state opened inside it is carried across fragments.
        let still_open = !span.is_backtick && span.content_end == inner.len();
        if still_open {
            let key = ctx.open_key.unwrap_or(usize::MAX);
            let mut child = match ctx.active_child.take() {
                Some(active) if active.key == key => *active.scanner,
                _ => WalkScanner::new(),
            };
            child.scan(
                content,
                ctx.pattern,
                ctx.mode,
                &mut sub_events,
                ctx.depth + 1,
            );
            *ctx.active_child = Some(ActiveChild {
                key,
                scanner: Box::new(child),
            });
        } else {
            collect_walk_events(
                content,
                ctx.pattern,
                ctx.mode,
                &mut sub_events,
                ctx.depth + 1,
            );
        }
        let base = inner_abs_base + span.content_start;
        for ev in sub_events {
            ctx.events.push(ev.remap(base, line_nr, span.is_backtick));
        }
    }
}

fn walk_command(
    command: &str,
    pattern: &Regex,
    mode: Mode,
    mut on_event: impl FnMut(WalkEvent<'_>) -> WalkCtrl,
) {
    let mut events: Vec<OwnedWalkEvent> = Vec::new();
    collect_walk_events(command, pattern, mode, &mut events, 0);
    // Emit in source order (stable for ties at the same offset).
    events.sort_by_key(|e| e.order_key());
    // A whole-line double-quoted substitution can be reported by two
    // collection paths with the identical span; drop exact duplicates
    // (first occurrence wins) so no decision can change.
    let mut seen = std::collections::HashSet::new();
    events.retain(|ev| {
        let key = match ev {
            OwnedWalkEvent::Direct {
                line_nr,
                abs_start,
                started_in_backtick,
            } => (
                0u8,
                *line_nr,
                *abs_start,
                *started_in_backtick,
                String::new(),
            ),
            OwnedWalkEvent::Wrapper {
                line_nr,
                wrapper_abs_start,
                peeled,
            } => (1u8, *line_nr, *wrapper_abs_start, false, peeled.clone()),
        };
        seen.insert(key)
    });
    // A wrapper peeled from a quoted segment can duplicate a Direct
    // already collected from the substitution inside that segment
    // (e.g. a whole-line `"$(...)"`). Drop such a Wrapper when a
    // non-backtick Direct on the same line lies inside its span; the
    // Direct segment is the same command, so no decision changes.
    let direct_spans: Vec<(usize, usize)> = events
        .iter()
        .filter_map(|ev| match ev {
            OwnedWalkEvent::Direct {
                line_nr,
                abs_start,
                started_in_backtick: false,
            } => Some((*line_nr, *abs_start)),
            _ => None,
        })
        .collect();
    events.retain(|ev| match ev {
        OwnedWalkEvent::Wrapper {
            line_nr,
            wrapper_abs_start,
            peeled,
        } => !direct_spans.iter().any(|(d_line, d_start)| {
            *d_line == *line_nr
                && *d_start >= *wrapper_abs_start
                && *d_start < wrapper_abs_start + peeled.len() + 2
        }),
        OwnedWalkEvent::Direct { .. } => true,
    });
    for ev in &events {
        let w = match ev {
            OwnedWalkEvent::Direct {
                line_nr,
                abs_start,
                started_in_backtick,
            } => WalkEvent::Direct {
                line_nr: *line_nr,
                abs_start: *abs_start,
                started_in_backtick: *started_in_backtick,
            },
            OwnedWalkEvent::Wrapper {
                line_nr,
                wrapper_abs_start,
                peeled,
            } => WalkEvent::Wrapper {
                line_nr: *line_nr,
                wrapper_abs_start: *wrapper_abs_start,
                peeled,
            },
        };
        if matches!(on_event(w), WalkCtrl::Stop) {
            return;
        }
    }
}

fn collect_walk_events(
    command: &str,
    pattern: &Regex,
    mode: Mode,
    events: &mut Vec<OwnedWalkEvent>,
    depth: usize,
) {
    WalkScanner::new().scan(command, pattern, mode, events, depth);
}

impl WalkScanner {
    fn scan(
        &mut self,
        command: &str,
        pattern: &Regex,
        mode: Mode,
        events: &mut Vec<OwnedWalkEvent>,
        depth: usize,
    ) {
        let mut indoc = self.indoc;
        let mut delim = std::mem::take(&mut self.delim);
        let mut pending_delims = std::mem::take(&mut self.pending_delims);
        let mut lex_state = std::mem::take(&mut self.lex_state);
        let mut pending_quote = self.pending_quote.take();

        for (idx, (line_start, raw_line)) in
            iter_lines_with_offsets(command).into_iter().enumerate()
        {
            let line_nr = idx + 1;
            // A carried DQ-substitution scanner whose frame has closed on a
            // previous line is stale; drop it so a later substitution at the
            // same stack index starts fresh.
            if let Some(active) = &self.active_child {
                if first_dq_cmd_subst_index(&lex_state) != Some(active.key) {
                    self.active_child = None;
                }
            }
            if indoc {
                if trim(raw_line) == delim {
                    clear_lex_line_cont(&mut lex_state);
                    if let Some(next) = pending_delims.pop_front() {
                        delim = next.delim;
                    } else {
                        indoc = false;
                    }
                }
                continue;
            }
            let started_in_quote = !lex_state.quote_stack.is_empty();
            let line_start_state = lex_state.clone();
            let Some(ml) = mask_line(raw_line, &mut lex_state) else {
                // A line wholly inside double quotes: substitutions still run.
                if matches!(
                    line_start_state.quote_stack.first(),
                    Some(QuoteFrame::Double { .. })
                ) && depth < 32
                {
                    // Anywhere inside a DQ substitution (even inside a quote
                    // nested in it) the line is substitution code: resume the
                    // carried scanner for the outermost such substitution.
                    let top_is_cmd_subst = first_dq_cmd_subst_index(&line_start_state).is_some();
                    if top_is_cmd_subst {
                        let key = first_dq_cmd_subst_index(&line_start_state).unwrap_or(usize::MAX);
                        let mut child = self.take_child(key);
                        let mut sub_events = Vec::new();
                        child.scan(raw_line, pattern, mode, &mut sub_events, depth + 1);
                        self.store_child(key, child);
                        for ev in sub_events {
                            events.push(ev.remap(line_start, line_nr, false));
                        }
                    } else {
                        let open_key = first_dq_cmd_subst_index(&lex_state);
                        collect_dq_inner_events(
                            raw_line,
                            line_start,
                            line_nr,
                            &mut DqInnerCtx {
                                pattern,
                                mode,
                                depth,
                                events,
                                active_child: &mut self.active_child,
                                open_key,
                            },
                        );
                    }
                }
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
                        events.push(OwnedWalkEvent::Direct {
                            line_nr,
                            abs_start,
                            started_in_backtick: match_state.unquoted.in_bt,
                        });
                    }
                }
            }

            // Substitutions inside double quotes execute but are masked out above.
            {
                let top_is_cmd_subst = first_dq_cmd_subst_index(&line_start_state).is_some();
                for (inner_orig, inner) in &ml.dq_inners {
                    if *inner_orig == 0 && top_is_cmd_subst && depth < 32 {
                        // Fragment is command-substitution code on this line.
                        let key = first_dq_cmd_subst_index(&line_start_state).unwrap_or(usize::MAX);
                        let mut child = self.take_child(key);
                        let mut sub_events = Vec::new();
                        child.scan(inner, pattern, mode, &mut sub_events, depth + 1);
                        self.store_child(key, child);
                        for ev in sub_events {
                            events.push(ev.remap(line_start, line_nr, false));
                        }
                    } else {
                        let open_key = first_dq_cmd_subst_index(&lex_state);
                        collect_dq_inner_events(
                            inner,
                            line_start + inner_orig,
                            line_nr,
                            &mut DqInnerCtx {
                                pattern,
                                mode,
                                depth,
                                events,
                                active_child: &mut self.active_child,
                                open_key,
                            },
                        );
                    }
                }
            }

            if mode != Mode::NoPeel {
                let active_line = &raw_line[..ml.active_len];
                let tail_start = ml.unquoted_tail_start.min(ml.active_len);
                let tail = &active_line[tail_start..];
                let segs = split_unquoted_separators(tail);
                let ends_in_quote = !lex_state.quote_stack.is_empty();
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
                                    events.push(OwnedWalkEvent::Wrapper {
                                        line_nr: pq.start_line,
                                        wrapper_abs_start: pq.abs_start + trim_lead,
                                        peeled: peeled.to_string(),
                                    });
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
                            let trimmed_offset =
                                trimmed.as_ptr() as usize - raw_line.as_ptr() as usize;
                            events.push(OwnedWalkEvent::Wrapper {
                                line_nr,
                                wrapper_abs_start: line_start + trimmed_offset,
                                peeled: peeled.to_string(),
                            });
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

            update_extglob_from_line(raw_line, &ml, &mut lex_state);

            pending_delims.extend(heredoc_pendings(&ml, &line_start_state, raw_line));
            // Bash starts the heredoc body only after the logical line ends:
            // a trailing `\`, or a quote/substitution construct opened after
            // the operator and still unclosed, keeps this line command line.
            let ready = pending_delims
                .front()
                .is_some_and(|pending| heredoc_ready(pending, &lex_state));
            if ready {
                if let Some(pending) = pending_delims.pop_front() {
                    delim = pending.delim;
                    indoc = true;
                    clear_lex_line_cont(&mut lex_state);
                }
            }
        }
        self.indoc = indoc;
        self.delim = delim;
        self.pending_delims = pending_delims;
        self.lex_state = lex_state;
        self.pending_quote = pending_quote;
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

    #[test]
    fn regression_round5_must1_heredoc_clears_line_cont() {
        // Fail-open regressions across heredoc + trailing backslash
        assert_eq!(
            extract_exec_segments(
                "cat <<EOF && echo foo\\\nbar\nEOF\n# don't\ngh pr create --title x",
                CREATE
            ),
            vec!["gh pr create --title x"]
        );
        assert_eq!(
            extract_exec_segments(
                "cat <<EOF && echo foo\\\nbar\nhello\nEOF\n# `\ngh pr create --draft --title `date` --reviewer alice",
                CREATE
            ),
            vec!["gh pr create --draft --title `date` --reviewer alice"]
        );
        assert_eq!(
            extract_exec_segments(
                "cat <<EOF && echo $\\\nbar\nEOF\n{ echo hi # `\n} && gh pr create --draft --title `date` --reviewer alice",
                CREATE
            ),
            vec!["gh pr create --draft --title `date` --reviewer alice"]
        );
        // False-deny regressions: comments after heredoc remain comments
        assert_eq!(
            cmdpos_line(
                "cat <<EOF && echo foo\\\nbar\nEOF\n# gh pr merge 1 -R owner/repo",
                MERGE,
                Mode::Any
            ),
            None
        );
        assert_eq!(
            extract_exec_segments(
                "cat <<EOF && echo foo\\\nbar\nEOF\n# ; gh pr create --title x",
                CREATE
            ),
            Vec::<String>::new()
        );
        assert_eq!(
            extract_exec_segments(
                "cat <<EOF && echo foo\\\nbar\nEOF\n# `\ngh pr create --title `date` --draft",
                CREATE
            ),
            vec!["gh pr create --title `date` --draft"]
        );
    }

    #[test]
    fn regression_round5_must2_bang_paren_command_start_vs_extglob() {
        // Command-start `!(` without extglob is negation + subshell, so `#` is comment
        for cmd in [
            "!(# don't\nfalse) && gh pr create --title x",
            "true;!(# don't\nfalse) && gh pr create --title x",
            "true && !(# don't\nfalse) && gh pr create --title x",
            "true | !(# don't\nfalse) && gh pr create --title x",
            "(!(# don't\nfalse)) && gh pr create --title x",
        ] {
            assert_eq!(
                extract_exec_segments(cmd, CREATE),
                vec!["gh pr create --title x"],
                "negation subshell failed for {cmd}"
            );
        }
        assert_eq!(
            extract_exec_segments(
                "!(# `\nfalse) && gh pr create --draft --title `date` --reviewer alice",
                CREATE
            ),
            vec!["gh pr create --draft --title `date` --reviewer alice"]
        );
        assert_eq!(
            extract_exec_segments(
                "!(# `\nfalse) && gh pr create --title `date` --draft",
                CREATE
            ),
            vec!["gh pr create --title `date` --draft"]
        );
        assert_eq!(
            extract_exec_segments("!(# ; gh pr create --title x\nfalse)", CREATE),
            Vec::<String>::new()
        );
        assert_eq!(
            cmdpos_line("!(# gh pr merge 1 -R owner/repo\nfalse)", MERGE, Mode::Any),
            None
        );
        // Argument / conditional / extglob-enabled positions stay extglob
        assert_eq!(
            extract_exec_segments("echo !(#) && gh pr create --title x", CREATE),
            vec!["gh pr create --title x"]
        );
        assert_eq!(
            extract_exec_segments("[[ a == !(#) ]] && gh pr create --title x", CREATE),
            vec!["gh pr create --title x"]
        );
        assert_eq!(
            extract_exec_segments(
                "shopt -s extglob\n!(#foo) && gh pr create --title x",
                CREATE
            ),
            vec!["gh pr create --title x"]
        );
    }

    #[test]
    fn regression_round5_must3_case_frame_in_param_brace() {
        assert_eq!(
            extract_exec_segments(
                "echo ${EMPTY:-$(case a in a) echo hi # don't\n;; esac)} && gh pr create --title x",
                CREATE
            ),
            vec!["gh pr create --title x"]
        );
        assert_eq!(
            extract_exec_segments(
                "echo ${EMPTY:-$(case a in a) echo hi # `\n;; esac)} && gh pr create --draft --title `date` --reviewer alice",
                CREATE
            ),
            vec!["gh pr create --draft --title `date` --reviewer alice"]
        );
        assert_eq!(
            extract_exec_segments(
                "echo ${EMPTY:-$(case a in a) echo hi # `\n;; esac)} && gh pr create --title `date` --draft",
                CREATE
            ),
            vec!["gh pr create --title `date` --draft"]
        );
        assert_eq!(
            extract_exec_segments(
                "echo ${EMPTY:-$(case a in a) echo hi # ; gh pr create --title x\n;; esac)}",
                CREATE
            ),
            Vec::<String>::new()
        );
        assert_eq!(
            cmdpos_line(
                "echo ${EMPTY:-$(case a in a) echo hi # gh pr merge 1 -R owner/repo\n;; esac)}",
                MERGE,
                Mode::Any
            ),
            None
        );
        // Case edge cases: leading `(`, literal `esac` in arg / pattern, `; esac`
        assert_eq!(
            extract_exec_segments(
                "echo ${EMPTY:-$(case esac in (esac) echo esac # don't\n; esac)} && gh pr create --title x",
                CREATE
            ),
            vec!["gh pr create --title x"]
        );
        // Case inside slice_simple_command preserves trailing flags
        assert_eq!(
            extract_exec_segments(
                "gh pr create --draft --title $(case a in a) echo hi;; esac) --reviewer alice",
                CREATE
            ),
            vec!["gh pr create --draft --title $(case a in a) echo hi;; esac) --reviewer alice"]
        );
    }

    #[test]
    fn regression_round5_must4_word_rparen_and_extglob_pipe() {
        for cmd in [
            "echo $(echo ok)#foo && gh pr create --title x",
            "echo $((1+2))#foo && gh pr create --title x",
            "echo <(echo ok)#foo && gh pr create --title x",
            "shopt -s extglob\necho @(a)#foo && gh pr create --title x",
            "shopt -s extglob\necho @(a|#b) && gh pr create --title x",
            "shopt -s extglob\necho +(a|#b) && gh pr create --title x",
            "shopt -s extglob\necho !(a|#b) && gh pr create --title x",
            "[[ a == @(a|#b) ]] && gh pr create --title x",
            "echo $(echo ok)#`gh pr create --title x` --draft",
        ] {
            assert_eq!(
                extract_exec_segments(cmd, CREATE),
                vec!["gh pr create --title x"],
                "word rparen / extglob pipe failed for {cmd}"
            );
        }
        // Subshell / arithmetic command `)` keeps `#` as comment
        assert_eq!(
            extract_exec_segments("(echo ok)#`\ngh pr create --title `date` --draft", CREATE),
            vec!["gh pr create --title `date` --draft"]
        );
        assert_eq!(
            extract_exec_segments("(( 1 ))#`\ngh pr create --title `date` --draft", CREATE),
            vec!["gh pr create --title `date` --draft"]
        );
    }

    #[test]
    fn regression_round5_should1_nested_quotes_inside_double_quote() {
        for cmd in [
            "echo \"${FOO:-\\\" # \\\"}\" && gh pr create --title x",
            "echo \"${FOO:-\" # \"}\" && gh pr create --title x",
            "echo \"$(echo \" # \")\" && gh pr create --title x",
            "echo \"$(echo 'a\"b')\" && gh pr create --title x",
            "echo \"${FOO:-' #'}\" && gh pr create --title x",
            "echo \"$(echo # don't\nhi)\" && gh pr create --title x",
            "echo \"$(echo `#`)\" && gh pr create --title x",
        ] {
            assert_eq!(
                extract_exec_segments(cmd, CREATE),
                vec!["gh pr create --title x"],
                "nested quote inside double quote failed for {cmd}"
            );
        }
        // R3 MUST-2 preserved
        assert_eq!(
            extract_exec_segments(
                "echo \"$(echo '`')\"\ngh pr create --title `date` --draft",
                CREATE
            ),
            vec!["gh pr create --title `date` --draft"]
        );
    }

    #[test]
    fn regression_round6_a_heredoc_continuation_line_is_command_line() {
        for cmd in [
            "cat <<EOF \\\n; gh pr create --title x\nEOF\n",
            "cat <<EOF \\\n; echo hi \\\n; gh pr create --title x\nEOF\n",
            "echo $(cat <<EOF \\\n; gh pr create --title x\nEOF\n)\n",
        ] {
            assert_eq!(
                extract_exec_segments(cmd, CREATE),
                vec!["gh pr create --title x"],
                "heredoc continuation failed for {cmd:?}"
            );
        }
        assert_eq!(
            extract_exec_segments(
                "cat <<EOF \\\n; gh pr merge 1 -R owner/repo --squash\nEOF\n",
                MERGE
            ),
            vec!["gh pr merge 1 -R owner/repo --squash"]
        );
        assert_eq!(
            extract_exec_segments(
                "cat <<EOF \\\n&& gh pr ready 1 -R owner/repo\nEOF\n",
                r"gh[[:space:]]+pr[[:space:]]+ready([[:space:]]|$)"
            ),
            vec!["gh pr ready 1 -R owner/repo"]
        );
    }

    #[test]
    fn regression_round6_b_gh_inside_double_quoted_substitution() {
        for cmd in [
            "echo \"$(gh pr create --title x)\"",
            "echo \"$(echo \"$(gh pr create --title x)\")\"",
            "echo \"${x:-\"$(gh pr create --title x)\"}\"",
            "echo \"$(gh pr create --title x)\nfoo\"",
            "echo \"foo\n$(gh pr create --title x)\nbar\"",
            "echo \"$(gh pr create --title x)",
        ] {
            assert_eq!(
                extract_exec_segments(cmd, CREATE),
                vec!["gh pr create --title x"],
                "double-quoted substitution failed for {cmd:?}"
            );
        }
        // Trailing text after the substitution stays outside the segment.
        assert_eq!(
            extract_exec_segments("echo \"`gh pr create --title x` --draft\"", CREATE),
            vec!["gh pr create --title x"]
        );
        assert_eq!(
            extract_exec_segments("echo \"$(gh pr create --title x) --draft\"", CREATE),
            vec!["gh pr create --title x"]
        );
        // Single-quoted text inside a substitution is not a command.
        assert!(
            extract_exec_segments("echo \"$(echo 'gh pr create --title x')\"", CREATE).is_empty()
        );
    }

    #[test]
    fn regression_round6_e_semicolon_inside_param_brace_is_inert() {
        assert_eq!(
            extract_exec_segments(
                "command gh pr create --title ${TITLE:-one;two} --draft --body x",
                CREATE
            ),
            vec!["gh pr create --title ${TITLE:-one;two} --draft --body x"]
        );
        let segs: Vec<String> = split_unquoted_separators(
            "command gh pr create --title ${TITLE:-one;two} --draft | cat",
        )
        .into_iter()
        .map(|s| s.trim().to_string())
        .collect();
        assert_eq!(
            segs,
            vec![
                "command gh pr create --title ${TITLE:-one;two} --draft",
                "cat"
            ]
        );
    }

    #[test]
    fn regression_round6_f_literal_placeholder_heredoc_delimiter() {
        let cmd = "cat <<__Q__\ngh pr create --title x\n__Q__\ngh pr create --draft --title ok\n";
        assert_eq!(cmdpos_line(cmd, CREATE, Mode::Execute), Some(4));
        assert_eq!(
            extract_exec_segments(cmd, CREATE),
            vec!["gh pr create --draft --title ok"]
        );
        let cmd2 =
            "cat <<__Q__X\ngh pr create --title x\n__Q__X\ngh pr create --draft --title ok\n";
        assert_eq!(cmdpos_line(cmd2, CREATE, Mode::Execute), Some(4));
        // Unfinished quoted delimiter is not resolved (stays fail-closed at
        // the detect level); a finished quoted delimiter still resolves.
        let mut st = LexState::default();
        let ml = mask_line("cat <<\"EOF", &mut st).unwrap();
        assert_eq!(detect_heredoc(&ml), None);
        let mut st = LexState::default();
        let ml = mask_line("cat <<__Q__", &mut st).unwrap();
        assert_eq!(detect_heredoc(&ml).as_deref(), Some("__Q__"));
        assert_eq!(
            extract_exec_segments(
                "cat <<\"EOF\"\ngh pr create --title x\nEOF\ngh pr create --draft --title ok\n",
                CREATE
            ),
            vec!["gh pr create --draft --title ok"]
        );
    }

    #[test]
    fn regression_round6_j_matches_in_source_order() {
        let ghall = r"\bgh\s+(pr|issue)\b";
        assert_eq!(
            extract_exec_segments("bash -c 'gh pr create --title x' ; gh issue list", ghall),
            vec!["gh pr create --title x", "gh issue list"]
        );
        assert_eq!(
            cmdpos_lines(
                "bash -c '\ngh pr create --title x\n' ; gh issue list ; gh issue list",
                ghall,
                Mode::Execute
            ),
            vec![1, 3]
        );
    }

    #[test]
    fn regression_round6_l_comment_inside_cmd_subst_does_not_update_frames() {
        assert_eq!(
            extract_exec_segments(
                "gh pr create --title ${UNSET_X:-$(printf x # (\n)}; echo --draft",
                CREATE
            ),
            vec!["gh pr create --title ${UNSET_X:-$(printf x # (\n)}"]
        );
        let segs = extract_exec_segments("gh pr create --title x # (\n--draft", CREATE);
        assert_eq!(segs.len(), 1);
        assert!(segs[0].starts_with("gh pr create --title x"));
        assert!(!segs[0].contains("--draft"));
    }

    #[test]
    fn regression_round7_a_heredoc_pending_waits_for_closing_line() {
        for cmd in [
            "cat <<EOF \"abc\ndef\"; gh pr create --title x\nEOF\n",
            "cat <<EOF \"abc\ndef\" \\\n; gh pr create --title x\nEOF\n",
            "cat <<EOF 'abc\ndef'; gh pr create --title x\nEOF\n",
            "cat <<EOF $(echo abc\ndef); gh pr create --title x\nEOF\n",
            "cat <<EOF \"$(echo abc\ndef)\"; gh pr create --title x\nEOF\n",
            "cat <<EOF ${x:-abc\ndef}; gh pr create --title x\nEOF\n",
            "cat <<EOF \"${x:-abc\ndef}\"; gh pr create --title x\nEOF\n",
            "cat <<EOF `echo abc\ndef`; gh pr create --title x\nEOF\n",
            "cat <<EOF \"abc\ndef\nghi\"; gh pr create --title x\nEOF\n",
            "cat <<EOF \"abc\ndef $(echo p\nq); gh pr create --title x\nEOF\n",
            "echo $(cat <<EOF \"abc\ndef\"; gh pr create --title x\nEOF\n)\n",
            "cat <<EOF $((1 +\n2)); gh pr create --title x\nEOF\n",
            "shopt -s extglob\ncat <<EOF; echo @(abc\ndef); gh pr create --title x\nEOF\n",
        ] {
            assert_eq!(
                extract_exec_segments(cmd, CREATE),
                vec!["gh pr create --title x".to_string()],
                "cmd={cmd:?}"
            );
        }
        assert_eq!(
            extract_exec_segments(
                "cat <<EOF \"abc\ndef\"\ngh pr create --title BODY\nEOF\ngh pr create --title AFTER\n",
                CREATE
            ),
            vec!["gh pr create --title AFTER".to_string()]
        );
        assert_eq!(
            cmdpos_line(
                "cat <<EOF \"abc\ndef\"\ngh pr create --title BODY\nEOF\ngh pr create --title AFTER\n",
                CREATE,
                Mode::Execute
            ),
            Some(5)
        );
        // Heredoc opened inside $(...): the ancestor frame must not delay
        // the body, so the body line stays skipped.
        assert_eq!(
            extract_exec_segments("echo $(cat <<EOF\ngh pr create --title x\nEOF\n)\n", CREATE),
            Vec::<String>::new()
        );
        // A construct opened after the operator inside $(...) does delay it.
        assert_eq!(
            extract_exec_segments(
                "echo $(cat <<EOF $(echo abc\necho def); gh pr create --title x\nHEREDOCBODY\nEOF\n)\n",
                CREATE
            ),
            vec!["gh pr create --title x".to_string()]
        );
        // A second heredoc opened on the closing line queues after the first.
        assert_eq!(
            extract_exec_segments(
                "cat <<EOF \"abc\ndef\" <<B; gh pr create --title x\nEOF\nB\n",
                CREATE
            ),
            vec!["gh pr create --title x".to_string()]
        );
        // Grammar frames opened after the operator do not delay the body:
        // bash consumes the body right after the opener line.
        assert_eq!(
            extract_exec_segments(
                "cat <<EOF; (echo abc\ngh pr create --title x\nEOF\n); echo hi\n",
                CREATE
            ),
            Vec::<String>::new()
        );
    }

    #[test]
    fn regression_round7_b_heredoc_inside_dq_substitution_body_skipped() {
        for cmd in [
            "echo \"$(cat <<EOF\ngh pr create --title x\nEOF\n)\"\n",
            "echo \"$(cat <<EOF \\\n; echo hi\ngh pr create --title x\nEOF\n)\"\n",
            "echo \"$(echo \"$(cat <<EOF\ngh pr create --title x\nEOF\n)\")\"\n",
            "echo \"${x:-$(cat <<EOF\ngh pr create --title x\nEOF\n)}\"\n",
            "echo \"$(cat <<'EOF'\ngh pr create --title x\nEOF\n)\"\n",
        ] {
            assert_eq!(
                extract_exec_segments(cmd, CREATE),
                Vec::<String>::new(),
                "cmd={cmd:?}"
            );
        }
        // Closing line inside the DQ substitution is still code.
        assert_eq!(
            extract_exec_segments(
                "echo \"$(cat <<EOF \"abc\ndef\"; gh pr create --title x\nEOF\n)\"\n",
                CREATE
            ),
            vec!["gh pr create --title x".to_string()]
        );
        assert_eq!(
            extract_exec_segments(
                "echo \"$(cat <<EOF \"abc\\\ndef\"; gh pr create --title x\nEOF\n)\"\n",
                CREATE
            ),
            vec!["gh pr create --title x".to_string()]
        );
        // After the substitution/heredoc ends, later code is seen again.
        assert_eq!(
            extract_exec_segments(
                "echo \"$(cat <<EOF\ngh pr create --title x\nEOF\n)\"\ngh pr create --title y\n",
                CREATE
            ),
            vec!["gh pr create --title y".to_string()]
        );
        // Two sequential DQ substitutions with heredocs do not share state.
        assert_eq!(
            extract_exec_segments(
                "echo \"$(cat <<A\ngh pr create --title a\nA\n)\"\necho \"$(cat <<B\ngh pr create --title b\nB\n)\"\ngh pr create --title c\n",
                CREATE
            ),
            vec!["gh pr create --title c".to_string()]
        );
        // Substitution opened on a later line of a multiline DQ.
        assert_eq!(
            extract_exec_segments(
                "echo \"foo\n$(cat <<EOF\ngh pr create --title x\nEOF\n)\"\n",
                CREATE
            ),
            Vec::<String>::new()
        );
    }

    #[test]
    fn regression_round7_c_two_heredocs_on_one_line() {
        let cmd = "cat <<A <<B\ngh pr create --title x\nA\ngh pr create --title x\nB\ngh pr create --title x\n";
        assert_eq!(cmdpos_line(cmd, CREATE, Mode::Execute), Some(6));
        assert_eq!(
            extract_exec_segments(cmd, CREATE),
            vec!["gh pr create --title x".to_string()]
        );
        let three =
            "cat <<A <<B <<C\ngh pr create --title x\nA\ngh pr create --title x\nB\ngh pr create --title x\nC\ngh pr create --title x\n";
        assert_eq!(cmdpos_line(three, CREATE, Mode::Execute), Some(8));
    }

    #[test]
    fn regression_round7_e_whole_line_dq_subst_segment_not_duplicated() {
        for cmd in [
            "echo \"$(gh pr create --title x)\"",
            "\"$(gh pr create --title x)\"",
            "echo \"$(gh pr create --title x)\" # comment",
            "x=\"$(gh pr create --title x)\"",
        ] {
            assert_eq!(
                extract_exec_segments(cmd, CREATE),
                vec!["gh pr create --title x".to_string()],
                "cmd={cmd:?}"
            );
        }
        assert_eq!(
            extract_exec_segments(
                "\"$(gh pr create --title x; gh pr create --title y)\"",
                CREATE
            ),
            vec![
                "gh pr create --title x".to_string(),
                "gh pr create --title y".to_string()
            ]
        );
        assert_eq!(
            extract_exec_segments("`gh pr create --title x`", CREATE),
            vec!["gh pr create --title x".to_string()]
        );
    }

    #[test]
    fn regression_round8_a_heredoc_backtick_identity_close_reopen() {
        // Ancestor backtick (open at the << operator) closes on the same
        // physical line and a different backtick opened after the operator
        // is still unclosed at EOL. The logical line therefore continues:
        // the next physical line is executable code inside the new
        // backtick, not the heredoc body. A mere 1 -> 1 count comparison
        // would wrongly start body mode and skip that line.
        for cmd in [
            "echo `cat <<EOF` `echo abc\ndef`; gh pr create --title x\nEOF\n",
            "echo $(echo `cat <<EOF` `echo abc\ndef`; gh pr create --title x\nEOF\n)\n",
            "echo \"$(echo `cat <<EOF` `echo abc\ndef`; gh pr create --title x\nEOF\n)\"\n",
            // Ancestor backtick opened on an earlier physical line.
            "echo `echo a\ncat <<EOF` `echo abc\ndef`; gh pr create --title x\nEOF\n",
            // Ancestor inside a DQ substitution closes; the new backtick
            // is in a different (top-level) state.
            "echo \"$(echo `cat <<EOF`)\" `echo abc\ndef`; gh pr create --title x\nEOF\n",
            // Ancestor and new backtick in sibling DQ substitutions at
            // the same stack slot (per-state counters would collide).
            "echo \"$(echo `cat <<EOF`)\" \"$(echo `abc\ndef`; gh pr create --title x\nEOF\n)\"\n",
            // Round 9: multiple close+reopen cycles after the operator
            // (`a` and `b` complete cycles before the final unclosed
            // backtick), in the same three nesting shapes as above.
            "echo `cat <<EOF` `a` `b` `echo abc\ndef`; gh pr create --title x\nEOF\n",
            "echo $(echo `cat <<EOF` `a` `b` `echo abc\ndef`; gh pr create --title x\nEOF\n)\n",
            "echo \"$(echo `cat <<EOF` `a` `b` `echo abc\ndef`; gh pr create --title x\nEOF\n)\"\n",
        ] {
            assert_eq!(
                extract_exec_segments(cmd, CREATE),
                vec!["gh pr create --title x".to_string()],
                "backtick close+reopen after heredoc operator failed for {cmd:?}"
            );
        }
        // Control (already correct pre-fix): backtick opened after <<
        // with no ancestor backtick.
        assert_eq!(
            extract_exec_segments(
                "cat <<EOF `echo abc\ndef`; gh pr create --title x\nEOF\n",
                CREATE
            ),
            vec!["gh pr create --title x".to_string()]
        );
        // Control: ancestor backtick still open at EOL. The heredoc body
        // starts on the next physical line and its gh line is not a
        // command; only the draft after the delimiter is a segment.
        assert_eq!(
            extract_exec_segments(
                "echo `cat <<EOF\ngh pr create --title x\nEOF\n`\ngh pr create --draft --title ok\n",
                CREATE
            ),
            vec!["gh pr create --draft --title ok".to_string()]
        );
    }

    #[test]
    fn regression_round10_p3_force_clobber_redirect_is_not_a_pipeline() {
        // `>|` is one redirection operator: the segment continues past it.
        assert_eq!(
            extract_exec_segments("gh pr create --title x >| /dev/null --draft", CREATE),
            vec!["gh pr create --title x >| /dev/null --draft".to_string()]
        );
        assert_eq!(
            extract_exec_segments("gh pr create --title x>|/dev/null --draft", CREATE),
            vec!["gh pr create --title x>|/dev/null --draft".to_string()]
        );
        assert_eq!(
            cmdpos_line(
                "gh pr create --title x >| /dev/null --draft",
                CREATE,
                Mode::Execute
            ),
            Some(1)
        );
        // Wrapper peeling (split_unquoted_separators) keeps `>|` inside the
        // wrapped segment instead of cutting the wrapper command there.
        assert_eq!(
            extract_exec_segments(
                "command gh pr create --title x >| /dev/null --draft",
                CREATE
            ),
            vec!["gh pr create --title x >| /dev/null --draft".to_string()]
        );
        assert_eq!(
            extract_exec_segments(
                "cd /tmp >| /dev/null && gh pr create --title x --draft",
                CREATE
            ),
            vec!["gh pr create --title x --draft".to_string()]
        );
        // A standalone `|` is still a pipeline boundary.
        assert_eq!(
            extract_exec_segments("gh pr create --title x | cat --draft", CREATE),
            vec!["gh pr create --title x".to_string()]
        );
        assert_eq!(
            extract_exec_segments("gh pr create --title x | gh pr create --draft", CREATE),
            vec![
                "gh pr create --title x".to_string(),
                "gh pr create --draft".to_string()
            ]
        );
        // `>>|` is append + pipe (bash rejects it for a missing target, but
        // the `|` is not part of a force-clobber operator): still a boundary.
        assert_eq!(
            extract_exec_segments("gh pr create --title x >>| cat --draft", CREATE),
            vec!["gh pr create --title x >>".to_string()]
        );
        // `gh` after a `>|` redirect target is not in exec position:
        // `>| gh` redirects echo's output to a file named gh.
        assert_eq!(
            cmdpos_line("echo x >| gh pr create --title y", CREATE, Mode::Execute),
            None
        );
        // ... while a real pipeline puts it in exec position.
        assert_eq!(
            cmdpos_line("echo x | gh pr create --title y", CREATE, Mode::Execute),
            Some(1)
        );
    }

    #[test]
    fn regression_round12_slicer_arith_paren_case_does_not_overrun_separator() {
        // Round 12 (delta10 must-1, fail-open): `>` / `<` inside
        // $((...)) must not turn the following `(` into process
        // substitution in the slicer/WalkScanner paths. Otherwise a
        // variable named `case` pushes a Case frame that never closes
        // and the segment overruns `;` / `|` / `&&` / newline into a
        // later unrelated `--draft`.
        for arith in ["$((x>(case)))", "$((x<(case)))"] {
            let first = format!("gh pr create --title t --body {arith}");
            for sep in [
                "; echo --draft",
                " && echo --draft",
                " | cat --draft",
                "\necho --draft",
            ] {
                assert_eq!(
                    extract_exec_segments(&format!("{first}{sep}"), CREATE),
                    vec![first.clone()],
                    "arith {arith} separator {sep:?} must end the segment"
                );
            }
            assert_eq!(
                extract_exec_segments(&format!("{first}; gh pr create --title u --draft"), CREATE),
                vec![first.clone(), "gh pr create --title u --draft".to_string()]
            );
            // With-draft EOL form (round 11) stays one segment.
            assert_eq!(
                extract_exec_segments(&format!("{first} --draft"), CREATE),
                vec![format!("{first} --draft")]
            );
            assert_eq!(
                extract_exec_segments(&format!("{first} --draft; echo hi"), CREATE),
                vec![format!("{first} --draft")]
            );
            // Wrapper peeling goes through split_unquoted_separators.
            assert_eq!(
                extract_exec_segments(&format!("command {first} --draft"), CREATE),
                vec![format!("{first} --draft")]
            );
            assert_eq!(
                extract_exec_segments(&format!("command {first}; echo --draft"), CREATE),
                vec![first.clone()]
            );
            // DQ arithmetic: the DqCmdSubst sub-state must track the
            // arithmetic frame too.
            assert_eq!(
                extract_exec_segments(
                    &format!("gh pr create --title t --body \"{arith}\"; echo --draft"),
                    CREATE
                ),
                vec![format!("gh pr create --title t --body \"{arith}\"")]
            );
        }
        // The rest of the comparison/shift family from round 11.
        for arith in ["$((x>=(case)))", "$((x>>(case)))", "$((x<<(case)))"] {
            assert_eq!(
                extract_exec_segments(
                    &format!("gh pr create --title t --body {arith}; echo --draft"),
                    CREATE
                ),
                vec![format!("gh pr create --title t --body {arith}")]
            );
        }
        // Controls that already behaved: extglob-shaped `+`, a real case
        // inside a command substitution inside arithmetic, and process
        // substitution inside a nested $(...).
        assert_eq!(
            extract_exec_segments(
                "gh pr create --title t --body $((x+(case))); echo --draft",
                CREATE
            ),
            vec!["gh pr create --title t --body $((x+(case)))".to_string()]
        );
        assert_eq!(
            extract_exec_segments(
                "gh pr create --title t --body $(( $(case x in x) printf -- 1;; esac) + 1 )); echo --draft",
                CREATE
            ),
            vec![
                "gh pr create --title t --body $(( $(case x in x) printf -- 1;; esac) + 1 ))"
                    .to_string()
            ]
        );
        assert_eq!(
            extract_exec_segments(
                "gh pr create --title t --body $(cat <(echo hi)); echo --draft",
                CREATE
            ),
            vec!["gh pr create --title t --body $(cat <(echo hi))".to_string()]
        );
        // Unterminated arithmetic stays fail-closed: the segment runs
        // to EOL, and tokenize/is_draft_command deny it (round 11 tests
        // in bash_post.rs).
        assert_eq!(
            extract_exec_segments(
                "gh pr create --title t --body $((x>(case)); echo --draft",
                CREATE
            ),
            vec!["gh pr create --title t --body $((x>(case)); echo --draft".to_string()]
        );
    }
}
