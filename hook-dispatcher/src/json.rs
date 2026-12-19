//! 外部依存なしの厳格な JSON パーサおよびシリアライザ。

use std::collections::HashSet;
use std::fmt;

const MAX_DEPTH: usize = 64;

/// JSON 値。オブジェクトは挿入順を保持する。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Number(String),
    String(String),
    Array(Vec<JsonValue>),
    Object(Vec<(String, JsonValue)>),
}

impl JsonValue {
    pub fn as_object(&self) -> Option<&[(String, JsonValue)]> {
        match self {
            Self::Object(entries) => Some(entries),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            Self::Array(items) => Some(items),
            _ => None,
        }
    }

    pub fn get(&self, key: &str) -> Option<&JsonValue> {
        self.as_object()
            .and_then(|entries| entries.iter().find(|(k, _)| k == key).map(|(_, v)| v))
    }

    pub fn get_str(&self, key: &str) -> Option<&str> {
        self.get(key).and_then(Self::as_str)
    }

    pub fn get_bool(&self, key: &str) -> Option<bool> {
        self.get(key).and_then(Self::as_bool)
    }

    pub fn get_array(&self, key: &str) -> Option<&[JsonValue]> {
        self.get(key).and_then(Self::as_array)
    }

    pub fn to_compact_string(&self) -> String {
        let mut out = String::new();
        write_json(self, &mut out);
        out
    }

    pub fn to_pretty_string(&self) -> String {
        let mut out = String::new();
        write_json_pretty(self, 0, &mut out);
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsonError {
    pub message: String,
    pub offset: usize,
}

impl fmt::Display for JsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} (offset {})", self.message, self.offset)
    }
}

impl std::error::Error for JsonError {}

/// UTF-8 バイト列を RFC 8259 準拠でパースする。オブジェクト内の重複キーは拒否する。
pub fn parse_json(bytes: &[u8]) -> Result<JsonValue, JsonError> {
    parse_json_with_mode(bytes, false)
}

/// transcript JSONL 等の外部データ用。重複キーは後勝ちで受理する (`jq` の `fromjson?` 相当)。
pub fn parse_json_lenient(bytes: &[u8]) -> Result<JsonValue, JsonError> {
    parse_json_with_mode(bytes, true)
}

fn parse_json_with_mode(bytes: &[u8], allow_duplicate_keys: bool) -> Result<JsonValue, JsonError> {
    let text = std::str::from_utf8(bytes).map_err(|err| JsonError {
        message: format!("UTF-8 として不正: {err}"),
        offset: err.valid_up_to(),
    })?;
    let mut parser = Parser {
        text,
        bytes: text.as_bytes(),
        pos: 0,
        allow_duplicate_keys,
    };
    parser.skip_ws();
    if parser.pos >= parser.bytes.len() {
        return Err(JsonError {
            message: "入力が空です".to_string(),
            offset: parser.pos,
        });
    }
    let val = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(JsonError {
            message: "JSON の後ろに余分な文字があります".to_string(),
            offset: parser.pos,
        });
    }
    Ok(val)
}

struct Parser<'a> {
    text: &'a str,
    bytes: &'a [u8],
    pos: usize,
    allow_duplicate_keys: bool,
}

impl<'a> Parser<'a> {
    fn err(&self, message: impl Into<String>) -> JsonError {
        JsonError {
            message: message.into(),
            offset: self.pos,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn expect_bytes(&mut self, lit: &[u8]) -> Result<(), JsonError> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err(self.err("想定外のトークンです"))
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, JsonError> {
        if depth > MAX_DEPTH {
            return Err(self.err("JSON のネストが深すぎます"));
        }
        self.skip_ws();
        let Some(b) = self.peek() else {
            return Err(self.err("値の途中で入力が終了しました"));
        };
        match b {
            b'n' => {
                self.expect_bytes(b"null")?;
                Ok(JsonValue::Null)
            }
            b't' => {
                self.expect_bytes(b"true")?;
                Ok(JsonValue::Bool(true))
            }
            b'f' => {
                self.expect_bytes(b"false")?;
                Ok(JsonValue::Bool(false))
            }
            b'"' => self.parse_string().map(JsonValue::String),
            b'[' => self.parse_array(depth + 1),
            b'{' => self.parse_object(depth + 1),
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => Err(self.err(format!("不正な JSON 文字: 0x{b:02x}"))),
        }
    }

    fn parse_string(&mut self) -> Result<String, JsonError> {
        if self.peek() != Some(b'"') {
            return Err(self.err("文字列の開始引用符がありません"));
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b < 0x20 {
                return Err(self.err("文字列内に未エスケープの制御文字があります"));
            }
            if b == b'\\' {
                self.pos += 1;
                let Some(esc) = self.peek() else {
                    return Err(self.err("エスケープの途中で入力が終了しました"));
                };
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000C}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&code) {
                            if !self.bytes[self.pos..].starts_with(b"\\u") {
                                return Err(
                                    self.err("上位サロゲートに対応する下位サロゲートがありません")
                                );
                            }
                            self.pos += 2;
                            let low = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err(self.err("不正な下位サロゲートです"));
                            }
                            let cp = 0x10000
                                + (((u32::from(code) - 0xD800) << 10) | (u32::from(low) - 0xDC00));
                            let ch = char::from_u32(cp)
                                .ok_or_else(|| self.err("不正な Unicode コードポイントです"))?;
                            out.push(ch);
                        } else if (0xDC00..=0xDFFF).contains(&code) {
                            return Err(self.err("孤立した下位サロゲートです"));
                        } else {
                            let ch = char::from_u32(u32::from(code))
                                .ok_or_else(|| self.err("不正な Unicode コードポイントです"))?;
                            out.push(ch);
                        }
                    }
                    _ => return Err(self.err(format!("未知のエスケープ: \\{}", esc as char))),
                }
            } else {
                // 1 文字ずつの push は数百 MB の transcript で gate の timeout を圧迫するため、
                // 次の区切りまでまとめて写す。区切りは ASCII なので切り出し位置は文字境界になる。
                let rest = &self.bytes[self.pos..];
                let len = rest
                    .iter()
                    .position(|&c| c == b'"' || c == b'\\' || c < 0x20)
                    .unwrap_or(rest.len());
                out.push_str(&self.text[self.pos..self.pos + len]);
                self.pos += len;
            }
        }
        Err(self.err("閉じ引用符がない文字列です"))
    }

    fn parse_hex4(&mut self) -> Result<u16, JsonError> {
        if self.pos + 4 > self.bytes.len() {
            return Err(self.err("\\u エスケープが 4 桁未満です"));
        }
        let mut val: u16 = 0;
        for &b in &self.bytes[self.pos..self.pos + 4] {
            let nibble = match b {
                b'0'..=b'9' => b - b'0',
                b'a'..=b'f' => b - b'a' + 10,
                b'A'..=b'F' => b - b'A' + 10,
                _ => return Err(self.err("\\u エスケープの 16 進数が不正です")),
            };
            val = (val << 4) | u16::from(nibble);
        }
        self.pos += 4;
        Ok(val)
    }

    fn parse_number(&mut self) -> Result<JsonValue, JsonError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(self.err("数値の先頭に余分な 0 があります"));
                }
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(self.err("数値の整数部が不正です")),
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(self.err("数値の小数部が空です"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(self.err("数値の指数部が空です"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        let raw = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| self.err("数値が UTF-8 ではありません"))?;
        Ok(JsonValue::Number(raw.to_string()))
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, JsonError> {
        self.pos += 1;
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonValue::Array(items));
                }
                _ => return Err(self.err("配列内の ',' または ']' がありません")),
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, JsonError> {
        self.pos += 1;
        self.skip_ws();
        let mut entries: Vec<(String, JsonValue)> = Vec::new();
        let mut seen_keys: HashSet<String> = HashSet::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(entries));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(self.err("オブジェクトのキーが文字列ではありません"));
            }
            let key = self.parse_string()?;
            let is_dup = !seen_keys.insert(key.clone());
            if is_dup && !self.allow_duplicate_keys {
                return Err(self.err(format!("オブジェクト内に重複キーがあります: {key}")));
            }
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(self.err("オブジェクトの ':' がありません"));
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            if is_dup {
                if let Some(slot) = entries.iter_mut().find(|(k, _)| k == &key) {
                    slot.1 = val;
                }
            } else {
                entries.push((key, val));
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonValue::Object(entries));
                }
                _ => return Err(self.err("オブジェクト内の ',' または '}' がありません")),
            }
        }
    }
}

fn write_json(val: &JsonValue, out: &mut String) {
    match val {
        JsonValue::Null => out.push_str("null"),
        JsonValue::Bool(true) => out.push_str("true"),
        JsonValue::Bool(false) => out.push_str("false"),
        JsonValue::Number(n) => out.push_str(n),
        JsonValue::String(s) => write_json_str(s, out),
        JsonValue::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_json(item, out);
            }
            out.push(']');
        }
        JsonValue::Object(entries) => {
            out.push('{');
            for (idx, (k, v)) in entries.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_json_str(k, out);
                out.push(':');
                write_json(v, out);
            }
            out.push('}');
        }
    }
}

fn write_json_pretty(val: &JsonValue, indent: usize, out: &mut String) {
    match val {
        JsonValue::Null => out.push_str("null"),
        JsonValue::Bool(true) => out.push_str("true"),
        JsonValue::Bool(false) => out.push_str("false"),
        JsonValue::Number(n) => out.push_str(n),
        JsonValue::String(s) => write_json_str(s, out),
        JsonValue::Array(items) => {
            if items.is_empty() {
                out.push_str("[]");
                return;
            }
            out.push_str("[\n");
            let next = indent + 1;
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push_str(",\n");
                }
                push_indent(next, out);
                write_json_pretty(item, next, out);
            }
            out.push('\n');
            push_indent(indent, out);
            out.push(']');
        }
        JsonValue::Object(entries) => {
            if entries.is_empty() {
                out.push_str("{}");
                return;
            }
            out.push_str("{\n");
            let next = indent + 1;
            for (idx, (k, v)) in entries.iter().enumerate() {
                if idx > 0 {
                    out.push_str(",\n");
                }
                push_indent(next, out);
                write_json_str(k, out);
                out.push_str(": ");
                write_json_pretty(v, next, out);
            }
            out.push('\n');
            push_indent(indent, out);
            out.push('}');
        }
    }
}

fn push_indent(level: usize, out: &mut String) {
    for _ in 0..level {
        out.push_str("  ");
    }
}

fn write_json_str(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_roundtrips_unicode_and_escapes() {
        let src =
            r#"{"a":"hello\n\"world\"","u":"\uD83D\uDE00日本語","n":42,"b":true,"arr":[1,null]}"#
                .as_bytes();
        let v = parse_json(src).unwrap();
        assert_eq!(v.get_str("a"), Some("hello\n\"world\""));
        assert_eq!(v.get_str("u"), Some("😀日本語"));
        let serialized = v.to_compact_string();
        let reparsed = parse_json(serialized.as_bytes()).unwrap();
        assert_eq!(v, reparsed);
    }

    #[test]
    fn pretty_prints_nested_values_and_escapes_control_chars() {
        let v = JsonValue::Object(vec![
            (
                "escaped".to_string(),
                JsonValue::String("q\"b\\n\n\r\t\u{0008}\u{000C}\u{0000}\u{001f}".to_string()),
            ),
            ("empty_arr".to_string(), JsonValue::Array(vec![])),
            ("empty_obj".to_string(), JsonValue::Object(vec![])),
            (
                "arr".to_string(),
                JsonValue::Array(vec![
                    JsonValue::Number("1".to_string()),
                    JsonValue::String("a".to_string()),
                ]),
            ),
        ]);
        let pretty = v.to_pretty_string();
        let expected = concat!(
            "{\n",
            "  \"escaped\": \"q\\\"b\\\\n\\n\\r\\t\\b\\f\\u0000\\u001f\",\n",
            "  \"empty_arr\": [],\n",
            "  \"empty_obj\": {},\n",
            "  \"arr\": [\n",
            "    1,\n",
            "    \"a\"\n",
            "  ]\n",
            "}",
        );
        assert_eq!(pretty, expected);
        let reparsed = parse_json(pretty.as_bytes()).unwrap();
        assert_eq!(v, reparsed);
    }

    #[test]
    fn rejects_empty_trailing_duplicate_and_bad_utf8() {
        assert!(parse_json(b"").is_err());
        assert!(parse_json(b"   \n\t").is_err());
        assert!(parse_json(br#"{"a":1} extra"#).is_err());
        assert!(parse_json(br#"{"a":1,"a":2}"#).is_err());
        assert!(parse_json(b"\xff").is_err());
        assert!(parse_json(b"\"a\x01b\"").is_err());
        assert!(parse_json(br#"{"bad":01}"#).is_err());
    }

    #[test]
    fn rejects_invalid_u_escapes_including_plus_prefix() {
        for bad in [
            br#"{"t":"\u+041"}"#.as_slice(),
            br#"{"t":"\u+042ash"}"#.as_slice(),
            br#"{"t":"\u-041"}"#.as_slice(),
            br#"{"t":"\u 041"}"#.as_slice(),
            br#"{"t":"\u041"}"#.as_slice(),
            br#"{"t":"\u00g0"}"#.as_slice(),
        ] {
            assert!(
                parse_json(bad).is_err(),
                "invalid \\u escape must fail: {:?}",
                String::from_utf8_lossy(bad)
            );
        }
    }

    #[test]
    fn parses_large_japanese_payload_and_many_keys_without_quadratic_blowup() {
        use std::time::{Duration, Instant};

        // 300KB 超の日本語ペイロード (O(N^2) 実装では十数秒かかり hook 10s timeout を超える)
        let jp_unit = "あいうえおかきくけこ";
        let small_body = jp_unit.repeat(1_050);
        let small_payload = format!(
            r#"{{"hook_event_name":"PreToolUse","tool_name":"Write","tool_input":{{"content":"{small_body}"}}}}"#
        );
        let t_small_start = Instant::now();
        assert!(parse_json(small_payload.as_bytes()).is_ok());
        let elapsed_small = t_small_start.elapsed();

        let jp_body = jp_unit.repeat(10_500);
        assert!(jp_body.len() > 300_000);
        let payload = format!(
            r#"{{"hook_event_name":"PreToolUse","tool_name":"Write","tool_input":{{"content":"{jp_body}"}}}}"#
        );
        let t0 = Instant::now();
        let v = parse_json(payload.as_bytes()).unwrap();
        let elapsed_jp = t0.elapsed();
        assert_eq!(
            v.get("tool_input").and_then(|ti| ti.get_str("content")).map(str::len),
            Some(jp_body.len())
        );
        assert!(
            elapsed_jp < Duration::from_millis(500)
                && elapsed_jp <= elapsed_small.max(Duration::from_millis(5)) * 30,
            "300KB 日本語 JSON パースが線形時間で終わっていない: small={elapsed_small:?}, large={elapsed_jp:?}"
        );

        // 30,000 キーのオブジェクト (O(K^2) 重複検査では 1s 超かかる)
        let mut big_obj = String::from("{");
        for i in 0..30_000usize {
            if i > 0 {
                big_obj.push(',');
            }
            use std::fmt::Write;
            let _ = write!(big_obj, r#""k{i}":{i}"#);
        }
        big_obj.push('}');
        let t1 = Instant::now();
        let vo = parse_json(big_obj.as_bytes()).unwrap();
        let elapsed_keys = t1.elapsed();
        assert_eq!(vo.as_object().map(<[_]>::len), Some(30_000));
        assert!(
            elapsed_keys < Duration::from_millis(500),
            "30,000 キー JSON パースが遅すぎる: {elapsed_keys:?}"
        );

        // 大規模オブジェクト末尾の重複キーも確実に検出する
        let mut dup_obj = big_obj;
        dup_obj.pop();
        dup_obj.push_str(r#","k29999":0}"#);
        assert!(parse_json(dup_obj.as_bytes()).is_err());
    }
}
