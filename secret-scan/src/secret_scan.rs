// 目的: git の unified diff を stdin で受け、commit される追加行から実環境の識別子と
//       credential を検出して JSON で返す (`secret-scan` binary)。
//       判定と deny は呼び出し側 (シェル) の責務で、ここは「何がどこで見つかったか」だけを返す。
//       従来の Python 実装の Rust 移植で、検出の有無・位置・rule が揃うようにする。
//       揃えない箇所 (value の伏せ字、hunk header の数字、file header の path、不正な UTF-8 など) は
//       ADR 0001 に載せている。
//
// 安全設計 (why):
//   - 誤検知は除外リストでなく構造で潰す。撃つ gate は無視される gate になるため。
//     そのための判定はルール表 (secret_rules.rs) 側に置く
//   - 検査するのは追加行のみ。既に commit 済みの識別子を毎回撃つと、対象 repo の
//     commit が恒久的に deny されて初日で破綻する
//   - hunk の残り行数を数えて追加行を読む。内容が `++ ` で始まる追加行を file header と
//     取り違えると、以降の走査や除外の判定を内容で外させられる (fail-open)。
//     `+++ ` を file header として受け付けるのは diff 先頭または `diff --git` / `--- ` ヘッダ部のみ (SS-5)
//   - バイナリ差分 (`Binary files ... differ` の追加・変更側と `GIT binary patch`) は走査不能として
//     専用の `binary` finding を出し fail-close にする (明示 exempt のみ除外、削除側は除外しない) (SS-4)
//   - 行は git と同じ `\n` だけで分ける。`\x0c` などを区切りにすると、1 つの追加行が割れて
//     hunk の行数の勘定が狂い、後ろの断片が header や読み捨ての行になる (fail-open)
//   - 正規表現の先読み・後読みが探索上限で Err になったときは、見落とさないよう検出側に倒す
//     (値は `…`)。fancy-regex は Python の re と違い、上限超過を結果でなく Err で返す
//   - policy の形が想定と違うとき、stdin が UTF-8 でないとき、hunk header が読めないときは、黙って通さず exit 2 にする。素通りは fail-open になる
//   - 値は credential 系 class では先頭 6 文字だけ残して報告する (transcript とログに秘密の全体を残さない)
//
// 使い方: git diff --cached --unified=0 | secret-scan --policy <path> --repo owner/name
//
// 終了コード: 0 = 走査完了 (検出の有無は stdout の JSON)。2 = 引数不正・policy 読み込み失敗・stdin の読み取り失敗・stdin が UTF-8 でない・hunk header が読めない (呼び出し側は fail-close で扱う)

use crate::secret_rules;
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};

const PRAGMA: &str = "secret-scan-gate:allow";
const MASKED_CLASSES: [&str; 3] = ["credential", "cloud-credential", "db-credential"];
// 行内 pragma (`secret-scan-gate:allow`) でも抑止しない class (鍵系と custom-terms)。
// この gate の除外は鍵そのものに及ばないため、pragma でもこれらを免除しない。
const PROTECTED_CLASSES: [&str; 4] = ["credential", "cloud-credential", "db-credential", "custom-terms"];
// 行内 pragma で抑止できる識別子系の class。未知の class を誤って抑止しない (fail-closed) ため列挙する。
const PRAGMA_SUPPRESSIBLE_CLASSES: [&str; 4] = ["net-mac", "net-ipv4", "net-ipv6", "email"];
const BINARY_CLASS: &str = "binary";
const BINARY_FILE_RULE: &str = "binary-file";
const GIT_BINARY_PATCH_RULE: &str = "git-binary-patch";

fn is_generic_credential(cls: &str, id: &str) -> bool {
    cls == "credential" && id == "generic"
}

fn spans_overlap((a, b): (usize, usize), (x, y): (usize, usize)) -> bool {
    a < y && x < b
}

fn span_covers((outer_start, outer_end): (usize, usize), (inner_start, inner_end): (usize, usize)) -> bool {
    outer_start <= inner_start && inner_end <= outer_end
}

struct Hit<'a> {
    rule: &'a secret_rules::Rule,
    value: String,
    span: Option<(usize, usize)>,
    /// `MASKED_CLASSES` に属するルールの秘密値範囲。
    /// 重複排除は一致全体 (`span`) ではなく、この値範囲が個別ルールに完全に包含される場合のみ行う。
    value_span: Option<(usize, usize)>,
}

/// 個別の credential 系ルール (gh-token, gcp-oauth-sec, db-credential 等) が `credential/generic` の
/// 値範囲全体を既に包含して検出している場合のみ、`credential/generic` の重複検出を抑止する。
/// 個別ルールがキー部や値の一部しか覆わない場合、または探索上限失敗 (`span=None` / `value_span=None`) の場合は抑止しない (fail-closed)。
fn deduplicate_generic_hits(hits: &mut Vec<Hit<'_>>) {
    let specific_spans: Vec<(usize, usize)> = hits
        .iter()
        .filter(|h| MASKED_CLASSES.contains(&h.rule.class) && !is_generic_credential(h.rule.class, h.rule.id))
        // 個別ルールの秘密値範囲。値用の capture group が無い場合は一致全体が秘密値なので span で補う。
        .filter_map(|h| h.value_span.or(h.span))
        .collect();
    if specific_spans.is_empty() {
        return;
    }
    hits.retain(|h| {
        !is_generic_credential(h.rule.class, h.rule.id)
            || !h.value_span.is_some_and(|val| specific_spans.iter().any(|&sp| span_covers(sp, val)))
    });
}

/// 行内 pragma によって finding を抑止するか判定する。
/// 迷う場合 (protected class や未知の class) は抑止しない側 (false) に倒す。
fn is_pragma_suppressed(has_pragma: bool, cls: &str) -> bool {
    has_pragma && !PROTECTED_CLASSES.contains(&cls) && PRAGMA_SUPPRESSIBLE_CLASSES.contains(&cls)
}

// 既知キーの一覧は policy ファイルの全消費者 (secret-scan / agents の各 gate / secret-scan.py) に合わせる。
const ALLOWED_TOP_LEVEL_KEYS: [&str; 6] = ["version", "repos", "entropy", "custom_terms", "classes", "scanner"];
// secret_rules::build が参照する entropy キーの集合と一致させる。
const ALLOWED_ENTROPY_KEYS: [&str; 7] =
    ["generic", "aws-secret-key", "aws-session-token", "datadog", "splunk-hec", "azure-client-secret", "db"];
const ALLOWED_REPO_KEYS: [&str; 4] = ["profile", "exempt", "terms_only", "common_dirs"];
const ALLOWED_EXEMPT_KEYS: [&str; 3] = ["paths", "classes", "why"];

fn reject_unknown_keys(obj: &Map<String, Value>, allowed: &[&str], context: &str) -> Result<(), String> {
    for (key, val) in obj {
        if key.starts_with('_') {
            // `_` 始まりはコメント専用。単体 (`_` / `__`)・非文字列・既知キーの影 (`_custom_terms` 等) を
            // 許すと、コメントアウトの混入や編集ミスが静かな無効化 (fail-open) になるため拒否する。
            let base = key.trim_start_matches('_');
            if base.is_empty() {
                return Err(format!("invalid comment key in {context}: {key}"));
            }
            if !val.is_string() {
                return Err(format!("comment key in {context} must be a string: {key}"));
            }
            if allowed.contains(&base) {
                return Err(format!("comment key shadows known key in {context}: {key}"));
            }
            continue;
        }
        if !allowed.contains(&key.as_str()) {
            return Err(format!("unknown key in {context}: {key}"));
        }
    }
    Ok(())
}

/// policy の `entropy` 表。`_` で始まる key はコメント用なので読まない。
pub struct Entropy(HashMap<String, f64>);

impl Entropy {
    pub(crate) fn from_policy(v: Option<&Value>) -> Result<Self, String> {
        let mut map = HashMap::new();
        if let Some(v) = v {
            let obj = v.as_object().ok_or("entropy must be an object")?;
            reject_unknown_keys(obj, &ALLOWED_ENTROPY_KEYS, "entropy")?;
            for (k, v) in obj.iter().filter(|(k, _)| !k.starts_with('_')) {
                let n = v.as_f64().ok_or_else(|| format!("entropy.{k} must be a number"))?;
                if !n.is_finite() || n <= 0.0 || n > 8.0 {
                    return Err(format!("entropy.{k} must be finite, > 0.0, and <= 8.0"));
                }
                map.insert(k.clone(), n);
            }
        }
        Ok(Entropy(map))
    }

    pub fn get(&self, key: &str, default: f64) -> f64 {
        self.0.get(key).copied().unwrap_or(default)
    }
}

struct Exempt {
    paths: Vec<String>,
    classes: Vec<String>,
}

struct RepoConf {
    exempts: Vec<Exempt>,
    profile: Option<String>,
    terms_only: bool,
}

struct Policy {
    repos: HashMap<String, Option<RepoConf>>,
    entropy: Entropy,
    custom_terms: Vec<String>,
}

fn str_list(entry: &Value, key: &str) -> Result<Vec<String>, String> {
    let Some(v) = entry.get(key) else { return Ok(vec![]) };
    let arr = v.as_array().ok_or_else(|| format!("exempt[].{key} must be an array"))?;
    arr.iter()
        .map(|s| s.as_str().map(String::from).ok_or_else(|| format!("exempt[].{key} must be strings")))
        .collect()
}

fn parse_exempts(conf: &Map<String, Value>) -> Result<Vec<Exempt>, String> {
    let Some(v) = conf.get("exempt") else { return Ok(vec![]) };
    let arr = v.as_array().ok_or("exempt must be an array")?;
    arr.iter()
        .map(|e| {
            let obj = e.as_object().ok_or("exempt[] must be an object")?;
            reject_unknown_keys(obj, &ALLOWED_EXEMPT_KEYS, "exempt[]")?;
            Ok(Exempt { paths: str_list(e, "paths")?, classes: str_list(e, "classes")? })
        })
        .collect()
}

fn parse_policy(v: &Value) -> Result<Policy, String> {
    let obj = v.as_object().ok_or("policy must be an object")?;
    reject_unknown_keys(obj, &ALLOWED_TOP_LEVEL_KEYS, "policy")?;
    let entropy = Entropy::from_policy(obj.get("entropy"))?;
    let custom_terms = parse_custom_terms(obj.get("custom_terms"))?;
    let repos_val = obj.get("repos").ok_or("policy must contain repos")?;
    let repos_obj = repos_val.as_object().ok_or("repos must be an object")?;
    if repos_obj.is_empty() {
        return Err("repos must not be empty".into());
    }
    let mut repos = HashMap::with_capacity(repos_obj.len());
    for (raw_key, val) in repos_obj {
        validate_policy_repo_key(raw_key)?;
        let norm = raw_key.to_ascii_lowercase();
        if repos.contains_key(&norm) {
            return Err(format!("duplicate repo key after normalization: {norm}"));
        }
        let conf = match val {
            Value::Null => None,
            Value::Object(c) => {
                reject_unknown_keys(c, &ALLOWED_REPO_KEYS, "repo config")?;
                let exempts = parse_exempts(c)?;
                let profile = match c.get("profile") {
                    None => None,
                    Some(Value::String(s)) => match s.as_str() {
                        "public" | "private" => Some(s.clone()),
                        _ => return Err(format!("repos[{raw_key}].profile must be \"public\" or \"private\"")),
                    },
                    Some(_) => return Err(format!("repos[{raw_key}].profile must be a string")),
                };
                let terms_only = match c.get("terms_only") {
                    None => false,
                    Some(Value::Bool(b)) => *b,
                    Some(_) => return Err(format!("repos[{raw_key}].terms_only must be a boolean")),
                };
                Some(RepoConf { exempts, profile, terms_only })
            }
            _ => return Err(format!("repos[{raw_key}] must be an object")),
        };
        repos.insert(norm, conf);
    }
    Ok(Policy { repos, entropy, custom_terms })
}

/// policy のトップレベル `custom_terms`。無ければ空。形が違えば bad_policy に倒す。
/// 照合は ASCII の大小を区別しないため、ASCII lowercase をキーにして重複を 1 語に畳み、
/// 最初に現れた表記と登録順を保つ (非 ASCII は fold しない)。
/// 重複を残すと同じ一致が語数だけ finding として並び、除外や件数が登録の書き方で変わってしまう。
fn parse_custom_terms(v: Option<&Value>) -> Result<Vec<String>, String> {
    let Some(v) = v else { return Ok(vec![]) };
    let arr = v.as_array().ok_or("custom_terms must be an array")?;
    let mut seen = HashSet::new();
    let mut terms = Vec::with_capacity(arr.len());
    for t in arr {
        let s = t.as_str().ok_or("custom_terms[] must be strings")?;
        if s.is_empty() {
            return Err("custom_terms[] must not be empty".to_string());
        }
        if seen.insert(s.to_ascii_lowercase()) {
            terms.push(s.to_string());
        }
    }
    Ok(terms)
}

enum Tok {
    Star,
    Any,
    Lit(char),
    Set(bool, Vec<(char, char)>),
}

// Python の fnmatch.fnmatch (POSIX) と同じ: `*` は `/` も越える、`?`、`[seq]` `[!seq]`。
// std に glob が無く、外部 crate の glob は `*` が `/` を越えないなど意味が違うので自前で持つ
fn compile_glob(pat: &str) -> Vec<Tok> {
    let p: Vec<char> = pat.chars().collect();
    let mut toks = Vec::new();
    let mut i = 0;
    while i < p.len() {
        let c = p[i];
        i += 1;
        match c {
            '*' => {
                if !matches!(toks.last(), Some(Tok::Star)) {
                    toks.push(Tok::Star);
                }
            }
            '?' => toks.push(Tok::Any),
            '[' => {
                let mut j = i;
                if p.get(j) == Some(&'!') {
                    j += 1;
                }
                if p.get(j) == Some(&']') {
                    j += 1;
                }
                while j < p.len() && p[j] != ']' {
                    j += 1;
                }
                if j >= p.len() {
                    toks.push(Tok::Lit('['));
                    continue;
                }
                let stuff = &p[i..j];
                i = j + 1;
                let (neg, body) = match stuff.first() {
                    Some('!') => (true, &stuff[1..]),
                    _ => (false, stuff),
                };
                let mut ranges = Vec::new();
                let mut k = 0;
                while k < body.len() {
                    if k + 2 < body.len() && body[k + 1] == '-' {
                        ranges.push((body[k], body[k + 2]));
                        k += 3;
                    } else {
                        ranges.push((body[k], body[k]));
                        k += 1;
                    }
                }
                toks.push(Tok::Set(neg, ranges));
            }
            c => toks.push(Tok::Lit(c)),
        }
    }
    toks
}

fn tok_matches(t: &Tok, c: char) -> bool {
    match t {
        Tok::Any => true,
        Tok::Lit(l) => *l == c,
        Tok::Set(neg, ranges) => ranges.iter().any(|&(lo, hi)| lo <= c && c <= hi) != *neg,
        Tok::Star => false,
    }
}

fn fnmatch(pat: &str, s: &str) -> bool {
    let toks = compile_glob(pat);
    let s: Vec<char> = s.chars().collect();
    let (mut ti, mut si) = (0, 0);
    // 直近の `*` の位置と、それが飲み込んだ分
    let mut star: Option<(usize, usize)> = None;
    while si < s.len() {
        match toks.get(ti) {
            Some(Tok::Star) => {
                star = Some((ti, si));
                ti += 1;
                continue;
            }
            Some(t) if tok_matches(t, s[si]) => {
                ti += 1;
                si += 1;
                continue;
            }
            _ => {}
        }
        let Some((st, ss)) = star else { return false };
        ti = st + 1;
        si = ss + 1;
        star = Some((st, ss + 1));
    }
    toks[ti..].iter().all(|t| matches!(t, Tok::Star))
}

fn is_exempt(exempts: &[Exempt], path: &str, cls: &str, rule: &str) -> bool {
    exempts.iter().any(|e| {
        e.paths.iter().any(|p| fnmatch(p, path))
            && e.classes.iter().any(|spec| {
                if spec.contains('/') {
                    spec.split_once('/').is_some_and(|(c, r)| c == cls && r == rule)
                } else {
                    fnmatch(spec, cls)
                }
            })
    })
}

pub fn mask_prefix(value: &str) -> String {
    match value.char_indices().nth(6) {
        Some((i, _)) => format!("{}…", &value[..i]),
        None => "…".to_string(),
    }
}

fn mask(cls: &str, value: &str) -> String {
    if MASKED_CLASSES.contains(&cls) {
        mask_prefix(value)
    } else {
        value.to_string()
    }
}

// git は特殊な文字を含む path を `"..."` で囲み、C の escape と 8 進の byte で書く (`core.quotePath`)。
// 除外の照合と報告に使う path は、これを戻した実際の file 名にする
fn unquote_git_path_bytes(s: &str) -> Vec<u8> {
    let Some(inner) = s.strip_prefix('"').and_then(|r| r.strip_suffix('"')) else {
        return s.as_bytes().to_vec();
    };
    let b = inner.as_bytes();
    let (mut out, mut i) = (Vec::with_capacity(b.len()), 0);
    while i < b.len() {
        if b[i] != b'\\' || i + 1 >= b.len() {
            out.push(b[i]);
            i += 1;
            continue;
        }
        let c = b[i + 1];
        let simple = match c {
            b'a' => Some(7),
            b'b' => Some(8),
            b'f' => Some(12),
            b'n' => Some(b'\n'),
            b'r' => Some(b'\r'),
            b't' => Some(b'\t'),
            b'v' => Some(11),
            b'"' | b'\\' => Some(c),
            _ => None,
        };
        if let Some(v) = simple {
            out.push(v);
            i += 2;
        } else if (b'0'..=b'3').contains(&c) && i + 3 < b.len() && b[i + 2..i + 4].iter().all(|d| (b'0'..=b'7').contains(d)) {
            out.push((c - b'0') * 64 + (b[i + 2] - b'0') * 8 + (b[i + 3] - b'0'));
            i += 4;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    out
}

/// quote を戻した結果が UTF-8 でない場合 (`core.quotePath` の 8 進 byte) は `None`。
/// 置換文字に潰した名前を除外照合や報告に使うと、別 file の除外に紛れて検出を落とすため。
fn unquote_git_path_exact(s: &str) -> Option<String> {
    String::from_utf8(unquote_git_path_bytes(s)).ok()
}

// 和は文字の初出順に取る。浮動小数の和は順序で丸めが変わり、Python 実装 (dict の挿入順) と
// 閾値付近でずれると判定が割れるため
pub fn shannon_entropy(value: &str) -> f64 {
    if value.is_empty() {
        return 0.0;
    }
    let mut index: HashMap<char, usize> = HashMap::new();
    let mut counts: Vec<usize> = Vec::new();
    for ch in value.chars() {
        let i = *index.entry(ch).or_insert_with(|| {
            counts.push(0);
            counts.len() - 1
        });
        counts[i] += 1;
    }
    let len = value.chars().count() as f64;
    let sum = counts.iter().fold(0.0_f64, |acc, &c| {
        let p = c as f64 / len;
        acc + p * p.log2()
    });
    -sum
}

// diff の行は `\n` だけで分ける。git が行を区切るのは `\n` だけで、`\x0c` や U+2028 などは
// 行の内容の一部。従来の実装も `\n` で分ける。
// splitlines() のように、これらを区切りにすると、1 つの追加行が複数の断片に割れて、
// hunk の行数の勘定が狂い、内容の断片が header と読まれてしまう。
// CRLF の改行の `\r` は行の内容に含めない。末尾の空行は作らない
fn diff_lines(s: &str) -> Vec<&str> {
    let mut lines: Vec<&str> = s.split('\n').map(|l| l.strip_suffix('\r').unwrap_or(l)).collect();
    if lines.last() == Some(&"") {
        lines.pop();
    }
    lines
}

// `N` か `N,M` を読み、(N, M, 残り) を返す。`,M` が無い側は 1 行。数字は ASCII だけで、u64 に収まるものに限る
fn take_range(s: &str) -> Option<(u64, u64, &str)> {
    let digits = |s: &str| -> Option<(u64, usize)> {
        let n = s.bytes().take_while(u8::is_ascii_digit).count();
        Some((s[..n].parse().ok()?, n))
    };
    let (start, n) = digits(s)?;
    let rest = &s[n..];
    match rest.strip_prefix(',') {
        Some(r) => {
            let (count, n) = digits(r)?;
            Some((start, count, &r[n..]))
        }
        None => Some((start, 1, rest)),
    }
}

// `@@ -a,b +c,d @@` の (c, b, d)。hunk の外で読めない header は Err にして、呼び出し側で走査の失敗にする。
// 読めないものを 0 行の hunk として流すと、続く `+++ ` 始まりの追加行を file header と取り違え、
// 値が検査されないまま通る (fail-open)。従来の実装は Unicode の数字も int に直し、
// 桁数に上限が無いので、u64 を超える count や全角の数字を持つ header は hunk として読めるが、git はどちらも出さない。
// 同じ読み方を再現するより、読めないと認めて止める方が安全側に倒れる
fn hunk_header(raw: &str) -> Result<(u64, u64, u64), String> {
    // header 行の後ろには git が関数名などの文脈を付ける。秘密が入りうるので、stderr に出す理由には行の内容を含めない
    let bad = || "unreadable hunk header".to_string();
    let (_, old, rest) = raw.strip_prefix("@@ -").and_then(take_range).ok_or_else(bad)?;
    let (start, new, rest) = rest.strip_prefix(" +").and_then(take_range).ok_or_else(bad)?;
    if !rest.starts_with(" @@") {
        return Err(bad());
    }
    Ok((start, old, new))
}

#[derive(Debug, PartialEq, Eq)]
struct DiffParseError {
    token: &'static str,
    detail: String,
}

#[derive(Debug, PartialEq, Eq)]
struct BinaryFinding {
    file: Option<String>,
    rule: &'static str,
}

impl BinaryFinding {
    fn value(&self) -> &'static str {
        match self.rule {
            GIT_BINARY_PATCH_RULE => "GIT binary patch",
            _ => "binary file",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum TrackedPath {
    Named(String),
    /// 8 進 quote を戻した結果が UTF-8 でない名前。内容は走査するが、除外照合には使わない
    Opaque,
}

impl TrackedPath {
    fn name(&self) -> Option<&str> {
        match self {
            TrackedPath::Named(s) => Some(s),
            TrackedPath::Opaque => None,
        }
    }
}

struct ParsedDiff<'a> {
    /// `None` は名前を復元できなかった追加行 (走査はするが除外不可)
    added: Vec<(Option<String>, u64, &'a str)>,
    binaries: Vec<BinaryFinding>,
}

fn strip_ab_prefix(s: &str) -> &str {
    // a/ b/ に加え mnemonicPrefix の i/ (index) と w/ (working tree) も剥がす。
    // parse_binary_differ 側 (strip_new_prefix / strip_old_prefix) の対象と揃える
    s.strip_prefix("a/")
        .or_else(|| s.strip_prefix("b/"))
        .or_else(|| s.strip_prefix("i/"))
        .or_else(|| s.strip_prefix("w/"))
        .unwrap_or(s)
}

fn parse_plus_header_target(rest: &str) -> Option<TrackedPath> {
    // /dev/null は削除なので追跡しない。追跡しない条件は、quote や tab を戻す前の文字列で決める。
    // git は /dev/null をそのまま出すので、`"/dev/null"` や `/dev/null<tab>x` は別の名前の file として走査する (従来の実装も同じ)
    if rest.trim() == "/dev/null" {
        return None;
    }
    // git は空白を含む path の後ろに tab を足す。取り除くのはその区切りだけで、path の空白は残す
    // (除外の照合で、末尾に空白のある別 file が除外 path と同じ扱いにならないように)
    let raw = rest.split('\t').next().unwrap_or(rest);
    match unquote_git_path_exact(raw) {
        // `+++ b/path` / `+++ a/path` / `+++ i/path` / `+++ w/path` (diff.mnemonicPrefix=true) の接頭辞を剥がす。
        Some(target) => Some(TrackedPath::Named(strip_ab_prefix(&target).to_string())),
        None => Some(TrackedPath::Opaque),
    }
}

fn take_git_token(s: &str) -> Option<(&str, &str)> {
    if s.starts_with('"') {
        let b = s.as_bytes();
        let mut i = 1;
        while i < b.len() {
            if b[i] == b'\\' {
                i += 2;
                continue;
            }
            if b[i] == b'"' {
                return Some((&s[..=i], &s[i + 1..]));
            }
            i += 1;
        }
        None
    } else {
        match s.find(' ') {
            Some(i) => Some((&s[..i], &s[i..])),
            None => Some((s, "")),
        }
    }
}

const GIT_PREFIX_PAIRS: [(&str, &str); 7] = [
    ("a/", "b/"),
    ("c/", "i/"),
    ("i/", "w/"),
    ("c/", "w/"),
    ("o/", "w/"),
    ("o/", "i/"),
    ("o/", "b/"),
];

fn symmetric_git_match(left: &str, right: &str) -> Option<String> {
    if left.trim() == "/dev/null" || right.trim() == "/dev/null" {
        return None;
    }
    // 復元できない名前は path を推測せず `<unknown>` にする
    let lu = unquote_git_path_exact(left)?;
    let ru = unquote_git_path_exact(right)?;
    for (sp, dp) in GIT_PREFIX_PAIRS {
        if let (Some(lp), Some(rp)) = (lu.strip_prefix(sp), ru.strip_prefix(dp)) {
            if !lp.is_empty() && lp == rp {
                return Some(lp.to_string());
            }
        }
    }
    (!lu.is_empty() && lu == ru).then_some(lu)
}

fn parse_diff_git_b_path(rest: &str) -> Option<TrackedPath> {
    if let Some((a_tok, after)) = take_git_token(rest) {
        if let Some(b_raw) = after.strip_prefix(' ') {
            if let Some((b_tok, "")) = take_git_token(b_raw) {
                if let Some(p) = symmetric_git_match(a_tok, b_tok) {
                    return Some(TrackedPath::Named(p));
                }
                // b 側トークンが非 UTF-8 なら None に潰さず Opaque を保持し、後段で <unknown> に倒す
                let Some(bu) = unquote_git_path_exact(b_tok) else {
                    return Some(TrackedPath::Opaque);
                };
                let a_bytes = unquote_git_path_bytes(a_tok);
                for (sp, dp) in GIT_PREFIX_PAIRS {
                    if a_bytes.starts_with(sp.as_bytes()) {
                        if let Some(rp) = bu.strip_prefix(dp) {
                            if !rp.is_empty() {
                                return Some(TrackedPath::Named(rp.to_string()));
                            }
                        }
                    }
                }
                return None;
            }
        }
    }
    // 同一ファイル名 (スペース含み可): `a/<path> b/<path>` や `c/<path> i/<path>` を対称分割する
    for (idx, _) in rest.match_indices(' ') {
        let left = &rest[..idx];
        let right = &rest[idx + 1..];
        if let Some(p) = symmetric_git_match(left, right) {
            return Some(TrackedPath::Named(p));
        }
    }
    // a 側が空白を含む unquoted、b 側が単一の非 UTF-8 quote トークンの場合も Opaque を保持する
    for (idx, _) in rest.match_indices(' ') {
        let right = &rest[idx + 1..];
        if right.starts_with('"')
            && matches!(take_git_token(right), Some((_, "")))
            && unquote_git_path_exact(right).is_none()
        {
            return Some(TrackedPath::Opaque);
        }
    }
    None
}

fn is_null_new_index(rest: &str) -> bool {
    let hashes = rest.split_whitespace().next().unwrap_or("");
    let Some((old_hash, new_hash)) = hashes.split_once("..") else { return false };
    !old_hash.is_empty()
        && old_hash.bytes().all(|b| b.is_ascii_hexdigit())
        // core.abbrev の最小は 4。短い null OID も削除の証跡として読む
        && new_hash.len() >= 4
        && new_hash.bytes().all(|b| b == b'0')
}

enum BinaryDiffer {
    /// 削除。`old` は行に出ている旧 path (接頭辞付きのまま、非 UTF-8 なら `Opaque`)。
    /// `ambiguous` は旧 path 内に ` and b/` 等を含む形
    Delete { old: TrackedPath, ambiguous: bool },
    /// 追加 (`/dev/null and <new>`)。`<new>` は接頭辞付きのまま (`diff.noprefix=true` 対策で後段で照合する)
    AddRaw(Option<String>),
    /// 変更・リネーム。既に接頭辞を剥がした path (曖昧なら `None`)
    Change(Option<String>),
    /// 非 UTF-8 で復元不能な名前 (推測・免除照合せず `<unknown>` に倒す)
    Opaque,
}

/// `Binary files <old> and <new> differ` を解釈する。
/// `None`: バイナリ行でない。`Some(BinaryDiffer::Delete { .. })`: 削除 (`and /dev/null`)。
/// `Some(BinaryDiffer::AddRaw(_))` / `Some(BinaryDiffer::Change(_))`: 追加・変更 (曖昧なら `None` で `<unknown>` に倒す)。
fn parse_binary_differ(line: &str) -> Option<BinaryDiffer> {
    let rest = line.strip_prefix("Binary files ")?.strip_suffix(" differ")?;
    // `/dev/null and <new>` を削除判定より先に判定する
    if let Some(new_raw) = rest.strip_prefix("/dev/null and ") {
        if new_raw.trim() == "/dev/null" {
            return Some(BinaryDiffer::Change(None));
        }
        if new_raw.starts_with('"') && !matches!(take_git_token(new_raw), Some((_, ""))) {
            return Some(BinaryDiffer::Change(None));
        }
        // 接頭辞 (b/ i/ w/) は diff --git 側の path と突き合わせてから剥がす。
        // diff.noprefix=true では `b/` で始まる実在の directory を接頭辞と誤認しないため
        return Some(match unquote_git_path_exact(new_raw) {
            Some(p) if p.is_empty() => BinaryDiffer::Change(None),
            Some(p) => BinaryDiffer::AddRaw(Some(p)),
            None => BinaryDiffer::Opaque,
        });
    }
    // `x and /dev/null` の変更を誤って削除とみなさないため、対称一致を `and /dev/null` より先に試す
    for (idx, _) in rest.match_indices(" and ") {
        let left = &rest[..idx];
        let right = &rest[idx + " and ".len()..];
        if let Some(p) = symmetric_git_match(left, right) {
            return Some(BinaryDiffer::Change(Some(p)));
        }
    }
    if let Some(old_raw) = rest.strip_suffix(" and /dev/null") {
        let to_tracked = |raw: &str| match unquote_git_path_exact(raw) {
            Some(p) => TrackedPath::Named(p),
            None => TrackedPath::Opaque,
        };
        if old_raw.starts_with('"') {
            return Some(if matches!(take_git_token(old_raw), Some((_, ""))) {
                BinaryDiffer::Delete { old: to_tracked(old_raw), ambiguous: false }
            } else {
                BinaryDiffer::Change(None)
            });
        }
        // 末尾が `and /dev/null` なら旧 path はその手前の全体。旧 path 自身が ` and b/` を
        // 含んでいても、diff --git 側の path と一致するかは後段で確かめる
        if old_raw.is_empty() {
            return Some(BinaryDiffer::Change(None));
        }
        let ambiguous = [" and b/", " and \"b/", " and i/", " and \"i/", " and w/", " and \"w/"]
            .iter()
            .any(|m| old_raw.contains(m));
        return Some(BinaryDiffer::Delete { old: to_tracked(old_raw), ambiguous });
    }
    if let Some((a_tok, after)) = take_git_token(rest) {
        if let Some(right_rest) = after.strip_prefix(" and ") {
            if let Some((b_tok, "")) = take_git_token(right_rest) {
                // 非 UTF-8 の名前は lossy に潰さず path 不明・免除不可 (`Opaque`) として扱う。
                // ここで `?` で None を返すと行自体が無視され、検出を落とす (fail-open) ことになる
                let (Some(lu), Some(ru)) =
                    (unquote_git_path_exact(a_tok), unquote_git_path_exact(b_tok))
                else {
                    return Some(BinaryDiffer::Opaque);
                };
                for (sp, dp) in GIT_PREFIX_PAIRS {
                    if lu.starts_with(sp) {
                        if let Some(rp) = ru.strip_prefix(dp) {
                            if !rp.is_empty() {
                                return Some(BinaryDiffer::Change(Some(rp.to_string())));
                            }
                        }
                    }
                }
            }
        }
    }
    // 曖昧な `Binary files ... differ` は path を推測せず `<unknown>` (免除不可) として fail-close に倒す
    Some(BinaryDiffer::Change(None))
}

fn is_binary_patch_header(raw: &str) -> Option<bool> {
    let count = raw.strip_prefix("literal ").or_else(|| raw.strip_prefix("delta "))?;
    if count.is_empty() || !count.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(raw == "literal 0")
}

fn is_base85_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#' | b'$' | b'%' | b'&' | b'(' | b')' | b'*' | b'+' | b'-'
                | b';' | b'<' | b'=' | b'>' | b'?' | b'@' | b'^' | b'_' | b'`'
                | b'{' | b'|' | b'}' | b'~'
        )
}

/// GIT binary patch の data 行。先頭 1 文字は展開後の byte 数 (1..=52) を base85 で表し、
/// 残りは 4 byte ごとに 5 文字へ符号化される。長さと実データ長が食い違う行は不完全として拒否する。
fn is_binary_patch_data(raw: &str) -> bool {
    let b = raw.as_bytes();
    if b.is_empty() || !b[0].is_ascii_alphabetic() || !b.iter().all(|&c| is_base85_byte(c)) {
        return false;
    }
    let bytes = match b[0] {
        b'A'..=b'Z' => (b[0] - b'A') as usize + 1,
        b'a'..=b'z' => (b[0] - b'a') as usize + 27,
        _ => return false,
    };
    let expected_chars = bytes.div_ceil(4) * 5;
    b.len() == 1 + expected_chars
}

enum Section {
    Start,
    UnifiedHeader,
    DiffHeader {
        b_path: Option<TrackedPath>,
        rename_to: Option<TrackedPath>,
        deleted: bool,
        new_file: bool,
        saw_index: bool,
        null_new_index: bool,
        saw_minus: bool,
    },
    Body,
    AfterBinary,
    /// `diff.submodule=log` の `Submodule ...` 要約と、その直後に続く indented な log 行
    SubmoduleSummary,
    BinaryPatch {
        path: Option<String>,
        pending_del_check: bool,
        blocks: u8,
        /// 直前の `literal`/`delta` ヘッダに対応する data 行がまだ来ていない
        needs_data: bool,
    },
}

fn agree_opt(cands: &[Option<&str>]) -> Option<String> {
    let mut acc: Option<&str> = None;
    for &c in cands {
        let Some(val) = c else { continue };
        match acc {
            None => acc = Some(val),
            Some(prev) if prev == val => {}
            Some(_) => return None,
        }
    }
    acc.map(str::to_string)
}

fn strip_new_prefix(s: &str) -> &str {
    s.strip_prefix("b/").or_else(|| s.strip_prefix("i/")).or_else(|| s.strip_prefix("w/")).unwrap_or(s)
}

fn strip_old_prefix(s: &str) -> &str {
    s.strip_prefix("a/")
        .or_else(|| s.strip_prefix("c/"))
        .or_else(|| s.strip_prefix("o/"))
        .or_else(|| s.strip_prefix("i/"))
        .unwrap_or(s)
}

fn resolve_binary_path(
    b_path: Option<&TrackedPath>,
    rename_to: Option<&TrackedPath>,
    target: &BinaryDiffer,
) -> Option<String> {
    if matches!(b_path, Some(TrackedPath::Opaque)) || matches!(rename_to, Some(TrackedPath::Opaque)) {
        return None;
    }
    let b_name = b_path.and_then(TrackedPath::name);
    let r_name = rename_to.and_then(TrackedPath::name);
    match target {
        BinaryDiffer::Opaque => None,
        BinaryDiffer::Delete { old, ambiguous } => {
            if matches!(old, TrackedPath::Opaque) {
                None
            } else if *ambiguous {
                // 曖昧な `... and b/... and /dev/null` は旧実装の Change(None) と同様に
                // rename_to があり b_path と矛盾しないときだけ採用し、無ければ `<unknown>` に倒す
                r_name.and_then(|r| agree_opt(&[Some(r), b_name]))
            } else if !delete_path_agrees(old, b_path, false) {
                None
            } else {
                agree_opt(&[r_name, b_name])
            }
        }
        BinaryDiffer::AddRaw(Some(p)) => {
            let known = agree_opt(&[r_name, b_name]);
            if known.is_none() && (r_name.is_some() || b_name.is_some()) {
                // diff --git と rename の path が食い違う。推測せず `<unknown>` に倒す
                return None;
            }
            match known {
                // diff --git 側と完全一致する path を優先する。diff.noprefix=true の `b/...` を
                // 接頭辞として剥がすと、実在する directory 名と食い違うため
                Some(k) if p == &k => Some(k),
                Some(k) => {
                    let stripped = strip_new_prefix(p);
                    (stripped == k && !stripped.is_empty()).then(|| stripped.to_string())
                }
                None => {
                    let stripped = strip_new_prefix(p);
                    (!stripped.is_empty()).then(|| stripped.to_string())
                }
            }
        }
        BinaryDiffer::AddRaw(None) => None,
        BinaryDiffer::Change(Some(p)) => agree_opt(&[r_name, Some(p.as_str()), b_name]),
        BinaryDiffer::Change(None) => r_name.and_then(|r| agree_opt(&[Some(r), b_name])),
    }
}

/// 削除行の旧 path が diff --git 側の path と矛盾しないか。
/// 曖昧な ` and b/` を含む場合は `diff --git` 側との明示的な UTF-8 一致確認を必須にする。
/// 片側だけ非 UTF-8 (`Opaque`) の組み合わせは不一致として fail-closed に倒す。
fn delete_path_agrees(old: &TrackedPath, b_path: Option<&TrackedPath>, ambiguous: bool) -> bool {
    if ambiguous {
        return match (old, b_path) {
            (TrackedPath::Named(o), Some(TrackedPath::Named(b))) => o == b || strip_old_prefix(o) == b,
            _ => false,
        };
    }
    match (old, b_path) {
        (TrackedPath::Named(o), Some(TrackedPath::Named(b))) => o == b || strip_old_prefix(o) == b,
        (TrackedPath::Named(_), None) => true,
        (TrackedPath::Opaque, Some(TrackedPath::Opaque)) => true,
        (TrackedPath::Opaque, _) | (TrackedPath::Named(_), Some(TrackedPath::Opaque)) => false,
    }
}

fn resolve_patch_path(b_path: Option<&TrackedPath>, rename_to: Option<&TrackedPath>) -> Option<String> {
    if matches!(b_path, Some(TrackedPath::Opaque)) || matches!(rename_to, Some(TrackedPath::Opaque)) {
        return None;
    }
    agree_opt(&[rename_to.and_then(TrackedPath::name), b_path.and_then(TrackedPath::name)])
}

/// unified diff から追加行とバイナリ差分を取り出す。
///
/// - hunk の残り行数を数え、hunk の中の `+` 始まりの行は内容に関わらず追加行として読む。
/// - `+++ ` を file header として受け付けるのは diff 先頭 (`Start` / `UnifiedHeader`) または
///   `diff --git` のヘッダ部 (`DiffHeader`) のみとし、hunk 後や body 中の `+++ ` で path を切り替えない (SS-5)。
/// - `Binary files ... differ` (追加・変更) と `GIT binary patch` は専用の `BinaryFinding` として報告する (SS-4)。
fn parse_diff(diff: &str) -> Result<ParsedDiff<'_>, DiffParseError> {
    let mut out = Vec::new();
    let mut binaries = Vec::new();
    let mut sec = Section::Start;
    let mut path: Option<TrackedPath> = None;
    let mut lineno: u64 = 0;
    let (mut rem_old, mut rem_new) = (0u64, 0u64);

    let bad_hunk = |detail: String| DiffParseError { token: "bad_hunk_header", detail };
    let bad_diff = |detail: &str| DiffParseError { token: "bad_diff", detail: detail.to_string() };

    let flush_pending = |sec: &mut Section, binaries: &mut Vec<BinaryFinding>| {
        if let Section::BinaryPatch { path, pending_del_check, .. } = sec {
            if *pending_del_check {
                binaries.push(BinaryFinding { file: path.take(), rule: GIT_BINARY_PATCH_RULE });
                *pending_del_check = false;
            }
        }
    };

    let enter_binary_differ = |target: BinaryDiffer,
                               sec: &mut Section,
                               path: &mut Option<TrackedPath>,
                               rem_old: &mut u64,
                               rem_new: &mut u64,
                               binaries: &mut Vec<BinaryFinding>| {
        let finding_file = match target {
            BinaryDiffer::Delete { ambiguous: false, .. } => None,
            BinaryDiffer::Delete { ambiguous: true, .. } | BinaryDiffer::Opaque => Some(None),
            BinaryDiffer::AddRaw(p) => {
                Some(p.as_deref().map(strip_new_prefix).filter(|s| !s.is_empty()).map(str::to_string))
            }
            BinaryDiffer::Change(p) => Some(p),
        };
        if let Some(file) = finding_file {
            binaries.push(BinaryFinding { file, rule: BINARY_FILE_RULE });
        }
        *sec = Section::AfterBinary;
        *path = None;
        *rem_old = 0;
        *rem_new = 0;
    };

    let enter_binary_patch = |file: Option<String>,
                              pending_del_check: bool,
                              sec: &mut Section,
                              path: &mut Option<TrackedPath>,
                              rem_old: &mut u64,
                              rem_new: &mut u64,
                              binaries: &mut Vec<BinaryFinding>| {
        if !pending_del_check {
            binaries.push(BinaryFinding { file: file.clone(), rule: GIT_BINARY_PATCH_RULE });
        }
        *sec = Section::BinaryPatch { path: file, pending_del_check, blocks: 0, needs_data: false };
        *path = None;
        *rem_old = 0;
        *rem_new = 0;
    };

    for raw in diff_lines(diff) {
        let in_hunk = rem_old > 0 || rem_new > 0;
        if in_hunk && raw.starts_with('+') {
            rem_new = rem_new.saturating_sub(1);
            if let Some(p) = &path {
                out.push((p.name().map(str::to_string), lineno, &raw[1..]));
            }
            lineno = lineno.saturating_add(1);
            continue;
        }
        if in_hunk && raw.starts_with('-') {
            rem_old = rem_old.saturating_sub(1);
            continue;
        }
        if in_hunk && raw.starts_with(' ') {
            rem_old = rem_old.saturating_sub(1);
            rem_new = rem_new.saturating_sub(1);
            lineno = lineno.saturating_add(1);
            continue;
        }

        if let Some(rest) = raw.strip_prefix("diff --git ") {
            if let Section::BinaryPatch { needs_data: true, .. } = sec {
                return Err(bad_diff("truncated binary patch"));
            }
            flush_pending(&mut sec, &mut binaries);
            sec = Section::DiffHeader {
                b_path: parse_diff_git_b_path(rest),
                rename_to: None,
                deleted: false,
                new_file: false,
                saw_index: false,
                null_new_index: false,
                saw_minus: false,
            };
            path = None;
            rem_old = 0;
            rem_new = 0;
            continue;
        }

        match &mut sec {
            Section::BinaryPatch { path: patch_path, pending_del_check, blocks, needs_data } => {
                if raw.is_empty() {
                    if *needs_data {
                        return Err(bad_diff("binary patch header without payload"));
                    }
                    continue;
                }
                if let Some(is_literal_zero) = is_binary_patch_header(raw) {
                    if *needs_data {
                        return Err(bad_diff("binary patch header without payload"));
                    }
                    if *blocks >= 2 {
                        return Err(bad_diff("unexpected binary patch block"));
                    }
                    *blocks += 1;
                    *needs_data = true;
                    if *pending_del_check {
                        if !is_literal_zero {
                            binaries.push(BinaryFinding { file: patch_path.take(), rule: GIT_BINARY_PATCH_RULE });
                        }
                        *pending_del_check = false;
                    }
                } else if is_binary_patch_data(raw) {
                    *needs_data = false;
                    if *pending_del_check {
                        binaries.push(BinaryFinding { file: patch_path.take(), rule: GIT_BINARY_PATCH_RULE });
                        *pending_del_check = false;
                    }
                } else if !*needs_data && raw.starts_with("Submodule ") {
                    if *pending_del_check {
                        binaries.push(BinaryFinding { file: patch_path.take(), rule: GIT_BINARY_PATCH_RULE });
                        *pending_del_check = false;
                    }
                    sec = Section::SubmoduleSummary;
                } else {
                    return Err(bad_diff("unexpected line in binary patch"));
                }
            }
            Section::AfterBinary => {
                if raw.is_empty() {
                } else if raw.starts_with("Submodule ") {
                    // diff.submodule=log は binary 通知の後ろに submodule 要約を置く
                    sec = Section::SubmoduleSummary;
                } else {
                    return Err(bad_diff("unexpected content after binary diff"));
                }
            }
            Section::SubmoduleSummary => {
                if raw.is_empty() || raw.starts_with("Submodule ") {
                } else if raw.starts_with("  ") {
                    // `  > ...` / `  < ...` のような log の続き
                } else {
                    return Err(bad_diff("unexpected content after submodule summary"));
                }
            }
            Section::Start => {
                if raw.starts_with("--- ") {
                    sec = Section::UnifiedHeader;
                } else if let Some(rest) = raw.strip_prefix("+++ ") {
                    path = parse_plus_header_target(rest);
                    sec = Section::Body;
                } else if let Some(target) = parse_binary_differ(raw) {
                    enter_binary_differ(target, &mut sec, &mut path, &mut rem_old, &mut rem_new, &mut binaries);
                } else if raw == "GIT binary patch" {
                    enter_binary_patch(None, false, &mut sec, &mut path, &mut rem_old, &mut rem_new, &mut binaries);
                } else if raw.starts_with("@@") {
                    if let Err(e) = hunk_header(raw) {
                        return Err(bad_hunk(e));
                    }
                    return Err(bad_diff("hunk header before file header"));
                }
            }
            Section::UnifiedHeader => {
                if let Some(rest) = raw.strip_prefix("+++ ") {
                    path = parse_plus_header_target(rest);
                    sec = Section::Body;
                } else if let Some(target) = parse_binary_differ(raw) {
                    enter_binary_differ(target, &mut sec, &mut path, &mut rem_old, &mut rem_new, &mut binaries);
                } else if raw == "GIT binary patch" {
                    enter_binary_patch(None, false, &mut sec, &mut path, &mut rem_old, &mut rem_new, &mut binaries);
                } else if raw.starts_with("@@") {
                    if let Err(e) = hunk_header(raw) {
                        return Err(bad_hunk(e));
                    }
                    return Err(bad_diff("hunk header before +++ header"));
                } else if raw.starts_with('+') {
                    return Err(bad_diff("unexpected + line before +++ header"));
                }
            }
            Section::DiffHeader { b_path, rename_to, deleted, new_file, saw_index, null_new_index, saw_minus } => {
                if raw.starts_with("deleted file mode ") {
                    if *new_file || rename_to.is_some() {
                        return Err(bad_diff("conflicting diff header"));
                    }
                    *deleted = true;
                } else if raw.starts_with("new file mode ") {
                    if *deleted || rename_to.is_some() {
                        return Err(bad_diff("conflicting diff header"));
                    }
                    *new_file = true;
                } else if let Some(r) = raw.strip_prefix("rename to ").or_else(|| raw.strip_prefix("copy to ")) {
                    let target = match unquote_git_path_exact(r) {
                        Some(t) => TrackedPath::Named(t),
                        None => TrackedPath::Opaque,
                    };
                    if *deleted || *new_file || rename_to.as_ref().is_some_and(|prev| prev != &target) {
                        return Err(bad_diff("conflicting diff header"));
                    }
                    *rename_to = Some(target);
                } else if let Some(idx) = raw.strip_prefix("index ") {
                    let null_new = is_null_new_index(idx);
                    // 重複した index 行で削除の証跡が矛盾したら、後勝ちで解釈せず止める
                    if *saw_index && null_new != *null_new_index {
                        return Err(bad_diff("conflicting index lines"));
                    }
                    *saw_index = true;
                    *null_new_index = null_new;
                } else if raw.starts_with("--- ") {
                    *saw_minus = true;
                } else if let Some(rest) = raw.strip_prefix("+++ ") {
                    let target = parse_plus_header_target(rest);
                    if target.is_none() && (*new_file || !(*saw_minus || *deleted)) {
                        return Err(bad_diff("unexpected /dev/null header without --- or deleted mode"));
                    }
                    path = target;
                    sec = Section::Body;
                } else if let Some(target) = parse_binary_differ(raw) {
                    let b = b_path.take();
                    let r = rename_to.take();
                    let allow_delete = *deleted
                        && !*new_file
                        && r.is_none()
                        && (!*saw_index || *null_new_index)
                        && match &target {
                            BinaryDiffer::Delete { old, ambiguous } => {
                                delete_path_agrees(old, b.as_ref(), *ambiguous)
                            }
                            _ => false,
                        };
                    match target {
                        BinaryDiffer::Delete { .. } if allow_delete => {}
                        _ => {
                            let file = resolve_binary_path(b.as_ref(), r.as_ref(), &target);
                            binaries.push(BinaryFinding { file, rule: BINARY_FILE_RULE });
                        }
                    }
                    sec = Section::AfterBinary;
                    path = None;
                    rem_old = 0;
                    rem_new = 0;
                } else if raw == "GIT binary patch" {
                    let b = b_path.take();
                    let r = rename_to.take();
                    let p = resolve_patch_path(b.as_ref(), r.as_ref());
                    let del_check = *deleted && *null_new_index && !*new_file && r.is_none();
                    enter_binary_patch(p, del_check, &mut sec, &mut path, &mut rem_old, &mut rem_new, &mut binaries);
                } else if raw.starts_with("@@") {
                    if let Err(e) = hunk_header(raw) {
                        return Err(bad_hunk(e));
                    }
                    return Err(bad_diff("hunk header before +++ header"));
                } else if raw.starts_with('+') {
                    return Err(bad_diff("unexpected + line before +++ header"));
                }
            }
            Section::Body => {
                if raw.starts_with("@@") {
                    (lineno, rem_old, rem_new) = hunk_header(raw).map_err(bad_hunk)?;
                } else if let Some(target) = parse_binary_differ(raw) {
                    enter_binary_differ(target, &mut sec, &mut path, &mut rem_old, &mut rem_new, &mut binaries);
                } else if raw == "GIT binary patch" {
                    enter_binary_patch(None, false, &mut sec, &mut path, &mut rem_old, &mut rem_new, &mut binaries);
                } else if raw.starts_with("+++ ") {
                    // Body 内では `+++ ` を file header にしない (SS-5)。
                    // path が有効なら追加行として走査し、path が None なら黙って捨てず fail-close にする
                    let Some(p) = &path else {
                        return Err(bad_diff("unexpected +++ header outside file header"));
                    };
                    out.push((p.name().map(str::to_string), lineno, &raw[1..]));
                    lineno = lineno.saturating_add(1);
                } else if raw.starts_with('+') {
                    if let Some(p) = &path {
                        out.push((p.name().map(str::to_string), lineno, &raw[1..]));
                    }
                    lineno = lineno.saturating_add(1);
                }
            }
        }
    }
    if let Section::BinaryPatch { needs_data: true, .. } = sec {
        return Err(bad_diff("truncated binary patch"));
    }
    flush_pending(&mut sec, &mut binaries);
    Ok(ParsedDiff { added: out, binaries })
}

fn is_valid_repo_segment(seg: &str) -> bool {
    !seg.is_empty()
        && seg != "."
        && seg != ".."
        && seg.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn validate_repo_arg(repo: &str) -> Result<(), String> {
    let Some((owner, name)) = repo.split_once('/') else {
        return Err("--repo must be in owner/name format".into());
    };
    if name.contains('/') || !is_valid_repo_segment(owner) || !is_valid_repo_segment(name) {
        return Err("--repo must be in owner/name format".into());
    }
    Ok(())
}

fn validate_policy_repo_key(raw_key: &str) -> Result<(), String> {
    // `_` 始まりはコメントキー混入と空 repos ガード回避を防ぐため拒否する (GitHub owner も `_` 始まり不可)。
    // 単一トークン疑似エントリ ("slack") は許容しつつ、`/` を含む場合は CLI と同じ owner/name 形式を課す。
    if raw_key.is_empty() || raw_key.starts_with('_') {
        return Err(format!("invalid repo key in policy: {raw_key}"));
    }
    let valid = if raw_key.contains('/') {
        validate_repo_arg(raw_key).is_ok()
    } else {
        is_valid_repo_segment(raw_key)
    };
    if !valid {
        return Err(format!("invalid repo key in policy: {raw_key}"));
    }
    Ok(())
}

fn parse_args(args: &[String]) -> Result<(String, String), String> {
    let (mut policy, mut repo) = (None, None);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let (name, inline) = match a.split_once('=') {
            Some((n, v)) if n.starts_with("--") => (n, Some(v.to_string())),
            _ => (a.as_str(), None),
        };
        let slot = match name {
            "--policy" => &mut policy,
            "--repo" => &mut repo,
            _ => return Err(format!("unrecognized argument: {a}")),
        };
        *slot = Some(match inline {
            Some(v) => v,
            None => it.next().cloned().ok_or_else(|| format!("{name} requires a value"))?,
        });
    }
    let policy = policy.ok_or("--policy is required")?;
    let repo = repo.ok_or("--repo is required")?;
    validate_repo_arg(&repo)?;
    Ok((policy, repo))
}

/// `serde_json::Value` は同一オブジェクト内の重複キーを後勝ち上書きするため、
/// 全階層で重複キーを拒否する `Deserialize` ラッパー経由で読み込む。
struct NoDupValue(Value);

impl<'de> serde::Deserialize<'de> for NoDupValue {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct NoDupVisitor;

        impl<'de> serde::de::Visitor<'de> for NoDupVisitor {
            type Value = NoDupValue;

            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("any valid JSON value without duplicate object keys")
            }

            fn visit_bool<E: serde::de::Error>(self, v: bool) -> Result<Self::Value, E> {
                Ok(NoDupValue(Value::Bool(v)))
            }

            fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Self::Value, E> {
                Ok(NoDupValue(Value::Number(v.into())))
            }

            fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Self::Value, E> {
                Ok(NoDupValue(Value::Number(v.into())))
            }

            fn visit_f64<E: serde::de::Error>(self, v: f64) -> Result<Self::Value, E> {
                serde_json::Number::from_f64(v)
                    .map(|n| NoDupValue(Value::Number(n)))
                    .ok_or_else(|| E::custom("non-finite JSON number"))
            }

            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(NoDupValue(Value::String(v.to_owned())))
            }

            fn visit_string<E: serde::de::Error>(self, v: String) -> Result<Self::Value, E> {
                Ok(NoDupValue(Value::String(v)))
            }

            fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(NoDupValue(Value::Null))
            }

            fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(NoDupValue(Value::Null))
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut vec = Vec::new();
                while let Some(elem) = seq.next_element::<NoDupValue>()? {
                    vec.push(elem.0);
                }
                Ok(NoDupValue(Value::Array(vec)))
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut obj = Map::new();
                while let Some(key) = map.next_key::<String>()? {
                    if obj.contains_key(&key) {
                        return Err(serde::de::Error::custom(format!("duplicate JSON key: {key}")));
                    }
                    let val = map.next_value::<NoDupValue>()?;
                    obj.insert(key, val.0);
                }
                Ok(NoDupValue(Value::Object(obj)))
            }
        }

        deserializer.deserialize_any(NoDupVisitor)
    }
}

fn parse_json_no_dup_keys(bytes: &[u8]) -> Result<Value, String> {
    let mut de = serde_json::Deserializer::from_slice(bytes);
    let v = <NoDupValue as serde::Deserialize>::deserialize(&mut de).map_err(|e| e.to_string())?;
    de.end().map_err(|e| e.to_string())?;
    Ok(v.0)
}

fn load_policy(path: &str) -> Result<Value, String> {
    let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
    let v = parse_json_no_dup_keys(&bytes)?;
    if !v.is_object() {
        return Err("policy must be an object".into());
    }
    Ok(v)
}

fn emit(v: &Value) {
    let mut out = std::io::stdout().lock();
    let _ = serde_json::to_writer(&mut out, v);
    let _ = out.flush();
}

// 走査に失敗したときは、失敗の種類を `secret-scan: error=<token>` の 1 行で stderr に出して exit 2 にする。
// 呼び出し側が構造化ログの reason に使う。token は固定の短い語で、入力の断片や path を含めない (detail は人が読む用で、別の行に出す)。
// stdout には何も出さない。偽の「検出なし」を呼び出し側が読む経路を作らないため
// token: bad_arguments / bad_policy / stdin_read_failed / invalid_utf8 / bad_hunk_header / bad_diff / internal_error (main.rs の panic)
pub fn fail(token: &str, detail: &str) -> i32 {
    eprintln!("secret-scan: error={token}");
    eprintln!("{detail}");
    2
}

pub fn run(args: Vec<String>) -> i32 {
    let (policy_path, repo) = match parse_args(&args) {
        Ok(x) => x,
        Err(e) => return fail("bad_arguments", &format!("secret-scan: {e}")),
    };
    let policy_val = match load_policy(&policy_path) {
        Ok(p) => p,
        Err(e) => return fail("bad_policy", &format!("policy load failed: {e}")),
    };
    let policy = match parse_policy(&policy_val) {
        Ok(p) => p,
        Err(e) => return fail("bad_policy", &format!("policy load failed: {e}")),
    };
    let Some(Some(conf)) = policy.repos.get(&repo.to_ascii_lowercase()) else {
        // 対象外 repo (または null エントリ)。呼び出し側で allow になる
        emit(&json!({"findings": [], "scanned": false}));
        return 0;
    };
    // custom-terms は public profile のときだけ有効。terms_only は組み込みルールを止めて
    // custom-terms だけにする (public でなければ結果的に 1 本も走らない)。
    let custom = if conf.profile.as_deref() == Some("public") {
        secret_rules::custom_terms(&policy.custom_terms)
    } else {
        Vec::new()
    };
    let rules = if conf.terms_only {
        custom
    } else {
        let mut rules = secret_rules::build(&policy.entropy);
        rules.extend(custom);
        rules
    };

    let mut input = Vec::new();
    if let Err(e) = std::io::stdin().read_to_end(&mut input) {
        // 読めた分だけ走査して scanned:true を返すと、途中までの走査が完全な走査に見える
        return fail("stdin_read_failed", &format!("failed to read stdin: {e}"));
    }
    // 不正な byte を U+FFFD に置き換えて走査すると、値の長さと文字の散らばりが変わり、エントロピーなどの閾値を割って
    // 検出が外れる (fail-open)。置き換えず、走査できなかったものとして呼び出し側に deny させる
    let diff = match std::str::from_utf8(&input) {
        Ok(d) => d,
        Err(e) => return fail("invalid_utf8", &format!("stdin is not valid UTF-8 (byte {})", e.valid_up_to())),
    };
    let parsed = match parse_diff(diff) {
        Ok(p) => p,
        Err(e) => return fail(e.token, &e.detail),
    };

    let mut findings = Vec::new();
    for (path, lineno, content) in parsed.added {
        let path_name = path.as_deref();
        let has_pragma = content.contains(PRAGMA);
        // (rule, 値, 一致の範囲, generic 値範囲)。範囲を取るのは、別 class の検出が credential の一致に重なるときに値を伏せるため
        let mut hits: Vec<Hit<'_>> = Vec::new();
        for r in &rules {
            if is_pragma_suppressed(has_pragma, r.class) {
                continue;
            }
            for caps in r.re.captures_iter(content) {
                let (value, span, value_span, failed) = match &caps {
                    Ok(c) => match (r.check)(c, content) {
                        Some(v) => {
                            let span = c.get(0).map(|m| (m.start(), m.end()));
                            let value_span = if MASKED_CLASSES.contains(&r.class) {
                                secret_rules::masked_value_match(r.class, r.id, c).map(|m| (m.start(), m.end()))
                            } else {
                                None
                            };
                            (v, span, value_span, false)
                        }
                        None => continue,
                    },
                    Err(_) => ("…".to_string(), None, None, true),
                };
                hits.push(Hit { rule: r, value, span, value_span });
                if failed {
                    break;
                }
            }
        }
        // 例: DB の接続文字列の password をメールの形として拾った検出は、password の一部も報告に出さない。
        // 秘密の範囲は credential の一致全体にする。値だけの位置を一致の中から探すと、
        // 同じ文字列が user 名などに先に現れたとき別の場所を指すため。
        // deduplicate_generic_hits で generic を落とす前に元の hits から収集し、並存する別 class の値露出を防ぐ。
        let secret_spans: Vec<(usize, usize)> = hits
            .iter()
            .filter(|h| MASKED_CLASSES.contains(&h.rule.class))
            .filter_map(|h| h.span)
            .collect();
        let masked_spans: Vec<(&str, &str, (usize, usize))> = hits
            .iter()
            .filter(|h| MASKED_CLASSES.contains(&h.rule.class))
            .filter_map(|h| h.span.map(|sp| (h.rule.class, h.rule.id, sp)))
            .collect();
        deduplicate_generic_hits(&mut hits);
        for h in hits {
            // 名前を復元できなかった (lossy な) file は、どの除外にも当てはめない
            if path_name.is_some_and(|p| is_exempt(&conf.exempts, p, h.rule.class, h.rule.id)) {
                continue;
            }
            // credential 系の検出は mask が先頭 6 文字に絞るので、重なりでは数えない。別 class の検出だけが対象
            let overlaps = !MASKED_CLASSES.contains(&h.rule.class)
                && h.span.is_some_and(|s| secret_spans.iter().any(|&sp| spans_overlap(s, sp)));
            // url-userinfo が別ルールの MASKED hit (db-credential/url や cloud-credential/azure-adv2 等) と
            // 重なる場合、記号以降など別位置から先頭 6 文字を出して計 12 文字前後を露出するため値は "…" に伏せる。
            // 自分自身の span との重なりで誤作動しないよう、他ルールだけを比較する。
            let url_userinfo_overlaps = h.rule.class == "credential"
                && h.rule.id == "url-userinfo"
                && h.span.is_some_and(|s| {
                    masked_spans
                        .iter()
                        .any(|&(cls, id, sp)| (cls, id) != (h.rule.class, h.rule.id) && spans_overlap(s, sp))
                });
            findings.push(json!({
                "file": path_name.unwrap_or("<unknown>"),
                "line": lineno,
                "class": h.rule.class,
                "rule": h.rule.id,
                "value": if overlaps || url_userinfo_overlaps { "…".to_string() } else { mask(h.rule.class, &h.value) },
            }));
        }
    }
    for bin in parsed.binaries {
        let exempt = bin.file.as_deref().is_some_and(|p| is_exempt(&conf.exempts, p, BINARY_CLASS, bin.rule));
        if exempt {
            continue;
        }
        let value = bin.value();
        findings.push(json!({
            "file": bin.file.unwrap_or_else(|| "<unknown>".to_string()),
            "line": 0,
            "class": BINARY_CLASS,
            "rule": bin.rule,
            "value": value,
        }));
    }
    emit(&json!({"findings": findings, "scanned": true}));
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn added_lines(d: &str) -> Result<Vec<(Option<String>, u64, &str)>, DiffParseError> {
        parse_diff(d).map(|p| p.added)
    }

    fn lines(d: &str) -> Vec<(String, u64, &str)> {
        added_lines(d)
            .expect("読める diff")
            .into_iter()
            .map(|(p, l, c)| (p.unwrap_or_else(|| "<unknown>".to_string()), l, c))
            .collect()
    }

    #[test]
    fn diff_lines_は_改行だけで分ける() {
        assert_eq!(diff_lines("a\nb\r\nc"), ["a", "b", "c"]);
        assert_eq!(diff_lines("a\n"), ["a"]);
        assert_eq!(diff_lines("a\n\n"), ["a", ""]);
        assert_eq!(diff_lines(""), Vec::<&str>::new());
        // splitlines なら区切りになる文字は行の内容の一部として残る
        let odd = "a\x0bb\x0cc\x1cd\x1de\x1ef\u{85}g\u{2028}h\u{2029}i\x1fj";
        assert_eq!(diff_lines(odd), [odd]);
        // 単独の `\r` も区切りではない。CRLF の `\r` だけを落とす
        assert_eq!(diff_lines("a\rb\r\n"), ["a\rb"]);
    }

    #[test]
    fn path_の空白は残し_tab_の区切りだけ取る() {
        let d = "+++ b/docs/a b \t\n@@ -0,0 +1 @@\n+x\n";
        assert_eq!(lines(d), vec![("docs/a b ".to_string(), 1, "x")]);
        let d = "+++ b/docs/a\n@@ -0,0 +1 @@\n+x\n";
        assert_eq!(lines(d), vec![("docs/a".to_string(), 1, "x")]);
    }

    #[test]
    fn fnmatch_は_posix_の_glob() {
        assert!(fnmatch("handovers/**", "handovers/x/n.md"));
        assert!(fnmatch("*.md", "a/b/c.md"));
        assert!(fnmatch("net-*", "net-ipv4"));
        assert!(!fnmatch("net-*", "email"));
        assert!(fnmatch("[!b]at", "cat"));
        assert!(!fnmatch("[!b]at", "bat"));
        assert!(fnmatch("[a-c]x", "bx"));
        assert!(fnmatch("?.rs", "a.rs"));
        assert!(!fnmatch("?.rs", "ab.rs"));
        assert!(fnmatch("a[", "a["));
        assert!(fnmatch("[]]", "]"));
        assert!(fnmatch("a*b*c", "aXbYbZc"));
        assert!(!fnmatch("a*b", "ab/c"));
    }

    #[test]
    fn is_exempt_は_class_と_rule_の二通りを受ける() {
        let ex = vec![Exempt {
            paths: vec!["docs/*".into()],
            classes: vec!["net-*".into(), "credential/generic".into()],
        }];
        assert!(is_exempt(&ex, "docs/a/b.md", "net-ipv4", "ipv4"));
        assert!(is_exempt(&ex, "docs/a.md", "credential", "generic"));
        assert!(!is_exempt(&ex, "docs/a.md", "credential", "slack"));
        assert!(!is_exempt(&ex, "src/a.md", "net-ipv4", "ipv4"));
    }

    #[test]
    fn mask_は_credential_系だけ値を削る() {
        assert_eq!(mask("credential", "abcdefgh"), "abcdef…");
        assert_eq!(mask("credential", "abcdef"), "…");
        assert_eq!(mask("db-credential", "あいうえおかき"), "あいうえおか…");
        assert_eq!(mask("net-ipv4", "abcdefgh"), "abcdefgh");
    }

    #[test]
    fn shannon_entropy_は_既知の値() {
        assert_eq!(shannon_entropy(""), 0.0);
        assert_eq!(shannon_entropy("aaaa"), 0.0);
        assert_eq!(shannon_entropy("aabb"), 1.0);
    }

    #[test]
    fn added_lines_は_path_と行番号を追う() {
        let diff = "diff --git a/f b/f\n--- a/f\n+++ b/dir/f.txt\n@@ -1,0 +5,2 @@\n+one\n+two\n@@ -9 +20 @@\n-nine\n+three\ndiff --git a/g b/g\n--- a/g\n+++ /dev/null\n@@ -1 +1 @@\n-a\n+gone\n";
        let got = lines(diff);
        assert_eq!(
            got,
            vec![
                ("dir/f.txt".to_string(), 5, "one"),
                ("dir/f.txt".to_string(), 6, "two"),
                ("dir/f.txt".to_string(), 20, "three"),
            ]
        );
    }

    #[test]
    fn added_lines_は_hunk_が無ければ行番号_0_から数える() {
        let got = lines("+++ b/f\n+x\n+y\n");
        assert_eq!(got, vec![("f".to_string(), 0, "x"), ("f".to_string(), 1, "y")]);
    }

    #[test]
    fn added_lines_は_hunk_外の_plus_ヘッダで_path_を切り替えない() {
        // SS-5: body 内で `+++ ` が来ても file header として path を切り替えず、同じ path の追加行として扱う
        let got = lines("+++ b/f\n+a\n+++ b\n+c\n");
        assert_eq!(
            got,
            vec![("f".to_string(), 0, "a"), ("f".to_string(), 1, "++ b"), ("f".to_string(), 2, "c")]
        );
        // `+++` だけの行と、`+++` の直後が空白でない行 (`+++x`) も追加行
        let got = lines("+++ b/f\n+++\n+a\n+++x\n");
        assert_eq!(
            got,
            vec![("f".to_string(), 0, "++"), ("f".to_string(), 1, "a"), ("f".to_string(), 2, "++x")]
        );
    }

    #[test]
    fn added_lines_は_読めない_hunk_header_を_err_にする() {
        // 壊れた形、全角の数字、u64 を超える count。続く `+++ ` 始まりの追加行を file header と読ませない
        for h in [
            "@@ -1,5 +1x @@",
            "@@ -1,5 +1,x @@",
            "@@ -1,5 +1 @",
            "@@ -1,5 @@",
            "@@ -\u{ff10},\u{ff10} +\u{ff11},\u{ff12} @@",
            "@@ -0,0 +1,999999999999999999999999999999 @@",
            "@@ -0,0 +99999999999999999999 @@",
            "@@@ -1,2 -1,2 +1,3 @@@",
            "@@",
        ] {
            let d = format!("+++ b/f\n{h}\n+x\n+++ k\n");
            assert!(added_lines(&d).is_err(), "{h}");
        }
        // git が出す形は読める (関数名の後置、count の省略)
        let got = lines("+++ b/f\n@@ -3 +4 @@ fn main() {\n+x\n");
        assert_eq!(got, vec![("f".to_string(), 4, "x")]);
    }

    #[test]
    fn added_lines_は_dev_null_を_quote_や_tab_を戻す前の文字列で決める() {
        // 従来の実装と同じ。git はどちらの形も出さないが、別名の file として走査する
        let got = lines("+++ \"/dev/null\"\n@@ -0,0 +1 @@\n+x\n");
        assert_eq!(got, vec![("/dev/null".to_string(), 1, "x")]);
        let got = lines("+++ /dev/null\tx\n@@ -0,0 +1 @@\n+x\n");
        assert_eq!(got, vec![("/dev/null".to_string(), 1, "x")]);
        assert!(lines("+++ /dev/null \n@@ -0,0 +1 @@\n+x\n").is_empty());
    }

    #[test]
    fn added_lines_は_mnemonic_prefix_の_i_も剥がす() {
        let got = lines("+++ i/docs/sample.md\n@@ -0,0 +1 @@\n+x\n");
        assert_eq!(got, vec![("docs/sample.md".to_string(), 1, "x")]);
    }

    #[test]
    fn added_lines_は_path_が_none_のときの_hunk_外_plus_ヘッダを_err_にする() {
        // SS-5: `+++ /dev/null` で path が None の状態から `diff --git` 無しで `+++ b/f` へ切り替えない
        assert!(added_lines("+++ /dev/null\n+x\n+++ b/f\n+y\n").is_err());
        assert!(added_lines("+++ /dev/null\n@@ -0,0 +1 @@\n+x\n+++ b/f\n+y\n").is_err());
        // `diff --git` で新しい file section を始めれば `y` を走査できる
        let got = lines("diff --git a/g b/g\n--- a/g\n+++ /dev/null\n@@ -1 +0,0 @@\n-x\ndiff --git a/f b/f\n--- /dev/null\n+++ b/f\n@@ -0,0 +1 @@\n+y\n");
        assert_eq!(got, vec![("f".to_string(), 1, "y")]);
    }

    fn decode_hex_token(tok: &str) -> String {
        let hex = tok.strip_prefix('=').expect("hex token must start with =");
        assert!(hex.len() % 2 == 0, "odd hex len: {tok}");
        let bytes: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        String::from_utf8(bytes).expect("utf8 vector")
    }

    #[test]
    fn lean_vectors() {
        let content = include_str!("../lean/vectors.txt");
        let mut count = 0usize;
        for (idx, line) in content.lines().enumerate() {
            if line.is_empty() {
                continue;
            }
            count += 1;
            let cols: Vec<&str> = line.split('\t').collect();
            assert_eq!(cols[0], "v", "line {}", idx + 1);
            let raw = decode_hex_token(cols[1]);
            let got = parse_diff(&raw);
            if cols[2] == "ERR" {
                assert!(got.is_err(), "line {} expected ERR, got Ok", idx + 1);
                continue;
            }
            assert_eq!(cols[2], "OK", "line {}", idx + 1);
            let parsed = got.unwrap_or_else(|e| panic!("line {} expected OK, got Err({:?})", idx + 1, e));
            let n_added: usize = cols[3].parse().unwrap();
            let mut pos = 4;
            let mut want_added = Vec::with_capacity(n_added);
            for _ in 0..n_added {
                let f = decode_hex_token(cols[pos]);
                let l: u64 = cols[pos + 1].parse().unwrap();
                let c = decode_hex_token(cols[pos + 2]);
                want_added.push((f, l, c));
                pos += 3;
            }
            let n_bin: usize = cols[pos].parse().unwrap();
            pos += 1;
            let mut want_bins = Vec::with_capacity(n_bin);
            for _ in 0..n_bin {
                let f = if cols[pos] == "-" { None } else { Some(decode_hex_token(cols[pos])) };
                let r = match cols[pos + 1] {
                    "binary-file" => BINARY_FILE_RULE,
                    "git-binary-patch" => GIT_BINARY_PATCH_RULE,
                    other => panic!("unknown binary rule: {other}"),
                };
                want_bins.push(BinaryFinding { file: f, rule: r });
                pos += 2;
            }
            assert_eq!(pos, cols.len(), "line {} trailing cols", idx + 1);
            let got_added: Vec<(String, u64, String)> = parsed
                .added
                .into_iter()
                .map(|(f, l, c)| (f.unwrap_or_else(|| "<unknown>".to_string()), l, c.to_string()))
                .collect();
            assert_eq!(got_added, want_added, "line {} added mismatch", idx + 1);
            assert_eq!(parsed.binaries, want_bins, "line {} binary mismatch", idx + 1);
        }
        assert!(count > 0);
    }

    #[test]
    fn parse_args_は_等号形も受ける() {
        let a = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(parse_args(&a(&["--policy", "p", "--repo=o/r"])), Ok(("p".into(), "o/r".into())));
        assert_eq!(parse_args(&a(&["--policy", "p", "--repo", "Owner/Repo"])), Ok(("p".into(), "Owner/Repo".into())));
        assert_eq!(parse_args(&a(&["--policy", "p", "--repo", "Example123/repo_name.js"])), Ok(("p".into(), "Example123/repo_name.js".into())));
        assert_eq!(parse_args(&a(&["--policy", "p", "--repo", "example.org/.github"])), Ok(("p".into(), "example.org/.github".into())));
        assert_eq!(parse_args(&a(&["--policy", "p", "--repo", "example/_site"])), Ok(("p".into(), "example/_site".into())));
        assert!(parse_args(&a(&["--policy", "p"])).is_err());
        assert!(parse_args(&a(&["--policy"])).is_err());
        assert!(parse_args(&a(&["--x", "1"])).is_err());
        for bad_repo in [
            "",
            "slack",
            "/r",
            "o/",
            "a/b/c",
            "o/r x",
            "o/r\t",
            "o/r\n",
            "o/r\0",
            "git@github.com:o/r",
            "o/r:x",
            "o/.",
            "o/..",
            "./r",
            "../r",
            "o/r\u{200b}",
            "o/r\u{feff}",
            "Ｎekottyo/r",
        ] {
            assert!(parse_args(&a(&["--policy", "p", "--repo", bad_repo])).is_err(), "{bad_repo:?}");
        }
    }

    #[test]
    fn entropy_は_範囲とキーを検証する() {
        assert!(Entropy::from_policy(Some(&json!({"generic": 8.0, "_comment": "ok"}))).is_ok());
        for bad in [
            json!({"generic": 0.0}),
            json!({"generic": -0.0}),
            json!({"generic": -1.0}),
            json!({"generic": 8.0001}),
            json!({"generic": 30.0}),
            json!({"generic": "3.0"}),
            json!({"unknown": 3.0}),
        ] {
            assert!(Entropy::from_policy(Some(&bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn parse_policy_は_構造とキーと重複を検証する() {
        assert!(parse_policy(&json!({"repos": {"Example/Repo": {}}})).is_ok());
        assert!(parse_policy(&json!({
            "version": 1,
            "_comment": "note",
            "custom_terms": ["acme"],
            "classes": {},
            "scanner": {"sha256": {}},
            "repos": {
                "example/repo": {"profile": "public", "common_dirs": ["/a"], "terms_only": false, "exempt": [{"paths": ["docs/**"], "classes": ["net-*"], "why": "doc"}]},
                "slack": {"profile": "private", "exempt": []}
            },
            "entropy": {"generic": 3.0, "db": 2.0, "_comment": "x"}
        }))
        .is_ok());
        for bad in [
            json!({}),
            json!({"repo": {"example/repo": {}}}),
            json!({"repos": {}}),
            json!({"repos": {"Example/Repo": {}, "example/repo": {}}}),
            json!({"repos": {"Example/Repo": {}, "example/repo": null}}),
            json!({"repos": {"example/repo": {}}, "entropies": {"generic": 3.0}}),
            json!({"repos": {"example/repo": {}}, "custom_term": ["acme"]}),
            json!({"repos": {"example/repo": {"terms-only": true}}}),
            json!({"repos": {"example/repo": {"exempt": [{"paths": ["docs/**"], "unknown": 1}]}}}),
            json!({"repos": {"": {}}}),
            json!({"repos": {"_comment": null}}),
            json!({"repos": {"example/repo ": {}}}),
            json!({"repos": {"example//repo": {}}}),
            json!({"repos": {"example/..": {}}}),
            json!({"repos": {"example/repo": {"profile": "Public"}}}),
            json!({"repos": {"example/repo": {"profile": "pubilc"}}}),
            json!({"repos": {"example/repo": {"profile": null}}}),
            json!({"_": "ok", "repos": {"example/repo": {}}}),
            json!({"_comment": 1, "repos": {"example/repo": {}}}),
            json!({"_repos": "x", "repos": {"example/repo": {}}}),
            json!({"repos": {"example/repo": {"_profile": "public"}}}),
            json!({"repos": {"example/repo": {}}, "entropy": {"_generic": "3.0"}}),
            json!({"repos": {"example/repo": {"exempt": [{"_paths": "a", "paths": ["a"]}]}}}),
        ] {
            assert!(parse_policy(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn parse_json_no_dup_keys_は_全階層で重複を拒否する() {
        assert!(parse_json_no_dup_keys(br#"{"repos":{"a/b":{"profile":"public"}}}"#).is_ok());
        for dup in [
            br#"{"repos":{"a/b":{"profile":"public"},"a/b":null}}"#.as_slice(),
            br#"{"repos":{"a/b":{"profile":"public"},"a/b":{"profile":"public","terms_only":true}}}"#.as_slice(),
            br#"{"repos":{"a/b":{}},"repos":{"c/d":{}}}"#.as_slice(),
            br#"{"repos":{"a/b":{"terms_only":false,"terms_only":true}}}"#.as_slice(),
            br#"{"repos":{"a/b":{}},"entropy":{"generic":3.0,"generic":4.0}}"#.as_slice(),
            br#"{"\u0072epos":{"a/b":{}},"repos":{"a/b":{}}}"#.as_slice(),
        ] {
            assert!(parse_json_no_dup_keys(dup).is_err(), "{}", String::from_utf8_lossy(dup));
        }
        assert!(parse_json_no_dup_keys(br#"{"repos":{"a/b":{}}} trailing"#).is_err());
    }

    #[test]
    fn parse_custom_terms_は_ascii_大小違いを畳み最初の表記を保つ() {
        let v = json!(["AcMe", "acme", "ACME", "q", "Q", "Café", "café", "CAFÉ", "a.b"]);
        assert_eq!(
            parse_custom_terms(Some(&v)).unwrap(),
            vec!["AcMe", "q", "Café", "CAFÉ", "a.b"]
        );
        assert_eq!(parse_custom_terms(None).unwrap(), Vec::<String>::new());
        assert!(parse_custom_terms(Some(&json!("acme"))).is_err());
        assert!(parse_custom_terms(Some(&json!(null))).is_err());
        assert!(parse_custom_terms(Some(&json!(["acme", 1]))).is_err());
        assert!(parse_custom_terms(Some(&json!([""]))).is_err());
    }

    #[test]
    fn pragma_の抑止は_protected_classes_を除き識別子系だけを対象にする() {
        for cls in PROTECTED_CLASSES {
            assert!(!is_pragma_suppressed(false, cls));
            assert!(!is_pragma_suppressed(true, cls), "protected class {cls} は pragma で抑止しない");
        }
        for cls in PRAGMA_SUPPRESSIBLE_CLASSES {
            assert!(!is_pragma_suppressed(false, cls));
            assert!(is_pragma_suppressed(true, cls), "識別子 class {cls} は pragma で抑止する");
        }
        // 未知の class は fail-closed で抑止しない
        assert!(!is_pragma_suppressed(true, "unknown-class"));
    }

    #[test]
    fn ルール表と_custom_terms_の全_class_が_pragma_分類に網羅されている() {
        for cls in PROTECTED_CLASSES {
            assert!(!PRAGMA_SUPPRESSIBLE_CLASSES.contains(&cls), "{cls} が両方に含まれている");
        }
        let mut rules = secret_rules::build(&Entropy::from_policy(None).unwrap());
        rules.extend(secret_rules::custom_terms(&["acme".to_string()]));
        for r in &rules {
            assert!(
                PROTECTED_CLASSES.contains(&r.class) || PRAGMA_SUPPRESSIBLE_CLASSES.contains(&r.class),
                "未分類の class: {}",
                r.class
            );
        }
    }

    #[test]
    fn spans_overlap_の隣接境界と_span_covers_の包含判定() {
        // 半開区間 [start, end) なので隣接境界 (b == x, y == a) は非重なり
        assert!(!spans_overlap((0, 20), (20, 60)));
        assert!(!spans_overlap((20, 60), (0, 20)));
        assert!(spans_overlap((0, 21), (20, 60)));
        assert!(spans_overlap((20, 60), (0, 21)));

        // span_covers は両端境界の厳密包含
        assert!(span_covers((20, 60), (20, 60)));
        assert!(!span_covers((21, 60), (20, 60)));
        assert!(!span_covers((20, 59), (20, 60)));
    }

    #[test]
    fn deduplicate_generic_hits_は値範囲を包含する個別_credential_のみ抑止し_fail_closed_を保つ() {
        let rules = secret_rules::build(&Entropy::from_policy(None).unwrap());
        let find_rule = |cls: &str, id: &str| -> &secret_rules::Rule {
            rules.iter().find(|r| r.class == cls && r.id == id).expect("rule exists")
        };
        let generic = find_rule("credential", "generic");
        let gh = find_rule("credential", "gh-token");
        let ipv4 = find_rule("net-ipv4", "ipv4");
        let terms = secret_rules::custom_terms(&["acme".to_string()]);
        let term = &terms[0];

        let hit = |rule, value: &str, span, value_span| Hit {
            rule,
            value: value.into(),
            span,
            value_span,
        };

        // 1. 値範囲を包含する個別 credential があれば generic を抑止し、別位置の generic は残す
        let mut hits = vec![
            hit(gh, "ghp_xxx", Some((20, 60)), None),
            hit(generic, "secret1", Some((0, 18)), Some((9, 17))),
            hit(generic, "ghp_xxx", Some((14, 60)), Some((20, 60))),
        ];
        deduplicate_generic_hits(&mut hits);
        let got: Vec<(&str, &str)> = hits.iter().map(|h| (h.rule.id, h.value.as_str())).collect();
        assert_eq!(got, vec![("gh-token", "ghp_xxx"), ("generic", "secret1")]);

        // 2. generic 側が探索上限失敗 (span=None / value_span=None) のときは抑止しない (fail-closed)
        let mut generic_err = vec![
            hit(gh, "ghp_xxx", Some((10, 50)), None),
            hit(generic, "…", None, None),
        ];
        deduplicate_generic_hits(&mut generic_err);
        assert_eq!(generic_err.len(), 2);

        // 3. 個別側が探索上限失敗 (span=None) のときは generic を抑止しない (fail-closed)
        let mut specific_err = vec![
            hit(gh, "…", None, None),
            hit(generic, "secret1", Some((0, 25)), Some((9, 24))),
        ];
        deduplicate_generic_hits(&mut specific_err);
        assert_eq!(specific_err.len(), 2);

        // 4. 識別子系 (net-ipv4) や custom-terms が値範囲を覆っても generic を抑止しない
        let ip = concat!("8.8.", "8.8");
        let mut non_secret_overlap = vec![
            hit(ipv4, ip, Some((0, 30)), None),
            hit(term, "acme", Some((0, 30)), None),
            hit(generic, &format!("{ip}_acme_secret"), Some((0, 30)), Some((10, 29))),
        ];
        deduplicate_generic_hits(&mut non_secret_overlap);
        assert_eq!(non_secret_overlap.len(), 3);

        // 5. 個別ルールが generic のキー部や値の一部しか覆わない場合は抑止しない (fail-closed)
        let mut partial_overlap = vec![
            hit(gh, "ghp_xxx", Some((0, 40)), None),
            hit(generic, "real_secret_val", Some((0, 58)), Some((42, 57))),
            hit(generic, "ghp_xxx_and_more", Some((60, 120)), Some((70, 119))),
        ];
        let mut partial_with_suffix = vec![
            hit(gh, "ghp_xxx", Some((70, 110)), None),
            hit(generic, "ghp_xxx_and_more", Some((60, 120)), Some((70, 119))),
        ];
        deduplicate_generic_hits(&mut partial_overlap);
        assert_eq!(partial_overlap.len(), 3);
        deduplicate_generic_hits(&mut partial_with_suffix);
        assert_eq!(partial_with_suffix.len(), 2);
    }

    #[test]
    fn binary_diff_helpers_の境界値() {
        // is_null_new_index: core.abbrev 最小 4 桁以上のみ null 扱い
        assert!(is_null_new_index("7b26..0000"));
        assert!(is_null_new_index("7b26..0000 100644"));
        assert!(!is_null_new_index("7b26..000"));
        assert!(!is_null_new_index("..0000"));

        // is_binary_patch_data: A(1 byte -> 6文字), D(4 -> 6), E(5 -> 11), z(52 -> 66)
        assert!(is_binary_patch_data("A00000"));
        assert!(!is_binary_patch_data("A0000"));
        assert!(!is_binary_patch_data("A000000"));
        assert!(is_binary_patch_data("D00000"));
        assert!(is_binary_patch_data("E0000000000"));
        assert!(!is_binary_patch_data("E000000000"));
        assert!(is_binary_patch_data(&format!("z{}", "0".repeat(65))));
        assert!(!is_binary_patch_data(&format!("z{}", "0".repeat(64))));
        assert!(!is_binary_patch_data(""));
        assert!(!is_binary_patch_data("000000"));

        // unquote_git_path_exact: 妥当な UTF-8 は復元し、不正 UTF-8 は None
        assert_eq!(unquote_git_path_exact("\"b/\\346\\227\\245.txt\""), Some("b/日.txt".to_string()));
        assert_eq!(unquote_git_path_exact("\"b/\\377.txt\""), None);
    }

    #[test]
    fn delete_path_agrees_の境界値() {
        let named = |s: &str| TrackedPath::Named(s.to_string());
        let b_same = named("old.bin");
        let b_other = named("other.bin");
        let b_amb = named("old and b/icon.bin");
        let op = TrackedPath::Opaque;

        // ambiguous = false: 一致・不一致・None・片側 Opaque・両側 Opaque
        assert!(delete_path_agrees(&named("a/old.bin"), Some(&b_same), false));
        assert!(delete_path_agrees(&named("old.bin"), Some(&b_same), false));
        assert!(!delete_path_agrees(&named("a/evil.bin"), Some(&b_same), false));
        assert!(delete_path_agrees(&named("a/old.bin"), None, false));
        assert!(!delete_path_agrees(&op, Some(&b_same), false));
        assert!(!delete_path_agrees(&named("a/old.bin"), Some(&op), false));
        assert!(!delete_path_agrees(&op, None, false));
        assert!(delete_path_agrees(&op, Some(&op), false));

        // ambiguous = true: 明示的な UTF-8 一致のみ許可、それ以外はすべて false
        assert!(delete_path_agrees(&named("a/old and b/icon.bin"), Some(&b_amb), true));
        assert!(!delete_path_agrees(&named("a/old.bin and b/evil.bin"), Some(&b_same), true));
        assert!(!delete_path_agrees(&named("a/old.bin and b/evil.bin"), None, true));
        assert!(!delete_path_agrees(&op, Some(&b_other), true));
        assert!(!delete_path_agrees(&named("a/old.bin and b/evil.bin"), Some(&op), true));
        assert!(!delete_path_agrees(&op, Some(&op), true));
        assert!(!delete_path_agrees(&op, None, true));
    }

    #[test]
    fn parse_diff_git_b_path_と_resolve_path_の非utf8と削除解決境界() {
        let named = |s: &str| TrackedPath::Named(s.to_string());
        let op = TrackedPath::Opaque;

        // parse_diff_git_b_path: b 側が非 UTF-8 なら None に潰さず Opaque を保持する
        assert_eq!(parse_diff_git_b_path("\"a/evil\\377.bin\" \"b/evil\\377.bin\""), Some(op.clone()));
        assert_eq!(parse_diff_git_b_path("a/evil.bin \"b/evil\\377.bin\""), Some(op.clone()));
        assert_eq!(parse_diff_git_b_path("a/old name.bin \"b/evil\\377.bin\""), Some(op.clone()));
        assert_eq!(parse_diff_git_b_path("\"a/old\\377.bin\" b/secret.bin"), Some(named("secret.bin")));
        assert_eq!(parse_diff_git_b_path("a/ok.bin b/ok.bin"), Some(named("ok.bin")));

        // resolve_binary_path: Delete の ambiguous / 不一致 / Opaque
        let amb_del = BinaryDiffer::Delete {
            old: named("a/assets/old.png and b/evil.bin"),
            ambiguous: true,
        };
        assert_eq!(resolve_binary_path(Some(&named("assets/old.png")), None, &amb_del), None);
        assert_eq!(
            resolve_binary_path(None, Some(&named("y and /dev/null")), &amb_del),
            Some("y and /dev/null".to_string())
        );
        assert_eq!(resolve_binary_path(Some(&op), Some(&named("y and /dev/null")), &amb_del), None);

        let mismatch_del = BinaryDiffer::Delete { old: named("a/evil.bin"), ambiguous: false };
        assert_eq!(resolve_binary_path(Some(&named("assets/old.png")), None, &mismatch_del), None);

        let match_del = BinaryDiffer::Delete { old: named("a/old.bin"), ambiguous: false };
        assert_eq!(resolve_binary_path(Some(&named("old.bin")), None, &match_del), Some("old.bin".to_string()));

        let opaque_del = BinaryDiffer::Delete { old: op.clone(), ambiguous: false };
        assert_eq!(resolve_binary_path(Some(&named("real.bin")), None, &opaque_del), None);
        assert_eq!(resolve_binary_path(None, Some(&named("assets/logo.png")), &opaque_del), None);

        // resolve_binary_path / resolve_patch_path: Opaque b_path or rename_to は常に None
        let add_asset = BinaryDiffer::AddRaw(Some("b/assets/logo.png".to_string()));
        let chg_asset = BinaryDiffer::Change(Some("assets/logo.png".to_string()));
        assert_eq!(resolve_binary_path(Some(&op), None, &add_asset), None);
        assert_eq!(resolve_binary_path(Some(&op), None, &chg_asset), None);
        assert_eq!(resolve_patch_path(Some(&op), Some(&named("assets/logo.png"))), None);
        assert_eq!(resolve_patch_path(Some(&named("assets/logo.png")), Some(&op)), None);
    }
}
