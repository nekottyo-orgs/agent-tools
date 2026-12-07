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
//     取り違えると、以降の走査や除外の判定を内容で外させられる (fail-open)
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

/// 行内 pragma によって finding を抑止するか判定する。
/// 迷う場合 (protected class や未知の class) は抑止しない側 (false) に倒す。
fn is_pragma_suppressed(has_pragma: bool, cls: &str) -> bool {
    has_pragma && !PROTECTED_CLASSES.contains(&cls) && PRAGMA_SUPPRESSIBLE_CLASSES.contains(&cls)
}

/// policy の `entropy` 表。`_` で始まる key はコメント用なので読まない。
pub struct Entropy(HashMap<String, f64>);

impl Entropy {
    pub(crate) fn from_policy(v: Option<&Value>) -> Result<Self, String> {
        let mut map = HashMap::new();
        if let Some(v) = v {
            let obj = v.as_object().ok_or("entropy must be an object")?;
            for (k, v) in obj.iter().filter(|(k, _)| !k.starts_with('_')) {
                let n = v.as_f64().ok_or_else(|| format!("entropy.{k} must be a number"))?;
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
            if !e.is_object() {
                return Err("exempt[] must be an object".to_string());
            }
            Ok(Exempt { paths: str_list(e, "paths")?, classes: str_list(e, "classes")? })
        })
        .collect()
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

fn mask_prefix(value: &str) -> String {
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
fn unquote_git_path(s: &str) -> String {
    let Some(inner) = s.strip_prefix('"').and_then(|r| r.strip_suffix('"')) else {
        return s.to_string();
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
    String::from_utf8_lossy(&out).into_owned()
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

/// unified diff から (パス, 行番号, 行内容) を追加行だけ取り出す。
///
/// hunk の残り行数を数え、hunk の中の `+` 始まりの行は内容に関わらず追加行として読む。
/// 内容が `++ ` で始まる行を file header と取り違えて、以降の走査や除外の判定を外させないため
fn added_lines(diff: &str) -> Result<Vec<(String, u64, &str)>, String> {
    let mut out = Vec::new();
    let mut path: Option<String> = None;
    let mut lineno: u64 = 0;
    let (mut rem_old, mut rem_new) = (0u64, 0u64);
    for raw in diff_lines(diff) {
        let in_hunk = rem_old > 0 || rem_new > 0;
        if in_hunk && raw.starts_with('+') {
            rem_new = rem_new.saturating_sub(1);
            if let Some(p) = &path {
                out.push((p.clone(), lineno, &raw[1..]));
            }
            lineno = lineno.saturating_add(1);
        } else if in_hunk && raw.starts_with('-') {
            rem_old = rem_old.saturating_sub(1);
        } else if in_hunk && raw.starts_with(' ') {
            rem_old = rem_old.saturating_sub(1);
            rem_new = rem_new.saturating_sub(1);
            lineno = lineno.saturating_add(1);
        } else if let Some(rest) = raw.strip_prefix("+++ ") {
            // git は空白を含む path の後ろに tab を足す。取り除くのはその区切りだけで、path の空白は残す
            // (除外の照合で、末尾に空白のある別 file が除外 path と同じ扱いにならないように)
            let target = unquote_git_path(rest.split('\t').next().unwrap_or(rest));
            let target = target.as_str();
            // `+++ b/path` の b/ を剥がす。/dev/null は削除なので追跡しない。
            // 追跡しない条件は、quote や tab を戻す前の文字列で決める。git は /dev/null をそのまま出すので、
            // `"/dev/null"` や `/dev/null<tab>x` は別の名前の file として走査する (従来の実装も同じ)
            path = (rest.trim() != "/dev/null").then(|| {
                target.strip_prefix("a/").or_else(|| target.strip_prefix("b/")).unwrap_or(target).to_string()
            });
        } else if raw.starts_with("@@") {
            (lineno, rem_old, rem_new) = hunk_header(raw)?;
        } else if raw.starts_with('+') {
            // `+++` で始まり直後が空白でない行 (`+++x`) もここに来る。file header は `+++ ` だけ
            if let Some(p) = &path {
                out.push((p.clone(), lineno, &raw[1..]));
            }
            lineno = lineno.saturating_add(1);
        }
    }
    Ok(out)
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
    Ok((policy.ok_or("--policy is required")?, repo.ok_or("--repo is required")?))
}

fn load_policy(path: &str) -> Result<Value, String> {
    let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
    let v: Value = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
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
// token: bad_arguments / bad_policy / stdin_read_failed / invalid_utf8 / bad_hunk_header / internal_error (main.rs の panic)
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
    let policy = match load_policy(&policy_path) {
        Ok(p) => p,
        Err(e) => return fail("bad_policy", &format!("policy load failed: {e}")),
    };
    let repos = match policy.get("repos") {
        None => None,
        Some(r) => match r.as_object() {
            Some(o) => Some(o),
            None => return fail("bad_policy", "policy load failed: repos must be an object"),
        },
    };
    let conf = match repos.and_then(|r| r.get(&repo)) {
        None | Some(Value::Null) => {
            // 対象外 repo。呼び出し側で allow になる
            emit(&json!({"findings": [], "scanned": false}));
            return 0;
        }
        Some(Value::Object(c)) => c,
        Some(_) => return fail("bad_policy", &format!("policy load failed: repos[{repo}] must be an object")),
    };
    let (exempts, entropy) = match (parse_exempts(conf), Entropy::from_policy(policy.get("entropy"))) {
        (Ok(x), Ok(e)) => (x, e),
        (Err(e), _) | (_, Err(e)) => return fail("bad_policy", &format!("policy load failed: {e}")),
    };
    let custom_terms = match parse_custom_terms(policy.get("custom_terms")) {
        Ok(t) => t,
        Err(e) => return fail("bad_policy", &format!("policy load failed: {e}")),
    };
    let profile = match conf.get("profile") {
        None => None,
        Some(Value::String(s)) => Some(s.as_str()),
        Some(_) => return fail("bad_policy", &format!("policy load failed: repos[{repo}].profile must be a string")),
    };
    let terms_only = match conf.get("terms_only") {
        None => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => return fail("bad_policy", &format!("policy load failed: repos[{repo}].terms_only must be a boolean")),
    };
    // custom-terms は public profile のときだけ有効。terms_only は組み込みルールを止めて
    // custom-terms だけにする (public でなければ結果的に 1 本も走らない)。
    let custom = if profile == Some("public") { secret_rules::custom_terms(&custom_terms) } else { Vec::new() };
    let rules = if terms_only {
        custom
    } else {
        let mut rules = secret_rules::build(&entropy);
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
    let added = match added_lines(diff) {
        Ok(a) => a,
        Err(e) => return fail("bad_hunk_header", &e),
    };

    let mut findings = Vec::new();
    for (path, lineno, content) in added {
        let has_pragma = content.contains(PRAGMA);
        // (rule, 値, 一致の範囲)。範囲を取るのは、別 class の検出が credential の一致に重なるときに値を伏せるため
        let mut hits: Vec<(&secret_rules::Rule, String, Option<(usize, usize)>)> = Vec::new();
        for r in &rules {
            if is_pragma_suppressed(has_pragma, r.class) {
                continue;
            }
            for caps in r.re.captures_iter(content) {
                let (value, span, failed) = match &caps {
                    Ok(c) => match (r.check)(c, content) {
                        Some(v) => (v, c.get(0).map(|m| (m.start(), m.end())), false),
                        None => continue,
                    },
                    Err(_) => ("…".to_string(), None, true),
                };
                hits.push((r, value, span));
                if failed {
                    break;
                }
            }
        }
        // 例: DB の接続文字列の password をメールの形として拾った検出は、password の一部も報告に出さない。
        // 秘密の範囲は credential の一致全体にする。値だけの位置を一致の中から探すと、
        // 同じ文字列が user 名などに先に現れたとき別の場所を指すため
        let secret_spans: Vec<(usize, usize)> = hits
            .iter()
            .filter(|(r, _, _)| MASKED_CLASSES.contains(&r.class))
            .filter_map(|(_, _, s)| *s)
            .collect();
        for (r, value, span) in hits {
            if is_exempt(&exempts, &path, r.class, r.id) {
                continue;
            }
            // credential 系の検出は mask が先頭 6 文字に絞るので、重なりでは数えない。別 class の検出だけが対象
            let overlaps = !MASKED_CLASSES.contains(&r.class)
                && span.is_some_and(|(a, b)| secret_spans.iter().any(|&(x, y)| a < y && x < b));
            findings.push(json!({
                "file": path,
                "line": lineno,
                "class": r.class,
                "rule": r.id,
                "value": if overlaps { "…".to_string() } else { mask(r.class, &value) },
            }));
        }
    }
    emit(&json!({"findings": findings, "scanned": true}));
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(d: &str) -> Vec<(String, u64, &str)> {
        added_lines(d).expect("読める diff")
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
        let diff = "diff --git a/f b/f\n--- a/f\n+++ b/dir/f.txt\n@@ -1,0 +5,2 @@\n+one\n+two\n@@ -9 +20 @@\n-nine\n+three\n+++ /dev/null\n@@ -1 +1 @@\n-a\n+gone\n";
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
    fn added_lines_は_python_版の癖を再現する() {
        // 内容が `++ ` で始まる追加行は `+++ ` ヘッダとして扱われ、path が切り替わる
        let got = lines("+++ b/f\n+a\n+++ b\n+c\n");
        assert_eq!(got, vec![("f".to_string(), 0, "a"), ("b".to_string(), 1, "c")]);
        // `+++` だけの行と、`+++` の直後が空白でない行 (`+++x`) は file header でなく追加行。従来の実装も同じ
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
    fn added_lines_は_path_が_none_でも行番号を進める() {
        let got = lines("+++ /dev/null\n+x\n+++ b/f\n+y\n");
        assert_eq!(got, vec![("f".to_string(), 1, "y")]);
        let got = lines("+++ /dev/null\n@@ -0,0 +1 @@\n+x\n+++ b/f\n+y\n");
        assert_eq!(got, vec![("f".to_string(), 2, "y")]);
    }

    #[test]
    fn parse_args_は_等号形も受ける() {
        let a = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(parse_args(&a(&["--policy", "p", "--repo=o/r"])), Ok(("p".into(), "o/r".into())));
        assert!(parse_args(&a(&["--policy", "p"])).is_err());
        assert!(parse_args(&a(&["--policy"])).is_err());
        assert!(parse_args(&a(&["--x", "1"])).is_err());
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
}
