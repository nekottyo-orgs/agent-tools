// secret-scan のルール表と判定関数。Python 実装 (build_rules とその上のヘルパー) の移植。
//
// ルール表は Python 実装と同じ順序で並べる (finditer の報告順が findings の順序になる)。
//
// 正規表現を移すときの注意 (fancy-regex は Python の re と Unicode の扱いが違う。全部差分検証で実測した):
//   - `\s`: Python は str.isspace() で `\x1c`-`\x1f` を含むが、Rust の `\s` は含まない。
//     パターン中の `<S>` が `\s\x1c-\x1f` に置換されるので、文字クラスの中 (`[<S>]` / `[^<S>...]`) に書く
//   - `\d`: どちらも既定で Unicode の Nd 全般に当たるが、`(?-u)` や `(?a)` を付けると ASCII に狭まる。
//     付けずにそのまま移す
//   - `(?i)`: ASCII 語の `i` と文字クラスの英字は、Python だけ U+0130 (İ) と U+0131 (ı) にも当たる
//     (Rust の単純大文字小文字畳み込みには含まれない)。U+017F (ſ) と U+212A (K) は両者とも同じ。
//     パターン中の `<X>` が `\x{130}\x{131}` に置換されるので、(?i) 下の `i` は `[i<X>]`、
//     英字を含む文字クラスは末尾に `<X>` を足す
//   - Python の `(?i:...)` スコープ付きフラグは fancy-regex でも書ける。大文字固定の正規表現に
//     `(?i)` を掛けてはいけない (ENV_NAME_RE)
//   - Python の `$` は末尾の改行にも当たるが、走査する行は改行を含まないので差は出ない

use crate::secret_scan::{shannon_entropy, Entropy};
use fancy_regex::{Captures, Regex};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::rc::Rc;
use std::sync::OnceLock;

pub struct Rule {
    pub class: &'static str,
    pub id: &'static str,
    pub re: Regex,
    /// 検出とみなすなら報告値を返す。見送るなら None。第 2 引数は行全体 (Python の `m.string`)。
    pub check: Box<dyn Fn(&Captures<str>, &str) -> Option<String>>,
}

type Check = Box<dyn Fn(&Captures<str>, &str) -> Option<String>>;

fn re(pattern: &str) -> Regex {
    let p = pattern.replace("<S>", r"\s\x1c-\x1f").replace("<X>", r"\x{130}\x{131}");
    Regex::new(&p).unwrap_or_else(|e| panic!("invalid rule pattern {pattern}: {e}"))
}

// --- 定数 ---

// RFC 7042 §2.1.2 が文書用に予約する EUI-48 の unicast 範囲
const MAC_DOC_PREFIX: &str = "00:00:5e:00:53:";

// RFC 2606 が予約する TLD (§2) と SLD (§3)
const RESERVED_TLDS: [&str; 4] = ["test", "example", "invalid", "localhost"];
const RESERVED_DOMAINS: [&str; 3] = ["example.com", "example.net", "example.org"];

// SSH の login user として現れる `git@<host>` を除外するための既知ホスト
const VCS_SSH_HOSTS: [&str; 6] =
    ["github.com", "gitlab.com", "bitbucket.org", "ssh.dev.azure.com", "git.sr.ht", "codeberg.org"];

// 値が「秘密の名前」そのものの語や構文的なプレースホルダなら、長さに関わらず除外する。
// `$` 始まりは変数展開 (`$VAR`, `${VAR}`) のみを除外し、`$Xy9!...` のような実パスワードは除外しない
fn exact_placeholder_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        re(concat!(
            r"(?i:^\$(?:\{[^}]+\}|[A-Za-z_][A-Za-z0-9_]*)$|^\{\{|^<|^x{4,}$|^\*{3,}$|^\.\.\.|^test$|",
            r"^(?:pass(?:wd|word)?|pwd|secret|token|credent[i<X>]al|adm[i<X>]n|root|user(?:name)?)$)"
        ))
    })
}

// 部分一致のプレースホルダ語。値の先頭、または非英数字の区切り文字で区切られたトークンとして
// 現れる場合だけプレースホルダとみなす (ランダム文字列の途中の偶然一致や 40 文字以上の長大な値は除外しない)。
// `my_` は `my_9xK2...` のような実秘密を除外しないよう、後にプレースホルダ語が続く形に限る
fn partial_placeholder_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        let words = r"(?:your|fake|dummy|sample|example|changeme|placeholder|redact(?:ed)?|removed|h[i<X>]dden)";
        let my_words = concat!(
            r"my[_-](?:[a-z<X>]+[_-])*(?:pass(?:wd|word)?|pwd|secret|token|key|",
            r"ap[i<X>][_-]?key|credent[i<X>]al|adm[i<X>]n|user(?:name)?|test|here|value|val)"
        );
        re(&format!(r"(?i:^(?:{words})|(?<![A-Za-z0-9<X>])(?:{words}|{my_words})(?![A-Za-z0-9<X>]))"))
    })
}

// 40 文字以上の長い値には部分一致のプレースホルダ除外を掛けない
const PARTIAL_PLACEHOLDER_MAX_LEN: usize = 40;

// 明確なリテラルエスケープ列 (\n, \r, \t) が複数回現れる値のみを除外する。
// 実パスワードに含まれる単体のバックスラッシュ (例: \m や単発の \n) や 40 文字以上の値は除外しない
fn has_escape_literal(value: &str) -> bool {
    let b = value.as_bytes();
    let mut i = 0;
    let mut count = 0usize;
    while i + 1 < b.len() {
        if b[i] == b'\\' {
            if matches!(b[i + 1], b'n' | b'r' | b't') {
                count += 1;
                if count >= 2 {
                    return true;
                }
            }
            i += 2;
        } else {
            i += 1;
        }
    }
    false
}

// 値が環境変数名そのものの形。大文字固定なので大文字小文字を畳んではいけない
fn is_env_name(v: &str) -> bool {
    let mut cs = v.chars();
    cs.next().is_some_and(|c| c.is_ascii_uppercase()) && cs.all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
}

fn is_weak_value(value: &str) -> bool {
    exact_placeholder_re().is_match(value).unwrap_or(false)
        || (value.chars().count() < PARTIAL_PLACEHOLDER_MAX_LEN
            && (partial_placeholder_re().is_match(value).unwrap_or(false) || has_escape_literal(value)))
        || is_env_name(value)
}

// --- IP の is_global ---
//
// 基準は Python 3.14 の ipaddress。Rust の std の is_global は unstable で version も違うので、
// 予約レンジの表を自前で持つ。表は ipaddress の _private_networks / _private_networks_exceptions /
// _public_network をそのまま写した (3.9 では 192.0.0.0/29 だったり例外が無かったりして version で食い違う)

const V4_PRIVATE: [&str; 14] = [
    "0.0.0.0/8",
    "10.0.0.0/8",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.0.0.170/31",
    "192.0.2.0/24",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "240.0.0.0/4",
    "255.255.255.255/32",
];
const V4_PRIVATE_EXCEPT: [&str; 2] = ["192.0.0.9/32", "192.0.0.10/32"];
// 共有アドレス空間。is_private は False だが is_global も False
const V4_SHARED: &str = "100.64.0.0/10";

const V6_PRIVATE: [&str; 11] = [
    "::1/128",
    "::/128",
    "::ffff:0:0/96",
    "64:ff9b:1::/48",
    "100::/64",
    "2001::/23",
    "2001:db8::/32",
    "2002::/16",
    "3fff::/20",
    "fc00::/7",
    "fe80::/10",
];
const V6_PRIVATE_EXCEPT: [&str; 6] =
    ["2001:1::1/128", "2001:1::2/128", "2001:3::/32", "2001:4:112::/48", "2001:20::/28", "2001:30::/28"];

fn in_net4(ip: u32, cidr: &str) -> bool {
    let (a, p) = cidr.split_once('/').expect("cidr");
    let (base, p) = (u32::from(a.parse::<Ipv4Addr>().expect("cidr")), p.parse::<u32>().expect("cidr"));
    ip >> (32 - p) == base >> (32 - p)
}

fn in_net6(ip: u128, cidr: &str) -> bool {
    let (a, p) = cidr.split_once('/').expect("cidr");
    let (base, p) = (u128::from(a.parse::<Ipv6Addr>().expect("cidr")), p.parse::<u32>().expect("cidr"));
    ip >> (128 - p) == base >> (128 - p)
}

fn is_global4(ip: u32) -> bool {
    let private = V4_PRIVATE.iter().any(|n| in_net4(ip, n)) && !V4_PRIVATE_EXCEPT.iter().any(|n| in_net4(ip, n));
    !in_net4(ip, V4_SHARED) && !private
}

fn is_global6(ip: u128) -> bool {
    // IPv4-mapped は下位 32 bit の IPv4 として判定する (ipaddress の ipv4_mapped)
    if ip >> 32 == 0xFFFF {
        return is_global4(ip as u32);
    }
    !(V6_PRIVATE.iter().any(|n| in_net6(ip, n)) && !V6_PRIVATE_EXCEPT.iter().any(|n| in_net6(ip, n)))
}

// --- 判定関数 ---

// arp(8) が先頭ゼロを落とす形を 2 桁ゼロ詰めへ、ハイフン区切りをコロン区切りへ正規化する
fn normalize_mac(raw: &str) -> String {
    raw.split([':', '-']).map(|p| format!("{p:0>2}").to_ascii_lowercase()).collect::<Vec<_>>().join(":")
}

fn check_mac(raw: &str) -> bool {
    let mac = normalize_mac(raw);
    let Some(first) = mac.split(':').next().and_then(|o| u8::from_str_radix(o, 16).ok()) else { return false };
    // 第 1 オクテットの LSB が 1 なら multicast/broadcast。実環境の識別子ではない
    if first & 1 == 1 || mac.starts_with(MAC_DOC_PREFIX) {
        return false;
    }
    mac != "00:00:00:00:00:00" && mac != "ff:ff:ff:ff:ff:ff"
}

fn check_ipv4(raw: &str) -> bool {
    raw.parse::<Ipv4Addr>().is_ok_and(|a| is_global4(a.into()))
}

fn check_ipv6(raw: &str) -> bool {
    let Ok(a) = raw.split('%').next().unwrap_or("").parse::<Ipv6Addr>() else { return false };
    let ip = u128::from(a);
    // IANA が global unicast に割り当てている唯一の範囲 (2000::/3, RFC 4291 §2.4) と
    // IPv4-mapped (::ffff:0:0/96) を通す。is_global6 単独では abc::def や dead::beef、multicast、NAT64 を撃ってしまうため絞る
    is_global6(ip) && (ip >> 125 == 1 || ip >> 32 == 0xFFFF)
}

fn check_aws_account(account: &str) -> bool {
    // 123456789012 のような昇順・降順連番の部分文字列は AWS 文書の慣用値
    if "01234567890123456789".contains(account) || "98765432109876543210".contains(account) {
        return false;
    }
    // 111122223333 のように相異なる数字が極端に少ないものも慣用値
    account.chars().collect::<std::collections::HashSet<_>>().len() > 4
}

fn before_token(before: &str) -> &str {
    // トークンの区切りは空白と、userinfo (RFC 3986 §3.2.1) に現れない文字だけにする。
    // `'` や `(` は sub-delims として userinfo 内に未エンコードで現れるため、ここで切ると
    // `scheme://user:pw` が分断され、パスワードが平文で出たり検出自体が漏れたりする。
    // `'` は直前が英数字なら apostrophe (o'brien 等) として区切らず、それ以外は
    // クォートの区切りとして切る。開き括弧類は authority 断片の検証側で扱う。
    let mut start = 0;
    for (i, c) in before.char_indices() {
        if c.is_whitespace() || "\"<>|`".contains(c) {
            start = i + c.len_utf8();
        }
    }
    let span = &before[start..];
    // span 内に `://` がある場合、それより後ろの `'` は userinfo の一部 (パスワード内) として切らない。
    // クォートの開始は scheme より前にしか現れないため、これで引用とパスワード内包を両立できる
    let scheme_pos = span.rfind("://");
    let mut start = 0;
    let mut prev: Option<char> = None;
    for (i, c) in span.char_indices() {
        if c == '\''
            && !prev.is_some_and(|p| p.is_alphanumeric())
            && scheme_pos.map_or(true, |pos| i < pos)
        {
            start = i + c.len_utf8();
        }
        prev = Some(c);
    }
    &span[start..]
}

/// トークン `<tok>` が `<scheme>://<after>` を含めば `(scheme, after)` を返す (RFC 3986 §3.1)。
fn split_url_scheme_in(tok: &str) -> Option<(&str, &str)> {
    let (prefix, after) = tok.rsplit_once("://")?;
    let scheme_len = prefix
        .bytes()
        .rev()
        .take_while(|b| b.is_ascii_alphanumeric() || b"+.-".contains(b))
        .count();
    let scheme = &prefix[prefix.len() - scheme_len..];
    scheme.as_bytes().first().is_some_and(u8::is_ascii_alphabetic).then_some((scheme, after))
}

/// `after` (`scheme://` の直後から match 開始まで) が URL authority の内側の断片と言えるか。
/// match の local は authority 内では userinfo の末尾区間にあたるため、断片は
/// 「userinfo の途中まで」でなければならない。先行する完結した URL に区切り文字が
/// 続く形 (列挙・markdown リンク・オブジェクトリテラル等) を authority と誤認しない。
fn authority_fragment_valid(after: &str) -> bool {
    // authority は `/`・`?`・`#` を越えない
    if after.contains(['/', '?', '#']) {
        return false;
    }
    let (pre, post) = match after.split_once(':') {
        Some((p, q)) => (p, Some(q)),
        None => (after, None),
    };
    // 最初のコロンより前 (ユーザ名 / ホストの領域) は authority に現れる文字だけにする
    // (`]`・`}`・`^` 等を含む断片は markdown やオブジェクトリテラル等の authority 外)。
    // コロンより後ろ (パスワード領域) は %-encode されていない生の文字も許す
    if !pre.bytes().all(|b| b.is_ascii_alphanumeric() || b"-._~!$&'()*+=%@".contains(&b)) {
        return false;
    }
    // 最初のコロンより前はユーザ名の領域。ここに不釣り合いな `)` があるのは、
    // URL より前に開いた括弧 (markdown リンク等) の閉じ側なので authority 外。
    // コロンより後ろ (パスワード領域) の `)` は sub-delims としてそのまま許す
    let mut depth = 0i32;
    for c in pre.chars() {
        match c {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth < 0 {
                    return false;
                }
            }
            _ => {}
        }
    }
    // ユーザ名の領域の `,` / `;` は列挙の区切りとみなす (パスワード領域では許す)
    if pre.contains([',', ';']) {
        return false;
    }
    // ポートらしい (ASCII 数字のみの列) 直後の区切り・閉じ記号 (`,` `;` `)` `]` `}` `、` `。` `）` `」`) は、
    // 先行 URL が完結して列挙・括弧閉じ・markdown リンク・次のキー (`{url:…,email:…}` 等) が
    // 続く形なので authority 外。ドットのないホスト (localhost や単一ラベルの社内ホスト) も対象にする。
    // 数字+英字始まり (`:9xK2,…` 等) はポートではないため authority 断片として扱う。
    // 割り切り: `user:123,…` のように数字のみ+終端記号で始まるパスワードとは断片だけでは
    // 区別できないため、その形のパスワード末尾はマスクされずに報告されうる。
    // 列挙・括弧閉じ形 (設定・ドキュメント内の URL 羅列やリンク) の方が頻度が高いと判断し、そちらを優先する
    if let Some(post) = post {
        let run = post.bytes().take_while(u8::is_ascii_digit).count();
        if run > 0 {
            // ポートの直後に引用符が 1 つ挟まる形 (`:8080','` のようなクォート列) も完結とみなす
            let tail = post[run..].strip_prefix('\'').unwrap_or(&post[run..]);
            if tail
                .chars()
                .next()
                .is_some_and(|c| matches!(c, ',' | ';' | ')' | ']' | '}' | '、' | '。' | '）' | '」'))
            {
                return false;
            }
        }
    }
    true
}

/// `before` が URL authority 内を指しているなら `(scheme, after)` を返す。
fn url_authority_after(before: &str) -> Option<(&str, &str)> {
    url_authority_after_depth(before, 0)
}

fn url_authority_after_depth(before: &str, depth: u32) -> Option<(&str, &str)> {
    let tok = before_token(before);
    let (scheme, after) = split_url_scheme_in(tok)?;
    if !after.is_empty() {
        return authority_fragment_valid(after).then_some((scheme, after));
    }
    // 断片が空でトークンが `scheme://` で終わる場合、パスワード内に `://` を含む
    // 非標準形 (`https://alice:foo://<pw>@…`) では外側の userinfo が隠れる。
    // 末尾の `scheme://` を除いた側で断片に `:` を含む妥当な authority が取れる場合だけそちらを使う
    let scheme_start = tok.len() - scheme.len() - "://".len();
    if scheme_start > 0 && depth < 8 {
        if let Some((outer_scheme, outer_after)) = url_authority_after_depth(&tok[..scheme_start], depth + 1) {
            if outer_after.contains(':') {
                return Some((outer_scheme, outer_after));
            }
        }
    }
    Some((scheme, after))
}

/// `before` が URL authority 末尾 (`scheme://` または `scheme://userinfo@`) を指しているか。
/// パス部の `/` やクエリ `?`・フラグメント `#` を越えた先の CIDR を URL ホストと誤認しない。
fn is_url_host(before: &str) -> bool {
    url_authority_after(before).is_some_and(|(_, after)| after.is_empty() || after.ends_with('@'))
}

/// `before` が URL authority 内の userinfo パスワード部 (`scheme://[user]:<pw>@...`) を指しているか。
fn is_url_userinfo_password(before: &str) -> bool {
    url_authority_after(before).is_some_and(|(_, after)| after.contains(':'))
}

/// UUID (8-4-4-4-12 の hex+ハイフン、長さ 36) の形か厳密に判定する。
fn is_uuid_shaped(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 36
        && b.iter().enumerate().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => *c == b'-',
            _ => c.is_ascii_hexdigit(),
        })
}

/// 単一トークン userinfo (`scheme://<token>@host`) の token が credential らしい形か。
/// ユーザ名だけの URL (`https://alice@…`) は値不変の契約を守り、PAT のような形
/// (ある程度の長さがあり数字・大文字・小文字が混ざる) だけをマスク対象にする。
fn is_credential_shaped(s: &str) -> bool {
    // 長い hex 文字列 (API キー等) や UUID 形は混在条件を満たさなくても credential とみなす
    if (s.len() >= 20 && s.bytes().all(|b| b.is_ascii_hexdigit())) || is_uuid_shaped(s) {
        return true;
    }
    s.len() >= 12
        && s.bytes().any(|b| b.is_ascii_digit())
        && s.bytes().any(|b| b.is_ascii_uppercase())
        && s.bytes().any(|b| b.is_ascii_lowercase())
}

/// `before` が authority 先頭の単一トークン userinfo を指し、その全体が
/// credential らしい形なら true (`is_url_userinfo_password` のコロン無し版)。
/// 混在条件を満たす長いユーザ名 (サービスアカウント名等) も `credential/url-userinfo`
/// 側に倒れうるが、email 除外や行内 pragma で本物のトークンを素通りさせるより
/// fail-closed 側を取る、という割り切り。
fn is_url_userinfo_token(before: &str, local: &str) -> bool {
    let Some((_, after)) = url_authority_after(before) else { return false };
    !after.contains(':') && is_credential_shaped(&format!("{after}{local}"))
}

/// URL userinfo 認証 (`scheme://user:pass@host` / `scheme://<token>@host`) を
/// `email` クラスから分離し `credential/url-userinfo` へ振り分ける共通判定。
fn is_url_userinfo_credential(before: &str, local: &str) -> bool {
    is_url_userinfo_password(before) || is_url_userinfo_token(before, local)
}

fn scp_rest_token(after: &str) -> &str {
    after
        .split(char::is_whitespace)
        .next()
        .unwrap_or("")
        .trim_end_matches(|c| "\"'`)]}>,;".contains(c))
}

/// scp-like な SSH 指定 (`git@host:owner/repo`, `user@host:~/path`, `user@host:/path`, `user@host:repo.git` 等) か。
/// `email:password` (例: `alice@example.com:s3cr3t`) を誤認しないよう、パスと断定できる形に限る。
fn is_ssh_scp_rest(rest: &str) -> bool {
    let Some(after) = rest.strip_prefix(':') else { return false };
    let token = scp_rest_token(after);
    if token.is_empty() {
        return false;
    }
    if token == "*" {
        return true;
    }
    if !token.bytes().all(|b| b.is_ascii_alphanumeric() || b"._~/-".contains(&b)) || token.contains("//") {
        return false;
    }
    if token.starts_with('/') {
        return token.len() > 1;
    }
    if token.starts_with("~/") || token.starts_with("./") || token.starts_with("../") {
        return true;
    }
    match token.split_once('/') {
        Some((head, tail)) => !head.is_empty() && !tail.is_empty() && !head.bytes().all(|b| b.is_ascii_digit()),
        None => token.len() > 4 && token.ends_with(".git"),
    }
}

/// `ssh://` / `git+ssh://` (パスワード無し) の後ろが URL 終端・パス・数値ポート+パスか。
fn is_ssh_url_rest(rest: &str) -> bool {
    if rest.is_empty() || rest.starts_with(|c: char| c.is_whitespace() || "\"'<>)]},;/".contains(c)) {
        return true;
    }
    let Some(after) = rest.strip_prefix(':') else { return false };
    let token = scp_rest_token(after);
    let port = token.split('/').next().unwrap_or("");
    !port.is_empty()
        && port.bytes().all(|b| b.is_ascii_digit())
        && !token.contains("//")
        && token.bytes().all(|b| b.is_ascii_alphanumeric() || b"._~/-".contains(&b))
}

fn check_email(local: &str, domain: &str, before: &str, rest: &str) -> bool {
    let domain_lower = domain.to_lowercase();
    let scheme_ctx = url_authority_after(before);
    if let Some((scheme, after)) = scheme_ctx {
        if after.is_empty()
            && (scheme.eq_ignore_ascii_case("ssh") || scheme.eq_ignore_ascii_case("git+ssh"))
            && is_ssh_url_rest(rest)
        {
            return false;
        }
    } else if !before_token(before).to_ascii_lowercase().ends_with("mailto:")
        && !local.contains('+')
        && is_ssh_scp_rest(rest)
    {
        return false;
    }
    let has_userinfo_prefix = scheme_ctx.is_some_and(|(_, after)| !after.is_empty());
    if !has_userinfo_prefix && local.to_lowercase() == "git" && VCS_SSH_HOSTS.contains(&domain_lower.as_str()) {
        return false;
    }
    if RESERVED_DOMAINS.contains(&domain_lower.as_str()) {
        return false;
    }
    if domain_lower.rsplit('.').next().is_some_and(|t| RESERVED_TLDS.contains(&t)) {
        return false;
    }
    let l = local.to_ascii_lowercase();
    if l.starts_with("noreply") || l.starts_with("no-reply") || l.starts_with("donotreply") || l.starts_with("do-not-reply") {
        return false;
    }
    // local も先頭ラベルも 2 文字以下の組 (ab@cd.io など) は実アドレスとして事実上あり得ない。
    // userinfo 文脈ではパスワード末尾の短断片+短いサブドメイン (MyP4ss!99@db.corp.io 等) を見落とさないため除外しない
    has_userinfo_prefix
        || !(local.chars().count() < 3 && domain_lower.split('.').next().unwrap_or("").chars().count() < 3)
}

// Unicode の Nd は 10 個連続の block で、先頭が 0。Python の int() が全角数字なども読むので、
// CIDR の長さを Python と同じ値にするため各 block の 0 の code point を持つ (Unicode 16、昇順)
const ND_ZEROS: [u32; 76] = [
    0x30, 0x660, 0x6F0, 0x7C0, 0x966, 0x9E6, 0xA66, 0xAE6, 0xB66, 0xBE6, 0xC66, 0xCE6, 0xD66, 0xDE6, 0xE50, 0xED0, 0xF20, 0x1040,
    0x1090, 0x17E0, 0x1810, 0x1946, 0x19D0, 0x1A80, 0x1A90, 0x1B50, 0x1BB0, 0x1C40, 0x1C50, 0xA620, 0xA8D0, 0xA900, 0xA9D0, 0xA9F0,
    0xAA50, 0xABF0, 0xFF10, 0x104A0, 0x10D30, 0x10D40, 0x11066, 0x110F0, 0x11136, 0x111D0, 0x112F0, 0x11450, 0x114D0, 0x11650,
    0x116C0, 0x116D0, 0x116DA, 0x11730, 0x118E0, 0x11950, 0x11BF0, 0x11C50, 0x11D50, 0x11DA0, 0x11F50, 0x16130, 0x16A60, 0x16AC0,
    0x16B50, 0x16D70, 0x1CCF0, 0x1D7CE, 0x1D7D8, 0x1D7E2, 0x1D7EC, 0x1D7F6, 0x1E140, 0x1E2F0, 0x1E4F0, 0x1E5F1, 0x1E950, 0x1FBF0,
];

// `\d` に当たった文字 (Nd) の 0-9 の値。呼び出しは `\d` に当たった文字に限る
fn nd_value(c: char) -> u32 {
    let cp = c as u32;
    cp - ND_ZEROS[ND_ZEROS.partition_point(|&z| z <= cp) - 1]
}

fn group<'t>(c: &Captures<'t, str>, i: usize) -> &'t str {
    c.get(i).map_or("", |m| m.as_str())
}

fn plain() -> Check {
    Box::new(|c, _| Some(group(c, 0).to_string()))
}

fn assigned_value(value: &str, threshold: f64) -> Option<String> {
    (!(is_weak_value(value) || shannon_entropy(value) < threshold)).then(|| value.to_string())
}

fn assigned(group_no: usize, threshold: f64) -> Check {
    Box::new(move |c, _| assigned_value(group(c, group_no), threshold))
}

fn has_non_alnum_leading_boundary(c: &Captures<str>, line: &str) -> bool {
    let Some(m) = c.get(0) else { return false };
    line[..m.start()].chars().next_back().is_none_or(|ch| !ch.is_alphanumeric())
}

fn assigned_unless(group_no: usize, threshold: f64, skip: fn(&Captures<str>, &str, &str) -> bool) -> Check {
    Box::new(move |c, line| {
        let v = group(c, group_no);
        if skip(c, line, v) {
            return None;
        }
        assigned_value(v, threshold)
    })
}

fn is_aws_b64_token(value: &str) -> bool {
    let core = value.strip_suffix("==").or_else(|| value.strip_suffix('=')).unwrap_or(value);
    !core.is_empty() && core.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'+'))
}

// AWS 公式 docs / テストで用いられるダミー秘匿値: 40 文字の秘密キー形または 100 文字以上の
// セッショントークン形の中に大文字リテラル "EXAMPLE" を埋め込む構造。
// 小文字 "example" 等や非 AWS キーのランダム文字列は除外しない (SS-2 の抜け穴を再開しない)。
fn is_aws_doc_example_secret_value(value: &str) -> bool {
    value.len() == 40 && is_aws_b64_token(value) && value.contains("EXAMPLE")
}

fn is_aws_doc_example_session_value(value: &str) -> bool {
    value.len() >= 100 && is_aws_b64_token(value) && value.contains("EXAMPLE")
}

// AWS 公式 docs 固定ダミー値の断片 (連続文字列をソース内に残さないため分割して照合する):
// - secret access key (40 バイト): secret-scan/tests/secret_scan.rs::aws_doc_secret()
// - session token (239 バイト): secret-scan/tests/secret_scan.rs::aws_doc_session()
const CANONICAL_AWS_DOC_SECRET_PARTS: &[&str] = &["wJalrXUtnFEMI/", "K7MDENG/", "bPxRfiCY", "EXAMPLEKEY"];
const CANONICAL_AWS_DOC_SESSION_PARTS: &[&str] = &[
    "AQoEXAMPLEH4aoAH0g",
    "NCAPyJxz4BlCFFxWNE1",
    "OPTgk5TthT+FvwqnKwR",
    "cOIfrRh3c/LTo6UDdyJ",
    "wOOvEVPvLXCrrrUtdnn",
    "iCE",
    "XAMPLE/IvU1dYUg2RV",
    "AJBanLiHb4IgRmpRV3z",
    "rkuWJOgQs8IZZaIv2BX",
    "Ia2R4OlgkBN9bkUDNCJ",
    "iBeb/AXlzBBko7b15fj",
    "rBs2+cTQtpZ3CYWFXG8",
    "C5zqx37wnOE49mRl/+O",
    "tkIKGO7fAE",
];

fn matches_parts(value: &str, parts: &[&str]) -> bool {
    let mut rest = value;
    for part in parts {
        let Some(next) = rest.strip_prefix(part) else {
            return false;
        };
        rest = next;
    }
    rest.is_empty()
}

fn is_canonical_aws_doc_value(value: &str) -> bool {
    matches_parts(value, CANONICAL_AWS_DOC_SECRET_PARTS)
        || matches_parts(value, CANONICAL_AWS_DOC_SESSION_PARTS)
}

fn is_aws_secret_key_name(key: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| re(r"(?i)(?:^|[_-])aws[_-]?(?:secret|pr[i<X>]vate)[_-]?(?:access[_-]?)?key$"))
        .is_match(key)
        .unwrap_or(false)
}

fn is_aws_session_token_name(key: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| re(r"(?i)(?:^|[_-])aws[_-]?sess[i<X>]on[_-]?token$")).is_match(key).unwrap_or(false)
}

fn is_datadog_api_key_name(key: &str) -> bool {
    key == "DD_API_KEY" || key == "DATADOG_API_KEY" || key.eq_ignore_ascii_case("dd-api-key")
}

// Datadog API key は 32 桁の小文字 16 進形式。Datadog 固有キー名の下で境界テスト用の
// 小文字 16 進値 (32 桁未満または 33 桁) だけを形式不一致として generic から除外する。
// 40 桁 (App Key 等) / 64 桁や大文字混在 16 進は実秘密であり得るため除外しない。
fn is_malformed_datadog_api_hex(key: &str, value: &str) -> bool {
    is_datadog_api_key_name(key)
        && (value.len() < 32 || value.len() == 33)
        && value.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

// 秘密の値そのものではなく設定・メタデータ・ハッシュ等を指すキー接尾辞
const NON_SECRET_KEY_SUFFIXES: &[&str] = &[
    "file",
    "files",
    "path",
    "paths",
    "dir",
    "dirs",
    "directory",
    "url",
    "urls",
    "uri",
    "uris",
    "endpoint",
    "endpoints",
    "name",
    "names",
    "ref",
    "refs",
    "header",
    "headers",
    "hash",
    "hashes",
    "hashed",
    "digest",
    "checksum",
    "sha1",
    "sha256",
    "sha512",
    "md5",
    "type",
    "types",
    "policy",
    "policies",
    "method",
    "methods",
    "scan",
    "rules",
    "rule",
    "check",
    "checks",
    "pattern",
    "patterns",
    "format",
    "mode",
    "strategy",
    "ttl",
    "timeout",
    "length",
    "limit",
];

fn split_key_words(key: &str) -> Vec<String> {
    let chars: Vec<char> = key.chars().collect();
    let mut words = Vec::new();
    let mut cur = String::new();
    for (i, &ch) in chars.iter().enumerate() {
        if ch == '_' || ch == '-' {
            if !cur.is_empty() {
                words.push(std::mem::take(&mut cur));
            }
            continue;
        }
        if !cur.is_empty() && ch.is_ascii_uppercase() {
            let prev = chars[i - 1];
            let next_is_lower = chars.get(i + 1).is_some_and(|c| c.is_ascii_lowercase());
            if prev.is_ascii_lowercase() || (prev.is_ascii_uppercase() && next_is_lower) {
                words.push(std::mem::take(&mut cur));
            }
        }
        cur.push(ch.to_ascii_lowercase());
    }
    if !cur.is_empty() {
        words.push(cur);
    }
    words
}

fn is_non_secret_key(key: &str) -> bool {
    let words = split_key_words(key);
    words.last().is_some_and(|w| NON_SECRET_KEY_SUFFIXES.contains(&w.as_str()))
        || words.windows(2).any(|w| w == ["design", "token"] || w == ["design", "tokens"])
}

const RESOURCE_REF_KEY_SUFFIXES: &[&str] = &[
    "id",
    "ids",
    "arn",
    "urn",
    "resource",
    "resources",
    "location",
    "locations",
    "source",
    "src",
    "target",
    "dest",
    "destination",
    "mount",
    "volume",
    "socket",
];

fn is_resource_ref_key(key: &str) -> bool {
    let words = split_key_words(key);
    words.last().is_some_and(|w| RESOURCE_REF_KEY_SUFFIXES.contains(&w.as_str()))
}

const OS_ROOT_PREFIXES: &[&str] = &[
    "/etc/", "/var/", "/usr/", "/opt/", "/home/", "/Users/", "/tmp/", "/run/", "/srv/", "/mnt/", "/dev/", "/proc/",
    "/sys/", "/root/", "/lib/", "/bin/", "/sbin/",
];

const OS_FILE_EXTS: &[&str] = &[
    ".key", ".pem", ".crt", ".cer", ".p12", ".pfx", ".jks", ".pub", ".json", ".yaml", ".yml", ".toml", ".conf",
    ".cfg", ".ini", ".env", ".sock", ".pid", ".db", ".sqlite", ".txt", ".log",
];

fn is_os_file_path(value: &str) -> bool {
    OS_ROOT_PREFIXES.iter().any(|p| value.starts_with(p))
        && OS_FILE_EXTS.iter().any(|ext| value.ends_with(ext))
        && is_path_like_value(value)
}

fn strip_edge_underscores(seg: &str) -> &str {
    let s = seg.strip_prefix("__").or_else(|| seg.strip_prefix('_')).unwrap_or(seg);
    s.strip_suffix("__").or_else(|| s.strip_suffix('_')).unwrap_or(s)
}

// `_` 区切りの各語が `[a-z]+` に末尾 0〜2 桁の数字を付けた識別子 (例: `admin_pw2`, `oauth2`, `s3_bucket`, `__database__`) か。
// ランダム英数字トークン (`a9f3e8c2d4b60175`, `abcdef1234567890`) を誤除外しないよう、文字と数字の混在や 3 桁以上の数字列は拒否する
fn is_lower_word_seg(seg: &str) -> bool {
    let trimmed = strip_edge_underscores(seg);
    !trimmed.is_empty()
        && trimmed.split('_').all(|w| {
            let mut b = w.bytes().peekable();
            let mut letters = 0usize;
            while b.peek().is_some_and(|c| c.is_ascii_lowercase()) {
                b.next();
                letters += 1;
            }
            let mut digits = 0usize;
            while b.peek().is_some_and(|c| c.is_ascii_digit()) {
                b.next();
                digits += 1;
            }
            letters >= 1 && digits <= 2 && b.peek().is_none()
        })
}

// camelCase 識別子 (例: `adminPw2`, `signingKey`) か。末尾 0〜2 桁の数字まで許し、途中の数字混入は拒否する
fn is_camel_word_seg(seg: &str) -> bool {
    let mut b = seg.bytes().peekable();
    if !b.next().is_some_and(|c| c.is_ascii_lowercase()) {
        return false;
    }
    while b.peek().is_some_and(|c| c.is_ascii_alphabetic()) {
        b.next();
    }
    let mut digits = 0usize;
    while b.peek().is_some_and(|c| c.is_ascii_digit()) {
        b.next();
        digits += 1;
    }
    digits <= 2 && b.peek().is_none()
}

fn is_path_like_value(value: &str) -> bool {
    if value.starts_with('/') {
        let mut segs = value[1..].split('/');
        let mut count = 0usize;
        let mut lower_segs = 0usize;
        for seg in &mut segs {
            if seg.is_empty() || !seg.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')) {
                return false;
            }
            count += 1;
            let mut bs = seg.bytes();
            if bs.next().is_some_and(|c| c.is_ascii_lowercase() || c == b'.')
                && bs.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'-'))
            {
                lower_segs += 1;
            } else if count == 1 && seg == "Users" {
                lower_segs += 1;
            }
        }
        return count >= 2 && lower_segs >= 2;
    }
    // 相対リソースパス (例: projects/my-proj/secrets/db-pass, secret-scan/src/secret_rules.rs)
    let mut count = 0usize;
    let mut has_pure_word = false;
    for seg in value.split('/') {
        if seg.is_empty()
            || !seg.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
        {
            return false;
        }
        count += 1;
        if seg.bytes().all(|b| b.is_ascii_lowercase() || matches!(b, b'.' | b'_' | b'-')) && seg.bytes().any(|b| b.is_ascii_lowercase()) {
            has_pure_word = true;
        }
    }
    count >= 3 && has_pure_word
}

pub(crate) fn generic_value_match<'t>(c: &Captures<'t, str>) -> Option<fancy_regex::Match<'t>> {
    [2, 3, 4, 5].iter().find_map(|&i| c.get(i))
}

/// `MASKED_CLASSES` に属するルールの秘密値範囲 (個別ルールは group 1 があれば group 1、無ければ全体一致) を返す。
/// `deduplicate_generic_hits` が `jdbc:...` 等の広い一致全体で無関係な `credential/generic` を巻き込むのを防ぐ。
pub(crate) fn masked_value_match<'t>(cls: &str, id: &str, c: &Captures<'t, str>) -> Option<fancy_regex::Match<'t>> {
    if cls == "credential" && id == "generic" {
        generic_value_match(c)
    } else {
        c.get(1).or_else(|| c.get(0))
    }
}

// 2 語以上の PascalCase 識別子 (例: `OptionalSecurityToken`, `EncryptedApiSecret`) か。
// 各語は `[A-Z][a-z]{2,}` に限定し、ランダム英字列 (`AbCdEfGh...`) や 1 語のみの大文字始まり値は除外しない
fn is_pascal_word_ident(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    let mut words = 0usize;
    while i < bytes.len() {
        if !bytes[i].is_ascii_uppercase() {
            return false;
        }
        i += 1;
        let start = i;
        while i < bytes.len() && bytes[i].is_ascii_lowercase() {
            i += 1;
        }
        if i - start < 2 {
            return false;
        }
        words += 1;
    }
    words >= 2
}

// PascalCase の単語 1 個以上 (`None` / `SomeLongTypeName` 等) か
fn is_pascal_word(s: &str) -> bool {
    let b = s.as_bytes();
    let mut i = 0;
    let mut words = 0usize;
    while i < b.len() {
        if !b[i].is_ascii_uppercase() {
            return false;
        }
        i += 1;
        let start = i;
        while i < b.len() && b[i].is_ascii_lowercase() {
            i += 1;
        }
        if i - start < 2 {
            return false;
        }
        words += 1;
    }
    words > 0
}

// 大文字の語 + 末尾の数字最大 2 桁か (`TOKEN` / `VALUE12` 等)
fn is_upper_word_seg(s: &str) -> bool {
    let mut letters = 0usize;
    let mut digits = 0usize;
    let mut seen_digit = false;
    for b in s.bytes() {
        if b.is_ascii_uppercase() && !seen_digit {
            letters += 1;
        } else if b.is_ascii_digit() {
            seen_digit = true;
            digits += 1;
        } else {
            return false;
        }
    }
    letters > 0 && digits <= 2
}

fn is_wordy_ident_segment(s: &str) -> bool {
    !s.is_empty() && (is_lower_word_seg(s) || is_camel_word_seg(s) || is_upper_word_seg(s) || is_pascal_word(s))
}

// 識別子らしい語の並びか (snake_case / ドット区切り属性参照。`None`, `nil` 等の既定値を含む)
fn is_wordy_ident(s: &str) -> bool {
    if matches!(s, "None" | "nil" | "null" | "undefined" | "true" | "false" | "True" | "False") {
        return true;
    }
    let s = strip_edge_underscores(s);
    !s.is_empty() && (s.split('.').all(is_wordy_ident_segment) || s.split('_').all(is_wordy_ident_segment))
}

// generic ルールが値として許す文字 (`[A-Za-z0-9+/=_.\-!@#$%^&*~?\\]` 相当) か
fn is_generic_value_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(b, b'/' | b'+' | b'=' | b'_' | b'.' | b'-' | b'!' | b'@' | b'#' | b'$' | b'%' | b'^' | b'&' | b'*' | b'~' | b'?' | b'\\')
}

// 値を generic として検出する基準 (最小長 16 + 文字クラス + weak 除外 + エントロピー) を満たすか
fn meets_generic_value_criteria(value: &str, threshold: f64) -> bool {
    value.chars().count() >= 16
        && value.bytes().all(is_generic_value_byte)
        && !is_weak_value(value)
        && shannon_entropy(value) >= threshold
}

// 代入先 (RHS) に generic 基準を満たす秘密らしいリテラルがあるか。型注釈の抑止は
// この判定で裏返し、クォートなしの秘密らしいトークンも漏らさない
fn rhs_has_secret_like_literal(rhs: &str, threshold: f64) -> bool {
    let b = rhs.as_bytes();
    let mut i = 0usize;
    let mut depth = 0i32;
    // 括弧・角括弧・波括弧の内側にあるクォートなしトークン (`Some(SECRET)`, `[SECRET]` 等) の開始位置。
    // 深さ 0 の後続トークン (コメントや後続コード) は対象外とし、空白あり形の先頭トークン判定と揃える。
    let mut tok_start: Option<usize> = None;
    while i < b.len() {
        if is_generic_value_byte(b[i]) {
            if depth > 0 && tok_start.is_none() {
                tok_start = Some(i);
            }
            i += 1;
            continue;
        }
        if let Some(start) = tok_start.take() {
            let cand = rhs[start..i].trim_end_matches('.');
            if meets_generic_value_criteria(cand, threshold) && !is_wordy_ident(cand) {
                return true;
            }
        }
        match b[i] {
            b'"' | b'\'' | b'`' => {
                let q = b[i];
                let start = i + 1;
                let mut j = start;
                while j < b.len() && b[j] != q {
                    if b[j] == b'\\' && q != b'`' {
                        j += 1;
                    }
                    j += 1;
                }
                if j >= b.len() {
                    // 閉じクォートなし (コメント中のアポストロフィ等) は読み飛ばして走査を続ける
                    i = start;
                } else {
                    if meets_generic_value_criteria(&rhs[start..j], threshold) {
                        return true;
                    }
                    i = j + 1;
                }
            }
            b'(' | b'[' | b'{' => {
                depth += 1;
                i += 1;
            }
            b')' | b']' | b'}' => {
                depth -= 1;
                if depth < 0 {
                    break;
                }
                i += 1;
            }
            b',' | b';' if depth == 0 => break,
            _ => i += 1,
        }
    }
    if let Some(start) = tok_start {
        let cand = rhs[start..].trim_end_matches('.');
        if meets_generic_value_criteria(cand, threshold) && !is_wordy_ident(cand) {
            return true;
        }
    }
    let trimmed = rhs.trim_start();
    let cand_len = trimmed.bytes().take_while(|c| is_generic_value_byte(*c)).count();
    if cand_len == 0 {
        return false;
    }
    let cand = trimmed[..cand_len].trim_end_matches('.');
    meets_generic_value_criteria(cand, threshold) && !is_wordy_ident(cand)
}

// union 型の後尾 (`| None = ...`) から代入の RHS を取る。注釈の範囲を出る区切り
// (`,` / `;` / `:` / 対応する閉じ括弧) が代入より前に来たら代入なしとして None を返す
fn union_assignment_rhs(tail: &str) -> Option<&str> {
    let mut depth = 0i32;
    for (i, &c) in tail.as_bytes().iter().enumerate() {
        match c {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => {
                if depth == 0 {
                    return None;
                }
                depth -= 1;
            }
            b',' | b';' | b':' if depth == 0 => return None,
            b'=' if depth == 0 => {
                if tail.as_bytes().get(i + 1) == Some(&b'=') {
                    return None;
                }
                return Some(&tail[i + 1..]);
            }
            _ => {}
        }
    }
    None
}

// Python / TypeScript 等の型注釈 (`key: TypeName = ...` / `key: TypeName | ...`) の型名か。
// 代入先が秘密らしいリテラルの場合は型名を抑止しない (SS-5 の fail-open 防止)
fn is_query_start(s: &str) -> bool {
    let Some(rest) = s.strip_prefix('?') else { return false };
    let name = rest.bytes().take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-')).count();
    name > 0 && rest[name..].starts_with('=')
}

fn is_type_annotation_ctx(value: &str, key_val_sep: &str, after_val: &str, threshold: f64) -> bool {
    if !key_val_sep.contains(':') || key_val_sep.contains('=') {
        return false;
    }
    // 空白なしの `TypeName=None` はクォートなし値の取り込みで `=RHS` まで値側に入るため最初の `=` で分ける
    let (type_name, embedded_rhs) = match value.split_once('=') {
        Some((t, r)) => (t, Some(r)),
        None => (value, None),
    };
    if !(is_pascal_word_ident(type_name)
        && type_name.as_bytes().first().is_some_and(|b| b.is_ascii_uppercase())
        && type_name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && type_name.bytes().filter(|b| b.is_ascii_lowercase()).count() >= 2)
    {
        return false;
    }
    if let Some(rhs) = embedded_rhs {
        if rhs_has_secret_like_literal(rhs, threshold) {
            return false;
        }
        // `Type==...` は比較であり代入ではないため抑止しない (空白あり形が `==` を
        // 代入として扱わないのと揃え、検出側に倒す)
        if rhs.starts_with('=') {
            return false;
        }
        if after_val.trim_start().is_empty() {
            return true;
        }
        // 値に取り込まれなかった後尾 (空白込みの `= None` 等) は通常の代入として続けて判定する。
        // `=` が型名側で消費済みの場合は後尾がクォートそのものから始まる (`TypeName="..."`)
        if after_val.trim_start().starts_with(['"', '\'', '`']) {
            return !rhs_has_secret_like_literal(after_val.trim_start(), threshold);
        }
        if !after_val.trim_start().starts_with('|') && !after_val.trim_start().starts_with('=') {
            // `Type= 値` の後尾全体を、空白あり形と同じ RHS ゲートで判定する
            // (中身を見ずに抑止すると裸値や `Some(...)` 内のクォート入りリテラルが素通りするため)
            return !rhs_has_secret_like_literal(after_val, threshold);
        }
    }
    let after_trimmed = after_val.trim_start();
    if after_trimmed.starts_with('=') && !after_trimmed.starts_with("==") {
        return !rhs_has_secret_like_literal(&after_trimmed[1..], threshold);
    }
    if after_trimmed.starts_with('|') {
        return match union_assignment_rhs(after_trimmed) {
            Some(rhs) => !rhs_has_secret_like_literal(rhs, threshold),
            None => !rhs_has_secret_like_literal(after_trimmed, threshold),
        };
    }
    // 値に `=RHS` を取り込んで安全だった場合のみここに来る (embedded_rhs なしでは従来どおり抑止しない)
    embedded_rhs.is_some()
}

fn is_non_secret_generic_value(
    key: &str,
    value: &str,
    is_unquoted: bool,
    key_val_sep: &str,
    after_val: &str,
    threshold: f64,
) -> bool {
    if is_malformed_datadog_api_hex(key, value)
        || is_canonical_aws_doc_value(value)
        || (is_aws_secret_key_name(key) && is_aws_doc_example_secret_value(value))
        || (is_aws_session_token_name(key) && is_aws_doc_example_session_value(value))
    {
        return true;
    }
    // パス形はリソース参照キー (secret_id 等) または標準 OS ファイルパス (/etc/.../*.key 等) のみ除外し、
    // password = "word/word/word/word" のようなスラッシュ区切りパスワードは除外しない
    if is_path_like_value(value) && (is_resource_ref_key(key) || is_os_file_path(value)) {
        return true;
    }
    if !is_unquoted {
        return false;
    }
    // 型注釈 (`token: OptionalSecurityToken = None`) の型名。代入先が秘密らしいリテラルの
    // 場合は抑止せず、注釈の外にある PascalCase の値も識別子とは限らないため除外しない
    // (検知漏れを作らない)。
    if is_type_annotation_ctx(value, key_val_sep, after_val, threshold) {
        return true;
    }
    // 非クォートのドット区切り属性参照 (例: process.env.OPENAI_API_KEY, config.database.admin_pw)
    if value.contains('.') {
        let mut segs = value.split('.');
        let Some(first) = segs.next() else { return false };
        if is_lower_word_seg(first) {
            let mut count = 1usize;
            let mut all_ident = true;
            for seg in segs {
                count += 1;
                if !(is_env_name(seg) || is_lower_word_seg(seg) || is_camel_word_seg(seg)) {
                    all_ident = false;
                    break;
                }
            }
            if count >= 2 && all_ident {
                return true;
            }
        }
    }
    // 非クォートの全小文字 snake_case 識別子 (例: current_auth_token)
    value.contains('_')
        && !value.starts_with('_')
        && !value.ends_with('_')
        && value.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
}

fn generic_check(threshold: f64) -> Check {
    Box::new(move |c, line| {
        let key = group(c, 1);
        if is_non_secret_key(key) {
            return None;
        }
        let is_unquoted = c.get(5).is_some();
        let val_m = generic_value_match(c);
        let value = val_m.map_or("", |m| m.as_str());
        let key_val_sep = match (c.get(1), val_m) {
            (Some(km), Some(vm)) => &line[km.end()..vm.start()],
            _ => "",
        };
        let after_val = val_m.map_or("", |vm| &line[vm.end()..]);
        if is_non_secret_generic_value(key, value, is_unquoted, key_val_sep, after_val, threshold) {
            return None;
        }
        assigned_value(value, threshold)
    })
}

fn rule(class: &'static str, id: &'static str, pattern: &str, check: Check) -> Rule {
    Rule { class, id, re: re(pattern), check }
}

/// 行内の `rest` の直後が `/<prefix>` の CIDR 表記か。範囲の記述は実環境の識別子ではない。
/// 単一ホストを指す /32 (IPv4) と /128 (IPv6) だけは通常のアドレスとして扱う。
/// これが無いと、予約レンジを説明する文書やコード内の 2000::/3 のような記述を自分自身の gate が撃つ。
fn is_network_notation(cidr: &Regex, rest: &str, full_bits: u32) -> bool {
    let Ok(Some(m)) = cidr.captures(rest) else { return false };
    m.get(1).is_some_and(|d| {
        let mut chars = d.as_str().chars();
        // 先頭ゼロの複数桁 (/00, /08 等) は有効な CIDR 表記ではない
        if chars.next().is_some_and(|c| nd_value(c) == 0) && chars.next().is_some() {
            return false;
        }
        d.as_str().chars().fold(0u32, |a, c| a * 10 + nd_value(c)) < full_bits
    })
}

fn before_of<'a>(c: &Captures<str>, line: &'a str) -> &'a str {
    &line[..c.get(0).map_or(0, |m| m.start())]
}

fn rest_of<'a>(c: &Captures<str>, line: &'a str) -> &'a str {
    &line[c.get(0).map_or(line.len(), |m| m.end())..]
}

const EMAIL_PATTERN: &str = r"(?<![A-Za-z0-9._%+-])([A-Za-z0-9._%+-]+)@([A-Za-z0-9.-]+\.[A-Za-z]{2,})";

pub fn build(entropy: &Entropy) -> Vec<Rule> {
    let ent = |key: &str, default: f64| entropy.get(key, default);
    let cidr = Rc::new(re(r"^/(\d{1,3})(?![\dA-Za-z_/?#%&=+~-]|\.[0-9A-Za-z_/-])"));
    let (cidr4, cidr6) = (cidr.clone(), cidr);

    let mac_check: Check = Box::new(|c, _| check_mac(group(c, 1)).then(|| group(c, 1).to_string()));
    // 数字だけの 6 グループは日時 (yy-mm-dd-hh-mm-ss) や連番と区別できない。
    // 実 MAC が a-f を 1 文字も含まない確率は (10/16)^12 で 0.4% 程度なので、そこは取りこぼす
    let mac_hyphen_check: Check = Box::new(|c, _| {
        let v = group(c, 1);
        (v.chars().any(|x| matches!(x, 'A'..='F' | 'a'..='f')) && check_mac(v)).then(|| v.to_string())
    });
    let ipv4_check: Check = Box::new(move |c, line| {
        ((is_url_host(before_of(c, line)) || !is_network_notation(&cidr4, rest_of(c, line), 32)) && check_ipv4(group(c, 1)))
            .then(|| group(c, 1).to_string())
    });
    let ipv6_check: Check = Box::new(move |c, line| {
        (!is_network_notation(&cidr6, rest_of(c, line), 128) && check_ipv6(group(c, 1))).then(|| group(c, 1).to_string())
    });
    let email_check: Check = Box::new(|c, line| {
        let (local, domain) = (group(c, 1), group(c, 2));
        let before = before_of(c, line);
        let rest = rest_of(c, line);
        (check_email(local, domain, before, rest) && !is_url_userinfo_credential(before, local))
            .then(|| format!("{local}@{domain}"))
    });
    let url_userinfo_check: Check = Box::new(|c, line| {
        let (local, domain) = (group(c, 1), group(c, 2));
        let before = before_of(c, line);
        let rest = rest_of(c, line);
        // 秘密部 (local) のみを返し、MASKED_CLASSES 経由の mask_prefix に伏せ字を一元化する。
        // パスワード内に `@` を含む非標準形でも domain 断片を値に混ぜない。
        (check_email(local, domain, before, rest) && is_url_userinfo_credential(before, local))
            .then(|| local.to_string())
    });
    let arn_account: Check = Box::new(|c, _| check_aws_account(group(c, 1)).then(|| group(c, 1).to_string()));
    let sas: Check = Box::new(|c, line| {
        // `[?&]s[vper]=`
        let has_sig_param = line.as_bytes().windows(4).any(|w| {
            matches!(w[0], b'?' | b'&') && w[1] == b's' && matches!(w[2], b'v' | b'p' | b'e' | b'r') && w[3] == b'='
        });
        (has_sig_param || line.contains("core.windows.net")).then(|| group(c, 1).to_string())
    });

    vec![
        // --- net-* ---
        rule(
            "net-mac",
            "mac",
            r"(?<![0-9A-Fa-f:])((?:[0-9A-Fa-f]{1,2}:){5}[0-9A-Fa-f]{1,2})(?![0-9A-Fa-f:])",
            mac_check,
        ),
        rule(
            "net-mac",
            "mac",
            r"(?<![0-9A-Fa-f:-])((?:[0-9A-Fa-f]{2}-){5}[0-9A-Fa-f]{2})(?![0-9A-Fa-f:-])",
            mac_hyphen_check,
        ),
        rule("net-ipv4", "ipv4", r"(?<![0-9A-Za-z.\-])((?:\d{1,3}\.){3}\d{1,3})(?![0-9A-Za-z.\-])", ipv4_check),
        rule(
            "net-ipv6",
            "ipv6",
            r"(?<![0-9A-Za-z:.])((?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?:%[0-9A-Za-z]+)?)(?![0-9A-Za-z:.])",
            ipv6_check,
        ),
        // --- email / credential (url-userinfo) ---
        // email と url-userinfo は同じパターンを共有し、is_url_userinfo_credential で排他に振り分ける。
        // 探索上限エラー時は credential 側 (url-userinfo) が PROTECTED / MASKED のまま発火する (fail-closed)。
        rule(
            "email",
            "email",
            EMAIL_PATTERN,
            email_check,
        ),
        rule(
            "credential",
            "url-userinfo",
            EMAIL_PATTERN,
            url_userinfo_check,
        ),
        // --- credential (高信頼プレフィックス層) ---
        rule("credential", "aws-akid", r"(?<![A-Z0-9])(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}(?![A-Z0-9])", plain()),
        rule("credential", "gh-token", r"(?<![A-Za-z0-9_])gh[pousr]_[A-Za-z0-9]{36,255}", plain()),
        rule("credential", "gh-pat", r"github_pat_[0-9a-zA-Z_]{82}", plain()),
        rule("credential", "slack", r"xox[abprs]-[0-9A-Za-z-]{10,}", plain()),
        rule("credential", "llm-key", r"(?<![A-Za-z0-9_-])sk-(?:ant-)?[A-Za-z0-9_-]{20,}", plain()),
        rule("credential", "stripe", r"(?<![A-Za-z0-9_])(?:sk|rk)_(?:live|test)_[0-9a-zA-Z]{20,}", plain()),
        rule(
            "credential",
            "pem",
            r"(?:-----BEGIN(?: [A-Z0-9]+(?:-[A-Z0-9]+)*)* PRIVATE KEY(?: BLOCK)?-----|---- BEGIN(?: [A-Z0-9]+(?:-[A-Z0-9]+)*)* PRIVATE KEY(?: BLOCK)? ----)",
            plain(),
        ),
        // PuTTY 秘密鍵ファイル (.ppk) の先頭ヘッダ行 (format version 1/2/3)。
        // 公開鍵のみの行 (`Public-Lines:`) や単語 `PuTTY` 単独、アルゴリズム名の無い表記は対象外とし、
        // 実ヘッダと同じ厳密な大文字小文字で `<ver>: <alg>` まで照合する。
        // 接頭辞が十分に長いため直前境界は置かない (diff の `-` 行頭でも検出するため)。
        rule("credential", "putty-key", r"PuTTY-User-Key-File-[123]:[ \t]+[A-Za-z0-9-]+", plain()),
        // age 秘密鍵: `AGE-SECRET-KEY-1` + 大文字 Bech32 58 文字、または全小文字形。
        // 公開鍵 (`age1` + 小文字 Bech32) や大文字・小文字の混在表記は対象外とする。
        // 接頭辞が十分に長いため直前境界は置かない (JSON 等の `\n` 直後や diff の `-` 行頭でも検出するため)。
        // 直後の境界で 59 文字以上の過長トークンを除外する (57/58/59 境界)。
        rule(
            "credential",
            "age-secret-key",
            r"(?:AGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58}|age-secret-key-1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{58})(?![A-Za-z0-9])",
            plain(),
        ),
        rule(
            "credential",
            "jwt",
            r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
            plain(),
        ),
        rule("credential", "npm", r"(?<![A-Za-z0-9_])npm_[A-Za-z0-9]{36}(?![A-Za-z0-9])", plain()),
        // Dynatrace: prefix . 公開部 24 桁 . 秘密部 64 桁。c01 / s01 以外の prefix (s02 / s06 / s16 等) も同じ形に含める。
        // 桁数の同形は公式 docs の s01 でだけ確認している
        rule(
            "credential",
            "dynatrace",
            r"(?<![A-Za-z0-9_])dt0[cs]\d{2}\.[A-Z0-9]{24}\.[A-Z0-9]{64}(?![A-Za-z0-9])",
            plain(),
        ),
        // Datadog: API key は 32 桁 / application key は 40 桁の小文字 16 進。キー名で縛り、桁数が合わない値は撃たない。
        // キー名は環境変数 (DD_API_KEY / DATADOG_API_KEY / DD_APP_KEY / DD_APPLICATION_KEY) と、HTTP header の DD-API-KEY。
        // header 名だけ大文字小文字を問わない (HTTP の仕様)。環境変数名は大文字固定なので (?i) を掛けない。
        // header の DD-APPLICATION-KEY は、下の `application[_-]?key` の枝が既に拾う
        rule(
            "credential",
            "datadog-api-key",
            concat!(
                r#"(?<![A-Za-z0-9_])(?:DD_API_KEY|DATADOG_API_KEY|(?i:DD-AP[i<X>]-KEY))"#,
                r#"["']?[<S>]*[:=][<S>]*["']?([0-9a-f]{32})(?![0-9a-f])"#
            ),
            assigned(1, ent("datadog", 3.0)),
        ),
        rule(
            "credential",
            "datadog-app-key",
            concat!(
                r#"(?<![A-Za-z0-9_])(?:DD_APP(?:LICATION)?_KEY|(?i:appl[i<X>]cat[i<X>]on[_-]?key))["']?[<S>]*[:=][<S>]*["']?"#,
                r"([0-9a-f]{40})(?![0-9a-f])"
            ),
            assigned(1, ent("datadog", 3.0)),
        ),
        // Splunk HEC: `Authorization: Splunk <GUID>`。GUID だけでは tenant id 等と区別できないので header 形に限る
        rule(
            "credential",
            "splunk-hec",
            concat!(
                r#"(?i:author[i<X>]zat[i<X>]on)["']?[<S>]*[:=][<S>]*["']?Splunk[<S>]+"#,
                r"([0-9A-Fa-f]{8}-(?:[0-9A-Fa-f]{4}-){3}[0-9A-Fa-f]{12})(?![0-9A-Fa-f])"
            ),
            assigned(1, ent("splunk-hec", 2.5)),
        ),
        // --- credential (汎用代入層。代入形 + 最小長 16 + エントロピー + weak 除外で締める) ---
        rule(
            "credential",
            "generic",
            concat!(
                r"(?i)(?<![A-Za-z0-9_<X>-])(?:--?)?(?=[A-Za-z<X>])",
                r#"(?=[A-Za-z0-9_<X>-]{4,96}["']?[<S>]*(?::=(?!=)|[:=](?!=)))"#,
                r"((?:[A-Za-z0-9_<X>-]{0,47}(?:password|passwd|secret|token|ap[i<X>][_-]?key|access[_-]?key)|",
                r"(?:[A-Za-z0-9_<X>-]{0,46}(?:[_-]|(?<=(?-i:[a-z]))(?=(?-i:[A-Z]))))?pass)",
                r"(?:(?![A-Za-z0-9_<X>-])|(?=[0-9_-])|(?<=(?-i:[a-z]))(?=(?-i:[A-Z])))",
                r"(?>[A-Za-z0-9_<X>-]{0,32}))",
                r#"["']?[<S>]*(?::=(?!=)|[:=](?!=))[<S>]*"#,
                r#"(?:"([A-Za-z0-9+/=_.\-!@#$%^&*~?\\<X>]{16,})"|"#,
                r#"'([A-Za-z0-9+/=_.\-!@#$%^&*~?\\<X>]{16,})'|"#,
                r#"`([A-Za-z0-9+/=_.\-!@#$%^&*~?\\<X>]{16,})`|"#,
                r#"([A-Za-z0-9+/=_.\-!@#$%^&*~?\\<X>]{16,})(?=[<S>"'`|]|$))"#
            ),
            generic_check(ent("generic", 3.0)),
        ),
        // --- cloud-credential: GCP ---
        rule(
            "cloud-credential",
            "gcp-sa-json",
            r#""type"[<S>]*:[<S>]*"service_account"|"private_key_id"[<S>]*:[<S>]*"[0-9a-f]{40}""#,
            plain(),
        ),
        rule("cloud-credential", "gcp-api-key", r"(?<![A-Za-z0-9_-])AIza[0-9A-Za-z_-]{35}(?![A-Za-z0-9_-])", plain()),
        rule("cloud-credential", "gcp-oauth-sec", r"GOCSPX-[A-Za-z0-9_-]{28}", plain()),
        // OAuth access token。`ya29.c.` のように内部に `.` を持つ形があるので文字クラスに含める
        rule("cloud-credential", "gcp-oauth-token", r"(?<![A-Za-z0-9_-])ya29\.[A-Za-z0-9._-]{20,}", plain()),
        rule("cloud-credential", "gcp-refresh", r"(?<![A-Za-z0-9/])1//0[A-Za-z0-9_-]{30,}", plain()),
        // --- cloud-credential: AWS ---
        rule(
            "cloud-credential",
            "aws-secret-key",
            concat!(
                r"(?i)aws[_-]?(?:secret|pr[i<X>]vate)[_-]?(?:access[_-]?)?key",
                r#"["']?[<S>]*[:=][<S>]*["']?([A-Za-z0-9/+=<X>]{40})(?![A-Za-z0-9/+=<X>])"#
            ),
            assigned_unless(1, ent("aws-secret-key", 4.0), |c, line, v| {
                has_non_alnum_leading_boundary(c, line) && is_aws_doc_example_secret_value(v)
            }),
        ),
        // STS / IAM の XML レスポンス。値は別行になり得るが行単位走査なので同一行の形だけ拾う。
        // JSON の "SecretAccessKey" は対象外 (同じ応答の AccessKeyId を aws-akid が止めるため、指示も XML のみ)
        rule(
            "cloud-credential",
            "aws-secret-xml",
            r"<SecretAccessKey>([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])",
            assigned_unless(1, ent("aws-secret-key", 4.0), |_, _, v| is_aws_doc_example_secret_value(v)),
        ),
        rule(
            "cloud-credential",
            "aws-session-token",
            concat!(
                r"(?i)aws[_-]?sess[i<X>]on[_-]?token",
                r#"["']?[<S>]*[:=][<S>]*["']?([A-Za-z0-9/+=<X>]{100,})"#
            ),
            assigned_unless(1, ent("aws-session-token", 3.5), |c, line, v| {
                has_non_alnum_leading_boundary(c, line) && is_aws_doc_example_session_value(v)
            }),
        ),
        rule("cloud-credential", "aws-arn-acct", r"arn:aws[a-z-]*:[a-z0-9-]*:[a-z0-9-]*:([0-9]{12}):", arn_account),
        // --- cloud-credential: Azure ---
        rule("cloud-credential", "azure-storage", r"AccountKey=[A-Za-z0-9+/=]{80,}", plain()),
        rule("cloud-credential", "azure-sas", r"[?&]sig=([A-Za-z0-9%+/=]{40,})", sas),
        rule(
            "cloud-credential",
            "azure-client-secret",
            concat!(
                r"(?i)(?:azure|arm)[_-]?cl[i<X>]ent[_-]?secret",
                r#"["']?[<S>]*[:=][<S>]*["']?([A-Za-z0-9._~<X>-]{32,44})"#
            ),
            assigned(1, ent("azure-client-secret", 3.5)),
        ),
        rule(
            "cloud-credential",
            "azure-adv2",
            r"(?<![A-Za-z0-9_~.-])[A-Za-z0-9_~.-]{3}8Q~[A-Za-z0-9_~.-]{34}(?![A-Za-z0-9_~.-])",
            plain(),
        ),
        // --- db-credential ---
        rule(
            "db-credential",
            "url",
            concat!(
                r"(?i)(?<![A-Za-z0-9+.\-<X>])(?:postgresql|postgres|mysql|mar[i<X>]adb|mongodb\+srv|mongodb|",
                r"red[i<X>]ss|red[i<X>]s|amqps|amqp|cl[i<X>]ckhouse|cockroachdb|mssql|sqlserver)",
                r"(?:\+[A-Za-z0-9._<X>-]+)?://",
                r#"[^:@/<S>"']{0,64}:([^@/<S>"']{6,})@"#
            ),
            // `host:5432?query=a@b` はポートの直後にクエリが続く形で、userinfo ではない。
            // `?` `#` を文字クラスから外すと生の `?` を含む実パスワードを取りこぼすので、先頭が `<ポート>[?#]` の値だけ除く
            Box::new(|c, _| {
                let v = group(c, 1);
                let digits = v.bytes().take_while(u8::is_ascii_digit).count();
                // 実パスワードが数字始まりで `?` を含む場合に備え、`?name=` の形まで見たときだけ除く (上限: `2?ab=…` 形のパスワードは取りこぼす)
                if (1..=5).contains(&digits) && is_query_start(&v[digits..]) {
                    return None;
                }
                assigned_value(v, 2.0)
            }),
        ),
        rule(
            "db-credential",
            "jdbc",
            r#"(?i)jdbc:[a-z0-9<X>]+://[^<S>"']*[?&;](?:password|pwd)=([^<S>&;"']{6,})"#,
            assigned(1, ent("db", 2.0)),
        ),
        rule(
            "db-credential",
            "env",
            concat!(
                r"(?<![A-Za-z0-9_])(?:PGPASSWORD|MYSQL_PWD|MYSQL_ROOT_PASSWORD|MARIADB_PASSWORD|",
                r"POSTGRES_PASSWORD|MONGO_INITDB_ROOT_PASSWORD|REDIS_PASSWORD|DB_PASSWORD|",
                r#"DATABASE_PASSWORD|MSSQL_SA_PASSWORD)[<S>]*=[<S>]*["']?([^<S>"']{6,})"#
            ),
            assigned(1, ent("db", 2.0)),
        ),
    ]
}

/// policy の `custom_terms` から `custom-terms/term` のルールを作る。
///
/// 語は正規表現ではなくリテラルとして扱う。ASCII 英字だけを `[aA]` の形に開いて
/// 大文字小文字を畳み (Unicode の畳み込みはしない)、前後が `[A-Za-z0-9]` でない位置だけを拾う。
/// 値は行中で一致した部分文字列そのもの (エントロピー判定はしない)。
pub fn custom_terms(terms: &[String]) -> Vec<Rule> {
    terms
        .iter()
        .map(|term| {
            let mut pattern = String::from(r"(?<![A-Za-z0-9])");
            for c in term.chars() {
                if c.is_ascii_alphabetic() {
                    pattern.push('[');
                    pattern.push(c.to_ascii_lowercase());
                    pattern.push(c.to_ascii_uppercase());
                    pattern.push(']');
                } else {
                    if matches!(c, '\\' | '.' | '+' | '*' | '?' | '(' | ')' | '|' | '[' | ']' | '{' | '}' | '^' | '$') {
                        pattern.push('\\');
                    }
                    pattern.push(c);
                }
            }
            pattern.push_str(r"(?![A-Za-z0-9])");
            rule("custom-terms", "term", &pattern, plain())
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules() -> Vec<Rule> {
        build(&Entropy::from_policy(None).unwrap())
    }

    #[test]
    fn ルール表は_38_本で_id_の並びが一致する() {
        let ids: Vec<_> = rules().iter().map(|r| r.id).collect();
        assert_eq!(ids.len(), 38);
        assert_eq!(&ids[..6], ["mac", "mac", "ipv4", "ipv6", "email", "url-userinfo"]);
        assert_eq!(&ids[12..16], ["pem", "putty-key", "age-secret-key", "jwt"]);
        assert_eq!(&ids[16..21], ["npm", "dynatrace", "datadog-api-key", "datadog-app-key", "splunk-hec"]);
        assert_eq!(&ids[35..], ["url", "jdbc", "env"]);
    }

    #[test]
    fn nd_value_は全角やインド系の数字も_0_から_9_に直す() {
        assert_eq!(nd_value('7'), 7);
        assert_eq!(nd_value('\u{FF13}'), 3);
        assert_eq!(nd_value('\u{0669}'), 9);
        assert_eq!(nd_value('\u{096F}'), 9);
        assert_eq!(nd_value('\u{1D7FF}'), 9);
    }

    #[test]
    fn is_global_は_ipaddress_の予約レンジと例外に従う() {
        let v4 = |s: &str| is_global4(u32::from(s.parse::<Ipv4Addr>().unwrap()));
        assert!(v4("8.8.8.8") && v4("192.0.0.9") && v4("192.0.0.10"));
        assert!(!v4("192.0.0.8") && !v4("192.0.0.11") && !v4("100.64.0.1") && !v4("10.0.0.1") && !v4("255.255.255.255"));
        assert!(check_ipv6("2606:4700:4700::1111") && check_ipv6("2001:3::1") && check_ipv6("2001:1::1"));
        assert!(!check_ipv6("2001:db8::1") && !check_ipv6("2001:1::3") && !check_ipv6("3fff::1") && !check_ipv6("fe80::1%eth0"));
    }

    #[test]
    fn mac_と_aws_account_と_email_の判定() {
        assert!(check_mac("a4:83:e7:11:22:33") && check_mac("A4-83-E7-11-22-33"));
        assert!(!check_mac("01:00:5e:00:00:01") && !check_mac("00:00:5e:00:53:01") && !check_mac("0:0:0:0:0:0"));
        assert!(!check_aws_account("123456789012") && !check_aws_account("111122223333") && check_aws_account("493827160529"));
        assert!(!check_email("git", "GitHub.com", "", "") && !check_email("a", "b.io", "", "") && check_email("alice", "corp.io", "", ""));
        assert!(check_email("alice", "corp.io", "", ":s3cr3t") && check_email("alice", "corp.io", "", ": x"));
        assert!(check_email("alice", "corp.io", "", ":8080/api"));
        assert!(check_email("alice", "corp.io", "", ":8080/org/repo.git") && check_email("alice", "corp.io", "", ":.git"));
        assert!(check_email("alice", "corp.io", "", ":P4ss/w0rd;99!") && check_email("alice", "corp.io", "", ":*;P4ssw0rd!"));
        assert!(check_email("s3cr3t", "corp.io", "https://alice:", ":/api/v1"));
        assert!(!check_email("alice", "corp.io", "", ":owner/repo") && !check_email("alice", "corp.io", "", ":/srv/repo"));
        assert!(!check_email("alice", "corp.io", "", ":~/repo") && !check_email("alice", "corp.io", "", ":repo.git"));
        assert!(!check_email("git", "corp.io", "ssh://", ":2222/owner/repo"));
        assert!(check_email("s3cr3t", "corp.io", "ssh://alice:", ":2222/owner/repo"));
        assert!(is_url_host("https://") && is_url_host("https://alice:s3cr3t@") && is_url_host("redis://:pw@"));
        assert!(!is_url_host("https://example.com/cidr/") && !is_url_host("//") && !is_url_host("https://example.com?a@"));
        assert!(!check_email("git", "github.com", "https://docs.corp.io/?remote=", ":owner/repo"));
        assert!(!check_email("git", "github.com", "https://docs.corp.io?remote=", ":owner/repo"));
        assert!(!check_email("git", "github.com", "https://docs.corp.io#remote=", ":owner/repo"));
        assert!(!check_email("git", "github.com", "https://docs.corp.io/remote/", ":owner/repo"));
        assert!(!check_email("git", "git.example-corp.io", "https://docs.corp.io/?remote=", ":owner/repo"));
        assert!(!check_email("git", "git.example-corp.io", "https://docs.corp.io/?src=", ":owner/repo"));
        assert!(!check_email("git", "git.example-corp.io", "https://docs.corp.io/remote/", ":owner/repo"));
        assert!(!check_email("git", "git.example-corp.io", "https://docs.corp.io/#remote=", ":owner/repo"));
        assert!(!check_email("deploy", "host.example-corp.io", "https://docs.corp.io/?remote=", ":/srv/app/conf"));
        assert!(!check_email("git", "git.example-corp.io", "HTTPS://docs.corp.io/?remote=", ":owner/repo"));
        assert!(!check_email("git", "corp.example-prod.io", "SSH://", ":2222/owner/repo"));
        assert!(!check_email("git", "corp.example-prod.io", "Git+SSH://", ":2222/owner/repo"));
        assert!(!check_email("git", "corp.example-prod.io", "ssh://", "/owner/repo"));
        assert!(!check_email("git", "git.example-corp.io", "https://a.io/?u=https://docs.corp.io/?remote=", ":owner/repo"));
        assert!(!check_email("git", "corp.example-prod.io", "https://docs.corp.io/?u=ssh://", ":2222/owner/repo"));
        assert!(check_email("s3cr3t", "corp.example-prod.io", "https://alice:", ":/api/v1"));
        assert!(check_email("s3cr3t", "corp.example-prod.io", "ssh://a.io/?u=https://alice:", ":/api/v1"));
        assert!(check_email("alice", "corp.io", "https://example.com/?next=", ""));
        assert!(check_email("alice", "corp.io", "https://docs.corp.io/?u=mailto:", ":owner/repo"));
        assert!(check_email("alice+ops", "corp.io", "https://docs.corp.io/?u=", ":owner/repo"));
        assert!(!check_email("git", "github.com", "https://", ":443/org/repo.git"));
        assert!(check_email("secretpass", "github.com", "https://alice:", ":443/org/repo.git"));
        assert!(check_email("git", "github.com", "https://alice:", ":443/org/repo.git"));
        assert!(check_email("s3cr3t", "github.com", "https://:", ":443/org/repo.git"));
        assert!(check_email("pw2", "corp.io", "https://alice:pw1:", ":8080/org/repo.git"));
        assert!(!is_url_userinfo_password("") && !is_url_userinfo_password("https://") && !is_url_userinfo_password("mailto:alice:"));
        assert!(is_url_userinfo_password("https://alice:") && is_url_userinfo_password("https://:") && is_url_userinfo_password("https://alice:pw1:"));
        assert!(!is_url_userinfo_password("https://docs.corp.io/?a=b:") && !is_url_userinfo_password("https://docs.corp.io?a=b:"));
        assert!(!is_url_userinfo_password("https://docs.corp.io#a=b:") && !is_url_userinfo_password("https://docs.corp.io/a:b:"));
        assert!(check_ipv6("::ffff:0808:0808") && check_ipv6("::FFFF:0808:0808"));
        assert!(!check_ipv6("::ffff:0a00:0001") && !check_ipv6("::ffff:7f00:0001"));
        assert!(!check_ipv6("::ffff:a9fe:0001") && !check_ipv6("::ffff:c0a8:0101"));
    }


    #[test]
    fn email_の_url_境界_1222() {
        // should 2: userinfo 内の sub-delims (`'` / `(`) で文脈が分断されず、パスワード部と判定される
        assert!(is_url_userinfo_password("https://o'brien:"));
        assert!(is_url_userinfo_password("https://alice:My("));
        assert!(is_url_userinfo_password("https://alice:My'"));
        // should 2: 認証付き URL の git@github.com は VCS 除外されず検出対象になる
        assert!(check_email("git", "github.com", "https://o'brien:", ":443/org/repo.git"));
        assert!(check_email("Str0ngPass", "corp.example-prod.io", "https://alice:My(", ":/org/repo.git"));
        // should 4: 先行 URL + 区切り後の通常 email は userinfo パスワードとみなさない
        assert!(!is_url_userinfo_password("[docs](https://docs.corp.io):"));
        assert!(!is_url_userinfo_password("https://docs.corp.io:8080,"));
        assert!(!is_url_userinfo_password("{url:https://docs.corp.io:443,email:"));
        // should 4: 先行 URL の直後の git@github.com は VCS 除外が効く
        assert!(!check_email("git", "github.com", "https://docs.corp.io,", ""));
        assert!(!check_email("git", "github.com", "[docs](https://docs.corp.io),", ""));
        // should 4: 先行 URL の直後の CIDR は URL ホストと誤認しない
        assert!(!is_url_host("https://docs.corp.io,a@"));
        // パスワード内の `)` (コロンより後ろ) は従来どおりパスワード部
        assert!(is_url_userinfo_password("https://alice:My)"));
        // should 3: 単一トークン userinfo は credential 形だけがマスク対象
        assert!(is_url_userinfo_token("https://", "glpat-AbCdEf1234567890"));
        assert!(is_url_userinfo_token("https://", "xSecretToken987654"));
        assert!(!is_url_userinfo_token("https://", "alice"));
        assert!(!is_url_userinfo_token("https://", "deploy-user-01"));
        assert!(!is_url_userinfo_token("https://alice:", "Str0ngPass"));
        // nit 3: パスワード内の `://` (非標準形) でも外側の userinfo で判定する
        assert!(is_url_userinfo_password("https://alice:foo://"));
        // cross-check fix round: ドットのないホストでも完結 URL + 区切りを authority と認めない
        assert!(!is_url_userinfo_password("https://localhost:8080,"));
        assert!(!check_email("git", "github.com", "https://localhost:8080,", ""));
        assert!(!is_url_host("https://localhost:8080,a@"));
        assert!(!is_url_userinfo_password("https://a.example-corp.io:8080','"));
        // 割り切り (authority_fragment_valid のコメント参照): 数字のみ+終端記号で始まるパスワード末尾は列挙・閉じ形を優先して authority 外とみなす
        assert!(!is_url_userinfo_password("https://alice:123,"));
        // fix round 1 (修正 2): ポート + 閉じ punctuation / 日本語句読点は authority 外、数字+英字始まりは authority 内
        assert!(!is_url_userinfo_password("[docs](https://docs.corp.io:8080):"));
        assert!(!is_url_userinfo_password("(https://docs.corp.io:8080),"));
        assert!(!is_url_userinfo_password("https://docs.corp.io:8080、"));
        assert!(!is_url_userinfo_password("https://docs.corp.io:8080。"));
        assert!(!is_url_userinfo_password("https://docs.corp.io:8080）"));
        assert!(!is_url_userinfo_password("https://docs.corp.io:8080」"));
        assert!(!is_url_userinfo_password("https://docs.corp.io:8080]"));
        assert!(!is_url_userinfo_password("https://docs.corp.io:8080}"));
        assert!(is_url_userinfo_password("https://alice:9xK2,"));
        // fix round 1 (修正 3): userinfo 文脈では短い local+短い先頭ラベルの除外を掛けない
        assert!(check_email("99", "db.corp.io", "https://alice:MyP4ss!", ""));
        assert!(!check_email("ab", "cd.io", "", ""));
        // fix round 1 (修正 4): UUID 形は credential/url-userinfo、非 UUID や通常ユーザ名は対象外
        assert!(is_url_userinfo_token("https://", "550e8400-e29b-41d4-a716-446655440000"));
        assert!(is_url_userinfo_token("https://", "550E8400-E29B-41D4-A716-446655440000"));
        assert!(!is_url_userinfo_token("https://", "550e8400-e29b-41d4-a716-44665544000"));
        assert!(!is_url_userinfo_token("https://", "550e8400-e29b-41d4-a716-4466554400000"));
        assert!(!is_url_userinfo_token("https://", "550e840-0e29b-41d4-a716-446655440000"));
        assert!(!is_url_userinfo_token("https://", "550e8400-e29b-41d4-a716-44665544000g"));
        assert!(!is_url_userinfo_token("https://", "deploy-user-01"));
        // cross-check fix round: 記号の後ろや先頭の `'` でもパスワード文脈を切らない
        assert!(is_url_userinfo_password("https://alice:p!'"));
        assert!(is_url_userinfo_password("https://user:'"));
        // cross-check fix round: パスワード領域の `]` は authority を無効化しない
        assert!(is_url_userinfo_password("https://alice:p]ss"));
        // cross-check fix round: 長い hex の単一トークンも credential 形
        assert!(is_url_userinfo_token("https://", "0123456789abcdef0123456789abcdef"));
        // 割り切り: 混在条件を満たす長いユーザ名も credential/url-userinfo 側 (fail-closed) に倒す
        assert!(is_url_userinfo_token("https://", "DeployUser2024x"));
        assert!(is_url_userinfo_credential("https://alice:", "s3cr3t"));
        assert!(is_url_userinfo_credential("https://", "glpat-AbCdEf1234567890"));
        assert!(!is_url_userinfo_credential("https://", "alice"));
        assert!(!is_url_userinfo_credential("mailto:", "alice"));
        assert!(!is_url_userinfo_credential("https://docs.corp.io/?email=", "alice"));
    }

    #[test]
    fn is_weak_value_はバックスラッシュ単体やランダム文字列途中のプレースホルダ語を除外しない() {
        // 単体バックスラッシュ (\m 等) や単発の \n / \r / \t は実パスワードとして残し、
        // 複数のリテラルエスケープ列 (\n, \r, \t) を含む 40 文字未満の値だけを除外する
        assert!(!is_weak_value(r"Xy9!kL\m2pQ7rS4t"));
        assert!(!is_weak_value(r"Xy9!kL\n2pQ7rS4t"));
        assert!(!is_weak_value(r"Xy9!kL\r2pQ7rS4t"));
        assert!(!is_weak_value(r"Xy9!kL\t2pQ7rS4t"));
        assert!(!is_weak_value(r"Xy9!kL\n2pQ7rS4tU6vW8xY0zA2bC4dE6fG8hI0jK2lM4nO6pQ8"));
        assert!(!is_weak_value(r"Xy9!kL\n2pQ7rS4t\t8uV0wX2yZ4aB6cD8eF0gH2iJ4kL6mN8oP0"));
        assert!(!is_weak_value(r"Xy9!kL\\n2pQ7rS4t\\n"));
        assert!(is_weak_value(r"foo\nbar\nbaz\nqux"));
        assert!(is_weak_value(r"foo\rbar\rbaz\rqux"));
        assert!(is_weak_value(r"foo\tbar\tbaz\tqux"));

        // `$` 始まりは変数展開 ($VAR, ${VAR}) のみを除外し、$ 始まり実パスワードは除外しない
        assert!(is_weak_value("$DB_PASSWORD"));
        assert!(is_weak_value("${SOME_VERY_LONG_ENV_VARIABLE_NAME_FOR_PROD}"));
        assert!(is_weak_value("<replace-with-very-long-placeholder-secret-value>"));
        assert!(!is_weak_value("$Xy9!kL2mP4qR6sT8"));
        assert!(!is_weak_value("$9xK2mP4qR6sT8uV0"));

        // my_ + ランダム文字列は除外しない一方、my_password 等 (中間語・ハイフン含む) は除外する
        assert!(!is_weak_value("my_9xK2mP4qR6sT8uV0"));
        assert!(!is_weak_value("9xK2_my_9xK2mP4q"));
        assert!(is_weak_value("my_password"));
        assert!(is_weak_value("my_secret_key"));
        assert!(is_weak_value("my_local_secret_val"));
        assert!(is_weak_value("my-secret-key-val"));

        // ランダム文字列の途中の部分一致 (片側のみ区切りの場合を含む) は除外しない
        assert!(!is_weak_value("9xK2example8mP4qR6"));
        assert!(!is_weak_value("9xK2_example8mP4qR6"));
        assert!(!is_weak_value("9xK2fake8mP4qR6sT"));
        assert!(is_weak_value("your_password_here_x"));
        assert!(is_weak_value("foo-example-bar"));
        assert!(is_weak_value("sample.secret.val"));
        assert!(is_weak_value("value-redacted-here"));
        assert!(is_weak_value("value-fake-here-xx"));
        assert!(is_weak_value("value-dummy-here-x"));
        assert!(is_weak_value("value-placeholder-x"));
        assert!(is_weak_value("value-removed-here"));
        assert!(is_weak_value("value-hidden-here-x"));

        // 39 文字までは部分一致プレースホルダを除外し、40 文字以上では除外しない (境界 39 / 40)
        assert!(is_weak_value("your_9xK2mP4qR6sT8uV0wX2yZ4aB6cD8eF0gH2"));
        assert!(!is_weak_value("your_9xK2mP4qR6sT8uV0wX2yZ4aB6cD8eF0gH2i"));
    }

    #[test]
    fn generic_のキー分割と非秘密判定() {
        assert_eq!(split_key_words("OPENAI_API_KEY"), vec!["openai", "api", "key"]);
        assert_eq!(split_key_words("myApiKey"), vec!["my", "api", "key"]);
        assert_eq!(split_key_words("secretKeyRef"), vec!["secret", "key", "ref"]);
        assert_eq!(split_key_words("secret_sha256"), vec!["secret", "sha256"]);
        assert!(is_non_secret_key("secretName"));
        assert!(is_non_secret_key("password_hash"));
        assert!(is_non_secret_key("token_endpoint_auth_method"));
        assert!(!is_non_secret_key("OPENAI_API_KEY"));
        assert!(!is_non_secret_key("secretKey"));

        // 識別子セグメント末尾の短い数字接尾辞 (admin_pw2, adminPw2) とランダム英数字トークンの区別
        assert!(is_lower_word_seg("admin_pw2"));
        assert!(is_lower_word_seg("oauth2"));
        assert!(is_lower_word_seg("s3_bucket"));
        assert!(is_camel_word_seg("adminPw2"));
        assert!(!is_lower_word_seg("a9f3e8c2d4b60175"));
        assert!(!is_lower_word_seg("abcdef1234567890"));
        assert!(!is_camel_word_seg("a9K2mP4qR6sT8uV0"));
        assert!(!is_camel_word_seg("abcdef1234567890"));
    }

    #[test]
    fn aws_example_と_datadog_hex_の構造判定() {
        // is_aws_b64_token: 末尾パディング ={0,2} のみ許可し、途中の '=' や "===" は拒否
        assert!(is_aws_b64_token("abc/+123="));
        assert!(is_aws_b64_token("abc/+123=="));
        assert!(!is_aws_b64_token("abc/+123==="));
        assert!(!is_aws_b64_token("abc=def"));
        assert!(!is_aws_b64_token("EXAMPLE/password=secret"));
        assert!(!is_aws_b64_token(""));
        assert!(!is_aws_b64_token("="));
        assert!(!is_aws_b64_token("=="));

        let sec = "aB3cD4eF5gH6iJ7kL8mNEXAMPLEqR1sT2uV3wX4y";
        assert!(is_aws_doc_example_secret_value(sec));
        assert!(is_aws_doc_example_secret_value("aB3cD4eF5gH6iJ7kL8mNEXAMPLEqR1sT2uV3wX=="));
        assert!(!is_aws_doc_example_secret_value("aB3cD4eF5gH6iJ7kL8mNexampleqR1sT2uV3wX4y"));
        // 境界 39 / 40 / 41 文字
        assert!(!is_aws_doc_example_secret_value("aB3cD4eF5gH6iJ7kL8mNEXAMPLEqR1sT2uV3wX4"));
        assert!(!is_aws_doc_example_secret_value("aB3cD4eF5gH6iJ7kL8mNEXAMPLEqR1sT2uV3wX4yz"));
        assert!(!is_aws_doc_example_secret_value("aB3cD4eF5gH6iJ7kL8m=EXAMPLEqR1sT2uV3wX4y"));

        // 境界 99 / 100 文字
        let st99 = format!("{}EXAMPLE{}", "aB3cD4eF5gH6iJ7kL8mN".repeat(2), "oP0qR1sT2uV3wX4y".repeat(3) + "aB3c");
        assert_eq!(st99.len(), 99);
        assert!(!is_aws_doc_example_session_value(&st99));
        let st100 = format!("{st99}d");
        assert_eq!(st100.len(), 100);
        assert!(is_aws_doc_example_session_value(&st100));
        assert!(!is_aws_doc_example_session_value(&st100.replace("EXAMPLE", "example")));
        assert!(!is_aws_doc_example_session_value(&format!("{st100}/password=realSecret")));

        // is_canonical_aws_doc_value: 完全一致のみ許可し、中間バイト変異は拒否
        let canon_sec = CANONICAL_AWS_DOC_SECRET_PARTS.concat();
        assert_eq!(canon_sec.len(), 40);
        assert!(is_canonical_aws_doc_value(&canon_sec));
        let mut mutated_sec = canon_sec.clone().into_bytes();
        mutated_sec[14] = b'Z';
        assert!(!is_canonical_aws_doc_value(&String::from_utf8(mutated_sec).unwrap()));

        let canon_st = CANONICAL_AWS_DOC_SESSION_PARTS.concat();
        assert_eq!(canon_st.len(), 239);
        assert!(is_canonical_aws_doc_value(&canon_st));
        let mut mutated_st = canon_st.clone().into_bytes();
        mutated_st[120] = if mutated_st[120] == b'X' { b'Y' } else { b'X' };
        assert!(!is_canonical_aws_doc_value(&String::from_utf8(mutated_st).unwrap()));

        // AWS キー名境界 + 裸の SecretAccessKey はここで許可しない
        assert!(is_aws_secret_key_name("aws_secret_access_key"));
        assert!(is_aws_secret_key_name("AWS_SECRET_KEY"));
        assert!(is_aws_secret_key_name("my_aws_secret_key"));
        assert!(is_aws_secret_key_name("my-aws-private-key"));
        assert!(!is_aws_secret_key_name("flaws_secret_key"));
        assert!(!is_aws_secret_key_name("draws_secret_key"));
        assert!(!is_aws_secret_key_name("laws_private_key"));
        assert!(!is_aws_secret_key_name("SecretAccessKey"));
        assert!(!is_aws_secret_key_name("secret_access_key"));
        assert!(!is_aws_secret_key_name("secret-access-key"));
        assert!(!is_aws_secret_key_name("api_key"));

        assert!(is_aws_session_token_name("aws_session_token"));
        assert!(is_aws_session_token_name("AWS_SESSION_TOKEN"));
        assert!(is_aws_session_token_name("my_aws_session_token"));
        assert!(is_aws_session_token_name("my-aws-session-token"));
        assert!(!is_aws_session_token_name("draws_session_token"));
        assert!(!is_aws_session_token_name("session_token"));

        let h31 = "a1b2c3d4e5f60718293a4b5c6d7e8f9";
        let h32 = "a1b2c3d4e5f60718293a4b5c6d7e8f90";
        let h33 = "a1b2c3d4e5f60718293a4b5c6d7e8f90a";
        let h34 = "a1b2c3d4e5f60718293a4b5c6d7e8f90ab";
        let h40 = "a1b2c3d4e5f60718293a4b5c6d7e8f90abcdef12";
        let h64 = "a1b2c3d4e5f60718293a4b5c6d7e8f90abcdef1234567890abcdef1234567890";
        assert!(is_malformed_datadog_api_hex("DD_API_KEY", h31));
        assert!(!is_malformed_datadog_api_hex("DD_API_KEY", h32));
        assert!(is_malformed_datadog_api_hex("DD_API_KEY", h33));
        assert!(!is_malformed_datadog_api_hex("DD_API_KEY", h34));
        assert!(!is_malformed_datadog_api_hex("DD_API_KEY", h40));
        assert!(!is_malformed_datadog_api_hex("DD_API_KEY", h64));
        assert!(!is_malformed_datadog_api_hex("DD_API_KEY", &h31.to_ascii_uppercase()));
        assert!(!is_malformed_datadog_api_hex("DD_API_KEY", "A1b2c3d4e5f60718293a4b5c6d7e8f9"));
        assert!(!is_malformed_datadog_api_hex("DD_API_KEY", "A1b2c3d4e5f60718293a4b5c6d7e8f90a"));
        assert!(is_malformed_datadog_api_hex("dd-api-key", h31));
        assert!(is_malformed_datadog_api_hex("DATADOG_API_KEY", h31));
        assert!(!is_malformed_datadog_api_hex("API_KEY", h31));
        assert!(!is_malformed_datadog_api_hex("DD_API_KEY", "z1b2c3d4e5f60718293a4b5c6d7e8f9"));
    }

    #[test]
    fn dedicated_aws_rules_gate_doc_example_exemption_on_leading_boundary() {
        let rules = build(&Entropy::from_policy(None).unwrap());
        let aws_secret = rules.iter().find(|r| r.id == "aws-secret-key").unwrap();
        let aws_session = rules.iter().find(|r| r.id == "aws-session-token").unwrap();

        let match_rule = |r: &Rule, line: &str| -> Option<String> {
            r.re.captures_iter(line).filter_map(Result::ok).find_map(|c| (r.check)(&c, line))
        };

        let ex40 = ["aB3dE5fG7hJ9kL1mN3pQ", "EXAMPLE", "rT7uV9wX1yZ3a"].concat();
        assert_eq!(ex40.len(), 40);
        let real40 = ["aB3dE5fG7hJ9kL1mN3pQ", "rStUvWxYz0123456789+"].concat();
        assert_eq!(real40.len(), 40);
        let ex120 = [
            "aB3dE5fG7hJ9kL1mN3pQrStUvWxYz0123456789+/CdEfGhIjKlMnOpQrSt",
            "EXAMPLE",
            "UvWxYz0123456789+/aB3dE5fG7hJ9kL1mN3pQrStUvWxYz0123456",
        ]
        .concat();
        assert_eq!(ex120.len(), 120);

        // 境界あり: 40/120 EXAMPLE は除外
        for bounded in [
            format!("aws_secret_access_key={ex40}"),
            format!("AWS_SECRET_ACCESS_KEY=\"{ex40}\""),
            format!("my_aws_secret_key={ex40}"),
            format!("x-aws-secret-key={ex40}"),
            format!("v2_aws_secret_key={ex40}"),
        ] {
            assert!(match_rule(aws_secret, &bounded).is_none(), "expected exempt: {bounded}");
        }
        for bounded in [
            format!("aws_session_token={ex120}"),
            format!("AWS_SESSION_TOKEN=\"{ex120}\""),
            format!("my_aws_session_token={ex120}"),
            format!("x-aws-session-token={ex120}"),
        ] {
            assert!(match_rule(aws_session, &bounded).is_none(), "expected exempt: {bounded}");
        }

        // 境界なし (英字・数字前置): EXAMPLE でも専用ルールが撃つ
        for embedded in [
            format!("laws_private_key={ex40}"),
            format!("LAWS_PRIVATE_KEY={ex40}"),
            format!("flaws_secret_key={ex40}"),
            format!("draws_secret_key={ex40}"),
            format!("1aws_secret_key={ex40}"),
            format!("v2aws_secret_key={ex40}"),
            format!("laws_private_key={real40}"),
        ] {
            assert!(match_rule(aws_secret, &embedded).is_some(), "expected hit: {embedded}");
        }
        for embedded in [
            format!("draws_session_token={ex120}"),
            format!("DRAWS_SESSION_TOKEN={ex120}"),
            format!("1aws_session_token={ex120}"),
            format!("v2aws_session_token={ex120}"),
        ] {
            assert!(match_rule(aws_session, &embedded).is_some(), "expected hit: {embedded}");
        }
    }
}
