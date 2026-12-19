// `secret-scan` binary (検出エンジン) の integration test。
//
// Python 実装向けに書かれた test のうち、検出エンジンを直接叩く層をここへ移したもの。
// git の staged / commit 形 / bypass / fail-close のような gate (シェル) の責務は対象外。
//
// 値の組み立てについて (why): このファイル自体が commit される追加行として検査される。
// 「止める」側の credential 系は本物の形をソースに連続して残さないよう、prefix と本体を別の
// 断片に割って実行時に連結する。本体は固定 seed の疑似乱数で作る (固定なので閾値付きルールが
// 稀に落ちることはなく、乱数列そのものはソースに現れない)。
//
// SECRET_SCAN_REFERENCE に実行ファイルを渡すと、secret-scan の代わりにそれを
// `--policy .. --repo ..` の形で呼ぶ。Python 実装に包んだ wrapper を渡せば、
// このファイルの期待値が Python 実装と一致しているかを確かめられる。

use serde_json::{json, Value};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

// ---------------------------------------------------------------------------
// 実行の補助
// ---------------------------------------------------------------------------

struct Out {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

fn reference_mode() -> bool {
    std::env::var_os("SECRET_SCAN_REFERENCE").is_some()
}

fn run_cli(args: &[&str], stdin: impl AsRef<[u8]>) -> Out {
    let mut cmd = match std::env::var_os("SECRET_SCAN_REFERENCE") {
        Some(p) => Command::new(p),
        None => Command::new(env!("CARGO_BIN_EXE_secret-scan")),
    };
    let mut child = cmd
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("起動に失敗");
    // 引数不正で stdin を読まずに終わっても BrokenPipe で test を落とさない
    let _ = child.stdin.take().expect("stdin").write_all(stdin.as_ref());
    let o = child.wait_with_output().expect("待機に失敗");
    Out {
        code: o.status.code(),
        stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
    }
}

fn scan(policy: &Path, repo: &str, stdin: impl AsRef<[u8]>) -> Out {
    run_cli(&["--policy", policy.to_str().unwrap(), "--repo", repo], stdin)
}

/// 一意な一時 dir。外部 crate を足さないので Drop で消す。
struct Tmp(PathBuf);

impl Tmp {
    fn new() -> Self {
        static N: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "secret-scan-test-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).expect("一時 dir を作れない");
        Tmp(dir)
    }

    fn file(&self, name: &str, content: &str) -> PathBuf {
        let p = self.0.join(name);
        std::fs::write(&p, content).expect("一時 file を書けない");
        p
    }
}

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// public 向けの合成 policy。repo 名・path は全て架空。
fn policy_json() -> Value {
    json!({
        "version": 1,
        "repos": {
            "example/repo": {"exempt": []},
            "example/docs": {"exempt": [
                {"paths": ["docs/**"], "classes": ["net-*"]},
                {"paths": ["notes/**"], "classes": ["net-mac/mac"]},
                {"paths": ["extra/**"], "classes": ["credential/generic"]},
                {"paths": ["wild/**"], "classes": ["net-*/mac"]},
                {"paths": ["jdbc/**"], "classes": ["db-credential/jdbc"]}
            ]}
        },
        "entropy": {
            "generic": 3.0, "aws-secret-key": 4.0, "aws-session-token": 3.5, "datadog": 3.0,
            "splunk-hec": 2.5, "azure-client-secret": 3.5, "db": 2.0
        }
    })
}

fn findings(out: &Out) -> Option<Vec<Value>> {
    let v: Value = serde_json::from_str(&out.stdout).ok()?;
    if out.code != Some(0) || v["scanned"] != json!(true) {
        return None;
    }
    v["findings"].as_array().cloned()
}

/// 検出した rule id のカンマ区切り。検出なしは none、scanner 異常は ERR。
fn rules_of(out: &Out) -> String {
    match findings(out) {
        None => format!("ERR(exit={:?} stderr={})", out.code, out.stderr.trim()),
        Some(f) if f.is_empty() => "none".into(),
        Some(f) => f.iter().map(|x| x["rule"].as_str().unwrap_or("?")).collect::<Vec<_>>().join(","),
    }
}

// ---------------------------------------------------------------------------
// table 駆動 (1 ケース = 説明, 追加行の本文, 期待する rule id の列 または none)
// ---------------------------------------------------------------------------

struct Case {
    desc: String,
    repo: &'static str,
    path: &'static str,
    line: String,
    want: String,
}

fn c(desc: &str, line: impl Into<String>, want: &str) -> Case {
    Case { desc: desc.into(), repo: "example/repo", path: "f.md", line: line.into(), want: want.into() }
}

impl Case {
    fn at(mut self, repo: &'static str, path: &'static str) -> Self {
        self.repo = repo;
        self.path = path;
        self
    }
}

/// stop=true なら期待が検出ありのケース、false なら none のケースだけを走らせる。
/// 1 つ目の失敗で止めず、全ケースを回してから失敗を一覧にして panic する。
fn run(cases: Vec<Case>, stop: bool) {
    let t = Tmp::new();
    let policy = t.file("policy.json", &policy_json().to_string());
    let (mut n, mut ng) = (0, Vec::new());
    for k in cases.iter().filter(|k| (k.want != "none") == stop) {
        n += 1;
        let diff = format!("+++ b/{}\n@@ -0,0 +1 @@\n+{}\n", k.path, k.line);
        let got = rules_of(&scan(&policy, k.repo, &diff));
        if got != k.want {
            ng.push(format!("  NG {}: 期待 {} / 実際 {}", k.desc, k.want, got));
        }
    }
    assert!(n > 0, "走らせるケースが 0 件");
    assert!(ng.is_empty(), "{} 件中 {} 件失敗\n{}", n, ng.len(), ng.join("\n"));
}

macro_rules! stop_pass {
    () => {
        #[test]
        fn stop() {
            run(cases(), true)
        }
        #[test]
        fn pass() {
            run(cases(), false)
        }
    };
}

macro_rules! only_pass {
    () => {
        #[test]
        fn pass() {
            run(cases(), false)
        }
    };
}

// ---------------------------------------------------------------------------
// fixture 値 (実行時に組み立てる)
// ---------------------------------------------------------------------------

const DIGITS: &str = "0123456789";
const HEX: &str = "0123456789abcdef";
const UPNUM: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
const ALNUM: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
const ALNUM_US: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_";
const URLSAFE: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-";
const B64: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789/+";
const AZ: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._~-";
const BECH32_UPPER: &str = "QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L";
const BECH32_LOWER: &str = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";

fn cat(parts: &[&str]) -> String {
    parts.concat()
}

/// 固定 seed の疑似乱数で alphabet から n 文字を作る。
fn gen(alpha: &str, n: usize, seed: u64) -> String {
    let a = alpha.as_bytes();
    let mut x = seed;
    (0..n)
        .map(|_| {
            x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            a[((x >> 33) as usize) % a.len()] as char
        })
        .collect()
}

fn akid(prefix: &str, seed: u64) -> String {
    format!("{prefix}{}", gen(UPNUM, 16, seed))
}

/// 実在しなさそうな 12 桁 (昇順連番でも相異なる数字 4 以下でもない)
fn account() -> String {
    cat(&["5829", "3174", "0615"])
}

fn guid(seed: u64) -> String {
    format!("{}-{}-{}-{}-{}", gen(HEX, 8, seed), gen(HEX, 4, seed + 1), gen(HEX, 4, seed + 2), gen(HEX, 4, seed + 3), gen(HEX, 12, seed + 4))
}

/// 止める側のメール。実在ドメインを避けた合成値
fn mail() -> String {
    cat(&["alice", "@", "fixture-corp", ".io"])
}

fn replace_range(s: &str, from: usize, to: usize, with: &str) -> String {
    format!("{}{}{}", &s[..from], with, &s[to..])
}

// AWS 公式 docs のダミー値 (EXAMPLE を含む)。断片に割り、連続した形をファイルに残さない
fn aws_doc_secret() -> String {
    cat(&["wJalrXUtnFEMI/K7MDENG", "/bPxRfiCY", "EXAMPLEKEY"])
}

fn aws_doc_session() -> String {
    cat(&[
        "AQoEXAMPLEH4aoAH0g", "NCAPyJxz4BlCFFxWNE1", "OPTgk5TthT+FvwqnKwR", "cOIfrRh3c/LTo6UDdyJ", "wOOvEVPvLXCrrrUtdnn", "iCE",
        "XAMPLE/IvU1dYUg2RV", "AJBanLiHb4IgRmpRV3z", "rkuWJOgQs8IZZaIv2BX", "Ia2R4OlgkBN9bkUDNCJ", "iBeb/AXlzBBko7b15fj",
        "rBs2+cTQtpZ3CYWFXG8", "C5zqx37wnOE49mRl/+O", "tkIKGO7fAE",
    ])
}

// ---------------------------------------------------------------------------
// 検出ルールの class 別 (net-* / email / cloud / db / credential)
// ---------------------------------------------------------------------------

mod net_mac {
    use super::*;

    fn cases() -> Vec<Case> {
        vec![
            c("実 MAC (unicast, 予約外)", r#"KNOWN_GATEWAYS="a4:83:e7:11:22:33""#, "mac"),
            c("locally administered な MAC", "gw=02:5a:3c:7f:19:e4", "mac"),
            c("MAC のハイフン区切り (実 MAC)", "gw A4-83-E7-11-22-33 up", "mac"),
            c("arp の先頭ゼロ落ちの実 MAC", "? (192.168.1.1) at a4:83:e7:1:2:3 on en0", "mac"),
            c("RFC 7042 文書用 MAC", r#"KNOWN_GATEWAYS="00:00:5e:00:53:0a 00:00:5e:00:53:0b""#, "none"),
            c("arp の先頭ゼロ落ち + 文書用", "# arp(8) の出力例: ? (192.168.1.1) at 0:0:5e:0:53:a on en0 ifscope [ethernet]", "none"),
            c("multicast (mDNS)", "# arp は先頭ゼロを落とす (例: 1:0:5e:0:0:fb)", "none"),
            c("broadcast", "ff:ff:ff:ff:ff:ff", "none"),
            c("全ゼロ", "mac 00:00:00:00:00:00", "none"),
            c("時刻文字列 (3 グループ)", "21:25:58  sleep disabled: on AC power", "none"),
            c("MAC: 7 グループは撃たない (コロン)", "id a4:83:e7:11:22:33:44", "none"),
            c("MAC: RFC 7042 文書用 (コロン、末尾 ff)", "mac 00:00:5e:00:53:ff", "none"),
            c("MAC: RFC 7042 文書用 (ハイフン)", "doc 00-00-5E-00-53-0A", "none"),
            c("MAC: multicast (ハイフン)", "mdns 01-00-5E-00-00-FB", "none"),
            c("MAC: broadcast (ハイフン)", "ff-ff-ff-ff-ff-ff", "none"),
            c("MAC: 日時の形 (数字だけの 6 グループ)", "build 26-11-15-12-30-45", "none"),
            c("MAC: GUID の途中は撃たない", "id 7c1e4a92-3b5d-4f68-9a0e-b2d4f6a8c0e1", "none"),
            c("MAC: 7 グループ以上は撃たない (前後の - を境界にする)", "id a4-83-e7-11-22-33-44", "none"),
            c("MAC: 接頭辞付き (host-a4-...) は撃たない", "host-a4-83-e7-11-22-33", "none"),
        ]
    }
    stop_pass!();
}

mod net_ipv4 {
    use super::*;

    fn cases() -> Vec<Case> {
        vec![
            c("global IPv4", "resolver=8.8.8.8", "ipv4"),
            c("括弧内の global IPv4", "dns (8.8.8.8) ok", "ipv4"),
            c("単一ホストの /32 は撃つ", "host 8.8.8.8/32", "ipv4"),
            c("境界: /33 は CIDR 範囲外なので撃つ", "host 8.8.8.8/33", "ipv4"),
            c("素の URL 内 IPv4 は撃つ", "https://34.117.59.81/users", "ipv4"),
            c("URL 内の数字パス (/10/users) を CIDR と誤認しない", "https://34.117.59.81/10/users", "ipv4"),
            c("URL 内の数字パス (/0/users) を CIDR と誤認しない", "https://34.117.59.81/0/users", "ipv4"),
            c("URL 内のパス (/10users) を CIDR と誤認しない", "https://34.117.59.81/10users", "ipv4"),
            c("URL 内のクエリ付き数字パス (/10?v=1)", "https://34.117.59.81/10?v=1", "ipv4"),
            c("URL 内の拡張子付き数字パス (/10.json)", "https://34.117.59.81/10.json", "ipv4"),
            c("URL 内の末尾数字パス (https://.../10)", "https://34.117.59.81/10", "ipv4"),
            c("URL 内の /32 パス", "https://34.117.59.81/32/users", "ipv4"),
            c("URL 内の /33 パス", "https://34.117.59.81/33/users", "ipv4"),
            c("userinfo 付き URL の末尾数字パス (https://user:pass@.../10)", "https://alice:s3cr3t@34.117.59.81/10", "ipv4"),
            c("userinfo 付き URL の末尾 /0 (redis://default@.../0)", "redis://default@34.117.59.81/0", "ipv4"),
            c("空ユーザー名 userinfo 付き URL の末尾 /0 (redis://:pw@.../0)", cat(&["redis", "://:", "mysecretpw", "@", "34.117", ".59.81/0"]), "ipv4,url"),
            c("空ユーザー名 userinfo 付き HTTPS URL の末尾 /0 (https://:pw@.../0)", cat(&["https", "://:", "mysecretpw", "@", "34.117", ".59.81/0"]), "ipv4"),
            c("スキーム無し IPv4 の数字パス (/10/users)", "34.117.59.81/10/users", "ipv4"),
            c("スキーム無し IPv4 の拡張子付き数字パス (/10.json)", "34.117.59.81/10.json", "ipv4"),
            c("スキーム無し IPv4 のクエリ付き数字パス (/10?v=1)", "34.117.59.81/10?v=1", "ipv4"),
            c("スキーム無し IPv4 のパス (/10users)", "34.117.59.81/10users", "ipv4"),
            c("先頭ゼロ付き不正 CIDR (/08)", "34.117.59.81/08", "ipv4"),
            c("先頭ゼロ付き不正 CIDR (/00)", "34.117.59.81/00", "ipv4"),
            c("RFC 1918 private", "gateway 192.168.1.1", "none"),
            c("RFC 1918 private (10/8)", "gateway 10.0.0.1", "none"),
            c("loopback", "bind 127.0.0.1", "none"),
            c("unspecified", "listen 0.0.0.0", "none"),
            c("link-local", "addr 169.254.1.1", "none"),
            c("共有アドレス空間 (100.64/10)", "addr 100.64.0.1", "none"),
            c("RFC 5737 文書用", "example host 192.0.2.1", "none"),
            c("RFC 5737 TEST-NET-2", "host 198.51.100.7", "none"),
            c("RFC 5737 TEST-NET-3", "host 203.0.113.9", "none"),
            c("バージョン文字列", "installed v1.2.3.4 today", "none"),
            c("5 つ組 (8.8.8.8.1) は撃たない", "ver 8.8.8.8.1", "none"),
            c("CIDR 表記 (/0) は範囲の記述で撃たない", "route 8.8.8.0/0 via gw", "none"),
            c("CIDR 表記 (/8) は範囲の記述で撃たない", "route 34.0.0.0/8 via gw", "none"),
            c("CIDR 表記 (/24) は範囲の記述で撃たない", "route 8.8.8.0/24 via gw", "none"),
            c("CIDR 境界 (/31) は範囲の記述で撃たない", "route 8.8.8.0/31 via gw", "none"),
            c("URL パス配下の CIDR は誤検出しない", "https://example.com/cidr/8.8.8.0/24", "none"),
            c("コメント風の //8.8.8.0/24 は CIDR のまま撃たない", "//8.8.8.0/24", "none"),
            c("クエリ内 user@ 風の後の CIDR は誤検出しない", "https://example.com?email=a@8.8.8.0/24", "none"),
            c("CIDR 表記 (文末ピリオド) は範囲の記述で撃たない", "Allow 8.8.8.0/24.", "none"),
            c("CIDR 表記 (カンマ区切り) は範囲の記述で撃たない", "cidr=8.8.8.0/24, 8.8.4.0/24", "none"),
        ]
    }
    stop_pass!();
}

mod net_ipv6 {
    use super::*;

    fn cases() -> Vec<Case> {
        vec![
            c("global unicast IPv6", "aaaa 2606:4700:4700::1111 bbbb", "ipv6"),
            c("Google DNS IPv6", "nameserver 2001:4860:4860::8888", "ipv6"),
            c("単一ホストの /128 は撃つ", "host 2001:4860:4860::8888/128", "ipv6"),
            c("global unicast IPv6 (大文字 hex)", "nameserver 2001:4860:4860::8888".to_uppercase(), "ipv6"),
            c("IPv4-mapped IPv6 (ドット形は net-ipv4 で撃つ)", "::ffff:8.8.8.8", "ipv4"),
            c("IPv4-mapped IPv6 (16進圧縮形)", "::ffff:0808:0808", "ipv6"),
            c("IPv4-mapped IPv6 (16進大文字)", "::FFFF:0808:0808", "ipv6"),
            c("IPv4-mapped IPv6 (16進先頭ゼロ省略)", "::ffff:808:808", "ipv6"),
            c("IPv4-mapped IPv6 (16進非圧縮形)", "0:0:0:0:0:ffff:0808:0808", "ipv6"),
            c("IPv4-mapped IPv6 (16進 /128)", "::ffff:0808:0808/128", "ipv6"),
            c("スキーム無し IPv6 の数字パス (/10/users)", "2001:4860:4860::8888/10/users", "ipv6"),
            c("全角数字が続く CIDR 境界 (/123４)", "2606:4700:4700::1111/123\u{FF14}", "ipv6"),
            c("先頭ゼロ付き不正 IPv6 CIDR (/08)", "2606:4700:4700::1111/08", "ipv6"),
            c("IPv4-mapped IPv6 (private 10/8 16進)", "::ffff:0a00:0001", "none"),
            c("IPv4-mapped IPv6 (private 192.168/16 16進)", "::ffff:c0a8:0101", "none"),
            c("IPv4-mapped IPv6 (loopback 16進)", "::ffff:7f00:0001", "none"),
            c("IPv4-mapped IPv6 (link-local 16進)", "::ffff:a9fe:0101", "none"),
            c("IPv4-mapped IPv6 (CIDR /96)", "::ffff:0:0/96", "none"),
            c("IPv4-mapped IPv6 (CIDR /120)", "::ffff:0808:0800/120", "none"),
            c("loopback 非圧縮形", "0:0:0:0:0:0:0:1", "none"),
            c("link-local 大文字", "FE80::1", "none"),
            c("ULA 大文字", "FD00::1", "none"),
            c("RFC 3849 文書用", "doc addr 2001:db8::1", "none"),
            c("link-local", "iface fe80::1", "none"),
            c("ULA", "ula fd00::1", "none"),
            c("loopback IPv6", "bind ::1", "none"),
            c("multicast IPv6", "group ff02::1", "none"),
            c("C++/Rust 名前空間 abc::def", "use abc::def;", "none"),
            c("dead::beef", "marker dead::beef here", "none"),
            c("ISO 8601 タイムスタンプ", r#""installedAt": "2026-07-13T14:27:17.429Z""#, "none"),
            c("bash 部分文字列展開", r#"short_uuid="${target_uuid:0:8}""#, "none"),
            c("CIDR 表記 (2000::/3) は範囲の記述で撃たない", "global unicast is 2000::/3", "none"),
            c("CIDR 表記 (/32) は範囲の記述で撃たない", "prefix 2001:4860::/32", "none"),
            c("IPv6 CIDR 境界 (/127) は範囲の記述で撃たない", "prefix 2001:4860:4860::/127", "none"),
        ]
    }
    stop_pass!();
}

mod email {
    use super::*;

    fn cases() -> Vec<Case> {
        let prod_mail = cat(&["alice", "@", "corp.example-prod.io"]);
        let auth_url = cat(&["https://alice:s3cr3t", "@", "corp.example-prod.io:8080/api"]);
        vec![
            c("実メールアドレス", format!("contact {} for detail", mail()), "email"),
            c("mailto: 内のメールアドレス", format!("mailto:{}", mail()), "email"),
            c("素のメールアドレス (example-prod.io)", format!("contact {prod_mail}"), "email"),
            c("email:password 形式 (英数字)", format!("{prod_mail}:s3cr3t"), "email"),
            c("email:password 形式 (記号・英数字混在)", format!("{prod_mail}:P4ssw0rd_99!"), "email"),
            c("認証付き URL の port 付きホスト", auth_url, "url-userinfo"),
            c("認証付きポート付き HTTPS Git URL (.git 終端)", cat(&["https://alice:s3cr3t", "@", "corp.example-prod.io:8080/org/repo.git"]), "url-userinfo"),
            c("認証付きポート付き GitHub URL (.git 終端)", cat(&["https://alice:s3cr3t", "@", "github.com:443/org/repo.git"]), "url-userinfo"),
            c("認証付きポート付き URL (.git クエリ終端)", cat(&["https://alice:s3cr3t", "@", "corp.example-prod.io:8080/api?ref=foo.git"]), "url-userinfo"),
            c("認証付き空ポート URL (:/api/v1)", cat(&["https://alice:s3cr3t", "@", "corp.example-prod.io:/api/v1"]), "url-userinfo"),
            c("email:password 形式 (禁止記号 + .git)", format!("{prod_mail}:P4ss!@#$.git"), "email"),
            c("email:password 形式 (.git 単体)", format!("{prod_mail}:.git"), "email"),
            c("email:password 形式 (/ と途中 ; の混在)", format!("{prod_mail}:P4ss/w0rd;99!"), "email"),
            c("email:password 形式 (* と途中 ; の混在)", format!("{prod_mail}:*;P4ssw0rd!"), "email"),
            c("email:password 形式 (/ と記号の混在)", format!("{prod_mail}:P4ss/w0rd!"), "email"),
            c("email: 単独スラッシュは SSH パスとみなさない", format!("{prod_mail}:/"), "email"),
            c("email: // 始まりは SSH パスとみなさない", format!("{prod_mail}://foo"), "email"),
            c("email: 途中の // は SSH パスとみなさない", format!("{prod_mail}:foo//bar"), "email"),
            c("mailto: 後ろの :a/b は SSH パスとみなさない", format!("mailto:{prod_mail}:a/b"), "email"),
            c("+ サブアドレス付きメールの :a/b", cat(&["alice+ops", "@", "corp.example-prod.io:a/b"]), "email"),
            c("認証付き ssh:// URL は credential/url-userinfo として検出する", cat(&["ssh://alice:s3cr3t", "@", "corp.example-prod.io:2222/srv/app"]), "url-userinfo"),
            c("認証付き空ユーザ URL (:pw@host)", cat(&["https://:Str0ngPass", "@", "corp.example-prod.io:8080/org/repo.git"]), "url-userinfo"),
            c("認証付き複数コロン userinfo URL", cat(&["https://alice:pw1:Str0ngPass", "@", "corp.example-prod.io:8080/org/repo.git"]), "url-userinfo"),
            c("クエリ内の実メールアドレスは検出を維持する", format!("https://docs.corp.io/?email={prod_mail}"), "email"),
            c("クエリ内の git@github.com は VCS 除外を維持する", "link https://docs.corp.io/?remote=git@github.com:owner/repo end", "none"),
            c("スラッシュなしクエリ内の git@github.com も VCS 除外を維持する", "https://docs.corp.io?remote=git@github.com:owner/repo", "none"),
            c("フラグメント内の git@github.com も VCS 除外を維持する", "https://docs.corp.io/#remote=git@github.com:owner/repo", "none"),
            c("パス内の git@github.com も VCS 除外を維持する", "https://docs.corp.io/path/git@github.com:owner/repo", "none"),
            c("クエリ内の独自ホスト scp 記法 (remote=)", "https://docs.corp.io/?remote=git@git.example-corp.io:owner/repo", "none"),
            c("クエリ内の独自ホスト scp 記法 (src=)", "https://docs.corp.io/?src=git@git.example-corp.io:owner/repo", "none"),
            c("スラッシュなしクエリ内の独自ホスト scp 記法", "https://docs.corp.io?remote=git@git.example-corp.io:owner/repo", "none"),
            c("パス越しの独自ホスト scp 記法", "https://docs.corp.io/remote/git@git.example-corp.io:owner/repo", "none"),
            c("フラグメント越しの独自ホスト scp 記法", "https://docs.corp.io/#remote=git@git.example-corp.io:owner/repo", "none"),
            c("クエリ内の独自ホスト scp 絶対パス", "https://docs.corp.io/?remote=deploy@host.example-corp.io:/srv/app/conf", "none"),
            c("パス越しの独自ホスト scp 絶対パス", "https://docs.corp.io/remote/deploy@host.example-corp.io:/srv/app/conf", "none"),
            c("フラグメント越しの独自ホスト scp 絶対パス", "https://docs.corp.io/#remote=deploy@host.example-corp.io:/srv/app/conf", "none"),
            c("大文字 scheme 配下の独自ホスト scp 記法", "HTTPS://docs.corp.io/?remote=git@git.example-corp.io:owner/repo", "none"),
            c("1 行に複数 scheme を含む独自ホスト scp 記法", "https://a.io/?u=https://docs.corp.io/?remote=git@git.example-corp.io:owner/repo", "none"),
            c("git+ssh:// URL (ポート付き・.git なし)", "git clone git+ssh://git@git.example-corp.io:2222/owner/repo", "none"),
            c("大文字 SSH:// URL (ポート付き・.git なし)", "git clone SSH://git@git.example-corp.io:2222/owner/repo", "none"),
            c("クエリ内の実メールアドレス (?next=)", format!("https://example.com/?next={}", cat(&["alice", "@", "corp.io"])), "email"),
            c("クエリ内 mailto: の後ろの :a/b はメールとして検出する", format!("https://docs.corp.io/?u=mailto:{prod_mail}:a/b"), "email"),
            c("クエリ内 + サブアドレス付きメールの :a/b は検出する", cat(&["https://docs.corp.io/?u=alice+ops", "@", "corp.example-prod.io:a/b"]), "email"),
            c("認証なし https://git@github.com は VCS 除外を維持する", "https://git@github.com:443/org/repo.git", "none"),
            c("SSH URL の git@github.com", "git clone git@github.com:example/repo.git ./repo", "none"),
            c("SSH URL (独自ホスト owner/repo)", "git clone git@git.example-corp.io:owner/repo", "none"),
            c("SSH URL (独自ホスト .git 終端)", "git clone git@git.example-corp.io:myrepo.git", "none"),
            c("SSH URL (scp 絶対パス)", "scp deploy@host.example-corp.io:/srv/app/conf .", "none"),
            c("SSH URL (scp ホームパス)", "scp deploy@host.example-corp.io:~/data/file .", "none"),
            c("SSH URL (scp 相対パス)", "scp deploy@host.example-corp.io:./local/file .", "none"),
            c("SSH URL (scp ホームルート)", "scp deploy@host.example-corp.io:~/ .", "none"),
            c("SSH URL (scp カレントルート)", "scp deploy@host.example-corp.io:./ .", "none"),
            c("SSH URL (scp 親ルート)", "scp deploy@host.example-corp.io:../ .", "none"),
            c("SSH URL の case パターン", "  git@github.com:*)", "none"),
            c("SSH URL の case パターン (独自ホスト)", "  git@git.example-corp.io:*)", "none"),
            c("SSH URL の変数展開", r#"  repo="${url#git@github.com:}""#, "none"),
            c("ssh:// URL (ポート付き・.git なし)", "git clone ssh://git@git.example-corp.io:2222/owner/repo", "none"),
            c("ssh:// URL (任意ユーザ・ポート付き)", "ssh://deploy@host.example-corp.io:22/srv/app", "none"),
            c("noreply 系", "Co-Authored-By: Claude <noreply@anthropic.com>", "none"),
            c("noreply 系 (ハイフン付き、大文字小文字)", format!("From: Do-Not-Reply@{}{}", "fixture-corp", ".io"), "none"),
            c("RFC 2606 予約ドメイン", r#"git config user.email "test@example.com""#, "none"),
            c("RFC 2606 予約ドメイン (example.org)", "mail alice@example.org", "none"),
            c("極端に短い local + ラベル", r#"# credentials is "service_account demo-svc x@y.com","#, "none"),
        ]
    }
    stop_pass!();
}

mod cloud_credential {
    use super::*;

    fn cases() -> Vec<Case> {
        let sa_type = cat(&[r#""type""#, ": ", r#""service_account""#]);
        let sig = format!("{}%3D", gen(ALNUM, 44, 71));
        vec![
            c("実 AWS アカウント ID の ARN", format!("arn:aws:sts::{}:assumed-role/x", account()), "aws-arn-acct"),
            c("実 AWS アカウント ID の ARN (GovCloud)", format!("arn:aws-us-gov:iam::{}:user/x", account()), "aws-arn-acct"),
            c("AWS access key id", format!("aws_access_key_id = {}", akid("AKIA", 11)), "aws-akid"),
            c("GCP OAuth client secret", format!("client_secret: {}{}", cat(&["GOC", "SPX-"]), gen(URLSAFE, 28, 12)), "gcp-oauth-sec"),
            c("GCP SA JSON マーカー", format!("  {sa_type},"), "gcp-sa-json"),
            c("Azure SAS (sv= が sig= より前)", format!("https://x.blob.core.windows.net/c/b?sv=2021-06-08&se=2026-01-01&sig={sig}"), "azure-sas"),
            c("文書用アカウント ID (昇順連番)", "arn:aws:eks:us-east-1:123456789012:cluster/x", "none"),
            c("文書用アカウント ID (降順連番)", "arn:aws:iam::987654321098:role/x", "none"),
            c("文書用アカウント ID (低多様性)", "arn:aws:iam::111122223333:role/x", "none"),
            c("アカウント ID の無い ARN", "arn:aws:iam::aws:policy/ReadOnlyAccess", "none"),
            c("GUID (tenant/client id)", format!(r#"tenant_id = "{}""#, guid(81)), "none"),
            c("Azure SAS: core.windows.net が無くても sv= があれば撃つ", format!("https://x.example.net/c/b?sv=2021-06-08&sig={sig}"), "azure-sas"),
            c("Azure SAS: sv= が無くても core.windows.net があれば撃つ", format!("https://x.blob.core.windows.net/c/b?sig={sig}"), "azure-sas"),
            c("Azure SAS: sv= も core.windows.net も無い sig= は撃たない", format!("https://api.fixture-corp.io/x?sig={sig}"), "none"),
            c("GCP SA JSON: type が service_account 以外は撃たない", r#"  "type": "authorized_user","#, "none"),
        ]
    }
    stop_pass!();
}

mod db_credential {
    use super::*;

    fn cases() -> Vec<Case> {
        let pw = gen(ALNUM, 12, 91);
        let pw6 = gen(ALNUM, 6, 404);
        let pw128 = gen(ALNUM, 128, 93);
        let pw129 = gen(ALNUM, 129, 94);
        let pw160 = gen(ALNUM, 160, 95);
        let pw_ss = cat(&["Xy9kLm2p", "Q7rS4t"]);
        let pw_bs = cat(&["Xy9!kL\\", "m2pQ7rS4t"]);
        let pw_my = cat(&["my_", "9xK2mP4q", "R6sT8uV0"]);
        vec![
            c("password 付き接続 URL", format!("DSN=postgres://appuser:{pw}@db.example.test:5432/app"), "url"),
            c("password 付き接続 URL (mysql)", format!("DSN=mysql://appuser:{pw}@db.example.test:3306/app"), "url"),
            c("password 付き接続 URL (redis、user は default)", format!("REDIS=redis://default:{pw}@cache.example.test:6379/0"), "url"),
            c("password 付き接続 URL (mongodb+srv)", format!("URI=mongodb+srv://appuser:{pw}@c.example.test/app"), "url"),
            // SS-6: 空ユーザー名・+driver スキーム・128 文字超パスワード
            c("SS-6: 空ユーザー名の redis URL", cat(&["redis", "://:", &pw_ss, "@cache.example.test:6379/0"]), "url"),
            c("SS-6: +driver スキーム (postgresql+psycopg2)", cat(&["postgresql+psycopg2", "://app:", &pw_ss, "@db.example.test:5432/main"]), "url"),
            c("SS-6 対照: +driver スキームでポート直後のクエリは password にしない", "postgresql+psycopg2://db:5432?application_name=worker@cache.test", "none"),
            c("SS-6: 生の # を含む実パスワードは撃つ (ポート様の数字が先頭でも後続が query 形でなければ)", cat(&["postgresql", "://app:", "Xy9#kL2m", "Qr7sT4@db.example.test/main"]), "url"),
            c("SS-6: 数字始まりで生の # を含む実パスワードは撃つ", cat(&["postgresql", "://app:", "2#Xy9kLm", "Qr7sT4@db.example.test/main"]), "url"),
            c("SS-6: 数字始まりで生の ? を含む実パスワードは撃つ", cat(&["postgresql", "://app:", "2?Xy9kLm", "Qr7sT4@db.example.test/main"]), "url"),
            c("SS-6: +driver スキーム (mysql+pymysql)", cat(&["mysql+pymysql", "://app:", &pw_ss, "@db.example.test:3306/main"]), "url"),
            c("SS-6: +driver スキーム (mssql+pyodbc)", cat(&["mssql+pyodbc", "://app:", &pw_ss, "@db.example.test:1433/main"]), "url"),
            c("SS-6 境界: 6 文字の password は撃つ", cat(&["postgresql", "://app:", &pw6, "@db.example.test:5432/main"]), "url"),
            c("SS-6 境界: 128 文字の password は撃つ", cat(&["postgresql", "://app:", &pw128, "@db.example.test:5432/main"]), "url"),
            c("SS-6 境界: 129 文字の password は撃つ", cat(&["postgresql", "://app:", &pw129, "@db.example.test:5432/main"]), "url"),
            c("SS-6: 160 文字の password は撃つ", cat(&["postgresql", "://app:", &pw160, "@db.example.test:5432/main"]), "url"),
            c("JDBC の password= パラメータ", format!("jdbc:postgresql://db.example.test:5432/app?user=app&password={pw}"), "jdbc"),
            c("DB の password 環境変数", format!("export PGPASSWORD={pw}"), "env"),
            c("DB の password 環境変数 (クォート付き)", format!(r#"POSTGRES_PASSWORD="{pw}""#), "env"),
            // SS-2: バックスラッシュ単体・単発 \n/\r/\t・my_ + ランダム値・$ 始まり実パスワード
            c("SS-2: バックスラッシュを含む PGPASSWORD は撃つ", cat(&["PG", "PASSWORD=", &pw_bs]), "env"),
            c("SS-2: バックスラッシュを含む MYSQL_PWD は撃つ", cat(&["MYSQL_", "PWD=", &pw_bs]), "env"),
            c("SS-2: 単発 \\n を含む PGPASSWORD は撃つ", cat(&["PG", "PASSWORD=", "Xy9!kL\\n", "2pQ7rS4t"]), "env"),
            c("SS-2: 単発 \\r を含む PGPASSWORD は撃つ", cat(&["PG", "PASSWORD=", "Xy9!kL\\r", "2pQ7rS4t"]), "env"),
            c("SS-2: 50 文字 + 単発 \\n の PGPASSWORD は撃つ", cat(&["PG", "PASSWORD=", "Xy9!kL\\n", "2pQ7rS4tU6vW8xY0zA2bC4dE6fG8hI0jK2lM4nO6pQ8"]), "env"),
            c("SS-2: 単発 \\n を含む redis URL は撃つ", cat(&["redis", "://:", "Xy9!kL\\n", "2pQ7rS4t@cache.example.test:6379/0"]), "url"),
            c("SS-1: $ 始まりの redis URL は撃つ", cat(&["redis", "://:", "$Xy9!kL2m", "P4qR6sT8@cache.example.test:6379/0"]), "url"),
            c("SS-2: my_ + ランダム値の POSTGRES_PASSWORD は撃つ", cat(&["POSTGRES_", "PASSWORD=", &pw_my]), "env"),
            c("SS-2: my_ + ランダム値の MYSQL_PWD は撃つ", cat(&["MYSQL_", "PWD=", &pw_my]), "env"),
            c("password 無しの接続 URL", "DSN=postgres://readonly@replica.example.test:5432/analytics", "none"),
            c("SS-6 対照: password 無しの redis URL", "redis://localhost:6379/0", "none"),
            c("SS-6 対照: password 無しの postgresql URL", "postgresql://app@host/db", "none"),
            c("SS-6 対照: 空ユーザー名でも 5 文字以下の password は撃たない", "redis://:Ab3dE@cache.example.test:6379/0", "none"),
            c("SS-6 対照: 空ユーザー名でも低エントロピー password は撃たない", "redis://:aaaaaaaaaa@cache.example.test:6379/0", "none"),
            c("プレースホルダ password", "DSN=mysql://user:password@localhost:3306/dbname", "none"),
            c("変数展開の password", "DSN=postgres://user:${DB_PASSWORD}@host/db", "none"),
            c("検出器のパターンソース行", r#"    (r'(?i)(mysql://)\\S+:\\S+@', "MySQL Connection String"),"#, "none"),
            c("5 文字以下の password は撃たない", "DSN=postgres://appuser:Ab3dE@db.example.test/app", "none"),
            c("低エントロピーの password", "DSN=postgres://appuser:aaaaaaaaaa@db.example.test/app", "none"),
            c("JDBC のプレースホルダ password", "jdbc:postgresql://db.example.test/app?password=changeme", "none"),
            c("環境変数の変数展開", "DB_PASSWORD=${DB_PASSWORD}", "none"),
            c("環境変数のプレースホルダ", "POSTGRES_PASSWORD=password", "none"),
            c("SS-2 対照: 複数の \\n を含む PGPASSWORD は除外する", r"PGPASSWORD=foo\nbar\nbaz\nqux", "none"),
            c("SS-2 対照: 複数の \\r を含む PGPASSWORD は除外する", r"PGPASSWORD=foo\rbar\rbaz\rqux", "none"),
            c("SS-2 対照: 複数の \\t を含む PGPASSWORD は除外する", r"PGPASSWORD=foo\tbar\tbaz\tqux", "none"),
            c("SS-2 対照: my_password はプレースホルダとして除外する", "POSTGRES_PASSWORD=my_password", "none"),
        ]
    }
    stop_pass!();
}

mod credential_generic {
    use super::*;

    fn cases() -> Vec<Case> {
        let v = gen(ALNUM, 24, 101);
        let v15 = gen(ALNUM, 15, 102);
        let v16 = gen(ALNUM, 16, 102);
        let tok_ss = cat(&["9xK2mP4q", "R6sT8uV0", "wX2yZ4"]);
        let sym_pw = cat(&["P@ssw0rd!", "9xK2mP4q#"]);
        let mid_ex = cat(&["9xK2", "example", "8mP4qR6"]);
        let long_your = format!("your_{}", gen(ALNUM, 35, 105));
        let short_your = format!("your_{}", gen(ALNUM, 34, 105));
        let rhs_secret = cat(&["Qm7Xw2Kp9", "Ls4Vd8Nh3Jt"]);
        vec![
            // (?i) のスコープ事故で検出が silent に死ぬのを検知する回帰。必ず陽性ケースを置く
            c("汎用代入層の陽性", format!(r#"password: "{v}""#), "generic"),
            c("汎用代入層の陽性 (シングルクォート、api_key)", format!("api_key = '{v}'"), "generic"),
            c("汎用代入層の陽性 (大文字キー名)", format!(r#"CLIENT_SECRET="{v}""#), "generic"),
            // SS-1: 接頭辞・接尾辞付き変数名、camelCase、非クォート代入、記号入りパスワード
            c("SS-1: 接頭辞付き OPENAI_API_KEY", cat(&["OPENAI_API_", "KEY=", "\"", &tok_ss, "\""]), "generic"),
            c("SS-1: 接頭辞・接尾辞付き STRIPE_SECRET_KEY", cat(&["STRIPE_SECRET_", "KEY=", "\"", &tok_ss, "\""]), "generic"),
            c("SS-1: camelCase 変数名 myApiKey", cat(&["myApi", "Key = ", "\"", &tok_ss, "\""]), "generic"),
            c("SS-1: camelCase 変数名 secretKey", cat(&["secret", "Key = ", "\"", &tok_ss, "\""]), "generic"),
            c("SS-1: 非クォート代入 (.env 形式)", cat(&["API_", "KEY=", &tok_ss]), "generic"),
            c("SS-1: 非クォート代入 (空白区切り)", format!("token = {v}"), "generic"),
            c("SS-1: 記号入りパスワード (!@#)", cat(&["pass", "word = ", "\"", &sym_pw, "\""]), "generic"),
            c("SS-1: 記号入りパスワード ($%^&*~?)", cat(&["pass", "word = ", "\"Xy9$kL%2p^Q7&", "rS*4t~8u?Z\""]), "generic"),
            c("SS-1: $ 始まりパスワード (ダブルクォート)", cat(&["pass", "word = ", "\"$Xy9!kL2m", "P4qR6sT8\""]), "generic"),
            c("SS-1: シングルクォート 16 文字境界", cat(&["api_", "key = '", &v16, "'"]), "generic"),
            c("SS-1: シングルクォート全記号 (!@#$%^&*~?\\)", cat(&["api_", "key = '", "Xy9!@kL#2$p%Q7", "^r&S*4t~?8\\m'"]), "generic"),
            c("SS-1: $ 始まりパスワード (シングルクォート)", cat(&["pass", "word = '", "$uperS3cret", "!9xK2'"]), "generic"),
            c("SS-1: バッククォート囲み代入 (JS template literal)", cat(&["const api", "Key = `", &tok_ss, "`;"]), "generic"),
            c("SS-1: $ 始まりパスワード (非クォート)", cat(&["OPENAI_API_", "KEY=$Xy9!kL2m", "P4qR6sT8"]), "generic"),
            c("SS-1: 非クォート全記号 (!@#$%^&*~?\\)", cat(&["API_", "KEY=Xy9!@kL#2$p%Q7", "^r&S*4t~?8\\m"]), "generic"),
            c("SS-1: 非クォート末尾空白先読み (コメント前)", cat(&["API_", "KEY=", &tok_ss, " # inline comment"]), "generic"),
            c("SS-1: 非クォート末尾シングルクォート先読み", cat(&["sh -c 'API_", "KEY=", &tok_ss, "'"]), "generic"),
            c("SS-1: Markdown インラインコード (バッククォート先読み)", cat(&["Run `OPENAI_API_", "KEY=", &tok_ss, "` locally"]), "generic"),
            c("SS-1: シェルパイプ先読み (|)", cat(&["API_", "KEY=", &tok_ss, "|tee out.log"]), "generic"),
            c("SS-1: Go 短縮宣言 (:=)", cat(&["api", "Key := \"", &tok_ss, "\""]), "generic"),
            c("SS-1 境界: 16 文字の非クォート値", cat(&["API_", "KEY=", &v16]), "generic"),
            c("SS-1 境界: 16 文字の接頭辞付きクォート値", cat(&["OPENAI_API_", "KEY=", "\"", &v16, "\""]), "generic"),
            // SS-2: バックスラッシュ単体、単発 \n/\r/\t、my_ + ランダム値、途中の偶然一致、40 文字境界
            c("SS-2: バックスラッシュを含むパスワード", cat(&["pass", "word = ", "\"Xy9!kL\\", "m2pQ7rS4t\""]), "generic"),
            c("SS-2: 単発 \\n を含むパスワードは除外しない", cat(&["pass", "word = ", "\"Xy9!kL\\n", "2pQ7rS4t\""]), "generic"),
            c("SS-2: 単発 \\t を含む非クォート秘密は除外しない", cat(&["API_", "SECRET=Xy9!kL\\t", "2pQ7rS4t"]), "generic"),
            c("SS-2: 50 文字 + 単発 \\n のパスワードは除外しない", cat(&["pass", "word = ", "\"Xy9!kL\\n", "2pQ7rS4tU6vW8xY0zA2bC4dE6fG8hI0jK2lM4nO6pQ8\""]), "generic"),
            c("SS-2: 40 文字以上では複数 \\n/\\t でも除外しない", cat(&["pass", "word = ", "\"Xy9!kL\\n", "2pQ7rS4t\\t8uV0wX2yZ4aB6cD8eF0gH2iJ4kL6mN8oP0\""]), "generic"),
            c("SS-2: my_ + ランダム値のパスワード", cat(&["pass", "word = ", "\"my_", "9xK2mP4q", "R6sT8uV0\""]), "generic"),
            c("SS-2: ランダム文字列途中の example は除外しない", cat(&["pass", "word = ", "\"", &mid_ex, "\""]), "generic"),
            c("SS-2: 片側のみ区切りの example は除外しない (後続境界)", cat(&["pass", "word = ", "\"9xK2_example", "8mP4qR6\""]), "generic"),
            c("SS-2 境界: 40 文字以上では先頭 your_ でも除外しない", cat(&["API_", "KEY=", &long_your]), "generic"),
            c("FP 抑止対照: クォート付き snake_case パスフレーズは撃つ", cat(&["pass", "word = ", "\"amber_velvet_", "quartz_harbor\""]), "generic"),
            c("FP 抑止対照: クォート付きドット区切り値は撃つ", cat(&["api_", "key = ", "\"alpha.bravo.", "charlie.delta\""]), "generic"),
            c("FP 抑止対照: クォート付きスラッシュ区切りパスフレーズは撃つ", cat(&["pass", "word = ", "\"amber/velvet/", "quartz/harbor\""]), "generic"),
            c("FP 抑止対照: クォート付き先頭スラッシュ値 (非 OS パス) は撃つ", cat(&["pass", "word = ", "\"/alpha/bravo/", "charlie/delta\""]), "generic"),
            c("FP 抑止対照: secret_id でもランダム値は撃つ", cat(&["secret_", "id = \"9xK2mP4q", "R6sT8uV0\""]), "generic"),
            c("FP 抑止対照: ドット区切りランダム hex トークン (v1.<hex>) は撃つ", cat(&["api_", "key = v1.", "a9f3e8c2d4b60175"]), "generic"),
            c("FP 抑止対照: ドット区切りランダム英数字 (prod.<rand>) は撃つ", cat(&["tok", "en = prod.", "k9x2m4p6q8r0s2t4"]), "generic"),
            c("FP 抑止対照: ドット区切り末尾長数字列 (prod.<alpha><digits>) は撃つ", cat(&["tok", "en = prod.", "abcdef1234567890"]), "generic"),
            // negative control (誤検知抑制)
            c("プレースホルダ値", r#"api_key = "YOUR_API_KEY_HERE""#, "none"),
            c("変数展開値", r#"password = "${DB_PASSWORD}""#, "none"),
            c("SS-2 対照: 40 文字以上の変数展開 (${...}) も除外する", r#"password = "${SOME_VERY_LONG_ENV_VARIABLE_NAME_FOR_PROD}""#, "none"),
            c("SS-2 対照: 40 文字以上の山括弧 (<...>) も除外する", r#"password = "<replace-with-very-long-placeholder-secret-value>""#, "none"),
            c("低エントロピー値", r#"token = "aaaaaaaaaaaaaaaaaaaa""#, "none"),
            c("環境変数名そのもの", r#"secret = "SOME_ENV_VAR_NAME""#, "none"),
            c("15 文字以下の値は撃たない", format!(r#"secret = "{v15}""#), "none"),
            c("SS-1 境界: 15 文字のシングルクォート値は撃たない", cat(&["api_", "key = '", &v15, "'"]), "none"),
            c("SS-1 境界: 15 文字の非クォート値は撃たない", cat(&["API_", "KEY=", &v15]), "none"),
            c("SS-1 境界: 15 文字の接頭辞付きクォート値は撃たない", cat(&["OPENAI_API_", "KEY=", "\"", &v15, "\""]), "none"),
            c("SS-2 対照: your_password_here_x はプレースホルダ", r#"password = "your_password_here_x""#, "none"),
            c("SS-2 対照: redacted_api_key_value はプレースホルダ", "API_KEY=redacted_api_key_value", "none"),
            c("SS-2 対照: value-redacted-here はプレースホルダ", r#"api_key = "value-redacted-here""#, "none"),
            c("SS-2 対照: value-fake-here-xx はプレースホルダ", r#"api_key = "value-fake-here-xx""#, "none"),
            c("SS-2 対照: value-dummy-here-x はプレースホルダ", r#"api_key = "value-dummy-here-x""#, "none"),
            c("SS-2 対照: value-placeholder-x はプレースホルダ", r#"api_key = "value-placeholder-x""#, "none"),
            c("SS-2 対照: value-removed-here はプレースホルダ", r#"api_key = "value-removed-here""#, "none"),
            c("SS-2 対照: value-hidden-here-x はプレースホルダ", r#"api_key = "value-hidden-here-x""#, "none"),
            c("SS-2 対照: value-changeme-here はプレースホルダ", r#"api_key = "value-changeme-here""#, "none"),
            c("SS-2 対照: my_secret_password はプレースホルダ", r#"password = "my_secret_password""#, "none"),
            c("SS-2 対照: my_local_secret_val はプレースホルダ (中間語)", r#"password = "my_local_secret_val""#, "none"),
            c("SS-2 対照: my-secret-key-val はプレースホルダ (ハイフン)", r#"api_key = "my-secret-key-val""#, "none"),
            c("SS-2 対照: example_token_value はプレースホルダ", r#"token = "example_token_value""#, "none"),
            c("SS-2 対照: sample-secret-value はプレースホルダ", r#"secret = "sample-secret-value""#, "none"),
            c("SS-2 対照: 先頭 example 始まりのプレースホルダ", format!(r#"api_key = "example{}""#, gen(ALNUM, 20, 104)), "none"),
            c("SS-2 境界: 39 文字の your_ 始まりは除外する", cat(&["API_", "KEY=", &short_your]), "none"),
            c("SS-2 対照: 複数の \\n を含むリテラル文字列は除外する", r#"password = "foo\nbar\nbaz\nqux""#, "none"),
            c("SS-2 対照: 複数の \\r を含むリテラル文字列は除外する", r#"password = "foo\rbar\rbaz\rqux""#, "none"),
            c("SS-2 対照: 複数の \\t を含むリテラル文字列は除外する", r#"password = "foo\tbar\tbaz\tqux""#, "none"),
            c("SS-1 対照: 関数呼び出しは非クォート代入として撃たない", "token = generate_jwt_token(user)", "none"),
            c("SS-1 対照: 括弧前に空白のある snake_case 関数呼び出しは撃たない", "token = generate_jwt_token (user)", "none"),
            c("SS-1 対照: 注釈括弧が後続する非クォート実秘密は撃つ", cat(&["API_", "KEY=9xK2mP4qR6sT8uV0", " (prod)"]), "generic"),
            c("SS-1 対照: URL 値はコロンで止まり撃たない", r#"api_key = "https://docs.fixture-corp.io/auth/reset""#, "none"),
            c("SS-1 対照: 構造区切り文字は撃たない (ダブルクォート :)", r#"api_key = "a1B2c3D4:e5F6g7H8""#, "none"),
            c("SS-1 対照: 構造区切り文字は撃たない (ダブルクォート ,)", r#"api_key = "a1B2c3D4,e5F6g7H8""#, "none"),
            c("SS-1 対照: 構造区切り文字は撃たない (ダブルクォート ;)", r#"api_key = "a1B2c3D4;e5F6g7H8""#, "none"),
            c("SS-1 対照: 構造区切り文字は撃たない (ダブルクォート ()", r#"api_key = "a1B2c3D4(e5F6g7H8""#, "none"),
            c("SS-1 対照: 構造区切り文字は撃たない (ダブルクォート ))", r#"api_key = "a1B2c3D4)e5F6g7H8""#, "none"),
            c("SS-1 対照: 構造区切り文字は撃たない (ダブルクォート <)", r#"api_key = "a1B2c3D4<e5F6g7H8""#, "none"),
            c("SS-1 対照: 構造区切り文字は撃たない (ダブルクォート >)", r#"api_key = "a1B2c3D4>e5F6g7H8""#, "none"),
            c("SS-1 対照: 構造区切り文字は撃たない (シングルクォート :)", r#"api_key = 'a1B2c3D4:e5F6g7H8'"#, "none"),
            c("SS-1 対照: 構造区切り文字は撃たない (シングルクォート ,)", r#"api_key = 'a1B2c3D4,e5F6g7H8'"#, "none"),
            c("SS-1 対照: 構造区切り文字は撃たない (シングルクォート ;)", r#"api_key = 'a1B2c3D4;e5F6g7H8'"#, "none"),
            c("SS-1 対照: 構造区切り文字は撃たない (シングルクォート ()", r#"api_key = 'a1B2c3D4(e5F6g7H8'"#, "none"),
            c("SS-1 対照: 構造区切り文字は撃たない (シングルクォート ))", r#"api_key = 'a1B2c3D4)e5F6g7H8'"#, "none"),
            c("SS-1 対照: 構造区切り文字は撃たない (シングルクォート <)", r#"api_key = 'a1B2c3D4<e5F6g7H8'"#, "none"),
            c("SS-1 対照: 構造区切り文字は撃たない (シングルクォート >)", r#"api_key = 'a1B2c3D4>e5F6g7H8'"#, "none"),
            c("SS-1 対照: 構造区切り文字は撃たない (非クォート :)", "API_KEY=a1B2c3D4:e5F6g7H8", "none"),
            c("SS-1 対照: 構造区切り文字は撃たない (非クォート ,)", "API_KEY=a1B2c3D4,e5F6g7H8", "none"),
            c("SS-1 対照: 構造区切り文字は撃たない (非クォート ;)", "API_KEY=a1B2c3D4;e5F6g7H8", "none"),
            c("SS-1 対照: 構造区切り文字は撃たない (非クォート ()", "API_KEY=a1B2c3D4(e5F6g7H8", "none"),
            c("SS-1 対照: 構造区切り文字は撃たない (非クォート ))", "API_KEY=a1B2c3D4)e5F6g7H8", "none"),
            c("SS-1 対照: 構造区切り文字は撃たない (非クォート <)", "API_KEY=a1B2c3D4<e5F6g7H8", "none"),
            c("SS-1 対照: 構造区切り文字は撃たない (非クォート >)", "API_KEY=a1B2c3D4>e5F6g7H8", "none"),
            // FP 抑止: 比較演算子 ==、語境界、CLI フラグ、非秘密接尾辞、属性参照・パス、バックトラック上限
            c("FP 抑止: == 比較演算子は撃たない", "if password==expected_user_password", "none"),
            c("FP 抑止: 空白付き == 比較演算子は撃たない", "if (password == expected_user_password && ok)", "none"),
            c("FP 抑止: bypass は撃たない", r#"bypass_reason = "emergency-hotfix-deploy""#, "none"),
            c("FP 抑止: passed は撃たない", r#"tests_passed = "integration_suite_v2_ok""#, "none"),
            c("FP 抑止: passport は撃たない", r#"passport_strategy = "oauth2-google-strategy""#, "none"),
            c("FP 抑止: PASSPORT 大文字も撃たない", r#"PASSPORT="A9b8C7d6E5f4G3h2""#, "none"),
            c("FP 抑止: passthrough は撃たない", r#"passthrough_path = "/api/v1/internal/proxy""#, "none"),
            c("FP 抑止: tokenizer は撃たない", r#"tokenizer = "meta-llama/Llama-3.1-8B""#, "none"),
            c("FP 抑止: TOKENIZER 大文字も撃たない", r#"TOKENIZER="A9b8C7d6E5f4G3h2""#, "none"),
            c("FP 抑止: design_token は撃たない", "design_token: primary-background-hover", "none"),
            c("FP 抑止: secret-scan 出力行は撃たない", "secret-scan: error=bad_hunk_header", "none"),
            c("FP 抑止: secret-scan ブランチ名は撃たない", "secret-scan: fix/secret-scan-rules-expand", "none"),
            c("FP 抑止: CLI --password-file は撃たない", "--password-file=/etc/postgres/pgpass.conf", "none"),
            c("FP 抑止: CLI --token-file は撃たない", "--token-file=/var/run/secrets/kubernetes.io/token", "none"),
            c("FP 抑止: CLI --secret-scan-policy は撃たない", "--secret-scan-policy=/Users/alice/.config/secret-scan/policy.json", "none"),
            // SS-4: クォート付き --password=<高エントロピー値> は検出し、--password-file は検出しない
            c("SS-4: クォート付き CLI --password=<高エントロピー> を撃つ", cat(&["--pass", "word=\"Zx9Qw8", "Er7Ty6Ui5Op4\""]), "generic"),
            c("SS-4: 引数として現れるクォート付き --password=<高エントロピー> を撃つ", cat(&["app --pass", "word=\"Zx9Qw8", "Er7Ty6Ui5Op4\""]), "generic"),
            c("SS-4 対照: クォート付き --password-file=<パス> は撃たない", r#"--password-file="/etc/postgres/pgpass.conf""#, "none"),
            c("FP 抑止: secretName は撃たない", "secretName: prod-app-tls-certificate", "none"),
            c("FP 抑止: secretKeyRef は撃たない", "secretKeyRef: database-credentials-prod", "none"),
            c("FP 抑止: secret_sha256 は撃たない", "secret_sha256 = e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "none"),
            c("FP 抑止: password_hash は撃たない", r#"password_hash = "sha256-9f86d081884c7d659a2feaa0c55ad015""#, "none"),
            c("FP 抑止: token_type は撃たない", "token_type: authorization_code", "none"),
            c("FP 抑止: token_endpoint_auth_method は撃たない", "token_endpoint_auth_method: client_secret_basic", "none"),
            c("FP 抑止: api_key_header は撃たない", "api_key_header: X-Custom-Api-Key-Auth", "none"),
            c("FP 抑止: password_policy は撃たない", r#"password_policy = "require-mixed-case-digits""#, "none"),
            c("FP 抑止: secret_rules は撃たない", r#"const secret_rules = "secret-scan/src/secret_rules.rs";"#, "none"),
            c("FP 抑止: process.env 参照は撃たない", "const apiKey = process.env.OPENAI_API_KEY", "none"),
            c("FP 抑止: os.environ 参照は撃たない", "api_key = os.environ.OPENAI_API_KEY", "none"),
            c("FP 抑止: config 属性参照は撃たない", "password = config.database.admin_pw", "none"),
            c("FP 抑止: 数字接尾辞付き config 属性参照 (snake_case) は撃たない", "password = config.database.admin_pw2", "none"),
            c("FP 抑止: 数字接尾辞付き config 属性参照 (camelCase) は撃たない", "password = config.database.adminPw2", "none"),
            // SS-3: 前後をアンダースコアで囲んだ属性名 (Python の name mangling 風) も識別子
            c("SS-3: __ で囲んだ config 属性参照は撃たない", "password = config.__database__.admin_pw", "none"),
            c("SS-3: _ で囲んだ config 属性参照は撃たない", "password = config._database_.admin_pw", "none"),
            // SS-5: 型注釈の PascalCase 型名は識別子であって秘密値ではない
            c("SS-5: 型注釈の PascalCase 型名は撃たない", "token: OptionalSecurityToken = None", "none"),
            c("SS-5: 型注釈の union 型名は撃たない", "token: OptionalSecurityToken | None = None", "none"),
            c("SS-5 対照: 型注釈の外の PascalCase 値は撃つ", cat(&["token = Optional", "SecurityToken"]), "generic"),
            // fix round 6 MUST-1: 型注釈でも代入先が秘密らしいリテラルなら撃つ (SS-5 の fail-open 防止)
            c("MUST-1: 型注釈 + クォート付き秘密リテラル代入は撃つ", format!(r#"token: OptionalSecurityToken = "{rhs_secret}""#), "generic"),
            c("MUST-1: 型注釈 union + クォート付き秘密リテラル代入は撃つ", format!(r#"token: OptionalSecurityToken | None = "{rhs_secret}""#), "generic"),
            c("MUST-1: const 型注釈 + クォート付き秘密リテラル代入は撃つ", format!(r#"const token: OptionalSecurityToken = "{rhs_secret}";"#), "generic"),
            c("MUST-1 変形: シングルクォートの秘密リテラル代入は撃つ", format!("token: OptionalSecurityToken = '{rhs_secret}'"), "generic"),
            c("MUST-1 変形: クォートなしの秘密らしい代入は撃つ", format!("token: OptionalSecurityToken = {rhs_secret}"), "generic"),
            c("MUST-1 変形: 空白なしの型注釈 + クォート付き秘密リテラル代入は撃つ", format!(r#"token: OptionalSecurityToken="{rhs_secret}""#), "generic"),
            // SS-5 埋め込み形 (`Type= 値`): 型名直後の `=` に前空白がなくても後尾全体を同じ RHS ゲートで判定する
            c("SS-5 埋め込み形: 型名直後の空白なし `=` + 裸の秘密らしい値代入は撃つ", format!("token: OptionalSecurityToken= {rhs_secret}"), "generic"),
            c("SS-5 埋め込み形: 空白なし `=` + クォート付き秘密リテラル代入は撃つ", format!(r#"token: OptionalSecurityToken= "{rhs_secret}""#), "generic"),
            c("SS-5 埋め込み形: 空白なし `=` + Some 内クォート付き秘密リテラル代入は撃つ", format!(r#"token: OptionalSecurityToken= Some("{rhs_secret}")"#), "generic"),
            c("SS-5 対照: 空白あり `=` + Some 内クォート付き秘密リテラル代入は撃つ", format!(r#"token: OptionalSecurityToken = Some("{rhs_secret}")"#), "generic"),
            c("SS-5 埋め込み形: 空白なし `=` + Some 内裸の秘密らしい値代入は撃つ", format!("token: OptionalSecurityToken= Some({rhs_secret})"), "generic"),
            c("SS-5 対照: 空白あり `=` + Some 内裸の秘密らしい値代入は撃つ", format!("token: OptionalSecurityToken = Some({rhs_secret})"), "generic"),
            c("SS-5 埋め込み形: 空白なし `=` + リスト内クォート付き秘密リテラル代入は撃つ", format!(r#"token: OptionalSecurityToken= ["{rhs_secret}"]"#), "generic"),
            c("SS-5 対照: 空白あり `=` + リスト内クォート付き秘密リテラル代入は撃つ", format!(r#"token: OptionalSecurityToken = ["{rhs_secret}"]"#), "generic"),
            c("SS-5 埋め込み形: 空白なし `=` + リスト内裸の秘密らしい値代入は撃つ", format!("token: OptionalSecurityToken= [{rhs_secret}]"), "generic"),
            c("SS-5 対照: 空白あり `=` + リスト内裸の秘密らしい値代入は撃つ", format!("token: OptionalSecurityToken = [{rhs_secret}]"), "generic"),
            c("SS-5 埋め込み形: 両側空白なしの裸の秘密らしい値代入は撃つ", format!("token: OptionalSecurityToken={rhs_secret}"), "generic"),
            // `==` は代入ではないため、空白の有無によらず抑止せず検出側に倒れる
            c("SS-5 比較形: 空白なし `==` + 裸の秘密らしい値との比較は撃つ", format!("token: OptionalSecurityToken== {rhs_secret}"), "generic"),
            c("SS-5 比較形: 空白あり `==` + 裸の秘密らしい値との比較は撃つ", format!("token: OptionalSecurityToken == {rhs_secret}"), "generic"),
            c("SS-5 比較形: 両側空白なし `==` + 裸の秘密らしい値との比較は撃つ", format!("token: OptionalSecurityToken=={rhs_secret}"), "generic"),
            c("SS-5 比較形: 空白なし `== None` は代入ではないため撃つ", "token: OptionalSecurityToken== None", "generic"),
            c("SS-5 比較形: 空白あり `== None` は代入ではないため撃つ", "token: OptionalSecurityToken == None", "generic"),
            c("SS-5 維持: Swift 形式の nil 代入は撃たない", "let token: OptionalSecurityToken = nil", "none"),
            c("SS-5 維持: 識別子だけの代入は撃たない", "token: OptionalSecurityToken = SomeLongTypeName", "none"),
            c("SS-5 維持: 短いクォート文字列の代入は撃たない", r#"token: OptionalSecurityToken = "hello""#, "none"),
            c("SS-5 維持: 関数呼び出しの代入は撃たない", "token: OptionalSecurityToken = get_optional_token()", "none"),
            c("SS-5 埋め込み形維持: 空白なし `=` + None 代入は撃たない", "token: OptionalSecurityToken= None", "none"),
            c("SS-5 埋め込み形維持: 空白なし `=` + nil 代入は撃たない", "token: OptionalSecurityToken= nil", "none"),
            c("SS-5 埋め込み形維持: 両側空白なし + nil 代入は撃たない", "token: OptionalSecurityToken=nil", "none"),
            c("SS-5 埋め込み形維持: 空白なし `=` + 識別子だけの代入は撃たない", "token: OptionalSecurityToken= SomeLongTypeName", "none"),
            c("SS-5 埋め込み形維持: 両側空白なし + 識別子だけの代入は撃たない", "token: OptionalSecurityToken=SomeLongTypeName", "none"),
            c("SS-5 埋め込み形維持: 空白なし `=` + Some 内短いクォート代入は撃たない", r#"token: OptionalSecurityToken= Some("hello")"#, "none"),
            c("SS-5 対照維持: 空白あり `=` + Some 内短いクォート代入は撃たない", r#"token: OptionalSecurityToken = Some("hello")"#, "none"),
            c("SS-5 埋め込み形維持: 空白なし `=` + Some(None) 代入は撃たない", "token: OptionalSecurityToken= Some(None)", "none"),
            c("SS-5 埋め込み形維持: 空白なし `=` + リスト内識別子だけの代入は撃たない", "token: OptionalSecurityToken= [SomeLongTypeName]", "none"),
            c("SS-5 埋め込み形維持: 空白なし `=` + 関数呼び出し代入は撃たない", "token: OptionalSecurityToken= get_optional_token()", "none"),
            c("NIT-1: 空白なしの型注釈 + None 代入は撃たない", "token: OptionalSecurityToken=None", "none"),
            c("NIT-1: 空白なしの union 型注釈 + None 代入は撃たない", "token: OptionalSecurityToken|None = None", "none"),
            // SS-6: jdbc の免除が同じ行の generic 秘密まで巻き込んで消さない
            c("SS-6: jdbc 免除時も隣接する generic 秘密を残す", cat(&["url=jdbc:postgresql://host/db?secret=Ab3Cd4", "Ef5Gh6Ij7K&password=Zx9Qw8", "Er7Ty6Ui5"]), "generic").at("example/docs", "jdbc/a.md"),
            c("FP 抑止: self 属性参照は撃たない", "secret_key = self.config.signing_key", "none"),
            c("FP 抑止: Terraform リソース参照は撃たない", "password = aws_secretsmanager_secret.db.id", "none"),
            c("FP 抑止: Terraform var 参照は撃たない", "api_key = var.openai_api_key_secret", "none"),
            c("FP 抑止: snake_case 識別子は撃たない", "token = current_auth_token", "none"),
            c("FP 抑止: リソースパス (projects/...) は撃たない", r#"secret_id = "projects/my-proj/secrets/db-pass""#, "none"),
            c("FP 抑止: 絶対パス (/etc/ssl/...) は撃たない", r#"tls_secret_key = "/etc/ssl/private/server.key""#, "none"),
            c("FP 抑止: 長大トークンでバックトラック超過しない (pass-)", "pass-".repeat(400), "none"),
            c("FP 抑止: 長大トークンでバックトラック超過しない (my_token_)", "my_token_".repeat(300), "none"),
            c("FP 抑止: 長大トークンでバックトラック超過しない (英数字)", "AbCdEfGh".repeat(12500), "none"),
        ]
    }
    stop_pass!();
}

// ---------------------------------------------------------------------------
// 検出ルール単体 (rule id まで見る)
// ---------------------------------------------------------------------------

mod detection_rules {
    use super::*;

    fn cases() -> Vec<Case> {
        let ya = cat(&["ya", "29."]);
        let ya_val = gen(URLSAFE, 28, 201);
        let (dtc, dts) = (cat(&["dt0", "c01"]), cat(&["dt0", "s01"]));
        let (dt_pub, dt_sec) = (gen(UPNUM, 24, 202), gen(UPNUM, 64, 203));
        let (h32, h40) = (gen(HEX, 32, 204), gen(HEX, 40, 205));
        let g = guid(206);
        let xs = gen(B64, 40, 207);
        let st = gen(B64, 120, 208);
        let stripe = gen(ALNUM, 24, 209);
        let sk = cat(&["sk_", "test_"]);
        let rk = cat(&["rk_", "test_"]);
        let (doc_sec, doc_st) = (aws_doc_secret(), aws_doc_session());
        vec![
            // 検知漏れだったルール (止める側)
            c("ya29 の OAuth access token", format!("Authorization: Bearer {ya}{ya_val}"), "gcp-oauth-token"),
            c("ya29 の内部に . を持つ形 (ya29.c.)", format!("token {ya}c.{ya_val}"), "gcp-oauth-token"),
            c("Dynatrace dt0c01 token (24 + 64)", format!("Authorization: Api-Token {dtc}.{dt_pub}.{dt_sec}"), "dynatrace"),
            c("Dynatrace dt0s01 token (24 + 64)", format!("TOKEN={dts}.{dt_pub}.{dt_sec}"), "dynatrace"),
            c("DD_API_KEY (環境変数の形、16 進 32 桁)", format!("DD_API_KEY={h32}"), "datadog-api-key"),
            c("DD_APP_KEY (環境変数の形、16 進 40 桁)", format!("DD_APP_KEY={h40}"), "datadog-app-key"),
            c("application_key (クォート付きの代入、40 桁)", format!(r#"application_key: "{h40}""#), "datadog-app-key"),
            // Datadog の別の書き方 (HTTP header の DD-API-KEY、DATADOG_API_KEY、DD_APPLICATION_KEY)
            c("DD-API-KEY (HTTP header の形)", format!("DD-API-KEY: {h32}"), "datadog-api-key"),
            c("DD-API-KEY (curl の -H、クォート付き)", format!(r#"curl -H "DD-API-KEY: {h32}" https://api.example.test/"#), "datadog-api-key"),
            c("dd-api-key (header 名は大文字小文字を問わない)", format!("dd-api-key: {h32}"), "datadog-api-key"),
            c("DATADOG_API_KEY (環境変数の形)", format!("DATADOG_API_KEY={h32}"), "datadog-api-key"),
            c("DD_APPLICATION_KEY (環境変数の形)", format!("DD_APPLICATION_KEY={h40}"), "datadog-app-key"),
            c("Splunk HEC の Authorization header", format!("Authorization: Splunk {g}"), "splunk-hec"),
            c("AWS の XML <SecretAccessKey> (40 桁)", format!("<SecretAccessKey>{xs}</SecretAccessKey>"), "aws-secret-xml"),
            c("Stripe sk_test_", format!("STRIPE_KEY={sk}{stripe}"), "stripe"),
            c("Stripe rk_test_", format!("STRIPE_KEY={rk}{stripe}"), "stripe"),
            c("MAC のハイフン区切り (実 MAC)", "gw A4-83-E7-11-22-33 up", "mac"),
            c("対照: EXAMPLE を抜いた session token は止める", format!("aws_session_token={st}"), "aws-session-token"),
            c("対照: EXAMPLE を抜いた secret は止める", format!("aws_secret_access_key={xs}"), "aws-secret-key"),
            c("AWS: EXAMPLE を含む secret はキー名付きでも通す", format!("aws_secret_access_key={}", replace_range(&xs, 20, 27, "EXAMPLE")), "none"),
            c("AWS: EXAMPLE を含む XML <SecretAccessKey> は通す", format!("<SecretAccessKey>{}</SecretAccessKey>", replace_range(&xs, 20, 27, "EXAMPLE")), "none"),
            c("AWS: EXAMPLE を含む session token は通す", format!("aws_session_token={}", replace_range(&st, 60, 67, "EXAMPLE")), "none"),
            c("AWS 公式 docs の secret access key (キー名付き)", format!("aws_secret_access_key={doc_sec}"), "none"),
            c("AWS 公式 docs の secret access key (XML)", format!("<SecretAccessKey>{doc_sec}</SecretAccessKey>"), "none"),
            c("AWS 公式 docs の session token", format!("aws_session_token={doc_st}"), "none"),
            c("Dynatrace: 桁数違いは撃たない", format!("Api-Token {dtc}.abc123.abcdefjhij1234567890"), "none"),
            c("Datadog: 31 桁の 16 進は撃たない", format!("DD_API_KEY={}", &h32[..31]), "none"),
            c("Datadog: 33 桁の 16 進は撃たない", format!("DD_API_KEY={h32}a"), "none"),
            c("Datadog: 41 桁の 16 進は撃たない (桁数の境界)", format!("DD_APP_KEY={h40}a"), "none"),
            c("Datadog: 低エントロピーの 16 進 (全部 0)", "DD_API_KEY=00000000000000000000000000000000", "none"),
            c("DD-API-KEY: 環境変数の参照は撃たない", "curl -H \"DD-API-KEY: ${DD_API_KEY}\" https://api.example.test/", "none"),
            c("DD-API-KEY: プレースホルダは撃たない", "DD-API-KEY: <your-api-key>", "none"),
            c("DD-API-KEY: 33 桁の 16 進は撃たない", format!("DD-API-KEY: {h32}a"), "none"),
            c("DD-API-KEY: 低エントロピーの 16 進 (全部 0)", "DD-API-KEY: 00000000000000000000000000000000", "none"),
            c("DATADOG_API_KEY: 31 桁の 16 進は撃たない", format!("DATADOG_API_KEY={}", &h32[..31]), "none"),
            c("DATADOG_API_KEY: 環境変数の参照は撃たない", "DATADOG_API_KEY=${DATADOG_API_KEY}", "none"),
            c("DATADOG_API_KEY: 低エントロピーの 16 進 (全部 0)", "DATADOG_API_KEY=00000000000000000000000000000000", "none"),
            c("DD_APPLICATION_KEY: 41 桁の 16 進は撃たない", format!("DD_APPLICATION_KEY={h40}a"), "none"),
            c("DD_APPLICATION_KEY: 環境変数の参照は撃たない", "DD_APPLICATION_KEY=$DD_APPLICATION_KEY", "none"),
            c("DD_APPLICATION_KEY: 低エントロピーの 16 進 (全部 0)", "DD_APPLICATION_KEY=0000000000000000000000000000000000000000", "none"),
            c("Splunk: header 形でない GUID は撃たない", format!("tenant {g}"), "none"),
            c("ya29 を含む短い語は撃たない", "build ya29.ok", "none"),
            c("Splunk: 低エントロピーの GUID (全部 0)", "Authorization: Splunk 00000000-0000-0000-0000-000000000000", "none"),
            c("Datadog app key: 低エントロピーの 16 進 (全部 0)", "DD_APP_KEY=0000000000000000000000000000000000000000", "none"),
        ]
    }
    stop_pass!();
}

mod kept_exclusions {
    use super::*;

    // 既存の除外が新ルール追加後も残っていること (RFC 2606 / 5737 / 3849 / 7042)
    fn cases() -> Vec<Case> {
        vec![
            c("RFC 2606 の予約 TLD (.test)", "mail user@foo.test", "none"),
            c("RFC 2606 の予約 TLD (.invalid)", "mail user@host.invalid", "none"),
            c("RFC 2606 の予約 TLD (.localhost)", "mail user@app.localhost", "none"),
            c("RFC 5737 TEST-NET-2", "host 198.51.100.7", "none"),
            c("RFC 5737 TEST-NET-3", "host 203.0.113.9", "none"),
            c("RFC 3849 文書用 IPv6", "host 2001:db8::1", "none"),
            c("RFC 7042 文書用 MAC (コロン、末尾 ff)", "mac 00:00:5e:00:53:ff", "none"),
        ]
    }
    only_pass!();
}

// 元の test に無かったルール (gh / slack / llm / pem / jwt / npm / gcp / azure の各ルール)
mod prefix_rules {
    use super::*;

    fn cases() -> Vec<Case> {
        let gh = cat(&["gh", "p_"]);
        let gho = cat(&["gh", "o_"]);
        let pat = cat(&["github", "_pat_"]);
        let slack = cat(&["xo", "xb-"]);
        let sk = cat(&["sk", "-"]);
        let ant = cat(&["sk", "-ant-"]);
        let pem = |kind: &str| cat(&["-----BEGIN", kind, " PRIVATE", " KEY-----"]);
        let putty = |ver: &str, alg: &str| cat(&["PuTTY-User", "-Key-File-", ver, ": ", alg]);
        let age_sec = cat(&["AGE-SECRET", "-KEY-1"]);
        let age_pub = cat(&["age", "1"]);
        let age_sec_lower = cat(&["age-secret", "-key-1"]);
        let jwt = |a: u64| format!("{}{}.{}{}.{}", cat(&["ey", "J"]), gen(URLSAFE, 20, a), cat(&["ey", "J"]), gen(URLSAFE, 20, a + 1), gen(URLSAFE, 24, a + 2));
        let npm = cat(&["npm", "_"]);
        let aiza = cat(&["AI", "za"]);
        let refresh = cat(&["1/", "/0"]);
        let acct_key = cat(&["Account", "Key="]);
        let st = gen(B64, 120, 313);
        let pkid = cat(&[r#""private"#, r#"_key_id""#, ": ", "\""]);
        vec![
            c("aws-akid: AKIA", format!("key {}", akid("AKIA", 301)), "aws-akid"),
            c("aws-akid: ASIA (STS の一時 key)", format!("key {}", akid("ASIA", 302)), "aws-akid"),
            c("aws-akid: ABIA", format!("key {}", akid("ABIA", 303)), "aws-akid"),
            c("aws-akid: ACCA", format!("key {}", akid("ACCA", 304)), "aws-akid"),
            c("gh-token: ghp_ (36 桁の英数字)", format!("GH={gh}{}", gen(ALNUM, 36, 305)), "gh-token"),
            c("gh-token: gho_ (40 桁の英数字)", format!("GH={gho}{}", gen(ALNUM, 40, 306)), "gh-token"),
            c("gh-pat: github_pat_ (82 桁)", format!("GH={pat}{}", gen(ALNUM_US, 82, 307)), "gh-pat"),
            c("slack: xoxb-", format!("SLACK={slack}{}-{}", gen(DIGITS, 12, 308), gen(ALNUM, 24, 309)), "slack"),
            c("llm-key: sk-", format!("KEY={sk}{}", gen(ALNUM, 40, 310)), "llm-key"),
            c("llm-key: sk-ant-", format!("KEY={ant}{}", gen(URLSAFE, 40, 311)), "llm-key"),
            c("stripe: sk_live_", format!("KEY={}{}", cat(&["sk_", "live_"]), gen(ALNUM, 24, 312)), "stripe"),
            c("pem: RSA PRIVATE KEY の header", pem(" RSA"), "pem"),
            c("pem: 種別無しの PRIVATE KEY の header", pem(""), "pem"),
            c("pem: PGP PRIVATE KEY BLOCK の header", cat(&["-----BEGIN", " PGP", " PRIVATE", " KEY BLOCK-----"]), "pem"),
            c("pem: SSH2 ENCRYPTED PRIVATE KEY の header", cat(&["-----BEGIN", " SSH2 ENCRYPTED", " PRIVATE", " KEY-----"]), "pem"),
            c("pem: RFC 4716 SSH2 ENCRYPTED PRIVATE KEY (4-dash + space)", cat(&["---- BEGIN", " SSH2 ENCRYPTED", " PRIVATE", " KEY ----"]), "pem"),
            c("pem: ハイフン入りラベル (RSA-PSS PRIVATE KEY)", cat(&["-----BEGIN", " RSA-PSS", " PRIVATE", " KEY-----"]), "pem"),
            c("putty-key: v1 header (ssh-dss)", putty("1", "ssh-dss"), "putty-key"),
            c("putty-key: v2 header (ssh-rsa)", putty("2", "ssh-rsa"), "putty-key"),
            c("putty-key: v3 header (ssh-ed25519)", putty("3", "ssh-ed25519"), "putty-key"),
            c("putty-key: diff 削除行 (-PuTTY-...)", format!("-{}", putty("3", "ssh-ed25519")), "putty-key"),
            c("age-secret-key: 58 桁の本体", format!("val: {age_sec}{}", gen(BECH32_UPPER, 58, 329)), "age-secret-key"),
            c("age-secret-key: JSON 等のリテラル \\n 直後の鍵", format!(r#"{{"key":"created: 2026-01-01\n{age_sec}{}"}}"#, gen(BECH32_UPPER, 58, 329)), "age-secret-key"),
            c("age-secret-key: diff 削除行 (-AGE-SECRET-KEY-1...)", format!("-{age_sec}{}", gen(BECH32_UPPER, 58, 329)), "age-secret-key"),
            c("age-secret-key: 全小文字形 (58 桁)", format!("val: {age_sec_lower}{}", gen(BECH32_LOWER, 58, 329)), "age-secret-key"),
            c("jwt: 3 部構成", format!("Authorization: Bearer {}", jwt(320)), "jwt"),
            c("npm: npm_ (36 桁)", format!("NPM={npm}{}", gen(ALNUM, 36, 321)), "npm"),
            c("aws-session-token: キー名付き", format!("aws_session_token={st}"), "aws-session-token"),
            c("gcp-api-key: AIza (35 桁)", format!("key={aiza}{}", gen(URLSAFE, 35, 322)), "gcp-api-key"),
            c("gcp-refresh: 1//0 の refresh token", format!("refresh {refresh}{}", gen(URLSAFE, 40, 323)), "gcp-refresh"),
            c("gcp-sa-json: private_key_id (16 進 40 桁)", format!("  {pkid}{}\",", gen(HEX, 40, 324)), "gcp-sa-json"),
            c("azure-storage: AccountKey= (80 桁以上)", format!("Conn;{acct_key}{}", gen(B64, 88, 325)), "azure-storage"),
            c("azure-client-secret: AZURE_CLIENT_SECRET", format!("AZURE_CLIENT_SECRET={}", gen(AZ, 40, 326)), "azure-client-secret"),
            c("azure-adv2: 8Q~ を含む client secret", format!("secret {}8Q~{}", gen(ALNUM, 3, 327), gen(AZ, 34, 328)), "azure-adv2"),
            c("aws-akid: 15 桁は撃たない", format!("key {}", &akid("AKIA", 301)[..19]), "none"),
            c("aws-akid: 17 桁は撃たない (後ろの境界)", format!("key {}A", akid("AKIA", 301)), "none"),
            c("aws-akid: 小文字は撃たない", format!("key {}", akid("AKIA", 301).to_lowercase()), "none"),
            c("gh-token: 35 桁は撃たない", format!("GH={gh}{}", gen(ALNUM, 35, 305)), "none"),
            c("gh-pat: 81 桁は撃たない", format!("GH={pat}{}", gen(ALNUM_US, 81, 307)), "none"),
            c("slack: 10 桁未満は撃たない", format!("SLACK={slack}short"), "none"),
            c("slack: xoxz- は撃たない", format!("SLACK={}{}", cat(&["xo", "xz-"]), gen(ALNUM, 24, 309)), "none"),
            c("llm-key: 短い値は撃たない", format!("KEY={sk}short"), "none"),
            c("llm-key: 語の途中の sk- は撃たない", "risk-assessment-framework-document", "none"),
            c("pem: 公開鍵 / 証明書は撃たない", "-----BEGIN CERTIFICATE-----", "none"),
            c("pem: PGP 公開鍵ブロックは撃たない", "-----BEGIN PGP PUBLIC KEY BLOCK-----", "none"),
            c("pem: SSH2 公開鍵は撃たない", "-----BEGIN SSH2 PUBLIC KEY-----", "none"),
            c("pem: RFC 4716 SSH2 公開鍵 (4-dash + space) は撃たない", "---- BEGIN SSH2 PUBLIC KEY ----", "none"),
            c("putty-key: Public-Lines のみの行は撃たない", "Public-Lines: 6", "none"),
            c("putty-key: 単語 PuTTY のみは撃たない", "use PuTTY to connect", "none"),
            c("putty-key: version 4 は撃たない", putty("4", "ssh-ed25519"), "none"),
            c("putty-key: version 0 は撃たない", putty("0", "ssh-rsa"), "none"),
            c("putty-key: コロン無しは撃たない", cat(&["PuTTY-User", "-Key-File-", "2"]), "none"),
            c("putty-key: コロン後ろが空は撃たない", cat(&["PuTTY-User", "-Key-File-", "2", ":"]), "none"),
            c("putty-key: 小文字は撃たない", putty("2", "ssh-rsa").to_lowercase(), "none"),
            c("age-secret-key: 公開鍵 (age1 + 小文字 58 桁) は撃たない", format!("pub: {age_pub}{}", gen(BECH32_LOWER, 58, 329)), "none"),
            c("age-secret-key: 57 桁は撃たない", format!("val: {age_sec}{}", gen(BECH32_UPPER, 57, 329)), "none"),
            c("age-secret-key: 59 桁は撃たない (後ろの境界)", format!("val: {age_sec}{}", gen(BECH32_UPPER, 59, 329)), "none"),
            c("age-secret-key: 小文字 prefix + 大文字本体は撃たない", format!("val: {age_sec_lower}{}", gen(BECH32_UPPER, 58, 329)), "none"),
            c("age-secret-key: 大文字 prefix + 小文字本体は撃たない", format!("val: {age_sec}{}", gen(BECH32_LOWER, 58, 329)), "none"),
            c("age-secret-key: 非 Bech32 文字 B を含む 58 桁は撃たない", format!("val: {age_sec}{}", replace_range(&gen(BECH32_UPPER, 58, 329), 10, 11, "B")), "none"),
            c("age-secret-key: 非 Bech32 文字 1 を含む 58 桁は撃たない", format!("val: {age_sec}{}", replace_range(&gen(BECH32_UPPER, 58, 329), 10, 11, "1")), "none"),
            c("jwt: 2 部構成は撃たない", format!("t {}{}.{}{}", cat(&["ey", "J"]), gen(URLSAFE, 20, 320), cat(&["ey", "J"]), gen(URLSAFE, 20, 321)), "none"),
            c("npm: 35 桁は撃たない", format!("NPM={npm}{}", gen(ALNUM, 35, 321)), "none"),
            c("npm: 37 桁は撃たない (後ろの境界)", format!("NPM={npm}{}", gen(ALNUM, 37, 321)), "none"),
            c("gcp-api-key: 34 桁は撃たない", format!("key={aiza}{}", gen(URLSAFE, 34, 322)), "none"),
            c("gcp-oauth-sec: 27 桁は撃たない", format!("val: {}{}", cat(&["GOC", "SPX-"]), gen(URLSAFE, 27, 12)), "none"),
            c("gcp-oauth-sec: 27 桁でも client_secret 代入なら generic が撃つ", format!("client_secret: {}{}", cat(&["GOC", "SPX-"]), gen(URLSAFE, 27, 12)), "generic"),
            c("azure-storage: 79 桁は撃たない", format!("Conn;{acct_key}{}", gen(B64, 79, 325)), "none"),
            c("azure-client-secret: プレースホルダは撃たない", "AZURE_CLIENT_SECRET=your-client-secret-goes-here-0000", "none"),
            c("azure-adv2: 33 桁は撃たない", format!("secret {}8Q~{}", gen(ALNUM, 3, 327), gen(AZ, 33, 328)), "none"),
        ]
    }
    stop_pass!();
}

// ---------------------------------------------------------------------------
// 行内 pragma / policy の exempt / policy 未登録の repo
// ---------------------------------------------------------------------------

mod pragma {
    use super::*;

    fn cases() -> Vec<Case> {
        let gh = cat(&["gh", "p_"]);
        let gh_val = gen(ALNUM, 36, 305);
        let gcp_sec = format!("{}{}", cat(&["GOC", "SPX-"]), gen(URLSAFE, 28, 12));
        let db_pw = gen(ALNUM, 12, 91);
        let putty_v3 = cat(&["PuTTY-User", "-Key-File-", "3", ": ssh-ed25519"]);
        let age_sec_val = format!("{}{}", cat(&["AGE-SECRET", "-KEY-1"]), gen(BECH32_UPPER, 58, 329));
        vec![
            c("行内 pragma (net-mac)", "gw=a4:83:e7:11:22:33  # secret-scan-gate:allow", "none"),
            c("行内 pragma (net-ipv4)", "resolver=8.8.8.8  # secret-scan-gate:allow", "none"),
            c("行内 pragma (net-ipv6)", "nameserver 2001:4860:4860::8888  # secret-scan-gate:allow", "none"),
            c("行内 pragma (email)", format!("contact {}  # secret-scan-gate:allow", mail()), "none"),
            c("行の途中に pragma がある識別子行 (net-mac)", "gw=a4:83:e7:11:22:33 # secret-scan-gate:allow note", "none"),
            c("行内 pragma (credential は飛ばさない)", format!("key = {} secret-scan-gate:allow", akid("AKIA", 11)), "aws-akid"),
            c("行内 pragma (ghp_ トークンは飛ばさない)", format!("GH={gh}{gh_val}  # secret-scan-gate:allow"), "gh-token"),
            c("行内 pragma (putty-key は飛ばさない)", format!("{putty_v3} # secret-scan-gate:allow"), "putty-key"),
            c("行内 pragma (age-secret-key は飛ばさない)", format!("{age_sec_val} # secret-scan-gate:allow"), "age-secret-key"),
            c("行内 pragma (cloud-credential は飛ばさない)", format!("client_secret: {gcp_sec}  # secret-scan-gate:allow"), "gcp-oauth-sec"),
            c("行内 pragma (db-credential は飛ばさない)", format!("export PGPASSWORD={db_pw}  # secret-scan-gate:allow"), "env"),
            c("混在行 (グローバル IPv4 + credential + pragma) は credential のみ報告", format!("host=8.8.8.8 key={} # secret-scan-gate:allow", akid("AKIA", 11)), "aws-akid"),
            c("行の途中に pragma がある混在行 (credential + pragma + IPv4)", format!("key={} # secret-scan-gate:allow host=8.8.8.8", akid("AKIA", 11)), "aws-akid"),
            c("対照: pragma 無しの同じ行は止める", "gw=a4:83:e7:11:22:33", "mac"),
        ]
    }
    stop_pass!();
}

mod policy_exempt {
    use super::*;
    const D: &str = "example/docs";

    fn cases() -> Vec<Case> {
        let akid = akid("AKIA", 11);
        let v = gen(ALNUM, 24, 101);
        vec![
            // paths x classes (class のワイルドカード)
            c("docs/** の net-* 免除: MAC", "gateway=a4:83:e7:11:22:33", "none").at(D, "docs/guide.md"),
            c("docs/** の net-* 免除: IPv4", "resolver=8.8.8.8", "none").at(D, "docs/guide.md"),
            c("docs/** の net-* 免除: IPv6", "nameserver 2001:4860:4860::8888", "none").at(D, "docs/guide.md"),
            c("fnmatch の * は / を越える (docs/a/b/c.md)", "gateway=a4:83:e7:11:22:33", "none").at(D, "docs/a/b/c.md"),
            c("免除 class に含まれない email は止める", format!("contact {}", mail()), "email").at(D, "docs/guide.md"),
            c("免除 path でも credential は止める", format!("aws_access_key_id = {akid}"), "aws-akid").at(D, "docs/guide.md"),
            c("免除 path の外は止める", "gateway=a4:83:e7:11:22:33", "mac").at(D, "src/guide.md"),
            c("path の接頭辞だけ似ていても免除しない (docs-old/)", "gateway=a4:83:e7:11:22:33", "mac").at(D, "docs-old/guide.md"),
            c("免除は repo ごと (exempt 無しの repo では止める)", "gateway=a4:83:e7:11:22:33", "mac").at("example/repo", "docs/guide.md"),
            // rule 単位 (`class/rule`)
            c("rule 単位の免除: net-mac/mac は MAC を通す", "gateway=a4:83:e7:11:22:33", "none").at(D, "notes/a.md"),
            c("rule 単位の免除: 深い path でも通す", "gateway=a4:83:e7:11:22:33", "none").at(D, "notes/x/y/a.md"),
            c("rule 単位の免除: 同じ path の IPv4 は止める", "resolver=8.8.8.8", "ipv4").at(D, "notes/a.md"),
            c("rule 単位の免除: credential/generic は generic を通す", format!(r#"password: "{v}""#), "none").at(D, "extra/a.md"),
            c("rule 単位の免除: 同じ class の別 rule は止める", format!("aws_access_key_id = {akid}"), "aws-akid").at(D, "extra/a.md"),
            c("rule 単位の指定はワイルドカードを解さない", "gateway=a4:83:e7:11:22:33", "mac").at(D, "wild/a.md"),
        ]
    }
    stop_pass!();
}

// ---------------------------------------------------------------------------
// 差分の読み取り
// ---------------------------------------------------------------------------

// (説明, repo, diff, 期待する (file, line) の列)
type DiffCase = (&'static str, &'static str, &'static str, Vec<(&'static str, u64)>);

fn diff_ng(cases: &[DiffCase], want_found: bool) {
    let t = Tmp::new();
    let policy = t.file("policy.json", &policy_json().to_string());
    let (mut n, mut ng) = (0, Vec::new());
    for (desc, repo, diff, want) in cases.iter().filter(|k| !k.3.is_empty() == want_found) {
        n += 1;
        let out = scan(&policy, repo, diff);
        let got: Option<Vec<(String, u64)>> = findings(&out).map(|f| {
            f.iter().map(|x| (x["file"].as_str().unwrap_or("?").to_string(), x["line"].as_u64().unwrap_or(u64::MAX))).collect()
        });
        let want: Vec<(String, u64)> = want.iter().map(|(f, l)| (f.to_string(), *l)).collect();
        if got.as_ref() != Some(&want) {
            ng.push(format!("  NG {desc}: 期待 {want:?} / 実際 {got:?} stderr={}", out.stderr.trim()));
        }
    }
    assert!(n > 0, "走らせるケースが 0 件");
    assert!(ng.is_empty(), "{} 件中 {} 件失敗\n{}", n, ng.len(), ng.join("\n"));
}

// 8.8.8.8 / 8.8.4.4 (global IPv4) を検出の目印にして、(file, line) だけを見る
fn diff_cases() -> Vec<DiffCase> {
    let r = "example/repo";
    vec![
        ("削除のみの差分 (+++ /dev/null)", r, "--- a/f.md\n+++ /dev/null\n@@ -1 +0,0 @@\n-8.8.8.8\n", vec![]),
        ("+++ /dev/null の後の + 行は追跡しない", r, "+++ /dev/null\n@@ -0,0 +1 @@\n+8.8.8.8\n", vec![]),
        ("削除行 (-) は見ない", r, "+++ b/f.md\n@@ -1 +0,0 @@\n-8.8.8.8\n", vec![]),
        ("文脈行 (空白始まり) は見ない", r, "+++ b/f.md\n@@ -1 +1 @@\n 8.8.8.8\n", vec![]),
        ("+++ ヘッダの無い追加行は見ない", r, "+8.8.8.8\n", vec![]),
        ("空の差分", r, "", vec![]),
        ("追加行 1 件", r, "+++ b/f.md\n@@ -0,0 +1 @@\n+8.8.8.8\n", vec![("f.md", 1)]),
        ("a/ 接頭辞も剥がす", r, "+++ a/f.md\n@@ -0,0 +1 @@\n+8.8.8.8\n", vec![("f.md", 1)]),
        ("CRLF の差分", r, "+++ b/f.md\r\n@@ -0,0 +1 @@\r\n+8.8.8.8\r\n", vec![("f.md", 1)]),
        (
            "複数ファイル",
            r,
            "diff --git a/a.md b/a.md\n+++ b/a.md\n@@ -0,0 +1 @@\n+8.8.8.8\ndiff --git a/d/b.md b/d/b.md\n+++ b/d/b.md\n@@ -0,0 +3 @@\n+x\n+y\n+8.8.4.4\n",
            vec![("a.md", 1), ("d/b.md", 5)],
        ),
        ("hunk ごとに行番号を取り直す", r, "+++ b/f.md\n@@ -1,0 +5,2 @@\n+x\n+8.8.8.8\n@@ -9 +20 @@\n+8.8.4.4\n", vec![("f.md", 6), ("f.md", 20)]),
        ("hunk が無ければ行番号は 0 から数える", r, "+++ b/f.md\n+x\n+8.8.8.8\n", vec![("f.md", 1)]),
        (
            "削除行と文脈行も数えて hunk の終わりを決め、行番号は文脈行でも進める",
            r,
            "+++ b/a.md\n@@ -1,2 +1,2 @@\n-x\n y\n+8.8.8.8\ndiff --git a/b.md b/b.md\n--- /dev/null\n+++ b/b.md\n@@ -0,0 +1 @@\n+8.8.4.4\n",
            vec![("a.md", 2), ("b.md", 1)],
        ),
        // hunk の中の `+` 始まりの行は、内容が `++ ` で始まっていても追加行として読む (従来の実装も同じ)
        (
            "内容が ++ で始まる追加行を file header と読まず path を保つ",
            r,
            "+++ b/f.md\n@@ -0,0 +1,3 @@\n+8.8.8.8\n+++ b/other.md\n+8.8.4.4\n",
            vec![("f.md", 1), ("f.md", 3)],
        ),
        (
            "内容が ++ /dev/null の行の後も走査を続ける",
            r,
            "+++ b/f.md\n@@ -0,0 +1,3 @@\n+++ /dev/null\n+8.8.8.8\n+8.8.4.4\n",
            vec![("f.md", 2), ("f.md", 3)],
        ),
        (
            "内容が ++ で始まる行で別 file の除外に切り替わらない",
            "example/docs",
            "+++ b/f.md\n@@ -0,0 +1,2 @@\n+++ b/docs/x\n+8.8.8.8\n",
            vec![("f.md", 2)],
        ),
        ("内容が ++ で始まり直後に値が続く行も走査する", r, "+++ b/f.md\n@@ -0,0 +1 @@\n+++8.8.8.8\n", vec![("f.md", 1)]),
        ("内容が ++ だけの追加行も 1 行として数える", r, "+++ b/f.md\n@@ -0,0 +1,2 @@\n+++\n+8.8.8.8\n", vec![("f.md", 2)]),
        // git が行を区切るのは `\n` だけ。`\x0c` や U+2028 は行の内容で、hunk の行数の勘定を割らない (従来の実装も同じ)
        (
            "追加行の内容に form feed と +++ /dev/null があっても hunk を早く終わらせない",
            r,
            "+++ b/f.md\n@@ -0,0 +1 @@\n+x\x0c+++ /dev/null\n@@ -9,0 +10 @@\n+8.8.8.8\n",
            vec![("f.md", 10)],
        ),
        (
            "追加行の内容に U+2028 と +++ b/docs/y があっても除外の path に切り替わらない",
            "example/docs",
            "+++ b/f.md\n@@ -0,0 +1 @@\n+x\u{2028}+++ b/docs/y\n@@ -9,0 +10 @@\n+8.8.8.8\n",
            vec![("f.md", 10)],
        ),
        ("区切り文字より後ろの値も同じ行として走査する", r, "+++ b/f.md\n@@ -0,0 +1 @@\n+x\x0c8.8.8.8\n", vec![("f.md", 1)]),
        ("pragma の行だけ飛ばし、次の行は見る", r,"+++ b/f.md\n@@ -0,0 +1,2 @@\n+8.8.8.8 # secret-scan-gate:allow\n+8.8.4.4\n", vec![("f.md", 2)]),
        // hunk の外の `+++` で始まる行は、直後が空白でなければ file header でなく追加行 (`+++ ` だけが header)。
        // 呼び出し側が本文を diff に包む形では、本文の 2 行目以降がこの位置に来る
        ("hunk の外の +++ 直後が空白でない行は追加行", r, "+++ b/f.md\n@@ -0,0 +1 @@\n+x\n+++8.8.8.8\n", vec![("f.md", 2)]),
        ("hunk の外の +++ 始まりの行 (本文を包む形)", r, "+++ b/body\n@@ -0,0 +1 @@\n+hello\n+++k 8.8.8.8\n", vec![("body", 2)]),
        ("+++ だけの行も追加行として数える", r, "+++ b/f.md\n+++\n+8.8.8.8\n", vec![("f.md", 1)]),
        (
            "exempt は差分内のファイルごとに効く",
            "example/docs",
            "diff --git a/docs/a.md b/docs/a.md\n--- /dev/null\n+++ b/docs/a.md\n@@ -0,0 +1 @@\n+8.8.8.8\ndiff --git a/src/a.md b/src/a.md\n--- /dev/null\n+++ b/src/a.md\n@@ -0,0 +1 @@\n+8.8.8.8\n",
            vec![("src/a.md", 1)],
        ),
    ]
}

// git の quote path など、従来の実装と読み方が違う箇所。SECRET_SCAN_REFERENCE で従来の実装を当てるときは外す
fn diff_cases_rust_only() -> Vec<DiffCase> {
    let r = "example/repo";
    vec![
        // git は非 ASCII の path を `"b/docs/\346..."` の形で出す。戻した path で除外を照合し、報告にも戻した名前を使う
        ("quote された path も戻して除外を効かせる", "example/docs", "+++ \"b/docs/\\346\\227\\245.md\"\n@@ -0,0 +1 @@\n+8.8.8.8\n", vec![]),
        ("quote された path は戻した名前で報告する", r, "+++ \"b/\\346\\227\\245.md\"\n@@ -0,0 +1 @@\n+8.8.8.8\n", vec![("日.md", 1)]),
        // /dev/null の判定は、quote や tab を戻す前の文字列で行う。git は /dev/null をそのまま出すので、これらは別名の file
        ("quote した /dev/null は別名の file として走査する", r, "+++ \"/dev/null\"\n@@ -0,0 +1 @@\n+8.8.8.8\n", vec![("/dev/null", 1)]),
        ("tab の後ろに文字がある /dev/null は別名の file として走査する", r, "+++ /dev/null\tx\n@@ -0,0 +1 @@\n+8.8.8.8\n", vec![("/dev/null", 1)]),
        // SS-5: 従来の実装は hunk 後の +++ で path を切り替えるが、Rust 実装は最初の path を保つ
        ("hunk が終わった後の +++ では path を切り替えない", r, "+++ b/a.md\n@@ -0,0 +1 @@\n+x\n+++ b/b.md\n@@ -0,0 +1 @@\n+8.8.8.8\n", vec![("a.md", 1)]),
        ("i/ 接頭辞も剥がす", r, "+++ i/f.md\n@@ -0,0 +1 @@\n+8.8.8.8\n", vec![("f.md", 1)]),
        ("mnemonicPrefix (i/) でも docs/** の exempt が効く", "example/docs", "+++ i/docs/sample.md\n@@ -0,0 +1 @@\n+8.8.8.8\n", vec![]),
        ("対照: b/ で docs/** の exempt が効く", "example/docs", "+++ b/docs/sample.md\n@@ -0,0 +1 @@\n+8.8.8.8\n", vec![]),
        ("対照: i/ でも exempt 外は止める", "example/docs", "+++ i/src/sample.md\n@@ -0,0 +1 @@\n+8.8.8.8\n", vec![("src/sample.md", 1)]),
    ]
}

#[test]
fn diff_reading_nothing_to_report() {
    diff_ng(&diff_cases(), false);
    if !reference_mode() {
        diff_ng(&diff_cases_rust_only(), false);
    }
}

#[test]
fn diff_reading_reports_file_and_line() {
    diff_ng(&diff_cases(), true);
    if !reference_mode() {
        diff_ng(&diff_cases_rust_only(), true);
    }
}

// 不正な UTF-8 は置き換えて走査せず、exit 2 で止める。U+FFFD に畳むと値の長さと文字の散らばりが変わり、
// エントロピーなどの閾値を割って検出が外れる。stdout には何も出さず、呼び出し側が fail-close で deny する
#[test]
fn invalid_utf8_exits_2() {
    if reference_mode() {
        return;
    }
    let t = Tmp::new();
    let policy = t.file("policy.json", &policy_json().to_string());
    // 接続文字列の password の位置に不正な byte を置く形 (置き換えると password の長さと散らばりが閾値を割る)
    let mut db: Vec<u8> = b"+++ b/src/a.rs\n@@ -0,0 +1 @@\n+url = postgres://appuser:".to_vec();
    db.extend_from_slice(&[0xa5, 0xb1, 0xa6, 0xb2, 0xa7, 0xb3, 0xa8, 0xb4]);
    db.extend_from_slice(b"@db.example.test/app\n");
    // 途中で切れた多 byte 列
    let mut cut: Vec<u8> = b"+++ b/src/a.rs\n@@ -0,0 +1 @@\n+url = postgres://appuser:".to_vec();
    cut.extend_from_slice(&[0xe3, 0x81, 0xe4, 0x81, 0xe5, 0x81, 0xe6, 0x81]);
    cut.extend_from_slice(b"@db.example.test/app\n");
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("password の位置の不正な byte", db),
        ("途中で切れた多 byte 列", cut),
        ("追加行の中の不正な byte", b"+++ b/f.md\n@@ -0,0 +1,2 @@\n+\xff\xfe junk\n+8.8.8.8\n".to_vec()),
        ("file header の path の不正な byte", b"+++ b/f\xff.md\n@@ -0,0 +1 @@\n+8.8.8.8\n".to_vec()),
    ];
    let ng: Vec<String> = cases
        .iter()
        .filter_map(|(desc, input)| {
            let out = scan(&policy, "example/repo", input.as_slice());
            (out.code != Some(2) || !out.stdout.is_empty()).then(|| format!("  NG {desc}: exit {:?} stdout={:?}", out.code, out.stdout))
        })
        .collect();
    assert!(ng.is_empty(), "{} 件失敗\n{}", ng.len(), ng.join("\n"));
    // 有効な UTF-8 の同じ形は走査できる
    let ok = scan(&policy, "example/repo", "+++ b/f.md\n@@ -0,0 +1 @@\n+8.8.8.8\n");
    assert_eq!(ok.code, Some(0), "stderr={}", ok.stderr);
}

// hunk header が読めないときは、0 行の hunk として流さず exit 2 で止める。流すと、続く `+++ ` 始まりの追加行を
// file header と読み、値が検査されない。壊れた形・全角の数字・u64 を超える count の 3 種
#[test]
fn unreadable_hunk_header_exits_2() {
    if reference_mode() {
        return;
    }
    let t = Tmp::new();
    let policy = t.file("policy.json", &policy_json().to_string());
    let huge = "9".repeat(30);
    let wide = "\u{ff10},\u{ff10} +\u{ff11},\u{ff12}";
    let cases: Vec<(&str, String)> = vec![
        ("count が u64 を超える", format!("+++ b/src/a.rs\n@@ -0,0 +1,{huge} @@\n+x\n+++ k 8.8.8.8\n")),
        ("count が u64 を超え、続く追加行が別の file になる", format!("+++ b/src/a.rs\n@@ -0,0 +1,{huge} @@\n+x\n+++ b/docs/z\n+8.8.8.8\n")),
        ("全角の数字", format!("+++ b/src/a.rs\n@@ -{wide} @@\n+x\n+++ k 8.8.8.8\n")),
        ("new の count が壊れている", "+++ b/docs/a.md\n@@ -1,5 +1,1x @@\n+x\n+++ b/src/b.rs\n@@ -0,0 +1 @@\n+8.8.8.8\n".to_string()),
        ("削除の後ろの壊れた header", "+++ /dev/null\n@@ -1,5 +0,0x @@\n-x\n+++ b/src/b.rs\n@@ -0,0 +1 @@\n+8.8.8.8\n".to_string()),
        ("閉じの @@ が無い", "+++ b/f.md\n@@ -0,0 +1\n+8.8.8.8\n".to_string()),
    ];
    let ng: Vec<String> = cases
        .iter()
        .filter_map(|(desc, input)| {
            let out = scan(&policy, "example/repo", input.as_str());
            (out.code != Some(2) || !out.stdout.is_empty()).then(|| format!("  NG {desc}: exit {:?} stdout={:?}", out.code, out.stdout))
        })
        .collect();
    assert!(ng.is_empty(), "{} 件失敗\n{}", ng.len(), ng.join("\n"));

    // header 行の後ろには、git が関数名などの文脈を付ける。そこに秘密が入りうるので、読めない理由を stderr に出すときも内容は出さない
    let marker = ["ctx", "marker", "value"].concat();
    let out = scan(&policy, "example/repo", format!("+++ b/f.md\n@@ -1x +1 @@ {marker}\n+x\n").as_str());
    assert_eq!(out.code, Some(2));
    assert!(!out.stderr.contains(&marker), "header の内容が stderr に出ている: {}", out.stderr);
}

// ---------------------------------------------------------------------------
// 出力の形とマスク
// ---------------------------------------------------------------------------

#[test]
fn finding_has_file_line_class_rule_value() {
    let t = Tmp::new();
    let p = t.file("policy.json", &policy_json().to_string());
    let out = scan(&p, "example/repo", "+++ b/d/f.md\n@@ -0,0 +7 @@\n+resolver=8.8.8.8\n");
    let want = json!({"findings": [{"file": "d/f.md", "line": 7, "class": "net-ipv4", "rule": "ipv4", "value": "8.8.8.8"}], "scanned": true});
    let got: Value = serde_json::from_str(&out.stdout).unwrap_or(Value::Null);
    assert_eq!((out.code, got), (Some(0), want), "stderr={}", out.stderr);
}

/// (説明, 追加行, class, rule, scanner が報告する値)。値は credential 系なら先頭 6 文字 + … になる
fn mask_cases() -> Vec<(&'static str, String, &'static str, &'static str, String)> {
    let key = akid("AKIA", 401);
    let ya = format!("{}{}", cat(&["ya", "29."]), gen(URLSAFE, 28, 402));
    let pw = gen(ALNUM, 12, 403);
    let short_pw = gen(ALNUM, 6, 404);
    let wide_pw = "あいうえおかきくけこ".to_string();
    // 以下の URL は password を `{}` で差す。`{short_pw}` のような名前付きの形だと、このファイル自身を
    // 追加行として検査する側が「6 文字以上の password」と読んで止めてしまう
    let g = gen(ALNUM, 24, 405);
    vec![
        ("aws-akid は先頭 6 文字 + …", format!("key {key}"), "credential", "aws-akid", key),
        ("gcp-oauth-token (cloud-credential) も先頭 6 文字 + …", format!("Bearer {ya}"), "cloud-credential", "gcp-oauth-token", ya),
        ("db-credential は password 部分を先頭 6 文字 + …", format!("DSN=postgres://appuser:{pw}@db.example.test/app"), "db-credential", "url", pw),
        ("6 文字ちょうどの値は … だけ", format!("DSN=postgres://appuser:{}@db.example.test/app", short_pw), "db-credential", "url", short_pw),
        ("多バイト文字は文字単位で 6 文字", format!("DSN=postgres://appuser:{}@db.example.test/app", wide_pw), "db-credential", "url", wide_pw),
        ("generic も値の先頭 6 文字 + …", format!(r#"password: "{g}""#), "credential", "generic", g),
    ]
}

#[test]
fn credential_values_are_masked() {
    let t = Tmp::new();
    let p = t.file("policy.json", &policy_json().to_string());
    let mut ng = Vec::new();
    for (desc, line, class, rule, full) in mask_cases() {
        let head: String = full.chars().take(6).collect();
        let want = if full.chars().count() > 6 { format!("{head}…") } else { "…".to_string() };
        let out = scan(&p, "example/repo", &format!("+++ b/f.md\n@@ -0,0 +1 @@\n+{line}\n"));
        let got = findings(&out).and_then(|f| f.first().cloned());
        let ok = got.as_ref().is_some_and(|f| f["class"] == class && f["rule"] == rule && f["value"] == want);
        if !ok {
            ng.push(format!("  NG {desc}: 期待 {class}/{rule} 値 {want} / 実際 {}", got.map_or("検出なし".into(), |f| f.to_string())));
        }
    }
    assert!(ng.is_empty(), "{} 件失敗\n{}", ng.len(), ng.join("\n"));
}

// DB の接続文字列の password を別 class (メール) の検出が拾っても、値は伏せる。従来の実装は全文を返す
#[test]
fn value_overlapping_a_credential_is_masked() {
    if reference_mode() {
        return;
    }
    let t = Tmp::new();
    let p = t.file("policy.json", &policy_json().to_string());
    let pw = gen(ALNUM, 12, 411);
    let out = scan(&p, "example/repo", &format!("+++ b/f.md\n@@ -0,0 +1 @@\n+DSN=postgres://appuser:{pw}@db.corp.io/app\n"));
    assert_eq!(out.code, Some(0), "stderr={}", out.stderr);
    assert!(!out.stdout.contains(&pw), "password の全体が出力に残っている: {}", out.stdout);
    assert!(findings(&out).is_some_and(|f| !f.is_empty()), "検出なし: {}", out.stdout);
}

// password と同じ文字列が user 名にもあるとき、重複する url-userinfo と DB url のどちらも password 全体を出さない
#[test]
fn value_overlapping_a_credential_with_repeated_text_is_masked() {
    if reference_mode() {
        return;
    }
    let t = Tmp::new();
    let p = t.file("policy.json", &policy_json().to_string());
    let pw = gen(ALNUM, 12, 413);
    let out = scan(&p, "example/repo", &format!("+++ b/f.md\n@@ -0,0 +1 @@\n+DSN=postgres://{pw}:{pw}@db.corp.io/app\n"));
    assert_eq!(out.code, Some(0), "stderr={}", out.stderr);
    assert!(!out.stdout.contains(&pw), "password の全体が出力に残っている: {}", out.stdout);
    // url-userinfo は db-credential/url と重なるため、二重露出防止として値を "…" に伏せる
    let fs = findings(&out).expect("valid scanner json");
    assert_eq!(
        fs.iter()
            .find(|x| x["rule"] == "url-userinfo")
            .map(|x| (x["class"].as_str(), x["value"].as_str())),
        Some((Some("credential"), Some("…"))),
        "url-userinfo の検出が期待通り伏せられていない: {fs:?}"
    );

    // 非 userinfo のメールが credential 一致に重なる場合も、従来どおり値の一部も出さず … に伏せる
    let out_email = scan(
        &p,
        "example/repo",
        &format!(
            "+++ b/f.md\n@@ -0,0 +1 @@\n+{}\n",
            cat(&["url=jdbc:", "postgresql://db.corp.io/app?user=", &pw, "@corp.io&pass", "word=", &pw])
        ),
    );
    assert_eq!(out_email.code, Some(0), "stderr={}", out_email.stderr);
    assert!(!out_email.stdout.contains(&pw), "password の全体が出力に残っている: {}", out_email.stdout);
    let fs_email = findings(&out_email).expect("valid scanner json");
    assert_eq!(
        fs_email
            .iter()
            .find(|x| x["rule"] == "email")
            .map(|x| (x["class"].as_str(), x["value"].as_str())),
        Some((Some("email"), Some("…"))),
        "重なるメールの検出の値が伏せられていない: {fs_email:?}"
    );
}

// 値の位置に重ならない別 class の検出は伏せない (範囲は credential の一致全体)
#[test]
fn value_not_overlapping_a_credential_is_kept() {
    if reference_mode() {
        return;
    }
    let t = Tmp::new();
    let p = t.file("policy.json", &policy_json().to_string());
    let pw = gen(ALNUM, 12, 412);
    let out = scan(&p, "example/repo", &format!("+++ b/f.md\n@@ -0,0 +1 @@\n+DSN=postgres://appuser:{pw}@db.corp.io/app resolver=8.8.8.8\n"));
    assert_eq!(out.code, Some(0), "stderr={}", out.stderr);
    assert!(!out.stdout.contains(&pw), "password の全体が出力に残っている: {}", out.stdout);
    assert!(out.stdout.contains("8.8.8.8"), "重ならない検出の値まで伏せている: {}", out.stdout);
}

// 重なりの範囲は credential の一致全体。一致が host まで含む jdbc では host の識別子の値も伏せる (検出は残る)
#[test]
fn value_inside_a_credential_match_is_masked_even_for_the_host() {
    if reference_mode() {
        return;
    }
    let t = Tmp::new();
    let p = t.file("policy.json", &policy_json().to_string());
    let pw = gen(ALNUM, 12, 414);
    let out = scan(&p, "example/repo", &format!("+++ b/f.md\n@@ -0,0 +1 @@\n+url=jdbc:postgresql://8.8.8.8:5432/app?password={pw}\n"));
    assert_eq!(out.code, Some(0), "stderr={}", out.stderr);
    assert!(out.stdout.contains(r#""class":"net-ipv4""#), "host の検出が消えている: {}", out.stdout);
    assert!(!out.stdout.contains("8.8.8.8"), "credential の一致に含まれる host の値が残っている: {}", out.stdout);
}

// stdin を読めないときは、途中までの走査を完全な走査に見せず exit 2
#[test]
fn unreadable_stdin_exits_2() {
    if reference_mode() {
        return;
    }
    let t = Tmp::new();
    let p = t.file("policy.json", &policy_json().to_string());
    let dir = std::fs::File::open(std::env::temp_dir()).expect("directory を開けない");
    let o = Command::new(env!("CARGO_BIN_EXE_secret-scan"))
        .args(["--policy", p.to_str().unwrap(), "--repo", "example/repo"])
        .stdin(Stdio::from(dir))
        .output()
        .expect("起動に失敗");
    assert_eq!(o.status.code(), Some(2), "stdout={}", String::from_utf8_lossy(&o.stdout));
}

// 走査に失敗したときは、失敗の種類を stderr の `secret-scan: error=<token>` の 1 行で出す。呼び出し側がログに残して、原因を数えられるようにする。
// stdout は空のまま (偽の「検出なし」を出さない契約を変えない)。token は固定の短い語で、入力の断片や path を含めない
#[test]
fn failure_reports_machine_readable_token() {
    if reference_mode() {
        return;
    }
    let t = Tmp::new();
    let p = t.file("policy.json", &policy_json().to_string());
    let bad_policy = t.file("bad.json", "[]");
    // 入力の断片が token に混ざらないことを見るための目印。実行時に組み立てる
    let marker = ["ctx", "marker", "value"].concat();
    let invalid_utf8 = b"+++ b/f.md\n@@ -0,0 +1 @@\n+\xff\xfe\n".to_vec();
    let bad_header = format!("+++ b/f.md\n@@ -1x +1 @@ {marker}\n+x\n").into_bytes();
    let bad_diff = format!("Binary files a/{marker} and /dev/null differ\n+{marker}\n").into_bytes();
    let cases: Vec<(&str, Out, &str)> = vec![
        ("引数が足りない", run_cli(&[], b""), "bad_arguments"),
        ("--repo が空", run_cli(&["--policy", p.to_str().unwrap(), "--repo", ""], b""), "bad_arguments"),
        ("--repo が owner/name でない", run_cli(&["--policy", p.to_str().unwrap(), "--repo", "noslash"], b""), "bad_arguments"),
        ("policy が object でない", scan(&bad_policy, "example/repo", b""), "bad_policy"),
        ("repos が欠落", scan(&t.file("no-repos.json", "{}"), "example/repo", b""), "bad_policy"),
        ("entropy が範囲外", scan(&t.file("bad-ent.json", r#"{"repos":{"example/repo":{}},"entropy":{"generic":30.0}}"#), "example/repo", b""), "bad_policy"),
        ("policy が読めない", scan(&t.0.join("none.json"), "example/repo", b""), "bad_policy"),
        ("不正な UTF-8", scan(&p, "example/repo", invalid_utf8), "invalid_utf8"),
        ("読めない hunk header", scan(&p, "example/repo", bad_header), "bad_hunk_header"),
        ("バイナリ削除後の不正な行", scan(&p, "example/repo", bad_diff), "bad_diff"),
    ];
    let ng: Vec<String> = cases
        .iter()
        .filter_map(|(desc, out, token)| {
            let line = format!("secret-scan: error={token}");
            let ok = out.code == Some(2) && out.stdout.is_empty() && out.stderr.lines().any(|l| l == line) && !out.stderr.contains(&marker);
            (!ok).then(|| format!("  NG {desc}: exit {:?} stdout={:?} stderr={:?}", out.code, out.stdout, out.stderr))
        })
        .collect();
    assert!(ng.is_empty(), "{} 件失敗\n{}", ng.len(), ng.join("\n"));
}

#[test]
fn identifier_values_are_not_masked() {
    let t = Tmp::new();
    let p = t.file("policy.json", &policy_json().to_string());
    let m = mail();
    let cases = [
        ("net-mac", "mac", "a4:83:e7:11:22:33", "gw a4:83:e7:11:22:33 up".to_string()),
        ("net-mac", "mac", "A4-83-E7-11-22-33", "gw A4-83-E7-11-22-33 up".to_string()),
        ("net-ipv4", "ipv4", "8.8.8.8", "resolver=8.8.8.8".to_string()),
        ("net-ipv6", "ipv6", "2001:4860:4860::8888", "nameserver 2001:4860:4860::8888".to_string()),
        ("email", "email", m.as_str(), format!("contact {m} now")),
    ];
    let mut ng = Vec::new();
    for (class, rule, value, line) in cases {
        let out = scan(&p, "example/repo", &format!("+++ b/f.md\n@@ -0,0 +1 @@\n+{line}\n"));
        let got = findings(&out).and_then(|f| f.first().cloned());
        let ok = got.as_ref().is_some_and(|f| f["class"] == class && f["rule"] == rule && f["value"] == value);
        if !ok {
            ng.push(format!("  NG {class}/{rule}: 期待 値 {value} そのまま / 実際 {}", got.map_or("検出なし".into(), |f| f.to_string())));
        }
    }
    assert!(ng.is_empty(), "{} 件失敗\n{}", ng.len(), ng.join("\n"));
}

#[test]
fn url_userinfo_password_email_value_is_masked() {
    if reference_mode() {
        return;
    }
    let t = Tmp::new();
    let p = t.file("policy.json", &policy_json().to_string());
    let pw = gen(ALNUM, 10, 420);
    let short_pw = gen(ALNUM, 6, 421);
    let prod_mail = cat(&["alice", "@", "corp.example-prod.io"]);
    let pw_prefix: String = pw.chars().take(6).collect();
    let cases = [
        ("HTTPS 認証付き URL (独自ホスト)", cat(&["git clone https://alice:", &pw, "@", "corp.example-prod.io:8080/org/repo.git"]), "credential", "url-userinfo", format!("{pw_prefix}…"), Some(pw.clone())),
        ("HTTPS 認証付き URL (空ポート :/api/v1)", cat(&["https://alice:", &pw, "@", "corp.example-prod.io:/api/v1"]), "credential", "url-userinfo", format!("{pw_prefix}…"), Some(pw.clone())),
        ("HTTPS 認証付き URL (github.com)", cat(&["https://alice:", &pw, "@", "github.com:443/org/repo.git"]), "credential", "url-userinfo", format!("{pw_prefix}…"), Some(pw.clone())),
        ("HTTPS 認証付き URL (6 文字以下は … のみ)", cat(&["https://alice:", &short_pw, "@", "corp.example-prod.io:8080/org/repo.git"]), "credential", "url-userinfo", "…".to_string(), Some(short_pw.clone())),
        ("HTTPS 認証付き URL (空ユーザ :pw@host)", cat(&["https://:", &pw, "@", "corp.example-prod.io:8080/org/repo.git"]), "credential", "url-userinfo", format!("{pw_prefix}…"), Some(pw.clone())),
        ("HTTPS 認証付き URL (複数コロン userinfo)", cat(&["https://alice:pw1:", &pw, "@", "corp.example-prod.io:8080/org/repo.git"]), "credential", "url-userinfo", format!("{pw_prefix}…"), Some(pw.clone())),
        ("ssh:// 認証付き URL", cat(&["ssh://alice:", &short_pw, "@", "corp.example-prod.io:2222/srv/app"]), "credential", "url-userinfo", "…".to_string(), Some(short_pw.clone())),
        ("通常メールは value 不変", format!("contact {prod_mail} now"), "email", "email", prod_mail.clone(), None),
        ("クエリ内メールは value 不変", format!("https://docs.corp.io/?email={prod_mail}"), "email", "email", prod_mail.clone(), None),
        ("クエリ内コロン付きメールは value 不変", cat(&["https://docs.corp.io/?a=foo:", &prod_mail]), "email", "email", prod_mail.clone(), None),
        ("パスワード無し user@ URL は value 不変", cat(&["https://", &prod_mail, ":8080/api"]), "email", "email", prod_mail, None),
    ];
    let mut ng = Vec::new();
    for (desc, line, want_class, want_rule, want_value, secret) in cases {
        let out = scan(&p, "example/repo", &format!("+++ b/f.md\n@@ -0,0 +1 @@\n+{line}\n"));
        let got = findings(&out).and_then(|f| f.first().cloned());
        let ok = got.as_ref().is_some_and(|f| {
            f["class"] == want_class
                && f["rule"] == want_rule
                && f["value"] == want_value
                && secret.as_ref().is_none_or(|s| !f["value"].as_str().is_some_and(|v| v.contains(s)))
        });
        if !ok {
            ng.push(format!("  NG {desc}: 期待 {want_class}/{want_rule} 値 {want_value} / 実際 {}", got.map_or("検出なし".into(), |f| f.to_string())));
        }
    }
    assert!(ng.is_empty(), "{} 件失敗\n{}", ng.len(), ng.join("\n"));
}

#[test]
fn email_url_boundary_1222() {
    if reference_mode() {
        return;
    }
    let t = Tmp::new();
    let p = t.file("policy.json", &policy_json().to_string());
    // (説明, 追加行, 期待する (class, rule, value) の列。空 = 検出なし)
    let cases: Vec<(&str, String, Vec<(&str, &str, &str)>)> = vec![
        // should 2: userinfo 内の sub-delims で文脈が分断されず、credential/url-userinfo としてパスワードがマスクされる
        ("should2: ユーザ名の apostrophe", cat(&["git clone \"https://o'brien:", "Str0ngPass", "@corp.example-prod.io:8080/org/repo.git\""]), vec![("credential", "url-userinfo", "Str0ng…")]),
        ("should2: パスワード内の (", cat(&["git clone \"https://alice:My(", "Str0ngPass", "@corp.example-prod.io:8080/org/repo.git\""]), vec![("credential", "url-userinfo", "Str0ng…")]),
        ("should2: パスワード内の '", cat(&["git clone \"https://alice:My'", "Str0ngPass", "@corp.example-prod.io:8080/org/repo.git\""]), vec![("credential", "url-userinfo", "Str0ng…")]),
        ("should2: 認証付き URL の git@github.com は検出される", cat(&["git clone \"https://o'brien:", "git", "@github.com:443/org/repo.git\""]), vec![("credential", "url-userinfo", "…")]),
        ("should2: 空ポート形でも検出される", cat(&["git clone \"https://alice:My(", "Str0ngPass", "@corp.example-prod.io:/org/repo.git\""]), vec![("credential", "url-userinfo", "Str0ng…")]),
        // should 3: 単一トークン userinfo は credential 形だけ credential/url-userinfo でマスクされる
        ("should3: GitLab PAT 形", cat(&["git clone https://", "glpat-AbCdEf1234567890", "@gitlab.com/org/repo.git"]), vec![("credential", "url-userinfo", "glpat-…")]),
        ("should3: 汎用トークン形", cat(&["git clone https://", "xSecretToken987654", "@github.com/org/repo.git"]), vec![("credential", "url-userinfo", "xSecre…")]),
        // should 4: 先行 URL + 区切りの後の通常 email は email クラスのまま値不変
        ("should4: markdown リンク直後", "[docs](https://docs.corp.io):alice@corp.example-prod.io".into(), vec![("email", "email", "alice@corp.example-prod.io")]),
        ("should4: バッククォート直後", "`https://docs.corp.io`:alice@corp.example-prod.io".into(), vec![("email", "email", "alice@corp.example-prod.io")]),
        ("should4: ポート + カンマ", "https://docs.corp.io:8080,alice@corp.example-prod.io".into(), vec![("email", "email", "alice@corp.example-prod.io")]),
        ("should4: ポート + セミコロン", "https://docs.corp.io:8080;alice@corp.example-prod.io".into(), vec![("email", "email", "alice@corp.example-prod.io")]),
        ("should4: カンマ + mailto", "https://docs.corp.io,mailto:alice@corp.example-prod.io".into(), vec![("email", "email", "alice@corp.example-prod.io")]),
        ("should4: オブジェクトリテラル内", "{url:https://docs.corp.io:443,email:alice@corp.example-prod.io}".into(), vec![("email", "email", "alice@corp.example-prod.io")]),
        // should 4: 先行 URL の直後の git@github.com / CIDR は誤検出しない
        ("should4: カンマ後の git@github.com", "https://docs.corp.io,git@github.com".into(), vec![]),
        ("should4: markdown 後の git@github.com", "[docs](https://docs.corp.io),git@github.com".into(), vec![]),
        ("should4: バッククォート後の git@github.com", "`https://docs.corp.io`,git@github.com".into(), vec![]),
        ("should4: カンマ後の CIDR", "https://docs.corp.io,a@8.8.8.0/24".into(), vec![]),
        // nit 3: パスワード内の @ では domain 断片も出さず、:// 内包でも credential/url-userinfo でマスクする
        ("nit3: パスワード内の @", cat(&["https://alice:", "MyP4ss", "@w0rd.io", "@", "corp.example-prod.io:8080/org/repo.git"]), vec![("credential", "url-userinfo", "…")]),
        ("nit3: パスワード内の ://", cat(&["https://alice:foo://", "Str0ngPass", "@corp.example-prod.io:8080/org/repo.git"]), vec![("credential", "url-userinfo", "Str0ng…")]),
        // 対照: クォート列の通常 email と、パスワード内の ) は従来どおり
        ("対照: クォート列の通常 email", "'https://a.example-corp.io:8080','alice@corp.example-prod.io'".into(), vec![("email", "email", "alice@corp.example-prod.io")]),
        ("対照: パスワード内の )", cat(&["https://alice:My)", "Pass", "@corp.example-prod.io:8080/org/repo.git"]), vec![("credential", "url-userinfo", "…")]),
        // cross-check fix round: ドットのないホストでも完結 URL の後の除外・値不変が効く
        ("fixround: localhost 後の git@github.com", "https://localhost:8080,git@github.com".into(), vec![]),
        ("fixround: localhost 後の通常 email", "https://localhost:8080,alice@corp.example-prod.io".into(), vec![("email", "email", "alice@corp.example-prod.io")]),
        ("fixround: localhost 後の CIDR", "https://localhost:8080,a@8.8.8.0/24".into(), vec![]),
        // cross-check fix round: 記号の後ろの `'` でもパスワードがマスクされる / 長い hex トークンもマスクされる
        ("fixround: 記号後の apostrophe", cat(&["git clone \"https://alice:p!'", "Str0ngPass", "@corp.example-prod.io:8080/org/repo.git\""]), vec![("credential", "url-userinfo", "Str0ng…")]),
        ("fixround: 長い hex トークン", cat(&["git clone https://", "0123456789abcdef0123456789abcdef", "@github.com/org/repo.git"]), vec![("credential", "url-userinfo", "012345…")]),
        // fix round 1 (修正 2): ポート付き先行 URL + 閉じ punctuation / 日本語句読点直後の通常 email
        ("fixround1: ポート付き markdown リンク直後", "[docs](https://docs.corp.io:8080):alice@corp.example-prod.io".into(), vec![("email", "email", "alice@corp.example-prod.io")]),
        ("fixround1: ポート付き括弧閉じ + カンマ", "(https://docs.corp.io:8080),alice@corp.example-prod.io".into(), vec![("email", "email", "alice@corp.example-prod.io")]),
        ("fixround1: ポート付き日本語読点", "https://docs.corp.io:8080、alice@corp.example-prod.io".into(), vec![("email", "email", "alice@corp.example-prod.io")]),
        ("fixround1: ポート付き日本語句点", "https://docs.corp.io:8080。alice@corp.example-prod.io".into(), vec![("email", "email", "alice@corp.example-prod.io")]),
        ("fixround1: ポート付き全角閉じ括弧", "https://docs.corp.io:8080）alice@corp.example-prod.io".into(), vec![("email", "email", "alice@corp.example-prod.io")]),
        ("fixround1: ポート付き鉤括弧閉じ", "https://docs.corp.io:8080」alice@corp.example-prod.io".into(), vec![("email", "email", "alice@corp.example-prod.io")]),
        ("fixround1: ポート付き角括弧閉じ", "https://docs.corp.io:8080]alice@corp.example-prod.io".into(), vec![("email", "email", "alice@corp.example-prod.io")]),
        ("fixround1: ポート付き波括弧閉じ", "https://docs.corp.io:8080}alice@corp.example-prod.io".into(), vec![("email", "email", "alice@corp.example-prod.io")]),
        ("fixround1: 数字+英字+カンマ始まりパスワード", cat(&["https://alice:9xK2,", "Str0ngPass", "@corp.example-prod.io/api"]), vec![("credential", "url-userinfo", "Str0ng…")]),
        // fix round 1 (修正 3): userinfo 文脈では短い local+短い先頭ラベルの除外を掛けない
        ("fixround1: userinfo 短い末尾断片+短いサブドメイン", cat(&["https://alice:MyP4ss!", "99", "@db.corp.io/api"]), vec![("credential", "url-userinfo", "…")]),
        ("fixround1: 素の短い組 email は無検出", "contact ab@cd.io".into(), vec![]),
        // fix round 1 (修正 4): UUID 形 userinfo は credential/url-userinfo、ハイフン入り通常ユーザ名は email
        ("fixround1: UUID トークン userinfo", cat(&["https://", "550e8400-e29b-41d4-a716-446655440000", "@api.corp.io"]), vec![("credential", "url-userinfo", "550e84…")]),
        ("fixround1: ハイフン入り通常ユーザ名", "https://deploy-user-01@corp.example-prod.io/api".into(), vec![("email", "email", "deploy-user-01@corp.example-prod.io")]),
    ];
    let mut ng = Vec::new();
    for (desc, line, want) in &cases {
        let out = scan(&p, "example/repo", &format!("+++ b/f.md\n@@ -0,0 +1 @@\n+{line}\n"));
        let got: Vec<(String, String, String)> = match findings(&out) {
            Some(f) => f
                .iter()
                .map(|x| {
                    (
                        x["class"].as_str().unwrap_or("?").to_string(),
                        x["rule"].as_str().unwrap_or("?").to_string(),
                        x["value"].as_str().unwrap_or("?").to_string(),
                    )
                })
                .collect(),
            None => vec![("ERR".into(), "ERR".into(), out.stderr.trim().to_string())],
        };
        let want: Vec<(String, String, String)> = want.iter().map(|(c, r, v)| (c.to_string(), r.to_string(), v.to_string())).collect();
        if got != want {
            ng.push(format!("  NG {desc}: 期待 {want:?} / 実際 {got:?}"));
        }
    }
    assert!(ng.is_empty(), "{} 件失敗\n{}", ng.len(), ng.join("\n"));
}

#[test]
fn mnemonic_prefix_w_plus_header_1222() {
    if reference_mode() {
        return;
    }
    let t = Tmp::new();
    let p = t.file("policy.json", &policy_json().to_string());
    // w/ (working tree) の +++ でも解決先は docs/sample.md で、docs/** の exempt が効く
    let diff = "diff --git i/docs/sample.md w/docs/sample.md\n--- i/docs/sample.md\n+++ w/docs/sample.md\n@@ -0,0 +1 @@\n+resolver=8.8.8.8\n";
    let out = scan(&p, "example/docs", diff);
    assert_eq!(findings(&out), Some(vec![]), "w/ 付き docs は exempt されるはず: {}", out.stdout);
    // 対照: exempt 外の path では w/ を剥がした file 名で報告される
    let diff = "diff --git i/src/sample.md w/src/sample.md\n--- i/src/sample.md\n+++ w/src/sample.md\n@@ -0,0 +1 @@\n+resolver=8.8.8.8\n";
    let out = scan(&p, "example/docs", diff);
    let f = findings(&out).expect("検出されるはず");
    assert_eq!(f.len(), 1);
    assert_eq!(f[0]["file"], "src/sample.md");
    assert_eq!(f[0]["rule"], "ipv4");
}

// ---------------------------------------------------------------------------
// CLI の契約 (scanned=false / 引数不正 / policy 不正)
// ---------------------------------------------------------------------------

const TRIGGER_DIFF: &str = "+++ b/f.md\n@@ -0,0 +1 @@\n+resolver=8.8.8.8\n";

fn assert_json(out: &Out, want: Value) {
    let got: Value = serde_json::from_str(&out.stdout).unwrap_or(Value::Null);
    assert_eq!((out.code, got), (Some(0), want), "stderr={}", out.stderr);
}

#[test]
fn unlisted_repo_is_not_scanned() {
    let t = Tmp::new();
    let p = t.file("policy.json", &policy_json().to_string());
    assert_json(&scan(&p, "example/unlisted", TRIGGER_DIFF), json!({"findings": [], "scanned": false}));
}

#[test]
fn missing_or_empty_repos_exits_2() {
    if reference_mode() {
        return;
    }
    let t = Tmp::new();
    for (name, body) in [
        ("empty.json", "{}"),
        ("typo.json", r#"{"repo": {"example/repo": {}}}"#),
        ("empty_repos.json", r#"{"repos": {}}"#),
    ] {
        let p = t.file(name, body);
        let out = scan(&p, "example/repo", TRIGGER_DIFF);
        assert_eq!(out.code, Some(2), "{name}: stdout={:?} stderr={:?}", out.stdout, out.stderr);
        assert!(out.stdout.is_empty(), "{name}: stdout={:?}", out.stdout);
        assert!(out.stderr.lines().any(|l| l == "secret-scan: error=bad_policy"), "{name}: stderr={:?}", out.stderr);
    }
}

#[test]
fn null_repo_entry_is_not_scanned() {
    let t = Tmp::new();
    let p = t.file("policy.json", r#"{"repos": {"example/repo": null}}"#);
    assert_json(&scan(&p, "example/repo", TRIGGER_DIFF), json!({"findings": [], "scanned": false}));
}

#[test]
fn empty_diff_is_scanned_without_findings() {
    let t = Tmp::new();
    let p = t.file("policy.json", &policy_json().to_string());
    assert_json(&scan(&p, "example/repo", ""), json!({"findings": [], "scanned": true}));
}

#[test]
fn equals_form_arguments_are_accepted() {
    let t = Tmp::new();
    let p = t.file("policy.json", &policy_json().to_string());
    let out = run_cli(&[&format!("--policy={}", p.display()), "--repo=example/repo"], "");
    assert_json(&out, json!({"findings": [], "scanned": true}));
}

#[test]
fn bad_arguments_exit_2() {
    let t = Tmp::new();
    let p = t.file("policy.json", &policy_json().to_string());
    let p = p.to_str().unwrap();
    let mut cases: Vec<(&str, Vec<&str>)> = vec![
        ("引数無し", vec![]),
        ("--repo が無い", vec!["--policy", p]),
        ("--policy が無い", vec!["--repo", "example/repo"]),
        ("--repo の値が無い", vec!["--policy", p, "--repo"]),
        ("未知の引数", vec!["--policy", p, "--repo", "example/repo", "--unknown", "1"]),
        // bash-gates の subcommand だった頃の呼び方。取り違えた呼び出し側が検出 0 件に化けないこと
        ("subcommand 形", vec!["secret-scan", "--policy", p, "--repo", "example/repo"]),
    ];
    if !reference_mode() {
        cases.extend([
            ("--repo が空", vec!["--policy", p, "--repo", ""]),
            ("--repo= が空", vec!["--policy", p, "--repo="]),
            ("--repo にスラッシュが無い", vec!["--policy", p, "--repo", "example-repo"]),
            ("--repo にスラッシュが 2 つ以上", vec!["--policy", p, "--repo", "a/b/c"]),
            ("--repo の owner が空", vec!["--policy", p, "--repo", "/repo"]),
            ("--repo の name が空", vec!["--policy", p, "--repo", "owner/"]),
            ("--repo に空白が含まれる", vec!["--policy", p, "--repo", "owner/repo name"]),
            ("--repo に改行が含まれる", vec!["--policy", p, "--repo", "owner/repo\n"]),
            ("--repo に制御文字が含まれる", vec!["--policy", p, "--repo", "owner/repo\x07"]),
            ("--repo に SSH URL 記号が含まれる", vec!["--policy", p, "--repo", "git@github.com:example/repo"]),
            ("--repo にコロンが含まれる", vec!["--policy", p, "--repo", "example/repo:extra"]),
            ("--repo の name がドット", vec!["--policy", p, "--repo", "example/."]),
            ("--repo の name がドット2つ", vec!["--policy", p, "--repo", "example/.."]),
            ("--repo の owner がドット", vec!["--policy", p, "--repo", "./repo"]),
            ("--repo の owner がドット2つ", vec!["--policy", p, "--repo", "../repo"]),
            ("--repo にゼロ幅スペースが含まれる", vec!["--policy", p, "--repo", "example/repo\u{200b}"]),
            ("--repo に BOM が含まれる", vec!["--policy", p, "--repo", "example/repo\u{feff}"]),
            ("--repo に非 ASCII 文字が含まれる", vec!["--policy", p, "--repo", "Ｎekottyo/repo"]),
        ]);
    }
    let ng: Vec<String> = cases
        .iter()
        .filter_map(|(desc, args)| {
            let out = run_cli(args, TRIGGER_DIFF);
            // 偽の「検出なし」を stdout に出さないこと (呼び出し側は exit 2 を fail-close で扱う)
            (out.code != Some(2) || !out.stdout.is_empty()).then(|| format!("  NG {desc}: exit {:?} stdout={:?}", out.code, out.stdout))
        })
        .collect();
    assert!(ng.is_empty(), "{} 件失敗\n{}", ng.len(), ng.join("\n"));
}

#[test]
fn unreadable_policy_exits_2() {
    let t = Tmp::new();
    let missing = t.0.join("none.json");
    let cases = [
        ("policy が存在しない", missing),
        ("policy が空", t.file("empty.json", "")),
        ("policy が不正な JSON", t.file("broken.json", "{\"repos\": ")),
    ];
    let ng: Vec<String> = cases
        .iter()
        .filter_map(|(desc, p)| {
            let out = scan(p, "example/repo", TRIGGER_DIFF);
            (out.code != Some(2) || !out.stdout.is_empty()).then(|| format!("  NG {desc}: exit {:?} stdout={:?}", out.code, out.stdout))
        })
        .collect();
    assert!(ng.is_empty(), "{} 件失敗\n{}", ng.len(), ng.join("\n"));
}

// policy の形が想定と違うときは黙って通さず exit 2 (fail-close)。Python 実装はここで例外終了 (exit 1) するので、
// 契約として決めた Rust 側だけを見る
#[test]
fn malformed_policy_shape_exits_2() {
    if reference_mode() {
        return;
    }
    let t = Tmp::new();
    let cases = [
        ("policy が object でない", "[]".to_string()),
        ("repos が object でない", r#"{"repos": []}"#.to_string()),
        ("repo の設定が object でない", r#"{"repos": {"example/repo": []}}"#.to_string()),
        ("exempt が配列でない", r#"{"repos": {"example/repo": {"exempt": {}}}}"#.to_string()),
        ("exempt の要素が object でない", r#"{"repos": {"example/repo": {"exempt": ["x"]}}}"#.to_string()),
        ("exempt の paths が配列でない", r#"{"repos": {"example/repo": {"exempt": [{"paths": "docs/**"}]}}}"#.to_string()),
        ("entropy が object でない", r#"{"repos": {"example/repo": {}}, "entropy": 3}"#.to_string()),
        ("entropy の値が数値でない", r#"{"repos": {"example/repo": {}}, "entropy": {"generic": "3"}}"#.to_string()),
        ("custom_terms が配列でない", r#"{"repos": {"example/repo": {}}, "custom_terms": "acme"}"#.to_string()),
        ("custom_terms が null", r#"{"repos": {"example/repo": {}}, "custom_terms": null}"#.to_string()),
        ("custom_terms の要素が文字列でない", r#"{"repos": {"example/repo": {}}, "custom_terms": ["acme", 1]}"#.to_string()),
        ("custom_terms に空文字がある", r#"{"repos": {"example/repo": {}}, "custom_terms": [""]}"#.to_string()),
        ("profile が文字列でない", r#"{"repos": {"example/repo": {"profile": 1}}}"#.to_string()),
        ("terms_only が真偽値でない", r#"{"repos": {"example/repo": {"terms_only": "true"}}}"#.to_string()),
    ];
    let ng: Vec<String> = cases
        .iter()
        .enumerate()
        .filter_map(|(i, (desc, body))| {
            let p = t.file(&format!("p{i}.json"), body);
            let out = scan(&p, "example/repo", TRIGGER_DIFF);
            (out.code != Some(2) || !out.stdout.is_empty()).then(|| format!("  NG {desc}: exit {:?} stdout={:?}", out.code, out.stdout))
        })
        .collect();
    assert!(ng.is_empty(), "{} 件失敗\n{}", ng.len(), ng.join("\n"));
}

// ---------------------------------------------------------------------------
// policy の custom_terms (public profile でだけ有効な登録語)
// ---------------------------------------------------------------------------

fn terms_policy() -> Value {
    let mut p = policy_json();
    p["custom_terms"] = json!(["acme", "a.b", "q"]);
    p["repos"]["example/public"] = json!({"profile": "public"});
    p["repos"]["example/private"] = json!({"profile": "private"});
    p["repos"]["example/terms-only"] = json!({"profile": "public", "terms_only": true});
    p["repos"]["example/terms-only-private"] = json!({"profile": "private", "terms_only": true});
    p["repos"]["example/exempt"] = json!({
        "profile": "public",
        "exempt": [
            {"paths": ["docs/**"], "classes": ["custom-terms"]},
            {"paths": ["notes/**"], "classes": ["custom-terms/term"]},
            {"paths": ["other/**"], "classes": ["credential"]}
        ]
    });
    p
}

fn term_scan(policy: &Value, repo: &str, path: &str, line: &str) -> Out {
    let t = Tmp::new();
    let p = t.file("policy.json", &policy.to_string());
    let diff = format!("+++ b/{path}\n@@ -0,0 +1 @@\n+{line}\n");
    scan(&p, repo, diff)
}

#[test]
fn custom_terms_public_profile_reports_a_term() {
    if reference_mode() {
        return;
    }
    let out = term_scan(&terms_policy(), "example/public", "f.md", "host: acme のサービス");
    assert_eq!(rules_of(&out), "term");
    let f = findings(&out).expect("scanned:true の JSON");
    assert_eq!(f.len(), 1);
    assert_eq!(f[0]["class"], "custom-terms");
    assert_eq!(f[0]["rule"], "term");
    assert_eq!(f[0]["value"], "acme");
    // 報告する値は行中の一致そのもの (大文字小文字を畳んだ形にしない)
    let upper = findings(&term_scan(&terms_policy(), "example/public", "f.md", "ACME")).expect("scanned:true");
    assert_eq!(upper[0]["value"], "ACME");
}

#[test]
fn custom_terms_private_profile_is_silent() {
    if reference_mode() {
        return;
    }
    assert_eq!(rules_of(&term_scan(&terms_policy(), "example/private", "f.md", "host: acme")), "none");
}

#[test]
fn custom_terms_terms_only_runs_only_registered_terms() {
    if reference_mode() {
        return;
    }
    let p = terms_policy();
    assert_eq!(rules_of(&term_scan(&p, "example/terms-only", "f.md", "host: acme")), "term");
    // 組み込みの credential (AWS access key id) は terms_only では走らない
    let key = format!("aws_access_key_id = {}", akid("AKIA", 11));
    assert_eq!(rules_of(&term_scan(&p, "example/terms-only", "f.md", &key)), "none");
    // 通常の repo では同じ行が組み込みルールで検出される (比較対照)
    assert_eq!(rules_of(&term_scan(&p, "example/public", "f.md", &key)), "aws-akid");
    // 非 public では custom-terms 自体が無効なので、terms_only は 1 本も走らない
    assert_eq!(rules_of(&term_scan(&p, "example/terms-only-private", "f.md", "host: acme")), "none");
}

#[test]
fn custom_terms_boundaries_are_ascii_word_edges() {
    if reference_mode() {
        return;
    }
    let p = terms_policy();
    let cases = [
        ("acme", 1),
        ("acmex", 0),
        ("xacme", 0),
        ("acme.co.jp", 1),
        ("ACME", 1),
        ("acme-dev", 1),
        ("日本語acmeサービス", 1),
        ("prefix acme suffix", 1),
        ("acme acme", 2),
    ];
    for (line, want) in cases {
        let out = term_scan(&p, "example/public", "f.md", line);
        let f = findings(&out).unwrap_or_else(|| panic!("{line}: {}", rules_of(&out)));
        assert_eq!(f.len(), want, "{line}");
        assert!(f.iter().all(|x| x["class"] == "custom-terms" && x["rule"] == "term"), "{line}: {f:?}");
    }
    // 1 文字の語も同じ境界で判定する
    assert_eq!(rules_of(&term_scan(&p, "example/public", "f.md", "q")), "term");
    assert_eq!(rules_of(&term_scan(&p, "example/public", "f.md", "qq")), "none");
    assert_eq!(rules_of(&term_scan(&p, "example/public", "f.md", "q1")), "none");
}

#[test]
fn custom_terms_are_literal_and_ascii_case_folded() {
    if reference_mode() {
        return;
    }
    let p = terms_policy();
    assert_eq!(rules_of(&term_scan(&p, "example/public", "f.md", "a.b")), "term");
    assert_eq!(rules_of(&term_scan(&p, "example/public", "f.md", "A.B")), "term");
    // `.` を正規表現のメタ文字として扱わない
    assert_eq!(rules_of(&term_scan(&p, "example/public", "f.md", "axb")), "none");
    assert_eq!(rules_of(&term_scan(&p, "example/public", "f.md", "a-b")), "none");
}

#[test]
fn custom_terms_use_existing_exemptions_and_pragma() {
    if reference_mode() {
        return;
    }
    let p = terms_policy();
    assert_eq!(rules_of(&term_scan(&p, "example/exempt", "docs/a.md", "acme")), "none");
    assert_eq!(rules_of(&term_scan(&p, "example/exempt", "notes/a.md", "acme")), "none");
    // credential 向けの除外は custom-terms に影響しない
    assert_eq!(rules_of(&term_scan(&p, "example/exempt", "other/a.md", "acme")), "term");
    // custom-terms は protected class のため、行内 pragma があっても抑止されない
    assert_eq!(rules_of(&term_scan(&p, "example/public", "f.md", "acme # secret-scan-gate:allow")), "term");
}

#[test]
fn pragma_protects_credentials_and_custom_terms_per_finding() {
    if reference_mode() {
        return;
    }
    let p = terms_policy();
    let gh_tok = format!("{}{}", cat(&["gh", "p_"]), gen(ALNUM, 36, 305));

    // (a) ghp_ トークンの行に pragma を付けても、pragma 無しと同じく報告される (値マスクも含む)
    let without_pragma = findings(&term_scan(&p, "example/repo", "f.md", &format!("GH={gh_tok}"))).expect("scanned:true");
    let with_pragma = findings(&term_scan(&p, "example/repo", "f.md", &format!("GH={gh_tok} # secret-scan-gate:allow"))).expect("scanned:true");
    assert_eq!(with_pragma.len(), 1, "{with_pragma:?}");
    assert_eq!(with_pragma, without_pragma);
    assert_eq!(with_pragma[0]["class"], "credential");
    assert_eq!(with_pragma[0]["rule"], "gh-token");

    // (b) custom-terms の一致 (public profile) に pragma を付けても報告される (terms_only も同様)
    let term_hit = findings(&term_scan(&p, "example/public", "f.md", "host: acme # secret-scan-gate:allow")).expect("scanned:true");
    assert_eq!(term_hit.len(), 1, "{term_hit:?}");
    assert_eq!(term_hit[0]["class"], "custom-terms");
    assert_eq!(term_hit[0]["rule"], "term");
    assert_eq!(term_hit[0]["value"], "acme");
    assert_eq!(rules_of(&term_scan(&p, "example/terms-only", "f.md", "host: acme # secret-scan-gate:allow")), "term");

    // 境界: custom-terms が無効な profile (private / profile 無し) で pragma があっても壊れない
    assert_eq!(rules_of(&term_scan(&p, "example/private", "f.md", "host: acme # secret-scan-gate:allow")), "none");
    assert_eq!(rules_of(&term_scan(&p, "example/repo", "f.md", "host: acme # secret-scan-gate:allow")), "none");
    assert_eq!(rules_of(&term_scan(&p, "example/private", "f.md", &format!("GH={gh_tok} # secret-scan-gate:allow"))), "gh-token");

    // (c) net-mac の行の pragma は従来どおり報告ゼロのまま
    let mac_hit = findings(&term_scan(&p, "example/repo", "f.md", "gw=a4:83:e7:11:22:33 # secret-scan-gate:allow")).expect("scanned:true");
    assert!(mac_hit.is_empty(), "{mac_hit:?}");

    // (d) 混在行 (グローバル IPv4 + credential + pragma、pragma が行の途中にある場合も含む) では protected な finding のみ報告される
    let mixed = findings(&term_scan(
        &p,
        "example/public",
        "f.md",
        &format!("host=8.8.8.8 contact={} # secret-scan-gate:allow token={gh_tok} target=acme", mail()),
    ))
    .expect("scanned:true");
    assert_eq!(mixed.len(), 2, "{mixed:?}");
    assert_eq!(mixed[0]["class"], "credential");
    assert_eq!(mixed[0]["rule"], "gh-token");
    assert_eq!(mixed[1]["class"], "custom-terms");
    assert_eq!(mixed[1]["rule"], "term");
    assert_eq!(mixed[1]["value"], "acme");

    // db-credential とグローバル IPv4 の混在行でも db-credential のみ報告され、IPv4 は抑止される
    let db_pw = gen(ALNUM, 12, 91);
    let db_mixed = findings(&term_scan(
        &p,
        "example/repo",
        "f.md",
        &format!("DSN=postgres://appuser:{db_pw}@8.8.8.8:5432/app # secret-scan-gate:allow"),
    ))
    .expect("scanned:true");
    assert_eq!(db_mixed.len(), 1, "{db_mixed:?}");
    assert_eq!(db_mixed[0]["class"], "db-credential");
    assert_eq!(db_mixed[0]["rule"], "url");
}

#[test]
fn empty_custom_terms_array_disables_terms() {
    if reference_mode() {
        return;
    }
    let mut p = terms_policy();
    p["custom_terms"] = json!([]);
    assert_eq!(rules_of(&term_scan(&p, "example/public", "f.md", "acme")), "none");
}

#[test]
fn duplicate_custom_terms_report_each_match_once() {
    if reference_mode() {
        return;
    }
    let mut p = terms_policy();
    p["custom_terms"] = json!(["acme", "a.b", "acme", "a.b"]);
    // 同じ語を何度登録しても、行中の一致 1 つにつき finding は 1 件
    let once = findings(&term_scan(&p, "example/public", "f.md", "host: acme")).expect("scanned:true");
    assert_eq!(once.len(), 1, "{once:?}");
    assert_eq!(once[0]["class"], "custom-terms");
    assert_eq!(once[0]["rule"], "term");
    // 行中に 2 回出れば 2 件 (登録回数だけ増えない)
    let twice = findings(&term_scan(&p, "example/public", "f.md", "acme and acme")).expect("scanned:true");
    assert_eq!(twice.len(), 2, "{twice:?}");
    // 重複を畳んでも他の語は残る
    assert_eq!(rules_of(&term_scan(&p, "example/public", "f.md", "a.b")), "term");
}

#[test]
fn case_insensitive_duplicate_custom_terms_report_each_match_once() {
    if reference_mode() {
        return;
    }
    let mut p = terms_policy();
    p["custom_terms"] = json!(["acme", "ACME", "AcMe", "q", "Q", "Café", "café", "CAFÉ"]);
    let hits = |line: &str| findings(&term_scan(&p, "example/public", "f.md", line)).expect("scanned:true");
    // ASCII の大小だけが違う重複は 1 語に畳まれ、一致 1 つにつき finding は 1 件
    for line in ["host: acme", "host: ACME", "host: AcMe", "q", "Q"] {
        let f = hits(line);
        assert_eq!(f.len(), 1, "{line}: {f:?}");
        assert_eq!(f[0]["class"], "custom-terms");
        assert_eq!(f[0]["rule"], "term");
    }
    assert_eq!(hits("acme and ACME").len(), 2);
    // 非 ASCII 文字を含む語も ASCII 部分だけ fold して重複排除する ("Café" と "café" は 1 件、"CAFÉ" は別語として残る)
    assert_eq!(hits("café").len(), 1);
    assert_eq!(hits("CAFÉ").len(), 1);
}

#[test]
fn custom_terms_fold_ascii_letters_only() {
    if reference_mode() {
        return;
    }
    let mut p = terms_policy();
    p["custom_terms"] = json!(["café"]);
    let hits = |line: &str| findings(&term_scan(&p, "example/public", "f.md", line)).expect("scanned:true");
    // ASCII 部分 (c, a, f) だけ大小文字を畳む
    let lower = hits("café");
    assert_eq!(lower.len(), 1, "{lower:?}");
    assert_eq!(lower[0]["value"], "café");
    let mixed = hits("Café");
    assert_eq!(mixed.len(), 1, "{mixed:?}");
    assert_eq!(mixed[0]["value"], "Café");
    // `é` は Unicode fold しない: `É` は一致せず、アクセントを落とした `e` でも一致しない
    assert_eq!(hits("CAFÉ").len(), 0, "{:?}", hits("CAFÉ"));
    assert_eq!(hits("CAFE").len(), 0, "{:?}", hits("CAFE"));
}

#[test]
fn custom_terms_are_silent_for_repo_without_profile() {
    if reference_mode() {
        return;
    }
    // トップレベルに custom_terms があり repo の設定も存在するが、profile が無い repo は対象外
    let p = terms_policy();
    assert_eq!(rules_of(&term_scan(&p, "example/repo", "f.md", "host: acme")), "none");
    // 比較対照: 同じ policy でも public profile の repo では検出する
    assert_eq!(rules_of(&term_scan(&p, "example/public", "f.md", "host: acme")), "term");
}

// ---------------------------------------------------------------------------
// SS-3 / SS-12 fail-close 回帰テスト
// ---------------------------------------------------------------------------

fn assert_fail_with_token(out: &Out, token: &str, desc: &str) {
    let want_line = format!("secret-scan: error={token}");
    assert_eq!(out.code, Some(2), "{desc}: exit={:?} stdout={:?} stderr={:?}", out.code, out.stdout, out.stderr);
    assert!(out.stdout.is_empty(), "{desc}: stdout={:?}", out.stdout);
    assert!(out.stderr.lines().any(|l| l == want_line), "{desc}: stderr={:?}", out.stderr);
}

#[test]
fn ss3_repo_matching_normalizes_ascii_case_and_rejects_collisions() {
    if reference_mode() {
        return;
    }
    let t = Tmp::new();
    let akia_diff = format!("+++ b/f.md\n@@ -0,0 +1 @@\n+aws_access_key_id = {}\n", akid("AKIA", 501));

    // 引数側が大文字混じりでも policy の小文字キーと照合して AKIA を検出する
    let lower_policy = t.file("lower.json", r#"{"repos": {"example/agent-tools": {"profile": "public"}}}"#);
    assert_eq!(rules_of(&scan(&lower_policy, "Example/Agent-Tools", &akia_diff)), "aws-akid");

    // policy キー側だけ大文字でも小文字の --repo で照合して AKIA を検出する
    let upper_policy = t.file("upper.json", r#"{"repos": {"Example/Agent-Tools": {"profile": "public"}}}"#);
    assert_eq!(rules_of(&scan(&upper_policy, "example/agent-tools", &akia_diff)), "aws-akid");

    // 大小違いだけで正規化後に衝突するキーが 2 つある policy は bad_policy で exit 2
    let dup_policy = t.file(
        "dup.json",
        r#"{"repos": {"Example/Repo": {"profile": "public"}, "example/repo": {"profile": "private"}}}"#,
    );
    assert_fail_with_token(&scan(&dup_policy, "example/repo", &akia_diff), "bad_policy", "repo 大小衝突");

    // 一方が null エントリでも衝突とみなして exit 2
    let dup_null = t.file("dup-null.json", r#"{"repos": {"Example/Repo": null, "example/repo": {}}}"#);
    assert_fail_with_token(&scan(&dup_null, "example/repo", &akia_diff), "bad_policy", "repo 大小衝突 (null)");
}

#[test]
fn ss12_entropy_bounds_and_unknown_keys_exit_2() {
    if reference_mode() {
        return;
    }
    let t = Tmp::new();
    let cases = [
        ("entropy 30.0", r#"{"repos": {"example/repo": {}}, "entropy": {"generic": 30.0}}"#),
        ("entropy 0", r#"{"repos": {"example/repo": {}}, "entropy": {"generic": 0}}"#),
        ("entropy 負数", r#"{"repos": {"example/repo": {}}, "entropy": {"generic": -1.0}}"#),
        ("entropy 8.0 超過", r#"{"repos": {"example/repo": {}}, "entropy": {"generic": 8.0001}}"#),
        ("entropy 巨大値 1e400", r#"{"repos": {"example/repo": {}}, "entropy": {"generic": 1e400}}"#),
        ("entropy 未知キー", r#"{"repos": {"example/repo": {}}, "entropy": {"generc": 3.0}}"#),
        ("トップレベル entropies typo", r#"{"repos": {"example/repo": {}}, "entropies": {"generic": 3.0}}"#),
        ("トップレベル custom_term typo", r#"{"repos": {"example/repo": {}}, "custom_term": ["acme"]}"#),
        ("repo conf terms-only typo", r#"{"repos": {"example/repo": {"profile": "public", "terms-only": true}}}"#),
        ("他 repo の terms-only typo", r#"{"repos": {"example/repo": {}, "example/other": {"terms-only": true}}}"#),
        ("exempt 内未知キー", r#"{"repos": {"example/repo": {"exempt": [{"paths": ["docs/**"], "classes": ["net-*"], "unknown": "x"}]}}}"#),
    ];
    for (desc, body) in cases {
        let p = t.file(&format!("{}.json", desc.replace(' ', "_")), body);
        assert_fail_with_token(&scan(&p, "example/repo", TRIGGER_DIFF), "bad_policy", desc);
        // 対象外 repo を渡しても壊れた policy は exit 2 に倒す
        assert_fail_with_token(&scan(&p, "example/unlisted", TRIGGER_DIFF), "bad_policy", &format!("{desc} (unlisted)"));
    }

    // 境界値: entropy ちょうど 8.0 と _ 始まりのコメントキーは受理される
    let ok_policy = t.file(
        "ok-boundary.json",
        r#"{
            "_comment": "ok",
            "repos": {"example/repo": {"_note": "ok", "exempt": [{"_note": "ok", "paths": ["docs/**"], "classes": ["net-*"], "why": "doc"}]}},
            "entropy": {"_comment": "max", "generic": 8.0}
        }"#,
    );
    let out = scan(&ok_policy, "example/repo", TRIGGER_DIFF);
    assert_eq!(rules_of(&out), "ipv4");
}

#[test]
fn policy_compatibility_for_main_and_terms_only_layouts() {
    if reference_mode() {
        return;
    }
    let t = Tmp::new();
    let akia_diff = format!("+++ b/f.md\n@@ -0,0 +1 @@\n+key={}\n", akid("AKIA", 601));

    // main 版と同型の合成 policy (version, _comment, slack 疑似 repo, exempt.why, classes, entropy._comment)
    let main_like = json!({
        "version": 1,
        "_comment": "main layout",
        "repos": {
            "example/private": {
                "profile": "private",
                "exempt": [
                    {"paths": ["handovers/**"], "classes": ["net-*", "email"], "why": "doc"}
                ]
            },
            "example/public": {
                "profile": "public",
                "exempt": []
            },
            "slack": {
                "profile": "private",
                "exempt": [
                    {"paths": ["*"], "classes": ["net-*", "email"], "why": "pseudo repo"}
                ]
            }
        },
        "classes": {
            "net-ipv4": {"rules": ["ipv4"]},
            "credential": {"rules": ["aws-akid", "generic"]}
        },
        "entropy": {
            "_comment": "thresholds",
            "generic": 3.0,
            "aws-secret-key": 4.0,
            "aws-session-token": 3.5,
            "datadog": 3.0,
            "splunk-hec": 2.5,
            "azure-client-secret": 3.5,
            "db": 2.0
        }
    });
    let main_path = t.file("main-policy.json", &main_like.to_string());
    assert_eq!(rules_of(&scan(&main_path, "example/public", &akia_diff)), "aws-akid");
    assert_eq!(rules_of(&scan(&main_path, "example/private", "+++ b/handovers/a.md\n@@ -0,0 +1 @@\n+8.8.8.8\n")), "none");
    assert_json(&scan(&main_path, "example/unlisted", TRIGGER_DIFF), json!({"findings": [], "scanned": false}));

    // terms_only 拡張版と同型の合成 policy (custom_terms, scanner.sha256, common_dirs, 多数の terms_only repo)
    let mut ext_repos = serde_json::Map::new();
    ext_repos.insert(
        "example/private".into(),
        json!({
            "profile": "private",
            "common_dirs": ["$HOME/dev/example/.git"],
            "exempt": [{"paths": ["handovers/**"], "classes": ["net-*"], "why": "doc"}]
        }),
    );
    ext_repos.insert(
        "example/public".into(),
        json!({"profile": "public", "common_dirs": ["$HOME/public/.git"], "exempt": []}),
    );
    ext_repos.insert(
        "slack".into(),
        json!({"profile": "private", "exempt": [{"paths": ["*"], "classes": ["net-*"], "why": "pseudo"}]}),
    );
    for i in 0..120 {
        let name = if i == 0 {
            "Example/Mixed-Case-Repo".to_string()
        } else {
            format!("example/terms-repo-{i}")
        };
        ext_repos.insert(name, json!({"profile": "public", "terms_only": true}));
    }
    let ext_like = json!({
        "version": 1,
        "_comment": "extended layout",
        "custom_terms": ["acme"],
        "scanner": {
            "_comment": "sha256",
            "sha256": {
                "aarch64-apple-darwin": "0000",
                "x86_64-unknown-linux-gnu": "1111"
            }
        },
        "repos": Value::Object(ext_repos),
        "classes": {
            "net-ipv4": {"rules": ["ipv4"]},
            "custom-terms": {"rules": ["term"]}
        },
        "entropy": {
            "_comment": "thresholds",
            "generic": 3.0,
            "aws-secret-key": 4.0,
            "aws-session-token": 3.5,
            "datadog": 3.0,
            "splunk-hec": 2.5,
            "azure-client-secret": 3.5,
            "db": 2.0
        }
    });
    let ext_path = t.file("ext-policy.json", &ext_like.to_string());
    assert_eq!(rules_of(&scan(&ext_path, "example/public", "+++ b/f.md\n@@ -0,0 +1 @@\n+host acme\n")), "term");
    assert_eq!(rules_of(&scan(&ext_path, "example/private", "+++ b/f.md\n@@ -0,0 +1 @@\n+host acme\n")), "none");
    assert_eq!(rules_of(&scan(&ext_path, "example/mixed-case-repo", "+++ b/f.md\n@@ -0,0 +1 @@\n+host acme\n")), "term");
    assert_eq!(rules_of(&scan(&ext_path, "example/mixed-case-repo", &akia_diff)), "none");
}

#[test]
fn valid_repo_slug_formats_are_accepted() {
    if reference_mode() {
        return;
    }
    let t = Tmp::new();
    let akia_diff = format!("+++ b/f.md\n@@ -0,0 +1 @@\n+aws_access_key_id = {}\n", akid("AKIA", 611));
    let p = t.file(
        "slugs.json",
        r#"{
            "repos": {
                "example-org/repo_name.js": {"profile": "public"},
                "example.org/.github": {"profile": "public"},
                "example/_site": {"profile": "public"},
                "Example123/Repo-01": {"profile": "public"}
            }
        }"#,
    );
    for repo in [
        "example-org/repo_name.js",
        "example.org/.github",
        "example/_site",
        "Example123/Repo-01",
        "example123/repo-01",
    ] {
        assert_eq!(rules_of(&scan(&p, repo, &akia_diff)), "aws-akid", "{repo}");
    }
}

#[test]
fn exact_duplicate_json_keys_exit_2() {
    if reference_mode() {
        return;
    }
    let t = Tmp::new();
    let akia_diff = format!("+++ b/f.md\n@@ -0,0 +1 @@\n+aws_access_key_id = {}\n", akid("AKIA", 612));
    let cases = [
        (
            "exact dup null overwrite",
            r#"{"repos": {"example/repo": {"profile": "public"}, "example/repo": null}}"#,
        ),
        (
            "exact dup terms_only overwrite",
            r#"{"repos": {"example/repo": {"profile": "public"}, "example/repo": {"profile": "public", "terms_only": true}}}"#,
        ),
        (
            "top-level dup repos",
            r#"{"repos": {"example/repo": {"profile": "public"}}, "repos": {"example/other": {}}}"#,
        ),
        (
            "top-level dup custom_terms",
            r#"{"repos": {"example/repo": {"profile": "public"}}, "custom_terms": ["acme"], "custom_terms": []}"#,
        ),
        (
            "top-level dup entropy",
            r#"{"repos": {"example/repo": {}}, "entropy": {"generic": 30.0}, "entropy": {"generic": 3.0}}"#,
        ),
        (
            "nested dup in repo conf",
            r#"{"repos": {"example/repo": {"terms_only": false, "terms_only": true}}}"#,
        ),
        (
            "nested dup in entropy",
            r#"{"repos": {"example/repo": {}}, "entropy": {"generic": 30.0, "generic": 3.0}}"#,
        ),
        (
            "nested dup in exempt",
            r#"{"repos": {"example/repo": {"exempt": [{"paths": ["a/**"], "paths": ["b/**"]}]}}}"#,
        ),
        (
            "nested dup in classes",
            r#"{"repos": {"example/repo": {}}, "classes": {"net-ipv4": {}, "net-ipv4": {}}}"#,
        ),
        (
            "escaped dup key",
            r#"{"\u0072epos": {"example/repo": {}}, "repos": {"example/repo": {}}}"#,
        ),
    ];
    for (desc, body) in cases {
        let p = t.file(&format!("{}.json", desc.replace(' ', "_")), body);
        assert_fail_with_token(&scan(&p, "example/repo", &akia_diff), "bad_policy", desc);
        assert_fail_with_token(&scan(&p, "example/unlisted", &akia_diff), "bad_policy", &format!("{desc} (unlisted)"));
    }
}

#[test]
fn invalid_policy_repo_keys_exit_2() {
    if reference_mode() {
        return;
    }
    let t = Tmp::new();
    let cases = [
        ("empty key obj", r#"{"repos": {"": {}}}"#),
        ("empty key null", r#"{"repos": {"": null}}"#),
        ("underscore null", r#"{"repos": {"_comment": null}}"#),
        ("underscore string", r#"{"repos": {"_comment": "note"}}"#),
        ("underscore obj", r#"{"repos": {"_comment": {}}}"#),
        ("underscore repo", r#"{"repos": {"_example/repo": {}}}"#),
        ("trailing space", r#"{"repos": {"example/repo ": {"profile": "public"}}}"#),
        ("leading space", r#"{"repos": {" example/repo": {}}}"#),
        ("tab", r#"{"repos": {"example/repo\t": {}}}"#),
        ("newline", r#"{"repos": {"example/repo\n": {}}}"#),
        ("control char", r#"{"repos": {"example/repo\u0007": {}}}"#),
        ("double slash", r#"{"repos": {"example//repo": {}}}"#),
        ("trailing slash", r#"{"repos": {"example/repo/": {}}}"#),
        ("leading slash", r#"{"repos": {"/repo": {}}}"#),
        ("three segments", r#"{"repos": {"a/b/c": {}}}"#),
        ("url key", r#"{"repos": {"https://github.com/example/repo": {}}}"#),
        ("ssh key", r#"{"repos": {"git@github.com:example/repo": {}}}"#),
        ("dot segment", r#"{"repos": {"example/.": {}}}"#),
        ("dotdot segment", r#"{"repos": {"example/..": {}}}"#),
        ("single dot", r#"{"repos": {".": {}}}"#),
    ];
    for (desc, body) in cases {
        let p = t.file(&format!("{}.json", desc.replace(' ', "_")), body);
        assert_fail_with_token(&scan(&p, "example/repo", TRIGGER_DIFF), "bad_policy", desc);
        assert_fail_with_token(&scan(&p, "example/unlisted", TRIGGER_DIFF), "bad_policy", &format!("{desc} (unlisted)"));
    }
}

#[test]
fn invalid_repo_profile_exits_2() {
    if reference_mode() {
        return;
    }
    let t = Tmp::new();
    let cases = [
        ("Public capitalized", r#"{"custom_terms": ["acme"], "repos": {"example/repo": {"profile": "Public", "terms_only": true}}}"#),
        ("pubilc typo", r#"{"custom_terms": ["acme"], "repos": {"example/repo": {"profile": "pubilc"}}}"#),
        ("public trailing space", r#"{"repos": {"example/repo": {"profile": "public "}}}"#),
        ("Private capitalized", r#"{"repos": {"example/repo": {"profile": "Private"}}}"#),
        ("empty profile", r#"{"repos": {"example/repo": {"profile": ""}}}"#),
        ("internal profile", r#"{"repos": {"example/repo": {"profile": "internal"}}}"#),
        ("null profile", r#"{"repos": {"example/repo": {"profile": null}}}"#),
    ];
    for (desc, body) in cases {
        let p = t.file(&format!("{}.json", desc.replace(' ', "_")), body);
        assert_fail_with_token(&scan(&p, "example/repo", TRIGGER_DIFF), "bad_policy", desc);
        assert_fail_with_token(&scan(&p, "example/unlisted", TRIGGER_DIFF), "bad_policy", &format!("{desc} (unlisted)"));
    }
}

#[test]
fn restricted_comment_keys_exit_2() {
    if reference_mode() {
        return;
    }
    let t = Tmp::new();
    let cases = [
        ("single underscore", r#"{"_": "ok", "repos": {"example/repo": {}}}"#),
        ("double underscore", r#"{"__": "ok", "repos": {"example/repo": {}}}"#),
        ("top-level non-string int", r#"{"_comment": 123, "repos": {"example/repo": {}}}"#),
        ("top-level non-string obj", r#"{"_comment": {"a": 1}, "repos": {"example/repo": {}}}"#),
        ("entropy non-string", r#"{"repos": {"example/repo": {}}, "entropy": {"_comment": 3.0}}"#),
        ("repo conf non-string", r#"{"repos": {"example/repo": {"_note": null}}}"#),
        ("exempt non-string", r#"{"repos": {"example/repo": {"exempt": [{"_note": [], "paths": ["docs/**"], "classes": ["net-*"]}]}}}"#),
        ("shadow top repos", r#"{"_repos": "x", "repos": {"example/repo": {}}}"#),
        ("shadow top custom_terms", r#"{"_custom_terms": "x", "repos": {"example/repo": {}}}"#),
        ("shadow top double underscore", r#"{"__entropy": "x", "repos": {"example/repo": {}}}"#),
        ("shadow entropy generic", r#"{"repos": {"example/repo": {}}, "entropy": {"_generic": "3.0"}}"#),
        ("shadow repo profile", r#"{"repos": {"example/repo": {"_profile": "public"}}}"#),
        ("shadow repo terms_only", r#"{"repos": {"example/repo": {"_terms_only": "true"}}}"#),
        ("shadow exempt paths", r#"{"repos": {"example/repo": {"exempt": [{"_paths": "docs/**", "paths": ["docs/**"], "classes": ["net-*"]}]}}}"#),
    ];
    for (desc, body) in cases {
        let p = t.file(&format!("{}.json", desc.replace(' ', "_")), body);
        assert_fail_with_token(&scan(&p, "example/repo", TRIGGER_DIFF), "bad_policy", desc);
        assert_fail_with_token(&scan(&p, "example/unlisted", TRIGGER_DIFF), "bad_policy", &format!("{desc} (unlisted)"));
    }
}

// ---------------------------------------------------------------------------
// SS-4: バイナリ diff の fail-close
// ---------------------------------------------------------------------------

fn binary_policy() -> Value {
    json!({
        "version": 1,
        "repos": {
            "example/repo": {"exempt": []},
            "example/bin-exempt": {
                "exempt": [
                    {"paths": ["*.png", "assets/**"], "classes": ["binary"]},
                    {"paths": ["docs/**"], "classes": ["net-*"]}
                ]
            },
            "example/terms-only": {"profile": "public", "terms_only": true}
        },
        "custom_terms": ["acme"]
    })
}

#[test]
fn binary_addition_and_modification_fail_closed_with_finding() {
    if reference_mode() {
        return;
    }
    let t = Tmp::new();
    let p = t.file("policy.json", &binary_policy().to_string());

    // バイナリ .env 追加 (git diff --cached の実出力形)
    let env_add = "diff --git a/.env b/.env\nnew file mode 100644\nindex 0000000..db12d84\nBinary files /dev/null and b/.env differ\n";
    let f = findings(&scan(&p, "example/repo", env_add)).expect("scanned:true");
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0]["file"], ".env");
    assert_eq!(f[0]["line"], 0);
    assert_eq!(f[0]["class"], "binary");
    assert_eq!(f[0]["rule"], "binary-file");

    // バイナリ変更 (.p12)
    let p12_mod = "diff --git a/certs/prod.p12 b/certs/prod.p12\nindex db12d84..74aba66 100644\nBinary files a/certs/prod.p12 and b/certs/prod.p12 differ\n";
    let f = findings(&scan(&p, "example/repo", p12_mod)).expect("scanned:true");
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0]["file"], "certs/prod.p12");
    assert_eq!(f[0]["class"], "binary");
    assert_eq!(f[0]["rule"], "binary-file");

    // " and " や空白や quote を含むパスでも新側パスを正確に取り出す
    let spaced = "diff --git a/foo and bar.bin b/foo and bar.bin\nindex 1111111..2222222\nBinary files a/foo and bar.bin and b/foo and bar.bin differ\n";
    let f = findings(&scan(&p, "example/repo", spaced)).expect("scanned:true");
    assert_eq!(f[0]["file"], "foo and bar.bin");

    let quoted = "diff --git \"a/\\346\\227\\245.p12\" \"b/\\346\\227\\245.p12\"\nnew file mode 100644\nBinary files /dev/null and \"b/\\346\\227\\245.p12\" differ\n";
    let f = findings(&scan(&p, "example/repo", quoted)).expect("scanned:true");
    assert_eq!(f[0]["file"], "日.p12");

    // ファイル名が `x and /dev/null` の追加を誤って削除とみなさない
    let tricky_add = "diff --git \"a/x and /dev/null\" \"b/x and /dev/null\"\nnew file mode 100644\nBinary files /dev/null and b/x and /dev/null differ\n";
    let f = findings(&scan(&p, "example/repo", tricky_add)).expect("scanned:true");
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0]["file"], "x and /dev/null");

    // terms_only repo でも未免除バイナリは止める
    let f = findings(&scan(&p, "example/terms-only", env_add)).expect("scanned:true");
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0]["class"], "binary");
}

#[test]
fn git_binary_patch_addition_and_modification_fail_closed() {
    if reference_mode() {
        return;
    }
    let t = Tmp::new();
    let p = t.file("policy.json", &binary_policy().to_string());

    // GIT binary patch 追加 (実 git の encode_85 出力形: `[A-Za-z]` 先頭)
    let patch = concat!(
        "diff --git a/.env b/.env\n",
        "new file mode 100644\n",
        "index 0000000000000000000000000000000000000000..db12d84d7d09898766cc3d68c37aa7d58f6c3702\n",
        "GIT binary patch\n",
        "literal 12\n",
        "Tcmc~u&B@7UD9<m-NihNd9l8W>\n",
        "\n",
        "literal 0\n",
        "HcmV?d00001\n",
    );
    let f = findings(&scan(&p, "example/repo", patch)).expect("scanned:true");
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0]["file"], ".env");
    assert_eq!(f[0]["class"], "binary");
    assert_eq!(f[0]["rule"], "git-binary-patch");
    assert_eq!(f[0]["value"], "GIT binary patch");

    // GIT binary patch delta 変更 (new file mode 無し)
    let delta_mod = concat!(
        "diff --git a/certs/prod.p12 b/certs/prod.p12\n",
        "index db12d84d7d09898766cc3d68c37aa7d58f6c3702..74aba66d7d09898766cc3d68c37aa7d58f6c3702\n",
        "GIT binary patch\n",
        "delta 10\n",
        "RcmX@fc!qJpN#=;iC;%711OEU3\n",
        "\n",
        "delta 6\n",
        "NcmX@Zc#?6#NdO7s0`UL<\n",
    );
    let f = findings(&scan(&p, "example/repo", delta_mod)).expect("scanned:true");
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0]["file"], "certs/prod.p12");
    assert_eq!(f[0]["rule"], "git-binary-patch");
    assert_eq!(f[0]["value"], "GIT binary patch");

    // deleted file mode でも literal 0 でない payload があれば fail-close
    let spoofed_del = concat!(
        "diff --git a/x.bin b/x.bin\n",
        "deleted file mode 100644\n",
        "index db12d84d7d09898766cc3d68c37aa7d58f6c3702..0000000000000000000000000000000000000000\n",
        "GIT binary patch\n",
        "literal 12\n",
        "Tcmc~u&B@7UD9<m-NihNd9l8W>\n",
    );
    let f = findings(&scan(&p, "example/repo", spoofed_del)).expect("scanned:true");
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0]["rule"], "git-binary-patch");
}

#[test]
fn binary_deletion_passes_without_finding() {
    if reference_mode() {
        return;
    }
    let t = Tmp::new();
    let p = t.file("policy.json", &binary_policy().to_string());

    let bin_del = "diff --git a/old.p12 b/old.p12\ndeleted file mode 100644\nindex 1111111..0000000\nBinary files a/old.p12 and /dev/null differ\n";
    assert_json(&scan(&p, "example/repo", bin_del), json!({"findings": [], "scanned": true}));

    let patch_del = concat!(
        "diff --git a/old.p12 b/old.p12\n",
        "deleted file mode 100644\n",
        "index b4e23e0ed77896955d401f5b6ebac636229a158b..0000000000000000000000000000000000000000\n",
        "GIT binary patch\n",
        "literal 0\n",
        "HcmV?d00001\n",
        "\n",
        "literal 11\n",
        "ScmYe!NX$!5O<_pN%mV-zz61mS\n",
    );
    assert_json(&scan(&p, "example/repo", patch_del), json!({"findings": [], "scanned": true}));

    // バイナリ削除の後ろに hunk や + 行を注入する細工は exit 2 (fail-close)
    let injected = format!("{bin_del}@@ -0,0 +1 @@\n+aws_access_key_id = {}\n", akid("AKIA", 99));
    let out = scan(&p, "example/repo", &injected);
    assert_eq!(out.code, Some(2), "stdout={} stderr={}", out.stdout, out.stderr);
    assert!(out.stdout.is_empty());
}

#[test]
fn binary_exempt_paths_only_pass_when_explicitly_exempted() {
    if reference_mode() {
        return;
    }
    let t = Tmp::new();
    let p = t.file("policy.json", &binary_policy().to_string());

    // *.png / assets/** で binary class を明示免除した path は通過
    let png = "diff --git a/img/logo.png b/img/logo.png\nnew file mode 100644\nBinary files /dev/null and b/img/logo.png differ\n";
    assert_json(&scan(&p, "example/bin-exempt", png), json!({"findings": [], "scanned": true}));

    let asset = "diff --git a/assets/font.woff2 b/assets/font.woff2\nnew file mode 100644\nGIT binary patch\nliteral 4\nLcmZQzU|;|M00aO5\n";
    assert_json(&scan(&p, "example/bin-exempt", asset), json!({"findings": [], "scanned": true}));

    // docs/** は net-* だけ免除なので、docs/.env の binary は止める
    let docs_env = "diff --git a/docs/.env b/docs/.env\nnew file mode 100644\nBinary files /dev/null and b/docs/.env differ\n";
    let f = findings(&scan(&p, "example/bin-exempt", docs_env)).expect("scanned:true");
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0]["file"], "docs/.env");
    assert_eq!(f[0]["class"], "binary");
}

#[test]
fn mixed_text_and_binary_diff_reports_all_findings() {
    if reference_mode() {
        return;
    }
    let t = Tmp::new();
    let p = t.file("policy.json", &binary_policy().to_string());
    let key = akid("AKIA", 501);
    let diff = format!(
        concat!(
            "diff --git a/src/config.rs b/src/config.rs\n",
            "--- /dev/null\n",
            "+++ b/src/config.rs\n",
            "@@ -0,0 +1 @@\n",
            "+let k = \"{key}\";\n",
            "diff --git a/old.p12 b/old.p12\n",
            "deleted file mode 100644\n",
            "Binary files a/old.p12 and /dev/null differ\n",
            "diff --git a/.env b/.env\n",
            "new file mode 100644\n",
            "Binary files /dev/null and b/.env differ\n",
            "diff --git a/src/host.txt b/src/host.txt\n",
            "--- /dev/null\n",
            "+++ b/src/host.txt\n",
            "@@ -0,0 +1 @@\n",
            "+dns=8.8.8.8\n",
        ),
        key = key
    );
    let f = findings(&scan(&p, "example/repo", &diff)).expect("scanned:true");
    let summary: Vec<(&str, &str)> = f
        .iter()
        .map(|x| (x["file"].as_str().unwrap(), x["rule"].as_str().unwrap()))
        .collect();
    assert_eq!(summary, vec![("src/config.rs", "aws-akid"), ("src/host.txt", "ipv4"), (".env", "binary-file")]);
}

// ---------------------------------------------------------------------------
// SS-5: hunk 外 +++ 堅牢化
// ---------------------------------------------------------------------------

#[test]
fn ss5_crafted_out_of_hunk_plus_does_not_discard_or_exempt_credentials() {
    if reference_mode() {
        return;
    }
    let t = Tmp::new();
    let p = t.file("policy.json", &policy_json().to_string());
    let key = akid("AKIA", 601);

    // 1. 空 hunk (@@ -0,0 +1,0 @@) の後の `+++ /dev/null` でも path を捨てず credential を検出する
    let crafted_git = format!(
        "diff --git a/src/a.txt b/src/a.txt\n--- /dev/null\n+++ b/src/a.txt\n@@ -0,0 +1,0 @@\n+++ /dev/null\n+aws_access_key_id = {key}\n"
    );
    let f = findings(&scan(&p, "example/repo", &crafted_git)).expect("scanned:true");
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0]["file"], "src/a.txt");
    assert_eq!(f[0]["rule"], "aws-akid");

    // 2. diff --git なしの synthetic 形でも同様
    let crafted_short = format!("+++ b/src/a.txt\n@@ -0,0 +1,0 @@\n+++ /dev/null\n+aws_access_key_id = {key}\n");
    let f = findings(&scan(&p, "example/repo", &crafted_short)).expect("scanned:true");
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0]["file"], "src/a.txt");
    assert_eq!(f[0]["rule"], "aws-akid");

    // 3. 空 hunk 後の `+++ b/docs/a.md` や `--- a/docs/a.md\n+++ b/docs/a.md` で免除 path へ切り替わらない
    let exempt_spoof = "diff --git a/src/a.txt b/src/a.txt\n--- /dev/null\n+++ b/src/a.txt\n@@ -0,0 +1,0 @@\n--- a/docs/a.md\n+++ b/docs/a.md\n+resolver=8.8.8.8\n";
    let f = findings(&scan(&p, "example/docs", exempt_spoof)).expect("scanned:true");
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0]["file"], "src/a.txt");
    assert_eq!(f[0]["rule"], "ipv4");

    // 4. 先頭からヘッダ無しで `@@ -0,0 +1,0 @@` → `+++ /dev/null` → credential は exit 2 (fail-close)
    let no_header = format!("@@ -0,0 +1,0 @@\n+++ /dev/null\n+aws_access_key_id = {key}\n");
    let out = scan(&p, "example/repo", &no_header);
    assert_eq!(out.code, Some(2), "stdout={} stderr={}", out.stdout, out.stderr);
    assert!(out.stdout.is_empty());

    // 5. diff --git 内で `---` も deleted mode も無い `+++ /dev/null` は exit 2 (fail-close)
    let unpaired_null = format!("diff --git a/f.txt b/f.txt\n+++ /dev/null\n@@ -0,0 +1 @@\n+aws_access_key_id = {key}\n");
    let out = scan(&p, "example/repo", &unpaired_null);
    assert_eq!(out.code, Some(2), "stdout={} stderr={}", out.stdout, out.stderr);
    assert!(out.stdout.is_empty());

    // 6. 陽性対照: ファイル本文に `+++ /dev/null` と AKIA キーを含む実 git diff は引き続き検出する
    let real_diff = format!(
        "diff --git a/notes.txt b/notes.txt\nnew file mode 100644\nindex 0000000..1234567\n--- /dev/null\n+++ b/notes.txt\n@@ -0,0 +1,2 @@\n++++ /dev/null\n+aws_access_key_id = {key}\n"
    );
    let f = findings(&scan(&p, "example/repo", &real_diff)).expect("scanned:true");
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0]["file"], "notes.txt");
    assert_eq!(f[0]["line"], 2);
    assert_eq!(f[0]["rule"], "aws-akid");
}

#[test]
fn ss4_and_ss5_cross_check_regressions_and_mutation_guards() {
    if reference_mode() {
        return;
    }
    let t = Tmp::new();
    let policy = json!({
        "version": 1,
        "repos": {
            "example/repo": {"exempt": []},
            "example/bin-exempt": {
                "exempt": [
                    {"paths": ["assets/**"], "classes": ["binary"]},
                    {"paths": ["docs/**"], "classes": ["net-*"]}
                ]
            },
            "example/rule-exempt": {
                "exempt": [
                    {"paths": ["only-file/**"], "classes": ["binary/binary-file"]},
                    {"paths": ["only-patch/**"], "classes": ["binary/git-binary-patch"]},
                    {"paths": ["wildcard/**"], "classes": ["*"]}
                ]
            },
            "example/star-all": {
                "exempt": [{"paths": ["*"], "classes": ["*"]}]
            }
        }
    });
    let p = t.file("policy.json", &policy.to_string());
    let key = akid("AKIA", 701);

    let assert_exit2 = |desc: &str, diff: &str, expected_token: &str| {
        let out = scan(&p, "example/repo", diff);
        assert_eq!(out.code, Some(2), "{desc}: stdout={} stderr={}", out.stdout, out.stderr);
        assert!(out.stdout.is_empty(), "{desc}: stdout={}", out.stdout);
        let tok_line = format!("secret-scan: error={expected_token}");
        assert!(
            out.stderr.lines().any(|l| l == tok_line),
            "{desc}: missing {tok_line} in stderr={}",
            out.stderr
        );
    };

    // Must #1: path 末尾が ` and /dev/null` のバイナリ変更・rename+変更が素通りしない
    let mod_dev_null = "diff --git a/x and /dev/null b/x and /dev/null\nindex fe0f113..09152ec\nBinary files a/x and /dev/null and b/x and /dev/null differ\n";
    let f = findings(&scan(&p, "example/repo", mod_dev_null)).expect("scanned:true");
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0]["file"], "x and /dev/null");
    assert_eq!(f[0]["rule"], "binary-file");
    assert_eq!(f[0]["value"], "binary file");

    let rename_dev_null = concat!(
        "diff --git a/normal.bin b/y and /dev/null\n",
        "similarity index 53%\n",
        "rename from normal.bin\n",
        "rename to y and /dev/null\n",
        "index 49633fe..bce14ab\n",
        "Binary files a/normal.bin and b/y and /dev/null differ\n",
    );
    let f = findings(&scan(&p, "example/repo", rename_dev_null)).expect("scanned:true");
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0]["file"], "y and /dev/null");
    assert_eq!(f[0]["rule"], "binary-file");

    // Must #1 + 変異 #2: new file mode で `Binary files ... and /dev/null differ` は削除扱いしない
    let new_and_null = "diff --git a/.env b/.env\nnew file mode 100644\nBinary files a/.env and /dev/null differ\n";
    let f = findings(&scan(&p, "example/repo", new_and_null)).expect("scanned:true");
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0]["file"], ".env");
    assert_eq!(f[0]["rule"], "binary-file");

    // Must #1: deleted file mode でも非ゼロ index なら削除扱いしない
    let non_null_idx_del = "diff --git a/.env b/.env\ndeleted file mode 100644\nindex 1111111..2222222\nBinary files a/.env and /dev/null differ\n";
    let f = findings(&scan(&p, "example/repo", non_null_idx_del)).expect("scanned:true");
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0]["file"], ".env");

    // Must #2 (Security #3): mnemonicPrefix (`c/` / `i/`) や quote 含むパスで誤 exempt されない
    let mnem_binary_files = "diff --git c/x and b/assets/y.bin i/x and b/assets/y.bin\nindex 5908422..1c8f067\nBinary files c/x and b/assets/y.bin and i/x and b/assets/y.bin differ\n";
    let f = findings(&scan(&p, "example/bin-exempt", mnem_binary_files)).expect("scanned:true");
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0]["file"], "x and b/assets/y.bin");

    let mnem_patch = concat!(
        "diff --git c/secret b/assets/x i/secret b/assets/x\n",
        "new file mode 100644\n",
        "GIT binary patch\n",
        "literal 12\n",
        "Tcmc~u&B@7UD9<m-NihNd9l8W>\n",
    );
    let f = findings(&scan(&p, "example/bin-exempt", mnem_patch)).expect("scanned:true");
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0]["file"], "secret b/assets/x");

    let mnem_and_assets = "diff --git c/secret and assets/x i/secret and assets/x\nindex 1111111..2222222\nBinary files c/secret and assets/x and i/secret and assets/x differ\n";
    let f = findings(&scan(&p, "example/bin-exempt", mnem_and_assets)).expect("scanned:true");
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0]["file"], "secret and assets/x");

    let quoted_rename = "Binary files a/old.bin and \"b/secret and b/assets/x\\346\\227\\245\" differ\n";
    let f = findings(&scan(&p, "example/bin-exempt", quoted_rename)).expect("scanned:true");
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0]["file"], "secret and b/assets/x日");

    // 曖昧な Binary files 行は `<unknown>` になり `*` exempt でも素通りしない
    let ambig = "Binary files a/old.bin and b/evil and b/assets/y.bin differ\n";
    let f = findings(&scan(&p, "example/star-all", ambig)).expect("scanned:true");
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0]["file"], "<unknown>");
    assert_eq!(f[0]["rule"], "binary-file");

    // Must #2 (Security #2): Section::BinaryPatch 内の不正行・hunk 注入を exit 2 (bad_diff) で止める
    let del_patch_prefix = concat!(
        "diff --git a/old.bin b/old.bin\n",
        "deleted file mode 100644\n",
        "index 1111111..0000000\n",
        "GIT binary patch\n",
        "literal 0\n",
        "HcmV?d00001\n\n",
    );
    assert_exit2(
        "BinaryPatch literal 0 + hunk",
        &format!("{del_patch_prefix}@@ -0,0 +1 @@\n+aws_access_key_id = {key}\n"),
        "bad_diff",
    );
    assert_exit2(
        "BinaryPatch literal 0 + Binary files",
        &format!("{del_patch_prefix}Binary files /dev/null and b/.env differ\n"),
        "bad_diff",
    );
    let exempt_patch_inject = format!(
        "diff --git a/assets/logo.png b/assets/logo.png\nnew file mode 100644\nGIT binary patch\nliteral 4\nLcmZQzU|;|M00aO5\n\n--- /dev/null\n+++ b/src/secret.rs\n@@ -0,0 +1 @@\n+aws_access_key_id = {key}\n"
    );
    let out_exempt = scan(&p, "example/bin-exempt", &exempt_patch_inject);
    assert_eq!(out_exempt.code, Some(2));
    assert!(out_exempt.stdout.is_empty());
    assert_exit2(
        "BinaryPatch non-base85 @@ line",
        "diff --git a/a.bin b/a.bin\nnew file mode 100644\nGIT binary patch\nliteral 10\n@@bad-hunk-looking-base85\n\n",
        "bad_diff",
    );
    assert_exit2(
        "BinaryPatch +secret line",
        &format!("diff --git a/a.bin b/a.bin\nnew file mode 100644\nGIT binary patch\nliteral 10\n+aws_access_key_id = {key}\n"),
        "bad_diff",
    );

    // Must #4 (Security #4): rename to / copy to と new file mode / b_path の矛盾を fail-close
    assert_exit2(
        "new file mode + rename to",
        "diff --git a/.env b/.env\nnew file mode 100644\nrename to assets/fake.png\nBinary files /dev/null and b/.env differ\n",
        "bad_diff",
    );
    assert_exit2(
        "new file mode + copy to",
        "diff --git a/.env b/.env\nnew file mode 100644\ncopy to assets/fake.png\nGIT binary patch\nliteral 12\nTcmc~u&B@7UD9<m-NihNd9l8W>\n",
        "bad_diff",
    );
    assert_exit2(
        "deleted file mode + new file mode",
        "diff --git a/x.bin b/x.bin\ndeleted file mode 100644\nnew file mode 100644\nindex 1111111..0000000\nGIT binary patch\nliteral 0\nHcmV?d00001\n",
        "bad_diff",
    );
    let spoof_rename = "diff --git a/.env b/.env\nrename to assets/fake.png\nBinary files a/.env and b/.env differ\n";
    let f = findings(&scan(&p, "example/bin-exempt", spoof_rename)).expect("scanned:true");
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0]["file"], "<unknown>");
    let spoof_parsed = "diff --git a/.env b/.env\nnew file mode 100644\nBinary files /dev/null and b/assets/logo.png differ\n";
    let f = findings(&scan(&p, "example/bin-exempt", spoof_parsed)).expect("scanned:true");
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0]["file"], "<unknown>");

    // Must #3 (Logic #3 / Security #5): Section::Start の裸の `+` 行で Body へ遷移しない
    assert_exit2(
        "Start bare + then @@",
        &format!("+\n@@ -0,0 +1 @@\n+aws_access_key_id = {key}\n"),
        "bad_diff",
    );
    assert_exit2(
        "Start +junk then @@",
        &format!("+junk\n@@ -0,0 +1 @@\n+aws_access_key_id = {key}\n"),
        "bad_diff",
    );

    // Should: DiffHeader / UnifiedHeader の矛盾遷移を fail-close
    assert_exit2(
        "new file mode + +++ /dev/null",
        &format!("diff --git a/f.txt b/f.txt\nnew file mode 100644\n--- /dev/null\n+++ /dev/null\n@@ -0,0 +1 @@\n+aws_access_key_id = {key}\n"),
        "bad_diff",
    );
    assert_exit2(
        "UnifiedHeader bare + before +++",
        &format!("--- /dev/null\n+aws_access_key_id = {key}\n"),
        "bad_diff",
    );
    assert_exit2(
        "DiffHeader bare + before +++",
        &format!("diff --git a/f.txt b/f.txt\n+aws_access_key_id = {key}\n"),
        "bad_diff",
    );

    // 変異 #1: flush_pending (deleted + null index + GIT binary patch が literal 0 無しで EOF / 次ファイル)
    let flush_eof = "diff --git a/x.bin b/x.bin\ndeleted file mode 100644\nindex 1111111..0000000\nGIT binary patch\n";
    let f = findings(&scan(&p, "example/repo", flush_eof)).expect("scanned:true");
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0]["file"], "x.bin");
    assert_eq!(f[0]["rule"], "git-binary-patch");
    let flush_next = concat!(
        "diff --git a/x.bin b/x.bin\ndeleted file mode 100644\nindex 1111111..0000000\nGIT binary patch\n",
        "diff --git a/ok.txt b/ok.txt\n--- /dev/null\n+++ b/ok.txt\n@@ -0,0 +1 @@\n+hello\n"
    );
    let f = findings(&scan(&p, "example/repo", flush_next)).expect("scanned:true");
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0]["file"], "x.bin");
    assert_eq!(f[0]["rule"], "git-binary-patch");

    // 変異 #3: binary rename+modify / copy+modify で rename_to / copy_to が path 決定に使われる
    let rename_spaced = concat!(
        "diff --git a/old.bin b/foo and bar.bin\n",
        "similarity index 80%\n",
        "rename from old.bin\n",
        "rename to foo and bar.bin\n",
        "index 1111111..2222222\n",
        "Binary files a/old.bin and b/foo and bar.bin differ\n",
    );
    let f = findings(&scan(&p, "example/repo", rename_spaced)).expect("scanned:true");
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0]["file"], "foo and bar.bin");

    let copy_exempt = concat!(
        "diff --git a/old.bin b/assets/copied and ok.bin\n",
        "similarity index 80%\n",
        "copy from old.bin\n",
        "copy to assets/copied and ok.bin\n",
        "index 1111111..2222222\n",
        "Binary files a/old.bin and b/assets/copied and ok.bin differ\n",
    );
    assert_json(&scan(&p, "example/bin-exempt", copy_exempt), json!({"findings": [], "scanned": true}));

    // 変異 #4: del_check の null_new_index && !new_file (非ゼロ index なら literal 0 でも検出、重複矛盾 index は bad_diff)
    let del_non_null_patch = concat!(
        "diff --git a/x.bin b/x.bin\n",
        "deleted file mode 100644\n",
        "index 1111111..2222222\n",
        "GIT binary patch\n",
        "literal 0\n",
        "HcmV?d00001\n",
    );
    let f = findings(&scan(&p, "example/repo", del_non_null_patch)).expect("scanned:true");
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0]["file"], "x.bin");
    assert_eq!(f[0]["rule"], "git-binary-patch");
    assert_exit2(
        "conflicting index lines (null then non-null)",
        concat!(
            "diff --git a/x.bin b/x.bin\n",
            "deleted file mode 100644\n",
            "index 1111111..0000000\n",
            "index 1111111..2222222\n",
            "GIT binary patch\n",
            "literal 0\n",
            "HcmV?d00001\n",
        ),
        "bad_diff",
    );

    // 変異 #5: Section::Body からの Binary files / GIT binary patch 遷移
    let body_bin = "+++ b/f.md\n@@ -0,0 +1 @@\n+ok\nBinary files /dev/null and b/.env differ\n";
    let f = findings(&scan(&p, "example/repo", body_bin)).expect("scanned:true");
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0]["file"], ".env");
    assert_eq!(f[0]["rule"], "binary-file");

    let body_patch = "+++ b/f.md\n@@ -0,0 +1 @@\n+ok\nGIT binary patch\nliteral 4\nLcmZQzU|;|M00aO5\n";
    let f = findings(&scan(&p, "example/repo", body_patch)).expect("scanned:true");
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0]["rule"], "git-binary-patch");

    // 変異 #6: Section::UnifiedHeader からの Binary files / GIT binary patch / @@ 遷移
    let uh_bin = "--- /dev/null\nBinary files /dev/null and b/.env differ\n";
    let f = findings(&scan(&p, "example/repo", uh_bin)).expect("scanned:true");
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0]["file"], ".env");
    assert_eq!(f[0]["rule"], "binary-file");

    let uh_patch = "--- /dev/null\nGIT binary patch\nliteral 4\nLcmZQzU|;|M00aO5\n";
    let f = findings(&scan(&p, "example/repo", uh_patch)).expect("scanned:true");
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0]["rule"], "git-binary-patch");

    assert_exit2("UnifiedHeader @@ before +++", "--- /dev/null\n@@ -0,0 +1 @@\n+x\n", "bad_diff");
    assert_exit2("UnifiedHeader bad @@", "--- /dev/null\n@@ bad\n", "bad_hunk_header");

    // binary/<rule> と `*` の exempt 境界
    let only_file_bin = "diff --git a/only-file/a.bin b/only-file/a.bin\nnew file mode 100644\nBinary files /dev/null and b/only-file/a.bin differ\n";
    assert_json(&scan(&p, "example/rule-exempt", only_file_bin), json!({"findings": [], "scanned": true}));
    let only_file_patch = "diff --git a/only-file/a.bin b/only-file/a.bin\nnew file mode 100644\nGIT binary patch\nliteral 4\nLcmZQzU|;|M00aO5\n";
    let f = findings(&scan(&p, "example/rule-exempt", only_file_patch)).expect("scanned:true");
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0]["rule"], "git-binary-patch");

    let only_patch_patch = "diff --git a/only-patch/a.bin b/only-patch/a.bin\nnew file mode 100644\nGIT binary patch\nliteral 4\nLcmZQzU|;|M00aO5\n";
    assert_json(&scan(&p, "example/rule-exempt", only_patch_patch), json!({"findings": [], "scanned": true}));
    let only_patch_bin = "diff --git a/only-patch/a.bin b/only-patch/a.bin\nnew file mode 100644\nBinary files /dev/null and b/only-patch/a.bin differ\n";
    let f = findings(&scan(&p, "example/rule-exempt", only_patch_bin)).expect("scanned:true");
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0]["rule"], "binary-file");

    let wildcard_bin = "diff --git a/wildcard/a.bin b/wildcard/a.bin\nnew file mode 100644\nBinary files /dev/null and b/wildcard/a.bin differ\n";
    assert_json(&scan(&p, "example/rule-exempt", wildcard_bin), json!({"findings": [], "scanned": true}));
}

#[test]
fn generic_dedup_respects_boundaries_coexistence_and_exempts() {
    if reference_mode() {
        return;
    }
    let t = Tmp::new();
    let policy = json!({
        "custom_terms": ["acme"],
        "repos": {
            "example/public": {
                "profile": "public",
                "exempt": [
                    {"paths": ["env-exempt/**"], "classes": ["db-credential/env"]},
                    {"paths": ["gen-exempt/**"], "classes": ["credential/generic"]},
                    {"paths": ["gh-exempt/**"], "classes": ["credential/gh-token"]},
                    {"paths": ["akid-exempt/**"], "classes": ["credential/aws-akid"]}
                ]
            }
        }
    });
    let p = t.file("policy.json", &policy.to_string());
    let scan_line = |path: &str, line: &str| {
        scan(&p, "example/public", &format!("+++ b/{path}\n@@ -0,0 +1 @@\n+{line}\n"))
    };

    // 1. 既知形式 (ghp_/gho_/ghs_/ghu_/ghr_, stripe, gcp-api-key) は個別ルールのみ発火し generic は重複しない
    for prefix in ["ghp_", "gho_", "ghs_", "ghu_", "ghr_"] {
        let tok = format!("{prefix}{}", gen(ALNUM, 36, 305));
        assert_eq!(rules_of(&scan_line("f.md", &format!("token={tok}"))), "gh-token", "{prefix}");
    }
    let stripe_ok = format!("{}{}", cat(&["sk_", "live_"]), gen(ALNUM, 20, 312));
    assert_eq!(rules_of(&scan_line("f.md", &format!(r#"api_key="{stripe_ok}""#))), "stripe");
    let aiza_ok = format!("{}{}", cat(&["AI", "za"]), gen(URLSAFE, 35, 322));
    assert_eq!(rules_of(&scan_line("f.md", &format!("api_key={aiza_ok}"))), "gcp-api-key");

    // 2. 境界未満 (個別ルールが拾わない長さ) では generic が引き続き検出する (fail-open 防止)
    let gh_short = format!("{}{}", cat(&["gh", "p_"]), gen(ALNUM, 35, 305));
    assert_eq!(rules_of(&scan_line("f.md", &format!("token={gh_short}"))), "generic");
    let stripe_short = format!("{}{}", cat(&["sk_", "live_"]), gen(ALNUM, 19, 312));
    assert_eq!(rules_of(&scan_line("f.md", &format!(r#"api_key="{stripe_short}""#))), "generic");
    let aiza_short = format!("{}{}", cat(&["AI", "za"]), gen(URLSAFE, 34, 322));
    assert_eq!(rules_of(&scan_line("f.md", &format!("api_key={aiza_short}"))), "generic");

    // 3. 同一行内の別位置にある汎用秘密と個別トークンは両方報告される
    let gh_tok = format!("{}{}", cat(&["gh", "p_"]), gen(ALNUM, 36, 305));
    let other_pw = gen(ALNUM, 18, 501);
    assert_eq!(
        rules_of(&scan_line("f.md", &format!(r#"password="{other_pw}" token={gh_tok}"#))),
        "gh-token,generic"
    );

    // 4. custom-terms や net-ipv4 が重なっても generic は抑止されない
    let mixed_with_term = format!("api_key=\"acme_{}\"", gen(ALNUM, 16, 502));
    assert_eq!(rules_of(&scan_line("f.md", &mixed_with_term)), "generic,term");
    let mixed_with_ip = format!("password=\"{}_{}\"", cat(&["8.8", ".8.8"]), gen(ALNUM, 16, 503));
    assert_eq!(rules_of(&scan_line("f.md", &mixed_with_ip)), "ipv4,generic");

    // 5. policy.json exempt: db-credential/env 免除で generic が漏れ出さず、generic 免除は aws-secret-key を消さない
    let db_pw = cat(&["Xy9!kL\\", "m2pQ7rS4t"]);
    assert_eq!(rules_of(&scan_line("env-exempt/a.env", &cat(&["PG", "PASSWORD=", &db_pw]))), "none");
    let aws_sec = gen(B64, 40, 207);
    assert_eq!(rules_of(&scan_line("gen-exempt/a.env", &format!("aws_secret_access_key={aws_sec}"))), "aws-secret-key");

    // 6. 個別ルールが generic のキー部または値の一部しか覆わない場合は generic を抑止しない (exempt 併用でも fail-open しない)
    let unrelated_pw = gen(ALNUM, 16, 504);
    assert_eq!(
        rules_of(&scan_line("gh-exempt/a.env", &format!(r#"{gh_tok}_TOKEN="{unrelated_pw}""#))),
        "generic"
    );
    let akid_tok = akid("AKIA", 21);
    assert_eq!(
        rules_of(&scan_line("akid-exempt/a.env", &format!("{akid_tok}_SECRET={unrelated_pw}"))),
        "generic"
    );
    assert_eq!(
        rules_of(&scan_line("akid-exempt/a.env", &format!(r#"api_key="{akid_tok}/{unrelated_pw}""#))),
        "generic"
    );

    // 7. 複合値中の IPv4 / email は generic の span で必ずマスクされ、かつ generic のみ正当抑止時も元の span でマスクする
    let ip = concat!("8.8.", "8.8");
    let out_ip = scan_line("f.md", &format!(r#"password="{gh_tok}_{ip}""#));
    assert_eq!(rules_of(&out_ip), "ipv4,gh-token,generic");
    let ip_findings = findings(&out_ip).unwrap();
    assert_eq!(
        ip_findings.iter().find(|x| x["rule"] == "ipv4").map(|x| x["value"].as_str()),
        Some(Some("…")),
        "{ip_findings:?}"
    );

    let composite_email = cat(&["myRealSecret@", "fixture-corp.io/", &gh_tok]);
    let out_email = scan_line("f.md", &format!(r#"password="{composite_email}""#));
    assert_eq!(rules_of(&out_email), "email,gh-token,generic");
    let email_findings = findings(&out_email).unwrap();
    assert_eq!(
        email_findings.iter().find(|x| x["rule"] == "email").map(|x| x["value"].as_str()),
        Some(Some("…")),
        "{email_findings:?}"
    );

    // generic が正当に抑止されるケースでも、dedup 前の元 hits から secret_spans を収集しているためキー内 term がマスクされる
    let out_term_dedup = scan_line("f.md", &format!(r#"acme_token="{gh_tok}""#));
    assert_eq!(rules_of(&out_term_dedup), "gh-token,term");
    let term_findings = findings(&out_term_dedup).unwrap();
    assert_eq!(
        term_findings.iter().find(|x| x["rule"] == "term").map(|x| x["value"].as_str()),
        Some(Some("…")),
        "{term_findings:?}"
    );

    // 8. spans_overlap 隣接境界 (b == x): 直後に隣接する IPv4 は重なり扱いせず生の値を保持する
    let out_adj = scan_line("f.md", &format!(r#"password="{other_pw}"{ip}"#));
    assert_eq!(rules_of(&out_adj), "ipv4,generic");
    let adj_findings = findings(&out_adj).unwrap();
    assert_eq!(
        adj_findings.iter().find(|x| x["rule"] == "ipv4").map(|x| x["value"].as_str()),
        Some(Some(ip)),
        "{adj_findings:?}"
    );
}

#[test]
fn db_url_with_non_reserved_domain_and_ipv4_preserves_both_rules_and_masks_secret() {
    if reference_mode() {
        return;
    }
    let t = Tmp::new();
    let p = t.file("policy.json", &policy_json().to_string());
    let pw = gen(ALNUM, 12, 601);
    let pw_prefix: String = pw.chars().take(6).collect();
    let scan_line = |line: &str| scan(&p, "example/repo", format!("+++ b/f.md\n@@ -0,0 +1 @@\n+{line}\n"));

    // 非予約ドメイン (.internal) の DB URL は url-userinfo と url の両方を検出し、秘密全体を出さない
    let redis_internal = cat(&["redis", "://:", &pw, "@", "prod-redis", ".internal:6379/0"]);
    let out_redis = scan_line(&redis_internal);
    assert_eq!(rules_of(&out_redis), "url-userinfo,url");
    assert!(!out_redis.stdout.contains(&pw), "stdout={}", out_redis.stdout);
    let f_redis = findings(&out_redis).unwrap();
    assert_eq!(
        f_redis.iter().find(|x| x["rule"] == "url-userinfo").map(|x| (x["class"].as_str(), x["value"].as_str())),
        Some((Some("credential"), Some("…")))
    );
    assert_eq!(
        f_redis.iter().find(|x| x["rule"] == "url").map(|x| x["value"].as_str()),
        Some(Some(format!("{pw_prefix}…").as_str()))
    );

    let pg_driver_internal = cat(&["postgresql+psycopg2", "://app:", &pw, "@", "prod-db", ".internal:5432/main"]);
    let out_pg = scan_line(&pg_driver_internal);
    assert_eq!(rules_of(&out_pg), "url-userinfo,url");
    assert!(!out_pg.stdout.contains(&pw), "stdout={}", out_pg.stdout);
    let f_pg = findings(&out_pg).unwrap();
    assert_eq!(
        f_pg.iter().find(|x| x["rule"] == "url-userinfo").map(|x| (x["class"].as_str(), x["value"].as_str())),
        Some((Some("credential"), Some("…")))
    );

    // 5 文字以下の password は db-credential/url では撃たず、credential/url-userinfo でマスクして報告する
    let short_internal = cat(&["redis", "://:", "Ab3dE", "@", "prod-redis", ".internal:6379/0"]);
    let out_short = scan_line(&short_internal);
    assert_eq!(rules_of(&out_short), "url-userinfo");
    let f_short = findings(&out_short).unwrap();
    assert_eq!(
        f_short.iter().find(|x| x["rule"] == "url-userinfo").map(|x| (x["class"].as_str(), x["value"].as_str())),
        Some((Some("credential"), Some("…")))
    );

    // IPv4 ホスト + 空ユーザー名 DB URL 末尾 /0 は ipv4 と url を両方検出し、password はマスクしつつ隣接する IPv4 値は保持する
    let ip = concat!("34.117", ".59.81");
    let redis_ip = cat(&["redis", "://:", &pw, "@", ip, "/0"]);
    let out_ip = scan_line(&redis_ip);
    assert_eq!(rules_of(&out_ip), "ipv4,url");
    assert!(!out_ip.stdout.contains(&pw), "stdout={}", out_ip.stdout);
    let f_ip = findings(&out_ip).unwrap();
    assert_eq!(f_ip.iter().find(|x| x["rule"] == "ipv4").map(|x| x["value"].as_str()), Some(Some(ip)));
    assert_eq!(
        f_ip.iter().find(|x| x["rule"] == "url").map(|x| x["value"].as_str()),
        Some(Some(format!("{pw_prefix}…").as_str()))
    );

    // 記号入り DB URL パスワードでは url と url-userinfo の両方を残しつつ、url-userinfo の値を "…" へ伏せて
    // 秘密の別位置からの二重露出 (7 文字以上の連続断片) を防ぐ
    let sym_p1 = gen(ALNUM, 6, 611);
    let sym_p2 = gen(ALNUM, 7, 612);
    let sym_pw = cat(&[&sym_p1, "!", &sym_p2]);
    let pg_sym = cat(&["postgres", "://app:", &sym_pw, "@", "prod-db", ".internal:5432/main"]);
    let out_sym = scan_line(&pg_sym);
    assert_eq!(rules_of(&out_sym), "url-userinfo,url");
    let f_sym = findings(&out_sym).unwrap();
    assert_eq!(
        f_sym.iter().find(|x| x["rule"] == "url-userinfo").map(|x| (x["class"].as_str(), x["value"].as_str())),
        Some((Some("credential"), Some("…")))
    );
    assert_eq!(
        f_sym.iter().find(|x| x["rule"] == "url").map(|x| x["value"].as_str()),
        Some(Some(format!("{sym_p1}…").as_str()))
    );
    assert_no_7char_fragment(&out_sym.stdout, &sym_pw, "pg symbol password");

    // Azure ADv2 形トークンを userinfo に含む場合も azure-adv2 と url-userinfo の両方を残しつつ url-userinfo を "…" に伏せる
    let az_tail = gen(ALNUM, 34, 613);
    let az_head = "Ab1";
    let az_tok = cat(&[az_head, "8Q~", &az_tail]);
    let az_url = cat(&["https://", &az_tok, "@api.corp.io/v1"]);
    let out_az = scan_line(&az_url);
    assert_eq!(rules_of(&out_az), "url-userinfo,azure-adv2");
    let f_az = findings(&out_az).unwrap();
    assert_eq!(
        f_az.iter().find(|x| x["rule"] == "url-userinfo").map(|x| (x["class"].as_str(), x["value"].as_str())),
        Some((Some("credential"), Some("…")))
    );
    assert_eq!(
        f_az.iter().find(|x| x["rule"] == "azure-adv2").map(|x| x["value"].as_str()),
        Some(Some(format!("{az_head}8Q~…").as_str()))
    );
    assert_no_7char_fragment(&out_az.stdout, &az_tok, "azure-adv2 userinfo");
}

fn assert_no_7char_fragment(stdout: &str, secret: &str, label: &str) {
    let chars: Vec<char> = secret.chars().collect();
    assert!(chars.len() >= 7, "{label}: secret too short for fragment check");
    for w in chars.windows(7) {
        let frag: String = w.iter().collect();
        assert!(!stdout.contains(&frag), "{label}: 7-char fragment leaked into scanner output");
    }
}

#[test]
fn binary_diff_minor_fixes_and_boundaries() {
    if reference_mode() {
        return;
    }
    let t = Tmp::new();
    let policy = json!({
        "version": 1,
        "repos": {
            "example/repo": {"exempt": []},
            "example/noprefix-exempt": {
                "exempt": [
                    {"paths": ["b/assets/**"], "classes": ["binary"]}
                ]
            },
            "example/star-all": {
                "exempt": [
                    {"paths": ["*"], "classes": ["*"]}
                ]
            }
        }
    });
    let p = t.file("policy.json", &policy.to_string());
    let key = akid("AKIA", 801);

    let assert_exit2 = |desc: &str, diff: &str, expected_token: &str| {
        let out = scan(&p, "example/repo", diff);
        assert_eq!(out.code, Some(2), "{desc}: stdout={} stderr={}", out.stdout, out.stderr);
        assert!(out.stdout.is_empty(), "{desc}: stdout={}", out.stdout);
        let tok_line = format!("secret-scan: error={expected_token}");
        assert!(
            out.stderr.lines().any(|l| l == tok_line),
            "{desc}: missing {tok_line} in stderr={}",
            out.stderr
        );
    };

    // 1. 短い null index (core.abbrev=4 等) のバイナリ削除を通過させ、3 桁未満は拒否する
    let short_null_bin = "diff --git a/old.bin b/old.bin\ndeleted file mode 100644\nindex 7b26..0000\nBinary files a/old.bin and /dev/null differ\n";
    assert_json(&scan(&p, "example/repo", short_null_bin), json!({"findings": [], "scanned": true}));
    let short_null_patch = "diff --git a/old.bin b/old.bin\ndeleted file mode 100644\nindex 7b26..0000\nGIT binary patch\nliteral 0\nHcmV?d00001\n";
    assert_json(&scan(&p, "example/repo", short_null_patch), json!({"findings": [], "scanned": true}));
    let too_short_null = "diff --git a/old.bin b/old.bin\ndeleted file mode 100644\nindex 7b26..000\nBinary files a/old.bin and /dev/null differ\n";
    let f = findings(&scan(&p, "example/repo", too_short_null)).expect("scanned:true");
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0]["file"], "old.bin");

    // 2. diff.noprefix=true 時: b/ 実ディレクトリと diff --git 側が一致し <unknown> にならない
    let noprefix_add = "diff --git b/assets/logo.png b/assets/logo.png\nnew file mode 100644\nindex 0000000..db12d84\nBinary files /dev/null and b/assets/logo.png differ\n";
    let f = findings(&scan(&p, "example/repo", noprefix_add)).expect("scanned:true");
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0]["file"], "b/assets/logo.png");
    assert_json(&scan(&p, "example/noprefix-exempt", noprefix_add), json!({"findings": [], "scanned": true}));

    let noprefix_plain = "diff --git certs/a.bin certs/a.bin\nnew file mode 100644\nindex 0000000..db12d84\nBinary files /dev/null and certs/a.bin differ\n";
    let f = findings(&scan(&p, "example/repo", noprefix_plain)).expect("scanned:true");
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0]["file"], "certs/a.bin");

    let noprefix_del = "diff --git b/old.bin b/old.bin\ndeleted file mode 100644\nindex 1111111..0000000\nBinary files b/old.bin and /dev/null differ\n";
    assert_json(&scan(&p, "example/repo", noprefix_del), json!({"findings": [], "scanned": true}));

    // 3. 旧 path に ` and b/` を含むバイナリ削除を通過させ、diff --git と矛盾するものは止める
    let and_b_del = "diff --git a/old and b/icon.bin b/old and b/icon.bin\ndeleted file mode 100644\nindex 1111111..0000000\nBinary files a/old and b/icon.bin and /dev/null differ\n";
    assert_json(&scan(&p, "example/repo", and_b_del), json!({"findings": [], "scanned": true}));
    let and_b_mismatch = "diff --git a/old.bin b/old.bin\ndeleted file mode 100644\nindex 1111111..0000000\nBinary files a/old.bin and b/evil.bin and /dev/null differ\n";
    let f = findings(&scan(&p, "example/repo", and_b_mismatch)).expect("scanned:true");
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0]["file"], "<unknown>");
    let f = findings(&scan(&p, "example/star-all", and_b_mismatch)).expect("scanned:true");
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0]["file"], "<unknown>");
    let and_b_standalone = "Binary files a/old.bin and b/evil.bin and /dev/null differ\n";
    let f = findings(&scan(&p, "example/star-all", and_b_standalone)).expect("scanned:true");
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0]["file"], "<unknown>");

    // 4. base85 payload 長さ整合: 短すぎ・長すぎを bad_diff (exit 2) で拒否
    assert_exit2(
        "truncated base85 payload (len 6 for 'T' expecting 26)",
        "diff --git a/a.bin b/a.bin\nnew file mode 100644\nGIT binary patch\nliteral 12\nTcmc~u\n",
        "bad_diff",
    );
    assert_exit2(
        "1-char short base85 payload (len 15 for 'L' expecting 16)",
        "diff --git a/a.bin b/a.bin\nnew file mode 100644\nGIT binary patch\nliteral 4\nLcmZQzU|;|M00aO\n",
        "bad_diff",
    );
    assert_exit2(
        "1-char overlong base85 payload (len 17 for 'L' expecting 16)",
        "diff --git a/a.bin b/a.bin\nnew file mode 100644\nGIT binary patch\nliteral 4\nLcmZQzU|;|M00aO5X\n",
        "bad_diff",
    );

    // 5. literal 0 の直後に EOF / diff --git / 空行が来る truncated GIT binary patch を拒否
    assert_exit2(
        "literal 0 followed by EOF",
        "diff --git a/old.bin b/old.bin\ndeleted file mode 100644\nindex 1111111..0000000\nGIT binary patch\nliteral 0\n",
        "bad_diff",
    );
    assert_exit2(
        "literal 0 followed by diff --git",
        "diff --git a/old.bin b/old.bin\ndeleted file mode 100644\nindex 1111111..0000000\nGIT binary patch\nliteral 0\ndiff --git a/ok.txt b/ok.txt\n--- /dev/null\n+++ b/ok.txt\n@@ -0,0 +1 @@\n+hello\n",
        "bad_diff",
    );
    assert_exit2(
        "literal 0 followed by blank line then another block",
        "diff --git a/old.bin b/old.bin\ndeleted file mode 100644\nindex 1111111..0000000\nGIT binary patch\nliteral 0\n\nliteral 4\nLcmZQzU|;|M00aO5\n",
        "bad_diff",
    );

    // 6. diff.submodule=log の Submodule サマリ行がバイナリ通知・パッチの直後に出ても findings を保ち、注入行は拒否
    let submodule_after_bin = concat!(
        "diff --git a/.env b/.env\n",
        "new file mode 100644\n",
        "index 0000000..db12d84\n",
        "Binary files /dev/null and b/.env differ\n",
        "Submodule submod 5a86f07..8d454d4:\n",
        "  > update submod\n",
        "diff --git a/src/app.rs b/src/app.rs\n",
        "--- /dev/null\n",
        "+++ b/src/app.rs\n",
        "@@ -0,0 +1 @@\n",
        "+dns=8.8.8.8\n",
    );
    let f = findings(&scan(&p, "example/repo", submodule_after_bin)).expect("scanned:true");
    let summary: Vec<(&str, &str)> = f
        .iter()
        .map(|x| (x["file"].as_str().unwrap(), x["rule"].as_str().unwrap()))
        .collect();
    assert_eq!(summary, vec![("src/app.rs", "ipv4"), (".env", "binary-file")]);

    let submodule_after_patch = concat!(
        "diff --git a/.env b/.env\n",
        "new file mode 100644\n",
        "GIT binary patch\n",
        "literal 4\n",
        "LcmZQzU|;|M00aO5\n\n",
        "Submodule submod 5a86f07..8d454d4:\n",
        "  > update submod\n",
    );
    let f = findings(&scan(&p, "example/repo", submodule_after_patch)).expect("scanned:true");
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0]["rule"], "git-binary-patch");

    assert_exit2(
        "SubmoduleSummary + injected secret line",
        &format!("diff --git a/old.bin b/old.bin\ndeleted file mode 100644\nindex 1111111..0000000\nBinary files a/old.bin and /dev/null differ\nSubmodule submod 5a86f07..8d454d4:\n+aws_access_key_id = {key}\n"),
        "bad_diff",
    );
    assert_exit2(
        "AfterBinary indented line without Submodule header",
        "diff --git a/old.bin b/old.bin\ndeleted file mode 100644\nindex 1111111..0000000\nBinary files a/old.bin and /dev/null differ\n  > stray\n",
        "bad_diff",
    );

    // 7. index 行重複の矛盾 (null -> 非 null / 非 null -> null) を bad_diff (exit 2) に倒す
    assert_exit2(
        "conflicting index lines (null then non-null, Binary files)",
        "diff --git a/x.bin b/x.bin\ndeleted file mode 100644\nindex 1111111..0000000\nindex 1111111..2222222\nBinary files a/x.bin and /dev/null differ\n",
        "bad_diff",
    );
    assert_exit2(
        "conflicting index lines (non-null then null, Binary files)",
        "diff --git a/x.bin b/x.bin\ndeleted file mode 100644\nindex 1111111..2222222\nindex 1111111..0000000\nBinary files a/x.bin and /dev/null differ\n",
        "bad_diff",
    );

    // 8. 非 UTF-8 ファイル名の lossy デコードを禁止し、<unknown> として * exempt でも免除不可にする
    let non_utf8_text = format!(
        "diff --git \"a/assets/\\377.txt\" \"b/assets/\\377.txt\"\n--- \"a/assets/\\377.txt\"\n+++ \"b/assets/\\377.txt\"\n@@ -0,0 +1 @@\n+aws_access_key_id = {key}\n"
    );
    let f = findings(&scan(&p, "example/star-all", &non_utf8_text)).expect("scanned:true");
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0]["file"], "<unknown>");
    assert_eq!(f[0]["rule"], "aws-akid");

    let non_utf8_bin_add = "diff --git \"a/assets/\\377.bin\" \"b/assets/\\377.bin\"\nnew file mode 100644\nBinary files /dev/null and \"b/assets/\\377.bin\" differ\n";
    let f = findings(&scan(&p, "example/star-all", non_utf8_bin_add)).expect("scanned:true");
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0]["file"], "<unknown>");
    assert_eq!(f[0]["rule"], "binary-file");

    let non_utf8_bin_mod = "Binary files \"a/assets/\\377.bin\" and \"b/assets/\\377.bin\" differ\n";
    let f = findings(&scan(&p, "example/star-all", non_utf8_bin_mod)).expect("scanned:true");
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0]["file"], "<unknown>");

    let non_utf8_patch = "diff --git \"a/assets/\\377.bin\" \"b/assets/\\377.bin\"\nnew file mode 100644\nGIT binary patch\nliteral 4\nLcmZQzU|;|M00aO5\n";
    let f = findings(&scan(&p, "example/star-all", non_utf8_patch)).expect("scanned:true");
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0]["file"], "<unknown>");
    assert_eq!(f[0]["rule"], "git-binary-patch");

    let non_utf8_rename_spoof = "diff --git a/assets/ok.bin b/assets/ok.bin\nrename to \"assets/\\377.bin\"\nBinary files /dev/null and b/assets/ok.bin differ\n";
    let f = findings(&scan(&p, "example/star-all", non_utf8_rename_spoof)).expect("scanned:true");
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0]["file"], "<unknown>");

    let non_utf8_del = "diff --git \"a/old\\377.bin\" \"b/old\\377.bin\"\ndeleted file mode 100644\nindex 1111111..0000000\nBinary files \"a/old\\377.bin\" and /dev/null differ\n";
    assert_json(&scan(&p, "example/repo", non_utf8_del), json!({"findings": [], "scanned": true}));
}

#[test]
fn binary_diff_security_crosscheck_regressions() {
    if reference_mode() {
        return;
    }
    let t = Tmp::new();
    let policy = json!({
        "version": 1,
        "repos": {
            "example/repo": {"exempt": []},
            "example/assets-exempt": {
                "exempt": [
                    {"paths": ["assets/**"], "classes": ["binary"]}
                ]
            },
            "example/star-all": {
                "exempt": [
                    {"paths": ["*"], "classes": ["*"]}
                ]
            }
        }
    });
    let p = t.file("policy.json", &policy.to_string());

    let assert_unknown_finding = |desc: &str, repo: &str, diff: &str, expected_rule: &str| {
        let out = scan(&p, repo, diff);
        let f = findings(&out).unwrap_or_else(|| {
            panic!("{desc} ({repo}): expected scanned:true, got code={:?} stdout={} stderr={}", out.code, out.stdout, out.stderr)
        });
        assert_eq!(f.len(), 1, "{desc} ({repo}): {f:?}");
        assert_eq!(f[0]["file"], "<unknown>", "{desc} ({repo}): {f:?}");
        assert_eq!(f[0]["class"], "binary", "{desc} ({repo}): {f:?}");
        assert_eq!(f[0]["rule"], expected_rule, "{desc} ({repo}): {f:?}");
    };

    // R1: ambiguous delete (deleted file mode あり) で assets/**・* exempt をすり抜けない
    let r1 = "diff --git a/assets/old.png b/assets/old.png\ndeleted file mode 100644\nindex 1111111..0000000\nBinary files a/assets/old.png and b/evil.bin and /dev/null differ\n";
    assert_unknown_finding("R1", "example/assets-exempt", r1, "binary-file");
    assert_unknown_finding("R1", "example/star-all", r1, "binary-file");

    // R2: ambiguous delete (deleted file mode なし) で assets/**・* exempt をすり抜けない
    let r2 = "diff --git a/assets/old.png b/assets/old.png\nBinary files a/assets/old.png and b/evil.bin and /dev/null differ\n";
    assert_unknown_finding("R2", "example/assets-exempt", r2, "binary-file");
    assert_unknown_finding("R2", "example/star-all", r2, "binary-file");

    // R3: and_b_mismatch は * exempt 下でも <unknown> でブロックする
    let r3 = "diff --git a/old.bin b/old.bin\ndeleted file mode 100644\nindex 1111111..0000000\nBinary files a/old.bin and b/evil.bin and /dev/null differ\n";
    assert_unknown_finding("R3", "example/star-all", r3, "binary-file");

    // R4: 非 UTF-8 diff --git (両側) + Binary files /dev/null and b/assets/logo.png
    let r4 = "diff --git \"a/evil\\377.bin\" \"b/evil\\377.bin\"\nnew file mode 100644\nBinary files /dev/null and b/assets/logo.png differ\n";
    assert_unknown_finding("R4", "example/assets-exempt", r4, "binary-file");
    assert_unknown_finding("R4", "example/star-all", r4, "binary-file");

    // R5: 非 UTF-8 diff --git (両側) + Binary files a/assets/logo.png and b/assets/logo.png
    let r5 = "diff --git \"a/evil\\377.bin\" \"b/evil\\377.bin\"\nBinary files a/assets/logo.png and b/assets/logo.png differ\n";
    assert_unknown_finding("R5", "example/assets-exempt", r5, "binary-file");
    assert_unknown_finding("R5", "example/star-all", r5, "binary-file");

    // R6: 非 UTF-8 diff --git (両側) + rename to assets/logo.png + GIT binary patch
    let r6 = "diff --git \"a/evil\\377.bin\" \"b/evil\\377.bin\"\nrename to assets/logo.png\nGIT binary patch\nliteral 4\nLcmZQzU|;|M00aO5\n";
    assert_unknown_finding("R6", "example/assets-exempt", r6, "git-binary-patch");
    assert_unknown_finding("R6", "example/star-all", r6, "git-binary-patch");

    // R7: 片側非 UTF-8 diff --git (b 側のみ) による Binary files / GIT binary patch の exempt 偽装
    let r7_add = "diff --git a/evil.bin \"b/evil\\377.bin\"\nnew file mode 100644\nBinary files /dev/null and b/assets/logo.png differ\n";
    assert_unknown_finding("R7 add", "example/assets-exempt", r7_add, "binary-file");
    assert_unknown_finding("R7 add", "example/star-all", r7_add, "binary-file");
    let r7_mod = "diff --git a/evil.bin \"b/evil\\377.bin\"\nBinary files a/assets/logo.png and b/assets/logo.png differ\n";
    assert_unknown_finding("R7 mod", "example/assets-exempt", r7_mod, "binary-file");
    assert_unknown_finding("R7 mod", "example/star-all", r7_mod, "binary-file");
    let r7_patch = "diff --git a/evil.bin \"b/evil\\377.bin\"\nrename to assets/logo.png\nGIT binary patch\nliteral 4\nLcmZQzU|;|M00aO5\n";
    assert_unknown_finding("R7 patch", "example/assets-exempt", r7_patch, "git-binary-patch");
    assert_unknown_finding("R7 patch", "example/star-all", r7_patch, "git-binary-patch");
    // a 側に空白を含み b 側が非 UTF-8 の rename 偽装も <unknown> に倒す
    let r7_space_a = "diff --git a/old name.bin \"b/evil\\377.bin\"\nrename to assets/logo.png\nGIT binary patch\nliteral 4\nLcmZQzU|;|M00aO5\n";
    assert_unknown_finding("R7 space-a patch", "example/assets-exempt", r7_space_a, "git-binary-patch");
    assert_unknown_finding("R7 space-a patch", "example/star-all", r7_space_a, "git-binary-patch");
    // a 側が非 UTF-8、b 側が非 exempt UTF-8 で Binary files 側を exempt に偽装しても <unknown>
    let r7_non_utf8_a = "diff --git \"a/old\\377.bin\" b/secret.bin\nnew file mode 100644\nBinary files /dev/null and b/assets/logo.png differ\n";
    assert_unknown_finding("R7 non-utf8-a", "example/assets-exempt", r7_non_utf8_a, "binary-file");

    // R8: 非 UTF-8 old と UTF-8 b_path の不一致 (および逆向き: UTF-8 old と非 UTF-8 b_path) を <unknown> でブロック
    let r8 = "diff --git a/real.bin b/real.bin\ndeleted file mode 100644\nindex 1111111..0000000\nBinary files \"a/other\\377.bin\" and /dev/null differ\n";
    assert_unknown_finding("R8", "example/repo", r8, "binary-file");
    assert_unknown_finding("R8", "example/star-all", r8, "binary-file");
    let r8_rev = "diff --git \"a/evil\\377.bin\" \"b/evil\\377.bin\"\ndeleted file mode 100644\nindex 1111111..0000000\nBinary files a/real.bin and /dev/null differ\n";
    assert_unknown_finding("R8 reverse", "example/repo", r8_rev, "binary-file");
    assert_unknown_finding("R8 reverse", "example/star-all", r8_rev, "binary-file");

    // R9: 非曖昧な old / b_path 不一致は deleted mode の有無にかかわらず <unknown> でブロック
    let r9_del = "diff --git a/assets/old.png b/assets/old.png\ndeleted file mode 100644\nindex 1111111..0000000\nBinary files a/evil.bin and /dev/null differ\n";
    assert_unknown_finding("R9 deleted", "example/assets-exempt", r9_del, "binary-file");
    assert_unknown_finding("R9 deleted", "example/star-all", r9_del, "binary-file");
    let r9_nodel = "diff --git a/assets/old.png b/assets/old.png\nBinary files a/evil.bin and /dev/null differ\n";
    assert_unknown_finding("R9 no-deleted", "example/assets-exempt", r9_nodel, "binary-file");
    assert_unknown_finding("R9 no-deleted", "example/star-all", r9_nodel, "binary-file");

    // 後方互換: 正当なバイナリ削除 (通常・旧 path に ` and b/` 含む・両側非 UTF-8) は通過する
    let legit_del = "diff --git a/assets/old.png b/assets/old.png\ndeleted file mode 100644\nindex 1111111..0000000\nBinary files a/assets/old.png and /dev/null differ\n";
    assert_json(&scan(&p, "example/repo", legit_del), json!({"findings": [], "scanned": true}));
    let legit_and_b_del = "diff --git a/assets/old and b/icon.png b/assets/old and b/icon.png\ndeleted file mode 100644\nindex 1111111..0000000\nBinary files a/assets/old and b/icon.png and /dev/null differ\n";
    assert_json(&scan(&p, "example/repo", legit_and_b_del), json!({"findings": [], "scanned": true}));
    let legit_non_utf8_del = "diff --git \"a/old\\377.bin\" \"b/old\\377.bin\"\ndeleted file mode 100644\nindex 1111111..0000000\nBinary files \"a/old\\377.bin\" and /dev/null differ\n";
    assert_json(&scan(&p, "example/repo", legit_non_utf8_del), json!({"findings": [], "scanned": true}));

    // 後方互換: 末尾 ` and /dev/null` への正当な rename+変更は rename_to を解決して assets/** exempt が効く
    let legit_rename_dev_null = concat!(
        "diff --git a/old.bin b/assets/y and /dev/null\n",
        "similarity index 53%\n",
        "rename from old.bin\n",
        "rename to assets/y and /dev/null\n",
        "index 1111111..2222222\n",
        "Binary files a/old.bin and b/assets/y and /dev/null differ\n",
    );
    let f = findings(&scan(&p, "example/repo", legit_rename_dev_null)).expect("scanned:true");
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0]["file"], "assets/y and /dev/null");
    assert_json(&scan(&p, "example/assets-exempt", legit_rename_dev_null), json!({"findings": [], "scanned": true}));
}

#[test]
fn doc_example_values_and_datadog_hex_boundaries() {
    if reference_mode() {
        return;
    }
    let xs = gen(B64, 40, 207);
    let xs39 = gen(B64, 39, 217);
    let xs41 = gen(B64, 41, 218);
    let st = gen(B64, 120, 208);
    let st99 = gen(B64, 99, 219);
    let st100 = gen(B64, 100, 220);
    let doc_sec = aws_doc_secret();
    let doc_st = aws_doc_session();
    let h32 = gen(HEX, 32, 205);
    let h33 = format!("{h32}a");
    let h34 = format!("{h32}ab");
    let h40 = gen(HEX, 40, 206);
    let h64 = gen(HEX, 64, 216);
    let h31_upper = h32[..31].to_ascii_uppercase();
    let h31_mixed = format!("{}{}", h32[..15].to_ascii_uppercase(), &h32[15..31]);
    let h33_upper = h33.to_ascii_uppercase();
    let h33_mixed = format!("{}{}", h33[..16].to_ascii_uppercase(), &h33[16..]);
    let non_hex31 = gen(ALNUM, 31, 709);

    // 1-4: AWS EXAMPLE ドキュメント形と対照・境界
    let doc_sec_no_marker = replace_range(&doc_sec, 30, 37, &gen(B64, 7, 711));
    let doc_st_no_marker = {
        let mid = replace_range(&doc_st, 96, 103, &gen(B64, 7, 712));
        replace_range(&mid, 3, 10, &gen(B64, 7, 713))
    };
    let doc_sec_mutated_mid = replace_range(&doc_sec, 14, 18, "ZZZZ");
    let doc_st_mutated_mid = replace_range(&doc_st, 120, 128, "ZZZZZZZZ");
    let xs40_ex = replace_range(&xs, 20, 27, "EXAMPLE");
    let st120_ex = replace_range(&st, 60, 67, "EXAMPLE");

    let cases: Vec<(&str, String, &str)> = vec![
        // Shape 1: aws_secret_access_key + EXAMPLE (各位置・クォート有無・修飾付きキー)
        ("Shape 1: aws_secret_access_key 先頭 EXAMPLE", format!("aws_secret_access_key={}", replace_range(&xs, 0, 7, "EXAMPLE")), "none"),
        ("Shape 1: aws_secret_access_key 中間 EXAMPLE (quoted)", format!(r#"aws_secret_access_key="{xs40_ex}""#), "none"),
        ("Shape 1: aws_secret_access_key 末尾 EXAMPLE", format!("aws_secret_access_key={}", replace_range(&xs, 33, 40, "EXAMPLE")), "none"),
        ("Shape 1: my_aws_secret_key EXAMPLE は通す", format!("my_aws_secret_key={xs40_ex}"), "none"),
        ("Shape 1: my-aws-secret-key EXAMPLE は通す", format!("my-aws-secret-key={xs40_ex}"), "none"),
        ("Shape 1: 末尾 == パディング付き 40 文字 EXAMPLE は通す", format!("aws_secret_access_key={}== ", replace_range(&xs[..38], 10, 17, "EXAMPLE")).trim_end().to_string(), "none"),
        // Shape 2: XML <SecretAccessKey> + EXAMPLE (各位置)
        ("Shape 2: XML 先頭 EXAMPLE", format!("<SecretAccessKey>{}</SecretAccessKey>", replace_range(&xs, 0, 7, "EXAMPLE")), "none"),
        ("Shape 2: XML 中間 EXAMPLE", format!("<SecretAccessKey>{xs40_ex}</SecretAccessKey>"), "none"),
        ("Shape 2: XML 末尾 EXAMPLE", format!("<SecretAccessKey>{}</SecretAccessKey>", replace_range(&xs, 33, 40, "EXAMPLE")), "none"),
        // Shape 3: aws_session_token + EXAMPLE (各位置・クォート有無・修飾付きキー)
        ("Shape 3: aws_session_token 先頭 EXAMPLE", format!("aws_session_token={}", replace_range(&st, 0, 7, "EXAMPLE")), "none"),
        ("Shape 3: aws_session_token 中間 EXAMPLE (quoted)", format!(r#"aws_session_token="{st120_ex}""#), "none"),
        ("Shape 3: aws_session_token 末尾 EXAMPLE", format!("aws_session_token={}", replace_range(&st, 113, 120, "EXAMPLE")), "none"),
        ("Shape 3: my_aws_session_token EXAMPLE は通す", format!("my_aws_session_token={st120_ex}"), "none"),
        ("Shape 3: my-aws-session-token EXAMPLE は通す", format!("my-aws-session-token={st120_ex}"), "none"),
        ("Shape 3: 末尾 == パディング付き 120 文字 EXAMPLE は通す", format!("aws_session_token={}==", replace_range(&st[..118], 40, 47, "EXAMPLE")), "none"),
        // Shape 4: AWS 公式 docs の固定例 (環境変数・XML・JSON・汎用キー・session token)
        ("Shape 4: 公式 doc secret (unquoted)", format!("aws_secret_access_key={doc_sec}"), "none"),
        ("Shape 4: 公式 doc secret (quoted)", format!(r#"AWS_SECRET_ACCESS_KEY="{doc_sec}""#), "none"),
        ("Shape 4: 公式 doc secret (XML)", format!("<SecretAccessKey>{doc_sec}</SecretAccessKey>"), "none"),
        ("Shape 4: 公式 doc secret (JSON SecretAccessKey)", format!(r#""SecretAccessKey": "{doc_sec}""#), "none"),
        ("Shape 4: 公式 doc secret (非 AWS キー API_KEY)", format!("API_KEY={doc_sec}"), "none"),
        ("Shape 4: 公式 doc secret (非 AWS キー token)", format!(r#"token = "{doc_sec}""#), "none"),
        ("Shape 4: 公式 doc session token (unquoted)", format!("aws_session_token={doc_st}"), "none"),
        ("Shape 4: 公式 doc session token (quoted)", format!(r#"AWS_SESSION_TOKEN="{doc_st}""#), "none"),
        ("Shape 4: 公式 doc session token (JSON SessionToken)", format!(r#""SessionToken": "{doc_st}""#), "none"),
        ("Shape 4: 公式 doc session token (非 AWS キー token)", format!(r#"token = "{doc_st}""#), "none"),
        ("Shape 4: 公式 doc session token (非 AWS キー API_KEY)", format!("API_KEY={doc_st}"), "none"),
        // 対照: 公式 docs 値の中間バイト変異 (長さ・先頭/中間/末尾アンカー維持) は非 AWS キーで止める
        ("対照: doc secret 中間バイト変異 (API_KEY)", format!("API_KEY={doc_sec_mutated_mid}"), "generic"),
        ("対照: doc secret 中間バイト変異 (JSON SecretAccessKey)", format!(r#""SecretAccessKey": "{doc_sec_mutated_mid}""#), "generic"),
        ("対照: doc session token 中間バイト変異 (JSON SessionToken)", format!(r#""SessionToken": "{doc_st_mutated_mid}""#), "generic"),
        ("対照: doc session token 中間バイト変異 (非 AWS キー token)", format!(r#"token = "{doc_st_mutated_mid}""#), "generic"),
        ("対照: doc session token 中間バイト変異 (API_KEY)", format!("API_KEY={doc_st_mutated_mid}"), "generic"),
        // 対照: EXAMPLE 除去・非公式マーカー文字列・境界・非 AWS キー・左境界・途中 '='
        ("対照: doc secret から EXAMPLE 除去 (キー名付き)", format!("aws_secret_access_key={doc_sec_no_marker}"), "aws-secret-key"),
        ("対照: doc secret から EXAMPLE 除去 (XML)", format!("<SecretAccessKey>{doc_sec_no_marker}</SecretAccessKey>"), "aws-secret-xml"),
        ("対照: doc session token から EXAMPLE 除去", format!("aws_session_token={doc_st_no_marker}"), "aws-session-token"),
        ("境界: AWS secret 途中の小文字 example は除外しない", format!("aws_secret_access_key={}", replace_range(&xs, 20, 27, "example")), "aws-secret-key"),
        ("境界: AWS secret 途中の混在ケース Example は除外しない", format!("aws_secret_access_key={}", replace_range(&xs, 20, 27, "Example")), "aws-secret-key"),
        ("境界: AWS secret 途中の欠け EXAMPL は除外しない", format!("aws_secret_access_key={}", replace_range(&xs, 20, 26, "EXAMPL")), "aws-secret-key"),
        ("境界: XML 途中の小文字 example は除外しない", format!("<SecretAccessKey>{}</SecretAccessKey>", replace_range(&xs, 20, 27, "example")), "aws-secret-xml"),
        ("境界: AWS session token 途中の EXAMP1E は除外しない", format!("aws_session_token={}", replace_range(&st, 60, 67, "EXAMP1E")), "aws-session-token"),
        ("境界: AWS secret 39 文字 EXAMPLE は除外しない", format!("aws_secret_access_key={}", replace_range(&xs39, 15, 22, "EXAMPLE")), "generic"),
        ("境界: AWS secret 41 文字 EXAMPLE は除外しない", format!("aws_secret_access_key={}", replace_range(&xs41, 15, 22, "EXAMPLE")), "generic"),
        ("境界: AWS session token 99 文字 EXAMPLE は除外しない", format!("aws_session_token={}", replace_range(&st99, 45, 52, "EXAMPLE")), "generic"),
        ("境界: AWS session token 100 文字 EXAMPLE は通す", format!("aws_session_token={}", replace_range(&st100, 45, 52, "EXAMPLE")), "none"),
        ("境界: 途中 '=' を含む 40 文字 EXAMPLE は除外しない", format!("aws_secret_access_key={}={}", replace_range(&xs[..20], 5, 12, "EXAMPLE"), &xs[21..]), "aws-secret-key"),
        ("境界: session token EXAMPLE に /password=SECRET 連結は除外しない", format!("aws_session_token={st120_ex}/password={}", gen(ALNUM, 20, 716)), "aws-session-token"),
        ("対照: 非 AWS キーの 24 文字 EXAMPLE は止める", cat(&["pass", "word = ", "\"", &replace_range(&gen(ALNUM, 24, 714), 8, 15, "EXAMPLE"), "\""]), "generic"),
        ("対照: API_KEY の 24 文字 EXAMPLE は止める", format!("API_KEY={}", replace_range(&gen(ALNUM, 24, 715), 8, 15, "EXAMPLE")), "generic"),
        ("対照: 非 AWS キー API_KEY の 40 文字 EXAMPLE は止める", format!("API_KEY={xs40_ex}"), "generic"),
        ("対照: 非 AWS キー password の 40 文字 EXAMPLE は止める", cat(&["pass", "word = ", "\"", &xs40_ex, "\""]), "generic"),
        ("対照: 非 AWS キー session_token の 120 文字 EXAMPLE は止める", format!("session_token={st120_ex}"), "generic"),
        ("対照: 非 AWS キー API_KEY の 120 文字 EXAMPLE は止める", format!("API_KEY={st120_ex}"), "generic"),
        ("対照: 裸 SecretAccessKey の非公式 40 文字 EXAMPLE は止める", format!(r#""SecretAccessKey": "{xs40_ex}""#), "generic"),
        ("対照: 裸 secret_access_key の非公式 40 文字 EXAMPLE は止める", format!("secret_access_key={xs40_ex}"), "generic"),
        ("対照: 裸 secret-access-key の非公式 40 文字 EXAMPLE は止める", format!("secret-access-key={xs40_ex}"), "generic"),
        ("対照: 左境界なし flaws_secret_key の 40 文字 EXAMPLE は aws-secret-key で止める", format!("flaws_secret_key={xs40_ex}"), "aws-secret-key"),
        ("対照: 左境界なし draws_secret_key の 40 文字 EXAMPLE は aws-secret-key で止める", format!("draws_secret_key={xs40_ex}"), "aws-secret-key"),
        ("対照: 左境界なし laws_private_key の 40 文字 EXAMPLE は aws-secret-key で止める", format!("laws_private_key={xs40_ex}"), "aws-secret-key"),
        ("対照: 左境界なし laws_private_key の実 40 文字 secret は aws-secret-key で止める", format!("laws_private_key={xs}"), "aws-secret-key"),
        ("対照: 左境界なし draws_session_token の 120 文字 EXAMPLE は aws-session-token で止める", format!("draws_session_token={st120_ex}"), "aws-session-token"),
        ("対照: 左境界なし大文字 LAWS_PRIVATE_KEY の 40 文字 EXAMPLE は aws-secret-key で止める", format!("LAWS_PRIVATE_KEY={xs40_ex}"), "aws-secret-key"),
        ("対照: 左境界なし大文字 FLAWS_SECRET_KEY の 40 文字 EXAMPLE は aws-secret-key で止める", format!("FLAWS_SECRET_KEY={xs40_ex}"), "aws-secret-key"),
        ("対照: 左境界なし大文字 DRAWS_SESSION_TOKEN の 120 文字 EXAMPLE は aws-session-token で止める", format!("DRAWS_SESSION_TOKEN={st120_ex}"), "aws-session-token"),
        ("対照: 数字前置 1aws_secret_key の 40 文字 EXAMPLE は aws-secret-key で止める", format!("1aws_secret_key={xs40_ex}"), "aws-secret-key"),
        ("対照: 数字前置 v2aws_secret_key の 40 文字 EXAMPLE は aws-secret-key で止める", format!("v2aws_secret_key={xs40_ex}"), "aws-secret-key"),
        ("対照: 数字前置 1aws_session_token の 120 文字 EXAMPLE は aws-session-token で止める", format!("1aws_session_token={st120_ex}"), "aws-session-token"),
        ("対照: 数字前置 v2aws_session_token の 120 文字 EXAMPLE は aws-session-token で止める", format!("v2aws_session_token={st120_ex}"), "aws-session-token"),
        ("対照: 左境界なし laws_private_key + 公式 doc secret は aws-secret-key で止める", format!("laws_private_key={doc_sec}"), "aws-secret-key"),
        ("対照: 左境界なし flaws_secret_key + 公式 doc secret は aws-secret-key で止める", format!("flaws_secret_key={doc_sec}"), "aws-secret-key"),
        ("対照: 左境界なし draws_session_token + 公式 doc session token は aws-session-token で止める", format!("draws_session_token={doc_st}"), "aws-session-token"),
        ("境界: AWS_SECRET_ACCESS_KEY (大文字) + 40 文字 EXAMPLE は通す", format!("AWS_SECRET_ACCESS_KEY={xs40_ex}"), "none"),
        ("境界: x-aws-secret-key (ハイフン区切り) + 40 文字 EXAMPLE は通す", format!("x-aws-secret-key={xs40_ex}"), "none"),
        ("境界: X-AWS-SECRET-KEY (大文字ハイフン区切り) + 公式 doc secret は通す", format!("X-AWS-SECRET-KEY={doc_sec}"), "none"),
        ("境界: v2_aws_secret_key (数字+アンダースコア区切り) + 40 文字 EXAMPLE は通す", format!("v2_aws_secret_key={xs40_ex}"), "none"),
        ("境界: AWS_SESSION_TOKEN (大文字) + 120 文字 EXAMPLE は通す", format!("AWS_SESSION_TOKEN={st120_ex}"), "none"),
        ("境界: x-aws-session-token (ハイフン区切り) + 120 文字 EXAMPLE は通す", format!("x-aws-session-token={st120_ex}"), "none"),
        ("境界: v2-aws-session-token (数字+ハイフン区切り) + 120 文字 EXAMPLE は通す", format!("v2-aws-session-token={st120_ex}"), "none"),
        // Shape 5 & 6: Datadog 30/31/32/33/34/40/64 hex 境界 & 大文字混在
        ("Datadog DD_API_KEY 30 hex は通す", format!("DD_API_KEY={}", &h32[..30]), "none"),
        ("Shape 5: DD_API_KEY 31 hex は通す", format!("DD_API_KEY={}", &h32[..31]), "none"),
        ("Shape 5: DD_API_KEY 31 hex (quoted) は通す", format!(r#"DD_API_KEY="{}""#, &h32[..31]), "none"),
        ("Datadog DD_API_KEY 32 hex は止める", format!("DD_API_KEY={h32}"), "datadog-api-key"),
        ("Datadog DD_API_KEY 33 hex は通す", format!("DD_API_KEY={h33}"), "none"),
        ("Datadog DD_API_KEY 34 hex は止める", format!("DD_API_KEY={h34}"), "generic"),
        ("Datadog DD_API_KEY 40 hex は止める", format!("DD_API_KEY={h40}"), "generic"),
        ("Datadog DD_API_KEY 64 hex は止める", format!("DD_API_KEY={h64}"), "generic"),
        ("Datadog DD_API_KEY 31 大文字 hex は止める", format!("DD_API_KEY={h31_upper}"), "generic"),
        ("Datadog DD_API_KEY 31 混在 hex は止める", format!("DD_API_KEY={h31_mixed}"), "generic"),
        ("Datadog DD_API_KEY 33 大文字 hex は止める", format!("DD_API_KEY={h33_upper}"), "generic"),
        ("Datadog DD_API_KEY 33 混在 hex は止める", format!("DD_API_KEY={h33_mixed}"), "generic"),
        ("Datadog DATADOG_API_KEY 30 hex は通す", format!("DATADOG_API_KEY={}", &h32[..30]), "none"),
        ("Datadog DATADOG_API_KEY 31 hex は通す", format!("DATADOG_API_KEY={}", &h32[..31]), "none"),
        ("Datadog DATADOG_API_KEY 32 hex は止める", format!("DATADOG_API_KEY={h32}"), "datadog-api-key"),
        ("Datadog DATADOG_API_KEY 33 hex は通す", format!("DATADOG_API_KEY={h33}"), "none"),
        ("Datadog DATADOG_API_KEY 40 hex は止める", format!("DATADOG_API_KEY={h40}"), "generic"),
        ("Datadog DATADOG_API_KEY 64 hex は止める", format!("DATADOG_API_KEY={h64}"), "generic"),
        ("Datadog DD-API-KEY 30 hex は通す", format!("DD-API-KEY: {}", &h32[..30]), "none"),
        ("Shape 6: DD-API-KEY 31 hex は通す", format!("DD-API-KEY: {}", &h32[..31]), "none"),
        ("Shape 6: dd-api-key (小文字 header) 31 hex は通す", format!("dd-api-key: {}", &h32[..31]), "none"),
        ("Shape 6: curl -H DD-API-KEY 31 hex は通す", format!(r#"curl -H "DD-API-KEY: {}" https://api.example.test/"#, &h32[..31]), "none"),
        ("Datadog DD-API-KEY 32 hex は止める", format!("DD-API-KEY: {h32}"), "datadog-api-key"),
        ("Datadog DD-API-KEY 33 hex は通す", format!("DD-API-KEY: {h33}"), "none"),
        ("Datadog dd-api-key 40 hex は止める", format!("dd-api-key: {h40}"), "generic"),
        ("Datadog dd-api-key 64 hex は止める", format!("dd-api-key: {h64}"), "generic"),
        // 対照: 非 Datadog キーの 31 hex や Datadog キーの非 hex 秘密は止める
        ("対照: 非 Datadog キー API_KEY 31 hex は止める", format!("API_KEY={}", &h32[..31]), "generic"),
        ("対照: DD_API_KEY 31 非 hex 高エントロピー値は止める", format!("DD_API_KEY={non_hex31}"), "generic"),
    ];
    let t = Tmp::new();
    let p = t.file("policy.json", &policy_json().to_string());
    let ng: Vec<String> = cases
        .iter()
        .filter_map(|(desc, line, want)| {
            let out = scan(&p, "example/repo", format!("+++ b/f.md\n@@ -0,0 +1 @@\n+{line}\n"));
            let got = rules_of(&out);
            (got != *want).then(|| format!("  NG {desc}: 期待 {want} / 実際 {got} (stdout={:?})", out.stdout))
        })
        .collect();
    assert!(ng.is_empty(), "{} 件失敗\n{}", ng.len(), ng.join("\n"));
}

#[test]
fn embedded_aws_names_flag_at_cloud_credential_even_under_generic_exemption() {
    let xs = gen(B64, 40, 207);
    let st = gen(B64, 120, 208);
    let xs40_ex = replace_range(&xs, 20, 27, "EXAMPLE");
    let st120_ex = replace_range(&st, 60, 67, "EXAMPLE");
    let doc_sec = aws_doc_secret();
    let doc_st = aws_doc_session();

    let t = Tmp::new();
    let p = t.file("policy.json", &policy_json().to_string());

    // extra/** は example/docs で credential/generic のみを除外する。
    // laws_ / flaws_ / draws_ の埋め込み名が generic にダウングレードされると完全すり抜けするため、
    // cloud-credential/aws-secret-key / aws-session-token として止まることを固定する。
    let must_flag = [
        ("laws_private_key EXAMPLE", format!("laws_private_key={xs40_ex}"), "aws-secret-key"),
        ("laws_private_key real secret", format!("laws_private_key={xs}"), "aws-secret-key"),
        ("flaws_secret_key EXAMPLE", format!("flaws_secret_key={xs40_ex}"), "aws-secret-key"),
        ("draws_session_token EXAMPLE", format!("draws_session_token={st120_ex}"), "aws-session-token"),
    ];
    for (desc, line, want_rule) in must_flag {
        for (repo, path) in [("example/repo", "f.md"), ("example/docs", "extra/a.md")] {
            let out = scan(&p, repo, format!("+++ b/{path}\n@@ -0,0 +1 @@\n+{line}\n"));
            assert_eq!(rules_of(&out), want_rule, "{desc} on {repo}/{path}");
            let fs = findings(&out).expect("valid scanner json");
            assert_eq!(fs.len(), 1, "{desc} on {repo}/{path}");
            assert_eq!(fs[0]["class"], "cloud-credential", "{desc} on {repo}/{path}");
        }
    }

    // 境界あり AWS キー名 + 公式 doc / EXAMPLE 値は 0 findings を維持する
    let must_pass = [
        format!("aws_secret_access_key={doc_sec}"),
        format!(r#"AWS_SECRET_ACCESS_KEY="{doc_sec}""#),
        format!("x-aws-secret-key={xs40_ex}"),
        format!("aws_session_token={doc_st}"),
        format!(r#"AWS_SESSION_TOKEN="{doc_st}""#),
        format!("x-aws-session-token={st120_ex}"),
    ];
    for line in must_pass {
        for (repo, path) in [("example/repo", "f.md"), ("example/docs", "extra/a.md")] {
            let out = scan(&p, repo, format!("+++ b/{path}\n@@ -0,0 +1 @@\n+{line}\n"));
            assert_eq!(rules_of(&out), "none", "bounded AWS example on {repo}/{path}");
        }
    }
}

#[test]
fn url_userinfo_classified_as_credential_not_email_1750() {
    if reference_mode() {
        return;
    }
    let t = Tmp::new();
    // agents 側 policy (handovers/**, audits/** で email を免除し credential は免除しない) と同型の合成 policy
    let policy = json!({
        "version": 1,
        "repos": {
            "example/repo": {"exempt": []},
            "example/agents-like": {
                "exempt": [
                    {"paths": ["handovers/**"], "classes": ["net-*", "email"], "why": "doc"},
                    {"paths": ["audits/**"], "classes": ["net-*", "email"], "why": "audit"},
                    {"paths": ["extra/**"], "classes": ["credential/generic"], "why": "generic only"}
                ]
            }
        }
    });
    let p = t.file("policy.json", &policy.to_string());
    let scan_at = |repo: &str, path: &str, line: &str| {
        scan(&p, repo, format!("+++ b/{path}\n@@ -0,0 +1 @@\n+{line}\n"))
    };

    let pw = gen(ALNUM, 10, 1750);
    let pw_prefix: String = pw.chars().take(6).collect();
    let pw_at = gen(ALNUM, 10, 1751);
    let pw_at_prefix: String = pw_at.chars().take(6).collect();
    let tok = format!("{}AbCdEf{}", "op", gen(ALNUM, 8, 1752));
    let tok_prefix: String = tok.chars().take(6).collect();
    let hex_tok = "0123456789abcdef0123456789abcdef";
    let hex_prefix: String = hex_tok.chars().take(6).collect();
    let prod_mail = cat(&["alice", "@", "corp.example-prod.io"]);

    // (a) email exempt path (handovers/**, audits/**), credential/generic exempt path (extra/**),
    //     非 exempt path, および行内 pragma のいずれでも credential/url-userinfo として検出・マスクされる
    let must_block_userinfo: Vec<(&str, String, String, Vec<String>)> = vec![
        (
            "password 形",
            cat(&["https://alice:", &pw, "@", "corp.example-prod.io:8080/org/repo.git"]),
            format!("{pw_prefix}…"),
            vec![pw.clone()],
        ),
        (
            "空ユーザ password 形",
            cat(&["https://:", &pw, "@", "corp.example-prod.io:8080/org/repo.git"]),
            format!("{pw_prefix}…"),
            vec![pw.clone()],
        ),
        (
            "複数コロン password 形",
            cat(&["https://alice:pw1:", &pw, "@", "corp.example-prod.io:8080/org/repo.git"]),
            format!("{pw_prefix}…"),
            vec![pw.clone()],
        ),
        (
            "パスワード内の @ (domain 断片も漏らさない)",
            cat(&["https://alice:", &pw_at, "@inner.corp.io@", "corp.example-prod.io:8080/org/repo.git"]),
            format!("{pw_at_prefix}…"),
            vec![pw_at.clone(), "inner.corp.io".to_string()],
        ),
        (
            "単一トークン形 (不透明トークン)",
            cat(&["https://", &tok, "@", "corp.example-prod.io/org/repo.git"]),
            format!("{tok_prefix}…"),
            vec![tok.clone()],
        ),
        (
            "単一トークン形 (長い hex)",
            cat(&["https://", hex_tok, "@", "github.com/org/repo.git"]),
            format!("{hex_prefix}…"),
            vec![hex_tok.to_string()],
        ),
        (
            "fail-closed: 混在条件を満たす長い単一 userinfo",
            cat(&["https://", "DeployUser2024x", "@", "corp.example-prod.io/api"]),
            "Deploy…".to_string(),
            vec!["DeployUser2024x".to_string()],
        ),
        (
            "ssh:// password 形",
            cat(&["ssh://alice:", &pw, "@", "corp.example-prod.io:2222/srv/app"]),
            format!("{pw_prefix}…"),
            vec![pw.clone()],
        ),
        (
            "日本語文脈 (スペース区切り)",
            cat(&["設定 https://alice:", &pw, "@", "corp.example-prod.io/api を確認"]),
            format!("{pw_prefix}…"),
            vec![pw.clone()],
        ),
        (
            "日本語文脈 (直結)",
            cat(&["参照https://alice:", &pw, "@", "corp.example-prod.io/api"]),
            format!("{pw_prefix}…"),
            vec![pw.clone()],
        ),
        (
            "日本語を含むパスワード部",
            cat(&["https://alice:秘密", &pw, "@", "corp.example-prod.io/api"]),
            format!("{pw_prefix}…"),
            vec![pw.clone()],
        ),
        (
            "行内 pragma があっても抑止されない",
            cat(&["https://alice:", &pw, "@", "corp.example-prod.io/api # secret-scan-gate:allow"]),
            format!("{pw_prefix}…"),
            vec![pw.clone()],
        ),
    ];
    for (desc, line, want_value, forbidden) in &must_block_userinfo {
        for (repo, path) in [
            ("example/repo", "f.md"),
            ("example/agents-like", "handovers/2026-12-20.md"),
            ("example/agents-like", "audits/check.md"),
            ("example/agents-like", "extra/note.md"),
        ] {
            let out = scan_at(repo, path, line);
            assert_eq!(out.code, Some(0), "{desc} on {repo}/{path}: stderr={}", out.stderr);
            let fs = findings(&out).expect("valid scanner json");
            assert_eq!(fs.len(), 1, "{desc} on {repo}/{path}: stdout={}", out.stdout);
            assert_eq!(fs[0]["class"], "credential", "{desc} on {repo}/{path}: {fs:?}");
            assert_eq!(fs[0]["rule"], "url-userinfo", "{desc} on {repo}/{path}: {fs:?}");
            assert_eq!(fs[0]["value"], *want_value, "{desc} on {repo}/{path}: {fs:?}");
            for secret in forbidden {
                assert!(
                    !out.stdout.contains(secret),
                    "{desc} on {repo}/{path}: forbidden value leaked into scanner output"
                );
            }
        }
    }

    // DB URL の 5 文字パスワードは db-credential/url では撃たず、email exempt 下でも credential/url-userinfo で止まる
    let short_db = cat(&["redis", "://:", "Ab3dE", "@", "prod-redis", ".internal:6379/0"]);
    let out_short_db = scan_at("example/agents-like", "handovers/db.md", &short_db);
    assert_eq!(rules_of(&out_short_db), "url-userinfo");
    let fs_short_db = findings(&out_short_db).unwrap();
    assert_eq!(fs_short_db[0]["class"], "credential");
    assert_eq!(fs_short_db[0]["value"], "…");

    // (b) 通常の email は従来どおり email クラス・値不変で、handovers/**・audits/** の email exempt と pragma が効く
    let normal_emails = [
        ("素の email", format!("contact {prod_mail} now")),
        ("mailto:", format!("mailto:{prod_mail}")),
        ("クエリ内 email", format!("https://docs.corp.io/?email={prod_mail}")),
        ("ユーザ名のみの URL", cat(&["https://", &prod_mail, ":8080/api"])),
        ("scheme 無し email:password", format!("{prod_mail}:s3cr3t")),
        ("先行 URL + カンマ + email", format!("https://docs.corp.io:8080,{prod_mail}")),
        ("先行 URL + 日本語読点 + email", format!("https://docs.corp.io、{prod_mail}")),
        ("ポート付き markdown リンク直後 + email", format!("[docs](https://docs.corp.io:8080):{prod_mail}")),
        ("ポート付き括弧閉じ + カンマ + email", format!("(https://docs.corp.io:8080),{prod_mail}")),
        ("ポート付き日本語読点 + email", format!("https://docs.corp.io:8080、{prod_mail}")),
    ];
    for (desc, line) in &normal_emails {
        let out = scan_at("example/repo", "f.md", line);
        let fs = findings(&out).expect("valid scanner json");
        assert_eq!(fs.len(), 1, "{desc}: {fs:?}");
        assert_eq!(fs[0]["class"], "email", "{desc}: {fs:?}");
        assert_eq!(fs[0]["rule"], "email", "{desc}: {fs:?}");
        assert_eq!(fs[0]["value"], prod_mail, "{desc}: {fs:?}");

        for path in ["handovers/2026-12-20.md", "audits/check.md"] {
            let exempt_out = scan_at("example/agents-like", path, line);
            assert_eq!(rules_of(&exempt_out), "none", "{desc} should remain exempt on {path}");
        }

        let pragma_out = scan_at("example/repo", "f.md", &format!("{line} # secret-scan-gate:allow"));
        assert_eq!(rules_of(&pragma_out), "none", "{desc} should remain pragma-suppressible");
    }

    // (c) userinfo を含まない通常 URL・空パスワード・コロン単体・VCS SSH は誤検出しない
    let benign_urls = [
        "https://docs.corp.io/path?a=b#frag",
        "https://docs.corp.io:8443/api/v1/health",
        "https://alice:@corp.example-prod.io/api",
        "https://:@corp.example-prod.io/api",
        "https://git@github.com:443/org/repo.git",
        "git clone ssh://git@git.example-corp.io:2222/owner/repo",
        "https://docs.corp.io/?remote=git@github.com:owner/repo",
        "参照 https://docs.corp.io/guide を読む",
    ];
    for line in benign_urls {
        let out = scan_at("example/repo", "f.md", line);
        assert_eq!(rules_of(&out), "none", "benign URL falsely flagged: {line} -> {}", out.stdout);
    }
}
