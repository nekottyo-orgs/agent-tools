# 0003: 行内 pragma で鍵系 class と custom-terms を抑止しない

- 状態: 採用
- 日付: 2026-12-08

## 背景

[0001](0001-secret-scan-subcommand.md) の入出力の契約では、追加行に `secret-scan-gate:allow` を含む行を全ルールの対象から外していた (`if content.contains(PRAGMA) { continue; }`)。

この仕様には次の不整合があった。

- policy の `paths × classes` 除外では鍵系 class を除外しない設計になっていたが、行内 pragma だけがその例外となり、同じ行に `secret-scan-gate:allow` を足すだけで高信頼クレデンシャル (`ghp_` トークンや AWS アクセスキー ID 等) や `custom-terms` まで抑止できた。
- 呼び出し側 (gate) の利用者向け案内では誤検知時の対処として `secret-scan-gate:allow` を案内しており、実クレデンシャルの行への転用が 1 手で成立する状態だった。

## 決定

行内 pragma (`secret-scan-gate:allow`) の意味論を行単位の除外から **finding 単位の除外** に改める。

1. **Protected classes** (`credential` / `cloud-credential` / `db-credential` / `custom-terms`) の finding は、行に `secret-scan-gate:allow` が含まれていても pragma が無い場合とまったく同じに報告する。
2. **識別子系 class** (`net-mac` / `net-ipv4` / `net-ipv6` / `email`) の finding は、従来どおり `secret-scan-gate:allow` で抑止する。
3. **混在行**: protected class と識別子系 class の両方が同じ行で一致し、行に `secret-scan-gate:allow` がある場合、protected class の finding のみを報告し、識別子系 class の finding は抑止する。
4. **記法**: `secret-scan-gate:allow` の部分文字列一致のまま変えない。class 引数のような新記法は導入しない。
5. **Fail-closed**: 上記 4 種の識別子系 class 以外は pragma で抑止しない。将来 class が増えても既定では抑止側に倒さない。また pragma の解釈でエラーにより抑止へ倒れる経路を作らない。

### Protected classes とその理由

| class | pragma での扱い | 理由 |
| --- | --- | --- |
| `credential` | 抑止しない (protected) | 秘密鍵・API トークン等の漏洩防止。この gate の除外は鍵そのものに及ばない |
| `cloud-credential` | 抑止しない (protected) | クラウド認証情報 (AWS / GCP / Azure) の漏洩防止。同上 |
| `db-credential` | 抑止しない (protected) | DB 接続文字列・パスワードの漏洩防止。同上 |
| `custom-terms` | 抑止しない (protected) | 公開 repo で抑止を許さない登録語 (`public` profile で有効) の漏洩防止 |
| `net-mac` | 抑止する | 文書・設定例等の誤検知を 1 行の pragma で外せるようにする |
| `net-ipv4` | 抑止する | 同上 |
| `net-ipv6` | 抑止する | 同上 |
| `email` | 抑止する | 同上 |

## 検討した代替案と捨てた理由

| 案 | 内容 | 捨てた理由 |
| --- | --- | --- |
| A. 従来どおり行全体を外す | `secret-scan-gate:allow` がある行は全ルールを飛ばす | 高信頼クレデンシャルと `custom-terms` を 1 行で素通りさせられ、policy の非免除原則と矛盾するため |
| B. class 引数付き pragma を新設する | `secret-scan-gate:allow=net-ipv4` のように class 指定を要求する | 既存の案内・利用箇所との後方互換性が壊れ、記法も複雑化する。保護対象を外さない目的なら既存記法 + finding 単位の判定で足りる |
| C. 既存記法のまま protected classes を保護する (採用) | `secret-scan-gate:allow` の部分一致は維持し、識別子系 4 class のみ finding 単位で抑止する | 既存利用を壊さず、鍵系と `custom-terms` の素通りだけを確実に塞げる |

## 影響

### 良い面

- `secret-scan-gate:allow` を用いた高信頼クレデンシャルおよび `custom-terms` の抑止が不可能になる。
- 識別子系 (`net-*`, `email`) の誤検知対処は従来どおりそのまま動く。
- 同じ行に識別子とクレデンシャルが混在しても、クレデンシャルだけが確実に報告される。

### 悪い面

- 巨大な 1 行 (minified bundle 等) で protected class の正規表現が探索上限 (backtrack limit) を超えた場合、行内 pragma では外せない。呼び出し側の policy 除外または gate の bypass 手順で対処する。
- 従来の Python 実装および既存の統合テストの一部 (`pragma` の credential ケース、`custom-terms` の pragma ケース) と期待値が変わる。

## 検証

- `secret-scan/tests/secret_scan.rs` の統合テストで、credential への pragma ケースを検出側へ反転し、`ghp_` トークン・`custom-terms` (`public` profile)・`net-mac`・混在行 (グローバル IPv4 + credential + pragma) の回帰テストと境界テストを実行する。
- `secret-scan/src/secret_scan.rs` の単体テストで、`PROTECTED_CLASSES` と `PRAGMA_SUPPRESSIBLE_CLASSES` がルール表の全 class を漏れなく重複なく網羅することを確認する。
