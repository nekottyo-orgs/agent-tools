# Changelog

## [v0.1.8](https://github.com/nekottyo-orgs/agent-tools/compare/secret-scan/v0.1.7...secret-scan/v0.1.8) - 2026-12-19

### Changes
- feat(secret-scan): PuTTY / Age 秘密鍵の検出ルールを追加 by @nekottyo in https://github.com/nekottyo-orgs/agent-tools/pull/161
- fix(secret-scan): URL userinfo 認証を email から credential/url-userinfo に分離する by @nekottyo in https://github.com/nekottyo-orgs/agent-tools/pull/159

## [v0.1.7](https://github.com/nekottyo-orgs/agent-tools/compare/secret-scan/v0.1.6...secret-scan/v0.1.7) - 2026-12-16

### Changes
- fix(secret-scan): exclude AWS EXAMPLE docs and non-32-hex Datadog dummies by @nekottyo in https://github.com/nekottyo-orgs/agent-tools/pull/142

## [v0.1.6](https://github.com/nekottyo-orgs/agent-tools/compare/secret-scan/v0.1.5...secret-scan/v0.1.6) - 2026-12-15

### Changes
- fix(secret-scan): SS-1 / SS-2 / SS-6 の検出範囲拡張 by @nekottyo in https://github.com/nekottyo-orgs/agent-tools/pull/113
- fix(secret-scan): SS-5 埋め込み RHS の型注釈抑止で秘密らしい値が素通りする問題を修正 by @nekottyo in https://github.com/nekottyo-orgs/agent-tools/pull/127
- fix(secret-scan): バイナリ diff 判定の誤報告・堅牢性 8 件を修正 by @nekottyo in https://github.com/nekottyo-orgs/agent-tools/pull/130
- chore(deps): bump fancy-regex from 0.20.2 to 0.21.0 by @dependabot[bot] in https://github.com/nekottyo-orgs/agent-tools/pull/128
- fix(secret-scan): email 文脈判定の境界を修正する (URL userinfo / authority 断片 / a-b 接頭辞) by @nekottyo in https://github.com/nekottyo-orgs/agent-tools/pull/137

## [v0.1.5](https://github.com/nekottyo-orgs/agent-tools/compare/secret-scan/v0.1.4...secret-scan/v0.1.5) - 2026-12-08

### Changes
- fix(secret-scan): fix SS-8/9/10/11/13 local detection and path gaps by @nekottyo in https://github.com/nekottyo-orgs/agent-tools/pull/111

## [v0.1.4](https://github.com/nekottyo-orgs/agent-tools/compare/secret-scan/v0.1.3...secret-scan/v0.1.4) - 2026-12-07

### Changes
- fix(secret-scan): 行内 pragma が鍵系 class と custom-terms を抑止しないようにする by @nekottyo in https://github.com/nekottyo-orgs/agent-tools/pull/108
- fix(secret-scan): fail-close repo matching and policy validation (SS-3, SS-12) by @nekottyo in https://github.com/nekottyo-orgs/agent-tools/pull/109
- fix(secret-scan): fail-close on binary diffs (SS-4) and harden out-of-hunk +++ handling (SS-5) by @nekottyo in https://github.com/nekottyo-orgs/agent-tools/pull/107

## [v0.1.3](https://github.com/nekottyo-orgs/agent-tools/compare/secret-scan/v0.1.2...secret-scan/v0.1.3) - 2026-12-07

### Changes
- feat(secret-scan): public profile の custom_terms を検出する by @nekottyo in https://github.com/nekottyo-orgs/agent-tools/pull/101

## [v0.1.2](https://github.com/nekottyo/agent-tools/compare/secret-scan/v0.1.1...secret-scan/v0.1.2) - 2026-11-18

### Changes
- ci: PR に tool の label を付け、release notes を label で絞る by @nekottyo in https://github.com/nekottyo/agent-tools/pull/35

## [v0.1.1](https://github.com/nekottyo/agent-tools/compare/secret-scan/v0.1.0...secret-scan/v0.1.1) - 2026-11-15

### Changes
- docs: ADR の雛形を置き、bash-gates の設計の ADR を書く by @nekottyo in https://github.com/nekottyo/agent-tools/pull/14

## [v0.1.0](https://github.com/nekottyo/agent-tools/compare/bash-gates/v0.1.2...secret-scan/v0.1.0) - 2026-11-15

### Changes
- chore: CodeRabbit の author approval コマンドを無効にする by @nekottyo in https://github.com/nekottyo/agent-tools/pull/11
- feat(secret-scan): secret-scan を別 crate・別 binary に分け、検出漏れを塞ぎ、Datadog の 3 つの書き方を検出する by @nekottyo in https://github.com/nekottyo/agent-tools/pull/10
