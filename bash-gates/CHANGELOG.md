# Changelog

## [v0.2.10](https://github.com/nekottyo-orgs/agent-tools/compare/bash-gates/v0.2.9...bash-gates/v0.2.10) - 2026-12-27

### Changes
- test(bash-gates): 子の異常終了の記録を固定する by @nekottyo in https://github.com/nekottyo-orgs/agent-tools/pull/183

## [v0.2.9](https://github.com/nekottyo-orgs/agent-tools/compare/bash-gates/v0.2.8...bash-gates/v0.2.9) - 2026-12-26

### Changes
- fix(bash-gates): record child timeout, signal, and spawn failures to hook-events.jsonl by @nekottyo in https://github.com/nekottyo-orgs/agent-tools/pull/172

## [v0.2.8](https://github.com/nekottyo-orgs/agent-tools/compare/bash-gates/v0.2.7...bash-gates/v0.2.8) - 2026-12-18

### Changes
- fix(bash-gates): round-2 監査で判明した arithmetic fail-open 5 原因を fail-closed 化 by @nekottyo in https://github.com/nekottyo-orgs/agent-tools/pull/143
- fix(pool-nits): matcher 量指定子の上限と bash-gates stdin 読み取り失敗の扱い by @nekottyo in https://github.com/nekottyo-orgs/agent-tools/pull/156

## [v0.2.7](https://github.com/nekottyo-orgs/agent-tools/compare/bash-gates/v0.2.6...bash-gates/v0.2.7) - 2026-12-17

### Changes
- fix(bash-gates): 通知の events と targets を含む登録を読み込む by @nekottyo in https://github.com/nekottyo-orgs/agent-tools/pull/145

## [v0.2.6](https://github.com/nekottyo-orgs/agent-tools/compare/bash-gates/v0.2.5...bash-gates/v0.2.6) - 2026-12-14

### Changes
- fix(bash-gates): 間接展開・nameref・C 形式 for の間接評価経路を fail-closed 化 by @nekottyo in https://github.com/nekottyo-orgs/agent-tools/pull/131
- fix(bash-gates): xargs 置換文字列が find の式位置に来る gate 回避を塞ぐ by @nekottyo in https://github.com/nekottyo-orgs/agent-tools/pull/133
- fix(bash-gates): ParamSub 内引用・declare -i・添字算術評価の fail-open 3 件を fail-closed 化 by @nekottyo in https://github.com/nekottyo-orgs/agent-tools/pull/134

## [v0.2.5](https://github.com/nekottyo-orgs/agent-tools/compare/bash-gates/v0.2.4...bash-gates/v0.2.5) - 2026-12-11

### Changes
- fix(bash-gates): select() の展開・行継続による gate 回避を修正 by @nekottyo in https://github.com/nekottyo-orgs/agent-tools/pull/112

## [v0.2.4](https://github.com/nekottyo-orgs/agent-tools/compare/bash-gates/v0.2.3...bash-gates/v0.2.4) - 2026-12-08

### Changes
- fix(bash-gates): 子 gate の異常を fail-close 既定にし、manifest 検証を追加 (BG-3, BG-5) by @nekottyo in https://github.com/nekottyo-orgs/agent-tools/pull/110

## [v0.2.3](https://github.com/nekottyo-orgs/agent-tools/compare/bash-gates/v0.2.2...bash-gates/v0.2.3) - 2026-12-07

### Changes
- fix(bash-gates): 独立プロセスグループ kill・reap/kill 同期・一時領域 Drop 削除 (BG-4) by @nekottyo in https://github.com/nekottyo-orgs/agent-tools/pull/106

## [v0.2.2](https://github.com/nekottyo/agent-tools/compare/bash-gates/v0.2.1...bash-gates/v0.2.2) - 2026-11-18

### Changes
- ci: PR に tool の label を付け、release notes を label で絞る by @nekottyo in https://github.com/nekottyo/agent-tools/pull/35

## [v0.2.1](https://github.com/nekottyo/agent-tools/compare/bash-gates/v0.2.0...bash-gates/v0.2.1) - 2026-11-15

### Changes
- docs: ADR の雛形を置き、bash-gates の設計の ADR を書く by @nekottyo in https://github.com/nekottyo/agent-tools/pull/14

## [v0.2.0](https://github.com/nekottyo/agent-tools/compare/bash-gates/v0.1.2...bash-gates/v0.2.0) - 2026-11-15

### Changes
- chore: CodeRabbit の author approval コマンドを無効にする by @nekottyo in https://github.com/nekottyo/agent-tools/pull/11
- feat(secret-scan): secret-scan を別 crate・別 binary に分け、検出漏れを塞ぎ、Datadog の 3 つの書き方を検出する by @nekottyo in https://github.com/nekottyo/agent-tools/pull/10

## [v0.1.2](https://github.com/nekottyo/agent-tools/compare/bash-gates/v0.1.1...bash-gates/v0.1.2) - 2026-11-14

### Changes
- feat(bash-gates): secret-scan を subcommand に足す by @nekottyo in https://github.com/nekottyo/agent-tools/pull/8

## [v0.1.1](https://github.com/nekottyo/agent-tools/compare/bash-gates/v0.1.0...bash-gates/v0.1.1) - 2026-11-14

### Changes
- ci(bash-gates): release に binary と sha256 を asset として載せる by @nekottyo in https://github.com/nekottyo/agent-tools/pull/3
- chore: CodeRabbit の自動 review を draft の PR にも走らせる by @nekottyo in https://github.com/nekottyo/agent-tools/pull/6
- chore: CodeRabbit の結果を GitHub の review として付ける by @nekottyo in https://github.com/nekottyo/agent-tools/pull/7
- ci(bash-gates): immutable releases に合わせ、draft に asset を載せてから公開する by @nekottyo in https://github.com/nekottyo/agent-tools/pull/5

## [v0.1.0](https://github.com/nekottyo/agent-tools/commits/bash-gates/v0.1.0) - 2026-11-14

### Changes
- ci(bash-gates): elan と action の固定を release asset の sha256 と lockfile に移す by @nekottyo in https://github.com/nekottyo/agent-tools/pull/2
