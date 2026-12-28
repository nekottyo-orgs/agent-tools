# Changelog

## [v0.1.7](https://github.com/nekottyo-orgs/agent-tools/compare/hook-dispatcher/v0.1.6...hook-dispatcher/v0.1.7) - 2026-12-28

### Changes
- fix(hook-dispatcher): 窓口確認の時間切れを記録する by @nekottyo in https://github.com/nekottyo-orgs/agent-tools/pull/189

## [v0.1.6](https://github.com/nekottyo-orgs/agent-tools/compare/hook-dispatcher/v0.1.5...hook-dispatcher/v0.1.6) - 2026-12-27

### Changes
- fix(hook-dispatcher): 窓口向けの差し戻しから担当と定期通知の受領を外す by @nekottyo in https://github.com/nekottyo-orgs/agent-tools/pull/184
- fix(hook-dispatcher): 引用符の外を確実に読める受領だけを通す by @nekottyo in https://github.com/nekottyo-orgs/agent-tools/pull/188

## [v0.1.5](https://github.com/nekottyo-orgs/agent-tools/compare/hook-dispatcher/v0.1.4...hook-dispatcher/v0.1.5) - 2026-12-26

### Changes
- fix(hook-dispatcher): 移行後の state/kanban の編集も kanban-stop-gate で拾う by @nekottyo in https://github.com/nekottyo-orgs/agent-tools/pull/173

## [v0.1.4](https://github.com/nekottyo-orgs/agent-tools/compare/hook-dispatcher/v0.1.3...hook-dispatcher/v0.1.4) - 2026-12-23

### Changes
- fix(hook-dispatcher): 複数の run で旧 run への監視再開を指示しない by @nekottyo in https://github.com/nekottyo-orgs/agent-tools/pull/166

## [v0.1.3](https://github.com/nekottyo-orgs/agent-tools/compare/hook-dispatcher/v0.1.2...hook-dispatcher/v0.1.3) - 2026-12-19

### Changes
- fix(hook-dispatcher): agents #1689 の移設後残件 3 件を解消する by @nekottyo in https://github.com/nekottyo-orgs/agent-tools/pull/154
- fix(pool-nits): matcher 量指定子の上限と bash-gates stdin 読み取り失敗の扱い by @nekottyo in https://github.com/nekottyo-orgs/agent-tools/pull/156
- chore(hook-dispatcher): check-model.sh の重複 fetch_alloy 呼び出しを削除 by @nekottyo in https://github.com/nekottyo-orgs/agent-tools/pull/157
- refactor(hook-dispatcher): dummy profile をライブラリと release バイナリから除去する by @nekottyo in https://github.com/nekottyo-orgs/agent-tools/pull/158
- fix(hook-dispatcher): timeout 時に分離したプロセスグループごと kill する (D-AT-01) by @nekottyo in https://github.com/nekottyo-orgs/agent-tools/pull/160
- feat(hook-dispatcher): gate 定義の manifest JSON 生成と release 同梱 (agents #1769) by @nekottyo in https://github.com/nekottyo-orgs/agent-tools/pull/162

## [v0.1.2](https://github.com/nekottyo-orgs/agent-tools/compare/hook-dispatcher/v0.1.1...hook-dispatcher/v0.1.2) - 2026-12-17

### Changes
- feat(hook-dispatcher): agents #1685 (Stop gate の transcript 増分読み) を移植する by @nekottyo in https://github.com/nekottyo-orgs/agent-tools/pull/152

## [v0.1.1](https://github.com/nekottyo-orgs/agent-tools/compare/hook-dispatcher/v0.1.0...hook-dispatcher/v0.1.1) - 2026-12-17

### Changes
- fix(hook-dispatcher): agents #1681 (Stop gate の transcript 共有) を移植する by @nekottyo in https://github.com/nekottyo-orgs/agent-tools/pull/150

## [v0.1.0](https://github.com/nekottyo-orgs/agent-tools/compare/bash-gates/v0.2.7...hook-dispatcher/v0.1.0) - 2026-12-17

### Changes
- feat(hook-dispatcher): agents から crate を移設し release 方式を統一する by @nekottyo in https://github.com/nekottyo-orgs/agent-tools/pull/148
