# 0002: 子 gate の異常を fail-close 既定にし、manifest を検証する

- 状態: 採用
- 日付: 2026-12-08

## 背景

[0001](0001-dispatcher.md) で導入した `bash-gates` には、運用上の実 binary 検証で次の 2 つの問題 (対応 issue: `nekottyo-orgs/agents#1208`) が確認された。

1. **子 gate の異常がすべて素通り (allow) になる (BG-3)**:
   [0001 の「fail の向き」](0001-dispatcher.md#fail-の向き) では、子が timeout (SIGKILL で終了コードなし)・signal 終了・0 と 2 以外の非 0 終了・exit 0 で stdout が壊れた JSON・exit 0 で未知の `permissionDecision` (例: `"block"`) を返した場合のいずれも、空 stdout (= allow) になっていた。`secret-scan-gate.sh` など fail-close であるべき gate が異常を起こした瞬間、その回のコマンドが検査なしで通過する。
2. **manifest の検証が無い (BG-5)**:
   entry で `"words"` を `"word"` と typo してもエラーにならず `words` 空として読み込まれ、その gate が永久に起動しない (silent fail-open)。また `timeout` の過大値 (`u64::MAX` など) は `start + Duration::from_secs(e.timeout)` で overflow panic を起こし、`timeout: 0` は即 timeout して素通りする。

### 0001 から引き継ぐもの・置き換えるもの

- 引き継ぐもの: きっかけ語による選別 (`has_word` / `triggered` / `select`)、結果の合成 (`joined` / `merge`)、子とのファイル受け渡し、終了コード 0 の原則、stale 時の exec、および Lean モデルによる検証の範囲。
- 置き換えるもの: [0001 の「fail の向き」](0001-dispatcher.md#fail-の向き) 表のうち、**子の異常に関する行** (0 と 2 以外の非 0 終了、exit 0 で壊れた JSON、timeout、signal 終了、および未知の `permissionDecision`) を本 ADR の契約で置き換える。親自身の異常 (manifest 不読、子 0 本、一時領域作成失敗、子起動失敗、panic) の扱いは 0001 のまま変えない。

## 決定

子 gate の異常時は既定で `fail_close` (deny) に倒し、entry ごとに `fail_mode` で明示的に `fail_open` へ切り替えられるようにする。同時に、manifest 読み込み時にスキーマと値域を検証する。

### `fail_mode` の意味と既定

- `Entry` に `fail_mode` フィールドを追加する。取りうる値は `"fail_close"` と `"fail_open"`。
- manifest に `fail_mode` が無い場合の既定値は `"fail_close"`。
- `"fail_close"` / `"fail_open"` 以外の値 (空文字・未知の文字列・非文字列) は、manifest を読めない扱い (= deny) にする。
- 異常から deny への変換は `run_children` の `Outcome` 生成側で行う。Lean モデル (`lean/BashGates.lean`) との突き合わせ対象である `has_word`・`triggered`・`select`・`joined`・`merge` の意味は変えない。

### 異常種別ごとの扱い

`gate 名` は `Entry.command` から末尾の `.sh` を除いた名前とする。

| 子の結果・状況 | `fail_close` (既定) | `fail_open` |
| --- | --- | --- |
| exit 0 + 空 stdout (空白のみ含む) | allow (`None`) | allow (`None`) |
| exit 0 + 有効 JSON で `permissionDecision` 無し (`additionalContext` / `systemMessage` のみ等) | ctx / sys を合成 | ctx / sys を合成 |
| exit 0 + `permissionDecision` が `"deny"` または `"ask"` | 子の判定どおり (`deny` / `ask`) | 子の判定どおり (`deny` / `ask`) |
| exit 2 | `deny` (理由は子の stderr。従来どおり不変) | `deny` (理由は子の stderr。従来どおり不変) |
| timeout で SIGKILL (`Instant::checked_add` が `None` を返した場合を含む) | `deny` (理由に gate 名と timeout) | 素通り (`None`) |
| signal 終了または終了コード取得不可 | `deny` (理由に gate 名と signal / 終了コード取得不可) | 素通り (`None`) |
| 0 と 2 以外の非 0 終了 | `deny` (理由に gate 名と終了コード) | 素通り (`None`) |
| exit 0 だが stdout の読取失敗・壊れた JSON・JSON オブジェクトでない値 | `deny` (理由に gate 名と異常種別) | 素通り (`None`) |
| exit 0 で `permissionDecision` キーが存在するが `"deny"` / `"ask"` 以外 (空文字 `""`・`"allow"`・`"block"`・非文字列を含む) | `deny` (理由に gate 名と未知の decision) | 素通り (`None`) |
| 親が子を起動できない (`unspawned`) | `deny` (0001 どおり親の故障) | `deny` (0001 どおり親の故障) |

### manifest 検証の規則

1. **未知フィールドの拒否**: `Entry` に `#[serde(deny_unknown_fields)]` を付け、`command`・`via`・`timeout`・`words`・`substrings`・`fail_mode` 以外のキー (例: `"word"` typo) を拒否する。トップレベル (`Manifest`) には `managed` / `external` / `inactive` / `excluded` の正当なキーが存在するため、`Manifest` には `deny_unknown_fields` を付けない。
2. **起動契機 (triggers) の検証**: `via == "bash-gates.sh"` の entry について、`words` と `substrings` が両方とも空なら不正な manifest として `deny` する (理由に該当 entry の `command` 名と「きっかけ語が無い」旨を含める)。他の `via` の entry は検証対象にしない。
3. **timeout の範囲検証**: `via == "bash-gates.sh"` の entry について、`timeout` が `0` または `300` を超える場合は不正な manifest として `deny` する (理由に該当 entry の `command` 名と値を含める)。`timeout` キー自体が無い場合は既定値 `10` が適用される。
4. **検証エラーメッセージの区別**: JSON 構文不正・ファイル不読は「読めない」理由で `deny` し、trigger 欠如・timeout 範囲外の検証エラーは「読めない」ではなく具体的な検証エラーの理由で `deny` する。
5. **deadline 計算のオーバーフロー防止**: `run_children` の deadline 計算を `Instant::checked_add(Duration::from_secs(e.timeout))` に変更し、万一 `None` を返した場合はその子を timeout 異常として扱う (`fail_close` なら `deny`、`fail_open` なら素通り)。

### 現行 manifest の棚卸し結果

`nekottyo-orgs/agents` の `hooks-registration.json` (`dispatched` 配列) を棚卸しした結果は次のとおり。

- `via == "bash-gates.sh"` の子は次の 11 本:
  1. `github-post-gates.sh` (`timeout: 25`, `words: ["gh"]`)
  2. `conventional-commit-gate.sh` (`timeout: 10`, `words: ["git"]`, `substrings`)
  3. `secret-scan-gate.sh` (`timeout: 10`, `words: ["git"]`, `substrings`)
  4. `git-add-all-gate.sh` (`timeout: 10`, `words: ["git"]`, `substrings`)
  5. `push-lint-gate.sh` (`timeout: 90`, `words: ["git"]`, `substrings`)
  6. `harness-eval-gate.sh` (`timeout: 90`, `words: ["git"]`, `substrings`)
  7. `dep-manifest-gate.sh` (`timeout: 10`, `substrings`)
  8. `herdr-rotation-gate.sh` (`timeout: 10`, `words: ["herdr"]`, `substrings`)
  9. `dispatch-issue-state-gate.sh` (`timeout: 10`, `words: ["herdr"]`, `substrings`)
  10. `cd-relative-read-gate.sh` (`timeout: 10`, `words: ["cd"]`, `substrings`)
  11. `frontdesk-lane-gate.sh` (`timeout: 10`, `substrings`)
- **結論**: 子 11 本はいずれもコマンド実行の可否を判定する gate (`*-gate.sh` または GitHub 投稿用 gate 群の親 `github-post-gates.sh`) であり、情報通知専用の `*-notice.sh` は 1 本も含まれない。また、全 entry が `command` / `via` / `timeout` / `words` / `substrings` の 5 キーのみで構成され、`timeout` は 10〜90 秒 (1..=300 の範囲内)、`words` または `substrings` のいずれかが非空であるため新規検証にもすべて適合する。したがって 11 本すべてを既定の `fail_close` で据え置き、`hooks-registration.json` 側の変更は行わない。

## 検討した代替案と捨てた理由

| 案 | 内容 | 捨てた理由 |
| --- | --- | --- |
| A. 従来どおり全異常を素通り (allow) | 子の不具合でコマンドを止めない | `secret-scan-gate.sh` 等の不可逆な漏洩を防ぐ gate が故障時に無検査通過し、安全上の欠陥になる |
| B. 一律 fail-close (`fail_mode` 無し) | 設定による切り替えを持たない | 将来情報通知専用の子や一時的に緩めたい子を追加する際に逃げ道がなくなる |
| C. 既定を `fail_open` にし、`fail_close` を個別指定 | 既存挙動を維持し一部だけ opt-in | 新しい gate を足した際に `fail_mode` を書き忘れると silent fail-open になる |
| D. `merge` 側で未知 decision を弾く | 異常変換を `merge` に寄せる | Lean モデル (`lean/BashGates.lean`) との 1 対 1 対応が崩れ、timeout や stdout 不正と分離した設計が汚れる |

## 影響

### 良い面

- 子 gate の timeout・クラッシュ・非 0 終了・壊れた出力・未知の `permissionDecision` で検査が黙って抜ける経路が塞がる。
- `word` typo・きっかけ語空・異常な `timeout` が manifest 読み込み時点で即座に検出され、silent fail-open や panic を防げる。
- 現行の `hooks-registration.json` (11 本) は無修正のまま適合し、正常時の挙動は一切変わらない。

### 悪い面

- 子 gate 自体にバグ (例: `set -e` 下での予期しない exit 1 や壊れた JSON 出力) があると、該当する Bash コマンドが deny されるようになる。情報専用の非ブロッキングな子を追加するときは `"fail_mode": "fail_open"` の明示が必要。
- `Entry` の構造体フィールド追加により `src/main.rs` 内のテスト構築も追随が必要 (Lean モデルと突き合わせる `merge` / `select` の意味は不変)。
