# 0002: 子 gate の異常を fail-close 既定にし、manifest を検証する

- 状態: 採用
- 日付: 2026-12-08

## 背景

[0001](0001-dispatcher.md) で導入した `bash-gates` には、運用上の実 binary 検証で次の 2 つの問題 (対応 issue: `nekottyo-orgs/agents#1208`) が確認された。

1. **子 gate の異常がすべて素通り (allow) になる (BG-3)**:
   [0001 の「fail の向き」](0001-dispatcher.md#fail-の向き) では、子が timeout (SIGKILL で終了コードなし)・signal 終了・0 と 2 以外の非 0 終了・exit 0 で stdout が壊れた JSON・exit 0 で未知の `permissionDecision` (例: `"block"`) や未知形式の JSON を返した場合のいずれも、空 stdout (= allow) になっていた。`secret-scan-gate.sh` など fail-close であるべき gate が異常を起こした瞬間、その回のコマンドが検査なしで通過する。
2. **manifest の検証が無い (BG-5)**:
   entry で `"words"` を `"word"` と typo してもエラーにならず `words` 空として読み込まれ、その gate が永久に起動しない (silent fail-open)。同様に `words` に `""` を書いても `has_word` が常に false を返すため silent fail-open になり、`command` に `/` や `..` を含むと `BASH_GATES_DIR` 外へ脱出できる。また `timeout` の過大値 (`u64::MAX` など) は `start + Duration::from_secs(e.timeout)` で overflow panic を起こし、`timeout: 0` は即 timeout して素通りする。

### 0001 から引き継ぐもの・置き換えるもの

- 引き継ぐもの: きっかけ語による選別 (`has_word` / `triggered` / `select`)、結果の合成 (`joined` / `merge`)、子とのファイル受け渡し、終了コード 0 の原則、stale 時の exec、および Lean モデルによる検証の範囲。
- 置き換えるもの: [0001 の「fail の向き」](0001-dispatcher.md#fail-の向き) 表のうち、**子の異常に関する行** (0 と 2 以外の非 0 終了、exit 0 で壊れた・不正形式・有効要素なしの JSON、timeout、signal 終了、および未知の `permissionDecision`) を本 ADR の契約で置き換える。親自身の異常 (manifest 不読、子 0 本、一時領域作成失敗、子起動失敗、panic) の扱いは 0001 のまま変えない。

## 決定

子 gate の異常時は既定で `fail_close` (deny) に倒し、entry ごとに `fail_mode` (および理由 `fail_mode_reason`) で明示的に `fail_open` へ切り替えられるようにする。同時に、manifest 読み込み時にスキーマと値域を検証し、子の stdout JSON も許可されたスキーマと有効要素の有無を厳格に検証する。

### `fail_mode` と `fail_mode_reason`

- `Entry` に `fail_mode` フィールドを追加する。取りうる値は `"fail_close"` と `"fail_open"`。
- manifest に `fail_mode` が無い場合の既定値は `"fail_close"`。
- `"fail_close"` / `"fail_open"` 以外の値 (空文字・未知の文字列・非文字列) は、manifest を読めない／検証に失敗した扱い (= deny) にする (`serde_json` の `err.is_data()` に該当するものは検証エラー、非文字列等の構文・型トークンエラーは読めない扱いとなるがいずれも deny)。
- `Entry` に省略可能な `fail_mode_reason` (文字列) フィールドを追加する。`via == "bash-gates.sh"` かつ `fail_mode == "fail_open"` の場合は、空白以外の文字を含む非空の `fail_mode_reason` を必須とし、未指定・空・空白のみの場合は manifest 検証エラー (`deny`) とする。
- 異常から deny への変換は `run_children` / `parse_child_stdout` の `Outcome` 生成側で行う。Lean モデル (`lean/BashGates.lean`) との突き合わせ対象である `has_word`・`triggered`・`select`・`joined`・`merge` の意味は変えない。

### 異常種別ごとの扱い

`gate 名` は `Entry.command` から末尾の `.sh` を除いた名前とする。

| 子の結果・状況 | `fail_close` (既定) | `fail_open` |
| --- | --- | --- |
| exit 0 + 空 stdout (空白のみ含む) | allow (`None`) | allow (`None`) |
| exit 0 + 許可スキーマに適合し `permissionDecision` 無しで非空の `additionalContext` または `systemMessage` あり | ctx / sys を合成 | ctx / sys を合成 |
| exit 0 + 許可スキーマに適合し `permissionDecision` が `"deny"` または `"ask"` | 子の判定どおり (`deny` / `ask`) | 子の判定どおり (`deny` / `ask`) |
| exit 2 | `deny` (理由は子の stderr。従来どおり不変) | `deny` (理由は子の stderr。従来どおり不変) |
| timeout で SIGKILL (`Instant::checked_add` が `None` を返した場合を含む) | `deny` (理由に gate 名と timeout) | 素通り (`None`) |
| signal 終了または終了コード取得不可 | `deny` (理由に gate 名と signal / 終了コード取得不可) | 素通り (`None`) |
| 0 と 2 以外の非 0 終了 | `deny` (理由に gate 名と終了コード) | 素通り (`None`) |
| exit 0 だが stdout の読取失敗・壊れた JSON・非オブジェクト JSON・許可外キー (トップレベル `decision` / `continue` や typo 等)・型不一致・重複キー・有効要素ゼロの非空 JSON (`{}` 等) | `deny` (理由に gate 名と異常種別。生の stdout は漏らさない) | 素通り (`None`) |
| exit 0 で `permissionDecision` キーが存在するが `"deny"` / `"ask"` 以外 (空文字 `""`・`"allow"`・`"block"`・非文字列を含む) | `deny` (理由に gate 名と制限付き表示。16 文字以下の `[A-Za-z0-9_-]` のみ値を表示し、長文字列・記号/空白混在・非文字列は種別/型名のみ表示) | 素通り (`None`) |
| 親が子を起動できない (`unspawned`) | `deny` (0001 どおり親の故障) | `deny` (0001 どおり親の故障) |

- **並列実行時の timeout 状態の保護**: `run_children` で `deadline <= now` により `ChildStatus::TimedOut` と確定した子について、後から他の子が残っている間に待ち受けスレッドが返す `ChildStatus::Signaled(9)` (や他の終了状態) で `statuses[i]` を上書きしない (`ChildStatus::Pending` のときのみ更新)。これにより、並列実行中でも timeout した子の理由文が `signal 9` に化けず `timeout` のまま保たれる。
- **子の stdout スキーマ検証**: 非空 stdout は `hookSpecificOutput` (`hookEventName`, `permissionDecision`, `permissionDecisionReason`, `additionalContext`) と `systemMessage` のみを許可 (`#[serde(deny_unknown_fields)]`、重複キー禁止) し、各値が存在する場合は文字列型 (ただし `permissionDecision` は未知値検査へ渡す) であることを要求し、有効な `permissionDecision` / 非空 `additionalContext` / 非空 `systemMessage` が 1 つも無い場合は `fail_outcome` へ倒す。

### manifest 検証の規則

1. **未知フィールドの拒否**: `Entry` に `#[serde(deny_unknown_fields)]` を付け、`command`・`via`・`timeout`・`words`・`substrings`・`fail_mode`・`fail_mode_reason` 以外のキー (例: `"word"` typo) を拒否する。トップレベル (`Manifest`) には `managed` / `external` / `inactive` / `excluded` の正当なキーが存在するため、`Manifest` には `deny_unknown_fields` を付けない。
2. **`command` ファイル名の検証**: `via == "bash-gates.sh"` の entry について、`command` が単一の通常ファイル名 (`Component::Normal(_)` 1 要素のみ、空文字・`/`・`..`・`.`・NUL 不可) であることを検証する。違反時は `deny` する。
3. **起動契機 (triggers) の検証**: `via == "bash-gates.sh"` の entry について、`words` と `substrings` が両方とも空なら不正な manifest として `deny` する。さらに **`words` または `substrings` に空文字列 `""` が 1 つでも含まれる場合も `deny` する** (`has_word` は空文字列に対して常に false となり silent fail-open を招き、`str::contains("")` は全コマンド無条件起動となるため)。他の `via` の entry は `validate_entries` の対象にしない。
4. **`fail_mode_reason` の必須検証**: `via == "bash-gates.sh"` かつ `fail_mode == "fail_open"` の entry について、空白以外の文字を含む非空の `fail_mode_reason` が無ければ不正な manifest として `deny` する。
5. **timeout の範囲検証**: `via == "bash-gates.sh"` の entry について、`timeout` が `0` または `300` を超える場合は不正な manifest として `deny` する (理由に該当 entry の `command` 名と値を含める)。`timeout` キー自体が無い場合は既定値 `10` が適用される。
6. **検証エラーメッセージの区別**: JSON 構文不正・ファイル不読は「読めない」理由で `deny` し、データ/スキーマ検証エラー (`err.is_data()` や `validate_entries` 違反) は「読めない」ではなく具体的な検証エラーの理由で `deny` する。
7. **deadline 計算のオーバーフロー防止**: `run_children` の deadline 計算を `Instant::checked_add(Duration::from_secs(e.timeout))` に変更し、万一 `None` を返した場合はその子を timeout 異常として扱う (`fail_close` なら `deny`、`fail_open` なら素通り)。

### 現行 manifest の棚卸し結果

`nekottyo-orgs/agents` `origin/main` (確認 commit SHA: `fb3bc2937181fc39e9f6d49133409c14eb7a408e`) の `hooks-registration.json` (`dispatched` 配列) を棚卸しした結果は次のとおり。

- `via == "bash-gates.sh"` の子は次の **12 本**:
  1. `github-post-gates.sh` (`timeout: 25`, `words: ["gh"]`, `substrings: ["pr-followthrough"]`)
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
  12. `aws-prod-profile-gate.sh` (`timeout: 10`, `substrings`)
- **子内部の想定済み fail-open と親層 `fail_close` の分離**:
  - 12 本すべてが `permissionDecision: "deny"` または `exit 2` を返しうる判定系 gate であり、情報通知専用の `*-notice.sh` は 1 本も含まれない。
  - 特に不可逆な被害や多段ゲート欠落を防ぐ `secret-scan-gate.sh`、`aws-prod-profile-gate.sh`、`dep-manifest-gate.sh`、`github-post-gates.sh` は `fail_close` が必須である。
  - 残る 8 本 (`conventional-commit-gate.sh`、`git-add-all-gate.sh`、`push-lint-gate.sh`、`harness-eval-gate.sh`、`herdr-rotation-gate.sh`、`dispatch-issue-state-gate.sh`、`cd-relative-read-gate.sh`、`frontdesk-lane-gate.sh`) は各スクリプト内部の安全設計として想定済みフォールバック (`jq` / `docker` / `herdr` 不在、API 不通、解析不能など) を **exit 0 + 空 stdout** で抜ける fail-open 設計を採用している (`dep-manifest-gate.sh` も `jq` / `python3` 不在等では exit 0 で抜ける)。`bash-gates` の `fail_close` 下でも正常な「exit 0 + 空 stdout」は従来どおり許可として素通りし、親層 `fail_close` が止めるのは「未捕捉クラッシュ (0/2 以外の非 0)・signal 終了・timeout・壊れた/不正形式の JSON」に限られる。
  - なお **`github-post-gates.sh` 配下にある 12 本の孫 hook の異常処理は別スコープ** である (`github-post-gates.sh` は自配下の子の非 0 / timeout を素通りさせる設計を維持しており、本 ADR の保護対象は `bash-gates` 層までとする)。
- **結論**: 12 本すべてが `command` (単一ファイル名) / `via` / `timeout` (10〜90 秒、1..=300 の範囲内) / `words`・`substrings` (すべて非空文字列要素で少なくとも 1 つ存在) のみに適合し、`"allow"` を返す子も存在しない。したがって 12 本すべてを既定の `fail_close` で据え置き、`hooks-registration.json` 側の変更は行わない。

## 検討した代替案と捨てた理由

| 案 | 内容 | 捨てた理由 |
| --- | --- | --- |
| A. 従来どおり全異常を素通り (allow) | 子の不具合でコマンドを止めない | `secret-scan-gate.sh` や `aws-prod-profile-gate.sh` 等の不可逆な被害を防ぐ gate が故障時に無検査通過し、安全上の欠陥になる |
| B. 一律 fail-close (`fail_mode` 無し) | 設定による切り替えを持たない | 将来情報通知専用の子や一時的に緩めたい子を追加する際に逃げ道がなくなる |
| C. 既定を `fail_open` にし、`fail_close` を個別指定 | 既存挙動を維持し一部だけ opt-in | 新しい gate を足した際に `fail_mode` を書き忘れると silent fail-open になる |
| D. `merge` 側で未知 decision を弾く | 異常変換を `merge` に寄せる | Lean モデル (`lean/BashGates.lean`) との 1 対 1 対応が崩れ、timeout や stdout 不正と分離した設計が汚れる |

## 影響

### 良い面

- 子 gate の timeout・クラッシュ・非 0 終了・壊れた出力・未知スキーマ/型不正/空効果 JSON・未知 `permissionDecision` で検査が黙って抜ける経路が塞がる。
- `word` typo・空文字きっかけ語・不正 `command` パス・異常 `timeout`・理由なき `fail_open` が manifest 読み込み時点で即座に検出される。
- 未知 `permissionDecision` での生値反射を短い安全な ASCII トークンに限定するため、機微情報の流出を防げる。
- 現行の `hooks-registration.json` (`fb3bc293` の 12 本) は無修正のまま適合し、正常時の挙動および子内部の想定済みフォールバック (exit 0 + 空 stdout) は変わらない。

### 悪い面

- 子 gate 自体にバグ (例: `set -e` 下での予期しない exit 1 や許可外フィールドを含む JSON 出力) があると、該当する Bash コマンドが deny されるようになる。情報専用の非ブロッキングな子を追加するときは `"fail_mode": "fail_open"` と非空の `"fail_mode_reason"` の明示が必要。
- `Entry` の構造体フィールド追加により `src/main.rs` 内のテスト構築も追随が必要 (Lean モデルと突き合わせる `merge` / `select` の意味は不変)。
