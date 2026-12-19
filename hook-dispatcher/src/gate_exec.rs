//! 既存 shell gate を子プロセスとして実行する汎用モジュール (S5 #1638 / S6 #1639)。
//!
//! 設計 (why):
//! - PreToolUse / PostToolUse / SubagentStop の gate 群は jq / python helper / git / transcript /
//!   状態ファイルに依存する判定が多く、S4 型の全量 Rust 移植は等価性リスクが高い。
//!   bash-gates (Rust バイナリ + prefilter + shell 子 exec) と同じ実績ある形で、
//!   判定ロジックは無変更のまま登録だけを dispatcher へ集約する。
//! - matcher 照合と Bash 向け prefilter (単語トークン / 部分文字列) を Rust 側で行い、
//!   起動する子を絞る。prefilter は「gate が止め得る入力を決して skip しない」
//!   スーパーセット条件に限る (子の本体が精密判定を再確認する)。
//! - 子の出力契約は現行 harness と同じ: exit 0 + stdout JSON (permissionDecision 等)、
//!   exit 2 + stderr (遮断)。それ以外の exit / timeout / 起動失敗はモジュール異常として
//!   各 gate の設計上の方向 (failure_policy) に倒す。

use crate::common::run_cmd_timeout;
use crate::json::{parse_json, JsonValue};
use crate::matcher::HookEvent;
use crate::module::{
    FailurePolicy, HookInput, HookModule, HostTargets, ModuleError, ModuleKind, ModuleOutput,
    ModuleSpec, PermissionDecision,
};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

/// Bash コマンド向けの起動 prefilter。words はトークン完全一致、substrings は部分一致。
/// どちらか 1 つでも当たれば子を起動する (当たらなければ子は必ず素通りする入力)。
#[derive(Debug, Clone, Copy)]
pub struct Prefilter {
    pub words: &'static [&'static str],
    pub substrings: &'static [&'static str],
}

impl Prefilter {
    pub fn matches(&self, command: &str) -> bool {
        // gate 本体には引用符 / バックスラッシュを除去してから照合するものがある
        // (例: aws-prod-profile-gate は trigger 生成時に除去する)。prefilter が本体より
        // 狭くならないよう、生文字列と除去後の文字列の両方で照合する (OR は
        // スーパーセット方向なので過剰起動はあっても取りこぼしは生じない)。
        let stripped: String = command
            .chars()
            .filter(|c| !matches!(c, '"' | '\'' | '\\'))
            .collect();
        self.matches_raw(command) || (stripped != command && self.matches_raw(&stripped))
    }

    fn matches_raw(&self, command: &str) -> bool {
        if self.substrings.iter().any(|s| command.contains(s)) {
            return true;
        }
        if self.words.is_empty() {
            return false;
        }
        // `/` も区切りに含める: /opt/homebrew/bin/gh のような絶対パスでも
        // basename の単語 (gh) に一致させるため (本体の [^[:alnum:]_.-]gh と同じ前提)。
        command
            .split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '+' | '-' | '.')))
            .any(|tok| self.words.contains(&tok))
    }
}

/// shell gate 1 本に対応する exec モジュール。
#[derive(Debug, Clone)]
pub struct GateExec {
    pub name: &'static str,
    pub event: HookEvent,
    pub matcher: &'static str,
    pub targets: HostTargets,
    pub script: &'static str,
    pub prefilter: Option<Prefilter>,
    pub timeout: Duration,
    pub failure_policy: FailurePolicy,
    #[cfg(test)]
    pub hooks_dir_override: Option<PathBuf>,
}

/// 実行バイナリの配置から hooks ディレクトリを解決する (gate_exec / notice_exec 共用)。
/// hooks ディレクトリの env 上書きは受け付けない: 環境変数 1 つで全 gate / notice の
/// 実体を任意スクリプトへ差し替えられる経路になるため (security cross-check)。
/// canonicalize で symlink を畳む (common::repo_root と同じ方針)。
pub fn resolve_hooks_dir(script: &str) -> Result<PathBuf, ModuleError> {
    let exe = std::env::current_exe().map_err(|e| {
        ModuleError::ExecutionFailed(format!("実行ファイルのパスを解決できません: {e}"))
    })?;
    let exe = std::fs::canonicalize(&exe).unwrap_or(exe);
    // 配置: <hooks>/hook-dispatcher/target/release/hook-dispatcher
    let hooks = exe
        .ancestors()
        .nth(4)
        .ok_or_else(|| {
            ModuleError::ExecutionFailed("hooks ディレクトリを解決できません".to_string())
        })?
        .to_path_buf();
    if hooks.join(script).is_file() {
        return Ok(hooks);
    }
    Err(ModuleError::ExecutionFailed(format!(
        "hooks ディレクトリの解決結果が不正です: {}",
        hooks.display()
    )))
}

impl GateExec {
    fn hooks_dir(&self) -> Result<PathBuf, ModuleError> {
        #[cfg(test)]
        if let Some(ref dir) = self.hooks_dir_override {
            return Ok(dir.clone());
        }
        resolve_hooks_dir(self.script)
    }

    fn command_of(&self, input: &HookInput) -> Option<String> {
        input
            .tool_input()
            .and_then(|ti| ti.get_str("command"))
            .map(str::to_string)
    }
}

impl HookModule for GateExec {
    fn spec(&self) -> ModuleSpec {
        ModuleSpec {
            name: self.name,
            event: self.event,
            matcher: self.matcher,
            kind: ModuleKind::Gate,
            failure_policy: self.failure_policy,
            timeout: self.timeout,
        }
    }

    fn targets(&self) -> HostTargets {
        self.targets
    }

    fn run(&self, input: &HookInput) -> Result<ModuleOutput, ModuleError> {
        // Bash 向け prefilter: 当たらない入力では子を起動しない。
        if let Some(pf) = &self.prefilter {
            if input.tool_name.as_deref() == Some("Bash") {
                match self.command_of(input) {
                    Some(cmd) if pf.matches(&cmd) => {}
                    Some(_) => return Ok(ModuleOutput::Silent),
                    // command を取り出せない入力は「gate が止めない」と証明できない。
                    // 入力不正を exit 2 で止める gate (aws-prod-profile 等) もあるため、
                    // prefilter で落とさず子を実行する。
                    None => {}
                }
            }
        }

        let hooks_dir = self.hooks_dir()?;
        let script_path = hooks_dir.join(self.script);
        if !script_path.is_file() {
            return Err(ModuleError::ExecutionFailed(format!(
                "gate スクリプトが見つかりません: {}",
                script_path.display()
            )));
        }
        let script_arg = script_path.to_string_lossy().into_owned();
        let budget = input.timeout_override.unwrap_or(self.timeout);
        // 子の timeout はモジュール timeout より余裕を残して短くする: モジュール側の期限が
        // 先に切れると dispatcher が終了し、子の kill が走らず孤立するため。
        // --timeout-ms で 2 秒未満が指定された場合も比率で短縮して反映する。
        let child_timeout = if budget >= Duration::from_secs(2) {
            budget - Duration::from_secs(1)
        } else {
            let ms = (budget.as_millis() as u64 * 9 / 10).max(1);
            Duration::from_millis(ms).min(budget)
        };
        let out = run_cmd_timeout(
            "bash",
            &["--", script_arg.as_str()],
            Some(&input.raw_bytes),
            child_timeout,
        )
        .map_err(|e| {
            ModuleError::ExecutionFailed(format!("gate の起動に失敗しました ({}): {e}", self.script))
        })?;
        if out.timed_out {
            return Err(ModuleError::ExecutionFailed(format!(
                "gate が timeout しました ({})",
                self.script
            )));
        }
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        match out.status_code {
            Some(0) => map_success_output(self.event, self.name, &stdout),
            Some(2) => {
                let trimmed = stderr.trim();
                let msg = if trimmed.is_empty() {
                    format!("[{}] gate が理由なく exit 2 で停止しました", self.name)
                } else if self.event == HookEvent::PreToolUse {
                    trimmed.to_string()
                } else {
                    stderr.trim_end().to_string()
                };
                Ok(block_output(self.event, msg, None, None))
            }
            other => Err(ModuleError::ExecutionFailed(format!(
                "gate が想定外の exit code で終了しました ({})",
                other
                    .map(|c| c.to_string())
                    .unwrap_or_else(|| "signal".to_string())
            ))),
        }
    }
}

/// 遮断意図または契約外判定を、FailOpen に潰されない明示遮断出力へ揃える。
fn block_output(
    event: HookEvent,
    reason: String,
    additional_context: Option<String>,
    system_message: Option<String>,
) -> ModuleOutput {
    match event {
        HookEvent::PreToolUse => ModuleOutput::PreToolUse {
            decision: Some(PermissionDecision::Deny),
            reason: Some(reason),
            additional_context,
            system_message,
        },
        HookEvent::Stop | HookEvent::SubagentStop => ModuleOutput::StopDecision {
            block_reason: Some(reason),
            system_message,
        },
        _ => ModuleOutput::ExitBlock { stderr: reason },
    }
}

/// exit 0 の stdout を ModuleOutput へ正規化する。空なら Silent、
/// JSON なら hookSpecificOutput / systemMessage を取り出す。
/// 遮断意図 (continue: false / deny / ask / block) や契約外判定、空理由 (空白のみ含む) は
/// Err にせずフォールバック理由付きの遮断出力を直接返し、FailOpen gate で素通りさせない。
fn map_success_output(
    event: HookEvent,
    name: &str,
    stdout: &str,
) -> Result<ModuleOutput, ModuleError> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Ok(ModuleOutput::Silent);
    }
    let value = parse_json(trimmed.as_bytes()).map_err(|e| {
        ModuleError::InvalidOutput(format!("gate の stdout が JSON ではありません: {e}"))
    })?;
    if !matches!(value, JsonValue::Object(_)) {
        return Err(ModuleError::InvalidOutput(
            "gate の stdout が JSON オブジェクトではありません".to_string(),
        ));
    }
    let hook_out = value.get("hookSpecificOutput");
    let system_message = value
        .get_str("systemMessage")
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let additional_context = hook_out
        .and_then(|h| h.get_str("additionalContext"))
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    if value.get("continue").and_then(|v| v.as_bool()) == Some(false) {
        let reason = value
            .get_str("stopReason")
            .filter(|s| !s.trim().is_empty())
            .or_else(|| value.get_str("reason").filter(|s| !s.trim().is_empty()))
            .map(str::to_string)
            .unwrap_or_else(|| format!("[{name}] gate が continue: false を返したため遮断する"));
        return Ok(block_output(event, reason, additional_context, system_message));
    }
    let top_decision = value
        .get("decision")
        .filter(|v| !matches!(v, JsonValue::Null));
    match event {
        HookEvent::PreToolUse => {
            if let Some(d) = top_decision {
                let label = d.as_str().unwrap_or("<non-string>");
                return Ok(block_output(
                    event,
                    format!("[{name}] PreToolUse で契約外のトップレベル decision ({label}) を返したため遮断する"),
                    additional_context,
                    system_message,
                ));
            }
            let pd_val = hook_out
                .and_then(|h| h.get("permissionDecision"))
                .filter(|v| !matches!(v, JsonValue::Null));
            let decision = match pd_val {
                Some(v) if v.as_str() == Some("deny") => Some(PermissionDecision::Deny),
                Some(v) if v.as_str() == Some("ask") => Some(PermissionDecision::Ask),
                Some(v) if v.as_str() == Some("allow") => None,
                Some(other) => {
                    let label = other.as_str().unwrap_or("<non-string>");
                    return Ok(block_output(
                        event,
                        format!("[{name}] 未知の permissionDecision ({label}) を返したため遮断する"),
                        additional_context,
                        system_message,
                    ));
                }
                None => None,
            };
            let raw_reason = hook_out
                .and_then(|h| h.get_str("permissionDecisionReason"))
                .filter(|s| !s.trim().is_empty())
                .map(str::to_string);
            let reason = match decision {
                Some(d) => Some(raw_reason.unwrap_or_else(|| {
                    format!("[{name}] gate が理由なく {} 判定しました", d.as_str())
                })),
                None => raw_reason,
            };
            if decision.is_none() && additional_context.is_none() && system_message.is_none() {
                return Ok(ModuleOutput::Silent);
            }
            Ok(ModuleOutput::PreToolUse {
                decision,
                reason,
                additional_context,
                system_message,
            })
        }
        _ => {
            if let Some(d) = top_decision {
                if d.as_str() == Some("block") {
                    let reason = value
                        .get_str("reason")
                        .filter(|r| !r.trim().is_empty())
                        .map(str::to_string)
                        .unwrap_or_else(|| format!("[{name}] gate が理由なく block しました"));
                    return Ok(block_output(event, reason, additional_context, system_message));
                }
                let label = d.as_str().unwrap_or("<non-string>");
                return Ok(block_output(
                    event,
                    format!("[{name}] 未知のトップレベル decision ({label}) を返したため遮断する"),
                    additional_context,
                    system_message,
                ));
            }
            if let Some(pd) = hook_out
                .and_then(|h| h.get("permissionDecision"))
                .filter(|v| !matches!(v, JsonValue::Null))
            {
                let label = pd.as_str().unwrap_or("<non-string>");
                return Ok(block_output(
                    event,
                    format!("[{name}] {event} で契約外の permissionDecision ({label}) を返したため遮断する"),
                    additional_context,
                    system_message,
                ));
            }
            if additional_context.is_none() && system_message.is_none() {
                return Ok(ModuleOutput::Silent);
            }
            Ok(ModuleOutput::Context {
                additional_context,
                system_message,
            })
        }
    }
}

const LOCKFILE_SUBSTRINGS: &[&str] = &[
    "pnpm-lock.yaml",
    "package-lock.json",
    "npm-shrinkwrap.json",
    "yarn.lock",
    "bun.lock",
    "go.sum",
    "gradle.lockfile",
];

fn gate(
    name: &'static str,
    event: HookEvent,
    matcher: &'static str,
    targets: HostTargets,
    script: &'static str,
    prefilter: Option<Prefilter>,
    timeout: Duration,
    failure_policy: FailurePolicy,
) -> GateExec {
    GateExec {
        name,
        event,
        matcher,
        targets,
        script,
        prefilter,
        timeout,
        failure_policy,
        #[cfg(test)]
        hooks_dir_override: None,
    }
}

fn pf(words: &'static [&'static str], substrings: &'static [&'static str]) -> Option<Prefilter> {
    Some(Prefilter { words, substrings })
}

/// 移行 gate のモジュール一覧 (GateExec の素の形)。modules() が Arc 化する。
///
/// - timeout は移行前の直接登録 (hooks-registration.json) の値を引き継ぐ
///   (大半は 10 秒、pr-review-request-gate のみ 20 秒)。一律 7 秒への短縮は
///   fetch 上限 10 秒を持つ pr-review-request の誤 deny を招くため行わない。
/// - failure_policy は各 gate 本体の設計に合わせる: 本体が fail-open を明記する
///   gate は FailOpen、遮断が設計の要の gate (slack-secret-scan /
///   aws-prod-profile / pr-review-request) は FailClosed。本体内部の
///   fail-open 経路 (jq 不在で素通り等) はスクリプト側が exit 0 で返すため、
///   モジュール側の policy は異常終了・timeout・起動失敗のときにだけ効く。
fn gate_execs() -> Vec<GateExec> {
    use FailurePolicy::{FailClosed, FailOpen};
    use HookEvent::{PostToolUse, PreToolUse, SubagentStop};
    use HostTargets::{ClaudeOnly, CodexOnly};
    const T10: Duration = Duration::from_secs(10);
    const T20: Duration = Duration::from_secs(20);
    vec![
        // --- PreToolUse / claude ---
        gate("slack-secret-scan-gate", PreToolUse, "mcp__claude_ai_Slack__.*", ClaudeOnly, "slack-secret-scan-gate.sh", None, T10, FailClosed),
        gate("vuln-adr-gate", PreToolUse, "Edit|Write", ClaudeOnly, "vuln-adr-gate.sh", None, T10, FailOpen),
        gate("session-dirty-commit-gate", PreToolUse, "Edit|Write|MultiEdit|apply_patch", ClaudeOnly, "session-dirty-commit-gate.sh", None, T10, FailOpen),
        gate("worktree-gate", PreToolUse, "Edit|Write", ClaudeOnly, "worktree-gate.sh", None, T10, FailOpen),
        gate("dep-manifest-gate", PreToolUse, "Edit|Write|MultiEdit", ClaudeOnly, "dep-manifest-gate.sh", None, T10, FailOpen),
        gate("frontdesk-write-gate", PreToolUse, "Edit|Write|MultiEdit|NotebookEdit|mcp__.*", ClaudeOnly, "frontdesk-write-gate.sh", None, T10, FailOpen),
        gate("ask-user-auto-mode-gate", PreToolUse, "AskUserQuestion", ClaudeOnly, "ask-user-auto-mode-gate.sh", None, T10, FailOpen),
        gate("monitor-watch-gate", PreToolUse, "Monitor", ClaudeOnly, "monitor-watch-gate.sh", None, T10, FailOpen),
        // --- PreToolUse / codex apply_patch ---
        gate("worktree-gate", PreToolUse, "apply_patch", CodexOnly, "worktree-gate.sh", None, T10, FailOpen),
        gate("dep-manifest-gate", PreToolUse, "apply_patch", CodexOnly, "dep-manifest-gate.sh", None, T10, FailOpen),
        // --- PreToolUse / codex Bash (prefilter は bash-gates の dispatched 定義を再利用) ---
        // conventional-commit は codex のみ: cloud 環境は従来どおり conventional-commit-gate.sh を
        // 直接配線する (dispatcher の pin / 事前取得が cloud では揃わず、配線すると全 Bash が
        // fail-closed で止まるか gate が無力化するため。cross-check 指摘で直接配線へ戻した)。
        gate("conventional-commit-gate", PreToolUse, "Bash", CodexOnly, "conventional-commit-gate.sh", pf(&["git"], &["CONVENTIONAL_COMMIT_SKIP"]), T10, FailOpen),
        gate("pr-body-history-gate", PreToolUse, "Bash", CodexOnly, "pr-body-history-gate.sh", pf(&["gh"], &[]), T10, FailOpen),
        gate("git-add-all-gate", PreToolUse, "Bash", CodexOnly, "git-add-all-gate.sh", pf(&["git"], &["GIT_ADD_ALL_OK"]), T10, FailOpen),
        gate("github-ref-format-gate", PreToolUse, "Bash", CodexOnly, "github-ref-format-gate.sh", pf(&["gh"], &["pr-followthrough"]), T10, FailOpen),
        gate("github-body-tone-gate", PreToolUse, "Bash", CodexOnly, "github-body-tone-gate.sh", pf(&["gh"], &["pr-followthrough"]), T10, FailOpen),
        gate("pr-review-request-gate", PreToolUse, "Bash", CodexOnly, "pr-review-request-gate.sh", pf(&["gh"], &[]), T20, FailClosed),
        gate("herdr-rotation-gate", PreToolUse, "Bash", CodexOnly, "herdr-rotation-gate.sh", pf(&["herdr"], &["compact-self", "HERDR_ROTATE_OK", "run-inbox.sh"]), T10, FailOpen),
        gate("dep-manifest-gate", PreToolUse, "Bash", CodexOnly, "dep-manifest-gate.sh", pf(&[], LOCKFILE_SUBSTRINGS), T10, FailOpen),
        gate("aws-prod-profile-gate", PreToolUse, "Bash", CodexOnly, "aws-prod-profile-gate.sh", pf(&[], &["--profile", "--p", "AWS_PROFILE", "AWS_DEFAULT_PROFILE", "AWS_CONFIG_FILE", ".aws/"]), T10, FailClosed),
        // --- PostToolUse / claude ---
        gate("session-dirty-commit-gate", PostToolUse, "Edit|Write|MultiEdit|apply_patch", ClaudeOnly, "session-dirty-commit-gate.sh", None, T10, FailOpen),
        gate("herdr-rotation-gate", PostToolUse, "Bash", ClaudeOnly, "herdr-rotation-gate.sh", pf(&["herdr"], &["compact-self", "HERDR_ROTATE_OK", "run-inbox.sh"]), T10, FailOpen),
        gate("obsidian-html-tag-gate", PostToolUse, "Edit|Write|MultiEdit", ClaudeOnly, "obsidian-html-tag-gate.sh", None, T10, FailOpen),
        gate("code-comment-tone-gate", PostToolUse, "Edit|Write|MultiEdit", ClaudeOnly, "code-comment-tone-gate.sh", None, T10, FailOpen),
        // --- SubagentStop / claude (S6 #1639: 直接登録の残りを吸収。本体は fail-open 明記) ---
        gate("write-doc-humanize-gate", SubagentStop, "*", ClaudeOnly, "write-doc-humanize-gate.sh", None, T10, FailOpen),
    ]
}

/// S5 (#1638) / S6 (#1639) で移行する gate 群のモジュール一覧。登録 (hooks-registration.json) の
/// managed から外した entry と 1 対 1 に対応する (PROTECTED の adr-gate /
/// secret-scan-gate と長時間 gate の push-lint は対象外)。
pub fn modules() -> Vec<Arc<dyn HookModule>> {
    gate_execs().into_iter().map(|g| Arc::new(g) as Arc<dyn HookModule>).collect()
}

fn targets_manifest_str(targets: HostTargets) -> &'static str {
    match targets {
        HostTargets::ClaudeOnly => "claude",
        HostTargets::CodexOnly => "codex",
        HostTargets::Both => "both",
    }
}

fn failure_policy_manifest_str(policy: FailurePolicy) -> &'static str {
    match policy {
        FailurePolicy::FailClosed => "fail_closed",
        FailurePolicy::FailOpen => "fail_open",
    }
}

fn gate_manifest_value(execs: &[GateExec]) -> JsonValue {
    let gates = execs
        .iter()
        .map(|g| {
            let (words, substrings) = match g.prefilter {
                Some(pf) => (pf.words, pf.substrings),
                None => (&[][..], &[][..]),
            };
            JsonValue::Object(vec![
                ("name".to_string(), JsonValue::String(g.name.to_string())),
                (
                    "event".to_string(),
                    JsonValue::String(g.event.as_str().to_string()),
                ),
                (
                    "matcher".to_string(),
                    JsonValue::String(g.matcher.to_string()),
                ),
                (
                    "targets".to_string(),
                    JsonValue::String(targets_manifest_str(g.targets).to_string()),
                ),
                (
                    "script".to_string(),
                    JsonValue::String(g.script.to_string()),
                ),
                (
                    "words".to_string(),
                    JsonValue::Array(
                        words
                            .iter()
                            .map(|w| JsonValue::String((*w).to_string()))
                            .collect(),
                    ),
                ),
                (
                    "substrings".to_string(),
                    JsonValue::Array(
                        substrings
                            .iter()
                            .map(|s| JsonValue::String((*s).to_string()))
                            .collect(),
                    ),
                ),
                (
                    "timeout_secs".to_string(),
                    JsonValue::Number(g.timeout.as_secs().to_string()),
                ),
                (
                    "failure_policy".to_string(),
                    JsonValue::String(failure_policy_manifest_str(g.failure_policy).to_string()),
                ),
            ])
        })
        .collect();
    JsonValue::Object(vec![
        ("schema".to_string(), JsonValue::Number("1".to_string())),
        ("gates".to_string(), JsonValue::Array(gates)),
    ])
}

/// `gate_execs()` から canonical な gate manifest JSON (2 スペースインデント + 末尾改行) を生成する。
///
/// 同梱ファイル `hook-dispatcher/gate-manifest.json` は以下で再生成する:
/// `cargo run --locked -p hook-dispatcher -- --print-gate-manifest > hook-dispatcher/gate-manifest.json`
///
/// 生成結果は `hooks-registration.json` の `dispatched` 定義との parity 検査の基準として
/// release 成果物に同梱される。
pub fn gate_manifest_json() -> String {
    let mut out = gate_manifest_value(&gate_execs()).to_pretty_string();
    out.push('\n');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefilter_words_match_tokens_not_substrings() {
        let p = Prefilter { words: &["git"], substrings: &[] };
        assert!(p.matches("git commit -m x"));
        assert!(p.matches("cd /tmp && git add ."));
        assert!(p.matches("$(git rev-parse HEAD)"));
        assert!(!p.matches("digitalocean status"));
        assert!(!p.matches("legit work"));
    }

    #[test]
    fn prefilter_substrings_match_anywhere() {
        let p = Prefilter { words: &[], substrings: &["pnpm-lock.yaml"] };
        assert!(p.matches("cp /tmp/pnpm-lock.yaml ."));
        assert!(!p.matches("ls -la"));
    }

    #[test]
    fn success_output_deny_json_is_normalized() {
        let out = map_success_output(
            HookEvent::PreToolUse,
            "test-gate",
            "{\"hookSpecificOutput\":{\"hookEventName\":\"PreToolUse\",\"permissionDecision\":\"deny\",\"permissionDecisionReason\":\"理由\"}}\n",
        )
        .unwrap();
        match out {
            ModuleOutput::PreToolUse { decision, reason, .. } => {
                assert_eq!(decision, Some(PermissionDecision::Deny));
                assert_eq!(reason.as_deref(), Some("理由"));
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn success_output_empty_is_silent() {
        assert_eq!(
            map_success_output(HookEvent::PreToolUse, "test-gate", "  \n").unwrap(),
            ModuleOutput::Silent
        );
    }

    #[test]
    fn success_output_context_for_post_tool_use() {
        let out = map_success_output(
            HookEvent::PostToolUse,
            "test-gate",
            "{\"hookSpecificOutput\":{\"hookEventName\":\"PostToolUse\",\"additionalContext\":\"ctx\"}}",
        )
        .unwrap();
        match out {
            ModuleOutput::Context { additional_context, .. } => {
                assert_eq!(additional_context.as_deref(), Some("ctx"));
            }
            other => panic!("unexpected: {other:?}"),
        }
    }
    #[test]
    fn prefilter_words_match_absolute_path_basename() {
        let p = Prefilter { words: &["gh"], substrings: &[] };
        assert!(p.matches("/opt/homebrew/bin/gh pr merge 42 -R owner/repo --squash"));
        assert!(p.matches("gh pr list"));
        assert!(!p.matches("ghq list"));
    }

    #[test]
    fn prefilter_matches_quote_stripped_form() {
        // aws-prod-profile 本体は引用符 / バックスラッシュを除去して照合する。
        // prefilter も除去後の形で当たること (回避経路を塞ぐ)。
        let p = Prefilter {
            words: &[],
            substrings: &["--profile", "--p", "AWS_PROFILE", ".aws/"],
        };
        assert!(p.matches("aws s3 ls --\"p\"rofile prod"));
        assert!(p.matches("env \"AWS_\"PROFILE=prod aws s3 ls"));
        assert!(p.matches("cat ~/'.aws'/config"));
        assert!(!p.matches("ls -la"));
    }

    #[test]
    fn gate_execs_prefilter_covers_run_inbox_and_followthrough() {
        let execs = gate_execs();
        let mut herdr = 0;
        for g in &execs {
            if g.name == "herdr-rotation-gate" {
                let pf = g.prefilter.expect("herdr には prefilter があるはず");
                herdr += 1;
                assert!(
                    pf.substrings.contains(&"run-inbox.sh"),
                    "herdr-rotation-gate に run-inbox.sh が必要"
                );
                assert!(pf.matches("~/.claude/skills/herdr-orchestrate/scripts/run-inbox.sh prompt --pane w1:p1 'hi'"));
            }
            if g.name == "github-ref-format-gate" || g.name == "github-body-tone-gate" {
                let pf = g.prefilter.expect("github 系には prefilter があるはず");
                assert!(
                    pf.substrings.contains(&"pr-followthrough"),
                    "{} に pr-followthrough が必要",
                    g.name
                );
                assert!(pf.matches("python3 scripts/pr-followthrough.py execute --plan /tmp/p.md"));
            }
        }
        assert_eq!(herdr, 2, "herdr-rotation-gate は Pre/Post の 2 instance");
    }

    #[test]
    fn gate_execs_timeout_and_policy_follow_original_registration() {
        let execs = gate_execs();
        for g in &execs {
            let spec = g.spec();
            if g.name == "pr-review-request-gate" {
                assert_eq!(spec.timeout, Duration::from_secs(20));
                assert_eq!(spec.failure_policy, FailurePolicy::FailClosed);
            } else {
                assert_eq!(spec.timeout, Duration::from_secs(10), "{} の timeout", g.name);
            }
            if g.name == "aws-prod-profile-gate" || g.name == "slack-secret-scan-gate" {
                assert_eq!(spec.failure_policy, FailurePolicy::FailClosed, "{} の policy", g.name);
            }
            if g.name == "worktree-gate" || g.name == "session-dirty-commit-gate" {
                assert_eq!(spec.failure_policy, FailurePolicy::FailOpen, "{} の policy", g.name);
            }
        }
    }

    #[test]
    fn success_output_unknown_permission_decision_blocks_with_fallback_reason() {
        let out = map_success_output(
            HookEvent::PreToolUse,
            "test-gate",
            "{\"hookSpecificOutput\":{\"hookEventName\":\"PreToolUse\",\"permissionDecision\":\"bogus\"}}",
        )
        .unwrap();
        match out {
            ModuleOutput::PreToolUse { decision, reason, .. } => {
                assert_eq!(decision, Some(PermissionDecision::Deny));
                assert!(reason.as_deref().is_some_and(|s| s.contains("test-gate") && !s.trim().is_empty()));
            }
            other => panic!("未知の permissionDecision は直接 Deny に揃える: {other:?}"),
        }
    }

    #[test]
    fn success_output_top_level_block_maps_to_exit_block_on_post() {
        let out = map_success_output(
            HookEvent::PostToolUse,
            "test-gate",
            "{\"decision\":\"block\",\"reason\":\"止める理由\"}",
        )
        .unwrap();
        match out {
            ModuleOutput::ExitBlock { stderr } => assert_eq!(stderr, "止める理由"),
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn success_output_top_level_decision_blocks_on_pre() {
        let out = map_success_output(
            HookEvent::PreToolUse,
            "test-gate",
            "{\"decision\":\"block\",\"reason\":\"x\"}",
        )
        .unwrap();
        match out {
            ModuleOutput::PreToolUse { decision, reason, .. } => {
                assert_eq!(decision, Some(PermissionDecision::Deny));
                assert!(reason.as_deref().is_some_and(|s| s.contains("test-gate") && !s.trim().is_empty()));
            }
            other => panic!("PreToolUse のトップレベル decision は直接 Deny: {other:?}"),
        }
    }

    #[test]
    fn success_output_continue_false_blocks_directly() {
        let pre = map_success_output(HookEvent::PreToolUse, "test-gate", "{\"continue\":false}").unwrap();
        assert!(matches!(
            pre,
            ModuleOutput::PreToolUse { decision: Some(PermissionDecision::Deny), reason: Some(ref r), .. }
                if !r.trim().is_empty()
        ));
        let post = map_success_output(HookEvent::PostToolUse, "test-gate", "{\"continue\":false}").unwrap();
        assert!(matches!(
            post,
            ModuleOutput::ExitBlock { ref stderr } if !stderr.trim().is_empty()
        ));
    }

    fn run_fail_open_fixture(
        event: HookEvent,
        script_body: &str,
        timeout_override: Option<Duration>,
    ) -> crate::synth::DispatchResult {
        use crate::module::{execute_modules, HookInput};
        use crate::synth::synthesize;
        use std::sync::atomic::{AtomicUsize, Ordering};

        static SEQ: AtomicUsize = AtomicUsize::new(0);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("gate_exec_failopen_{}_{id}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("fixture-gate.sh"), script_body).unwrap();

        let mod_exec = GateExec {
            name: "fixture-failopen-gate",
            event,
            matcher: "*",
            targets: HostTargets::Both,
            script: "fixture-gate.sh",
            prefilter: None,
            timeout: Duration::from_secs(10),
            failure_policy: FailurePolicy::FailOpen,
            hooks_dir_override: Some(dir.clone()),
        };
        let raw_bytes = match event {
            HookEvent::PreToolUse => br#"{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"echo hi"}}"#.as_slice(),
            _ => br#"{"hook_event_name":"PostToolUse","tool_name":"Bash","tool_input":{"command":"echo hi"}}"#.as_slice(),
        };
        let mut input = HookInput::from_json(parse_json(raw_bytes).unwrap()).unwrap();
        input.raw_bytes = Arc::from(raw_bytes);
        let mods: Vec<Arc<dyn HookModule>> = vec![Arc::new(mod_exec)];
        let outcomes = execute_modules(&mods, event, &input, timeout_override);
        assert_eq!(outcomes.len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
        synthesize(event, outcomes)
    }

    #[test]
    fn fail_open_gates_do_not_swallow_blocking_intent_via_execute_modules() {
        // 1. PreToolUse: continue: false
        let res = run_fail_open_fixture(
            HookEvent::PreToolUse,
            "printf '%s\n' '{\"continue\":false}'\n",
            None,
        );
        assert_eq!(res.exit_code, 0);
        let v = parse_json(res.stdout.as_deref().unwrap().as_bytes()).unwrap();
        assert_eq!(v.get("hookSpecificOutput").unwrap().get_str("permissionDecision"), Some("deny"));
        assert!(!v.get("hookSpecificOutput").unwrap().get_str("permissionDecisionReason").unwrap().trim().is_empty());

        // 2. PreToolUse: unknown permissionDecision
        let res = run_fail_open_fixture(
            HookEvent::PreToolUse,
            "printf '%s\n' '{\"hookSpecificOutput\":{\"hookEventName\":\"PreToolUse\",\"permissionDecision\":\"bogus\"}}'\n",
            None,
        );
        let v = parse_json(res.stdout.as_deref().unwrap().as_bytes()).unwrap();
        assert_eq!(v.get("hookSpecificOutput").unwrap().get_str("permissionDecision"), Some("deny"));

        // 3. PreToolUse: top-level decision
        for d in ["block", "allow"] {
            let body = format!("printf '%s\\n' '{{\"decision\":\"{d}\"}}'\n");
            let res = run_fail_open_fixture(HookEvent::PreToolUse, &body, None);
            let v = parse_json(res.stdout.as_deref().unwrap().as_bytes()).unwrap();
            assert_eq!(v.get("hookSpecificOutput").unwrap().get_str("permissionDecision"), Some("deny"));
        }

        // 4. PreToolUse: empty / whitespace-only permissionDecisionReason on deny / ask
        for dec in ["deny", "ask"] {
            for reason in ["", "   \\t "] {
                let body = format!(
                    "printf '%s\\n' '{{\"hookSpecificOutput\":{{\"hookEventName\":\"PreToolUse\",\"permissionDecision\":\"{dec}\",\"permissionDecisionReason\":\"{reason}\"}}}}'\n"
                );
                let res = run_fail_open_fixture(HookEvent::PreToolUse, &body, None);
                let v = parse_json(res.stdout.as_deref().unwrap().as_bytes()).unwrap();
                let h = v.get("hookSpecificOutput").unwrap();
                assert_eq!(h.get_str("permissionDecision"), Some(dec));
                assert!(h.get_str("permissionDecisionReason").is_some_and(|r| !r.trim().is_empty()));
            }
        }

        // 5. PostToolUse: exit 2 with empty / whitespace-only stderr
        for err in ["", "  \n"] {
            let body = format!("printf '%s' '{err}' >&2\nexit 2\n");
            let res = run_fail_open_fixture(HookEvent::PostToolUse, &body, None);
            assert_eq!(res.exit_code, 2, "PostToolUse 空 stderr exit 2 は遮断維持");
            assert!(res.stderr.as_deref().is_some_and(|s| !s.trim().is_empty()));
        }

        // 6. PostToolUse: continue: false / unknown top-level decision / empty-reason block
        for body in [
            "printf '%s\\n' '{\"continue\":false}'\n",
            "printf '%s\\n' '{\"decision\":\"bogus\"}'\n",
            "printf '%s\\n' '{\"decision\":\"block\",\"reason\":\"   \"}'\n",
            "printf '%s\\n' '{\"hookSpecificOutput\":{\"permissionDecision\":\"deny\"}}'\n",
        ] {
            let res = run_fail_open_fixture(HookEvent::PostToolUse, body, None);
            assert_eq!(res.exit_code, 2, "PostToolUse 遮断/契約外は exit 2 を維持: {body}");
            assert!(res.stderr.as_deref().is_some_and(|s| !s.trim().is_empty()));
        }
    }

    #[test]
    fn gate_exec_run_direct_timeout_reflects_override_and_returns_promptly() {
        // execute_modules の deadline に頼らず、GateExec::run の同期呼び出しで
        // timeout_override が child_timeout に反映されることを直接検証する。
        // 反映が外れると子の timeout (10 秒 - 1 秒) まで返らないため弁別できる。
        let dir = std::env::temp_dir().join(format!("gate_exec_direct_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("fixture-gate.sh"), "(sleep 10 &) ; sleep 10\n").unwrap();
        let exec = GateExec {
            name: "fixture-direct-gate",
            event: HookEvent::PreToolUse,
            matcher: "*",
            targets: HostTargets::Both,
            script: "fixture-gate.sh",
            prefilter: None,
            timeout: Duration::from_secs(10),
            failure_policy: FailurePolicy::FailOpen,
            hooks_dir_override: Some(dir.clone()),
        };
        let raw = br#"{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"echo hi"}}"#;
        let mut input = HookInput::from_json(parse_json(raw).unwrap()).unwrap();
        input.raw_bytes = Arc::from(raw.as_slice());
        input.timeout_override = Some(Duration::from_millis(250));
        let start = std::time::Instant::now();
        let res = exec.run(&input);
        let elapsed = start.elapsed();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            matches!(res, Err(ModuleError::ExecutionFailed(_))),
            "timeout は ExecutionFailed になる: {res:?}"
        );
        assert!(
            elapsed < Duration::from_secs(3),
            "timeout_override が child_timeout に反映されず遅延した: {elapsed:?}"
        );
    }

    #[test]
    fn fail_open_gates_still_allow_abnormal_exit_and_timeout() {
        // exit 1 や非 JSON は異常終了として FailOpen -> Silent を維持
        for body in [
            "exit 1\n",
            "printf 'not-json\\n'\n",
        ] {
            let res = run_fail_open_fixture(HookEvent::PreToolUse, body, None);
            assert_eq!(res.exit_code, 0);
            assert!(res.stdout.is_none(), "異常終了は FailOpen で Silent: {res:?}");
        }

        // --timeout-ms が GateExec の child_timeout にも反映され、孫プロセスが pipe を持っていても pipe 合流を待たず速やかに返る
        let start = std::time::Instant::now();
        let res = run_fail_open_fixture(
            HookEvent::PreToolUse,
            "(sleep 10 &) ; sleep 10\n",
            Some(Duration::from_millis(250)),
        );
        let elapsed = start.elapsed();
        assert_eq!(res.exit_code, 0);
        assert!(res.stdout.is_none());
        assert!(
            elapsed < Duration::from_secs(3),
            "timeout_override と pipe 合流スキップが効かず遅延した: {elapsed:?}"
        );
    }

    #[test]
    fn bundled_gate_manifest_matches_generated_output() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("gate-manifest.json");
        let bundled = std::fs::read_to_string(&path).unwrap_or_else(|e| {
            panic!(
                "gate-manifest.json の読み込みに失敗しました ({}): {e}",
                path.display()
            )
        });
        let generated = gate_manifest_json();
        assert_eq!(
            bundled, generated,
            "gate-manifest.json が gate_execs() の生成結果と一致しません。`cargo run --locked -p hook-dispatcher -- --print-gate-manifest > hook-dispatcher/gate-manifest.json` で再生成してください"
        );
    }

    #[test]
    fn gate_manifest_covers_boundary_entries_and_order() {
        let manifest = gate_manifest_json();
        assert!(manifest.ends_with('\n'));
        let parsed = parse_json(manifest.as_bytes()).unwrap();
        assert_eq!(parsed.get("schema"), Some(&JsonValue::Number("1".to_string())));

        let gates = parsed.get_array("gates").expect("gates array missing");
        let execs = gate_execs();
        assert_eq!(gates.len(), execs.len());

        for (entry, exec) in gates.iter().zip(execs.iter()) {
            assert_eq!(
                exec.timeout.subsec_nanos(),
                0,
                "gate {} の timeout に秒未満の成分があり as_secs() で切り捨てられる: {:?}",
                exec.name,
                exec.timeout
            );
            let (expected_words, expected_substrings) = match exec.prefilter {
                Some(pf) => {
                    assert!(
                        !pf.words.is_empty() || !pf.substrings.is_empty(),
                        "gate {} の prefilter が Some だが words/substrings がともに空で None と区別できない",
                        exec.name
                    );
                    (pf.words, pf.substrings)
                }
                None => (&[][..], &[][..]),
            };
            let expected_words: Vec<JsonValue> = expected_words
                .iter()
                .map(|w| JsonValue::String((*w).to_string()))
                .collect();
            let expected_substrings: Vec<JsonValue> = expected_substrings
                .iter()
                .map(|s| JsonValue::String((*s).to_string()))
                .collect();

            assert_eq!(entry.get_str("name"), Some(exec.name));
            assert_eq!(entry.get_str("event"), Some(exec.event.as_str()));
            assert_eq!(entry.get_str("matcher"), Some(exec.matcher));
            assert_eq!(
                entry.get_str("targets"),
                Some(targets_manifest_str(exec.targets))
            );
            assert_eq!(entry.get_str("script"), Some(exec.script));
            assert_eq!(entry.get_array("words"), Some(expected_words.as_slice()));
            assert_eq!(
                entry.get_array("substrings"),
                Some(expected_substrings.as_slice())
            );
            assert_eq!(
                entry.get("timeout_secs"),
                Some(&JsonValue::Number(exec.timeout.as_secs().to_string()))
            );
            assert_eq!(
                entry.get_str("failure_policy"),
                Some(failure_policy_manifest_str(exec.failure_policy))
            );
        }

        // prefilter が None の entry
        let slack = gates
            .iter()
            .find(|g| g.get_str("name") == Some("slack-secret-scan-gate"))
            .unwrap();
        assert_eq!(slack.get_array("words"), Some(&[][..]));
        assert_eq!(slack.get_array("substrings"), Some(&[][..]));
        assert_eq!(slack.get_str("targets"), Some("claude"));
        assert_eq!(slack.get_str("failure_policy"), Some("fail_closed"));

        // words が非空の entry
        let conventional = gates
            .iter()
            .find(|g| g.get_str("name") == Some("conventional-commit-gate"))
            .unwrap();
        assert_eq!(conventional.get_str("targets"), Some("codex"));
        assert_eq!(
            conventional.get_array("words"),
            Some(&[JsonValue::String("git".to_string())][..])
        );
        assert_eq!(
            conventional.get_array("substrings"),
            Some(&[JsonValue::String("CONVENTIONAL_COMMIT_SKIP".to_string())][..])
        );
        assert_eq!(conventional.get_str("failure_policy"), Some("fail_open"));

        // words が空で substrings のみの entry
        let dep_bash = gates
            .iter()
            .find(|g| {
                g.get_str("name") == Some("dep-manifest-gate")
                    && g.get_str("matcher") == Some("Bash")
            })
            .unwrap();
        assert_eq!(dep_bash.get_str("targets"), Some("codex"));
        assert_eq!(dep_bash.get_array("words"), Some(&[][..]));
        let expected_subs: Vec<JsonValue> = LOCKFILE_SUBSTRINGS
            .iter()
            .map(|s| JsonValue::String((*s).to_string()))
            .collect();
        assert_eq!(dep_bash.get_array("substrings"), Some(expected_subs.as_slice()));

        // timeout が 20 秒の entry
        let pr_review = gates
            .iter()
            .find(|g| g.get_str("name") == Some("pr-review-request-gate"))
            .unwrap();
        assert_eq!(
            pr_review.get("timeout_secs"),
            Some(&JsonValue::Number("20".to_string()))
        );
        assert_eq!(pr_review.get_str("failure_policy"), Some("fail_closed"));
    }

    #[test]
    fn gate_manifest_escapes_special_chars_and_handles_both_targets() {
        let fixture = vec![GateExec {
            name: "quote\"name\\ctrl\n",
            event: HookEvent::PreToolUse,
            matcher: "Edit|\"Write\"\t\\",
            targets: HostTargets::Both,
            script: "s\r\u{0008}\u{000C}\u{0000}\u{001f}.sh",
            prefilter: Some(Prefilter {
                words: &["a\"b", "c\\d"],
                substrings: &["line\nbreak"],
            }),
            timeout: Duration::from_secs(15),
            failure_policy: FailurePolicy::FailOpen,
            hooks_dir_override: None,
        }];
        let json = gate_manifest_value(&fixture).to_pretty_string();
        assert!(json.contains("\"name\": \"quote\\\"name\\\\ctrl\\n\""));
        assert!(json.contains("\"matcher\": \"Edit|\\\"Write\\\"\\t\\\\\""));
        assert!(json.contains("\"targets\": \"both\""));
        assert!(json.contains("\"script\": \"s\\r\\b\\f\\u0000\\u001f.sh\""));
        let reparsed = parse_json(json.as_bytes()).unwrap();
        let entry = &reparsed.get_array("gates").unwrap()[0];
        assert_eq!(entry.get_str("name"), Some("quote\"name\\ctrl\n"));
        assert_eq!(entry.get_str("matcher"), Some("Edit|\"Write\"\t\\"));
        assert_eq!(entry.get_str("targets"), Some("both"));
        assert_eq!(
            entry.get_str("script"),
            Some("s\r\u{0008}\u{000C}\u{0000}\u{001f}.sh")
        );
        assert_eq!(
            entry.get_array("words"),
            Some(&[
                JsonValue::String("a\"b".to_string()),
                JsonValue::String("c\\d".to_string()),
            ][..])
        );
        assert_eq!(
            entry.get_array("substrings"),
            Some(&[JsonValue::String("line\nbreak".to_string())][..])
        );
        assert_eq!(entry.get_str("failure_policy"), Some("fail_open"));
    }

}
