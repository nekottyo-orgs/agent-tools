//! dispatcher 内部モジュールの抽象と、module 単位の timeout / panic / fail-mode 隔離実行。

use crate::common::parse_jsonl_objects;
use crate::json::JsonValue;
use crate::matcher::{HookEvent, Matcher};
use crate::transcript::Summary;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;
use std::sync::{mpsc, Arc, OnceLock};
use std::time::{Duration, Instant};

/// 登録 timeout (既定 10s) より前に確定・出力できるよう、種別ごとの既定 timeout と全体上限を短く保つ。
pub const DEFAULT_GATE_TIMEOUT: Duration = Duration::from_secs(7);
pub const DEFAULT_NOTICE_TIMEOUT: Duration = Duration::from_secs(2);
pub const DEFAULT_DISPATCH_DEADLINE: Duration = Duration::from_secs(8);

/// モジュール種別。現行 hook の分類 (gate = 判定系、notice = 通知系) に対応する。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModuleKind {
    Gate,
    Notice,
}

/// モジュール異常時 (Err / panic / timeout / 不正出力) の振る舞い。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailurePolicy {
    FailClosed,
    FailOpen,
}

impl ModuleKind {
    pub fn default_failure_policy(self) -> FailurePolicy {
        match self {
            Self::Gate => FailurePolicy::FailClosed,
            Self::Notice => FailurePolicy::FailOpen,
        }
    }
}

/// モジュール定義の静的メタデータ。
#[derive(Debug, Clone)]
pub struct ModuleSpec {
    pub name: &'static str,
    pub event: HookEvent,
    pub matcher: &'static str,
    pub kind: ModuleKind,
    pub failure_policy: FailurePolicy,
    pub timeout: Duration,
}

/// 実行対象のホスト環境 (`--codex` 指定有無)。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HostTarget {
    #[default]
    Claude,
    Codex,
}

/// モジュールが対象とするホスト種別。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostTargets {
    ClaudeOnly,
    CodexOnly,
    Both,
}

impl HostTargets {
    pub fn matches(self, host: HostTarget) -> bool {
        match (self, host) {
            (Self::Both, _) => true,
            (Self::ClaudeOnly, HostTarget::Claude) => true,
            (Self::CodexOnly, HostTarget::Codex) => true,
            _ => false,
        }
    }
}

/// hook 入力 JSON から抽出した読み取り専用ビュー。
#[derive(Debug, Clone)]
pub struct HookInput {
    pub raw: JsonValue,
    pub raw_bytes: Arc<[u8]>,
    pub codex_session_start: bool,
    pub host: HostTarget,
    pub timeout_override: Option<Duration>,
    pub hook_event_name: Option<String>,
    pub tool_name: Option<String>,
    pub source: Option<String>,
    pub agent_type: Option<String>,
    pub session_id: Option<String>,
    pub cwd: Option<String>,
    transcript: Arc<OnceLock<Vec<JsonValue>>>,
    summary: Arc<OnceLock<Summary>>,
}

impl HookInput {
    pub fn from_json(raw: JsonValue) -> Result<Self, String> {
        if raw.as_object().is_none() {
            return Err("hook 入力 JSON のルートは object である必要があります".to_string());
        }
        let hook_event_name = optional_string(&raw, "hook_event_name")?;
        let tool_name = optional_string(&raw, "tool_name")?;
        let source = optional_string(&raw, "source")?;
        let agent_type = optional_string(&raw, "agent_type")?;
        let session_id = optional_string(&raw, "session_id")?;
        let cwd = optional_string(&raw, "cwd")?;
        Ok(Self {
            raw,
            raw_bytes: Arc::from([]),
            codex_session_start: false,
            host: HostTarget::Claude,
            timeout_override: None,
            hook_event_name,
            tool_name,
            source,
            agent_type,
            session_id,
            cwd,
            transcript: Arc::default(),
            summary: Arc::default(),
        })
    }

    /// gate が transcript から使う値。全 module で 1 回だけ作る (ADR-388)。
    pub fn transcript_summary(&self) -> &Summary {
        self.summary.get_or_init(|| crate::transcript::load(self))
    }

    /// `transcript_path` の全 record。module ごとに読み直すと数百 MB の parse が module 数だけ
    /// 並列に走るため、最初の呼び出し元が読んで全 module で共有する。
    pub fn transcript_records(&self) -> &[JsonValue] {
        self.transcript.get_or_init(|| {
            self.raw
                .get_str("transcript_path")
                .map(|p| parse_jsonl_objects(Path::new(p)))
                .unwrap_or_default()
        })
    }

    pub fn tool_input(&self) -> Option<&JsonValue> {
        self.raw.get("tool_input")
    }

    pub fn match_target(&self, event: HookEvent) -> &str {
        match event {
            HookEvent::PreToolUse | HookEvent::PostToolUse => {
                self.tool_name.as_deref().unwrap_or("")
            }
            HookEvent::SessionStart => self.source.as_deref().unwrap_or(""),
            HookEvent::SubagentStart | HookEvent::SubagentStop => {
                self.agent_type.as_deref().unwrap_or("")
            }
            HookEvent::Stop | HookEvent::UserPromptSubmit => "",
        }
    }
}

fn optional_string(raw: &JsonValue, key: &str) -> Result<Option<String>, String> {
    match raw.get(key) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(format!("フィールド '{key}' は文字列である必要があります")),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PermissionDecision {
    Deny,
    Ask,
}

impl PermissionDecision {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Deny => "deny",
            Self::Ask => "ask",
        }
    }
}

/// モジュールが返す正規化済みの出力。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModuleOutput {
    Silent,
    PreToolUse {
        decision: Option<PermissionDecision>,
        reason: Option<String>,
        additional_context: Option<String>,
        system_message: Option<String>,
    },
    StopDecision {
        block_reason: Option<String>,
        system_message: Option<String>,
    },
    Context {
        additional_context: Option<String>,
        system_message: Option<String>,
    },
    ExitBlock {
        stderr: String,
    },
    ExitStatus {
        code: i32,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModuleError {
    ExecutionFailed(String),
    InvalidOutput(String),
}

pub trait HookModule: Send + Sync {
    fn spec(&self) -> ModuleSpec;
    fn targets(&self) -> HostTargets {
        HostTargets::Both
    }
    fn run(&self, input: &HookInput) -> Result<ModuleOutput, ModuleError>;
}

/// 実行・合成フェーズで扱うモジュール 1 件分の確定結果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModuleOutcome {
    Silent,
    PreToolUse {
        name: String,
        decision: Option<PermissionDecision>,
        reason: String,
        additional_context: Option<String>,
        system_message: Option<String>,
    },
    StopDecision {
        name: String,
        block_reason: Option<String>,
        system_message: Option<String>,
    },
    Context {
        additional_context: Option<String>,
        system_message: Option<String>,
    },
    ExitBlock {
        name: String,
        stderr: String,
    },
    ExitStatus {
        code: i32,
    },
}

fn validate_and_convert(
    spec: &ModuleSpec,
    event: HookEvent,
    output: ModuleOutput,
) -> Result<ModuleOutcome, String> {
    let name = spec.name.to_string();
    match (event, output) {
        (_, ModuleOutput::Silent) => Ok(ModuleOutcome::Silent),
        (
            HookEvent::PreToolUse,
            ModuleOutput::PreToolUse {
                decision,
                reason,
                additional_context,
                system_message,
            },
        ) => {
            let reason_str = reason.unwrap_or_default();
            if decision.is_some() && reason_str.trim().is_empty() {
                return Err("deny/ask 判定に理由文がありません".to_string());
            }
            let ctx = additional_context.filter(|s| !s.is_empty());
            let sys = system_message.filter(|s| !s.is_empty());
            if decision.is_none() && ctx.is_none() && sys.is_none() {
                return Err("有効な判定・通知を含まない出力です".to_string());
            }
            Ok(ModuleOutcome::PreToolUse {
                name,
                decision,
                reason: reason_str,
                additional_context: ctx,
                system_message: sys,
            })
        }
        (
            HookEvent::Stop | HookEvent::SubagentStop,
            ModuleOutput::StopDecision {
                block_reason,
                system_message,
            },
        ) => {
            if let Some(ref r) = block_reason {
                if r.trim().is_empty() {
                    return Err("block 判定に理由文がありません".to_string());
                }
            }
            let sys = system_message.filter(|s| !s.is_empty());
            if block_reason.is_none() && sys.is_none() {
                return Err("有効な block・systemMessage を含まない出力です".to_string());
            }
            Ok(ModuleOutcome::StopDecision {
                name,
                block_reason,
                system_message: sys,
            })
        }
        (
            // Stop の additionalContext は S3 notice-bundle が出していた形 (open-question /
            // loop-staleness)。S6 で dispatcher へ吸収しても同じ出力を保つ。
            HookEvent::SessionStart
            | HookEvent::UserPromptSubmit
            | HookEvent::PostToolUse
            | HookEvent::SubagentStart
            | HookEvent::Stop,
            ModuleOutput::Context {
                additional_context,
                system_message,
            },
        ) => {
            let ctx = additional_context.filter(|s| !s.is_empty());
            let sys = system_message.filter(|s| !s.is_empty());
            if ctx.is_none() && sys.is_none() {
                return Err("有効な通知本文を含まない出力です".to_string());
            }
            Ok(ModuleOutcome::Context {
                additional_context: ctx,
                system_message: sys,
            })
        }
        (
            HookEvent::SessionStart
            | HookEvent::UserPromptSubmit
            | HookEvent::PostToolUse
            | HookEvent::SubagentStart,
            ModuleOutput::ExitBlock { stderr },
        ) => {
            if stderr.trim().is_empty() {
                return Err("ExitBlock に stderr 理由文がありません".to_string());
            }
            Ok(ModuleOutcome::ExitBlock { name, stderr })
        }
        (
            HookEvent::SessionStart
            | HookEvent::UserPromptSubmit
            | HookEvent::PostToolUse
            | HookEvent::SubagentStart,
            ModuleOutput::ExitStatus { code },
        ) => Ok(ModuleOutcome::ExitStatus { code }),
        (ev, out) => Err(format!("event {} と互換性のない出力型です: {:?}", ev, out)),
    }
}

pub fn apply_failure_policy(spec: &ModuleSpec, event: HookEvent, detail: &str) -> ModuleOutcome {
    match spec.failure_policy {
        // notice 系 (fail-open) は失敗しても処理を止めず、無音の素通りに倒す。
        FailurePolicy::FailOpen => ModuleOutcome::Silent,
        // gate 系 (fail-closed) は現行の各 event 仕様と同じ遮断表現に倒す。
        FailurePolicy::FailClosed => {
            let name = spec.name.to_string();
            match event {
                HookEvent::PreToolUse => ModuleOutcome::PreToolUse {
                    name: name.clone(),
                    decision: Some(PermissionDecision::Deny),
                    reason: format!("[{name}] モジュール異常のため拒否する ({detail})"),
                    additional_context: None,
                    system_message: None,
                },
                HookEvent::Stop | HookEvent::SubagentStop => ModuleOutcome::StopDecision {
                    name: name.clone(),
                    block_reason: Some(format!("[{name}] モジュール異常のため差し戻す ({detail})")),
                    system_message: None,
                },
                HookEvent::SessionStart
                | HookEvent::UserPromptSubmit
                | HookEvent::PostToolUse
                | HookEvent::SubagentStart => ModuleOutcome::ExitBlock {
                    name: name.clone(),
                    stderr: format!("[{name}] モジュール異常のため停止する ({detail})"),
                },
            }
        }
    }
}

enum WorkerEvent {
    Done(usize, Result<ModuleOutput, String>),
}

pub fn effective_module_timeout(
    spec_timeout: Duration,
    timeout_override: Option<Duration>,
    dispatch_deadline: Duration,
) -> Duration {
    match timeout_override {
        Some(d) => d,
        None => spec_timeout.min(dispatch_deadline),
    }
}

/// event と host で絞った対象モジュール群から dispatcher 全体 deadline の上限を決める。
pub fn dispatch_deadline_for(
    modules: &[Arc<dyn HookModule>],
    event: HookEvent,
    host: HostTarget,
) -> Duration {
    modules
        .iter()
        .filter(|m| m.spec().event == event && m.targets().matches(host))
        .map(|m| m.spec().timeout)
        .max()
        .map(|t| t.max(DEFAULT_DISPATCH_DEADLINE))
        .unwrap_or(DEFAULT_DISPATCH_DEADLINE)
}

/// 対象 event / matcher に一致するモジュールを実行し、登録順の outcome 一覧を返す。
pub fn execute_modules(
    modules: &[Arc<dyn HookModule>],
    event: HookEvent,
    input: &HookInput,
    timeout_override: Option<Duration>,
) -> Vec<ModuleOutcome> {
    // deadline の上限は対象 event / host に絞ったモジュール群の最大 timeout に合わせる:
    // 登録 timeout の大きいモジュール (例: Codex 専用 GateExec の pr-review-request = 20 秒) が
    // 一律 8 秒へ切り詰められないようにしつつ、無関係な event / host で全体上限が
    // 引き上げられないようにする。
    let cap = dispatch_deadline_for(modules, event, input.host);
    execute_modules_with_deadline(modules, event, input, timeout_override, cap)
}

/// dispatcher 全体 deadline を明示してモジュールを実行する (テストで deadline 超過を短時間で再現する用途向け)。
pub fn execute_modules_with_deadline(
    modules: &[Arc<dyn HookModule>],
    event: HookEvent,
    input: &HookInput,
    timeout_override: Option<Duration>,
    dispatch_deadline: Duration,
) -> Vec<ModuleOutcome> {
    let target = input.match_target(event);
    let mut matched: Vec<(usize, ModuleSpec, Arc<dyn HookModule>)> = Vec::new();
    let mut pre_outcomes: Vec<(usize, ModuleOutcome)> = Vec::new();

    for module in modules {
        let spec = module.spec();
        if spec.event != event {
            continue;
        }
        if !module.targets().matches(input.host) {
            continue;
        }
        match Matcher::compile(spec.matcher) {
            Ok(m) => {
                if m.matches(target) {
                    let orig_idx = matched.len() + pre_outcomes.len();
                    matched.push((orig_idx, spec, Arc::clone(module)));
                }
            }
            Err(err) => {
                // 不正な matcher 定義を黙って素通りさせないため fail-closed で遮断する。
                let mut closed = spec.clone();
                closed.failure_policy = FailurePolicy::FailClosed;
                let orig_idx = matched.len() + pre_outcomes.len();
                pre_outcomes.push((
                    orig_idx,
                    apply_failure_policy(&closed, event, &format!("matcher 不正: {err}")),
                ));
            }
        }
    }

    if matched.is_empty() && pre_outcomes.is_empty() {
        return Vec::new();
    }

    let (tx, rx) = mpsc::channel::<WorkerEvent>();
    let start = Instant::now();
    let mut base_input = input.clone();
    if timeout_override.is_some() {
        base_input.timeout_override = timeout_override;
    }
    let shared_input = Arc::new(base_input);
    let mut slots: Vec<Option<ModuleOutcome>> = vec![None; matched.len()];
    let mut pending: Vec<(usize, Instant)> = Vec::new();

    for (idx, (_, spec, module)) in matched.iter().enumerate() {
        let effective_timeout =
            effective_module_timeout(spec.timeout, timeout_override, dispatch_deadline);
        let Some(deadline) = start.checked_add(effective_timeout) else {
            slots[idx] = Some(apply_failure_policy(spec, event, "timeout 計算が溢れた"));
            continue;
        };
        let tx_mod = tx.clone();
        let mod_ref = Arc::clone(module);
        let inp_ref = Arc::clone(&shared_input);
        let spawn_res = std::thread::Builder::new()
            .name(format!("hook-mod-{}", spec.name))
            .spawn(move || {
                let res = match catch_unwind(AssertUnwindSafe(|| mod_ref.run(&inp_ref))) {
                    Ok(Ok(out)) => Ok(out),
                    Ok(Err(ModuleError::ExecutionFailed(msg))) => Err(msg),
                    Ok(Err(ModuleError::InvalidOutput(msg))) => Err(format!("不正出力: {msg}")),
                    Err(_) => Err("モジュール内部で panic が発生した".to_string()),
                };
                let _ = tx_mod.send(WorkerEvent::Done(idx, res));
            });

        match spawn_res {
            Ok(_) => pending.push((idx, deadline)),
            Err(err) => {
                slots[idx] = Some(apply_failure_policy(
                    spec,
                    event,
                    &format!("スレッド起動に失敗: {err}"),
                ));
            }
        }
    }
    drop(tx);

    while !pending.is_empty() {
        let next_deadline = pending
            .iter()
            .map(|&(_, d)| d)
            .min()
            .unwrap_or_else(Instant::now);
        let wait = next_deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(wait) {
            Ok(WorkerEvent::Done(idx, res)) => {
                if slots[idx].is_none() {
                    let spec = &matched[idx].1;
                    slots[idx] = Some(match res {
                        Ok(out) => match validate_and_convert(spec, event, out) {
                            Ok(outcome) => outcome,
                            Err(msg) => apply_failure_policy(spec, event, &msg),
                        },
                        Err(msg) => apply_failure_policy(spec, event, &msg),
                    });
                }
                if let Some(pos) = pending.iter().position(|&(i, _)| i == idx) {
                    pending.swap_remove(pos);
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                let now = Instant::now();
                let mut expired = Vec::new();
                pending.retain(|&(idx, deadline)| {
                    if deadline <= now {
                        expired.push(idx);
                        false
                    } else {
                        true
                    }
                });
                for idx in expired {
                    if slots[idx].is_none() {
                        let spec = &matched[idx].1;
                        let effective_timeout =
                            effective_module_timeout(spec.timeout, timeout_override, dispatch_deadline);
                        slots[idx] = Some(apply_failure_policy(
                            spec,
                            event,
                            &format!("timeout ({}ms)", effective_timeout.as_millis()),
                        ));
                    }
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }

    let total = matched.len() + pre_outcomes.len();
    let mut combined: Vec<Option<ModuleOutcome>> = vec![None; total];
    for (orig_idx, outcome) in pre_outcomes {
        combined[orig_idx] = Some(outcome);
    }
    for (idx, slot) in slots.into_iter().enumerate() {
        let (orig_idx, spec, _) = &matched[idx];
        let outcome = slot.unwrap_or_else(|| {
            apply_failure_policy(spec, event, "モジュール結果を受信できなかった")
        });
        combined[*orig_idx] = Some(outcome);
    }
    combined.into_iter().flatten().collect()
}
