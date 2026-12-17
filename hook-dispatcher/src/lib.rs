pub mod common;
pub mod gate_exec;
pub mod dummy;
pub mod hook_log;
pub mod json;
pub mod matcher;
pub mod module;
pub mod notice_exec;
pub mod session_start;
pub mod stop_herdr;
pub mod stop_simple;
pub mod synth;
pub mod transcript;

use crate::json::parse_json;
use crate::matcher::HookEvent;
use crate::module::{execute_modules, HookInput, HookModule, HostTarget};
use crate::synth::{synthesize, DispatchResult};
use std::sync::Arc;
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Profile {
    #[default]
    Prod,
    Dummy,
}

impl Profile {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "prod" => Ok(Self::Prod),
            "dummy" => Ok(Self::Dummy),
            _ => Err(format!(
                "未知の profile です: {s} (prod または dummy を指定)"
            )),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct DispatchConfig {
    pub event_override: Option<HookEvent>,
    pub profile: Profile,
    pub module_filter: Option<String>,
    pub timeout_override: Option<Duration>,
    pub host: HostTarget,
    pub codex_session_start: bool,
}

/// 選択された profile の登録済みモジュールを返す。
/// S4 (#1637) 以降、SessionStart / Stop、gate 群 (S5 / S6)、notice 群 (S6) を Prod へ登録している。
pub fn registry_for(profile: Profile) -> Vec<Arc<dyn HookModule>> {
    match profile {
        Profile::Prod => prod_modules(),
        Profile::Dummy => dummy::dummy_modules(),
    }
}

fn prod_modules() -> Vec<Arc<dyn HookModule>> {
    let mut modules: Vec<Arc<dyn HookModule>> = vec![
        // SessionStart
        Arc::new(session_start::SedShimPath),
        Arc::new(session_start::TelemetryStackAutostart),
        Arc::new(session_start::PaneTurnWatchEnsure),
        Arc::new(session_start::CueSessionRecord {
            event: HookEvent::SessionStart,
        }),
        // Stop
        Arc::new(stop_herdr::KanbanStopGate),
        Arc::new(stop_simple::SkillOutcomeGate),
        Arc::new(stop_simple::SessionDirtyCommitStopGate),
        Arc::new(stop_simple::JapaneseReplyGate),
        Arc::new(stop_herdr::CueQuestionGate),
        Arc::new(stop_herdr::BoardUpdateGate),
        Arc::new(stop_herdr::FrontdeskWatchGate),
        Arc::new(stop_herdr::WatchEscalationGate),
        Arc::new(session_start::CueSessionRecord {
            event: HookEvent::Stop,
        }),
        Arc::new(stop_simple::BareIssueRefGate),
        Arc::new(stop_simple::AskBeforeCheckGate),
        Arc::new(stop_herdr::WorkerInboxStop),
    ];
    // S5 (#1638) + S6 (#1639): gate 群 (shell gate の exec モジュール)
    modules.extend(gate_exec::modules());
    // S6 (#1639): notice 群 (旧 notice-bundle.sh の吸収、shell notice の exec モジュール)
    modules.extend(notice_exec::modules());
    modules
}

fn input_error(message: &str) -> DispatchResult {
    DispatchResult {
        exit_code: 2,
        stdout: None,
        stderr: Some(format!("hook-dispatcher: 入力エラー: {message}\n")),
    }
}

/// hook 入力バイト列と設定を受け取り、モジュール選択・実行・出力合成を行う。
/// dispatcher 自身の入力検証・設定検証は fail-closed (exit 2) とする。
pub fn dispatch_bytes(
    stdin_bytes: &[u8],
    config: &DispatchConfig,
    modules: &[Arc<dyn HookModule>],
) -> DispatchResult {
    if stdin_bytes.iter().all(|b| b.is_ascii_whitespace()) {
        return input_error("stdin が空です");
    }
    let raw = match parse_json(stdin_bytes) {
        Ok(v) => v,
        Err(err) => return input_error(&format!("JSON が不正です: {err}")),
    };
    let mut input = match HookInput::from_json(raw) {
        Ok(i) => i,
        Err(err) => return input_error(&err),
    };
    input.raw_bytes = Arc::from(stdin_bytes);
    input.host = config.host;
    input.codex_session_start = config.codex_session_start;
    input.timeout_override = config.timeout_override;

    let event = match (input.hook_event_name.as_deref(), config.event_override) {
        (Some(in_ev), Some(cli_ev)) => {
            let parsed = match HookEvent::parse(in_ev) {
                Ok(e) => e,
                Err(err) => return input_error(&err),
            };
            if parsed != cli_ev {
                return input_error(&format!(
                    "stdin の hook_event_name ({parsed}) と --event ({cli_ev}) が一致しません"
                ));
            }
            parsed
        }
        (Some(in_ev), None) => match HookEvent::parse(in_ev) {
            Ok(e) => e,
            Err(err) => return input_error(&err),
        },
        (None, Some(cli_ev)) => cli_ev,
        (None, None) => {
            return input_error("hook_event_name が無く --event も未指定です");
        }
    };

    let active_modules: Vec<Arc<dyn HookModule>> = match config.module_filter.as_deref() {
        Some(target) => {
            let named: Vec<Arc<dyn HookModule>> = modules
                .iter()
                .filter(|m| m.spec().name == target)
                .cloned()
                .collect();
            if named.is_empty() {
                return input_error(&format!("指定されたモジュールが見つかりません: {target}"));
            }
            let event_matched: Vec<Arc<dyn HookModule>> = named
                .into_iter()
                .filter(|m| m.spec().event == event)
                .collect();
            if event_matched.is_empty() {
                return input_error(&format!(
                    "指定されたモジュール ({target}) は event {event} に対応していません"
                ));
            }
            event_matched
        }
        None => modules.to_vec(),
    };

    let outcomes = execute_modules(&active_modules, event, &input, config.timeout_override);
    synthesize(event, outcomes)
}
