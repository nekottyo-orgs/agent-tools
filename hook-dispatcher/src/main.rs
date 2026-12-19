use hook_dispatcher::gate_exec::gate_manifest_json;
use hook_dispatcher::matcher::HookEvent;
use hook_dispatcher::module::HostTarget;
use hook_dispatcher::{dispatch_bytes, registry_for, DispatchConfig, Profile};
use std::io::{Read, Write};
use std::process::ExitCode;
use std::time::Duration;

const USAGE: &str = "\
使い方: hook-dispatcher [OPTIONS]

Claude Code / Codex hook の event dispatcher バイナリ。stdin から hook 入力 JSON を読み、
event / matcher に一致する内部モジュールを実行して結果を合成する。

Options:
  --event <EVENT>        stdin に hook_event_name が無い場合の event 指定
  --profile <PROFILE>    モジュールセット (prod、既定: prod)
  --module <NAME>        指定名のモジュールのみ有効化する
  --codex                Codex 対象モジュールのみ有効化する
  --codex-session-start  Codex の SessionStart (Herdr 報告を含む) として実行する
  --timeout-ms <MS>      全モジュールの timeout を上書きする (テスト用)
  --list-modules         有効 profile のモジュール一覧を表示して終了する
  --print-gate-manifest  gate 定義の manifest JSON を stdout に出力して終了する
  -h, --help             このヘルプを表示する
";

enum CliAction {
    Run(DispatchConfig),
    Help,
    ListModules(Profile),
    PrintGateManifest,
}

fn parse_args<I>(args: I) -> Result<CliAction, String>
where
    I: IntoIterator<Item = String>,
{
    let mut cfg = DispatchConfig::default();
    let mut list_modules = false;
    let mut print_gate_manifest = false;
    let mut manifest_conflict: Option<&'static str> = None;
    let mut it = args.into_iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-h" | "--help" => return Ok(CliAction::Help),
            "--list-modules" => list_modules = true,
            "--print-gate-manifest" => print_gate_manifest = true,
            "--event" => {
                manifest_conflict.get_or_insert("--event");
                let val = it
                    .next()
                    .ok_or_else(|| "--event には値が必要です".to_string())?;
                cfg.event_override = Some(HookEvent::parse(&val)?);
            }
            "--profile" => {
                manifest_conflict.get_or_insert("--profile");
                let val = it
                    .next()
                    .ok_or_else(|| "--profile には値が必要です".to_string())?;
                cfg.profile = Profile::parse(&val)?;
            }
            "--module" => {
                manifest_conflict.get_or_insert("--module");
                let val = it
                    .next()
                    .ok_or_else(|| "--module には値が必要です".to_string())?;
                if val.is_empty() {
                    return Err("--module は空にできません".to_string());
                }
                cfg.module_filter = Some(val);
            }
            "--codex" => {
                manifest_conflict.get_or_insert("--codex");
                cfg.host = HostTarget::Codex;
            }
            "--codex-session-start" => {
                manifest_conflict.get_or_insert("--codex-session-start");
                cfg.host = HostTarget::Codex;
                cfg.codex_session_start = true;
            }
            "--timeout-ms" => {
                manifest_conflict.get_or_insert("--timeout-ms");
                let val = it
                    .next()
                    .ok_or_else(|| "--timeout-ms には値が必要です".to_string())?;
                let ms = val
                    .parse::<u64>()
                    .map_err(|_| format!("--timeout-ms が不正です: {val}"))?;
                if ms == 0 {
                    return Err("--timeout-ms は 1 以上が必要です".to_string());
                }
                cfg.timeout_override = Some(Duration::from_millis(ms));
            }
            other => return Err(format!("未知の引数です: {other}")),
        }
    }
    match (list_modules, print_gate_manifest) {
        (true, true) => {
            Err("--list-modules と --print-gate-manifest は同時に指定できません".to_string())
        }
        (true, false) => Ok(CliAction::ListModules(cfg.profile)),
        (false, true) => {
            if let Some(opt) = manifest_conflict {
                return Err(format!(
                    "--print-gate-manifest と {opt} は同時に指定できません"
                ));
            }
            Ok(CliAction::PrintGateManifest)
        }
        (false, false) => Ok(CliAction::Run(cfg)),
    }
}

fn main() -> ExitCode {
    let action = match parse_args(std::env::args().skip(1)) {
        Ok(a) => a,
        Err(err) => {
            let _ = writeln!(std::io::stderr(), "hook-dispatcher: 引数エラー: {err}");
            return ExitCode::from(2);
        }
    };

    match action {
        CliAction::Help => {
            let _ = std::io::stdout().write_all(USAGE.as_bytes());
            ExitCode::SUCCESS
        }
        CliAction::ListModules(profile) => {
            for m in registry_for(profile) {
                let s = m.spec();
                let _ = writeln!(
                    std::io::stdout(),
                    "{}\t{}\t{}\t{:?}\t{:?}",
                    s.name,
                    s.event,
                    s.matcher,
                    s.kind,
                    s.failure_policy
                );
            }
            ExitCode::SUCCESS
        }
        CliAction::PrintGateManifest => {
            let _ = std::io::stdout().write_all(gate_manifest_json().as_bytes());
            ExitCode::SUCCESS
        }
        CliAction::Run(cfg) => {
            let mut stdin_bytes = Vec::new();
            if let Err(err) = std::io::stdin().read_to_end(&mut stdin_bytes) {
                let _ = writeln!(
                    std::io::stderr(),
                    "hook-dispatcher: stdin の読み取りに失敗しました: {err}"
                );
                return ExitCode::from(2);
            }
            let modules = registry_for(cfg.profile);
            let res = dispatch_bytes(&stdin_bytes, &cfg, &modules);
            if let Some(err) = res.stderr {
                let _ = std::io::stderr().write_all(err.as_bytes());
            }
            if let Some(out) = res.stdout {
                let _ = std::io::stdout().write_all(out.as_bytes());
            }
            let code = u8::try_from(res.exit_code).unwrap_or(2);
            ExitCode::from(code)
        }
    }
}
