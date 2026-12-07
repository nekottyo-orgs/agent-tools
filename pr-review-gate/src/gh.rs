//! gh 呼び出し。実体は env `PR_REVIEW_REQUEST_GATE_GH` (既定 `gh`)。
//! 1 回ごとに timeout を掛け、失敗・timeout・spawn 不能は `None` (fail-open 経路)。

use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

pub trait GhRunner {
    fn run(&self, args: &[String]) -> Option<String>;
    fn run_in_dir(&self, args: &[String], cwd: Option<&Path>) -> Option<String> {
        let _ = cwd;
        self.run(args)
    }
}

pub struct CommandGh {
    pub program: String,
    pub timeout: Duration,
}

/// reader thread の回収を待つ上限。子が stdout を継承した子孫を残した場合でも
/// join で無期限に待たず、この時間で見切って detach する。
const READER_GRACE: Duration = Duration::from_millis(100);

#[derive(Debug, PartialEq, Eq)]
pub enum ExecResult {
    Exited { code: i32, stdout: Vec<u8> },
    TimedOut,
    SpawnOrIoError,
}

/// bounded な stdout 回収と timeout 制御つきでサブプロセスを実行する。
pub fn run_command_with_timeout(
    program: &str,
    args: &[String],
    cwd: Option<&Path>,
    timeout: Duration,
) -> ExecResult {
    if let Some(dir) = cwd {
        if !dir.is_dir() {
            return ExecResult::SpawnOrIoError;
        }
    }
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(_) => return ExecResult::SpawnOrIoError,
    };
    let Some(mut stdout) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return ExecResult::SpawnOrIoError;
    };
    let (tx, rx) = mpsc::channel();
    let _reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stdout.read_to_end(&mut buf);
        let _ = tx.send(buf);
    });

    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                // 子は終了したが、stdout を継承した子孫が pipe を開いたままの
                // ことがある。deadline を上限に reader の完了を待つ。
                let wait = deadline
                    .saturating_duration_since(Instant::now())
                    .max(Duration::from_millis(10));
                let buf = match rx.recv_timeout(wait) {
                    Ok(buf) => buf,
                    Err(mpsc::RecvTimeoutError::Timeout) => return ExecResult::TimedOut,
                    Err(mpsc::RecvTimeoutError::Disconnected) => return ExecResult::SpawnOrIoError,
                };
                return ExecResult::Exited {
                    code: status.code().unwrap_or(-1),
                    stdout: buf,
                };
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    // kill 後も子孫が pipe を保持し得るので、join はしない。
                    let _ = rx.recv_timeout(READER_GRACE.min(timeout));
                    return ExecResult::TimedOut;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = rx.recv_timeout(READER_GRACE.min(timeout));
                return ExecResult::SpawnOrIoError;
            }
        }
    }
}

impl GhRunner for CommandGh {
    fn run(&self, args: &[String]) -> Option<String> {
        self.run_in_dir(args, None)
    }

    fn run_in_dir(&self, args: &[String], cwd: Option<&Path>) -> Option<String> {
        match run_command_with_timeout(&self.program, args, cwd, self.timeout) {
            ExecResult::Exited { code: 0, stdout } => String::from_utf8(stdout).ok(),
            _ => None,
        }
    }
}

/// テスト用の固定応答 runner。
pub struct FnGh<F>(pub F);

impl<F> GhRunner for FnGh<F>
where
    F: Fn(&[String]) -> Option<String>,
{
    fn run(&self, args: &[String]) -> Option<String> {
        (self.0)(args)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_success() {
        let gh = CommandGh {
            program: "sh".to_string(),
            timeout: Duration::from_secs(5),
        };
        assert_eq!(
            gh.run(&["-c".to_string(), "printf hi".to_string()]),
            Some("hi".to_string())
        );
    }

    #[test]
    fn command_nonzero_is_failure() {
        let gh = CommandGh {
            program: "sh".to_string(),
            timeout: Duration::from_secs(5),
        };
        assert_eq!(gh.run(&["-c".to_string(), "exit 7".to_string()]), None);
    }

    #[test]
    fn command_timeout_is_failure() {
        let gh = CommandGh {
            program: "sh".to_string(),
            timeout: Duration::from_millis(50),
        };
        assert_eq!(gh.run(&["-c".to_string(), "sleep 2".to_string()]), None);
    }

    #[test]
    fn command_spawn_failure_is_none() {
        let gh = CommandGh {
            program: "/nonexistent/pr-review-gate-gh".to_string(),
            timeout: Duration::from_secs(1),
        };
        assert_eq!(gh.run(&[]), None);
    }

    #[test]
    fn reader_join_is_bounded_when_descendant_keeps_stdout() {
        // sh 自体は終了するが、background の sleep が stdout を継承して
        // pipe を開いたままにする。旧実装は reader.join() で 3 秒待った。
        let gh = CommandGh {
            program: "sh".to_string(),
            timeout: Duration::from_millis(200),
        };
        let start = Instant::now();
        let got = gh.run(&["-c".to_string(), "sleep 3 & printf hi".to_string()]);
        assert_eq!(got, None);
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "reader join hung: {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn run_command_with_timeout_handles_subsecond_and_descendant() {
        let start = Instant::now();
        let res = run_command_with_timeout(
            "sh",
            &["-c".to_string(), "sleep 2".to_string()],
            None,
            Duration::from_millis(80),
        );
        assert_eq!(res, ExecResult::TimedOut);
        assert!(start.elapsed() < Duration::from_millis(800));

        let start2 = Instant::now();
        let res2 = run_command_with_timeout(
            "sh",
            &["-c".to_string(), "sleep 3 & printf hi".to_string()],
            None,
            Duration::from_millis(120),
        );
        assert_eq!(res2, ExecResult::TimedOut);
        assert!(start2.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn child_exit_with_code_and_descendant_keeping_stdout_is_timed_out() {
        // 子が即座に終了コード付きで終わっても、子孫が stdout を保持して
        // deadline を超えた場合は TimedOut として扱う。
        let start = Instant::now();
        let res = run_command_with_timeout(
            "sh",
            &[
                "-c".to_string(),
                "sleep 3 & printf '{\"state\":\"pending\"}'; exit 10".to_string(),
            ],
            None,
            Duration::from_millis(120),
        );
        assert_eq!(res, ExecResult::TimedOut);
        assert!(start.elapsed() < Duration::from_secs(1));
    }
}
