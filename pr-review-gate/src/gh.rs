//! gh 呼び出し。実体は env `PR_REVIEW_REQUEST_GATE_GH` (既定 `gh`)。
//! 1 回ごとに timeout を掛け、失敗・timeout・spawn 不能は `None` (fail-open 経路)。

use std::io::Read;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub trait GhRunner {
    fn run(&self, args: &[String]) -> Option<String>;
}

pub struct CommandGh {
    pub program: String,
    pub timeout: Duration,
}

impl GhRunner for CommandGh {
    fn run(&self, args: &[String]) -> Option<String> {
        let mut child = Command::new(&self.program)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        let mut stdout = child.stdout.take()?;
        let reader = std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = stdout.read_to_end(&mut buf);
            buf
        });

        let deadline = Instant::now() + self.timeout;
        loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    let buf = reader.join().unwrap_or_default();
                    if !status.success() {
                        return None;
                    }
                    return String::from_utf8(buf).ok();
                }
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        let _ = reader.join();
                        return None;
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(_) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = reader.join();
                    return None;
                }
            }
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
}
