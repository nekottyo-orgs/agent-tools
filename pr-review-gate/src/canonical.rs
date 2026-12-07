//! `gh pr ready` / `gh pr merge` の正規形判定。移行元 shell の
//! canonical_ready_merge をそのまま移植する。

use regex::Regex;
use std::sync::OnceLock;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadyMerge {
    pub number: String,
    pub repo: String,
    pub undo: bool,
}

fn repo_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$").unwrap())
}

const READY_FLAGS: &str = " --undo ";
const MERGE_FLAGS: &str =
    " --squash --merge --rebase -s -m -r --delete-branch -d --auto --admin --disable-auto ";

/// 正規形なら `ReadyMerge`、そうでなければ `None`。
/// 解釈の要らない形 (PR 番号と -R / --repo を明示した単独コマンド) だけを通す。
pub fn canonical_ready_merge(command: &str) -> Option<ReadyMerge> {
    // 引用符・shell メタ文字・改行を含む形は拒否する。
    if command.chars().any(|c| {
        matches!(
            c,
            '"' | '\'' | ';' | '&' | '|' | '$' | '`' | '<' | '>' | '(' | ')' | '\\' | '\n'
        )
    }) {
        return None;
    }

    let words: Vec<&str> = command.split_whitespace().collect();
    if words.len() < 3 || words[0] != "gh" || words[1] != "pr" {
        return None;
    }
    let sub = words[2];
    let flags = match sub {
        "merge" => MERGE_FLAGS,
        "ready" => READY_FLAGS,
        _ => return None,
    };

    let mut number: Option<&str> = None;
    let mut repo: Option<&str> = None;
    let mut undo = false;
    let mut i = 3;
    while i < words.len() {
        let w = words[i];
        if w == "-R" || w == "--repo" {
            let value = words.get(i + 1)?;
            if repo.is_some() || !repo_re().is_match(value) {
                return None;
            }
            repo = Some(value);
            i += 2;
            continue;
        }
        if let Some(value) = w.strip_prefix("--repo=") {
            if repo.is_some() || !repo_re().is_match(value) {
                return None;
            }
            repo = Some(value);
            i += 1;
            continue;
        }
        if w.chars().any(|c| !c.is_ascii_digit()) {
            if !flags.contains(&format!(" {w} ")) {
                return None;
            }
            if w == "--undo" || w == "--disable-auto" {
                undo = true;
            }
        } else {
            if number.is_some() {
                return None;
            }
            number = Some(w);
        }
        i += 1;
    }

    let number = number?;
    let repo = repo?;
    Some(ReadyMerge {
        number: number.to_string(),
        repo: repo.to_string(),
        undo,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn canon(command: &str) -> Option<(String, String, bool)> {
        canonical_ready_merge(command).map(|r| (r.number, r.repo, r.undo))
    }

    fn allowed(command: &str) {
        assert!(
            canonical_ready_merge(command).is_some(),
            "allowed: {command}"
        );
    }

    fn denied(command: &str) {
        assert!(
            canonical_ready_merge(command).is_none(),
            "denied: {command}"
        );
    }

    #[test]
    fn merge_plain() {
        assert_eq!(
            canon("gh pr merge 123 -R o/r --squash"),
            Some(("123".into(), "o/r".into(), false))
        );
    }

    #[test]
    fn ready_plain() {
        assert_eq!(
            canon("gh pr ready 12 --repo o/r"),
            Some(("12".into(), "o/r".into(), false))
        );
    }

    #[test]
    fn allowed_merge_flags() {
        for flag in [
            "--squash",
            "--merge",
            "--rebase",
            "-s",
            "-m",
            "-r",
            "--delete-branch",
            "-d",
            "--auto",
            "--admin",
        ] {
            allowed(&format!("gh pr merge 7 -R o/r {flag}"));
        }
    }

    #[test]
    fn allowed_ready_flags() {
        assert_eq!(
            canon("gh pr ready 7 -R o/r --undo"),
            Some(("7".into(), "o/r".into(), true))
        );
    }

    #[test]
    fn repo_equals_form() {
        assert_eq!(
            canon("gh pr merge 9 --repo=owner/name --squash"),
            Some(("9".into(), "owner/name".into(), false))
        );
    }

    #[test]
    fn two_numbers_rejected() {
        denied("gh pr merge 1 2 -R o/r");
    }

    #[test]
    fn two_repos_rejected() {
        denied("gh pr merge 1 -R o/r --repo a/b");
        denied("gh pr merge 1 -R o/r --repo=a/b");
    }

    #[test]
    fn undo_flags() {
        assert_eq!(
            canon("gh pr merge 3 -R o/r --disable-auto"),
            Some(("3".into(), "o/r".into(), true))
        );
        assert_eq!(
            canon("gh pr ready 4 -R o/r --undo"),
            Some(("4".into(), "o/r".into(), true))
        );
    }

    #[test]
    fn ready_and_merge_flag_sets_differ() {
        // --squash は merge 専用。
        denied("gh pr ready 1 -R o/r --squash");
        // --undo は ready 専用。
        denied("gh pr merge 1 -R o/r --undo");
    }

    #[test]
    fn shell_metacharacters_rejected() {
        for suffix in [
            "\"",
            "'",
            "; touch x",
            " && true",
            " | cat",
            " $HOME",
            " `id`",
            " < /dev/null",
            " > /tmp/x",
            " (x)",
            " \\",
        ] {
            denied(&format!("gh pr merge 1 -R o/r --squash{suffix}"));
        }
        denied("gh pr merge 1 -R o/r --squash\n");
    }

    #[test]
    fn quotes_and_newlines_rejected() {
        denied("gh pr merge \"1\" -R o/r");
        denied("gh pr merge 1 -R o/r --squash\necho hi");
    }

    #[test]
    fn cd_and_env_prefix_rejected() {
        denied("cd /tmp && gh pr merge 1 -R o/r --squash");
        denied("FOO=1 gh pr merge 1 -R o/r --squash");
        denied("gh pr merge 1 -R o/r --squash --body hi");
    }

    #[test]
    fn unknown_flag_rejected() {
        denied("gh pr merge 1 -R o/r --unknown");
    }

    #[test]
    fn bad_repo_rejected() {
        denied("gh pr merge 1 -R o");
        denied("gh pr merge 1 -R o/r/s");
        denied("gh pr merge 1 -R o/r;id");
    }

    #[test]
    fn not_gh_pr_rejected() {
        denied("echo gh pr merge 1 -R o/r");
        denied("gh issue merge 1 -R o/r");
        denied("gh pr merge -R o/r");
    }

    #[test]
    fn number_may_appear_after_flags() {
        assert_eq!(
            canon("gh pr merge --squash 5 -R o/r"),
            Some(("5".into(), "o/r".into(), false))
        );
    }
}
