//! 判定に使う純粋な部品 (トークン解析・kanban 走査・CI 分類・証跡照合)。

use regex::Regex;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// grep -oE 相当。`--add-reviewer` などのフラグ値を出現順に全部返す。
pub fn extract_flag_values_all(command: &str, flag: &str) -> Vec<String> {
    let pattern = format!(
        r#"(^|[[:space:]]){}([[:space:]]|=)+("[^"]+"|'[^']+'|[^[:space:]]+)"#,
        regex::escape(flag)
    );
    let re = match Regex::new(&pattern) {
        Ok(r) => r,
        Err(_) => return Vec::new(),
    };
    re.captures_iter(command)
        .filter_map(|c| c.get(3).map(|m| strip_quotes(m.as_str())))
        .collect()
}

fn strip_quotes(value: &str) -> String {
    let mut s = value;
    if s.starts_with('"') || s.starts_with('\'') {
        s = &s[1..];
    }
    if s.ends_with('"') || s.ends_with('\'') {
        s = &s[..s.len() - 1];
    }
    s.to_string()
}

/// カンマ・空白で分解して小文字化し、copilot を含まないものが 1 つでもあれば人間。
pub fn has_human_reviewer(raw: &str) -> bool {
    raw.split([',', ' '])
        .filter(|token| !token.is_empty())
        .map(|token| token.to_lowercase())
        .any(|token| !token.contains("copilot"))
}

/// `## Todo` / `## Doing` 節の箇条書き行を数える awk の移植。
pub fn count_pending_items(text: &str) -> usize {
    static HEADING: OnceLock<Regex> = OnceLock::new();
    static PENDING_HEADING: OnceLock<Regex> = OnceLock::new();
    static ITEM: OnceLock<Regex> = OnceLock::new();
    let heading = HEADING.get_or_init(|| Regex::new(r"^##[[:space:]]").unwrap());
    let pending = PENDING_HEADING
        .get_or_init(|| Regex::new(r"^##[[:space:]]*(Todo|Doing)[[:space:]]*$").unwrap());
    let item = ITEM.get_or_init(|| Regex::new(r"^[[:space:]]*-[[:space:]]").unwrap());

    let mut in_section = false;
    let mut count = 0;
    for line in text.split('\n') {
        if heading.is_match(line) {
            in_section = pending.is_match(line);
            continue;
        }
        if in_section && item.is_match(line) {
            count += 1;
        }
    }
    count
}

/// KANBAN_ROOT を再帰走査し、PR 番号か head_ref に一致する最初の *.md を返す。
/// `*/archive/*` は対象外。
pub fn find_linked_kanban(root: &Path, pr: &str, head_ref: &str) -> Option<PathBuf> {
    if !root.is_dir() {
        return None;
    }
    let mut files = Vec::new();
    collect_markdown(root, &mut files);
    files.sort();

    let pr_re = Regex::new(&format!(r"(/pull/{pr}([^0-9]|$)|#{pr}([^0-9]|$))")).ok()?;
    for file in files {
        if file.to_string_lossy().contains("/archive/") {
            continue;
        }
        let text = match fs::read_to_string(&file) {
            Ok(t) => t,
            Err(_) => continue,
        };
        if text.split('\n').any(|line| pr_re.is_match(line)) {
            return Some(file);
        }
        if !head_ref.is_empty() && text.contains(head_ref) {
            return Some(file);
        }
    }
    None
}

fn collect_markdown(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(_) => return,
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_markdown(&path, out);
        } else if path.is_file()
            && path
                .file_name()
                .map(|n| n.to_string_lossy().ends_with(".md"))
                .unwrap_or(false)
        {
            out.push(path);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CiClass {
    Failure,
    Pending,
}

/// statusCheckRollup の conclusion / state / status を連結して分類する。
pub fn classify_checks(checks: &[String]) -> Option<CiClass> {
    let joined = checks.join(" ");
    if joined.is_empty() {
        return None;
    }
    let failure = [
        "FAILURE",
        "TIMED_OUT",
        "CANCELLED",
        "ACTION_REQUIRED",
        "ERROR",
        "STARTUP_FAILURE",
        "STALE",
    ];
    let pending = [
        "PENDING",
        "IN_PROGRESS",
        "QUEUED",
        "EXPECTED",
        "WAITING",
        "REQUESTED",
    ];
    if failure.iter().any(|p| joined.contains(p)) {
        Some(CiClass::Failure)
    } else if pending.iter().any(|p| joined.contains(p)) {
        Some(CiClass::Pending)
    } else {
        None
    }
}

/// CheckRun の `conclusion` (空文字・null でない場合) -> StatusContext の `state` -> CheckRun の `status` の順に参照する。
pub fn check_classification(value: &serde_json::Value) -> String {
    jq_or_nonempty_string(value.get("conclusion"))
        .or_else(|| jq_or_nonempty_string(value.get("state")))
        .or_else(|| jq_or_nonempty_string(value.get("status")))
        .unwrap_or_default()
}

fn jq_or_nonempty_string(value: Option<&serde_json::Value>) -> Option<String> {
    match value {
        Some(serde_json::Value::String(s)) if s.is_empty() => None,
        Some(serde_json::Value::String(s)) => Some(s.clone()),
        Some(serde_json::Value::Null) | Some(serde_json::Value::Bool(false)) | None => None,
        Some(other) => Some(other.to_string()),
    }
}

/// reviews ノートの「トップレベル」head_sha が現 head と一致するか。
/// 行頭アンカーなので、本文中に現れる head_sha は証跡にしない。
pub fn note_has_head_sha(note: &str, head: &str) -> bool {
    if head.is_empty() {
        return false;
    }
    let pattern = format!(
        r"^head_sha:[[:space:]]*{}[[:space:]]*$",
        regex::escape(head)
    );
    match Regex::new(&pattern) {
        Ok(re) => note.split('\n').any(|line| re.is_match(line)),
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::fs;

    #[test]
    fn flag_values_plain_and_equals() {
        assert_eq!(
            extract_flag_values_all("gh pr merge 1 --repo=o/r -R x", "--repo"),
            vec!["o/r".to_string()]
        );
        assert_eq!(
            extract_flag_values_all("gh pr create --repo o/r", "--repo"),
            vec!["o/r".to_string()]
        );
    }

    #[test]
    fn flag_values_multiple_occurrences() {
        assert_eq!(
            extract_flag_values_all(
                "gh pr create --reviewer a --reviewer=b --reviewer \"c d\" --reviewer 'e f'",
                "--reviewer"
            ),
            vec![
                "a".to_string(),
                "b".to_string(),
                "c d".to_string(),
                "e f".to_string()
            ]
        );
    }

    #[test]
    fn flag_values_quote_stripping() {
        assert_eq!(
            extract_flag_values_all("gh pr create --reviewer \"alice\"", "--reviewer"),
            vec!["alice".to_string()]
        );
        assert_eq!(
            extract_flag_values_all("gh pr create --reviewer 'alice'", "--reviewer"),
            vec!["alice".to_string()]
        );
    }

    #[test]
    fn flag_values_do_not_match_longer_flag() {
        assert!(extract_flag_values_all("gh pr create --reviewers alice", "--reviewer").is_empty());
    }

    #[test]
    fn human_reviewer_rules() {
        assert!(!has_human_reviewer(""));
        assert!(!has_human_reviewer("copilot"));
        assert!(!has_human_reviewer("@copilot"));
        assert!(!has_human_reviewer("Copilot"));
        assert!(!has_human_reviewer("copilot,Copilot"));
        assert!(has_human_reviewer("copilot,alice"));
        assert!(has_human_reviewer("alice copilot"));
        assert!(has_human_reviewer("\"alice\""));
    }

    #[test]
    fn human_reviewer_mixed_quotes_and_repeats() {
        assert!(has_human_reviewer("copilot, \"Alice\""));
        assert!(!has_human_reviewer(" copilot  ,  "));
    }

    #[test]
    fn pending_items_sections() {
        let text = "# card\n\n## Todo\n- a\n  - b\n- c\n\n## Doing\n- d\n\n## Done\n- e\n";
        assert_eq!(count_pending_items(text), 4);
    }

    #[test]
    fn pending_items_ignores_other_sections() {
        let text = "## Backlog\n- a\n## Todo\n- b\n## Done\n- c\n";
        assert_eq!(count_pending_items(text), 1);
    }

    #[test]
    fn pending_items_requires_space_after_dash() {
        let text = "## Doing\n-not-an-item\n  - yes\n* star-not-counted\n";
        assert_eq!(count_pending_items(text), 1);
    }

    #[test]
    fn pending_items_empty_is_zero() {
        assert_eq!(count_pending_items(""), 0);
    }

    #[test]
    fn ci_classification_failure() {
        for word in [
            "FAILURE",
            "TIMED_OUT",
            "CANCELLED",
            "ACTION_REQUIRED",
            "ERROR",
        ] {
            assert_eq!(
                classify_checks(&[word.to_string()]),
                Some(CiClass::Failure),
                "{word}"
            );
        }
    }

    #[test]
    fn ci_classification_pending() {
        for word in ["PENDING", "IN_PROGRESS", "QUEUED", "EXPECTED"] {
            assert_eq!(
                classify_checks(&[word.to_string()]),
                Some(CiClass::Pending),
                "{word}"
            );
        }
    }

    #[test]
    fn ci_classification_success_and_empty() {
        assert_eq!(classify_checks(&[]), None);
        assert_eq!(
            classify_checks(&["SUCCESS".to_string(), "SKIPPED".to_string()]),
            None
        );
    }

    #[test]
    fn ci_rollup_json_fallback_to_state() {
        let v = json!([
            {"conclusion": "SUCCESS", "state": "X"},
            {"conclusion": null, "state": "PENDING"},
            {"state": "IN_PROGRESS"},
            {}
        ]);
        let checks: Vec<String> = v
            .as_array()
            .unwrap()
            .iter()
            .map(check_classification)
            .collect();
        assert_eq!(checks, vec!["SUCCESS", "PENDING", "IN_PROGRESS", ""]);
        assert_eq!(classify_checks(&checks), Some(CiClass::Pending));
    }

    #[test]
    fn regression_round1_checkrun_empty_conclusion_and_status() {
        let v = json!([
            {"__typename": "CheckRun", "name": "CI", "status": "IN_PROGRESS", "conclusion": ""},
        ]);
        let checks: Vec<String> = v
            .as_array()
            .unwrap()
            .iter()
            .map(check_classification)
            .collect();
        assert_eq!(classify_checks(&checks), Some(CiClass::Pending));

        for status in ["IN_PROGRESS", "QUEUED", "WAITING", "REQUESTED"] {
            let item = json!({"__typename": "CheckRun", "status": status, "conclusion": ""});
            assert_eq!(
                classify_checks(&[check_classification(&item)]),
                Some(CiClass::Pending),
                "{status}"
            );
        }
        for concl in ["STARTUP_FAILURE", "STALE"] {
            let item =
                json!({"__typename": "CheckRun", "status": "COMPLETED", "conclusion": concl});
            assert_eq!(
                classify_checks(&[check_classification(&item)]),
                Some(CiClass::Failure),
                "{concl}"
            );
        }
    }

    #[test]
    fn note_head_sha_exact_line() {
        let note = "---\nhead_sha: abc123\n---\n";
        assert!(note_has_head_sha(note, "abc123"));
        assert!(note_has_head_sha("head_sha:   abc123   \n", "abc123"));
        assert!(!note_has_head_sha("head_sha: old\n", "abc123"));
        assert!(!note_has_head_sha("prefix head_sha: abc123\n", "abc123"));
        assert!(!note_has_head_sha("## head_sha: abc123\n", "abc123"));
        assert!(!note_has_head_sha("head_sha: abc1230\n", "abc123"));
        assert!(!note_has_head_sha("head_sha: abc123\n", ""));
    }

    #[test]
    fn kanban_links_by_pr_and_head_ref() {
        let dir = std::env::temp_dir().join(format!("prg-kanban-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("archive")).unwrap();
        fs::write(dir.join("archive/old.md"), "https://github.com/o/r/pull/42").unwrap();
        fs::write(dir.join("a.md"), "noise").unwrap();
        fs::write(dir.join("b.md"), "see https://github.com/o/r/pull/42\n").unwrap();
        let got = find_linked_kanban(&dir, "42", "feature/x");
        assert_eq!(got, Some(dir.join("b.md")));
        let got = find_linked_kanban(&dir, "99", "feature/x");
        assert_eq!(got, None);
        fs::write(dir.join("c.md"), "branch feature/x\n").unwrap();
        let got = find_linked_kanban(&dir, "99", "feature/x");
        assert_eq!(got, Some(dir.join("c.md")));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn kanban_pr_number_boundary() {
        let dir = std::env::temp_dir().join(format!("prg-kanban-b-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("a.md"), "https://github.com/o/r/pull/421").unwrap();
        assert_eq!(find_linked_kanban(&dir, "42", ""), None);
        fs::write(dir.join("b.md"), "closes #42\n").unwrap();
        assert_eq!(find_linked_kanban(&dir, "42", ""), Some(dir.join("b.md")));
        let _ = fs::remove_dir_all(&dir);
    }
}
