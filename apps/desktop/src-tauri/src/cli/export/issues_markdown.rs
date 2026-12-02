use crate::cli::export::labels::{stack_summary_string, verify_hint};
use crate::cli::impact;
use crate::core::scan_types::ScanResult;

pub(super) fn build_issues_md(result: &ScanResult) -> String {
    let stack_summary = stack_summary_string(result.detected_stack.as_ref());
    let ranked = impact::rank_issues(&result.issues, result.detected_stack.as_ref());

    let mut out = String::with_capacity(2048);

    out.push_str(&format!(
        "# SiteCMD - {}\nStack: {} | Scanned: {}\nRescan: `sitecmd scan --diff`\n",
        result.url, stack_summary, result.timestamp,
    ));

    out.push('\n');

    if ranked.is_empty() {
        out.push_str("## Fixes\n\nNo issues found.\n");
        return out;
    }

    out.push_str(&format!("## Fixes ({} issues)\n", ranked.len()));

    for ri in &ranked {
        let issue = ri.issue;

        let severity_label = format!("{:?}", issue.severity);

        out.push_str(&format!(
            "\n### {}. {} {}\nID: {} | {}\n\n{}\n",
            ri.rank,
            issue.title,
            ri.applicability.tag(),
            issue.check_id,
            severity_label,
            issue.description,
        ));

        if let Some(manual) = &issue.manual_fix {
            if !manual.is_empty() {
                out.push_str(manual);
                out.push('\n');
            }
        }

        let verify = verify_hint(&issue.check_id, &result.url);
        out.push_str(&format!("Verify: {}\n", verify));
    }

    out
}
