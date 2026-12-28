use super::{
    code_issue_category, CodeIssue, CodeScanReport, CodeScanReportFormat, CodeScanReportView,
};
use crate::terminal_text::{clean_lines, is_bidi_control, json_pretty, push_displayed};
use sitecmd_protocol::engine_abi::{EngineInfo, Refusal};
use sitecmd_protocol::skipped_scopes::MAX_SKIPPED_SAMPLE_NAMES;
use sitecmd_protocol::vocab::Severity;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::Path;
pub fn format_report(
    report: &CodeScanReport,
    rules: &EngineInfo,
    project_path: &Path,
    format: CodeScanReportFormat,
) -> Result<String, String> {
    let published = super::published_report(report, rules)?;
    let report = &published;
    let output = match format {
        CodeScanReportFormat::Summary => {
            format_report_summary(report, rules, project_path).map_err(str::to_owned)
        }
        CodeScanReportFormat::Json => json_pretty(&CodeScanReportView::new(report, rules)?)
            .map_err(|error| format!("Could not serialize code scan report: {}", error)),
        CodeScanReportFormat::Markdown => {
            format_report_markdown(report, rules, project_path).map_err(str::to_owned)
        }
        CodeScanReportFormat::Review => {
            format_report_review(report, rules, project_path).map_err(str::to_owned)
        }
        CodeScanReportFormat::Github => format_report_github(report, rules).map_err(str::to_owned),
        CodeScanReportFormat::Sarif => {
            format_report_sarif(report, rules, env!("CARGO_PKG_VERSION"))
        }
    }?;
    let mut notes = coverage_notes(report);
    if matches!(
        format,
        CodeScanReportFormat::Markdown | CodeScanReportFormat::Review
    ) {
        notes.rule_note = rule_note(report, |sample| format!("- {}", code_span(sample)));
        notes.skipped_note = skipped_note(report, code_span);
    }
    let gaps = notes
        .file_note()
        .into_iter()
        .chain(notes.rule_note)
        .collect::<Vec<_>>()
        .join("\n");
    let notes: Vec<_> = [
        ("warning", Some(gaps).filter(|note| !note.is_empty())),
        ("note", notes.skipped_note),
    ]
    .into_iter()
    .filter_map(|(level, note)| Some((level, note?)))
    .collect();
    if notes.is_empty() {
        return Ok(output);
    }
    match format {
        CodeScanReportFormat::Json => Ok(output),
        CodeScanReportFormat::Sarif => {
            let mut sarif: serde_json::Value = serde_json::from_str(&output)
                .map_err(|error| format!("Couldn't parse SARIF report: {error}"))?;
            sarif["runs"][0]["invocations"] = serde_json::json!([{
                "executionSuccessful": true,
                "toolExecutionNotifications": notes
                    .iter()
                    .map(|(level, note)| serde_json::json!({ "level": level, "message": { "text": note } }))
                    .collect::<Vec<_>>()
            }]);
            json_pretty(&sarif).map_err(|error| format!("Couldn't serialize SARIF report: {error}"))
        }
        CodeScanReportFormat::Github => {
            let mut commands = String::new();
            for (level, note) in notes {
                let command = if level == "note" { "notice" } else { level };
                let _ = writeln!(commands, "::{command}::{}", escape_github_data(&note));
            }
            Ok(commands + &output)
        }
        _ => {
            let mut output = output;
            for (_, note) in notes {
                let _ = writeln!(output, "\n{note}");
            }
            Ok(output)
        }
    }
}

pub(crate) struct CoverageNotes {
    pub(crate) file_count: usize,
    pub(crate) file_reasons: String,
    pub(crate) rule_note: Option<String>,
    pub(crate) skipped_note: Option<String>,
}

impl CoverageNotes {
    pub(crate) fn file_reason(reason: Refusal) -> &'static str {
        match reason {
            Refusal::NotListed => "file is outside the audit listing",
            Refusal::TooLarge => "file exceeds the size limit",
            Refusal::NotText => "file is not text",
            Refusal::BudgetSpent => "read budget exhausted",
            Refusal::AlreadyAnswered => "input was already requested",
            Refusal::Unavailable => "required input was unavailable",
        }
    }

    pub(crate) fn file_note(&self) -> Option<String> {
        (self.file_count > 0).then(|| {
            format!(
                "Code Scan coverage incomplete. Affected inputs ({}): {}.",
                self.file_count, self.file_reasons
            )
        })
    }
}

pub(crate) fn coverage_notes(report: &CodeScanReport) -> CoverageNotes {
    let mut counts = BTreeMap::new();
    for entry in &report.coverage {
        *counts
            .entry(CoverageNotes::file_reason(entry.reason))
            .or_insert(0) += 1;
    }
    CoverageNotes {
        file_count: report.coverage.len(),
        file_reasons: counts
            .into_iter()
            .map(|(reason, count)| format!("{reason} ({count})"))
            .collect::<Vec<_>>()
            .join(", "),
        rule_note: rule_note(report, escape_terminal_text),
        skipped_note: skipped_note(report, escape_terminal_text),
    }
}

/// Name the paths that no rule saw, which leaves the scan complete but smaller.
fn skipped_note(report: &CodeScanReport, show: fn(&str) -> String) -> Option<String> {
    let scopes = &report.skipped_scopes;
    let committed = named_paths(&scopes.committed_paths, show).map(|paths| {
        format!("Code Scan doesn't read dependency, build and editor folders, nested repositories or links. Committed paths it skipped {paths}.")
    });
    let libraries = named_paths(&scopes.library_files, show).map(|paths| {
        format!("Code Scan doesn't analyze a file that looks like a bundled library or minified code. Files it skipped {paths}.")
    });
    let notes: Vec<_> = committed.into_iter().chain(libraries).collect();
    (!notes.is_empty()).then(|| notes.join("\n"))
}

fn named_paths(paths: &[String], show: fn(&str) -> String) -> Option<String> {
    let count = paths.len();
    if count == 0 {
        return None;
    }
    let names: Vec<_> = paths
        .iter()
        .take(MAX_SKIPPED_SAMPLE_NAMES)
        .map(|path| show(path))
        .collect();
    let more = match count - names.len() {
        0 => String::new(),
        more => format!(", and {more} more that the JSON report lists"),
    };
    Some(format!("({count}): {}{more}", names.join(", ")))
}

fn rule_note(report: &CodeScanReport, sample_line: fn(&str) -> String) -> Option<String> {
    report
        .skipped_scopes
        .rule_blocks_skipped
        .filter(|&count| count > 0)
        .map(|count| {
            format!(
                "Rules analysis incomplete. Skipped rules constructs: {count}.\n{}",
                report
                    .skipped_scopes
                    .rule_samples
                    .as_deref()
                    .unwrap_or_default()
                    .iter()
                    .map(|sample| sample_line(sample))
                    .collect::<Vec<_>>()
                    .join("\n")
            )
        })
}

fn sarif_level(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical | Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low => "note",
    }
}

/// The path as a relative URI reference, so that no character in a name changes which file it names.
pub(crate) fn artifact_uri(path: &str) -> String {
    use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
    // Unreserved characters and the separators, without the colon that would start a scheme.
    const ESCAPED: &AsciiSet = &NON_ALPHANUMERIC
        .remove(b'-')
        .remove(b'.')
        .remove(b'_')
        .remove(b'~')
        .remove(b'/')
        .remove(b'(')
        .remove(b')')
        .remove(b'@');
    utf8_percent_encode(path, ESCAPED).to_string()
}

/// SARIF 2.1.0 with one rule per check id and one result per occurrence.
/// The CLI adds fingerprints, baseline state, and suppressions on top.
fn format_report_sarif(
    report: &CodeScanReport,
    info: &EngineInfo,
    version: &str,
) -> Result<String, String> {
    let mut rules: Vec<serde_json::Value> = Vec::new();
    let mut rule_index: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    let mut results: Vec<serde_json::Value> = Vec::new();
    for issue in &report.issues {
        let index = match rule_index.get(&issue.check_id) {
            Some(index) => *index,
            None => {
                rules.push(serde_json::json!({
                    "id": issue.check_id,
                    "name": issue.title,
                    "shortDescription": { "text": issue.title },
                    "fullDescription": { "text": issue.description },
                    "defaultConfiguration": { "level": sarif_level(issue.severity) },
                    "properties": {
                        "category": code_issue_category(issue, info)?.key(),
                    },
                }));
                rule_index.insert(issue.check_id.clone(), rules.len() - 1);
                rules.len() - 1
            }
        };
        let mut message = issue.description.clone();
        if let Some(likely_fix) = &issue.likely_fix {
            message.push_str(" Best first fix: ");
            message.push_str(likely_fix);
        }
        results.push(serde_json::json!({
            "ruleId": issue.check_id,
            "ruleIndex": index,
            "level": sarif_level(issue.severity),
            "message": { "text": message },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": { "uri": artifact_uri(&issue.relative_path), "uriBaseId": "%SRCROOT%" },
                    "region": { "startLine": issue.line.unwrap_or(1) }
                }
            }],
            "properties": {
                "severity": issue.severity.as_str(),
                "confidence": serde_json::to_value(issue.confidence).unwrap_or(serde_json::Value::Null),
            },
        }));
    }
    json_pretty(&serde_json::json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": { "driver": {
                "name": "SiteCMD Code Scan",
                "version": version,
                "informationUri": "https://sitecmd.com",
                "rules": rules,
            } },
            "results": results,
        }],
    }))
    .map_err(|error| format!("Couldn't serialize SARIF report: {error}"))
}

fn scan_report_labels() -> (&'static str, &'static str, &'static str, &'static str) {
    (
        "SiteCMD Code Scan",
        "code issues",
        "SiteCMD Code Scan Report",
        "SiteCMD Code Scan Review",
    )
}

pub(crate) fn escape_terminal_text(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for character in text.chars() {
        if is_bidi_control(character) {
            continue;
        }
        if character.is_control() {
            escaped.extend(character.escape_default());
        } else {
            push_displayed(&mut escaped, character);
        }
    }
    escaped
}

/// A Markdown code span with a fence that no backtick run in the text can close.
pub(crate) fn code_span(text: &str) -> String {
    let text = escape_terminal_text(text);
    let longest = text.split(|character| character != '`').map(str::len).max();
    match longest.unwrap_or(0) {
        0 => format!("`{text}`"),
        run => {
            let fence = "`".repeat(run + 1);
            format!("{fence} {text} {fence}")
        }
    }
}

fn format_report_summary(
    report: &CodeScanReport,
    rules: &EngineInfo,
    project_path: &Path,
) -> Result<String, &'static str> {
    let (summary_title, empty_label, _, _) = scan_report_labels();
    let mut output = String::new();
    let _ = writeln!(
        output,
        "{} - {}",
        summary_title,
        escape_terminal_text(&project_path.to_string_lossy())
    );
    let _ = writeln!(
        output,
        "Checked: {}",
        escape_terminal_text(&report.checked_at)
    );
    if let Some(framework) = &report.framework {
        let _ = writeln!(output, "Framework: {}", escape_terminal_text(framework));
    }
    let _ = writeln!(
        output,
        "Issues: {} total | critical {} | high {} | medium {} | low {}",
        report.issue_count,
        report.critical_count,
        report.high_count,
        report.medium_count,
        report.low_count
    );

    if report.issues.is_empty() {
        let _ = writeln!(output, "\nNo {} detected.", empty_label);
        return Ok(output);
    }

    for severity in [
        Severity::Critical,
        Severity::High,
        Severity::Medium,
        Severity::Low,
    ] {
        let issues = issues_for_severity(report, &severity);
        if issues.is_empty() {
            continue;
        }
        let _ = writeln!(output, "\n{} ({})", severity.label(), issues.len());
        for issue in issues {
            let _ = writeln!(
                output,
                "- [{}] {} - {}{}",
                code_issue_category(issue, rules)?.label(),
                escape_terminal_text(&issue.title),
                escape_terminal_text(&issue.relative_path),
                issue
                    .line
                    .map(|line| format!(":{}", line))
                    .unwrap_or_default()
            );
        }
    }

    Ok(output)
}

fn format_report_markdown(
    report: &CodeScanReport,
    rules: &EngineInfo,
    project_path: &Path,
) -> Result<String, &'static str> {
    let (_, empty_label, markdown_title, _) = scan_report_labels();
    let mut output = String::new();
    let _ = writeln!(output, "# {}", markdown_title);
    let _ = writeln!(output);
    let _ = writeln!(
        output,
        "- Project: {}",
        code_span(&project_path.to_string_lossy())
    );
    let _ = writeln!(output, "- Checked: {}", code_span(&report.checked_at));
    if let Some(framework) = &report.framework {
        let _ = writeln!(output, "- Framework: {}", code_span(framework));
    }
    let _ = writeln!(output, "- Total issues: `{}`", report.issue_count);
    let _ = writeln!(output);
    let _ = writeln!(output, "| Severity | Count |");
    let _ = writeln!(output, "| --- | ---: |");
    let _ = writeln!(output, "| Critical | {} |", report.critical_count);
    let _ = writeln!(output, "| High | {} |", report.high_count);
    let _ = writeln!(output, "| Medium | {} |", report.medium_count);
    let _ = writeln!(output, "| Low | {} |", report.low_count);

    if report.issues.is_empty() {
        let _ = writeln!(output, "\nNo {} detected.", empty_label);
        return Ok(output);
    }

    for severity in [
        Severity::Critical,
        Severity::High,
        Severity::Medium,
        Severity::Low,
    ] {
        let issues = issues_for_severity(report, &severity);
        if issues.is_empty() {
            continue;
        }
        let _ = writeln!(output, "\n## {} ({})", severity.label(), issues.len());
        for issue in issues {
            let _ = writeln!(output, "\n### {}", escape_terminal_text(&issue.title));
            let _ = writeln!(
                output,
                "- Category: {}",
                code_issue_category(issue, rules)?.label()
            );
            let _ = writeln!(
                output,
                "- File: {}{}",
                code_span(&issue.relative_path),
                issue
                    .line
                    .map(|line| format!(" (line {})", line))
                    .unwrap_or_default()
            );
            let _ = writeln!(
                output,
                "- Why this matters: {}",
                escape_terminal_text(&issue.description)
            );
            if let Some(evidence) = &issue.evidence {
                let _ = writeln!(output, "- Evidence: {}", escape_terminal_text(evidence));
            }
            if let Some(why_now) = &issue.why_now {
                let _ = writeln!(output, "- Why now: {}", escape_terminal_text(why_now));
            }
            if let Some(likely_fix) = &issue.likely_fix {
                let _ = writeln!(
                    output,
                    "- Suggested fix: {}",
                    escape_terminal_text(likely_fix)
                );
            }
            if let Some(verify_hint) = &issue.verify_hint {
                let _ = writeln!(output, "- Verify: {}", escape_terminal_text(verify_hint));
            }
        }
    }

    Ok(output)
}

fn format_report_review(
    report: &CodeScanReport,
    rules: &EngineInfo,
    project_path: &Path,
) -> Result<String, &'static str> {
    let (_, empty_label, _, review_title) = scan_report_labels();
    let mut output = String::new();
    let _ = writeln!(output, "# {}", review_title);
    let _ = writeln!(output);
    let _ = writeln!(
        output,
        "- Project: {}",
        code_span(&project_path.to_string_lossy())
    );
    let _ = writeln!(output, "- Checked: {}", code_span(&report.checked_at));
    if let Some(framework) = &report.framework {
        let _ = writeln!(output, "- Framework: {}", code_span(framework));
    }
    let _ = writeln!(output, "- Findings: `{}` total", report.issue_count);
    let _ = writeln!(output);
    let _ = writeln!(output, "| Severity | Count |");
    let _ = writeln!(output, "| --- | ---: |");
    let _ = writeln!(output, "| Critical | {} |", report.critical_count);
    let _ = writeln!(output, "| High | {} |", report.high_count);
    let _ = writeln!(output, "| Medium | {} |", report.medium_count);
    let _ = writeln!(output, "| Low | {} |", report.low_count);

    if report.issues.is_empty() {
        let _ = writeln!(output, "\nNo {} detected.", empty_label);
        return Ok(output);
    }

    let _ = writeln!(output, "\n## Findings");
    for severity in [
        Severity::Critical,
        Severity::High,
        Severity::Medium,
        Severity::Low,
    ] {
        let issues = issues_for_severity(report, &severity);
        if issues.is_empty() {
            continue;
        }
        let _ = writeln!(output, "\n### {} ({})", severity.label(), issues.len());
        for issue in issues {
            let _ = writeln!(output, "\n#### {}", escape_terminal_text(&issue.title));
            let _ = writeln!(
                output,
                "- Category: {}",
                code_issue_category(issue, rules)?.label()
            );
            let _ = writeln!(output, "- Location: {}", code_span(&file_location(issue)));
            let _ = writeln!(
                output,
                "- Why it matters: {}",
                escape_terminal_text(&issue.description)
            );
            if let Some(evidence) = &issue.evidence {
                let _ = writeln!(output, "- Evidence: {}", escape_terminal_text(evidence));
            }
            if let Some(why_now) = &issue.why_now {
                let _ = writeln!(output, "- Why now: {}", escape_terminal_text(why_now));
            }
            if let Some(likely_fix) = &issue.likely_fix {
                let _ = writeln!(
                    output,
                    "- Best first fix: {}",
                    escape_terminal_text(likely_fix)
                );
            }
            if let Some(verify_hint) = &issue.verify_hint {
                let _ = writeln!(output, "- Verify: {}", escape_terminal_text(verify_hint));
            }
        }
    }

    Ok(output)
}

fn format_report_github(
    report: &CodeScanReport,
    rules: &EngineInfo,
) -> Result<String, &'static str> {
    if report.issues.is_empty() {
        return Ok(String::new());
    }

    let mut output = String::new();
    for issue in &report.issues {
        let level = match issue.severity {
            Severity::Critical | Severity::High => "error",
            Severity::Medium => "warning",
            Severity::Low => "notice",
        };
        let location = file_location(issue);
        let category = code_issue_category(issue, rules)?.label();
        let mut message_parts = vec![
            format!("[{category}] {}", issue.title),
            issue.description.clone(),
        ];
        if let Some(evidence) = &issue.evidence {
            message_parts.push(format!("Evidence: {}", evidence));
        }
        if let Some(likely_fix) = &issue.likely_fix {
            message_parts.push(format!("Best first fix: {}", likely_fix));
        }
        if let Some(verify_hint) = &issue.verify_hint {
            message_parts.push(format!("Verify: {}", verify_hint));
        }
        let message = escape_github_data(&message_parts.join(" "));
        let title =
            escape_github_property(&format!("SiteCMD {} [{category}]", issue.severity.label()));
        let file = escape_github_property(&issue.relative_path);
        let line = issue.line.unwrap_or(1);
        let _ = writeln!(
            output,
            "::{} file={},line={},title={}::{}",
            level, file, line, title, message
        );
        let _ = writeln!(
            output,
            "::notice file={},line={},title={}::{}",
            file,
            line,
            escape_github_property("SiteCMD location"),
            escape_github_data(location.as_str())
        );
    }
    Ok(output)
}

fn issues_for_severity<'a>(report: &'a CodeScanReport, severity: &Severity) -> Vec<&'a CodeIssue> {
    report
        .issues
        .iter()
        .filter(|issue| &issue.severity == severity)
        .collect()
}

fn file_location(issue: &CodeIssue) -> String {
    match issue.line {
        Some(line) => format!("{}:{}", issue.relative_path, line),
        None => issue.relative_path.clone(),
    }
}

fn escape_github_property(value: &str) -> String {
    clean_lines(value)
        .replace('%', "%25")
        .replace('\n', "%0A")
        .replace(':', "%3A")
        .replace(',', "%2C")
}

fn escape_github_data(value: &str) -> String {
    clean_lines(value).replace('%', "%25").replace('\n', "%0A")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};
    use sitecmd_protocol::engine_abi::ENGINE_ABI_VERSION;
    use sitecmd_protocol::skipped_scopes::CodeScanSkippedScopes;

    const SAMPLE: &str = "firestore.rules:3:7: unsupported match";
    const NOTE: &str =
        "Rules analysis incomplete. Skipped rules constructs: 2.\nfirestore.rules:3:7: unsupported match";

    fn report(skipped: Option<usize>) -> CodeScanReport {
        CodeScanReport {
            checked_at: "2026-11-23T00:00:00Z".into(),
            framework: None,
            issue_count: 0,
            critical_count: 0,
            high_count: 0,
            medium_count: 0,
            low_count: 0,
            issues: Vec::new(),
            coverage: Vec::new(),
            skipped_scopes: CodeScanSkippedScopes {
                rule_blocks_skipped: skipped,
                rule_samples: skipped.map(|_| vec![SAMPLE.into()]),
                ..CodeScanSkippedScopes::default()
            },
        }
    }

    fn rules() -> EngineInfo {
        EngineInfo {
            module_version: "fixture".into(),
            abi_version: ENGINE_ABI_VERSION,
            manifest_digest: "0000000000000000".try_into().unwrap(),
            code_rules: Vec::new(),
            local_checks: Vec::new(),
        }
    }

    fn render(format: CodeScanReportFormat, skipped: Option<usize>) -> String {
        format_report(&report(skipped), &rules(), Path::new("project"), format).unwrap()
    }

    #[test]
    fn each_report_format_publishes_incomplete_rules_analysis() {
        use CodeScanReportFormat::*;
        for &(format, name) in CodeScanReportFormat::ALL {
            let report = render(format, Some(2));
            match format {
                Json => {
                    let json: Value = serde_json::from_str(&report).unwrap();
                    assert_eq!(json["skippedScopes"]["ruleBlocksSkipped"], 2);
                    assert_eq!(json["skippedScopes"]["ruleSamples"], json!([SAMPLE]));
                    assert!(!report.contains("Rules analysis incomplete"), "{name}");
                }
                Sarif => {
                    let sarif: Value = serde_json::from_str(&report).unwrap();
                    assert_eq!(
                        sarif["runs"][0]["invocations"],
                        json!([{
                            "executionSuccessful": true,
                            "toolExecutionNotifications": [
                                { "level": "warning", "message": { "text": NOTE } }
                            ]
                        }])
                    );
                }
                Github => {
                    assert_eq!(
                        report,
                        "::warning::Rules analysis incomplete. Skipped rules constructs: 2.%0Afirestore.rules:3:7: unsupported match\n"
                    );
                }
                Summary => assert!(report.ends_with(&format!("\n{NOTE}\n")), "{name}"),
                Markdown | Review => {
                    let note = NOTE.replace(SAMPLE, &format!("- `{SAMPLE}`"));
                    assert!(report.ends_with(&format!("\n{note}\n")), "{name}");
                }
            }
        }
    }

    #[test]
    fn each_report_format_names_the_committed_paths_it_skipped() {
        // Bug: Code in a committed `build` folder was never read, and no report said so.
        use CodeScanReportFormat::*;
        let mut report = report(None);
        let paths: Vec<_> = (10..23).map(|index| format!("build-{index}")).collect();
        report.skipped_scopes.committed_paths = paths.clone();
        for &(format, name) in CodeScanReportFormat::ALL {
            let text = format_report(&report, &rules(), Path::new("project"), format).unwrap();
            assert!(text.contains("build-21"), "{name}: {text}");
            match format {
                Json => {
                    let json: Value = serde_json::from_str(&text).unwrap();
                    assert_eq!(json["skippedScopes"]["committedPaths"], json!(paths));
                }
                Sarif => {
                    let sarif: Value = serde_json::from_str(&text).unwrap();
                    let notes = &sarif["runs"][0]["invocations"][0]["toolExecutionNotifications"];
                    assert_eq!(notes[0]["level"], "note");
                }
                Github => assert!(
                    text.starts_with("::notice::Code Scan doesn't read"),
                    "{text}"
                ),
                Markdown | Review => assert!(text.contains("`build-10`, "), "{text}"),
                Summary => assert!(text.contains("(13): build-10, "), "{text}"),
            }
            assert_eq!(
                text.contains("and 1 more that the JSON report lists."),
                format != Json,
                "{name}"
            );
        }
        assert!(!render(Summary, None).contains("Code Scan doesn't read"));
    }

    #[test]
    fn each_report_format_names_the_files_that_look_like_a_library() {
        // Bug: One long line made the module drop a source file, and no report said so.
        for &(format, name) in CodeScanReportFormat::ALL {
            let mut report = report(None);
            report.skipped_scopes.library_files = vec!["src/padded.ts".into()];
            let text = format_report(&report, &rules(), Path::new("project"), format).unwrap();
            assert!(text.contains("src/padded.ts"), "{name}: {text}");
        }
    }

    #[test]
    fn a_sarif_location_names_the_file_that_was_scanned() {
        // Bug: `a:b.ts` read as a URI with a scheme, and `%2e%2e` or `#` led to another file.
        assert_eq!(artifact_uri("app/(site)/a b.ts"), "app/(site)/a%20b.ts");
        assert_eq!(artifact_uri("a:b#%2e?\\c.ts"), "a%3Ab%23%252e%3F%5Cc.ts");
        assert_eq!(artifact_uri("caf\u{e9}.ts"), "caf%C3%A9.ts");
    }

    #[test]
    fn a_file_name_cannot_leave_its_code_span_or_start_a_workflow_command() {
        // Bug: A backtick in a path ends the code span, and `##[` in a path is a runner command.
        assert_eq!(code_span("src/a.ts"), "`src/a.ts`");
        assert_eq!(code_span("a`b"), "`` a`b ``");
        assert_eq!(code_span("``![x](y)`"), "``` ``![x](y)` ```");
        assert_eq!(escape_terminal_text("a ##[error]b"), "a ## [error]b");
        assert_eq!(escape_terminal_text(" ::error::b"), " : :error::b");
        assert_eq!(escape_terminal_text("std::process"), "std::process");
    }

    #[test]
    fn no_report_format_warns_when_zero_rules_blocks_were_skipped() {
        for &(format, name) in CodeScanReportFormat::ALL {
            let report = render(format, Some(0));
            assert!(!report.contains("Rules analysis incomplete"), "{name}");
            if format != CodeScanReportFormat::Json {
                assert_eq!(report, render(format, None), "{name}");
            }
        }
    }
}
