//! sitecmd fix command
//!
//! Reads the last scan result from `.sitecmd/last-scan.json` and outputs
//! fix text for failing issues: the module's AI-ready prompt for local
//! findings, ranked by severity, and Connect's fix guide for hosted
//! findings, ranked by severity.

use sitecmd_protocol::engine_abi::FixTextTarget;

use crate::cli::impact::{self, Applicability};
use crate::core::fixes::one_fix_text;
use crate::core::scan_types::ScanResult;
use crate::core::scan_types::{Category, CheckResult};

use super::hosted::report::{clean, Artifact, Finding, Report};
use super::hosted::{self, FixGuide, PlatformGuide};
use crate::terminal_text::clean_lines;

const NO_GUIDE: &str = "SiteCMD doesn't have fix text for this check yet.";
const GUIDE_RETRY: &str =
    "SiteCMD couldn't fetch fix text. Check your sign-in and try `sitecmd fix` again.";
const DEVELOPER_STEPS: &str = "The details";
pub(super) const REFRESH_CACHE: &str = "Run `sitecmd scan` to refresh the cache.";

enum FixScan {
    Hosted(Box<Artifact>),
    Local(Box<ScanResult>),
}

enum FindingData<'a> {
    Local(&'a CheckResult),
    Hosted(&'a Report, &'a Finding),
}

struct FixIssue<'a> {
    data: FindingData<'a>,
    id: &'a str,
    category: Option<Category>,
    applicability: Applicability,
}

impl FixIssue<'_> {
    async fn prompt(&self, url: &str, stack: Option<&serde_json::Value>) -> Result<String, String> {
        match self.data {
            FindingData::Local(issue) => local_prompt_with(issue, url, stack, one_fix_text),
            FindingData::Hosted(report, issue) => Ok(hosted_text(report, issue).await),
        }
    }
}

fn local_prompt_with(
    issue: &CheckResult,
    url: &str,
    stack: Option<&serde_json::Value>,
    module: impl FnOnce(FixTextTarget) -> Result<String, String>,
) -> Result<String, String> {
    module(FixTextTarget::Web {
        issue: Box::new(issue.clone()),
        url: url.into(),
        detected_stack: stack.cloned(),
    })
    .map(|prompt| clean_lines(&prompt))
}

async fn hosted_text(report: &Report, issue: &Finding) -> String {
    let body = match hosted::fix_guide(report, &issue.check_id).await {
        Ok(Some(guide)) => guide_text(&guide),
        Ok(None) => NO_GUIDE.into(),
        Err(_) => GUIDE_RETRY.into(),
    };
    format!("{} - {}\n\n{body}", issue.check_id, clean(&issue.title))
}

/// Render the lead, owner steps, then general and platform developer steps.
fn guide_text(guide: &FixGuide) -> String {
    let mut blocks: Vec<_> = guide
        .lead
        .iter()
        .map(|lead| clean_lines(lead))
        .filter(|lead| !lead.trim().is_empty())
        .collect();
    let plain = numbered(&guide.plain);
    let has_plain = !plain.is_empty();
    if has_plain {
        blocks.push(plain);
    }
    if !guide.plain_only {
        let general = numbered(&guide.steps);
        let platforms: Vec<_> = guide.platforms.iter().filter_map(platform_text).collect();
        if has_plain && (!general.is_empty() || !platforms.is_empty()) {
            blocks.push(DEVELOPER_STEPS.into());
        }
        if !general.is_empty() {
            blocks.push(general);
        }
        blocks.extend(platforms);
    }
    if blocks.is_empty() {
        return NO_GUIDE.into();
    }
    blocks.join("\n\n")
}

fn platform_text(platform: &PlatformGuide) -> Option<String> {
    let steps = numbered(&platform.steps);
    if steps.is_empty() {
        return None;
    }
    let heading = platform
        .display_name
        .as_deref()
        .map(clean)
        .filter(|name| !name.trim().is_empty())
        .unwrap_or_else(|| clean(platform_name(&platform.key)));
    Some(format!("{heading}\n\n{steps}"))
}

fn platform_name(key: &str) -> &str {
    match key {
        "next" => "Next.js",
        "nuxt" => "Nuxt",
        "wordpress" => "WordPress",
        "vercel" => "Vercel",
        "netlify" => "Netlify",
        "express" => "Express",
        "django" => "Django",
        "rails" => "Ruby on Rails",
        "fastify" => "Fastify",
        "vite" => "Vite",
        _ => key,
    }
}

fn numbered(steps: &[String]) -> String {
    let lines: Vec<_> = steps
        .iter()
        .map(|step| clean_lines(step))
        .filter(|step| !step.trim().is_empty())
        .enumerate()
        .map(|(index, step)| format!("{}. {step}", index + 1))
        .collect();
    lines.join("\n")
}

impl FixScan {
    fn parse(contents: &str) -> Result<Self, String> {
        match serde_json::from_str(contents) {
            Ok(hosted) => Ok(Self::Hosted(hosted)),
            Err(hosted_error) => serde_json::from_str(contents).map(Self::Local).map_err(|local_error| {
                clean(&format!("Failed to parse last-scan.json. Hosted scan: {hosted_error}. Local scan: {local_error}. {REFRESH_CACHE}"))
            }),
        }
    }

    fn issues(&self) -> Vec<FixIssue<'_>> {
        match self {
            Self::Local(scan) => impact::rank_issues(&scan.issues, scan.detected_stack.as_ref())
                .into_iter()
                .map(|row| FixIssue {
                    data: FindingData::Local(row.issue),
                    id: &row.issue.check_id,
                    category: row.issue.category,
                    applicability: row.applicability,
                })
                .collect(),
            Self::Hosted(artifact) => {
                let mut issues: Vec<_> = artifact.hosted.issues.iter().collect();
                issues.sort_by_key(|issue| issue.severity.sort_rank());
                issues
                    .into_iter()
                    .map(|issue| FixIssue {
                        data: FindingData::Hosted(&artifact.hosted, issue),
                        id: &issue.check_id,
                        category: issue.category,
                        applicability: impact::classify_applicability(&issue.check_id, None),
                    })
                    .collect()
            }
        }
    }

    fn context(&self) -> (&str, Option<&serde_json::Value>) {
        match self {
            Self::Local(scan) => (&scan.url, scan.detected_stack.as_ref()),
            Self::Hosted(artifact) => (artifact.hosted.url.as_str(), None),
        }
    }
}

pub struct FixArgs {
    pub all: bool,
    pub id: Option<String>,
    pub type_filter: Option<String>,
    pub category: Option<Category>,
}

fn filtered<'a, 'b>(
    ranked: &'b [FixIssue<'a>],
    applicability: Option<&Applicability>,
    category: Option<Category>,
) -> Vec<&'b FixIssue<'a>> {
    ranked
        .iter()
        .filter(|ranked| {
            applicability.is_none_or(|value| ranked.applicability == *value)
                && category.is_none_or(|value| ranked.category == Some(value))
        })
        .collect()
}

fn read_scan(sitecmd_dir: &std::path::Path) -> Result<FixScan, String> {
    let contents = super::saved_scan::read(sitecmd_dir)?
        .ok_or_else(|| "No scan data. Run `sitecmd scan` first.".to_string())?;

    FixScan::parse(&contents)
}

/// Run the fix subcommand.
///
/// Reads `.sitecmd/last-scan.json`, ranks issues by impact, applies any
/// filters, and prints fix text to stdout.
pub async fn run(args: FixArgs) -> Result<(), String> {
    let sitecmd_dir = crate::cli::find_config_dir()
        .ok_or_else(|| "No .sitecmd/ directory found. Run `sitecmd init` first.".to_string())?;

    let scan = read_scan(&sitecmd_dir)?;

    let ranked = scan.issues();
    let (url, detected_stack) = scan.context();

    if ranked.is_empty() {
        println!("No issues found.");
        return Ok(());
    }

    if let Some(ref check_id) = args.id {
        let found = ranked.iter().find(|r| r.id == check_id);

        let ri = found
            .ok_or("--id must name a failing check. Run `sitecmd scan` to see current issues.")?;

        let prompt = ri.prompt(url, detected_stack).await?;
        println!("{}", prompt);
        println!("\n---\nFix applied? Run `sitecmd scan --diff` to verify.");
        return Ok(());
    }

    let type_filter: Option<Applicability> = match args.type_filter.as_deref() {
        Some("code") => Some(Applicability::Code),
        Some("config") => Some(Applicability::Config),
        Some("content") => Some(Applicability::Content),
        Some(_) => return Err("--type must be code, config, or content.".into()),
        None => None,
    };

    let filtered = filtered(&ranked, type_filter.as_ref(), args.category);

    if filtered.is_empty() {
        println!("No issues match the given filters.");
        return Ok(());
    }

    let divider = "=".repeat(72);

    if args.all {
        // Print ALL matching prompts separated by dividers
        for (i, ri) in filtered.iter().enumerate() {
            if i > 0 {
                println!("\n{}\n", divider);
            }
            let prompt = ri.prompt(url, detected_stack).await?;
            println!("{}", prompt);
        }
    } else {
        let top = &filtered[0];
        let prompt = top.prompt(url, detected_stack).await?;
        println!("{}", prompt);

        let remaining = filtered.len() - 1;
        if remaining > 0 {
            eprintln!(
                "{} more issue{} available. Use `sitecmd fix --all` to see all.",
                remaining,
                if remaining == 1 { "" } else { "s" }
            );
        }
    }

    println!("\n---\nFix applied? Run `sitecmd scan --diff` to verify.");

    Ok(())
}

#[cfg(any(test, feature = "test-support"))]
pub struct FixScanHarness(FixScan);

#[cfg(any(test, feature = "test-support"))]
impl FixScanHarness {
    pub fn parse(contents: &str) -> Result<Self, String> {
        FixScan::parse(contents).map(Self)
    }

    pub fn first_prompt_with(
        &self,
        module: impl FnOnce(FixTextTarget) -> Result<String, String>,
    ) -> Result<String, String> {
        let (url, stack) = self.0.context();
        let FindingData::Local(issue) = self.0.issues()[0].data else {
            return Err("Hosted fix text requires a SiteCMD service request.".into());
        };
        local_prompt_with(issue, url, stack, module)
    }

    pub fn first_prompt(&self) -> Result<String, String> {
        self.first_prompt_with(one_fix_text)
    }
}

#[cfg(test)]
mod tests {
    use super::{run, FixArgs};

    #[cfg(unix)]
    #[test]
    fn fix_refuses_a_linked_scan_cache() {
        let dir = tempfile::tempdir().unwrap();
        let fixture = dir.path().join("fixture.json");
        std::fs::write(&fixture, "{}").unwrap();
        std::os::unix::fs::symlink(fixture, dir.path().join("last-scan.json")).unwrap();
        let Err(error) = super::read_scan(dir.path()) else {
            panic!("accepted a linked scan cache");
        };
        assert!(error.contains("refused unsafe"), "{error}");
    }

    #[test]
    fn incompatible_cache_explains_how_to_refresh_it() {
        // An old cache fails to parse without saying how to replace it.
        let error = match super::FixScan::parse(&serde_json::json!({
            "url": "https://example.com", "mode": "live", "scanType": "health",
            "categories": [{"category": "compliance", "issuesTotal": 1,
                "issuesCritical": 0, "issuesHigh": 1, "issuesMedium": 0, "issuesLow": 0, "issuesPassed": 0}],
            "issues": [], "durationMs": 1, "timestamp": "2026-11-14T00:00:00Z"
        }).to_string()) {
            Ok(_) => panic!("an old category must not parse"),
            Err(error) => error,
        };
        assert!(error.contains("unknown variant"));
        assert!(error.contains("last-scan.json"));
        assert!(error.contains("Run `sitecmd scan`"));
    }

    #[test]
    fn fix_category_keeps_only_that_category() {
        // fix --category matches by name fragment instead of the category key.
        let scan = super::FixScan::parse(
            &serde_json::json!({
                "url": "https://example.com", "mode": "live", "scanType": "health",
                "categories": [], "durationMs": 1, "timestamp": "2026-11-14T00:00:00Z",
                "issues": [
                    {"checkId": "security.dns.spf", "category": "email", "title": "SPF",
                        "description": "", "status": "fail", "severity": "high"},
                    {"checkId": "security.csp", "category": "security", "title": "CSP",
                        "description": "", "status": "fail", "severity": "high"}
                ]
            })
            .to_string(),
        )
        .unwrap();
        let ranked = scan.issues();
        let email = Some(crate::core::scan_types::Category::Email);
        let selected = super::filtered(&ranked, None, email);
        assert_eq!(selected.len(), 1);
        assert_eq!(selected[0].id, "security.dns.spf");
        let applicability = selected[0].applicability.clone();
        let excluded_applicability = match applicability {
            crate::cli::impact::Applicability::Code => crate::cli::impact::Applicability::Config,
            _ => crate::cli::impact::Applicability::Code,
        };
        assert_eq!(
            super::filtered(&ranked, Some(&applicability), email).len(),
            1
        );
        assert!(super::filtered(&ranked, Some(&excluded_applicability), email).is_empty());
        assert_eq!(super::filtered(&ranked, None, None).len(), 2);
    }

    #[test]
    fn standin_prints_fix_text_for_a_synthetic_local_finding() {
        // The local fix command can discard the module's text or send the wrong finding context.
        let scan = super::FixScanHarness::parse(r#"{
            "url":"http://localhost:8080/","mode":"predeploy","scanType":"health","categories":[],"detectedStack":{"framework":"Fixture"},
            "issues":[{"checkId":"standin.rule","category":"reliability","status":"fail","severity":"low",
                "title":"Sample finding","description":"Fixture"}],
            "durationMs":0,"timestamp":"2026-01-01T00:00:00Z"
        }"#).unwrap();
        let text = scan
            .first_prompt_with(|target| {
                let super::FixTextTarget::Web {
                    issue,
                    url,
                    detected_stack,
                } = target
                else {
                    panic!("expected a local finding");
                };
                assert_eq!(issue.check_id, "standin.rule");
                assert_eq!(url, "http://localhost:8080/");
                assert_eq!(detected_stack.unwrap()["framework"], "Fixture");
                Ok("Fixture fix text".into())
            })
            .unwrap();
        assert_eq!(text, "Fixture fix text");
        assert_eq!(
            scan.first_prompt().unwrap(),
            "Synthetic module guidance for Sample finding"
        );
    }

    #[test]
    fn a_saved_finding_cannot_drive_the_terminal() {
        // Bug: A crafted last-scan.json puts escape sequences into the printed fix prompt.
        let mut scan = serde_json::json!({
            "url": "http://localhost:8080/", "mode": "predeploy", "scanType": "health",
            "categories": [], "durationMs": 0, "timestamp": "2026-01-01T00:00:00Z",
            "issues": [{"checkId": "standin.rule", "category": "reliability", "status": "fail",
                "severity": "low", "title": "Sample\u{1b}]52;c;x\u{7}\u{202e}", "description": ""}]
        });
        let parsed = super::FixScan::parse(&scan.to_string()).unwrap();
        let super::FixScan::Local(local) = &parsed else {
            panic!("read a local scan as hosted");
        };
        let prompt = super::local_prompt_with(&local.issues[0], &local.url, None, |target| {
            let super::FixTextTarget::Web { issue, .. } = target else {
                panic!("asked for another kind of fix text");
            };
            Ok(format!("Fix:\n{}", issue.title))
        })
        .unwrap();
        assert_eq!(prompt, "Fix:\nSample]52;c;x");

        scan["issues"][0]["severity"] = "low\u{1b}[2J\u{202e}".into();
        let Err(error) = super::FixScan::parse(&scan.to_string()) else {
            panic!("accepted an unknown severity");
        };
        assert!(error.contains("unknown variant"), "{error}");
        for text in [prompt, error] {
            assert!(!text.contains(['\u{1b}', '\u{7}', '\u{202e}']), "{text:?}");
        }
    }

    #[test]
    fn guide_text_drops_terminal_controls_and_empty_sections() {
        // Bug: Connect's text can drive the terminal, or an owner-only guide prints a stray heading.
        let guide = |plain_only, plain: &[&str], steps: &[&str]| super::FixGuide {
            plain_only,
            lead: None,
            plain: plain.iter().map(|step| step.to_string()).collect(),
            steps: steps.iter().map(|step| step.to_string()).collect(),
            platforms: vec![],
        };
        assert_eq!(
            super::guide_text(&guide(true, &["Ask your host.\u{1b}[2J"], &[])),
            "1. Ask your host.[2J"
        );
        assert_eq!(
            super::guide_text(&guide(false, &[], &["```\nline\tone\r\n```"])),
            "1. ```\nline\tone\n```"
        );
        assert_eq!(super::guide_text(&guide(false, &[], &[])), super::NO_GUIDE);
        // An owner-only guide that also carries developer steps printed those steps.
        assert_eq!(
            super::guide_text(&guide(true, &["Ask your host."], &["Edit the config."])),
            "1. Ask your host."
        );
    }

    #[tokio::test]
    async fn fix_command_is_not_tier_gated() {
        let result = run(FixArgs {
            all: false,
            id: None,
            type_filter: None,
            category: None,
        })
        .await;

        let error = result.expect_err("no scan artifacts exist");
        assert!(
            !error.contains("paid plan"),
            "the fix command must not be tier-gated: {error}"
        );
    }
}
