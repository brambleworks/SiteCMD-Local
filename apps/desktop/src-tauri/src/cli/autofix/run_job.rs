//! Claim the execute job, stage template fixes, and locate code findings.
//! Legacy run-job also runs the build in this process. Prepare-job hands
//! the staged tree to a separate runner.

use std::path::{Path, PathBuf};

use sitecmd_protocol::{
    engine_abi::{FixTarget, Patch},
    sync::ProjectFingerprintKey,
};

use super::apply::write_patches;
use super::artifact::{
    has_something_to_publish, write_artifact, write_outputs, Manifest, ManifestFinding,
    ARTIFACT_SCHEMA_VERSION,
};
use super::brief::{brief_artifact, code_slug, locate_findings};
use super::secrets::{site_fingerprint_key, ExportSource};
use super::template_plan::TemplateFix;
use super::{repo, template_plan};
use crate::cli::{settle, ConnectStop};
use crate::connected_service::deployment_ordering::CiSubmissionAttestation;
use crate::connected_service::{
    ClaimedJob, ConnectedServiceClient, FindingOutcomeReport, ResultReport,
};
use crate::core::fix_templates::build_check;
use crate::core::fix_templates::build_check::BuildOutcome;
use crate::core::project_listing::list_project;

/// What a job reports when it cannot read its own secrets. The fix never
/// started, so the summary names the repair instead of the failure, and it
/// names no variable the repository chose.
const MISSING_SECRETS_SUMMARY: &str = "The connection export or passphrase is missing or could not be decrypted; rotate the connection export from the SiteCMD app and update the repository secrets";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunJobArgs {
    pub job_id: String,
    pub connect_origin: String,
    pub export: ExportSource,
    pub passphrase_env: String,
    pub artifact_dir: PathBuf,
    pub outputs: Option<PathBuf>,
    pub path: PathBuf,
}

pub(super) fn parse(
    mut args: impl Iterator<Item = String>,
    command: &str,
) -> Result<RunJobArgs, String> {
    let job_id = args
        .next()
        .filter(|id| super::is_job_id(id))
        .ok_or_else(|| format!("{command} needs a job id like job_0123456789abcdef"))?;
    let mut connect_origin = None;
    let mut export = None;
    let mut passphrase_env = "SITECMD_CONNECTION_PASSPHRASE".to_string();
    let mut artifact_dir = None;
    let mut outputs = None;
    let mut path = PathBuf::from(".");
    while let Some(token) = args.next() {
        match token.as_str() {
            "--connect-origin" => {
                connect_origin = Some(super::next_value(&mut args, "--connect-origin")?)
            }
            "--connection-export" => {
                export = Some(ExportSource::File(PathBuf::from(super::next_value(
                    &mut args,
                    "--connection-export",
                )?)))
            }
            "--connection-export-env" => {
                export = Some(ExportSource::Env(super::next_value(
                    &mut args,
                    "--connection-export-env",
                )?))
            }
            "--passphrase-env" => {
                passphrase_env = super::next_value(&mut args, "--passphrase-env")?
            }
            "--artifact-dir" => {
                artifact_dir = Some(PathBuf::from(super::next_value(
                    &mut args,
                    "--artifact-dir",
                )?))
            }
            "--outputs" => {
                outputs = Some(PathBuf::from(super::next_value(&mut args, "--outputs")?))
            }
            "--path" => path = PathBuf::from(super::next_value(&mut args, "--path")?),
            other => return Err(format!("Unknown option: {other}")),
        }
    }
    Ok(RunJobArgs {
        artifact_dir: artifact_dir.ok_or_else(|| format!("{command} needs --artifact-dir"))?,
        connect_origin: connect_origin
            .ok_or_else(|| format!("{command} needs --connect-origin"))?,
        export: export.ok_or_else(|| {
            format!("{command} needs --connection-export <path> or --connection-export-env <NAME>")
        })?,
        job_id,
        outputs,
        passphrase_env,
        path,
    })
}

/// What one attempt produced: the artifact for the publish job, and the
/// result to report when there is nothing to publish.
#[derive(Debug)]
pub struct FixJobExecution {
    pub manifest: Manifest,
    pub summary: String,
    pub patch: String,
    pub publish: bool,
    pub result: Option<ResultReport>,
}

fn manifest_for(claimed: &ClaimedJob) -> Manifest {
    Manifest {
        attempt: claimed.attempt,
        base_sha: claimed.base_sha.clone(),
        brief: None,
        findings: claimed
            .findings
            .iter()
            .map(|f| ManifestFinding {
                check_id: f.check_id.clone(),
                identity: f.identity.clone(),
                outcome: None,
            })
            .collect(),
        job_id: claimed.job_id.clone(),
        outcome_code: None,
        schema_version: ARTIFACT_SCHEMA_VERSION,
        write_set: Vec::new(),
    }
}

fn set_outcome(manifest: &mut Manifest, check_id: &str, identity: &str, outcome: &str) {
    if let Some(finding) = manifest
        .findings
        .iter_mut()
        .find(|f| f.check_id == check_id && f.identity == identity)
    {
        finding.outcome = Some(outcome.to_string());
    }
}

/// The attempt failed rather than declined. The result door refuses a finding
/// outcome under a failure code, so a failure carries the code alone.
fn failure_result(manifest: &Manifest, code: &str) -> ResultReport {
    ResultReport {
        attempt: manifest.attempt,
        findings: Vec::new(),
        issue_number: None,
        outcome_code: code.parse().expect("fixed outcome code"),
        pull_request: None,
        token_revoked: false,
    }
}

/// The attempt ran and published nothing, so every finding reports what it
/// reached. Nothing crossed to the publish job, so an outcome that claims a
/// pull request or an issue is reported as unsupported.
fn declined_result(manifest: &Manifest, code: &str) -> ResultReport {
    ResultReport {
        attempt: manifest.attempt,
        findings: manifest
            .findings
            .iter()
            .filter_map(|f| {
                FindingOutcomeReport::new(
                    &f.check_id,
                    &f.identity,
                    match f.outcome.as_deref() {
                        Some("no_template") => "no_template",
                        _ => "unsupported",
                    },
                )
            })
            .collect(),
        issue_number: None,
        outcome_code: code.parse().expect("fixed outcome code"),
        pull_request: None,
        token_revoked: false,
    }
}

/// What a failed build tells the person running the job.
/// Build tool output is forwarded to the customer's Actions log and never sent to SiteCMD.
pub(super) fn build_failure_summary(outcome: &BuildOutcome) -> String {
    match (outcome.failed_step, outcome.exit_status) {
        (Some(step), Some(status)) => {
            format!("Build failed at {step} with exit status {status}; see the Actions log")
        }
        (Some(step), None) => {
            format!("Build failed at {step} without an exit status; see the Actions log")
        }
        (None, _) => "Build failed before install; see the Actions log".to_string(),
    }
}

/// One attempt on a checkout, with no network of its own: template fixes
/// applied and proved by the build, code findings located for the brief, and
/// the manifest the publish job reads; build steps stream to the customer-owned log.
pub fn execute_fix_job(
    claimed: &ClaimedJob,
    root: &Path,
    key: Option<&ProjectFingerprintKey>,
    out: &mut dyn std::io::Write,
) -> Result<FixJobExecution, String> {
    execute_fix_job_with_build(claimed, root, key, |root| {
        build_check::run_build_check_with_output(root, out).map(Some)
    })
}

fn execute_fix_job_with_build(
    claimed: &ClaimedJob,
    root: &Path,
    key: Option<&ProjectFingerprintKey>,
    build: impl FnOnce(&Path) -> Result<Option<BuildOutcome>, String>,
) -> Result<FixJobExecution, String> {
    let mut manifest = manifest_for(claimed);
    let head = repo::head_sha(root)?;
    if head != claimed.base_sha {
        manifest.outcome_code = Some("stale_base".into());
        let summary = format!("checkout is at {head}, job expects {}", claimed.base_sha);
        let result = failure_result(&manifest, "stale_base");
        return Ok(FixJobExecution {
            manifest,
            summary,
            patch: String::new(),
            publish: false,
            result: Some(result),
        });
    }

    let catalog = template_plan::catalog()?;
    let mut project = None;
    let mut patches: Vec<Patch> = Vec::new();
    let mut write_set: Vec<String> = Vec::new();
    let mut notes: Vec<String> = Vec::new();
    let mut had_fixer = false;
    let mut wanted_code: Vec<(String, String)> = Vec::new();

    for finding in &claimed.findings {
        if code_slug(&finding.check_id).is_some() {
            had_fixer = true;
            wanted_code.push((finding.check_id.clone(), finding.identity.clone()));
            continue;
        }
        let Some(fixer) = catalog
            .iter()
            .find(|fixer| fixer.check_id == finding.check_id)
        else {
            set_outcome(
                &mut manifest,
                &finding.check_id,
                &finding.identity,
                "no_template",
            );
            notes.push(format!("{}: no template fixer", finding.check_id));
            continue;
        };
        had_fixer = true;
        let listing = match &project {
            Some(listing) => listing,
            None => project.insert(list_project(root).map_err(|error| error.to_string())?),
        };
        let target = FixTarget {
            check_id: finding.check_id.clone(),
            identity: finding.identity.clone(),
        };
        match template_plan::plan_finding(listing, target, fixer)? {
            TemplateFix::Patches(entries) => {
                for path in &fixer.write_set {
                    let text = path.as_str().to_owned();
                    if !write_set.contains(&text) {
                        write_set.push(text);
                    }
                }
                patches.extend(entries);
                set_outcome(
                    &mut manifest,
                    &finding.check_id,
                    &finding.identity,
                    "applied",
                );
            }
            TemplateFix::Unavailable(_) => {
                set_outcome(
                    &mut manifest,
                    &finding.check_id,
                    &finding.identity,
                    "unsupported",
                );
                notes.push(format!(
                    "{}: template prerequisites are not met",
                    finding.check_id
                ));
            }
        }
    }

    if !wanted_code.is_empty() {
        match key {
            Some(key) => {
                let matches = locate_findings(root, key, &wanted_code)?;
                let brief = brief_artifact(&claimed.job_id, claimed.attempt, &matches);
                for (check_id, identity) in &wanted_code {
                    let located = brief
                        .findings
                        .iter()
                        .any(|f| &f.check_id == check_id && &f.identity == identity);
                    set_outcome(
                        &mut manifest,
                        check_id,
                        identity,
                        if located {
                            "issue_opened"
                        } else {
                            "unsupported"
                        },
                    );
                    if !located {
                        notes.push(format!("{check_id}: not present at {}", claimed.base_sha));
                    }
                }
                if brief.findings.iter().any(|f| !f.locations.is_empty()) {
                    manifest.brief = Some(brief);
                }
            }
            None => {
                for (check_id, identity) in &wanted_code {
                    set_outcome(&mut manifest, check_id, identity, "unsupported");
                    notes.push(format!("{check_id}: no fingerprint key to match locations"));
                }
            }
        }
    }

    let mut patch = String::new();
    if let Some(project) = project.filter(|_| !patches.is_empty()) {
        write_patches(project.wire(), root, patches, |path| {
            write_set.iter().any(|allowed| allowed == path.as_str())
        })?;
        repo::stage(root, &write_set)?;
        if let Some(build) = build(root)? {
            if !build.success {
                manifest.outcome_code = Some("build_failed".into());
                let summary = build_failure_summary(&build);
                manifest.write_set = write_set;
                let result = failure_result(&manifest, "build_failed");
                return Ok(FixJobExecution {
                    manifest,
                    summary,
                    patch: String::new(),
                    publish: false,
                    result: Some(result),
                });
            }
            notes.push(
                if build.ran {
                    "build passed"
                } else {
                    "no build to run"
                }
                .into(),
            );
        }
        patch = repo::staged_patch(root)?;
    }
    manifest.write_set = write_set;
    let summary = notes.join("\n");

    let publish = has_something_to_publish(&manifest, &patch);
    let result = if publish {
        None
    } else {
        let code = if had_fixer {
            "unsupported"
        } else {
            "no_template"
        };
        manifest.outcome_code = Some(code.into());
        Some(declined_result(&manifest, code))
    };
    Ok(FixJobExecution {
        manifest,
        summary,
        patch,
        publish,
        result,
    })
}

/// The checkout this job runs against, resolved once so every path the job
/// writes or redacts is absolute.
fn checkout_root(args: &RunJobArgs) -> Result<PathBuf, String> {
    std::fs::canonicalize(&args.path)
        .map_err(|error| format!("cannot resolve {}: {error}", args.path.display()))
}

/// Report one result under the execute token and answer with the state the
/// job moved to.
async fn report_result(
    args: &RunJobArgs,
    claimed: &ClaimedJob,
    result: &ResultReport,
    allow_http_loopback: bool,
) -> Result<String, ConnectStop> {
    let job_client = ConnectedServiceClient::for_endpoint(
        &args.connect_origin,
        Some(&claimed.job_token),
        allow_http_loopback,
    )?;
    job_client
        .report_job_result(&claimed.job_id, result)
        .await
        .map(|receipt| receipt.state)
        .map_err(|error| ConnectStop::refused_as(&error, "result"))
}

/// `publish=false` for the workflow, whenever the step was asked for it.
fn refuse_publish(args: &RunJobArgs) -> Result<(), String> {
    match &args.outputs {
        Some(outputs) => write_outputs(outputs, false),
        None => Ok(()),
    }
}

/// Claim this job with the runner's witness, run the attempt and leave the
/// publish job an artifact, or report why there is nothing to publish.
pub async fn run(args: &RunJobArgs) -> Result<(u8, String), String> {
    run_command(args, false).await
}

pub(super) async fn prepare(args: &RunJobArgs) -> Result<(u8, String), String> {
    run_command(args, true).await
}

async fn run_command(args: &RunJobArgs, staged: bool) -> Result<(u8, String), String> {
    // A checkout that cannot be resolved must not cost the job an attempt,
    // so the path is proved before the claim.
    checkout_root(args)?;
    let command = if staged { "prepare-job" } else { "run-job" };
    let claim_client = ConnectedServiceClient::for_origin(&args.connect_origin, None)?;
    let witness = claim_client
        .github_actions_oidc_token(CiSubmissionAttestation::GithubOidc)
        .await?
        .ok_or_else(|| format!("{command} runs inside GitHub Actions with id-token: write"))?;
    run_with_witness_for_stage(args, &witness, false, staged).await
}

/// Everything from the claim onward, with the witness already in hand.
/// `allow_http_loopback` is what lets the wire test point both clients at a
/// local double; the command itself always passes `false`.
#[cfg(test)]
pub(crate) async fn run_with_witness(
    args: &RunJobArgs,
    witness: &str,
    allow_http_loopback: bool,
) -> Result<(u8, String), String> {
    run_with_witness_for_stage(args, witness, allow_http_loopback, false).await
}

async fn run_with_witness_for_stage(
    args: &RunJobArgs,
    witness: &str,
    allow_http_loopback: bool,
    staged: bool,
) -> Result<(u8, String), String> {
    let outcome = attempt(args, witness, allow_http_loopback, staged).await;
    if matches!(outcome, Err(ConnectStop::AccountInactive { .. })) {
        // The workflow reads `publish` whatever happens, and an inactive
        // account leaves nothing to publish.
        refuse_publish(args)?;
    }
    settle(outcome, |notice| (0, notice))
}

async fn attempt(
    args: &RunJobArgs,
    witness: &str,
    allow_http_loopback: bool,
    staged: bool,
) -> Result<(u8, String), ConnectStop> {
    let root = checkout_root(args)?;
    if staged {
        super::staged_build::require_clean_checkout(&root)?;
    }
    let claim_client =
        ConnectedServiceClient::for_endpoint(&args.connect_origin, None, allow_http_loopback)?;
    let claimed = match claim_client
        .claim_job(&args.job_id, "execute", witness)
        .await
    {
        Ok(claimed) => claimed,
        // The job already moved on, so this run has nothing to do and nothing
        // has gone wrong.
        Err(error) if error.status == 409 => {
            refuse_publish(args)?;
            return Ok((
                0,
                format!(
                    "job {} is not waiting for an execute claim; nothing to do",
                    args.job_id
                ),
            ));
        }
        Err(error) => return Err(ConnectStop::refused_as(&error, "claim")),
    };

    let key = match site_fingerprint_key(&args.export, &args.passphrase_env) {
        Ok(key) => key,
        Err(reason) => {
            // The workflow reads `publish` whatever happens next, so it is
            // written before the report, which can fail on the network.
            refuse_publish(args)?;
            let result = failure_result(&manifest_for(&claimed), "secrets_missing");
            // Only the outcome code reaches SiteCMD; the log names the secret.
            let summary = format!("{MISSING_SECRETS_SUMMARY}\n{reason}");
            report_result(args, &claimed, &result, allow_http_loopback)
                .await
                .map_err(|stop| stop.unrecorded(summary.clone()))?;
            return Ok((1, summary));
        }
    };

    // Build output streams only to Actions; the service receives closed outcome codes.
    let execution = if staged {
        execute_fix_job_with_build(&claimed, &root, Some(&key), |_| Ok(None))?
    } else {
        let mut log = std::io::stdout().lock();
        execute_fix_job(&claimed, &root, Some(&key), &mut log)?
    };
    if staged {
        super::staged_build::write_prepared(args, &root, &execution)?;
    } else {
        write_artifact(&args.artifact_dir, &execution.manifest, &execution.patch)?;
        if let Some(outputs) = &args.outputs {
            write_outputs(outputs, execution.publish)?;
        }
    }

    let mut summary = execution.summary.clone();
    let mut code = 0_u8;
    if let Some(result) = &execution.result {
        let state = report_result(args, &claimed, result, allow_http_loopback)
            .await
            .map_err(|stop| stop.unrecorded(summary.clone()))?;
        summary.push_str(&format!(
            "\nreported {} for {}; job is {state}",
            result.outcome_code, claimed.job_id
        ));
        if matches!(result.outcome_code.as_str(), "build_failed" | "stale_base") {
            code = 1;
        }
    } else {
        summary.push_str(&format!(
            "\nartifact ready for the publish job of {}",
            claimed.job_id
        ));
    }
    Ok((code, summary))
}

#[cfg(test)]
#[path = "run_job_tests.rs"]
mod tests;
