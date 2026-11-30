//! Transfer a staged Git tree as a base commit, template plan, and expected
//! tree ID. The build runner reconstructs it without receiving source or keys.

use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sitecmd_protocol::engine_abi::FixTarget;

use super::apply::write_patches;
use super::artifact::{write_candidate, STAGED_TEMPLATE_PLAN};
use super::run_job::{build_failure_summary, FixJobExecution, RunJobArgs};
use super::{repo, template_plan};
use crate::core::fix_templates::build_check;
use crate::core::project_listing::list_project;
use crate::core::safe_fs::read_bounded_text;

const STAGED_FILE: &str = "staged.json";
const RESULT_FILE: &str = "build-result";
const MAX_STAGED_BYTES: u64 = 1024 * 1024;
const MAX_RESULT_BYTES: u64 = 16;

#[derive(Debug)]
pub struct BuildJobArgs {
    job_id: String,
    artifact_dir: PathBuf,
    staged_sha256: String,
    result_dir: PathBuf,
    path: PathBuf,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct StagedTree {
    job_id: String,
    base_sha: String,
    tree: String,
    targets: Vec<FixTarget>,
    write_set: Vec<String>,
}

pub(super) fn parse(mut args: impl Iterator<Item = String>) -> Result<BuildJobArgs, String> {
    let job_id = args
        .next()
        .filter(|id| super::is_job_id(id))
        .ok_or("build-job needs a job id like job_0123456789abcdef")?;
    let mut artifact_dir = None;
    let mut staged_sha256 = None;
    let mut result_dir = None;
    let mut path = PathBuf::from(".");
    while let Some(flag) = args.next() {
        match flag.as_str() {
            "--artifact-dir" => artifact_dir = Some(super::next_value(&mut args, &flag)?.into()),
            "--staged-sha256" => staged_sha256 = Some(super::next_value(&mut args, &flag)?),
            "--result-dir" => result_dir = Some(super::next_value(&mut args, &flag)?.into()),
            "--path" => path = super::next_value(&mut args, &flag)?.into(),
            _ => return Err(format!("Unknown option: {flag}")),
        }
    }
    let staged_sha256 = staged_sha256
        .filter(|digest| {
            digest.len() == 64
                && digest
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        })
        .ok_or("build-job needs a lowercase SHA-256 in --staged-sha256")?;
    Ok(BuildJobArgs {
        job_id,
        artifact_dir: artifact_dir.ok_or("build-job needs --artifact-dir")?,
        staged_sha256,
        result_dir: result_dir.ok_or("build-job needs --result-dir")?,
        path,
    })
}

pub(super) fn require_clean_checkout(root: &Path) -> Result<String, String> {
    let (head, _) = root
        .to_str()
        .and_then(crate::core::git::checkout_head_and_clean)
        .filter(|(_, clean)| *clean)
        .ok_or("staged autofix requires a clean Git checkout without configured filters")?;
    Ok(head)
}

pub(super) fn write_prepared(
    args: &RunJobArgs,
    root: &Path,
    execution: &FixJobExecution,
) -> Result<(), String> {
    let mut outputs = format!("publish={}\n", execution.publish);
    if execution.publish {
        let manifest = &execution.manifest;
        let marker = if execution.patch.is_empty() {
            ""
        } else {
            STAGED_TEMPLATE_PLAN
        };
        write_candidate(&args.artifact_dir.join("publish"), manifest, marker)?;
        if !execution.patch.is_empty() {
            let staged = StagedTree {
                job_id: manifest.job_id.clone(),
                base_sha: manifest.base_sha.clone(),
                tree: repo::staged_tree(root)?,
                targets: manifest
                    .findings
                    .iter()
                    .filter(|finding| finding.outcome.as_deref() == Some("applied"))
                    .map(|finding| FixTarget {
                        check_id: finding.check_id.clone(),
                        identity: finding.identity.clone(),
                    })
                    .collect(),
                write_set: manifest.write_set.clone(),
            };
            let text = serde_json::to_vec(&staged)
                .map_err(|error| format!("staged tree could not be encoded: {error}"))?;
            if text.len() as u64 > MAX_STAGED_BYTES {
                return Err("staged tree exceeds the descriptor size limit".into());
            }
            let build_dir = args.artifact_dir.join("build");
            std::fs::create_dir_all(&build_dir)
                .and_then(|()| std::fs::write(build_dir.join(STAGED_FILE), &text))
                .map_err(|error| format!("staged tree could not be written: {error}"))?;
            outputs.push_str(&format!(
                "build_sha256={}\n",
                hex::encode(Sha256::digest(&text))
            ));
        }
    }
    if let Some(path) = &args.outputs {
        std::fs::write(path, outputs)
            .map_err(|error| format!("{} could not be written: {error}", path.display()))?;
    }
    Ok(())
}

pub(super) fn refuse_credentials() -> Result<(), String> {
    for name in [
        "SITECMD_CONNECTION_EXPORT",
        "SITECMD_CONNECTION_PASSPHRASE",
        "SITECMD_TOKEN",
        "SITECMD_CI_TOKEN",
        "ACTIONS_ID_TOKEN_REQUEST_TOKEN",
        "ACTIONS_ID_TOKEN_REQUEST_URL",
    ] {
        if std::env::var_os(name).is_some() {
            return Err(format!("refusing build-job with {name} in the environment"));
        }
    }
    Ok(())
}

pub(super) fn run(args: &BuildJobArgs, out: &mut dyn Write) -> Result<(), String> {
    let text = read_bounded_text(&args.artifact_dir, Path::new(STAGED_FILE), MAX_STAGED_BYTES)
        .map_err(|error| format!("{STAGED_FILE} could not be read: {error}"))?;
    if hex::encode(Sha256::digest(text.as_bytes())) != args.staged_sha256 {
        return Err("staged input digest does not match prepare-job".into());
    }
    let input: StagedTree =
        serde_json::from_str(&text).map_err(|error| format!("invalid staged input: {error}"))?;
    if input.job_id != args.job_id {
        return Err("staged input names another job".into());
    }
    let root = args
        .path
        .canonicalize()
        .map_err(|error| format!("cannot resolve {}: {error}", args.path.display()))?;
    if require_clean_checkout(&root)? != input.base_sha {
        return Err("checkout does not match the staged base commit".into());
    }
    let result_file = args.result_dir.join(RESULT_FILE);
    std::fs::create_dir_all(&args.result_dir)
        .map_err(|error| format!("build result directory could not be created: {error}"))?;
    if std::fs::symlink_metadata(&result_file).is_ok() {
        return Err("build result already exists".into());
    }

    let project = list_project(&root).map_err(|error| error.to_string())?;
    let patches = template_plan::plan_targets(
        &project,
        input.targets.into_iter(),
        &input.write_set,
        &template_plan::catalog()?,
        |_, _| {},
    )?;
    write_patches(project.wire(), &root, patches, |path| {
        input
            .write_set
            .iter()
            .any(|allowed| allowed == path.as_str())
    })?;
    repo::stage(&root, &input.write_set)?;
    if repo::staged_tree(&root)? != input.tree {
        return Err("recreated tree does not match the staged Git tree".into());
    }

    let build = build_check::run_build_check_with_output(&root, out)?;
    let (result, summary) = match (build.success, build.ran) {
        (true, true) => ("passed\n", "build passed".into()),
        (true, false) => ("no-build\n", "no build to run".into()),
        (false, _) => ("failed\n", build_failure_summary(&build)),
    };
    let _ = writeln!(out, "{summary}");
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(result_file)
        .and_then(|mut file| file.write_all(result.as_bytes()))
        .map_err(|error| format!("build result could not be written: {error}"))
}

pub(super) fn build_passed(dir: &Path) -> bool {
    let result = read_bounded_text(dir, Path::new(RESULT_FILE), MAX_RESULT_BYTES);
    matches!(result.as_deref(), Ok("passed\n" | "no-build\n"))
}
