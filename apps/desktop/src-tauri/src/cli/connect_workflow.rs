//! Select the repository's branch and workflow before requesting approval.

use std::io::{BufRead, Write};
use std::path::Path;

use sitecmd_protocol::sync::wire::{GitBranch, WorkflowPath};

use super::connect::{notice, read_answer};
use super::connect_repo::git;
use crate::connected_codes::CiTokenRequest;

const WORKFLOW_DIR: &str = ".github/workflows";
const NO_WORKFLOWS: &str = "This checkout has no GitHub Actions workflow. Add one using the example at https://github.com/brambleworks/SiteCMD-Local#example-github-actions-workflow, then run sitecmd connect again.";
const INVALID_BRANCH: &str = "Enter a valid default branch name or pass --branch.";
const INVALID_WORKFLOW: &str =
    "Choose a workflow from this checkout or pass its path with --workflow.";

pub(super) fn choose(
    root: &Path,
    branch: Option<&str>,
    workflow: Option<&str>,
    input: &mut impl BufRead,
    output: &mut impl Write,
) -> Result<CiTokenRequest, String> {
    let workflows = workflows(root)?;
    let workflow = match (workflow, workflows.as_slice()) {
        (Some(path), _) => workflows
            .iter()
            .find(|file| file.as_str() == path)
            .cloned()
            .ok_or(INVALID_WORKFLOW)?,
        (None, [only]) => only.clone(),
        (None, _) => {
            notice(output, "Which GitHub Actions workflow runs SiteCMD?")?;
            for (index, path) in workflows.iter().enumerate() {
                notice(output, &format!("  {}. {path}", index + 1))?;
            }
            notice(output, "Enter the workflow number.")?;
            read_answer(input)
                .and_then(|answer| answer.parse::<usize>().ok())
                .and_then(|index| index.checked_sub(1))
                .and_then(|index| workflows.get(index).cloned())
                .ok_or(INVALID_WORKFLOW)?
        }
    };
    let default_branch = match branch {
        Some(branch) => branch.to_owned(),
        None => match origin_branch(root) {
            Some(branch) => branch,
            None => {
                notice(output, "What's the repository's default branch?")?;
                read_answer(input).ok_or(INVALID_BRANCH)?
            }
        },
    };
    Ok(CiTokenRequest {
        default_branch: GitBranch::try_from(default_branch).map_err(|_| INVALID_BRANCH)?,
        workflow,
    })
}

fn origin_branch(root: &Path) -> Option<String> {
    let run = git(
        root,
        &["symbolic-ref", "--short", "refs/remotes/origin/HEAD"],
    )
    .ok()?;
    run.ok()
        .then(|| run.stdout.trim().strip_prefix("origin/").map(str::to_owned))
        .flatten()
}

fn workflows(root: &Path) -> Result<Vec<WorkflowPath>, String> {
    let read_failed = |_| "SiteCMD couldn't read .github/workflows.";
    let directory = root.join(WORKFLOW_DIR);
    let entries = match directory.read_dir() {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(NO_WORKFLOWS.into())
        }
        Err(error) => return Err(read_failed(error).into()),
    };
    let mut files = Vec::new();
    for entry in entries {
        let entry = entry.map_err(read_failed)?;
        if !entry.file_type().map_err(read_failed)?.is_file() {
            continue;
        }
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        if let Ok(workflow) = WorkflowPath::try_from(format!("{WORKFLOW_DIR}/{name}")) {
            files.push(workflow);
        }
    }
    if files.is_empty() {
        return Err(NO_WORKFLOWS.into());
    }
    files.sort_unstable();
    Ok(files)
}
