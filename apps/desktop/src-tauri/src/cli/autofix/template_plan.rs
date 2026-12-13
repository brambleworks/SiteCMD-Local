//! Plan module-provided template edits against the checkout.

use sitecmd_protocol::engine_abi::{Done, FixTarget, FixUnavailable, FixerInfo, Patch, Task};

use super::apply::check_write_set;
use crate::core::{fixes, project_listing::ProjectListing};

pub(crate) fn catalog() -> Result<Vec<FixerInfo>, String> {
    match fixes::request(Task::FixCatalog {}, None)? {
        Done::FixCatalog(fixers) => Ok(fixers),
        _ => Err("The engine returned an invalid template catalog.".into()),
    }
}

pub(super) enum TemplateFix {
    Patches(Vec<Patch>),
    Unavailable(FixUnavailable),
}

pub(super) fn plan_finding(
    project: &ProjectListing,
    target: FixTarget,
    fixer: &FixerInfo,
) -> Result<TemplateFix, String> {
    if let Some(path) = fixer
        .write_set
        .iter()
        .find(|path| project.contains_symlink(path))
    {
        return Err(crate::core::fix_templates::symlink_refusal(path.as_str()));
    }
    match fixes::request(Task::FixPlan { target }, Some(project))? {
        Done::FixPlan(plan) => {
            const EMPTY_PLAN: &str = "The engine returned an empty template plan.";
            if plan.patches.is_empty() {
                return Err(EMPTY_PLAN.into());
            }
            check_write_set(&plan.patches, |path| fixer.write_set.contains(path))?;
            Ok(TemplateFix::Patches(plan.patches))
        }
        Done::FixUnavailable(refusal) => Ok(TemplateFix::Unavailable(refusal)),
        _ => Err("The engine returned an invalid template response.".into()),
    }
}
