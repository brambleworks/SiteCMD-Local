//! `sitecmd autofix locate`: the identity hashes a checkout's code findings
//! carry under this site's fingerprint key, so a person can name a finding
//! to Connect without the desktop app.

use std::path::PathBuf;

use sitecmd_protocol::sync::ProjectFingerprintKey;

use super::brief::identities;
use crate::connected_export::ExportSource;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocateArgs {
    pub path: PathBuf,
    pub export: ExportSource,
    pub check: Option<String>,
}

pub(super) fn parse(mut args: impl Iterator<Item = String>) -> Result<LocateArgs, String> {
    let mut path = PathBuf::from(".");
    let mut export = ExportSource::default();
    let mut check = None;
    while let Some(token) = args.next() {
        match token.as_str() {
            "--path" => path = PathBuf::from(super::next_value(&mut args, "--path")?),
            "--connection-export" => {
                export = ExportSource::File(PathBuf::from(super::next_value(
                    &mut args,
                    "--connection-export",
                )?))
            }
            "--connection-env" => {
                export = ExportSource::for_env(super::next_value(&mut args, "--connection-env")?)?;
            }
            "--check" => check = Some(super::next_value(&mut args, "--check")?),
            other => return Err(format!("Unknown option: {other}")),
        }
    }
    Ok(LocateArgs {
        check,
        export,
        path,
    })
}

/// Print one tab-separated row per code finding: check ID, identity hash,
/// relative path and line. `--check` accepts the canonical check ID or its
/// rule slug.
pub fn run(args: &LocateArgs) -> Result<(u8, String), String> {
    let root = std::fs::canonicalize(&args.path)
        .map_err(|error| format!("cannot resolve {}: {error}", args.path.display()))?;
    let connection = args.export.open()?;
    let key = ProjectFingerprintKey::from_bytes(connection.fingerprint_key);
    let rows = identities(&root, &key)?;
    let lines: Vec<String> = rows
        .into_iter()
        .filter(|(check_id, _, _, _)| {
            args.check.as_deref().is_none_or(|wanted| {
                check_id == wanted || check_id.strip_prefix("code_scan.") == Some(wanted)
            })
        })
        .map(|(check_id, identity, path, line)| {
            format!(
                "{check_id}\t{identity}\t{path}\t{}",
                line.map_or_else(|| "-".to_string(), |line| line.to_string())
            )
        })
        .collect();
    Ok((
        0,
        if lines.is_empty() {
            "no code findings matched".to_string()
        } else {
            lines.join("\n")
        },
    ))
}
