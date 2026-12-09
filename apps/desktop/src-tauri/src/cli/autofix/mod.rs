//! `sitecmd autofix`: local template fixes and the stages of a Connect fix job.

use std::path::{Path, PathBuf};

use super::arguments::{next_value, unknown_command_or_option};

pub mod apply;
pub mod artifact;
pub mod brief;
pub mod brief_publish;
pub mod exit_check;
pub mod github_api;
pub mod locate;
mod prepare_job;
pub mod publish_job;
pub mod repo;
pub mod secrets;
mod staged_build;
pub(crate) mod template_plan;
#[cfg(feature = "test-support")]
pub(crate) mod test_support;

pub const HELP: &str = concat!(
    "SiteCMD autofix - Apply template fixes, or run a SiteCMD fix job\n\n",
    "Usage:\n  sitecmd autofix <command> [options]\n\n",
    "Commands:\n",
    "  apply                  Apply every applicable template fix to this checkout\n",
    "  prepare-job <JOB_ID>   Claim and stage a fix without running the build\n",
    "  build-job <JOB_ID>     Recreate the staged tree and run the build without credentials\n",
    "  publish-job <JOB_ID>   The publish job's entry point inside GitHub Actions\n",
    "  locate                 Print a code finding's identity hash for a check\n\n",
    "Options for apply:\n",
    "  --only <CHECK_ID>      Apply one check's fixer (repeatable)\n",
    "  --dry-run              Plan the patches and print them without writing\n",
    "  --path <PATH>          Checkout root (default: working directory)\n",
    "  --help, -h             Show this help\n\n",
    "Options for prepare-job:\n",
    "  --connect-origin <URL>\n",
    "                         The SiteCMD origin that issued this job\n",
    "  --connection-export <PATH>\n",
    "                         The connection export this site was connected with\n",
    "  --connection-env <NAME>\n",
    "                         Environment variable holding the export (default: SITECMD_CONNECTION)\n",
    "  --artifact-dir <DIR>   Where to write the job artifacts\n",
    "  --outputs <FILE>       Where to write publish and the staged digest, if present\n",
    "  --path <PATH>          Checkout root (default: working directory)\n\n",
    "Options for build-job:\n",
    "  --artifact-dir <DIR>   Directory containing staged.json from prepare-job\n",
    "  --staged-sha256 <HEX>  Digest from the prepare-job outputs file\n",
    "  --result-dir <DIR>     Where to write the local build result file\n",
    "  --path <PATH>          Clean base checkout (default: working directory)\n\n",
    "Options for publish-job:\n",
    "  --connect-origin <URL>\n",
    "                         The SiteCMD origin that issued this job\n",
    "  --artifact-dir <DIR>   Where the fix job left manifest.json and patch.diff\n",
    "  --build-result <STATUS> Build verdict for a staged template\n",
    "  --connection-export <PATH>\n",
    "                         The connection export this site was connected with\n",
    "  --connection-env <NAME>\n",
    "                         Variable holding the connection export (default: SITECMD_CONNECTION)\n",
    "  --path <PATH>          Checkout root (default: working directory)\n\n",
    "Options for locate:\n",
    "  --connection-export <PATH>\n",
    "                         The connection export this site was connected with\n",
    "  --connection-env <NAME>\n",
    "                         Environment variable holding the export (default: SITECMD_CONNECTION)\n",
    "  --check <SLUG>         Only findings for this rule, such as open-redirect\n",
    "  --path <PATH>          Checkout root (default: working directory)\n\n",
    "Exit codes:\n",
    "  0  Completed, or SiteCMD said the account is inactive\n",
    "  1  A job reported a failure outcome\n",
    "  2  Usage or operational error\n\n",
    "Examples:\n",
    "  sitecmd autofix apply --dry-run\n",
    "  sitecmd autofix apply --only security.headers.x_content_type_options\n",
    "  sitecmd autofix locate --connection-export ./connection.json --check open-redirect\n",
    "  sitecmd autofix prepare-job job_0123456789abcdef --connect-origin https://connect.sitecmd.com --connection-env SITECMD_CONNECTION --artifact-dir \"$RUNNER_TEMP/sitecmd-job\"\n",
    "  sitecmd autofix publish-job job_0123456789abcdef --connect-origin https://connect.sitecmd.com --artifact-dir \"$RUNNER_TEMP/sitecmd-job\"\n",
);

#[derive(Debug)]
pub enum AutofixCommand {
    Apply(apply::ApplyArgs),
    BuildJob(staged_build::BuildJobArgs),
    Locate(locate::LocateArgs),
    PrepareJob(prepare_job::PrepareJobArgs),
    PublishJob(publish_job::PublishJobArgs),
}

pub fn help_requested(args: &[String]) -> bool {
    args.iter()
        .any(|arg| matches!(arg.as_str(), "--help" | "-h"))
}

/// A job identifier as the connected service issues it: `job_` and sixteen
/// lowercase hex digits. Anything else is refused before it reaches a URL.
pub(crate) fn is_job_id(value: &str) -> bool {
    value.strip_prefix("job_").is_some_and(|rest| {
        rest.len() == 16 && rest.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f'))
    })
}

fn resolve_checkout(path: &Path) -> Result<PathBuf, String> {
    path.canonicalize()
        .map_err(|error| format!("Could not resolve --path as a checkout directory: {error}"))
}

pub fn parse_args(args: Vec<String>) -> Result<AutofixCommand, String> {
    let mut args = args.into_iter();
    match args.next().as_deref() {
        Some("apply") => apply::parse(args).map(AutofixCommand::Apply),
        Some("locate") => locate::parse(args).map(AutofixCommand::Locate),
        Some("prepare-job") => prepare_job::parse(args).map(AutofixCommand::PrepareJob),
        Some("build-job") => staged_build::parse(args).map(AutofixCommand::BuildJob),
        Some("publish-job") => publish_job::parse(args).map(AutofixCommand::PublishJob),
        Some(token) => Err(unknown_command_or_option(token)),
        None => Err(
            "autofix needs a command: apply, locate, prepare-job, build-job, or publish-job".into(),
        ),
    }
}

pub async fn run(command: AutofixCommand) -> Result<u8, String> {
    match command {
        AutofixCommand::Apply(args) => {
            let (code, summary) = apply::run(&args)?;
            println!("{summary}");
            Ok(code)
        }
        AutofixCommand::Locate(args) => {
            let (code, out) = locate::run(&args)?;
            println!("{out}");
            Ok(code)
        }
        AutofixCommand::PublishJob(args) => {
            let (code, out) = publish_job::run(&args).await?;
            println!("{out}");
            Ok(code)
        }
        AutofixCommand::PrepareJob(args) => {
            let (code, out) = prepare_job::run(&args).await?;
            println!("{out}");
            Ok(code)
        }
        AutofixCommand::BuildJob(args) => {
            staged_build::refuse_credentials()?;
            staged_build::run(&args, &mut std::io::stdout().lock())?;
            Ok(0)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_apply_with_its_flags() {
        let parsed = parse_args(
            [
                "apply",
                "--only",
                "security.headers.x_content_type_options",
                "--dry-run",
                "--path",
                ".",
            ]
            .map(String::from)
            .to_vec(),
        )
        .unwrap();
        match parsed {
            AutofixCommand::Apply(args) => {
                assert_eq!(args.only, vec!["security.headers.x_content_type_options"]);
                assert!(args.dry_run);
                assert_eq!(args.path, std::path::PathBuf::from("."));
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn autofix_connection_env_refuses_blank_variable_names() {
        for command in ["locate", "prepare-job", "publish-job"] {
            for name in ["", "  "] {
                let mut args = vec![command];
                if command != "locate" {
                    args.extend([
                        "job_0123456789abcdef",
                        "--connect-origin",
                        "https://connect.sitecmd.com",
                        "--artifact-dir",
                        "/tmp/artifact",
                    ]);
                }
                args.extend(["--connection-env", name]);
                let error = parse_args(args.into_iter().map(str::to_owned).collect()).unwrap_err();
                assert_eq!(error, "--connection-env cannot be empty", "{command}");
            }
        }
    }

    #[test]
    fn parses_locate() {
        let parsed = parse_args(
            [
                "locate",
                "--connection-env",
                "SITECMD_CONNECTION",
                "--check",
                "open-redirect",
            ]
            .map(String::from)
            .to_vec(),
        )
        .unwrap();
        match parsed {
            AutofixCommand::Locate(args) => {
                assert_eq!(
                    args.export,
                    crate::connected_export::ExportSource::Env("SITECMD_CONNECTION".into())
                );
                assert_eq!(args.check.as_deref(), Some("open-redirect"));
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn parses_prepare_job() {
        let parsed = parse_args(
            [
                "prepare-job",
                "job_0123456789abcdef",
                "--connect-origin",
                "https://connect.sitecmd.com",
                "--connection-env",
                "SITECMD_CONNECTION",
                "--artifact-dir",
                "/tmp/a",
                "--outputs",
                "/tmp/o",
            ]
            .map(String::from)
            .to_vec(),
        )
        .unwrap();
        match parsed {
            AutofixCommand::PrepareJob(args) => {
                assert_eq!(args.job_id, "job_0123456789abcdef");
                assert_eq!(args.connect_origin, "https://connect.sitecmd.com");
                assert_eq!(args.artifact_dir, std::path::PathBuf::from("/tmp/a"));
                assert_eq!(args.outputs, Some(std::path::PathBuf::from("/tmp/o")));
            }
            other => panic!("{other:?}"),
        }
        assert!(
            parse_args(["prepare-job", "nope"].map(String::from).to_vec())
                .unwrap_err()
                .contains("job id")
        );
    }

    #[test]
    fn parses_publish_job() {
        let parsed = parse_args(
            [
                "publish-job",
                "job_0123456789abcdef",
                "--connect-origin",
                "https://connect.sitecmd.com",
                "--artifact-dir",
                "/tmp/a",
            ]
            .map(String::from)
            .to_vec(),
        )
        .unwrap();
        match parsed {
            AutofixCommand::PublishJob(args) => {
                assert_eq!(args.job_id, "job_0123456789abcdef");
                assert_eq!(args.connect_origin, "https://connect.sitecmd.com");
                assert_eq!(args.artifact_dir, std::path::PathBuf::from("/tmp/a"));
                assert_eq!(args.path, std::path::PathBuf::from("."));
            }
            other => panic!("{other:?}"),
        }
        assert!(parse_args(
            [
                "publish-job",
                "job_0123456789abcdef",
                "--connect-origin",
                "https://connect.sitecmd.com",
            ]
            .map(String::from)
            .to_vec()
        )
        .unwrap_err()
        .contains("--artifact-dir"));
        assert!(parse_args(
            [
                "publish-job",
                "job_0123456789abcdef",
                "--artifact-dir",
                "/tmp/a",
            ]
            .map(String::from)
            .to_vec()
        )
        .unwrap_err()
        .contains("--connect-origin"));
        assert!(parse_args(
            ["publish-job", "job_0123456789abcdef", "--force"]
                .map(String::from)
                .to_vec()
        )
        .unwrap_err()
        .contains("Unknown option"));
    }

    #[test]
    fn rejects_an_unknown_subcommand_and_a_missing_value() {
        assert!(parse_args(vec!["rewrite".into()])
            .unwrap_err()
            .contains("Unknown command."));
        assert!(parse_args(vec!["apply".into(), "--only".into()])
            .unwrap_err()
            .contains("--only"));
    }
}
