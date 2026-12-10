//! `sitecmd autofix`: apply template fixes and locate code findings.

use std::path::{Path, PathBuf};

use super::arguments::{next_value, unknown_command_or_option};

pub mod apply;
pub mod brief;
pub mod locate;
pub(crate) mod template_plan;

pub const HELP: &str = concat!(
    "SiteCMD autofix - Apply template fixes and locate code findings\n\n",
    "Usage:\n  sitecmd autofix <command> [options]\n\n",
    "Commands:\n",
    "  apply                  Apply every applicable template fix to this checkout\n",
    "  locate                 Print a code finding's identity hash for a check\n\n",
    "Options for apply:\n",
    "  --only <CHECK_ID>      Apply one check's fixer (repeatable)\n",
    "  --dry-run              Plan the patches and print them without writing\n",
    "  --path <PATH>          Checkout root (default: working directory)\n",
    "  --help, -h             Show this help\n\n",
    "Options for locate:\n",
    "  --connection-export <PATH>\n",
    "                         The connection export this site was connected with\n",
    "  --connection-env <NAME>\n",
    "                         Environment variable holding the export (default: SITECMD_CONNECTION)\n",
    "  --check <SLUG>         Only findings for this rule, such as open-redirect\n",
    "  --path <PATH>          Checkout root (default: working directory)\n\n",
    "Exit codes:\n",
    "  0  Completed\n",
    "  2  Usage or operational error\n\n",
    "Examples:\n",
    "  sitecmd autofix apply --dry-run\n",
    "  sitecmd autofix apply --only security.headers.x_content_type_options\n",
    "  sitecmd autofix locate --connection-export ./connection.json --check open-redirect\n",
);

#[derive(Debug)]
pub enum AutofixCommand {
    Apply(apply::ApplyArgs),
    Locate(locate::LocateArgs),
}

pub fn help_requested(args: &[String]) -> bool {
    args.iter()
        .any(|arg| matches!(arg.as_str(), "--help" | "-h"))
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
        Some(token) => Err(unknown_command_or_option(token)),
        None => Err("Choose an autofix command. Use apply or locate.".into()),
    }
}

pub fn run(command: AutofixCommand) -> Result<u8, String> {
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
        for name in ["", "  "] {
            let args = ["locate", "--connection-env", name].map(str::to_owned);
            let error = parse_args(args.into()).unwrap_err();
            assert_eq!(error, "--connection-env cannot be empty");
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
    fn rejects_an_unknown_subcommand_and_a_missing_value() {
        assert!(parse_args(vec!["rewrite".into()])
            .unwrap_err()
            .contains("Unknown command."));
        assert!(parse_args(vec!["apply".into(), "--only".into()])
            .unwrap_err()
            .contains("--only"));
    }
}
