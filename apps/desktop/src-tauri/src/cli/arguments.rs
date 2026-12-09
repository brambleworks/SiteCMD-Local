//! Shared command-line value parsing and diagnostics.

use crate::core::scan_types::Severity;

pub fn next_value(args: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, String> {
    args.next()
        .filter(|value| !value.starts_with("--"))
        .ok_or_else(|| format!("Missing value for {flag}"))
}

pub fn parse_fail_on(value: &str) -> Result<Severity, String> {
    value
        .parse()
        .map_err(|_| "--fail-on must be critical, high, medium, or low".into())
}

pub fn unknown_command_or_option(token: &str) -> String {
    if token.starts_with('-') {
        unexpected_argument(token)
    } else {
        "Unknown command.".into()
    }
}

pub fn unexpected_argument(token: &str) -> String {
    let name = token.split_once('=').map_or(token, |(name, _)| name);
    if let Some(option_name) = name.strip_prefix('-') {
        if !option_name.is_empty()
            && option_name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return format!("Unknown option: {name}");
        }
        return "Unknown option.".into();
    }
    "An extra argument was given.".into()
}
