//! Safe diagnostics for unrecognized command-line arguments.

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
