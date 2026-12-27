use crate::core::scan_types::Category;

pub(super) fn stack_summary_string(stack: Option<&serde_json::Value>) -> String {
    if let Some(s) = stack {
        if let Some(summary) = s.get("summary").and_then(|v| v.as_str()) {
            return summary.to_string();
        }
    }
    "Unknown".to_string()
}

pub(super) fn category_label(cat: &Category) -> &'static str {
    cat.key()
}

pub(super) fn category_display_name(cat: &Category) -> &'static str {
    cat.label()
}

/// Generate a concise verify command for a given check ID. A site chooses part of some IDs, so an ID only
/// selects a command and never becomes part of one.
pub fn verify_hint(check_id: &str, url: &str) -> String {
    let quoted = |url: &str| format!("'{}'", url.replace('\'', "%27"));
    let header = match check_id {
        "security.https" | "security.https_enforcement" => {
            let bare = url
                .trim_start_matches("https://")
                .trim_start_matches("http://");
            return format!("curl -sI {} | head -1", quoted(&format!("http://{bare}")));
        }
        "security.headers.csp" => "content-security-policy",
        "security.headers.hsts" => "strict-transport-security",
        "security.headers.permissions_policy" => "permissions-policy",
        "security.headers.referrer_policy" => "referrer-policy",
        "security.headers.x_content_type_options" => "x-content-type-options",
        "security.headers.x_frame_options" => "x-frame-options",
        _ => return "sitecmd scan --diff".to_string(),
    };
    format!("curl -sI {} | grep -i {header}", quoted(url))
}
