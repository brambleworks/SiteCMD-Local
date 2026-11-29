//! Discovery responses and the gate for storing unchanged routes.

use std::{borrow::Cow, sync::LazyLock};

use regex::RegexSet;
use serde::{Deserialize, Serialize};

use crate::log_sanitizer::{contains_email, ISSUE_EVIDENCE_URL_MAX_CHARS};
use crate::url_path::is_uuid_segment;

const STRICT_CREDENTIAL_PARENTS: &[&str] = &[
    "activate",
    "activation",
    "confirm",
    "confirmation",
    "invitation",
    "invite",
    "magic",
    "magic-link",
    "password",
    "password-reset",
    "passwords",
    "reset",
    "reset-password",
    "set-password",
    "unsubscribe",
    "verification",
    "verify",
];
const ROUTE_WORD_SEGMENTS: &[&str] = &[
    "accept",
    "check-email",
    "complete",
    "create",
    "done",
    "edit",
    "email",
    "expired",
    "help",
    "index",
    "invalid",
    "new",
    "request",
    "requested",
    "resend",
    "sent",
    "show",
    "success",
    "thank-you",
];
const AMBIGUOUS_CREDENTIAL_PARENTS: &[&str] = &[
    "auth",
    "credential",
    "credentials",
    "login",
    "oauth",
    "preview",
    "session",
    "share",
    "signin",
    "sso",
    "token",
    "tokens",
];
const CONTENT_PARENT_SEGMENTS: &[&str] = &[
    "article", "articles", "blog", "doc", "docs", "entries", "entry", "event", "events", "item",
    "items", "news", "note", "notes", "page", "pages", "photo", "photos", "post", "posts",
    "product", "products", "stories", "story", "video", "videos",
];
const MAX_SLUG_LENGTH: usize = 120;
const SHORT_WORD_LENGTH: usize = 3;

static CREDENTIAL_SHAPES: LazyLock<RegexSet> = LazyLock::new(|| {
    RegexSet::new([
        r"(?:^|;)(?i-u:jsessionid)=[^;]+",
        // A JWT payload and signature can each be short.
        r"^eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$",
        // Rails MessageVerifier uses a double hyphen between the payload and MAC.
        r"^[A-Za-z0-9_+/=]{12,}--[A-Za-z0-9]{16,}$",
        r"^[0-9A-Fa-f]{32,}$",
    ])
    .unwrap()
});

/// The routes to add, canonical paths in priority order, or `None` when the
/// entry route's document did not answer with a success.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveryResponse {
    pub routes: Option<Vec<String>>,
}

/// Storable sitemap paths in document order, and whether the read fit its bounds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SitemapRoutes {
    pub routes: Option<Vec<String>>,
    pub complete: bool,
}

/// Whether a connected service may store this route as it is. Each gate refuses
/// a route it would have to change, and a refused route is left out rather
/// than altered, because an altered route is a page the site does not serve: a
/// search path, a route the evidence rules would redact after decoding,
/// an address past the length bound, or a route holding an exposed-key pattern,
/// likely path credentials, personal data or path parameters.
pub fn storable(
    route: &str,
    matches_private_pattern: fn(&str) -> bool,
    safe_page_url: fn(&str) -> String,
    contains_personal_data: fn(&str) -> bool,
) -> bool {
    admits_route(
        route,
        matches_private_pattern,
        safe_page_url,
        contains_personal_data,
    )
}

fn admits_route(
    route: &str,
    matches_private_pattern: fn(&str) -> bool,
    safe_page_url: fn(&str) -> String,
    contains_personal_data: fn(&str) -> bool,
) -> bool {
    // Only the path affects admission.
    let origin = "https://example.com";
    let address = format!("{origin}{route}");
    let Ok(expected) = url::Url::parse(&address) else {
        return false;
    };
    !is_search_path(route)
        && !route.contains(';')
        && !contains_email(route)
        && address.chars().count() <= ISSUE_EVIDENCE_URL_MAX_CHARS
        && !path_carries_likely_secret(expected.path())
        && !contains_personal_data(route)
        && safe_page_url(&address) == expected.as_str()
        && !matches_private_pattern(route)
}

/// Matches Connect's `pathCarriesLikelySecret` on the parsed URL path.
fn path_carries_likely_secret(path: &str) -> bool {
    let mut parent = String::new();
    let mut under_ambiguous_parent = false;

    for raw_segment in path.split('/').filter(|segment| !segment.is_empty()) {
        let decoded = decode_segment(raw_segment);
        for segment in decoded.split('/').filter(|segment| !segment.is_empty()) {
            let lower = segment.to_lowercase();
            if CREDENTIAL_SHAPES.is_match(segment)
                || is_generated_id(segment)
                || (is_uuid_segment(segment) && !CONTENT_PARENT_SEGMENTS.contains(&parent.as_str()))
                || (STRICT_CREDENTIAL_PARENTS.contains(&parent.as_str())
                    && !ROUTE_WORD_SEGMENTS.contains(&lower.as_str()))
                || (under_ambiguous_parent && !is_readable_slug(&lower))
            {
                return true;
            }
            under_ambiguous_parent |= AMBIGUOUS_CREDENTIAL_PARENTS.contains(&lower.as_str());
            parent = lower;
        }
    }
    false
}

fn is_generated_id(segment: &str) -> bool {
    segment.len() >= 20
        && segment.bytes().all(|byte| byte.is_ascii_alphanumeric())
        && segment.bytes().any(|byte| byte.is_ascii_lowercase())
        && segment.bytes().any(|byte| byte.is_ascii_uppercase())
        && segment.bytes().any(|byte| byte.is_ascii_digit())
}

fn is_readable_slug(segment: &str) -> bool {
    if segment.len() > MAX_SLUG_LENGTH
        || !segment.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_')
        })
    {
        return false;
    }
    let compact = || segment.bytes().filter(|byte| !matches!(byte, b'-' | b'_'));
    if compact().count() >= 6
        && compact().all(|byte| byte.is_ascii_hexdigit())
        && compact().any(|byte| byte.is_ascii_digit())
    {
        return false;
    }
    segment.split(['-', '_']).all(|part| {
        !part.is_empty()
            && (part.len() <= SHORT_WORD_LENGTH
                || part.bytes().all(|byte| byte.is_ascii_digit())
                || part.bytes().any(|byte| b"aeiou".contains(&byte)))
    })
}

fn decode_segment(segment: &str) -> Cow<'_, str> {
    if !segment.contains('%') {
        return Cow::Borrowed(segment);
    }
    match percent_decode_utf8(segment) {
        Some(decoded) => Cow::Owned(decoded),
        None => Cow::Borrowed(segment),
    }
}

// Like decodeURIComponent, a malformed escape or invalid UTF-8 leaves the whole segment intact.
fn percent_decode_utf8(segment: &str) -> Option<String> {
    let mut decoded = Vec::with_capacity(segment.len());
    let mut bytes = segment.as_bytes().iter().copied();
    while let Some(byte) = bytes.next() {
        if byte == b'%' {
            let mut value = [0];
            hex::decode_to_slice([bytes.next()?, bytes.next()?], &mut value).ok()?;
            decoded.push(value[0]);
        } else {
            decoded.push(byte);
        }
    }
    String::from_utf8(decoded).ok()
}

/// Whether a route's first segment is `search`.
pub fn is_search_path(route: &str) -> bool {
    route
        .trim_start_matches('/')
        .split('/')
        .next()
        .is_some_and(|first| first.eq_ignore_ascii_case("search"))
}

#[cfg(test)]
mod tests {
    use super::{admits_route, path_carries_likely_secret};
    use crate::log_sanitizer::log_safe_page_url;

    #[test]
    fn storage_refuses_credential_shaped_routes() {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../../tests/fixtures/sync/route-cases.json"
        ))
        .unwrap();
        let origin = fixture["origin"].as_str().unwrap();
        let mut cases = fixture["cases"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|case| case["credential_path"].is_boolean())
            .peekable();
        assert!(cases.peek().is_some());
        for case in cases {
            let route = case["route"].as_str().unwrap();
            let url = url::Url::parse(&format!("{origin}{route}")).unwrap();
            assert_eq!(
                path_carries_likely_secret(url.path()),
                case["credential_path"].as_bool().unwrap(),
                "credential path: {route}"
            );
            assert_eq!(
                admits_route(route, |_| false, log_safe_page_url, |_| false),
                case["storable"].as_bool().unwrap(),
                "storage: {route}"
            );
        }
    }
}
