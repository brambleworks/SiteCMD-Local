//! Connect routes and response projections for hosted findings and scans.

use std::collections::HashSet;
use std::hash::Hash;

use reqwest::Method;
use serde::Deserialize;
use sitecmd_protocol::sync::wire::{CheckId, Digest, Identifier, Timestamp};
use url::Url;

use super::{HostedError, HostedError::RequestFailed};
use crate::connected_service::{ConnectedServiceClient, ConnectedServiceError, NO_BODY};
use crate::constants::HOSTED_REPORT_MAX_PAGES;
use crate::core::scan_types::Severity;

const UNFINISHED_WATCH_HORIZON: jiff::SignedDuration = jiff::SignedDuration::from_hours(24);

#[derive(Deserialize)]
struct Page<T, C = Identifier> {
    items: Vec<T>,
    next_cursor: Option<C>,
}

#[derive(Clone, Deserialize)]
struct Site {
    id: Identifier,
    url: Url,
    /// The finish time of the latest applied scan, or null before the first one.
    #[serde(deserialize_with = "Deserialize::deserialize")]
    last_scan_at: Option<Timestamp>,
}

#[derive(Debug)]
pub(super) struct ReadError {
    pub(super) error: HostedError,
    pub(super) retry_after: Option<u64>,
}

impl From<HostedError> for ReadError {
    fn from(error: HostedError) -> Self {
        Self {
            error,
            retry_after: None,
        }
    }
}

impl From<ConnectedServiceError> for ReadError {
    fn from(error: ConnectedServiceError) -> Self {
        Self {
            retry_after: error.retry_after,
            error: error.into(),
        }
    }
}

#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(super) enum ScanState {
    Waiting,
    Running,
    Unfinished,
    Applied,
    HistoryOnly,
    Rejected,
}

#[derive(Deserialize)]
pub(super) struct Scan {
    pub(super) id: Identifier,
    pub(super) state: ScanState,
    pub(super) finished_at: Option<Timestamp>,
    requested_at: Option<Timestamp>,
}

#[derive(Deserialize)]
struct Acknowledgment {
    scan_id: Identifier,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum GroupState {
    Active,
    Regressed,
    ClaimedFixed,
    Dismissed,
    VerifiedFixed,
}

#[derive(Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Source {
    Web,
    Code,
}

#[derive(Deserialize)]
pub(super) struct Group {
    pub(super) check: CheckId,
    pub(super) title: String,
    pub(super) category: String,
    pub(super) severity: Option<Severity>,
    pub(super) occurrences: u32,
    state: GroupState,
    sources: Vec<Source>,
    dormant: bool,
}

impl Group {
    pub(super) fn is_open_web_group(&self) -> bool {
        !self.dormant
            && self.occurrences > 0
            && self.sources.contains(&Source::Web)
            && matches!(
                self.state,
                GroupState::Active | GroupState::Regressed | GroupState::ClaimedFixed
            )
    }
}

fn advance<C: Clone + Eq + Hash>(
    cursor: &mut Option<C>,
    next: Option<C>,
    seen: &mut HashSet<C>,
) -> Result<bool, HostedError> {
    if let Some(next) = next {
        if !seen.insert(next.clone()) {
            return Err(RequestFailed);
        }
        *cursor = Some(next);
        Ok(true)
    } else {
        Ok(false)
    }
}

pub(super) async fn find_site(
    client: &ConnectedServiceClient,
    target: &Url,
) -> Result<(Identifier, Url), HostedError> {
    read_site(client, target, &mut |_| {})
        .await
        .map_err(|error| error.error)
}

pub(super) async fn read_site(
    client: &ConnectedServiceClient,
    target: &Url,
    observe_date: &mut impl FnMut(Option<jiff::Timestamp>),
) -> Result<(Identifier, Url), ReadError> {
    let site = find_site_entry(client, observe_date, |sites| {
        sites
            .iter()
            .find(|site| same_origin(&site.url, target))
            .or_else(|| {
                sites
                    .iter()
                    .find(|site| uses_default_https(&site.url, target))
            })
    })
    .await?;
    Ok((site.id, site.url))
}

async fn find_site_entry(
    client: &ConnectedServiceClient,
    observe_date: &mut impl FnMut(Option<jiff::Timestamp>),
    select: impl Fn(&[Site]) -> Option<&Site>,
) -> Result<Site, ReadError> {
    let mut cursor = None;
    let mut seen = HashSet::new();
    for _ in 0..HOSTED_REPORT_MAX_PAGES {
        let mut url = client.url(&["v1", "sites"])?;
        if let Some(cursor) = &cursor {
            url = url.with_cursor(cursor);
        }
        let page: Page<Site> = client.get_with_date(url, &mut *observe_date).await?;
        if let Some(site) = select(&page.items) {
            return Ok(site.clone());
        }
        if !advance(&mut cursor, page.next_cursor, &mut seen)? {
            return Err(HostedError::SiteNotInAccount.into());
        }
    }
    Err(RequestFailed.into())
}

fn same_host(left: &Url, right: &Url) -> bool {
    fn host(url: &Url) -> Option<&str> {
        url.host_str()
            .map(|host| host.strip_suffix('.').unwrap_or(host))
    }
    host(left) == host(right)
}

pub(super) fn same_origin(left: &Url, right: &Url) -> bool {
    left.scheme() == right.scheme() && left.port() == right.port() && same_host(left, right)
}

fn uses_default_https(site: &Url, target: &Url) -> bool {
    // Connect permits one HTTPS site per host, so there is no competing HTTP entry.
    target.scheme() == "http"
        && site.scheme() == "https"
        && target.port().is_none()
        && site.port().is_none()
        && same_host(site, target)
}

pub(super) async fn scans(
    client: &ConnectedServiceClient,
    site: &Identifier,
    after: Option<&Identifier>,
) -> Result<Option<Scan>, HostedError> {
    let mut found = after.is_none();
    scan_pages(client, site, &mut |_| {}, |scan| {
        if scan.state != ScanState::Applied || scan.finished_at.is_none() {
            return None;
        }
        if found {
            return Some(scan);
        }
        found = after == Some(&scan.id);
        None
    })
    .await
    .map_err(|error| error.error)
}

pub(super) struct ScanPoll {
    pub(super) finished: Vec<(jiff::Timestamp, Identifier)>,
    pub(super) next_cutoff: Option<jiff::Timestamp>,
}

pub(super) async fn watch_poll(
    client: &ConnectedServiceClient,
    site: &Identifier,
    observe_date: &mut impl FnMut(Option<jiff::Timestamp>),
    cutoff: Option<jiff::Timestamp>,
) -> Result<ScanPoll, ReadError> {
    let now = jiff::Timestamp::now();
    let mut finished = Vec::new();
    let mut newest = None;
    let mut oldest_pending = None;
    let mut missing_timestamp = false;
    scan_pages::<()>(client, site, observe_date, |scan| {
        let requested_at = scan
            .requested_at
            .and_then(|at| at.parse::<jiff::Timestamp>().ok());
        if let Some(requested_at) = requested_at {
            // Connect lists rows by requested time, newest first.
            if !missing_timestamp && cutoff.is_some_and(|cutoff| requested_at < cutoff) {
                return Some(());
            }
            newest = Some(newest.map_or(requested_at, |at: jiff::Timestamp| at.max(requested_at)));
            if matches!(scan.state, ScanState::Waiting | ScanState::Running)
                || (scan.state == ScanState::Unfinished
                    && now.duration_since(requested_at) <= UNFINISHED_WATCH_HORIZON)
            {
                oldest_pending = Some(
                    oldest_pending.map_or(requested_at, |at: jiff::Timestamp| at.min(requested_at)),
                );
            }
        } else {
            missing_timestamp = true;
        }
        let at = scan
            .finished_at
            .and_then(|at| at.parse::<jiff::Timestamp>().ok());
        if let (ScanState::Applied | ScanState::HistoryOnly | ScanState::Rejected, Some(at)) =
            (scan.state, at)
        {
            finished.push((at, scan.id));
        }
        None
    })
    .await?;
    Ok(ScanPoll {
        finished,
        next_cutoff: if missing_timestamp {
            None
        } else {
            oldest_pending.or(newest).or(cutoff)
        },
    })
}

async fn scan_pages<T>(
    client: &ConnectedServiceClient,
    site: &Identifier,
    observe_date: &mut impl FnMut(Option<jiff::Timestamp>),
    mut visit: impl FnMut(Scan) -> Option<T>,
) -> Result<Option<T>, ReadError> {
    let mut cursor: Option<String> = None;
    let mut seen = HashSet::new();
    for _ in 0..HOSTED_REPORT_MAX_PAGES {
        let mut url = client.url(&["v1", "sites", site, "scans"])?;
        if let Some(cursor) = &cursor {
            let (timestamp, id) = cursor.split_once(' ').ok_or(RequestFailed)?;
            let timestamp = Timestamp::try_from(timestamp).map_err(|_| RequestFailed)?;
            let id = Identifier::try_from(id).map_err(|_| RequestFailed)?;
            url = url.with_scan_cursor(&timestamp, &id);
        }
        let page: Page<Scan, String> = client
            .get_with_date(url, &mut *observe_date)
            .await
            .map_err(|error| {
                if error.status == 404 && error.code == "not_found" {
                    HostedError::SiteNotInAccount.into()
                } else {
                    ReadError::from(error)
                }
            })?;
        let has_next = advance(&mut cursor, page.next_cursor, &mut seen)?;
        if let Some(item) = page.items.into_iter().find_map(&mut visit) {
            return Ok(Some(item));
        }
        if !has_next {
            return Ok(None);
        }
    }
    Err(RequestFailed.into())
}

pub(super) async fn request_scan(
    client: &ConnectedServiceClient,
    site: &Identifier,
    key: &Digest,
    now: impl FnOnce() -> jiff::Timestamp,
) -> Result<Identifier, ConnectedServiceError> {
    let url = client.url(&["v1", "sites", site, "scans"])?;
    match client
        .request_at::<Acknowledgment>(Method::POST, url, Some(key), now)
        .await
    {
        Ok(answer) => Ok(answer.scan_id),
        Err(mut error) if error.status == 409 && error.code == "scan_in_progress" => {
            #[derive(Deserialize)]
            struct InProgress {
                scan_id: Identifier,
            }
            error
                .details
                .take()
                .and_then(|details| InProgress::deserialize(*details).ok())
                .map(|answer| answer.scan_id)
                .ok_or(error)
        }
        Err(error) => Err(error),
    }
}

pub(super) async fn poll(
    client: &ConnectedServiceClient,
    site: &Identifier,
    scan: &Identifier,
    now: impl FnOnce() -> jiff::Timestamp,
) -> Result<Scan, ConnectedServiceError> {
    let url = client.url(&["v1", "sites", site, "scans", scan])?;
    client.request_at(Method::GET, url, None, now).await
}

pub(super) async fn last_scan_at(
    client: &ConnectedServiceClient,
    site: &Identifier,
) -> Result<Option<jiff::Timestamp>, HostedError> {
    let entry = find_site_entry(client, &mut |_| {}, |sites| {
        sites.iter().find(|entry| entry.id == *site)
    })
    .await
    .map_err(|error| error.error)?;
    entry
        .last_scan_at
        .map(|at| at.parse().map_err(|_| RequestFailed))
        .transpose()
}

pub(super) async fn groups(
    client: &ConnectedServiceClient,
    site: &Identifier,
) -> Result<Vec<Group>, HostedError> {
    let mut groups = Vec::new();
    let mut cursor = None;
    let mut seen = HashSet::new();
    for _ in 0..HOSTED_REPORT_MAX_PAGES {
        let mut url = client.url(&["v1", "sites", site, "groups"])?;
        if let Some(cursor) = &cursor {
            url = url.with_group_cursor(cursor);
        }
        let page: Page<Group, CheckId> = client.request(Method::GET, url, None, NO_BODY).await?;
        groups.extend(page.items.into_iter().filter(Group::is_open_web_group));
        if !advance(&mut cursor, page.next_cursor, &mut seen)? {
            return Ok(groups);
        }
    }
    Err(RequestFailed)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(in crate::cli) struct FixGuide {
    #[serde(default)]
    pub(in crate::cli) plain_only: bool,
    pub(in crate::cli) lead: Option<String>,
    #[serde(default)]
    pub(in crate::cli) plain: Vec<String>,
    pub(in crate::cli) steps: Vec<String>,
    #[serde(default)]
    pub(in crate::cli) platforms: Vec<PlatformGuide>,
}

#[derive(Deserialize)]
pub(in crate::cli) struct PlatformGuide {
    pub(in crate::cli) key: String,
    #[serde(alias = "displayName")]
    pub(in crate::cli) display_name: Option<String>,
    pub(in crate::cli) steps: Vec<String>,
}

pub(super) async fn fix_guide(
    client: &ConnectedServiceClient,
    site: &Identifier,
    check: &CheckId,
) -> Result<Option<FixGuide>, HostedError> {
    #[derive(Deserialize)]
    struct OccurrenceGuide {
        fix_guide: Option<FixGuide>,
    }
    let url = client
        .url(&["v1", "sites", site, "occurrences"])?
        .with_guide_check(check);
    let answer: OccurrenceGuide = client.request(Method::GET, url, None, NO_BODY).await?;
    Ok(answer.fix_guide)
}
