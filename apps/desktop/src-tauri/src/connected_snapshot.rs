//! Build connected Code Scan evidence from checkout observations.

use std::collections::{BTreeMap, BTreeSet};

use jiff::Timestamp;
use sitecmd_protocol::coverage::{CoverageExceptionReason, ScanCoverageKind, ScanCoverageManifest};
use sitecmd_protocol::release::CANONICALIZER_VERSION;
use sitecmd_protocol::sync::wire::{CheckId, CommitSha};
use sitecmd_protocol::sync::{
    CodeBasis, CodeBasisKind, CodeOccurrence, CodeProvenance, CodeSnapshot, CodeVersions,
    DesktopProvenanceKind, ProjectFingerprintKey, WireCoverage, WireCoverageException,
    FINGERPRINT_SCHEMA,
};
use sitecmd_protocol::vocab::{IssueConfidence, Severity};

use crate::core::audit::{INCONSISTENT_CODE_RULE, UNKNOWN_CODE_RULE};
use crate::core::code_provenance::CodeCheckoutProvenance;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectedCodeBasis {
    pub commit_sha: Option<String>,
    pub kind: CodeBasisKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OccurrenceIdentity {
    pub check_id: String,
    rule: String,
    path: String,
    pub instance_count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedOccurrence {
    pub identity: OccurrenceIdentity,
    pub severity: Severity,
    pub confidence: IssueConfidence,
}

fn confidence_rank(confidence: IssueConfidence) -> u8 {
    match confidence {
        IssueConfidence::Confirmed => 2,
        IssueConfidence::High => 1,
        IssueConfidence::NeedsReview => 0,
    }
}

struct Collapsed<'a> {
    instances: BTreeSet<(Option<u32>, &'a str)>,
    occurrence: ObservedOccurrence,
}

pub(crate) fn collapse_code_observations<'a>(
    rows: impl Iterator<
        Item = (
            String,
            &'a str,
            &'a str,
            Option<u32>,
            &'a str,
            Severity,
            IssueConfidence,
        ),
    >,
) -> Vec<ObservedOccurrence> {
    let mut folded = BTreeMap::new();
    for (check_id, rule, path, line, finding_id, severity, confidence) in rows {
        let entry = folded
            .entry((check_id.clone(), rule, path))
            .or_insert_with(|| Collapsed {
                instances: BTreeSet::new(),
                occurrence: ObservedOccurrence {
                    identity: OccurrenceIdentity {
                        check_id,
                        rule: rule.to_owned(),
                        path: path.to_owned(),
                        instance_count: 0,
                    },
                    severity,
                    confidence,
                },
            });
        if entry.instances.insert((line, finding_id)) {
            let count = &mut entry.occurrence.identity.instance_count;
            *count = count.saturating_add(1);
        }
        if severity.impact_rank() > entry.occurrence.severity.impact_rank() {
            entry.occurrence.severity = severity;
        }
        if confidence_rank(confidence) > confidence_rank(entry.occurrence.confidence) {
            entry.occurrence.confidence = confidence;
        }
    }
    folded.into_values().map(|entry| entry.occurrence).collect()
}

fn wire_or_note(label: &str, value: &str) -> Option<CheckId> {
    match value.parse() {
        Ok(value) => Some(value),
        Err(error) => {
            eprintln!("Connected evidence omitted {label} {value:?}: {error}");
            None
        }
    }
}

pub(crate) fn incomplete_coverage(coverage: &mut WireCoverage) {
    coverage.complete = false;
    coverage.exceptions.push(WireCoverageException {
        route: None,
        checks_not_run: coverage.checks.clone(),
        reason: CoverageExceptionReason::SessionIncomplete,
    });
}

fn canonical_coverage(manifest: ScanCoverageManifest) -> WireCoverage {
    let mut omitted = !manifest.page_urls.is_empty();
    let mut checks = BTreeSet::new();
    for check in &manifest.checks {
        if let Some(check) = wire_or_note("coverage check id", check) {
            checks.insert(check);
        } else {
            omitted = true;
        }
    }
    let mut global_exceptions: BTreeMap<CoverageExceptionReason, BTreeSet<CheckId>> =
        BTreeMap::new();
    for exception in &manifest.exceptions {
        if exception.route.is_some() {
            omitted = true;
            continue;
        }
        let global_checks = global_exceptions.entry(exception.reason).or_default();
        for check in &exception.checks_not_run {
            if let Some(check) = wire_or_note("exception check id", check) {
                global_checks.insert(check);
            } else {
                omitted = true;
            }
        }
    }
    let mut coverage = WireCoverage {
        kind: ScanCoverageKind::Project,
        complete: manifest.successful,
        routes: Vec::new(),
        checks: checks.into_iter().collect(),
        exceptions: global_exceptions
            .into_iter()
            .map(|(reason, checks)| WireCoverageException {
                route: None,
                checks_not_run: checks.into_iter().collect(),
                reason,
            })
            .collect(),
    };
    if !manifest.successful || omitted {
        incomplete_coverage(&mut coverage);
    }
    coverage
}

/// Accept a full or abbreviated hexadecimal commit ID, ignoring case.
fn names_the_same_commit(stated: &str, observed: &str) -> bool {
    if stated == observed {
        return true;
    }
    if stated.len() < 7 || stated.len() > observed.len() {
        return false;
    }
    if !observed.chars().all(|digit| digit.is_ascii_hexdigit()) {
        return false;
    }
    observed
        .as_bytes()
        .iter()
        .zip(stated.as_bytes())
        .all(|(observed, stated)| observed.eq_ignore_ascii_case(stated))
}

fn connected_code_basis(
    provenance: &CodeCheckoutProvenance,
    deployed_commit: Option<&CommitSha>,
) -> ConnectedCodeBasis {
    let kind = if provenance.tree_clean == Some(true)
        && provenance
            .commit_sha
            .as_deref()
            .zip(deployed_commit)
            .is_some_and(|(observed, stated)| names_the_same_commit(stated.as_str(), observed))
    {
        CodeBasisKind::ExactCheckout
    } else {
        CodeBasisKind::Unknown
    };
    ConnectedCodeBasis {
        commit_sha: provenance.commit_sha.clone(),
        kind,
    }
}

pub(crate) fn code_occurrence(
    occurrence: &ObservedOccurrence,
    key: &ProjectFingerprintKey,
    basis: &ConnectedCodeBasis,
) -> Option<CodeOccurrence> {
    let identity = &occurrence.identity;
    let check = wire_or_note("check id", &identity.check_id)?;
    let kind = match basis.kind {
        CodeBasisKind::ExactCheckout | CodeBasisKind::Compatible => {
            DesktopProvenanceKind::Compatible
        }
        CodeBasisKind::Stale => DesktopProvenanceKind::Stale,
        CodeBasisKind::Unknown => DesktopProvenanceKind::Unknown,
    };
    Some(CodeOccurrence {
        check,
        location_hash: key
            .location_hash(&identity.rule, &identity.path)
            .try_into()
            .ok()?,
        instance_count: identity.instance_count,
        severity: occurrence.severity,
        confidence: Some(occurrence.confidence),
        provenance: CodeProvenance {
            commit_sha: basis
                .commit_sha
                .as_deref()
                .map(TryInto::try_into)
                .transpose()
                .ok()?,
            kind,
        },
    })
}

pub(crate) fn build_code_snapshot(
    observed_at: Timestamp,
    provenance: &CodeCheckoutProvenance,
    deployed_commit: Option<&CommitSha>,
    occurrences: &[ObservedOccurrence],
    key: &ProjectFingerprintKey,
    key_version: u16,
    coverage: ScanCoverageManifest,
) -> Result<CodeSnapshot, String> {
    if key_version == 0 {
        return Err("the connection export carries an invalid fingerprint key version".into());
    }
    let engine = sitecmd_engine_host::load().map_err(|error| error.to_string())?;
    let info = engine.info();
    let basis = connected_code_basis(provenance, deployed_commit);
    let commit_sha = basis
        .commit_sha
        .as_deref()
        .map(CommitSha::try_from)
        .transpose()?;
    let mut coverage = canonical_coverage(coverage);
    let mut encoded_occurrences = Vec::with_capacity(occurrences.len());
    for occurrence in occurrences {
        let rule = info
            .code_rule(&occurrence.identity.rule)
            .ok_or(UNKNOWN_CODE_RULE)?;
        if let Some(encoded) = code_occurrence(occurrence, key, &basis) {
            if encoded.check != rule.check_id {
                return Err(INCONSISTENT_CODE_RULE.into());
            }
            encoded_occurrences.push(encoded);
        }
    }
    if coverage.complete && encoded_occurrences.len() != occurrences.len() {
        incomplete_coverage(&mut coverage);
    }
    Ok(CodeSnapshot {
        observed_at: observed_at.as_millisecond(),
        based_on_event_sequence: 0,
        versions: CodeVersions {
            fingerprint_schema: FINGERPRINT_SCHEMA,
            fingerprint_key_version: key_version,
            canonicalizer: CANONICALIZER_VERSION,
        },
        manifest_digest: info.manifest_digest.clone(),
        key_commitment: key.commitment().try_into()?,
        code_basis: CodeBasis {
            commit_sha,
            kind: basis.kind,
            unvouched: Vec::new(),
        },
        coverage,
        occurrences: encoded_occurrences,
    })
}

#[cfg(test)]
#[path = "connected_snapshot_tests.rs"]
mod tests;
