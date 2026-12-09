//! Tests checkout claims and omission of unencodable evidence.

use super::*;
use sitecmd_protocol::coverage::CoverageException;

// The full SHA a clean checkout observes, and the abbreviations a pipeline
// legitimately states for it.
const OBSERVED_SHA: &str = "c0ffee1deadbeef0123456789abcdef012345678";

#[test]
fn an_abbreviated_commit_still_names_the_checkout_it_abbreviates() {
    assert!(names_the_same_commit("c0ffee1", OBSERVED_SHA));
    assert!(names_the_same_commit("c0ffee1deadbeef", OBSERVED_SHA));
    // Providers differ on case; hex does not.
    assert!(names_the_same_commit("C0FFEE1", OBSERVED_SHA));
}

#[test]
fn a_full_commit_still_names_the_checkout_it_equals() {
    assert!(names_the_same_commit(OBSERVED_SHA, OBSERVED_SHA));
    assert!(names_the_same_commit("abc123", "abc123"));
}

#[test]
fn a_different_commit_is_never_read_as_the_checkout() {
    assert!(!names_the_same_commit("c0ffee2", OBSERVED_SHA));
    assert!(!names_the_same_commit("deadbee", OBSERVED_SHA));
    assert!(!names_the_same_commit("c0ffee", OBSERVED_SHA));
    assert!(!names_the_same_commit(
        &format!("{OBSERVED_SHA}0"),
        OBSERVED_SHA
    ));
    assert!(!names_the_same_commit("not-a-sha", OBSERVED_SHA));
}

#[test]
fn unencodable_coverage_checks_make_the_claim_incomplete() {
    // One unencodable check ID can refuse all of the site's code evidence.
    let coverage = canonical_coverage(ScanCoverageManifest::declared(
        ScanCoverageKind::Project,
        Vec::new(),
        vec!["code_scan.bad id".into(), "code_scan.good-id".into()],
    ));
    assert!(!coverage.complete);
    assert!(coverage.exceptions.iter().any(
        |e| e.reason == sitecmd_protocol::coverage::CoverageExceptionReason::SessionIncomplete
    ));
    assert_eq!(coverage.checks, ["code_scan.good-id"]);
    assert!(serde_json::to_string(&coverage).is_ok());
}

#[test]
fn an_unencodable_check_does_not_omit_valid_occurrences() {
    // A bad check ID can prevent an otherwise valid code finding from being sent.
    let occurrence = |check: &str| ObservedOccurrence {
        identity: OccurrenceIdentity {
            check_id: check.into(),
            rule: "hardcoded-secret".into(),
            path: "src/a.ts".into(),
            instance_count: 1,
        },
        severity: sitecmd_protocol::vocab::Severity::High,
        confidence: sitecmd_protocol::vocab::IssueConfidence::Confirmed,
    };
    let key = random_fingerprint_key();
    let basis = ConnectedCodeBasis {
        commit_sha: None,
        kind: CodeBasisKind::Unknown,
    };
    let valid = code_occurrence(&occurrence("code_scan.hardcoded-secret"), &key, &basis);
    assert!(valid.is_some());
    assert!(serde_json::to_string(&valid.unwrap()).is_ok());
    assert!(code_occurrence(&occurrence("code_scan.bad id"), &key, &basis).is_none());
}

const CHECK: &str = "code_scan.n-plus-one-query";

fn assert_incomplete_coverage(coverage: ScanCoverageManifest) {
    let wire = canonical_coverage(coverage);
    assert!(!wire.complete, "{wire:?}");
    assert!(wire.routes.is_empty());
    assert_eq!(wire.checks, [CHECK.parse::<CheckId>().unwrap()]);
    assert_eq!(
        wire.exceptions,
        [WireCoverageException {
            route: None,
            checks_not_run: wire.checks.clone(),
            reason: CoverageExceptionReason::SessionIncomplete,
        }]
    );
}

#[test]
fn project_coverage_with_leftover_page_urls_is_incomplete() {
    // Dropping leftover page URLs can turn partial evidence into a complete claim.
    let coverage = ScanCoverageManifest::declared(
        ScanCoverageKind::Project,
        vec!["https://example.com/page".into()],
        vec![CHECK.into()],
    );
    assert_incomplete_coverage(coverage);
}

#[test]
fn project_coverage_with_a_route_exception_is_incomplete() {
    // Dropping a route exception can let a scan clear a check it did not run.
    let mut coverage =
        ScanCoverageManifest::declared(ScanCoverageKind::Project, vec![], vec![CHECK.into()]);
    coverage.exceptions.push(CoverageException {
        route: Some("https://example.com/page".into()),
        checks_not_run: vec![CHECK.into()],
        reason: CoverageExceptionReason::CheckSkipped,
    });
    assert_incomplete_coverage(coverage);
}

#[test]
fn unsuccessful_project_coverage_records_a_session_incomplete_exception() {
    let coverage = ScanCoverageManifest {
        successful: false,
        ..ScanCoverageManifest::declared(ScanCoverageKind::Project, vec![], vec![CHECK.into()])
    };
    assert_incomplete_coverage(coverage);
}

#[test]
fn an_unencodable_occurrence_does_not_repeat_the_incomplete_coverage_exception() {
    let engine = sitecmd_engine_host::load().unwrap();
    let rule = &engine.info().code_rules[0];
    let coverage = ScanCoverageManifest {
        successful: false,
        ..ScanCoverageManifest::declared(
            ScanCoverageKind::Project,
            vec![],
            vec![rule.check_id.clone()],
        )
    };
    let occurrence = ObservedOccurrence {
        identity: OccurrenceIdentity {
            check_id: "code_scan.bad id".into(),
            rule: rule.id.clone(),
            path: "src/a.ts".into(),
            instance_count: 1,
        },
        severity: Severity::High,
        confidence: IssueConfidence::Confirmed,
    };
    let snapshot = build_code_snapshot(
        Timestamp::UNIX_EPOCH,
        &CodeCheckoutProvenance::default(),
        None,
        &[occurrence],
        &random_fingerprint_key(),
        1,
        coverage,
    )
    .unwrap();
    assert!(!snapshot.coverage.complete);
    assert!(snapshot.occurrences.is_empty());
    assert_eq!(snapshot.coverage.exceptions.len(), 1);
}

/// A fresh key per test: these tests check shape, not a known fingerprint.
fn random_fingerprint_key() -> ProjectFingerprintKey {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes).expect("test randomness");
    ProjectFingerprintKey::from_bytes(bytes)
}
