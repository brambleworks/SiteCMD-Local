use sitecmd_protocol::coverage::{ScanCoverageKind, ScanCoverageManifest};
use sitecmd_protocol::engine_abi::EngineInfo;

use crate::core::audit::CodeScanReport;

/// Record project coverage from the active rule inventory and the audit's gaps.
pub(crate) fn code_coverage(info: &EngineInfo, report: &CodeScanReport) -> ScanCoverageManifest {
    let mut coverage = ScanCoverageManifest::declared(
        ScanCoverageKind::Project,
        Vec::new(),
        info.code_rules
            .iter()
            .map(|rule| rule.check_id.clone())
            .collect(),
    );
    coverage.successful =
        report.coverage.is_empty() && report.skipped_scopes.rule_blocks_skipped.unwrap_or(0) == 0;
    coverage
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report() -> CodeScanReport {
        CodeScanReport {
            checked_at: "2026-11-23T00:00:00Z".into(),
            framework: None,
            issue_count: 0,
            critical_count: 0,
            high_count: 0,
            medium_count: 0,
            low_count: 0,
            issues: Vec::new(),
            skipped_scopes: Default::default(),
            coverage: Vec::new(),
        }
    }

    #[test]
    fn code_coverage_uses_only_the_loaded_module_inventory() {
        let engine = sitecmd_engine_host::load().unwrap();
        let mut info = engine.info().clone();
        let mut rule = info.code_rules[0].clone();
        rule.id = "fixture-inventory-rule".into();
        rule.check_id = "code_scan.fixture-inventory-rule".into();
        info.code_rules = vec![rule];
        let coverage = code_coverage(&info, &report());
        assert_eq!(coverage.checks, ["code_scan.fixture-inventory-rule"]);
    }

    #[test]
    fn skipped_rule_blocks_make_coverage_incomplete_without_file_refusals() {
        let engine = sitecmd_engine_host::load().unwrap();
        let mut report = report();
        report.skipped_scopes.rule_blocks_skipped = Some(1);
        assert!(!code_coverage(engine.info(), &report).successful);
    }

    #[test]
    fn zero_skipped_rule_blocks_leave_coverage_complete() {
        let engine = sitecmd_engine_host::load().unwrap();
        let mut report = report();
        report.skipped_scopes.rule_blocks_skipped = Some(0);
        assert!(code_coverage(engine.info(), &report).successful);
    }
}
