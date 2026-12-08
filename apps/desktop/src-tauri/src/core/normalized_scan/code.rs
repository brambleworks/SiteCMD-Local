use sitecmd_protocol::coverage::{ScanCoverageKind, ScanCoverageManifest};
use sitecmd_protocol::engine_abi::EngineInfo;

/// Declare project coverage for the rules in the active module inventory.
pub(crate) fn code_coverage(info: &EngineInfo) -> ScanCoverageManifest {
    ScanCoverageManifest::declared(
        ScanCoverageKind::Project,
        Vec::new(),
        info.code_rules
            .iter()
            .map(|rule| rule.check_id.clone())
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code_coverage_uses_only_the_loaded_module_inventory() {
        let engine = sitecmd_engine_host::load().unwrap();
        let mut info = engine.info().clone();
        let mut rule = info.code_rules[0].clone();
        rule.id = "fixture-inventory-rule".into();
        rule.check_id = "code_scan.fixture-inventory-rule".into();
        info.code_rules = vec![rule];
        let coverage = code_coverage(&info);
        assert_eq!(coverage.checks, ["code_scan.fixture-inventory-rule"]);
    }
}
