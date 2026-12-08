import { sqliteInspectionFailures } from "./guardrail-sqlite-inspection-rules.mjs";
import { orderedBefore } from "./guardrail-text-utils.mjs";

export function codeScanSecurityFailures(read) {
  const failures = [];
  const issueTypes = read("apps/desktop/src-tauri/crates/protocol/src/code_scan.rs");
  const scopeTests = read("apps/desktop/src-tauri/src/core/project_listing_tests.rs");
  const protocol = read("apps/desktop/src-tauri/crates/protocol/src/engine_abi/mod.rs");
  const sessionHost = read("apps/desktop/src-tauri/src/core/audit/session_host.rs");
  const auditSession = read("apps/desktop/src-tauri/src/core/audit/audit_session.rs");
  const metadataProbe = read("apps/desktop/src-tauri/src/core/project_listing/probe_facts.rs");
  const sessionTests = read("apps/desktop/src-tauri/src/core/audit/session_host/tests.rs");
  const listing = read("apps/desktop/src-tauri/src/core/project_listing.rs");
  const networkPolicy =
    read("apps/desktop/src-tauri/src/network_policy.rs") +
    read("apps/desktop/src-tauri/src/network_policy_tests.rs");
  const dnsResolver = read("apps/desktop/src-tauri/src/dns_resolver.rs");
  const constants = read("apps/desktop/src-tauri/src/constants.rs");
  if (
    /\bsource_excerpt\b|\bsourceExcerpt\b|\bexcerpt_for_(?:config_)?line\b|\bexcerpt\s*:/.test(
      issueTypes,
    )
  ) {
    failures.push("Code Scan outputs must omit source excerpts and code lines.");
  }
  failures.push(...sqliteInspectionFailures(read));
  if (!(
    protocol.includes("pub const AUDIT_MAX_FILES: usize = 5_000;") &&
    protocol.includes("pub const AUDIT_MAX_FILE_BYTES: u64 = 1_000_000;") &&
    auditSession.includes("ReadBudget::new(") &&
    auditSession.includes("remaining_text_bytes,") &&
    sessionHost.includes("ReadBudget::new(CODE_SCAN_MAX_TEXT_BYTES, AUDIT_MAX_FILE_BYTES)") &&
    orderedBefore(metadataProbe, "remaining.checked_sub(1)", "children.push(") &&
    listing.includes("list_project_with_limits(root, MAX_PROJECT_FILES, MAX_PROJECT_DEPTH)") &&
    listing.includes("if depth > self.max_depth") &&
    listing.includes("if self.visited_entries >= self.max_files") &&
    orderedBefore(listing, "self.visited_entries += 1;", "entry.file_type()") &&
    scopeTests.includes("fn traversal_budget_counts_directories_and_skipped_entries()") &&
    constants.includes("pub const CODE_SCAN_MAX_TEXT_BYTES: u64 = 64_000_000;") &&
    scopeTests.includes("fn project_listing_rejects_a_second_file_over_its_budget()") &&
    sessionTests.includes("fn host_text_budget_is_shared_across_rounds()")
  )) {
    failures.push(
      "Code Scan filesystem collection must keep directory-entry, total-byte, and depth budgets with regression tests.",
    );
  }
  if (!(
    networkPolicy.includes("validate_resolved_domain_ip_target(domain, addr.ip(), policy)?") &&
    networkPolicy.includes(
      "security_regression_domain_resolution_rejects_loopback_under_scan_policy",
    )
  )) {
    failures.push(
      "Scan URL DNS validation must reject non-localhost domains that resolve to loopback addresses.",
    );
  }
  if (!(
    dnsResolver.includes("validate_resolved_addrs(&host, &addrs, policy)?") &&
    dnsResolver.includes("validate_resolved_domain_ip_target(host, addr.ip(), policy)") &&
    dnsResolver.includes("resolver_refuses_a_private_answer_without_a_cache")
  )) {
    failures.push(
      "Direct HTTP DNS resolution must check each answer against the shared URL policy.",
    );
  }
  return failures;
}
