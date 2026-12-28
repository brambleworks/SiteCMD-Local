//! Scan integration, project and localhost detection, and issue correlation.

pub(crate) mod atomic_write;
pub mod audit;
pub mod code_provenance;
mod database_snapshot;
pub mod database_targets;
mod engine_facts;
pub mod engine_io;
mod filesystem;
pub mod fix_templates;
pub(crate) mod fixes;
pub mod git;
mod git_reach;
pub mod localhost;
pub(crate) mod normalized_scan;
pub mod project_listing;
pub(crate) mod safe_fs;
mod scan_scope;
pub mod scan_types;
#[cfg(feature = "test-support")]
pub mod test_support;

#[cfg(any(test, feature = "test-support"))]
mod postgres_test_support;
