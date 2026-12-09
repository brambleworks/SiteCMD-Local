//! Shared lifecycle and environment labels for connected evidence.

use serde::{Deserialize, Serialize};

/// Submission environment, tagged so new variants remain wire-compatible.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Environment {
    #[default]
    Production,
}

/// Which scan sources a lifecycle group has findings from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingSource {
    Web,
    Code,
}

/// Lifecycle states a client may assert.
///
/// Only the service may derive `verified_fixed` or `regressed` from evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientGroupState {
    Active,
    Dismissed,
    ClaimedFixed,
}

/// Dismissal policy evaluated by the service, independent of desktop uptime.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DismissalPolicy {
    /// Effective until the moment passes, evaluated server-side at read time.
    Snoozed { until: i64 },
    /// Temporary by the desktop's own rule: seeing it again reopens it.
    Ignored { reopen_on_reobservation: bool },
    /// Durable. Nothing but an explicit user mutation changes it. This is the
    /// dismissal that means stop.
    Blocked {},
}

/// Shared wire label for importing lifecycle groups.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GroupMode {
    /// One-time import, including a valid empty group set.
    Bootstrap,
}

#[cfg(test)]
#[path = "payload_tests.rs"]
mod tests;
