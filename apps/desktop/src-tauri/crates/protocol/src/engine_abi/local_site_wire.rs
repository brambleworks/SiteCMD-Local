//! Standalone wire serialization for local check results.

use serde::{Deserialize, Serialize};

use crate::vocab::{Category, CheckResult, CheckStatus, IssueConfidence, Severity, SkipReason};

#[derive(Serialize, Deserialize)]
#[serde(remote = "CheckResult", deny_unknown_fields)]
struct CheckResultWire {
    check_id: String,
    category: Option<Category>,
    title: String,
    description: String,
    status: CheckStatus,
    skip_reason: Option<SkipReason>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    covered: bool,
    severity: Severity,
    fix_prompt: Option<String>,
    manual_fix: Option<String>,
    raw_data: Option<serde_json::Value>,
    confidence: IssueConfidence,
    confidence_reason: Option<String>,
    why_it_matters: Option<String>,
}

pub(super) mod check_results {
    use serde::{Deserializer, Serializer};

    use super::{CheckResult, CheckResultWire, Deserialize, Serialize};

    #[derive(Serialize)]
    struct ResultRef<'a>(#[serde(with = "CheckResultWire")] &'a CheckResult);

    #[derive(Deserialize)]
    struct ResultValue(#[serde(with = "CheckResultWire")] CheckResult);

    pub(in crate::engine_abi) fn serialize<S: Serializer>(
        results: &[CheckResult],
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(results.iter().map(ResultRef))
    }

    pub(in crate::engine_abi) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Vec<CheckResult>, D::Error> {
        let values = Vec::<ResultValue>::deserialize(deserializer)?;
        Ok(values.into_iter().map(|value| value.0).collect())
    }
}
