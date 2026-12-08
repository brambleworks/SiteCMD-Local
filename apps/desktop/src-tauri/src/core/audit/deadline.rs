use std::ffi::OsStr;
use std::time::{Duration, Instant};

use sitecmd_engine_host::EngineError;

use super::{audit_session::engine_error, CodeScanError};
use crate::constants::CODE_SCAN_DEADLINE;

const TIMEOUT_ENV: &str = "SITECMD_CODE_SCAN_TIMEOUT_SECS";

#[derive(Clone, Copy)]
pub(super) struct AuditDeadline {
    pub(super) at: Instant,
    timeout: Duration,
}

impl AuditDeadline {
    pub(super) fn from_env() -> Result<Self, CodeScanError> {
        let timeout = code_scan_timeout(std::env::var_os(TIMEOUT_ENV).as_deref())?;
        let at = Instant::now().checked_add(timeout).ok_or_else(|| {
            CodeScanError::Failed(format!(
                "{TIMEOUT_ENV} exceeds the supported deadline range."
            ))
        })?;
        Ok(Self { at, timeout })
    }

    pub(super) fn is_elapsed(self) -> bool {
        Instant::now() >= self.at
    }

    pub(super) fn check(self) -> Result<(), CodeScanError> {
        if self.is_elapsed() {
            return Err(self.timed_out());
        }
        Ok(())
    }

    pub(super) fn engine_error(self, error: EngineError) -> CodeScanError {
        match error {
            EngineError::TimedOut => self.timed_out(),
            error => engine_error(error),
        }
    }

    fn timed_out(self) -> CodeScanError {
        let minutes = format!("{:.2}", self.timeout.as_secs_f64() / 60.0);
        let minutes = minutes.trim_end_matches('0').trim_end_matches('.');
        CodeScanError::Failed(format!(
            "Code Scan stopped after {minutes} minutes. Set {TIMEOUT_ENV} to allow longer."
        ))
    }
}

fn code_scan_timeout(override_value: Option<&OsStr>) -> Result<Duration, CodeScanError> {
    let Some(value) = override_value else {
        return Ok(CODE_SCAN_DEADLINE);
    };
    value
        .to_str()
        .filter(|value| value.bytes().all(|byte| byte.is_ascii_digit()))
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|seconds| *seconds > 0)
        .map(Duration::from_secs)
        .ok_or_else(|| {
            CodeScanError::Failed(format!("{TIMEOUT_ENV} must be a positive decimal integer."))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code_scan_timeout_override_is_parsed_and_refused_when_invalid() {
        assert_eq!(code_scan_timeout(None).unwrap(), Duration::from_secs(1800));
        let timeout = code_scan_timeout(Some(OsStr::new("7200"))).unwrap();
        assert_eq!(timeout, Duration::from_secs(7200));
        let expired = AuditDeadline {
            at: Instant::now(),
            timeout,
        };
        assert_eq!(
            expired.engine_error(EngineError::TimedOut).to_string(),
            "Code Scan stopped after 120 minutes. Set SITECMD_CODE_SCAN_TIMEOUT_SECS to allow longer."
        );
        for invalid in ["0", "-1", "+1", "1h", "", " 1", "18446744073709551616"] {
            let error = code_scan_timeout(Some(OsStr::new(invalid))).unwrap_err();
            assert!(
                error.to_string().contains(TIMEOUT_ENV),
                "{invalid:?}: {error}"
            );
        }
    }
}
