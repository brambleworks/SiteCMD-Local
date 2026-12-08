use std::ffi::OsStr;
use std::time::{Duration, Instant};

use sitecmd_engine_host::EngineError;

use super::{audit_session::engine_error, CodeScanError};
use crate::constants::CODE_SCAN_DEADLINE;

const TIMEOUT_ENV: &str = "SITECMD_CODE_SCAN_TIMEOUT_SECS";

#[derive(Clone, Copy)]
pub(in crate::core) struct AuditDeadline {
    pub(in crate::core) at: Instant,
    timeout: Duration,
}

impl AuditDeadline {
    pub(in crate::core) fn from_env() -> Result<Self, CodeScanError> {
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
            EngineError::TimedOut if self.is_elapsed() => self.timed_out(),
            error => engine_error(error),
        }
    }

    fn timed_out(self) -> CodeScanError {
        let seconds = self.timeout.as_secs();
        let (amount, unit) = if seconds.is_multiple_of(60) {
            (seconds / 60, "minute")
        } else {
            (seconds, "second")
        };
        let plural = if amount == 1 { "" } else { "s" };
        CodeScanError::Failed(format!(
            "Code Scan stopped after {amount} {unit}{plural}. Set {TIMEOUT_ENV} to allow longer."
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

    #[test]
    fn a_paging_timeout_before_the_audit_deadline_says_so() {
        let deadline = AuditDeadline {
            at: Instant::now() + CODE_SCAN_DEADLINE,
            timeout: CODE_SCAN_DEADLINE,
        };
        assert_eq!(
            deadline.engine_error(EngineError::TimedOut).to_string(),
            "Engine execution timed out"
        );
    }

    #[test]
    fn audit_timeout_does_not_misstate_one_minute_or_partial_minutes() {
        for (seconds, expected) in [(1, "1 second"), (60, "1 minute"), (61, "61 seconds")] {
            let deadline = AuditDeadline {
                at: Instant::now(),
                timeout: Duration::from_secs(seconds),
            };
            assert_eq!(
                deadline.engine_error(EngineError::TimedOut).to_string(),
                format!("Code Scan stopped after {expected}. Set {TIMEOUT_ENV} to allow longer.")
            );
        }
    }

    #[test]
    fn an_overflowing_code_scan_deadline_is_refused() {
        const TEST_NAME: &str = concat!(
            module_path!(),
            "::an_overflowing_code_scan_deadline_is_refused"
        );
        const CHILD_MARKER: &str = "SITECMD_TEST_OVERFLOWING_SCAN_DEADLINE";

        if std::env::var_os(CHILD_MARKER).is_some() {
            let value = std::env::var_os(TIMEOUT_ENV).unwrap();
            assert_eq!(code_scan_timeout(Some(&value)).unwrap().as_secs(), u64::MAX);
            let Err(error) = AuditDeadline::from_env() else {
                panic!("the deadline must fit in Instant");
            };
            assert_eq!(
                error.to_string(),
                format!("{TIMEOUT_ENV} exceeds the supported deadline range.")
            );
            return;
        }

        let test_name = TEST_NAME.split_once("::").unwrap().1;
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", test_name, "--nocapture"])
            .env(TIMEOUT_ENV, u64::MAX.to_string())
            .env(CHILD_MARKER, "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success(),
            "{stdout}{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(stdout.contains("1 passed"), "{stdout}");
    }
}
