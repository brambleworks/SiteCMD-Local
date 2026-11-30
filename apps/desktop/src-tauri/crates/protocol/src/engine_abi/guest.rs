//! Allocation and framing for ABI implementations.

use std::io::{self, Write};
use std::vec::IntoIter;

use serde::{de::DeserializeOwned, Serialize};

use super::{
    decode_request, encode_answer, AuditFailure, AuditFileRefusal, AuditIssue, AuditPage,
    AuditPageData, AuditReport, ErrorAnswer, ErrorCode, Step, MAX_AUDIT_REPORT_FRAME_BYTES,
};

pub fn alloc(len: u32) -> *mut u8 {
    Box::into_raw(vec![0u8; len as usize].into_boxed_slice()).cast()
}

/// Take ownership of a guest buffer.
///
/// # Safety
///
/// The pointer and length must identify a live buffer created by this module.
pub unsafe fn take(ptr: *mut u8, len: u32) -> Box<[u8]> {
    // SAFETY: The caller transfers the original allocation with its full length.
    unsafe { Box::from_raw(std::ptr::slice_from_raw_parts_mut(ptr, len as usize)) }
}

pub fn request<T: DeserializeOwned>(frame: &[u8]) -> Result<(T, &[u8]), ErrorCode> {
    let (json, region) = decode_request(frame).map_err(|_| ErrorCode::InvalidFrame)?;
    let value = serde_json::from_slice(json).map_err(|_| ErrorCode::InvalidRequest)?;
    Ok((value, region))
}

pub fn answer(value: &impl Serialize) -> *const u8 {
    let json = serde_json::to_vec(value).expect("engine answers serialize");
    raw_answer(&json)
}

pub fn raw_answer(json: &[u8]) -> *const u8 {
    Box::into_raw(encode_answer(json).into_boxed_slice()).cast()
}

pub fn error(error: ErrorCode) -> *const u8 {
    answer(&ErrorAnswer { error })
}

const AUDIT_PAGE_JSON_LIMIT: usize = MAX_AUDIT_REPORT_FRAME_BYTES - 4;

/// Emits a finished audit one bounded frame at a time, releasing each page's data.
pub struct AuditReportPages {
    report: Option<AuditReport>,
    issues: IntoIter<AuditIssue>,
    coverage: IntoIter<AuditFileRefusal>,
    coverage_count: usize,
    index: usize,
    item_limit: usize,
}

impl AuditReportPages {
    pub fn new(mut report: AuditReport) -> Self {
        Self {
            issues: std::mem::take(&mut report.issues).into_iter(),
            coverage_count: report.coverage.len(),
            coverage: std::mem::take(&mut report.coverage).into_iter(),
            report: Some(report),
            index: 0,
            item_limit: usize::MAX,
        }
    }

    /// Limit item count independently of bytes for small stand-in fixtures.
    pub fn with_item_limit(mut self, limit: usize) -> Self {
        self.item_limit = limit.max(1);
        self
    }

    pub fn is_finished(&self) -> bool {
        self.report.is_none()
    }

    pub fn next_frame(&mut self) -> Result<*const u8, AuditFailure> {
        let index = self.index;
        self.index += 1;
        let json = if self.issues.len() > 0 {
            item_page(index, "issues", &mut self.issues, self.item_limit)?
        } else if self.coverage.len() > 0 {
            item_page(index, "coverage", &mut self.coverage, self.item_limit)?
        } else {
            let report = self.report.take().ok_or(AuditFailure::InvalidInput)?;
            let page = Step::AuditPage {
                audit_page: AuditPage {
                    index,
                    data: AuditPageData::End {
                        report,
                        coverage_count: self.coverage_count,
                    },
                },
            };
            let mut json = Vec::new();
            serde_json::to_writer(PageBuffer(&mut json, AUDIT_PAGE_JSON_LIMIT), &page)
                .map_err(|error| page_write_error(error, "metadata"))?;
            json
        };
        if json.len() > AUDIT_PAGE_JSON_LIMIT {
            return Err(AuditFailure::AnalysisFailed(
                "The audit report page exceeds the frame limit.".into(),
            ));
        }
        Ok(raw_answer(&json))
    }
}

fn item_page<T: Serialize>(
    index: usize,
    field: &str,
    items: &mut IntoIter<T>,
    item_limit: usize,
) -> Result<Vec<u8>, AuditFailure> {
    const SUFFIX: &[u8] = b"]}}}";
    const ITEM_END: usize = AUDIT_PAGE_JSON_LIMIT - SUFFIX.len();
    let mut json = format!(r#"{{"audit_page":{{"index":{index},"data":{{"{field}":["#).into_bytes();
    for position in 0..item_limit {
        let Some(item) = items.as_slice().first() else {
            break;
        };
        let start = json.len();
        if position > 0 {
            json.push(b',');
        }
        let result = serde_json::to_writer(&mut PageBuffer(&mut json, ITEM_END), item);
        if let Err(error) = result {
            if !error.is_io() || position == 0 {
                return Err(page_write_error(error, "item"));
            }
            json.truncate(start);
            break;
        }
        items.next();
    }
    json.extend_from_slice(SUFFIX);
    Ok(json)
}

fn page_write_error(error: serde_json::Error, part: &str) -> AuditFailure {
    if error.is_io() {
        return AuditFailure::AnalysisFailed(format!(
            "The audit report {part} exceeds the page frame limit."
        ));
    }
    AuditFailure::InvalidInput
}

struct PageBuffer<'a>(&'a mut Vec<u8>, usize);

impl Write for PageBuffer<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > self.1.saturating_sub(self.0.len()) {
            return Err(io::ErrorKind::FileTooLarge.into());
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn issue(line: u32, bytes: usize) -> AuditIssue {
        serde_json::from_value(serde_json::json!({
            "rule_id": "example", "id": format!("example:a:{line}"),
            "check_id": "code_scan.example", "category": "security",
            "title": "Example", "description": "a".repeat(bytes), "severity": "high",
            "confidence": "confirmed", "path": "a", "line": line
        }))
        .unwrap()
    }

    fn report(issues: Vec<AuditIssue>) -> AuditReport {
        AuditReport {
            checked_at: "1970-01-01T00:00:00Z".into(),
            framework: None,
            issue_count: issues.len(),
            critical_count: 0,
            high_count: issues.len(),
            medium_count: 0,
            low_count: 0,
            issues,
            skipped_scopes: Default::default(),
            coverage: Vec::new(),
        }
    }

    fn decode(pointer: *const u8) -> (usize, AuditPage) {
        // SAFETY: The writer returned a live answer with its allocation size in the prefix.
        let frame = unsafe {
            let json_len = u32::from_le_bytes(pointer.cast::<[u8; 4]>().read());
            take(pointer.cast_mut(), json_len + 4)
        };
        let step = serde_json::from_slice(super::super::decode_answer(&frame).unwrap()).unwrap();
        let Step::AuditPage { audit_page } = step else {
            panic!("expected an audit page");
        };
        (frame.len(), audit_page)
    }

    #[test]
    fn audit_pages_split_on_bytes_and_keep_every_issue_in_order() {
        let issues = (1..=65).map(|line| issue(line, 1 << 20)).collect();
        let mut writer = AuditReportPages::new(report(issues));
        let mut total = 0;
        let mut lines = Vec::new();
        let mut issue_pages = 0;
        loop {
            let (bytes, page) = decode(writer.next_frame().unwrap());
            assert!(bytes <= MAX_AUDIT_REPORT_FRAME_BYTES, "{bytes}");
            total += bytes;
            assert_eq!(page.index, issue_pages);
            match page.data {
                AuditPageData::Issues(issues) => {
                    issue_pages += 1;
                    lines.extend(issues.into_iter().map(|issue| issue.line.unwrap()));
                }
                AuditPageData::End { report, .. } => {
                    assert_eq!(report.issue_count, lines.len());
                    break;
                }
                _ => panic!("only issues were provided"),
            }
        }
        assert!(total > (64 << 20));
        assert!(issue_pages >= 3);
        assert_eq!(lines, (1..=65).collect::<Vec<_>>());
        assert!(writer.is_finished());
    }

    #[test]
    fn audit_page_budget_reserves_the_frame_prefix_and_json_suffix() {
        let empty_page = Step::AuditPage {
            audit_page: AuditPage {
                index: 0,
                data: AuditPageData::Issues(vec![issue(1, 0), issue(2, 0)]),
            },
        };
        let overhead = serde_json::to_vec(&empty_page).unwrap().len() + 4;
        for extra in [0, 1] {
            let filled = issue(2, MAX_AUDIT_REPORT_FRAME_BYTES - overhead + extra);
            let mut writer = AuditReportPages::new(report(vec![issue(1, 0), filled]));
            let (bytes, page) = decode(writer.next_frame().unwrap());
            let AuditPageData::Issues(issues) = page.data else {
                panic!("expected issues");
            };
            assert_eq!(issues.len(), 2 - extra);
            assert!(bytes <= MAX_AUDIT_REPORT_FRAME_BYTES);
            if extra == 0 {
                assert_eq!(bytes, MAX_AUDIT_REPORT_FRAME_BYTES);
            }
        }
    }

    #[test]
    fn an_oversized_audit_item_reports_the_cause() {
        let mut writer =
            AuditReportPages::new(report(vec![issue(1, MAX_AUDIT_REPORT_FRAME_BYTES)]));
        let error = writer.next_frame().unwrap_err();
        assert_eq!(
            error,
            AuditFailure::AnalysisFailed(
                "The audit report item exceeds the page frame limit.".into()
            )
        );
    }

    #[test]
    fn oversized_audit_metadata_reports_the_cause() {
        let mut report = report(Vec::new());
        report.checked_at = "a".repeat(MAX_AUDIT_REPORT_FRAME_BYTES);
        let error = AuditReportPages::new(report).next_frame().unwrap_err();
        assert_eq!(
            error,
            AuditFailure::AnalysisFailed(
                "The audit report metadata exceeds the page frame limit.".into()
            )
        );
    }
}
