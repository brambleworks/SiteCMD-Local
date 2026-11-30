//! Allocation and framing for ABI implementations.

use std::io::{self, Write};
use std::vec::IntoIter;

use serde::{de::DeserializeOwned, Serialize};

use super::{
    decode_request, encode_answer, AuditFileRefusal, AuditIssue, AuditPage, AuditPageData,
    AuditReport, ErrorAnswer, ErrorCode, Step, MAX_AUDIT_REPORT_FRAME_BYTES,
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

    pub fn next_frame(&mut self) -> Result<*const u8, ErrorCode> {
        let index = self.index;
        self.index += 1;
        let json = if self.issues.len() > 0 {
            item_page(index, "issues", &mut self.issues, self.item_limit)?
        } else if self.coverage.len() > 0 {
            item_page(index, "coverage", &mut self.coverage, self.item_limit)?
        } else {
            let report = self.report.take().ok_or(ErrorCode::InvalidRequest)?;
            serde_json::to_vec(&Step::AuditPage {
                audit_page: AuditPage {
                    index,
                    data: AuditPageData::End {
                        report,
                        coverage_count: self.coverage_count,
                    },
                },
            })
            .map_err(|_| ErrorCode::InvalidRequest)?
        };
        if json.len() > MAX_AUDIT_REPORT_FRAME_BYTES - 4 {
            return Err(ErrorCode::InvalidRequest);
        }
        Ok(raw_answer(&json))
    }
}

fn item_page<T: Serialize>(
    index: usize,
    field: &str,
    items: &mut IntoIter<T>,
    item_limit: usize,
) -> Result<Vec<u8>, ErrorCode> {
    const SUFFIX: &[u8] = b"]}}}";
    const ITEM_END: usize = MAX_AUDIT_REPORT_FRAME_BYTES - 4 - SUFFIX.len();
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
                return Err(ErrorCode::InvalidRequest);
            }
            json.truncate(start);
            break;
        }
        items.next();
    }
    json.extend_from_slice(SUFFIX);
    Ok(json)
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
