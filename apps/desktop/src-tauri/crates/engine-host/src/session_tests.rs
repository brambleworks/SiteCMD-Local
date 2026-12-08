use std::sync::mpsc;

use sitecmd_protocol::engine_abi::{encode_answer, ErrorCode};

use super::*;
use crate::build_support::engine_config;

impl ModuleSession {
    pub(crate) fn set_worker_count(&mut self, count: usize) {
        self.worker_count = count;
    }

    pub(crate) fn observe_loop_entry(&mut self, sender: mpsc::Sender<()>) {
        self.guest.as_mut().unwrap().observe_loop_entry(sender);
    }
}

impl Guest {
    pub(crate) fn observe_loop_entry(&mut self, sender: mpsc::Sender<()>) {
        let guest = self;
        let flag = guest
            .instance
            .get_global(&mut guest.store, "in_loop")
            .unwrap();
        guest.store.data_mut().loop_entry = Some((flag, sender));
    }
}

#[test]
fn a_second_instance_is_refused() {
    // Bug: A guest's store can host more than one instance.
    let runtime = wasmtime::Engine::new(&engine_config(crate::load::ENGINE_TARGET)).unwrap();
    let compile = |wat| Module::from_binary(&runtime, &wat::parse_str(wat).unwrap()).unwrap();
    let first = compile(r#"(module (memory (export "memory") 1))"#);
    let second = compile("(module)");
    let mut guest =
        Guest::instantiate(&first, &Interrupt::new(), None, Arc::from("test-version")).unwrap();
    let error = Linker::new(&runtime)
        .instantiate(&mut guest.store, &second)
        .unwrap_err();
    assert!(error.to_string().contains("instance count too high at 2"));
}

fn answer_with_json_len(json_len: usize) -> Result<(), EngineError> {
    let mut json = serde_json::to_vec(&ErrorAnswer {
        error: ErrorCode::InvalidRequest,
    })
    .unwrap();
    json.resize(json_len, b' ');
    let frame = encode_answer(&json);
    let pointer = 1;
    let pages = (pointer as usize + frame.len()).div_ceil(64 * 1024);
    let bytes = wat::parse_str(format!(
        r#"(module
            (memory (export "memory") {pages})
            (func (export "engine_free") (param i32 i32))
        )"#
    ))
    .unwrap();
    let runtime = wasmtime::Engine::new(&engine_config(crate::load::ENGINE_TARGET)).unwrap();
    let module = Module::from_binary(&runtime, &bytes).unwrap();
    let mut guest =
        Guest::instantiate(&module, &Interrupt::new(), None, Arc::from("test-version")).unwrap();
    guest
        .memory
        .write(&mut guest.store, pointer as usize, &frame)
        .unwrap();
    guest.answer(pointer, |_| {
        panic!("an error answer reached the caller's parser")
    })
}

#[test]
fn an_answer_one_byte_over_the_limit_is_refused_before_parsing() {
    // Bug: an answer larger than the limit is parsed and multiplies host memory.
    assert_eq!(
        answer_with_json_len(MODULE_ANSWER_LIMIT + 1),
        Err(EngineError::AnswerTooLarge)
    );
}

#[test]
fn an_answer_of_exactly_the_limit_is_read() {
    // Bug: an off-by-one refuses a full-size answer from a large audit.
    assert_eq!(
        answer_with_json_len(MODULE_ANSWER_LIMIT),
        Err(EngineError::Malformed(
            "engine returned InvalidRequest".into()
        ))
    );
}

fn report_session(frames: &[serde_json::Value], first_frame_len: Option<usize>) -> ModuleSession {
    let first_frame_bytes = first_frame_len.unwrap_or(0);
    let mut offset = 4096;
    let mut declarations = String::new();
    let mut pointers = Vec::new();
    for (index, frame) in frames.iter().enumerate() {
        let json = serde_json::to_vec(frame).unwrap();
        pointers.push(offset);
        let json_len = if index == 0 && first_frame_len.is_some() {
            assert!(first_frame_bytes >= json.len());
            first_frame_bytes
        } else {
            json.len()
        };
        let mut frame = (json_len as u32).to_le_bytes().to_vec();
        frame.extend(&json);
        let wat: String = frame.iter().map(|byte| format!(r"\{byte:02x}")).collect();
        declarations.push_str(&format!(r#"(data (i32.const {offset}) "{wat}")"#));
        offset += json_len + 4;
    }
    let pages = offset.div_ceil(64 * 1024);
    let first = pointers[0];
    let (first_len, pad) = if first_frame_len.is_some() {
        let payload = serde_json::to_vec(&frames[0]).unwrap().len();
        (first + 4 + payload, first_frame_bytes - payload)
    } else {
        (first, 0)
    };
    let mut resume = String::new();
    for (index, pointer) in pointers.iter().enumerate().skip(1) {
        resume.push_str(&format!(
            "(if (i32.eq (global.get $round) (i32.const {index}))
                (then (return (i32.const {pointer}))))"
        ));
    }
    let wasm = wat::parse_str(format!(
        r#"(module
            (memory (export "memory") {pages})
            (global $round (mut i32) (i32.const 0))
            {declarations}
            (func (export "engine_alloc") (param i32) (result i32) i32.const 1024)
            (func (export "engine_free") (param i32 i32))
            (func (export "session_begin") (param i32 i32) (result i32)
                (memory.fill (i32.const {first_len}) (i32.const 32) (i32.const {pad}))
                i32.const {first})
            (func (export "session_continue") (param i32 i32) (result i32)
                (global.set $round (i32.add (global.get $round) (i32.const 1)))
                {resume}
                unreachable)
        )"#
    ))
    .unwrap();
    let runtime = wasmtime::Engine::new(&engine_config(crate::load::ENGINE_TARGET)).unwrap();
    let module = Module::from_binary(&runtime, &wasm).unwrap();
    let guest = Guest::instantiate(&module, &Interrupt::new(), None, Arc::from("test")).unwrap();
    ModuleSession::new(guest, module, 1)
}

fn issue(line: u32) -> serde_json::Value {
    serde_json::json!({
        "rule_id": "example", "id": format!("example:a:{line}"),
        "check_id": "code_scan.example", "category": "security",
        "title": "Example", "description": "Test issue", "severity": "high",
        "confidence": "confirmed", "path": "a", "line": line
    })
}

fn report(count: usize, issues: Vec<serde_json::Value>) -> serde_json::Value {
    serde_json::json!({
        "checked_at": "1970-01-01T00:00:00+00:00", "framework": null,
        "issue_count": count, "high_count": count, "critical_count": 0,
        "medium_count": 0, "low_count": 0, "issues": issues,
        "skipped_scopes": {"nested_repositories": 0, "gitignored_directories": 0, "sample_names": []}
    })
}

fn end(report: serde_json::Value, coverage_count: usize) -> serde_json::Value {
    serde_json::json!({"end": {"report": report, "coverage_count": coverage_count}})
}

fn page(index: usize, data: serde_json::Value) -> serde_json::Value {
    serde_json::json!({"audit_page": {"index": index, "data": data}})
}

#[test]
fn multi_page_audit_assembles_the_same_issues_in_order_as_a_single_answer() {
    let issues = vec![issue(3), issue(1), issue(2)];
    let refusal = serde_json::json!({"path": "a", "reason": "unavailable"});
    let mut legacy_report = report(issues.len(), issues.clone());
    legacy_report["coverage"] = serde_json::json!([refusal]);
    let legacy = serde_json::json!({"done": {"audit": legacy_report}});
    let mut legacy = report_session(&[legacy], None);
    let frames = [
        page(0, serde_json::json!({"issues": issues[..2]})),
        page(1, serde_json::json!({"issues": issues[2..]})),
        page(2, serde_json::json!({"coverage": [refusal]})),
        page(3, end(report(issues.len(), vec![]), 1)),
    ];
    let request = crate::load_tests::audit();
    let paged = report_session(&frames, None).begin(&request).unwrap();
    assert_eq!(paged, legacy.begin(&request).unwrap());
}

#[test]
fn audit_page_over_its_frame_size_is_refused() {
    let frame = page(0, serde_json::json!({"issues": [issue(1)]}));
    let error = report_session(&[frame], Some(MAX_AUDIT_REPORT_FRAME_BYTES - 3))
        .begin(&crate::load_tests::audit())
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("audit report page exceeds the frame limit"),
        "{error}"
    );
}

#[test]
fn truncated_repeated_and_out_of_order_audit_pages_fail_the_scan() {
    let first = page(0, serde_json::json!({"issues": [issue(1)]}));
    let second = page(1, serde_json::json!({"issues": [issue(2)]}));
    let short_end = page(1, end(report(2, vec![]), 0));
    let missing_coverage = page(1, end(report(1, vec![]), 1));
    let end = page(2, end(report(2, vec![]), 0));
    let legacy = serde_json::json!({"done": {"audit": report(1, vec![issue(1)])}});
    for (frames, message) in [
        (
            vec![first.clone(), end.clone()],
            "expected audit report page 1, received 2",
        ),
        (
            vec![first.clone(), short_end],
            "audit report issue count does not match its pages",
        ),
        (
            vec![first.clone(), missing_coverage],
            "audit report coverage count does not match its pages",
        ),
        (
            vec![first.clone(), first.clone(), end.clone()],
            "expected audit report page 1, received 0",
        ),
        (
            vec![second, first.clone(), end],
            "expected audit report page 0, received 1",
        ),
        (
            vec![first.clone(), legacy],
            "audit report pages ended without a final page",
        ),
        (vec![first], "audit report page 1"),
    ] {
        let error = report_session(&frames, None)
            .begin(&crate::load_tests::audit())
            .unwrap_err();
        assert!(error.to_string().contains(message), "{error}");
    }
}

#[test]
fn an_audit_page_of_exactly_the_frame_limit_is_accepted() {
    let frames = [
        page(0, serde_json::json!({"issues": [issue(1)]})),
        page(1, end(report(1, vec![]), 0)),
    ];
    let mut session = report_session(&frames, Some(MAX_AUDIT_REPORT_FRAME_BYTES - 4));
    assert!(matches!(
        session.begin(&crate::load_tests::audit()),
        Ok(Step::Done { done: Done::Audit(report) }) if report.issues.len() == 1
    ));
}

#[test]
fn issues_after_coverage_fail_the_audit() {
    let frames = [
        page(
            0,
            serde_json::json!({"coverage": [{"path": "a", "reason": "unavailable"}]}),
        ),
        page(1, serde_json::json!({"issues": [issue(1)]})),
        page(2, end(report(1, vec![]), 1)),
    ];
    assert_eq!(
        report_session(&frames, None).begin(&crate::load_tests::audit()),
        Err(EngineError::malformed(
            "unexpected audit report page contents"
        ))
    );
}

#[test]
fn empty_issues_or_coverage_pages_fail_the_audit() {
    for data in [
        serde_json::json!({"issues": []}),
        serde_json::json!({"coverage": []}),
    ] {
        let frames = [page(0, data), page(1, end(report(0, vec![]), 0))];
        assert_eq!(
            report_session(&frames, None).begin(&crate::load_tests::audit()),
            Err(EngineError::malformed(
                "unexpected audit report page contents"
            ))
        );
    }
}

#[test]
fn audit_pages_cannot_exceed_the_total_report_budget() {
    let frames = [
        page(0, serde_json::json!({"issues": [issue(1)]})),
        page(1, serde_json::json!({"issues": [issue(2)]})),
        page(2, end(report(2, vec![]), 0)),
    ];
    let bytes = frames[..2]
        .iter()
        .map(|page| serde_json::to_vec(page).unwrap().len() + 4)
        .sum::<usize>()
        - 1;
    let mut session = report_session(&frames, None);
    session.page_limits.bytes = bytes;
    let error = session.begin(&crate::load_tests::audit()).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("audit report exceeds the total page byte limit"),
        "{error}"
    );
}

#[test]
fn an_expired_page_sequence_fails_before_reading_more_pages() {
    let frames = [
        page(0, serde_json::json!({"issues": [issue(1)]})),
        page(1, end(report(1, vec![]), 0)),
    ];
    let mut session = report_session(&frames, None);
    session.page_limits.timeout = Duration::ZERO;
    assert_eq!(
        session.begin(&crate::load_tests::audit()),
        Err(EngineError::TimedOut)
    );
}

#[test]
fn a_paging_failure_preserves_its_diagnostic_and_discards_prior_issues() {
    let message = "The audit report item exceeds the page frame limit.";
    let frames = [
        page(0, serde_json::json!({"issues": [issue(1)]})),
        serde_json::json!({"done": {"audit_failed": {"analysis_failed": message}}}),
    ];
    assert_eq!(
        report_session(&frames, None).begin(&crate::load_tests::audit()),
        Ok(Step::Done {
            done: Done::AuditFailed(sitecmd_protocol::engine_abi::AuditFailure::AnalysisFailed(
                message.into()
            )),
        })
    );
}
