//! Host adapter for fix text and template requests.

use std::time::Instant;

use sitecmd_engine_host::wants::{self, ReadBudget};
use sitecmd_engine_host::{Engine, Interrupt};
use sitecmd_protocol::engine_abi::{
    Done, FixTextTarget, RelPath, SessionBegin, Step, Task, Want, WantAnswer, AUDIT_MAX_FILE_BYTES,
};

use super::audit::AuditDeadline;
use super::engine_io::ProjectIo;
use super::project_listing::ProjectListing;

pub(crate) fn request(task: Task, project: Option<&ProjectListing>) -> Result<Done, String> {
    request_with_file(task, project, |_, _| {})
}

pub(crate) fn request_with_file(
    task: Task,
    project: Option<&ProjectListing>,
    handed_file: impl FnMut(&RelPath, &[u8]),
) -> Result<Done, String> {
    let deadline = AuditDeadline::from_env().map_err(|error| error.to_string())?;
    let engine = sitecmd_engine_host::load().map_err(|error| error.to_string())?;
    run_fix_session(
        &engine,
        &Interrupt::new(),
        deadline.at,
        task,
        project,
        handed_file,
    )
}

fn run_fix_session(
    engine: &Engine,
    interrupt: &Interrupt,
    deadline: Instant,
    task: Task,
    project: Option<&ProjectListing>,
    mut handed_file: impl FnMut(&RelPath, &[u8]),
) -> Result<Done, String> {
    let mut session = engine
        .session_with_cancellation(interrupt, deadline, || false)
        .map_err(|error| error.to_string())?;
    let request = SessionBegin {
        task,
        listing: project.map_or_else(Default::default, |project| project.wire().clone()),
        options: Default::default(),
        now_ms: 0,
        text_budget: AUDIT_MAX_FILE_BYTES,
        host: Default::default(),
    };
    let mut step = session.begin(&request).map_err(|error| error.to_string())?;
    if let Step::Wants { wants } = &step {
        let (Some(project), [want @ Want::File { path }]) = (project, wants.as_slice()) else {
            return Err("The engine requested unexpected inputs for a fix.".into());
        };
        let mut budget = ReadBudget::new(AUDIT_MAX_FILE_BYTES, AUDIT_MAX_FILE_BYTES);
        let (answer, bytes) =
            wants::answer(&request, &mut budget, &ProjectIo::new(project), want).into_parts();
        if matches!(answer, WantAnswer::File { .. }) {
            handed_file(path, &bytes);
        }
        step = session
            .resume(vec![answer], &bytes)
            .map_err(|error| error.to_string())?;
    }
    match step {
        Step::Done { done } => Ok(done),
        Step::Wants { .. } => Err("The engine requested another file for a fix.".into()),
        Step::AuditPage { .. } => Err("The engine returned an audit page for a fix.".into()),
    }
}

pub(crate) fn fix_text(targets: Vec<FixTextTarget>) -> Result<Vec<String>, String> {
    const BATCH_SIZE: usize = 128;
    let mut output = Vec::with_capacity(targets.len());
    let mut remaining = targets.into_iter();
    loop {
        let targets: Vec<_> = remaining.by_ref().take(BATCH_SIZE).collect();
        let count = targets.len();
        if count == 0 {
            return Ok(output);
        }
        match request(Task::FixText { targets }, None)? {
            Done::FixText(mut texts) if texts.len() == count => output.append(&mut texts),
            _ => return Err("The engine returned invalid fix text.".into()),
        }
    }
}

pub(crate) fn one_fix_text(target: FixTextTarget) -> Result<String, String> {
    fix_text(vec![target]).map(|mut texts| texts.remove(0))
}

#[cfg(test)]
mod tests {
    use super::*;
    use sitecmd_engine_host::{load_bytes, EngineError};
    use sitecmd_protocol::engine_abi::{encode_answer, EngineInfo, ENGINE_ABI_VERSION};
    use std::{sync::mpsc, thread, time::Duration};

    #[test]
    fn a_spinning_fix_session_times_out() {
        let info = EngineInfo {
            abi_version: ENGINE_ABI_VERSION,
            module_version: "test-version".into(),
            manifest_digest: "0".repeat(16).try_into().unwrap(),
            code_rules: vec![],
            local_checks: vec![],
        };
        let info: String = encode_answer(&serde_json::to_vec(&info).unwrap())
            .iter()
            .map(|byte| format!(r"\{byte:02x}"))
            .collect();
        let bytes = wat::parse_str(format!(
            r#"(module
                (memory (export "memory") 1)
                (data (i32.const 16) "{info}")
                (func (export "engine_info") (result i32) i32.const 16)
                (func (export "engine_alloc") (param i32) (result i32) i32.const 1024)
                (func (export "engine_free") (param i32 i32))
                (func (export "session_begin") (param i32 i32) (result i32)
                    (loop br 0) unreachable))"#
        ))
        .unwrap();
        let engine = load_bytes(&bytes, None).unwrap();
        let interrupt = Interrupt::new();
        let session_interrupt = interrupt.clone();
        let (finished, result) = mpsc::channel();
        let worker = thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_millis(200);
            let task = Task::FixText { targets: vec![] };
            let outcome =
                run_fix_session(&engine, &session_interrupt, deadline, task, None, |_, _| {});
            finished.send(outcome).unwrap();
        });
        let outcome = result.recv_timeout(Duration::from_secs(2));
        interrupt.trigger();
        worker.join().unwrap();
        assert_eq!(
            outcome.expect("fix guest exceeded the session deadline"),
            Err(EngineError::TimedOut.to_string())
        );
    }
}
