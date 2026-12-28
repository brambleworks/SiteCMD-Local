//! Inspect or save the engine embedded in this binary.

use serde::Serialize;
use sha2::{Digest, Sha256};
use sitecmd_engine_host::load;
use std::{path::PathBuf, time::Instant};

use super::arguments::{next_value, unexpected_argument, unknown_command_or_option};

pub use sitecmd_engine_host::{embedded_module, unpinned, Interrupt};

pub const HELP: &str = "Usage: sitecmd engine info [--json] [--save <path>]";

#[derive(Serialize)]
struct EngineInfo<'a> {
    version: &'a str,
    sha256: String,
    abi: u32,
    imports: u32,
    exports: Vec<String>,
    load_ms: u128,
}

pub fn run(mut args: impl Iterator<Item = String>) -> Result<String, String> {
    let usage_error = |error: String| format!("{error}\nRun `sitecmd engine --help` for usage.");
    match args.next().as_deref() {
        Some("info") => {}
        Some(token) => return Err(usage_error(unknown_command_or_option(token))),
        None => return Err(HELP.into()),
    }
    let mut json = false;
    let mut save = None;
    while let Some(option) = args.next() {
        match option.as_str() {
            "--json" => json = true,
            "--save" => {
                save = Some(PathBuf::from(
                    next_value(&mut args, "--save").map_err(usage_error)?,
                ));
            }
            token => return Err(usage_error(unexpected_argument(token))),
        }
    }

    let start = Instant::now();
    let engine = load().map_err(|error| error.to_string())?;
    let load_ms = start.elapsed().as_millis();
    let info = EngineInfo {
        version: &engine.info().module_version,
        sha256: module_sha256(embedded_module()),
        abi: engine.info().abi_version,
        imports: 0,
        exports: engine.exports(),
        load_ms,
    };
    if let Some(path) = save {
        super::export::write_report_file(&path, embedded_module(), None).map_err(|error| {
            format!("Could not write the engine to the file named by --save: {error}")
        })?;
    }
    if json {
        serde_json::to_string_pretty(&info).map_err(|error| error.to_string())
    } else {
        Ok(format!(
            "version: {}\nsha256: {}\nabi: {}\nimports: {}\nexports: {}\nload_ms: {}",
            info.version,
            info.sha256,
            info.abi,
            info.imports,
            info.exports.join(", "),
            info.load_ms
        ))
    }
}

pub fn module_sha256(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}
