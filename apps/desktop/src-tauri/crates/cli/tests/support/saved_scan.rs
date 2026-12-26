//! A home folder for one test, so the CLI's own files never reach the real one.

use std::path::Path;
use std::process::Command;

pub fn use_home<'a>(command: &'a mut Command, home: &Path) -> &'a mut Command {
    for name in ["HOME", "XDG_DATA_HOME", "LOCALAPPDATA"] {
        command.env(name, home);
    }
    command
}

/// Save a scan as the CLI does, with its record in the home folder.
pub fn save(home: &Path, config: &Path, contents: &str) {
    std::fs::write(config.join("last-scan.json"), contents).unwrap();
    let data = if cfg!(target_os = "macos") {
        home.join("Library/Application Support")
    } else {
        home.into()
    };
    let storage = data.join(sitecmd_runtime::app_identity::STORAGE_DIR_NAME);
    sitecmd_runtime::cli::saved_scan::record(&storage, config, contents).unwrap();
}
