use std::{
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    process::{Command, Output},
};

pub(super) struct Project {
    pub(super) dir: tempfile::TempDir,
    launches: PathBuf,
}

impl Project {
    pub(super) fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let launches = dir.path().join("launches.log");
        let bin = dir.path().join("bin");
        std::fs::create_dir(&bin).unwrap();
        for launcher in ["open", "xdg-open"] {
            let path = bin.join(launcher);
            std::fs::write(
                &path,
                "#!/bin/sh\nprintf '%s\\n' \"$@\" >> \"$LAUNCH_LOG\"\n",
            )
            .unwrap();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        Self { dir, launches }
    }

    pub(super) fn command(&self) -> Command {
        let mut command = Command::new(super::cli_binary());
        let mut paths = vec![self.dir.path().join("bin")];
        paths.extend(std::env::split_paths(
            &std::env::var_os("PATH").unwrap_or_default(),
        ));
        command
            .current_dir(self.dir.path())
            .env("PATH", std::env::join_paths(paths).unwrap())
            .env("HOME", self.dir.path())
            .env("XDG_DATA_HOME", self.dir.path())
            .env("LAUNCH_LOG", &self.launches);
        command
    }

    pub(super) fn configure(&self, url: &str) {
        sitecmd_runtime::cli::write_config(
            &self.dir.path().join(".sitecmd"),
            &sitecmd_runtime::cli::CliConfig::new(url, "Fixture"),
        )
        .unwrap();
    }

    pub(super) fn assert_no_handoff(&self, output: &str) {
        let launches = std::fs::read_to_string(&self.launches).unwrap_or_default();
        assert!(
            launches.is_empty()
                && !output.to_lowercase().contains("desktop")
                && !output.contains("sitecmd://"),
            "launches: {launches:?}; output: {output}"
        );
    }
}

pub(super) fn rendered(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}
