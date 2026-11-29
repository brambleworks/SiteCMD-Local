use crate::core::safe_fs::open_project_subdir;
use cap_std::fs::Dir;
use sitecmd_protocol::engine_abi::AuditFailure;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use crate::core::project_listing::MAX_METADATA_PROBE_ENTRIES;

pub(super) fn disk_children(
    root: &Dir,
    relative: &Path,
    path: &Path,
    remaining: &mut usize,
    accept: impl Fn(&OsStr) -> bool,
) -> Result<Vec<PathBuf>, AuditFailure> {
    let mut children = Vec::new();
    let Ok(entries) = open_project_subdir(root, relative).and_then(|dir| dir.entries()) else {
        return Ok(children);
    };
    for entry in entries {
        *remaining = remaining.checked_sub(1).ok_or_else(|| {
            AuditFailure::AnalysisFailed(format!(
                "Code Scan reached the {MAX_METADATA_PROBE_ENTRIES} entry framework metadata probe budget. Coverage is incomplete and no report was produced."
            ))
        })?;
        if let Ok(entry) = entry {
            let name = entry.file_name();
            if accept(&name) {
                children.push(path.join(name));
            }
        }
    }
    children.sort_unstable();
    Ok(children)
}

#[cfg(test)]
mod tests {
    use crate::core::project_listing::probe_facts::disk_children;
    use cap_std::fs::Dir;
    use sitecmd_protocol::engine_abi::AuditFailure;
    use std::ffi::OsStr;
    use std::path::Path;

    #[test]
    fn ignored_framework_directory_probe_cannot_return_more_than_its_budget() {
        let root = tempfile::tempdir().unwrap();
        let relative = Path::new("ignored");
        let path = root.path().join(relative);
        std::fs::create_dir(&path).unwrap();
        for name in ["one.info.yml", "two.info.yml", "ordinary.txt"] {
            std::fs::write(path.join(name), "").unwrap();
        }
        let dir = Dir::open_ambient_dir(root.path(), cap_std::ambient_authority()).unwrap();
        let suffix = |name: &OsStr| {
            name.to_str()
                .is_some_and(|name| name.ends_with(".info.yml"))
        };
        assert!(matches!(
            disk_children(&dir, relative, &path, &mut 2, suffix),
            Err(AuditFailure::AnalysisFailed(message)) if message.contains("Coverage is incomplete")
        ));
        assert_eq!(
            disk_children(&dir, relative, &path, &mut 3, suffix).unwrap(),
            [path.join("one.info.yml"), path.join("two.info.yml")]
        );
    }
}
