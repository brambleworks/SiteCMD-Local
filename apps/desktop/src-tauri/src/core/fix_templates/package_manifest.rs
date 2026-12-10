//! Bounded reads of a checkout's package manifest.

use std::path::Path;

pub fn package_json(root: &Path) -> Option<serde_json::Value> {
    let text = crate::core::safe_fs::read_bounded_text(
        root,
        Path::new("package.json"),
        sitecmd_protocol::engine_abi::AUDIT_MAX_FILE_BYTES,
    )
    .ok()?;
    serde_json::from_str(&text).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn package_json_refuses_linked_and_oversized_manifests() {
        let project = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let source = outside.path().join("package.json");
        let manifest = project.path().join("package.json");
        std::fs::write(&source, r#"{"name":"outside"}"#).unwrap();
        std::os::unix::fs::symlink(source, &manifest).unwrap();
        assert!(package_json(project.path()).is_none());

        std::fs::remove_file(&manifest).unwrap();
        let bytes = sitecmd_protocol::engine_abi::AUDIT_MAX_FILE_BYTES as usize;
        std::fs::write(&manifest, format!("{{}}{}", " ".repeat(bytes))).unwrap();
        assert!(package_json(project.path()).is_none());
    }
}
