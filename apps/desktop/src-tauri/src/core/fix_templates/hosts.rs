//! Repository-config host detection: the platform file decides, the live
//! detected stack is only a hint. Vercel is the launch host.

use std::path::Path;

use super::{HostKind, HostTarget};

const VERCEL_CONFIG: &str = "vercel.json";

pub fn detect(root: &Path) -> Vec<HostTarget> {
    let mut targets = Vec::new();
    if let Ok(source) = crate::core::safe_fs::read_bounded_text(
        root,
        Path::new(VERCEL_CONFIG),
        sitecmd_protocol::engine_abi::AUDIT_MAX_FILE_BYTES,
    ) {
        if serde_json::from_str::<serde_json::Value>(&source).is_ok_and(|value| value.is_object()) {
            targets.push(HostTarget {
                config_path: VERCEL_CONFIG.into(),
                kind: HostKind::Vercel,
            });
        }
    }
    targets
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn host_detection_refuses_linked_and_oversized_vercel_configs() {
        let project = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let source = outside.path().join(VERCEL_CONFIG);
        let config = project.path().join(VERCEL_CONFIG);
        std::fs::write(&source, "{}").unwrap();
        std::os::unix::fs::symlink(source, &config).unwrap();
        assert!(detect(project.path()).is_empty());

        std::fs::remove_file(&config).unwrap();
        let bytes = sitecmd_protocol::engine_abi::AUDIT_MAX_FILE_BYTES as usize;
        std::fs::write(&config, format!("{{}}{}", " ".repeat(bytes))).unwrap();
        assert!(detect(project.path()).is_empty());
    }

    #[test]
    fn detects_vercel_from_a_json_object_config() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures/fix_templates/vercel/host");
        let targets = detect(&root);
        assert_eq!(
            targets,
            vec![HostTarget {
                config_path: "vercel.json".into(),
                kind: HostKind::Vercel
            }]
        );
    }

    #[test]
    fn detects_the_host_for_each_header_fixer_fixture() {
        // Bug: Host detection can discard configurations before the fixer checks them.
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures/fix_templates/vercel/x-content-type-options");
        for fixture in [
            "basic",
            "already-set",
            "unmet",
            "conflicting-value",
            "narrower-source",
        ] {
            assert_eq!(
                detect(&root.join(fixture)),
                vec![HostTarget {
                    kind: HostKind::Vercel,
                    config_path: "vercel.json".into(),
                }],
                "{fixture}"
            );
        }
    }

    #[test]
    fn ignores_a_vercel_config_that_is_not_an_object() {
        let temp = tempfile::tempdir().unwrap();
        std::fs::write(temp.path().join("vercel.json"), "[]").unwrap();
        assert!(detect(temp.path()).is_empty());
    }

    #[test]
    fn detects_nothing_in_an_empty_checkout() {
        let temp = tempfile::tempdir().unwrap();
        assert!(detect(temp.path()).is_empty());
    }
}
