//! Transfer of a connected site's fingerprint key without a service credential.

use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sitecmd_protocol::sync::FINGERPRINT_KEY_LEN as KEY_LEN;
use zeroize::{Zeroize, Zeroizing};

use crate::constants::MAX_CONNECTION_EXPORT_BYTES;

const EXPORT_SCHEMA_VERSION: u16 = 1;
pub(crate) const CONNECTION_SECRET: &str = "SITECMD_CONNECTION";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExportSource {
    File(PathBuf),
    Env(String),
}

impl Default for ExportSource {
    fn default() -> Self {
        Self::Env(CONNECTION_SECRET.into())
    }
}

impl ExportSource {
    pub fn for_env(name: String) -> Result<Self, String> {
        if name.trim().is_empty() {
            return Err("--connection-env cannot be empty".into());
        }
        Ok(Self::Env(name))
    }

    pub(crate) fn open(&self) -> Result<ImportedSiteConnection, String> {
        let serialized = match self {
            Self::Env(name) => {
                let missing = || format!("{name} is missing or empty");
                let value = Zeroizing::new(std::env::var(name).map_err(|_| missing())?);
                if value.trim().is_empty() {
                    return Err(missing());
                }
                value
            }
            Self::File(path) => read_connection_export(path)?,
        };
        decode_site_connection(&serialized)
    }
}

fn read_connection_export(path: &Path) -> Result<Zeroizing<String>, String> {
    crate::app_identity::validate_private_file_target(path)
        .map_err(|error| format!("refused unsafe connection export: {error}"))?;
    let file = std::fs::File::open(path)
        .map_err(|error| format!("failed to open {}: {error}", path.display()))?;
    let metadata = file
        .metadata()
        .map_err(|error| format!("failed to inspect {}: {error}", path.display()))?;
    if !metadata.is_file() || metadata.len() > MAX_CONNECTION_EXPORT_BYTES as u64 {
        return Err("connection export is not a bounded regular file".into());
    }
    let mut serialized = Zeroizing::new(String::with_capacity(metadata.len() as usize));
    file.take(MAX_CONNECTION_EXPORT_BYTES as u64 + 1)
        .read_to_string(&mut serialized)
        .map_err(|error| format!("failed to read {}: {error}", path.display()))?;
    Ok(serialized)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExportContent {
    schema_version: u16,
    site_id: String,
    environment_scope_key: String,
    fingerprint_key_version: u16,
    fingerprint_key: String,
}

impl Drop for ExportContent {
    fn drop(&mut self) {
        self.fingerprint_key.zeroize();
    }
}

/// Connection material with the key redacted from debug output.
#[derive(Clone, PartialEq, Eq)]
pub struct ImportedSiteConnection {
    pub site_id: String,
    pub environment_scope_key: String,
    pub fingerprint_key_version: u16,
    pub fingerprint_key: [u8; KEY_LEN],
}

impl std::fmt::Debug for ImportedSiteConnection {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ImportedSiteConnection")
            .field("site_id", &self.site_id)
            .field("environment_scope_key", &self.environment_scope_key)
            .field("fingerprint_key_version", &self.fingerprint_key_version)
            .field("fingerprint_key", &"[redacted]")
            .finish()
    }
}

impl Drop for ImportedSiteConnection {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl Zeroize for ImportedSiteConnection {
    fn zeroize(&mut self) {
        self.fingerprint_key.zeroize();
    }
}

fn validate_content(content: &ExportContent) -> Result<(), String> {
    if content.schema_version != EXPORT_SCHEMA_VERSION {
        return Err("connection export uses an unsupported format".into());
    }
    if content.site_id.trim().is_empty() || content.environment_scope_key.trim().is_empty() {
        return Err("connection export needs a site and environment".into());
    }
    if content.fingerprint_key_version == 0 {
        return Err("connection export needs a positive fingerprint key version".into());
    }
    Ok(())
}

pub(crate) fn encode_site_connection(
    connection: &ImportedSiteConnection,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let content = ExportContent {
        schema_version: EXPORT_SCHEMA_VERSION,
        site_id: connection.site_id.clone(),
        environment_scope_key: connection.environment_scope_key.clone(),
        fingerprint_key_version: connection.fingerprint_key_version,
        fingerprint_key: hex::encode(connection.fingerprint_key),
    };
    validate_content(&content)?;
    serialize_content(&content)
}

fn serialize_content(content: &ExportContent) -> Result<Zeroizing<Vec<u8>>, String> {
    struct Length(usize);

    impl Write for Length {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0 = self
                .0
                .checked_add(bytes.len())
                .ok_or_else(|| io::Error::other("export too large"))?;
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    let failed = |_| "failed to encode connection export".to_string();
    let mut length = Length(0);
    serde_json::to_writer(&mut length, content).map_err(failed)?;
    if length.0 > MAX_CONNECTION_EXPORT_BYTES {
        return Err("connection export is too large".into());
    }
    // Reserve the full size before writing any key material.
    let mut serialized = Zeroizing::new(Vec::with_capacity(length.0));
    serde_json::to_writer(&mut *serialized, content).map_err(failed)?;
    Ok(serialized)
}

pub(crate) fn decode_site_connection(serialized: &str) -> Result<ImportedSiteConnection, String> {
    if serialized.len() > MAX_CONNECTION_EXPORT_BYTES {
        return Err("connection export is too large".into());
    }
    let mut content: ExportContent = serde_json::from_str(serialized)
        .map_err(|_| "connection export is not valid JSON".to_string())?;
    validate_content(&content)?;
    let mut fingerprint_key = Zeroizing::new([0; KEY_LEN]);
    hex::decode_to_slice(&content.fingerprint_key, fingerprint_key.as_mut())
        .map_err(|_| "connection export has an invalid fingerprint key")?;
    Ok(ImportedSiteConnection {
        site_id: std::mem::take(&mut content.site_id),
        environment_scope_key: std::mem::take(&mut content.environment_scope_key),
        fingerprint_key_version: content.fingerprint_key_version,
        fingerprint_key: *fingerprint_key,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connection_secret_round_trips_in_one_value() {
        let secret = encode_site_connection(&ImportedSiteConnection {
            site_id: "site-example".into(),
            environment_scope_key: "https://example.com".into(),
            fingerprint_key_version: 3,
            fingerprint_key: [7; KEY_LEN],
        })
        .unwrap();
        let serialized = std::str::from_utf8(&secret).unwrap();
        let export: serde_json::Value = serde_json::from_str(serialized).unwrap();
        assert_eq!(export["schema_version"], 1);
        assert_eq!(export["site_id"], "site-example");
        assert_eq!(export["environment_scope_key"], "https://example.com");
        assert_eq!(export["fingerprint_key_version"], 3);
        assert_eq!(export["fingerprint_key"], hex::encode([7; KEY_LEN]));
        let parsed = decode_site_connection(serialized).unwrap();
        assert_eq!(parsed.fingerprint_key, [7; KEY_LEN]);
        assert_eq!(parsed.site_id, "site-example");
        assert_eq!(parsed.environment_scope_key, "https://example.com");
        assert_eq!(parsed.fingerprint_key_version, 3);
        assert_eq!(export.as_object().unwrap().len(), 5);
        assert!(!format!("{parsed:?}").contains(&hex::encode([7; KEY_LEN])));

        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("connection.json");
        std::fs::write(&file, secret.as_slice()).unwrap();
        assert_eq!(ExportSource::File(file).open().unwrap(), parsed);
        let env = "SITECMD_TEST_SINGLE_CONNECTION";
        std::env::set_var(env, serialized);
        assert_eq!(ExportSource::Env(env.into()).open().unwrap(), parsed);
        std::env::remove_var(env);
    }

    #[test]
    fn connect_export_plaintext_does_not_grow_while_writing_the_key() {
        for length in [67, 68, 100, 131] {
            let export = encode_site_connection(&ImportedSiteConnection {
                site_id: "s".repeat(36),
                environment_scope_key: format!("https://example.com/{}", "x".repeat(length - 20)),
                fingerprint_key_version: 2,
                fingerprint_key: [0xab; KEY_LEN],
            })
            .unwrap();

            assert!(export.len() > 256 && export.len() < 512);
            assert_eq!(
                export.capacity(),
                export.len(),
                "serialize the full plaintext in one allocation for URL length {length}"
            );
        }
    }

    #[test]
    fn an_export_in_another_format_version_is_refused() {
        let secret = serde_json::json!({
            "schema_version": 2,
            "site_id": "site-example",
            "environment_scope_key": "https://example.com",
            "fingerprint_key_version": 3,
            "fingerprint_key": hex::encode([7; KEY_LEN]),
        });
        assert_eq!(
            decode_site_connection(&secret.to_string()).unwrap_err(),
            "connection export uses an unsupported format"
        );
    }
}
