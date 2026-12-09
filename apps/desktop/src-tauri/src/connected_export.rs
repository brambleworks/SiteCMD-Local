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

/// Check a named credential input without including its value in diagnostics.
pub fn validate_env_name(name: &str, flag: &str) -> Result<(), String> {
    if name.trim().is_empty() {
        return Err(format!("{flag} cannot be empty"));
    }
    let mut bytes = name.bytes();
    if !bytes
        .next()
        .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        || !bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Err(format!("{flag} needs a variable name with letters, digits, or underscores, starting with a letter or underscore."));
    }
    Ok(())
}

fn validate_export_path(path: &Path) -> Result<(), String> {
    if path.as_os_str().as_encoded_bytes().starts_with(b"{") {
        return Err("--connection-export needs a file path. Map the export into an environment variable to pass it as a secret.".into());
    }
    Ok(())
}

impl ExportSource {
    pub fn for_env(name: String) -> Result<Self, String> {
        validate_env_name(&name, "--connection-env")?;
        Ok(Self::Env(name))
    }

    pub fn for_file(path: PathBuf) -> Result<Self, String> {
        validate_export_path(&path)?;
        Ok(Self::File(path))
    }

    pub(crate) fn open(&self) -> Result<ImportedSiteConnection, String> {
        let serialized = match self {
            Self::Env(name) => {
                validate_env_name(name, "--connection-env")?;
                let missing = || {
                    if name == CONNECTION_SECRET {
                        "SITECMD_CONNECTION is missing or empty. Map the SITECMD_CONNECTION secret into this step's environment. If the repository has no secret, run `sitecmd connect <url>` from its checkout.".to_string()
                    } else {
                        "The variable named by --connection-env is missing or empty.".to_string()
                    }
                };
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
    validate_export_path(path)?;
    crate::app_identity::validate_private_file_target(path)
        .map_err(|error| format!("refused unsafe connection export: {error}"))?;
    let file = std::fs::File::open(path)
        .map_err(|error| format!("failed to open the connection export: {error}"))?;
    let metadata = file
        .metadata()
        .map_err(|error| format!("failed to inspect the connection export: {error}"))?;
    if !metadata.is_file() || metadata.len() > MAX_CONNECTION_EXPORT_BYTES as u64 {
        return Err("connection export is not a bounded regular file".into());
    }
    let mut serialized = Zeroizing::new(String::with_capacity(metadata.len() as usize));
    file.take(MAX_CONNECTION_EXPORT_BYTES as u64 + 1)
        .read_to_string(&mut serialized)
        .map_err(|error| format!("failed to read the connection export: {error}"))?;
    Ok(serialized)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExportContent {
    schema_version: u16,
    site_id: String,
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
    pub fingerprint_key_version: u16,
    pub fingerprint_key: [u8; KEY_LEN],
}

impl std::fmt::Debug for ImportedSiteConnection {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ImportedSiteConnection")
            .field("site_id", &self.site_id)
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
    if content.site_id.trim().is_empty() {
        return Err("connection export needs a site".into());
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

/// Any export this CLI can't decode, including an older format, gets the same next step.
const UNREADABLE_EXPORT: &str = "SiteCMD can't read this connection export. Run `sitecmd connect <url> --rotate` from the repository checkout to write a new SITECMD_CONNECTION.";

pub(crate) fn decode_site_connection(serialized: &str) -> Result<ImportedSiteConnection, String> {
    if serialized.len() > MAX_CONNECTION_EXPORT_BYTES {
        return Err("connection export is too large".into());
    }
    let mut content: ExportContent =
        serde_json::from_str(serialized).map_err(|_| UNREADABLE_EXPORT.to_string())?;
    validate_content(&content)?;
    let mut fingerprint_key = Zeroizing::new([0; KEY_LEN]);
    hex::decode_to_slice(&content.fingerprint_key, fingerprint_key.as_mut())
        .map_err(|_| "connection export has an invalid fingerprint key")?;
    Ok(ImportedSiteConnection {
        site_id: std::mem::take(&mut content.site_id),
        fingerprint_key_version: content.fingerprint_key_version,
        fingerprint_key: *fingerprint_key,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connection_secret_round_trips_without_an_unused_environment_scope() {
        let secret = encode_site_connection(&ImportedSiteConnection {
            site_id: "site-example".into(),
            fingerprint_key_version: 3,
            fingerprint_key: [7; KEY_LEN],
        })
        .unwrap();
        let serialized = std::str::from_utf8(&secret).unwrap();
        let export: serde_json::Value = serde_json::from_str(serialized).unwrap();
        assert_eq!(export["schema_version"], 1);
        assert_eq!(export["site_id"], "site-example");
        assert!(export.get("environment_scope_key").is_none());
        assert_eq!(export["fingerprint_key_version"], 3);
        assert_eq!(export["fingerprint_key"], hex::encode([7; KEY_LEN]));
        let parsed = decode_site_connection(serialized).unwrap();
        assert_eq!(parsed.fingerprint_key, [7; KEY_LEN]);
        assert_eq!(parsed.site_id, "site-example");
        assert_eq!(parsed.fingerprint_key_version, 3);
        assert_eq!(export.as_object().unwrap().len(), 4);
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
        for length in [1, 36, 64, 96] {
            let export = encode_site_connection(&ImportedSiteConnection {
                site_id: "s".repeat(length),
                fingerprint_key_version: 2,
                fingerprint_key: [0xab; KEY_LEN],
            })
            .unwrap();

            assert_eq!(
                export.capacity(),
                export.len(),
                "serialize the full plaintext in one allocation for site ID length {length}"
            );
        }
    }

    #[test]
    fn unreadable_exports_point_to_rotation_without_echoing_values() {
        // Bug: a 2.2.x encrypted export failed as "not valid JSON" with no next step.
        let scoped = serde_json::json!({
            "schema_version": 1,
            "site_id": "private-site-fixture",
            "environment_scope_key": "https://private-scope.example",
            "fingerprint_key_version": 3,
            "fingerprint_key": hex::encode([7; KEY_LEN]),
        });
        let encrypted = serde_json::json!({
            "schema_version": 1,
            "kdf": { "name": "argon2id", "salt": "private-salt-fixture" },
            "cipher": { "name": "xchacha20poly1305", "ciphertext": "private-ciphertext-fixture" },
        });
        for export in [
            scoped.to_string(),
            encrypted.to_string(),
            "private-text-fixture".to_string(),
        ] {
            let error = decode_site_connection(&export).unwrap_err();
            assert_eq!(error, UNREADABLE_EXPORT);
            assert!(!error.contains("private-"), "{error}");
        }
    }

    #[test]
    fn an_export_in_another_format_version_is_refused() {
        let secret = serde_json::json!({
            "schema_version": 2,
            "site_id": "site-example",
            "fingerprint_key_version": 3,
            "fingerprint_key": hex::encode([7; KEY_LEN]),
        });
        assert_eq!(
            decode_site_connection(&secret.to_string()).unwrap_err(),
            "connection export uses an unsupported format"
        );
    }
}

#[cfg(test)]
#[test]
fn an_open_failure_omits_the_secret_like_path() {
    let path = "sitecmd_ci_fixture_credential";
    let error = ExportSource::File(path.into()).open().unwrap_err();
    assert!(!error.contains(path), "{error}");
}
