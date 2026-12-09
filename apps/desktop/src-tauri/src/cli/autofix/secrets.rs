//! Read the site fingerprint key for an autofix job.

use sitecmd_protocol::sync::ProjectFingerprintKey;

use crate::connected_export::ExportSource;

pub(super) fn site_fingerprint_key(export: &ExportSource) -> Result<ProjectFingerprintKey, String> {
    let connection = export.open().map_err(|error| match export {
        ExportSource::Env(_) => error,
        ExportSource::File(_) => "the connection export could not be read".to_string(),
    })?;
    Ok(ProjectFingerprintKey::from_bytes(
        connection.fingerprint_key,
    ))
}
