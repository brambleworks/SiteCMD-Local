//! Origin-scoped credential enumeration and authenticated token retirement.

use super::{decode_token, CredentialStore, Error, StoreLocation, StoredToken};
use crate::connected_codes::CodeRefusal;
use crate::connected_service::ConnectedServiceClient;

#[derive(Default)]
pub(in crate::cli) struct StoredCredentials {
    pub(in crate::cli) tokens: Vec<StoredToken>,
    pub(in crate::cli) locations: Vec<StoreLocation>,
    pub(in crate::cli) errors: Vec<String>,
}

impl StoredCredentials {
    fn add(&mut self, token: StoredToken, location: StoreLocation) {
        if !self.tokens.iter().any(|known| known.token == token.token) {
            self.tokens.push(token);
        }
        self.locations.push(location);
    }
}

impl CredentialStore {
    /// Read all distinct stored bearers before replacing any credential at login.
    pub fn read_stored_all(&self) -> Result<Vec<StoredToken>, String> {
        let stored = self.stored_credentials()?;
        match stored.errors.into_iter().next() {
            Some(error) => Err(error),
            None => Ok(stored.tokens),
        }
    }

    /// Every persisted store containing a token, including identical bearer copies.
    pub fn stored_locations(&self) -> Result<Vec<StoreLocation>, String> {
        let stored = self.stored_credentials()?;
        match stored.errors.into_iter().next() {
            Some(error) => Err(error),
            None => Ok(stored.locations),
        }
    }

    pub(in crate::cli) fn stored_credentials(&self) -> Result<StoredCredentials, String> {
        self.validate_origin()?;
        let mut stored = StoredCredentials::default();
        if let Some(entry) = &self.entry {
            match entry.get_secret() {
                Ok(bytes) => match decode_token(bytes) {
                    Ok(token) => stored.add(token, StoreLocation::Keyring),
                    Err(error) => stored.errors.push(error),
                },
                Err(Error::NoEntry) => {}
                Err(Error::NoStorageAccess(_)) => stored.errors.push(
                    "could not access your system's keychain. Unlock it and run logout again."
                        .into(),
                ),
                Err(_) => stored
                    .errors
                    .push("could not read your system's keychain".into()),
            }
        }
        match self.read_file() {
            Ok(mut records) => {
                if let (Some(record), Some(path)) = (records.remove(&self.origin), &self.file_path)
                {
                    stored.add(record.credential, StoreLocation::File(path.clone()));
                }
            }
            Err(error) => stored.errors.push(error),
        }
        Ok(stored)
    }

    pub(in crate::cli) fn remove_stored_location(
        &self,
        location: &StoreLocation,
    ) -> Result<(), String> {
        match location {
            StoreLocation::Keyring => self.remove_keyring_record().map(|_| ()),
            StoreLocation::File(_) => self.remove_file_record().map(|_| ()),
        }
    }
}

pub(crate) async fn revoke_token(origin: &str, stored: &StoredToken) -> Result<(), String> {
    let client =
        ConnectedServiceClient::for_endpoint(origin, Some(stored.token.as_str()), cfg!(test))
            .map_err(|_| "could not prepare stored credential revocation")?;
    match client.revoke_current_token().await {
        Ok(()) => Ok(()),
        // A retry may present an already retired token after a later revocation failed.
        Err(error)
            if error.status == 401 && error.code_refusal() == Some(CodeRefusal::Unauthorized) =>
        {
            Ok(())
        }
        Err(_) => Err("could not revoke a stored SiteCMD token".into()),
    }
}
