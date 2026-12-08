//! Origin-scoped credential enumeration and authenticated token retirement.

use super::{decode_token, CredentialStore, Error, Removal, StoreLocation, StoredToken};
use crate::connected_codes::CodeRefusal;
use crate::connected_service::ConnectedServiceClient;

const KEYCHAIN_LOCKED: &str = "could not access your system's keychain. Unlock it";

#[derive(Default)]
pub(in crate::cli) struct StoredCredentials {
    pub(in crate::cli) copies: Vec<StoredCopies>,
    pub(in crate::cli) errors: Vec<String>,
}

pub(in crate::cli) struct StoredCopies {
    pub(in crate::cli) token: StoredToken,
    pub(in crate::cli) locations: Vec<StoreLocation>,
}

impl StoredCredentials {
    fn add(&mut self, token: StoredToken, location: StoreLocation) {
        if let Some(copies) = self
            .copies
            .iter_mut()
            .find(|known| known.token.token == token.token)
        {
            copies.locations.push(location);
        } else {
            self.copies.push(StoredCopies {
                token,
                locations: vec![location],
            });
        }
    }
}

impl CredentialStore {
    /// Read all distinct stored bearers before replacing any credential at login.
    pub fn read_stored_all(&self) -> Result<Vec<StoredToken>, String> {
        let stored = self.stored_credentials()?;
        match stored.errors.into_iter().next() {
            Some(error) => Err(error),
            None => Ok(stored
                .copies
                .into_iter()
                .map(|copies| copies.token)
                .collect()),
        }
    }

    /// Every persisted store containing a token, including identical bearer copies.
    pub fn stored_locations(&self) -> Result<Vec<StoreLocation>, String> {
        let stored = self.stored_credentials()?;
        match stored.errors.into_iter().next() {
            Some(error) => Err(error),
            None => Ok(stored
                .copies
                .into_iter()
                .flat_map(|copies| copies.locations)
                .collect()),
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
                Err(Error::NoStorageAccess(_)) => stored
                    .errors
                    .push(format!("{KEYCHAIN_LOCKED} and run sitecmd logout again.")),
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
        expected: &StoredToken,
    ) -> Result<Removal, String> {
        self.validate_origin()?;
        let _lock = self.lock_file()?;
        match location {
            StoreLocation::Keyring => self.remove_matching_keyring_record(expected),
            StoreLocation::File(_) => self.remove_file_record(Some(expected)),
        }
    }

    fn remove_matching_keyring_record(&self, expected: &StoredToken) -> Result<Removal, String> {
        let Some(entry) = &self.entry else {
            return Ok(Removal::Missing);
        };
        let token = match entry.get_secret() {
            Ok(bytes) => decode_token(bytes)?,
            Err(Error::NoEntry) => return Ok(Removal::Missing),
            Err(Error::NoStorageAccess(_)) => return Err(format!("{KEYCHAIN_LOCKED}.")),
            Err(_) => return Err("could not read your system's keychain".into()),
        };
        if token.token != expected.token {
            return Ok(Removal::Changed);
        }
        match entry.delete_credential() {
            Ok(()) => Ok(Removal::Removed),
            Err(Error::NoEntry) => Ok(Removal::Missing),
            Err(_) => Err("could not remove the credential from your system's keychain".into()),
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
