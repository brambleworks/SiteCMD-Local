# Updater Signing Key Incident Procedure

The public installer and setup action verify CLI archives with a checked-in
minisign public key. Use an independently authenticated channel to announce a
replacement key after suspected compromise.

## Suspected compromise

1. Freeze releases and disable the production updater manifest.
2. Remove the signing secret from the `release-updater-signing` GitHub
   environment. Preserve audit logs and record the time and suspected exposure.
3. Rotate any credentials that could have exposed the key, including release
   environment access and maintainer sessions.
4. Install the pinned signer from its lockfile on a clean machine. Then
   disconnect the machine and generate a new keypair outside the checkout. The
   command asks for the password, so it never reaches the shell history or the
   process list:

   ```bash
   npm ci --prefix .github/updater-signer --ignore-scripts
   .github/updater-signer/node_modules/.bin/tauri signer generate \
     --write-keys "$HOME/sitecmd-signing-NEW"
   ```

5. Store the new encrypted private key and password in the protected
   `release-updater-signing` environment. Update the public CLI installer and setup action trust roots in the same
   pull request. A workflow that pins the setup action to an earlier commit
   keeps trusting the old key, so the notice in step 7 must ask for a new pin.
6. Cut a release through the normal workflow. The release must pass the
   updater-key probe, secretless artifact verification, platform signing, and
   CLI signature verification before publication.
7. Publish a security notice and fresh installer through separately
   authenticated channels. Use the HTTPS download site, a signed source tag,
   and Apple or Windows platform signatures where available, with the signer
   names in [macOS](macos-code-signing.md#verify-the-release) and
   [Windows](windows-code-signing.md#verify-the-release) signing. Publish the new
   minisign key fingerprint through more than one channel for Linux users.

## Recovery verification

For every recovery release:

- Confirm the checked-in public key matches the new private key using the
  release workflow's `validate-updater-key` job.
- Verify CLI signatures in the secretless `verify-release` job.
- Install the fresh package on each supported platform and confirm its archive
  verifies against the replacement key.
- Confirm a package signed by the retired key is rejected.
- Confirm the public download page, release metadata, and published key
  fingerprint all name the same release.

## Key record

- `FF14638274D8CCED` is the current updater signing-key identifier. Anyone can
  make a key with the same identifier, so compare the whole public key, which
  `install.sh` holds.

Record every future key change here with the old and new key identifiers, the
first release carrying the new key, the reason for the change, and whether
existing installations require manual recovery.
