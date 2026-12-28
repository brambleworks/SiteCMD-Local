# Runtime

`sitecmd-runtime` is the CLI's library: command behavior, the Code Scan host, shared HTTP transport
and outbound URL policy, credentials, and the client for the connected service. Its manifest is
`../crates/runtime/Cargo.toml`; this folder is its source.

## Code map

- `runtime.rs`: the crate root and module list.
- `cli/`: what each `sitecmd` command does. Guide: `cli/AGENTS.md`.
- `core/`: the Code Scan host, project listing, host facts, fixes, Git, and scan vocabulary.
  Guide: `core/AGENTS.md`.
- `connected_snapshot.rs`: build connected evidence from a checkout audit in memory.
- `connected_service.rs` and `connected_service/`: the bounded, authenticated HTTP client for the
  connected service. `connected_service/request_body.rs` admits only audited request types,
  `connected_service/request_url.rs` builds paths and queries from typed parts,
  `connected_service/problem.rs` cleans displayed text in RFC 9457 refusals.
  `connected_service/deployment_ordering.rs` reads the CI ordering cursor.
- `connected_codes.rs` and `connected_codes/`: device authorization for `sitecmd login` and
  one-use connection setup codes. `connected_codes/types.rs` requires the approved `rotation`
  decision on connect answers and reads baseline receipts with a
  required withheld-route count.
- `connected_export.rs`: the versioned connection export and its file and environment readers.
  The export carries the site ID, fingerprint key version, and fingerprint key. An unreadable
  export is refused with instructions to rotate from the checkout.
- `connected_ci.rs`, `deployment_input.rs`: CI submission, gate, and
  deployment contracts, payload decisions, and deployment flag parsing.
- `http_client.rs` and `http_client/`: the shared pooled clients, bounded body readers,
  system proxy selection, and loopback TLS.
- `network_policy.rs`: SSRF validation for scan targets, redirects, sitemaps, and callbacks.
- `dns_resolver.rs`: the policy-checking resolver for direct HTTP connections.
- `audit_log.rs`: inline best-effort JSONL appends for sensitive operations.
- `app_identity.rs`: the per-user storage directory and owner-only file writes. It ignores an empty or
  relative `HOME`, `XDG_DATA_HOME`, `LOCALAPPDATA` or `APPDATA`, which would name a folder in the project.
- `constants.rs`: timeouts, limits, and tuning values, including the time and text limits for one
  local database inspection.
- `terminal_text.rs`: shared cleaning of file and service text for terminal and CI log output, and
  the JSON printer that escapes what a terminal or a CI runner would obey.
- `time.rs`: the native clock helpers `now_utc` and `now_millis`.
- `*_tests.rs` and `test_home.rs`: tests and home-directory fixtures.

## Entry points

The binary in `../crates/cli/` calls the `pub` functions in `cli/` modules, such as
`cli::scan::run`, `cli::audit::run_audit_with_output`, and `cli::connected::run_gate`. Other crates
in this repository do not depend on the runtime.

## How it works

Commands that reach the connected service go through `connected_service.rs`, which uses
`http_client::credentialed_transport_for_url`, caps responses, and turns refusals into
`ConnectedServiceError`. `ConnectedServiceClient::configured` uses the endpoint baked in at build
time from `SITECMD_CONNECTED_ENDPOINT` (see `../build_config.rs`) and stops when
`SITECMD_CONNECT_ORIGIN` names another service; `for_origin` targets an origin that a command or
Action input names.

Connected-service and GitHub Actions OIDC requests use the system proxy matcher
that reqwest uses, including `NO_PROXY`. When it selects a proxy, the proxy resolves the
destination. The CLI requires HTTPS and checks the URL for prohibited hosts and IP literals.
Direct requests check DNS answers before sending and check fresh answers when opening a
connection.

Personal tokens are stored per origin in the platform keyring or a private file
(`cli/credential_store.rs`). When a storage directory is configured, credential changes hold
its credential lock across the read, modify, and replace or removal. `SITECMD_TOKEN` is used only
for an origin named on the command line, the build's own endpoint, or a matching
`SITECMD_CONNECT_ORIGIN`, never for an origin read from repository configuration.

Local site scans fetch only loopback pages through `http_client::for_local_scan`; public sites
are scanned by the hosted scanner through the connected service.

## Invariants

- Use the shared HTTP clients. `cli/` and `core/` never construct a reqwest client:
  `/tools/scripts/audit/forbid-adhoc-rust-patterns.sh` (marker `allow-ad-hoc-client` for a
  reviewed exception). Other modules follow the same rule by convention, not checked.
- Validate scan targets, redirects, callbacks, webhooks, and sitemap fetches through
  `network_policy::validate_url` with the correct policy (convention, not checked). The
  credentialed transport selects the matching URL checks for direct and proxied requests.
  The connection resolver checks fresh DNS answers against the policy. The
  `scan_resolver_refuses_a_non_localhost_name_rebinding_to_loopback` test in `dns_resolver.rs`
  checks that non-localhost names cannot resolve to loopback addresses.
- rustls client configs bind a crypto provider with `builder_with_provider`:
  `/tools/scripts/lib/guardrail-rustls-provider-rules.mjs`.
- `tracing::instrument` never records raw or secret-like fields:
  `/tools/scripts/lib/guardrail-runtime-boundary-rules.mjs`. A `Display` impl never calls an
  instrumented function: `/tools/scripts/lib/guardrail-rust-display-log-rules.mjs`.
- On Unix, credential and audit log files use mode 0600, their directories use mode 0700,
  and writes refuse symlinks. See `private_files_and_directories_are_owner_only` in `audit_log.rs`.
- Connected requests serialize only audited request types; `connected_service/request_body.rs`
  is pinned by digest in `/tools/scripts/lib/guardrail-connected-request-rules.mjs`. CI submission
  hashes the encoded bytes it sends. Dry runs preview those bytes when explicit publish ordering
  is supplied, or when the live submission adds no server-derived ordering.
- Dashboard-only Connect calls stay out of this client:
  `/tools/scripts/lib/guardrail-connected-setup-rules.mjs`.
- Durations live in `constants.rs`: `/tools/scripts/lib/guardrail-rust-ratchets.mjs`.
- Log only URL prefixes, domains, and hostnames.
  `/tools/scripts/lib/guardrail-runtime-boundary-rules.mjs` refuses `tracing::instrument`
  fields named `url` or `path`; the log macros themselves are convention, not checked.

## Testing

From `/apps/desktop/src-tauri`, with the stand-in built and the environment from `../AGENTS.md`:

```bash
cargo test --locked -p sitecmd-runtime
cargo test --locked -p sitecmd-runtime network_policy
```

Connected-service tests run against loopback doubles in `connected_service/test_double.rs`.
The connected-service and login doubles share `LOOPBACK_ACCEPT_TIMEOUT` in `constants.rs`.
Login tests stop the double after the client flow returns to collect the captured requests.
The CONNECT tests run with isolated proxy settings in serial subprocesses and cover the connected
service and GitHub Actions OIDC paths.

## Boundaries

- Depends on `../crates/protocol/` for wire types and `../crates/engine-host/` for the engine
  module.
- The connected service is the server side of `connected_service.rs`; its contract is
  `/docs/engineering/connected-service/connected-protocol-spec.md`.

## Guide triggers

- `../crates/runtime/Cargo.toml`
- `../crates/runtime/build.rs`
- `runtime.rs`
- `connected_snapshot.rs`
- `connected_service.rs`
- `connected_service/request_body.rs`
- `http_client.rs`
- `http_client/system_proxy.rs`
- `dns_resolver.rs`
- `network_policy.rs`
- `constants.rs`
- `connected_codes.rs`
- `connected_codes/types.rs`
- `connected_export.rs`
- `app_identity.rs`
- `audit_log.rs`
