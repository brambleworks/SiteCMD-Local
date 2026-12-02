# Native workspace tests

The public Rust workspace tests the CLI, runtime, protocol, and engine host
against the stand-in module. Build it from the repository root before running
the tests.

```bash
fnm exec --using="$(cat .nvmrc)" node tools/scripts/build-standin.mjs
cd apps/desktop/src-tauri
export SITECMD_ENGINE_WASM="$PWD/target/standin/sitecmd_engine_standin.wasm"
export SITECMD_ENGINE_UNPINNED=1
cargo test --locked --workspace
```

The pinned Rust toolchain is selected from the workspace directory. For a
targeted run, add `-p` and the package name.

The default suites cover PostgreSQL expression classification and schema replies
with fixtures that run without a database. To exercise the catalog queries, set
`SITECMD_POSTGRES_TEST_URL` to a localhost maintenance database on a disposable
PostgreSQL instance. The integration fixtures create and drop their own databases.

```bash
cargo test --locked -p sitecmd-runtime --lib postgres_live -- --ignored
```
