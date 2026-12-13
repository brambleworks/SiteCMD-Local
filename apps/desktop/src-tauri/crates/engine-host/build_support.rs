/// Native stack the module's code may use before the host raises a stack overflow trap.
pub(crate) const MODULE_STACK_LIMIT: usize = 512 * 1024;

pub(crate) fn engine_config() -> wasmtime::Config {
    let mut config = wasmtime::Config::new();
    // Serialized modules require matching debug-info settings at build and load time.
    config.wasm_backtrace_details(wasmtime::WasmBacktraceDetails::Disable);
    config.epoch_interruption(true);
    // Sessions run on threads with 2 MiB stacks, so the limit stays well below that.
    config.max_wasm_stack(MODULE_STACK_LIMIT);
    config
}
