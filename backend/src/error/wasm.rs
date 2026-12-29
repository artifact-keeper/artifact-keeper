//! Errors of the WASM plugin runtime.

use thiserror::Error;

/// Errors that can occur during WASM execution.
#[derive(Debug, Error)]
pub enum WasmError {
    #[error("WASM execution timed out after {0} seconds")]
    Timeout(u32),

    #[error("WASM execution exceeded fuel limit")]
    FuelExhausted,

    #[error("WASM execution exceeded memory limit ({0} MB)")]
    MemoryExceeded(u32),

    #[error("WASM component validation failed: {0}")]
    ValidationFailed(String),

    #[error("WASM compilation failed: {0}")]
    CompilationFailed(String),

    #[error("WASM instantiation failed: {0}")]
    InstantiationFailed(String),

    #[error("WASM function call failed: {0}")]
    CallFailed(String),

    #[error("WASM engine error: {0}")]
    EngineError(String),

    #[error("Plugin returned error: {0}")]
    PluginError(String),
}

impl From<wasmtime::Error> for WasmError {
    fn from(e: wasmtime::Error) -> Self {
        let msg = e.to_string();
        if msg.contains("fuel") {
            WasmError::FuelExhausted
        } else if msg.contains("memory") {
            WasmError::MemoryExceeded(0)
        } else {
            WasmError::EngineError(msg)
        }
    }
}

impl WasmError {
    /// Classify an error from calling into a guest export.
    ///
    /// A guest trap is the error's root cause, under the wasm backtrace that
    /// `Display` prints, so the trap code is read with `downcast_ref` rather
    /// than from the message: fuel exhaustion is [`WasmError::FuelExhausted`]
    /// and any other trap is a call failure that names its trap code (for
    /// example the `unreachable` a guest's failed allocation aborts with).
    pub fn from_call(e: wasmtime::Error) -> Self {
        match e.downcast_ref::<wasmtime::Trap>() {
            Some(wasmtime::Trap::OutOfFuel) => WasmError::FuelExhausted,
            Some(trap) => WasmError::CallFailed(format!("guest trapped ({trap}): {e}")),
            None => WasmError::CallFailed(e.to_string()),
        }
    }
}
