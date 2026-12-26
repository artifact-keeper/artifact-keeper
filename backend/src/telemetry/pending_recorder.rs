//! The slot that carries the OpenTelemetry `metrics` recorder from start-up
//! tracing to `metrics_service::init_metrics`.

use std::sync::Mutex;

/// The OpenTelemetry recorder handed over by `telemetry::init_tracing`, waiting
/// for `init_metrics` to install it beside the Prometheus recorder.
pub(crate) static PENDING_OTEL_RECORDER: Mutex<Option<Box<dyn metrics::Recorder + Send + Sync>>> =
    Mutex::new(None);

/// Hand the OpenTelemetry `metrics` recorder to `init_metrics` (#4337).
///
/// Called by `telemetry::init_tracing` when OTLP metrics export is enabled,
/// which `main` does before it calls `init_metrics` (the recorder must be in
/// place before the startup pool connect records anything, #4828). Nothing is
/// recorded to OTLP until `init_metrics` has installed the fan-out.
pub fn install_otel_recorder(otel: impl metrics::Recorder + Send + Sync + 'static) {
    *PENDING_OTEL_RECORDER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Box::new(otel));
}
