//! The HTTP latency histogram, shared by the recorders and the exporters.

/// Name of the HTTP request latency histogram recorded by
/// `crate::api::middleware::metrics`.
pub const HTTP_REQUEST_DURATION_METRIC: &str = "ak_http_request_duration_seconds";

/// Bucket upper bounds (seconds) for [`HTTP_REQUEST_DURATION_METRIC`] (#3954).
///
/// Without explicit buckets `metrics-exporter-prometheus` renders a histogram
/// as a Prometheus *summary*: per-series quantiles pre-computed over the
/// exporter's own window, which cannot be aggregated across replicas, paths or
/// a chosen time range, so `histogram_quantile()` is unusable. Exporting
/// `_bucket{le=...}` series instead makes fleet-wide percentiles computable.
///
/// The range is sized for a registry: 5 ms covers a cached metadata hit, the
/// sub-second buckets cover database- and storage-bound requests, and the tail
/// out to 60 s covers upstream proxy fetches and large blob transfers.
pub const HTTP_REQUEST_DURATION_BUCKETS: &[f64] = &[
    0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0,
];
