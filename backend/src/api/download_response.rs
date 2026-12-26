//! Download response helper for redirect support.
//!
//! Provides utilities for handlers to return either:
//! - 302 redirect to presigned URL (S3/CloudFront/Azure/GCS)
//! - Streamed content (filesystem or when redirect is disabled)

use axum::body::Body;
use axum::http::header::{CONTENT_LENGTH, CONTENT_TYPE, LOCATION};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use std::time::Duration;

use crate::storage::{PresignedUrl, PresignedUrlSource, StorageBackend};

/// Header to indicate how the artifact was served
pub const X_ARTIFACT_STORAGE: &str = "x-artifact-storage";

/// Build a safe `Content-Disposition: attachment` header value for a
/// caller/artifact-supplied filename, per RFC 6266 / RFC 5987 (#2654).
///
/// The suggested download name can originate in untrusted content (e.g. a
/// `Chart.yaml` `name` inside an uploaded archive), so it must never be
/// interpolated into the header verbatim. This helper:
///
/// - **strips control characters** (including CR/LF), so a crafted name can
///   never split or inject response headers;
/// - always emits an ASCII `filename="…"` form with `"` and `\` escaped per
///   the quoted-string grammar (non-ASCII bytes collapse to `_` there); and
/// - when the name contains non-ASCII characters, additionally emits
///   `filename*=UTF-8''<percent-encoded>` so modern clients recover the exact
///   UTF-8 name while legacy clients fall back to the ASCII form.
///
/// The returned string is always a valid `HeaderValue`.
pub(crate) fn content_disposition_attachment(filename: &str) -> String {
    // Drop control characters (incl. CR, LF, NUL, tab) up front so nothing that
    // could break the header survives into either rendered form.
    let cleaned: String = filename.chars().filter(|c| !c.is_control()).collect();

    // RFC 6266 quoted-string ASCII fallback: non-ASCII -> '_', escape '\' and '"'.
    let mut ascii = String::with_capacity(cleaned.len());
    for c in cleaned.chars() {
        match c {
            _ if !c.is_ascii() => ascii.push('_'),
            '"' | '\\' => {
                ascii.push('\\');
                ascii.push(c);
            }
            _ => ascii.push(c),
        }
    }

    if cleaned.is_ascii() {
        format!("attachment; filename=\"{ascii}\"")
    } else {
        // RFC 5987 extended value carries the exact UTF-8 name for clients that
        // support it; the ASCII `filename` above remains for those that don't.
        let encoded = urlencoding::encode(&cleaned);
        format!("attachment; filename=\"{ascii}\"; filename*=UTF-8''{encoded}")
    }
}

/// Download response that can be either a redirect or streamed content
pub enum DownloadResponse {
    /// 302 redirect to a presigned URL for an object of `size_bytes` bytes.
    ///
    /// The size is part of the variant so no redirect can be built without
    /// it: the response is tagged with
    /// [`PresignedDownload`](crate::api::middleware::quota::PresignedDownload),
    /// and the transfer meter counts the object when the URL is issued, since
    /// its bytes then leave storage without passing through the backend
    /// (#6035).
    Redirect {
        presigned: PresignedUrl,
        size_bytes: i64,
    },
    /// Stream content directly
    Content {
        data: Bytes,
        content_type: String,
        filename: Option<String>,
    },
}

impl DownloadResponse {
    /// Create a redirect response for an object of `size_bytes` bytes.
    pub fn redirect(presigned: PresignedUrl, size_bytes: i64) -> Self {
        Self::Redirect {
            presigned,
            size_bytes,
        }
    }

    /// Create a content response
    pub fn content(data: Bytes, content_type: impl Into<String>) -> Self {
        Self::Content {
            data,
            content_type: content_type.into(),
            filename: None,
        }
    }

    /// Create a content response with filename for Content-Disposition
    pub fn content_with_filename(
        data: Bytes,
        content_type: impl Into<String>,
        filename: impl Into<String>,
    ) -> Self {
        Self::Content {
            data,
            content_type: content_type.into(),
            filename: Some(filename.into()),
        }
    }
}

impl IntoResponse for DownloadResponse {
    fn into_response(self) -> Response {
        match self {
            DownloadResponse::Redirect {
                presigned,
                size_bytes,
            } => {
                let source = match presigned.source {
                    PresignedUrlSource::S3 => "redirect-s3",
                    PresignedUrlSource::CloudFront => "redirect-cloudfront",
                    PresignedUrlSource::Azure => "redirect-azure",
                    PresignedUrlSource::Gcs => "redirect-gcs",
                };

                let mut response = Response::builder()
                    .status(StatusCode::FOUND)
                    .header(LOCATION, presigned.url)
                    .header(X_ARTIFACT_STORAGE, source)
                    .header(
                        "Cache-Control",
                        format!("private, max-age={}", presigned.expires_in.as_secs()),
                    )
                    .body(Body::empty())
                    .unwrap();
                crate::api::middleware::quota::tag_presigned_download(&mut response, size_bytes);
                response
            }
            DownloadResponse::Content {
                data,
                content_type,
                filename,
            } => {
                let mut builder = Response::builder()
                    .status(StatusCode::OK)
                    .header(CONTENT_TYPE, content_type)
                    .header(CONTENT_LENGTH, data.len())
                    .header(X_ARTIFACT_STORAGE, "proxy");

                if let Some(name) = filename {
                    builder = builder
                        .header("Content-Disposition", content_disposition_attachment(&name));
                }

                builder.body(Body::from(data)).unwrap()
            }
        }
    }
}

/// Try to generate a presigned redirect response for a storage key.
///
/// Returns `Some(Response)` with a 302 redirect if `presigned_enabled` is true
/// and the storage backend supports presigned URLs. Returns `None` otherwise,
/// signaling the caller should fall back to streaming the content.
///
/// This is the primary entry point for format handlers that want to opt in to
/// presigned download redirects without restructuring their response logic.
///
/// `size_bytes` is the size of the object at `key` (from its artifact or
/// `oci_blobs` row); the transfer meter counts it when the URL is issued
/// (#6035).
pub async fn try_presigned_redirect<S: StorageBackend + ?Sized>(
    storage: &S,
    key: &str,
    presigned_enabled: bool,
    expiry: Duration,
    size_bytes: i64,
) -> Option<axum::response::Response> {
    if !presigned_enabled || !storage.supports_redirect() {
        return None;
    }

    match storage.get_presigned_url(key, expiry).await {
        Ok(Some(presigned)) => {
            tracing::debug!(
                key = %key,
                source = ?presigned.source,
                expiry_secs = expiry.as_secs(),
                "Serving artifact via presigned redirect"
            );
            Some(DownloadResponse::redirect(presigned, size_bytes).into_response())
        }
        Ok(None) => None,
        Err(e) => {
            tracing::warn!(
                key = %key,
                error = %e,
                "Failed to generate presigned URL, falling back to proxy"
            );
            None
        }
    }
}

#[cfg(ak_test_shard = "services-2")]
#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::StatusCode;
    use axum::response::IntoResponse;
    use bytes::Bytes;

    #[test]
    fn test_content_disposition_attachment_plain_ascii_unchanged() {
        // Normal names (incl. spaces) still render the familiar quoted form.
        assert_eq!(
            content_disposition_attachment("pkg-1.0.0.tgz"),
            "attachment; filename=\"pkg-1.0.0.tgz\""
        );
        assert_eq!(
            content_disposition_attachment("my package 1.0.tgz"),
            "attachment; filename=\"my package 1.0.tgz\""
        );
    }

    #[test]
    fn test_content_disposition_attachment_strips_crlf() {
        // #2654: CR/LF must never survive into the header value.
        let v = content_disposition_attachment("a\r\nSet-Cookie: x=1.tgz");
        assert!(!v.contains('\r') && !v.contains('\n'), "v = {v:?}");
        assert_eq!(v, "attachment; filename=\"aSet-Cookie: x=1.tgz\"");
    }

    #[test]
    fn test_content_disposition_attachment_escapes_quote_and_backslash() {
        let v = content_disposition_attachment("a\"b\\c.tgz");
        assert_eq!(v, "attachment; filename=\"a\\\"b\\\\c.tgz\"");
    }

    #[test]
    fn test_content_disposition_attachment_non_ascii_uses_rfc5987() {
        // Non-ASCII names emit both an ASCII fallback (non-ASCII -> '_') and the
        // RFC 5987 extended, percent-encoded parameter.
        let v = content_disposition_attachment("naïve-café.tgz");
        assert!(v.starts_with("attachment; filename=\""), "v = {v:?}");
        assert!(v.contains("filename*=UTF-8''"), "v = {v:?}");
        assert!(!v.contains('ï') && !v.contains('é'), "v = {v:?}");
        // Percent-encoded UTF-8 bytes for the accented characters are present.
        assert!(v.contains("%C3%AF") && v.contains("%C3%A9"), "v = {v:?}");
    }

    #[test]
    fn test_redirect_constructor() {
        let presigned = PresignedUrl {
            url: "https://s3.example.com/bucket/key?sig=abc".to_string(),
            expires_in: Duration::from_secs(3600),
            source: PresignedUrlSource::S3,
        };
        let resp = DownloadResponse::redirect(presigned, 42);
        assert!(matches!(
            resp,
            DownloadResponse::Redirect { size_bytes: 42, .. }
        ));
    }

    #[test]
    fn test_content_constructor() {
        let data = Bytes::from_static(b"hello world");
        let resp = DownloadResponse::content(data, "text/plain");
        match resp {
            DownloadResponse::Content {
                data,
                content_type,
                filename,
            } => {
                assert_eq!(data.as_ref(), b"hello world");
                assert_eq!(content_type, "text/plain");
                assert!(filename.is_none());
            }
            _ => panic!("Expected Content variant"),
        }
    }

    #[test]
    fn test_content_with_filename_constructor() {
        let data = Bytes::from_static(b"jar content");
        let resp = DownloadResponse::content_with_filename(
            data,
            "application/java-archive",
            "mylib-1.0.jar",
        );
        match resp {
            DownloadResponse::Content {
                data,
                content_type,
                filename,
            } => {
                assert_eq!(data.as_ref(), b"jar content");
                assert_eq!(content_type, "application/java-archive");
                assert_eq!(filename.as_deref(), Some("mylib-1.0.jar"));
            }
            _ => panic!("Expected Content variant"),
        }
    }

    fn make_redirect_response(source: PresignedUrlSource) -> Response {
        let presigned = PresignedUrl {
            url: "https://storage.example.com/artifact".to_string(),
            expires_in: Duration::from_secs(1800),
            source,
        };
        DownloadResponse::redirect(presigned, 0).into_response()
    }

    #[test]
    fn test_redirect_s3_into_response() {
        let resp = make_redirect_response(PresignedUrlSource::S3);
        assert_eq!(resp.status(), StatusCode::FOUND);
        assert_eq!(
            resp.headers().get("location").unwrap().to_str().unwrap(),
            "https://storage.example.com/artifact"
        );
        assert_eq!(
            resp.headers()
                .get(X_ARTIFACT_STORAGE)
                .unwrap()
                .to_str()
                .unwrap(),
            "redirect-s3"
        );
        assert_eq!(
            resp.headers()
                .get("cache-control")
                .unwrap()
                .to_str()
                .unwrap(),
            "private, max-age=1800"
        );
    }

    #[test]
    fn test_redirect_cloudfront_into_response() {
        let resp = make_redirect_response(PresignedUrlSource::CloudFront);
        assert_eq!(resp.status(), StatusCode::FOUND);
        assert_eq!(
            resp.headers()
                .get(X_ARTIFACT_STORAGE)
                .unwrap()
                .to_str()
                .unwrap(),
            "redirect-cloudfront"
        );
    }

    #[test]
    fn test_redirect_azure_into_response() {
        let resp = make_redirect_response(PresignedUrlSource::Azure);
        assert_eq!(resp.status(), StatusCode::FOUND);
        assert_eq!(
            resp.headers()
                .get(X_ARTIFACT_STORAGE)
                .unwrap()
                .to_str()
                .unwrap(),
            "redirect-azure"
        );
    }

    #[test]
    fn test_redirect_gcs_into_response() {
        let resp = make_redirect_response(PresignedUrlSource::Gcs);
        assert_eq!(resp.status(), StatusCode::FOUND);
        assert_eq!(
            resp.headers()
                .get(X_ARTIFACT_STORAGE)
                .unwrap()
                .to_str()
                .unwrap(),
            "redirect-gcs"
        );
    }

    #[test]
    fn test_content_into_response_without_filename() {
        let data = Bytes::from_static(b"file contents here");
        let resp = DownloadResponse::Content {
            data,
            content_type: "application/octet-stream".to_string(),
            filename: None,
        }
        .into_response();

        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get("content-type")
                .unwrap()
                .to_str()
                .unwrap(),
            "application/octet-stream"
        );
        assert_eq!(
            resp.headers()
                .get("content-length")
                .unwrap()
                .to_str()
                .unwrap(),
            "18"
        );
        assert_eq!(
            resp.headers()
                .get(X_ARTIFACT_STORAGE)
                .unwrap()
                .to_str()
                .unwrap(),
            "proxy"
        );
        assert!(resp.headers().get("content-disposition").is_none());
    }

    #[test]
    fn test_content_into_response_with_filename() {
        let data = Bytes::from_static(b"PKzip");
        let resp = DownloadResponse::Content {
            data,
            content_type: "application/zip".to_string(),
            filename: Some("archive.zip".to_string()),
        }
        .into_response();

        assert_eq!(resp.status(), StatusCode::OK);
        let cd = resp
            .headers()
            .get("content-disposition")
            .unwrap()
            .to_str()
            .unwrap();
        assert_eq!(cd, "attachment; filename=\"archive.zip\"");
    }

    #[test]
    fn test_content_into_response_empty_body() {
        let data = Bytes::new();
        let resp = DownloadResponse::content(data, "text/plain").into_response();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get("content-length")
                .unwrap()
                .to_str()
                .unwrap(),
            "0"
        );
    }

    #[test]
    fn test_redirect_cache_control_uses_expires_in() {
        let presigned = PresignedUrl {
            url: "https://cdn.example.com/file".to_string(),
            expires_in: Duration::from_secs(7200),
            source: PresignedUrlSource::CloudFront,
        };
        let resp = DownloadResponse::redirect(presigned, 0).into_response();
        assert_eq!(
            resp.headers()
                .get("cache-control")
                .unwrap()
                .to_str()
                .unwrap(),
            "private, max-age=7200"
        );
    }

    #[test]
    fn test_x_artifact_storage_header_constant() {
        assert_eq!(X_ARTIFACT_STORAGE, "x-artifact-storage");
    }

    // -- try_presigned_redirect tests -----------------------------------------

    use crate::error::Result as AppResult;
    use crate::storage::PresignedUrl as PU;
    use async_trait::async_trait;

    /// A mock backend whose only variable is whether it can presign.
    ///
    /// The two cases previously lived as separate structs whose `put`/`get`/
    /// `exists`/`delete`/`put_stream` bodies were byte-identical — 24 duplicated
    /// lines, enough on its own to put this file over the 3% jscpd gate. The
    /// redirect capability is the single axis these tests vary, so it is a
    /// field rather than a second impl.
    struct MockBackend {
        supports_redirect: bool,
    }

    impl MockBackend {
        fn redirecting() -> Self {
            Self {
                supports_redirect: true,
            }
        }

        fn non_redirecting() -> Self {
            Self {
                supports_redirect: false,
            }
        }
    }

    #[async_trait]
    impl StorageBackend for MockBackend {
        async fn put(&self, _key: &str, _content: Bytes) -> AppResult<()> {
            Ok(())
        }
        async fn get(&self, _key: &str) -> AppResult<Bytes> {
            Ok(Bytes::from_static(b"data"))
        }
        async fn exists(&self, _key: &str) -> AppResult<bool> {
            Ok(true)
        }
        async fn delete(&self, _key: &str) -> AppResult<()> {
            Ok(())
        }
        fn supports_redirect(&self) -> bool {
            self.supports_redirect
        }
        async fn get_presigned_url(
            &self,
            key: &str,
            expires_in: Duration,
        ) -> AppResult<Option<PU>> {
            // Mirrors the real backends: a backend that cannot redirect does not
            // hand out a signed URL either.
            if !self.supports_redirect {
                return Ok(None);
            }
            Ok(Some(PU {
                url: format!("https://s3.example.com/{}", key),
                expires_in,
                source: PresignedUrlSource::S3,
            }))
        }
        async fn put_stream(
            &self,
            key: &str,
            stream: futures::stream::BoxStream<'static, crate::error::Result<bytes::Bytes>>,
        ) -> crate::error::Result<crate::storage::PutStreamResult> {
            crate::storage::buffered_put_stream_fallback(self, key, stream).await
        }
    }

    #[tokio::test]
    async fn test_try_presigned_redirect_enabled_and_supported() {
        let backend = MockBackend::redirecting();
        let result = super::try_presigned_redirect(
            &backend,
            "cas/ab/cd/abcdef",
            true,
            Duration::from_secs(300),
            1234,
        )
        .await;

        assert!(result.is_some(), "Should return a redirect response");
        let resp = result.unwrap();
        assert_eq!(resp.status(), StatusCode::FOUND);
        let location = resp.headers().get("location").unwrap().to_str().unwrap();
        assert!(location.contains("s3.example.com"));
        assert!(location.contains("cas/ab/cd/abcdef"));
        // #6035: the redirect carries the object size for the transfer meter.
        assert_eq!(
            resp.extensions()
                .get::<crate::api::middleware::quota::PresignedDownload>(),
            Some(&crate::api::middleware::quota::PresignedDownload(1234))
        );
    }

    #[tokio::test]
    async fn test_try_presigned_redirect_disabled() {
        let backend = MockBackend::redirecting();
        let result = super::try_presigned_redirect(
            &backend,
            "cas/ab/cd/abcdef",
            false,
            Duration::from_secs(300),
            1234,
        )
        .await;

        assert!(
            result.is_none(),
            "Should return None when feature is disabled"
        );
    }

    #[tokio::test]
    async fn test_try_presigned_redirect_backend_no_support() {
        let backend = MockBackend::non_redirecting();
        let result = super::try_presigned_redirect(
            &backend,
            "cas/ab/cd/abcdef",
            true,
            Duration::from_secs(300),
            1234,
        )
        .await;

        assert!(
            result.is_none(),
            "Should return None when backend does not support redirect"
        );
    }

    #[tokio::test]
    async fn test_try_presigned_redirect_uses_configured_expiry() {
        let backend = MockBackend::redirecting();
        let result =
            super::try_presigned_redirect(&backend, "test-key", true, Duration::from_secs(600), 1)
                .await;

        let resp = result.unwrap();
        let cache_control = resp
            .headers()
            .get("cache-control")
            .unwrap()
            .to_str()
            .unwrap();
        assert_eq!(cache_control, "private, max-age=600");
    }
}
