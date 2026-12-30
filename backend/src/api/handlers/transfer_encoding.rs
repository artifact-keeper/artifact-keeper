//! Undo the `Content-Transfer-Encoding` of a multipart file part (#7562).
//!
//! RFC 7578 deprecates the header for `multipart/form-data`, but ansible-core
//! builds its uploads with Python's `email.mime`, which sends every file part
//! as base64 text. Stored as received, the part is neither the file the client
//! sent nor the bytes its checksum covers.

use axum::extract::multipart::{Field, MultipartError};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use bytes::Bytes;
use futures::{Stream, StreamExt};

/// Why a file part could not be read.
#[derive(Debug, thiserror::Error)]
pub(crate) enum FilePartError<E: std::error::Error + 'static> {
    /// The body failed; the source is classified as for any other upload.
    #[error(transparent)]
    Read(E),
    /// The part is not the base64 it declares to be.
    #[error("{0}")]
    Encoding(#[from] InvalidBase64Part),
}

/// A part declared `Content-Transfer-Encoding: base64` whose text is not
/// complete, valid base64. The client's malformed request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a part with Content-Transfer-Encoding: base64 is not valid base64")]
pub(crate) struct InvalidBase64Part;

/// The file bytes of a multipart part: decoded when the part declares base64,
/// as received for every other encoding.
pub(crate) fn file_part_bytes(
    field: Field<'_>,
) -> impl Stream<Item = Result<Bytes, FilePartError<MultipartError>>> + '_ {
    let base64 = field
        .headers()
        .get("content-transfer-encoding")
        .is_some_and(|v| v.as_bytes().trim_ascii().eq_ignore_ascii_case(b"base64"));
    if base64 {
        decode_base64(field).left_stream()
    } else {
        field
            .map(|chunk| chunk.map_err(FilePartError::Read))
            .right_stream()
    }
}

/// Decode base64 text chunk by chunk, holding at most three characters between
/// chunks. Line breaks and blanks are skipped (RFC 2045 wraps at 76 columns);
/// anything else outside the alphabet, data after the padding, and a text that
/// ends inside a group are errors.
fn decode_base64<S, E>(stream: S) -> impl Stream<Item = Result<Bytes, FilePartError<E>>>
where
    S: Stream<Item = Result<Bytes, E>>,
    E: std::error::Error + 'static,
{
    async_stream::try_stream! {
        let mut pending: Vec<u8> = Vec::new();
        let mut padded = false;
        for await chunk in stream {
            let chunk = chunk.map_err(FilePartError::Read)?;
            pending.extend(chunk.iter().filter(|b| !b.is_ascii_whitespace()));
            let whole = pending.len() - pending.len() % 4;
            if whole == 0 {
                continue;
            }
            if padded {
                Err::<(), _>(InvalidBase64Part)?;
            }
            let decoded = STANDARD
                .decode(&pending[..whole])
                .map_err(|_| InvalidBase64Part)?;
            padded = pending[whole - 1] == b'=';
            pending.drain(..whole);
            yield Bytes::from(decoded);
        }
        if !pending.is_empty() {
            Err::<(), _>(InvalidBase64Part)?;
        }
    }
}

#[cfg(ak_test_shard = "handlers-2")]
#[cfg(test)]
mod tests {
    use super::*;
    use futures::stream;

    /// Decode `text` arriving in chunks of `size` bytes.
    async fn decode(text: &[u8], size: usize) -> Result<Vec<u8>, String> {
        let chunks: Vec<Result<Bytes, std::io::Error>> = text
            .chunks(size)
            .map(|c| Ok(Bytes::copy_from_slice(c)))
            .collect();
        let decoded = decode_base64(stream::iter(chunks));
        tokio::pin!(decoded);
        let mut out = Vec::new();
        while let Some(chunk) = decoded.next().await {
            out.extend_from_slice(&chunk.map_err(|e| e.to_string())?);
        }
        Ok(out)
    }

    /// `email.mime` wraps base64 at 76 characters and ends it with a newline.
    fn wrapped(data: &[u8], newline: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for line in STANDARD.encode(data).as_bytes().chunks(76) {
            out.extend_from_slice(line);
            out.extend_from_slice(newline.as_bytes());
        }
        out
    }

    #[tokio::test]
    async fn base64_part_decodes_whatever_the_chunk_size() {
        for len in [0usize, 1, 2, 3, 56, 57, 58, 200] {
            let data: Vec<u8> = (0..len).map(|i| (i * 7) as u8).collect();
            for newline in ["", "\n", "\r\n"] {
                let text = wrapped(&data, newline);
                for size in [1usize, 2, 3, 4, 5, 77, 1024] {
                    assert_eq!(
                        decode(&text, size).await.as_ref(),
                        Ok(&data),
                        "{len} bytes, newline {newline:?}, chunks of {size}"
                    );
                }
            }
        }
    }

    /// A part cut short or followed by more data is refused, never stored as
    /// the prefix that decoded.
    #[tokio::test]
    async fn text_that_is_not_complete_base64_is_an_error() {
        for text in [
            "QUJ",
            "QUJDR",
            "QQ==QUJD",
            "QQ==Q",
            "Q=JD",
            "QU*D",
            "\x1f\u{8b}\x08\0",
        ] {
            for size in [1usize, 3, 4, 1024] {
                assert_eq!(
                    decode(text.as_bytes(), size).await,
                    Err(InvalidBase64Part.to_string()),
                    "{text:?}, chunks of {size}"
                );
            }
        }
    }

    #[tokio::test]
    async fn a_failed_body_stays_a_read_error() {
        let chunks = vec![
            Ok(Bytes::from_static(b"QUJD")),
            Err(std::io::Error::from(std::io::ErrorKind::ConnectionReset)),
        ];
        let decoded: Vec<_> = decode_base64(stream::iter(chunks)).collect().await;
        assert!(matches!(&decoded[0], Ok(b) if b.as_ref() == b"ABC"));
        assert!(matches!(&decoded[1], Err(FilePartError::Read(_))));
        assert_eq!(decoded.len(), 2);
    }
}
