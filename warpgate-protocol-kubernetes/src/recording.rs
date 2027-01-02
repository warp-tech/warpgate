use std::io::Read;

use anyhow::Result;
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use tokio::sync::Mutex;
use warpgate_core::recordings::{NDJsonRecordingWriter, Recorder, RecordingWriterOpener};
use warpgate_db_entities::Recording::RecordingKind;

/// One recorded Kubernetes API request/response as stored in a data NDJSON line
#[derive(Serialize, Deserialize, Debug)]
pub struct KubernetesRecordingItem {
    #[serde(with = "time::serde::rfc3339")]
    pub timestamp: OffsetDateTime,
    pub request_method: String,
    pub request_path: String,
    pub request_headers: std::collections::HashMap<String, String>,
    #[serde(with = "warpgate_common::helpers::serde_base64")]
    pub request_body: Bytes,
    pub response_status: Option<u16>,
    pub response_body: Option<Vec<u8>>,
}

#[derive(Serialize)]
struct KubernetesIndexEntry<'a> {
    #[serde(with = "time::serde::rfc3339")]
    timestamp: OffsetDateTime,
    request_method: &'a str,
    request_path: &'a str,
    response_status: u16,
    offset: u64,
    length: usize,
}

/// Recorder for Kubernetes API sessions
pub struct KubernetesRecorder {
    writer: NDJsonRecordingWriter,
    index: NDJsonRecordingWriter,
    /// Start of the next data.ndjson line
    next_offset: Mutex<u64>,
}

impl KubernetesRecorder {
    pub async fn record_response(
        &self,
        method: &str,
        path: &str,
        headers: std::collections::HashMap<String, String>,
        request_body: &[u8],
        status: u16,
        response_body: &[u8],
    ) -> Result<(), warpgate_core::recordings::Error> {
        let mut next_offset = self.next_offset.lock().await;
        let offset = *next_offset;
        let timestamp = OffsetDateTime::now_utc();
        let length = self
            .writer
            .write_json_line(&KubernetesRecordingItem {
                timestamp,
                request_method: method.to_string(),
                request_path: path.to_string(),
                request_headers: headers,
                request_body: Bytes::from(request_body.to_vec()),
                response_status: Some(status),
                response_body: Some(response_body.to_vec()),
            })
            .await?;
        *next_offset += length as u64;
        self.index
            .write_json_line(&KubernetesIndexEntry {
                timestamp,
                request_method: method,
                request_path: path,
                response_status: status,
                offset,
                length,
            })
            .await?;
        Ok(())
    }
}

impl Recorder for KubernetesRecorder {
    fn kind() -> RecordingKind {
        RecordingKind::Kubernetes
    }

    async fn new(opener: &RecordingWriterOpener) -> warpgate_core::recordings::Result<Self> {
        Ok(Self {
            writer: opener.open_ndjson_data().await?,
            index: opener.open_index().await?,
            next_offset: Mutex::new(0),
        })
    }
}

/// Returns whether request and response bodies for `api_path` must be omitted
/// from API recordings so Secret payloads and bearer tokens are not persisted.
///
/// Mirrors Kubernetes's own audit policy (`Metadata` level for Secrets,
/// TokenRequests and TokenReviews):
/// - `/api/v1/secrets` and `/api/v1/namespaces/{ns}/secrets[/{name}[/...]]`
/// - `/api/v1/namespaces/{ns}/serviceaccounts/{name}/token`
/// - `/apis/authentication.k8s.io/{version}/tokenreviews[/{...}]`
///
/// Percent-decodes and resolves `.`/`..` segments the same way the API server
/// routes `URL.Path`, so encoded segments (`%73ecrets`, `..%2Fsecrets`) cannot
/// bypass redaction.
pub(crate) fn omits_recorded_bodies(api_path: &str) -> bool {
    let decoded = percent_encoding::percent_decode_str(api_path).decode_utf8_lossy();
    let mut segments = Vec::new();
    for segment in decoded.split('/').filter(|s| !s.is_empty()) {
        match segment {
            "." => {}
            ".." => {
                segments.pop();
            }
            s => segments.push(s),
        }
    }

    matches!(
        segments.as_slice(),
        ["api", "v1", "secrets", ..]
            | ["api", "v1", "namespaces", _, "secrets", ..]
            | [
                "api",
                "v1",
                "namespaces",
                _,
                "serviceaccounts",
                _,
                "token",
                ..
            ]
            | ["apis", "authentication.k8s.io", _, "tokenreviews", ..]
    )
}

/// Decodes a gzip-encoded upstream response body for the recording. The proxy
/// forwards the body still encoded; only the recording stores it decoded.
///
/// An unencoded body is returned unchanged. A body in any encoding other than
/// `gzip`/`x-gzip`, one that decodes to more than `limit` bytes, or one that
/// fails to decode is recorded as empty: the recording doesn't store the
/// encoding, so encoded bytes would be unreadable there.
pub(crate) fn decode_response_body_for_recording(
    content_encoding: Option<&http::HeaderValue>,
    body: &Bytes,
    limit: usize,
) -> Bytes {
    let Some(encoding) = content_encoding.filter(|_| !body.is_empty()) else {
        return body.clone();
    };
    let encoding = encoding.to_str().unwrap_or_default().trim();
    if encoding.eq_ignore_ascii_case("identity") {
        return body.clone();
    }
    if !encoding.eq_ignore_ascii_case("gzip") && !encoding.eq_ignore_ascii_case("x-gzip") {
        tracing::debug!(
            encoding,
            "Unsupported response encoding, not recording the body"
        );
        return Bytes::new();
    }

    let max = u64::try_from(limit).unwrap_or(u64::MAX).saturating_add(1);
    let mut decoded = Vec::new();
    match flate2::read::MultiGzDecoder::new(body.as_ref())
        .take(max)
        .read_to_end(&mut decoded)
    {
        Ok(_) if decoded.len() <= limit => Bytes::from(decoded),
        Ok(_) => {
            tracing::debug!(
                limit,
                "Decoded response body is over the limit, not recording it"
            );
            Bytes::new()
        }
        Err(error) => {
            tracing::warn!(%error, "Failed to decode gzip response body, not recording it");
            Bytes::new()
        }
    }
}

// ----------

#[derive(Serialize, Deserialize, Debug)]
#[serde(tag = "type")]
pub enum SessionRecordingMetadata {
    #[serde(rename = "kubernetes-api")]
    Api,
    #[serde(rename = "kubernetes-exec")]
    Exec {
        namespace: String,
        pod: String,
        /// Absent when the client named no container (kubectl omits it for
        /// single-container pods and lets the API server choose).
        container: Option<String>,
        /// Full argv. `kubectl exec pod -- ls -la` sends one `command=` query
        /// parameter per element, and every one of them belongs here.
        command: Vec<String>,
    },
    #[serde(rename = "kubernetes-attach")]
    Attach {
        namespace: String,
        pod: String,
        container: Option<String>,
    },
}

#[cfg(test)]
pub(crate) mod tests {
    use std::io::Write;

    use bytes::Bytes;

    use super::{decode_response_body_for_recording as decode, omits_recorded_bodies};

    pub(crate) fn gzip_member(data: &[u8]) -> Vec<u8> {
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(data).unwrap();
        encoder.finish().unwrap()
    }

    fn header(value: &'static str) -> http::HeaderValue {
        http::HeaderValue::from_static(value)
    }

    #[test]
    fn concatenated_members_decode_whole() {
        let body = Bytes::from(
            [
                gzip_member(b"one\n"),
                gzip_member(b"two\n"),
                gzip_member(b"three\n"),
            ]
            .concat(),
        );
        let out = decode(Some(&header("gzip")), &body, 1024);
        assert_eq!(out.as_ref(), b"one\ntwo\nthree\n");
    }

    #[test]
    fn unencoded_body_is_unchanged() {
        let body = Bytes::from_static(b"hello");
        assert_eq!(decode(None, &body, 1024), body);
        assert_eq!(decode(Some(&header("identity")), &body, 1024), body);
    }

    #[test]
    fn unsupported_encodings_are_recorded_empty() {
        let body = Bytes::from(gzip_member(b"hello"));
        assert!(decode(Some(&header("br")), &body, 1024).is_empty());
        assert!(decode(Some(&header("gzip, br")), &body, 1024).is_empty());
    }

    #[test]
    fn gzip_name_is_case_insensitive_and_x_gzip_is_accepted() {
        let body = Bytes::from(gzip_member(b"hello"));
        assert_eq!(
            decode(Some(&header("GZIP")), &body, 1024).as_ref(),
            b"hello"
        );
        assert_eq!(
            decode(Some(&header("x-gzip")), &body, 1024).as_ref(),
            b"hello"
        );
    }

    #[test]
    fn empty_body_stays_empty() {
        assert!(decode(Some(&header("gzip")), &Bytes::new(), 1024).is_empty());
    }

    #[test]
    fn decoded_size_is_limited() {
        let body = Bytes::from(gzip_member(&[b'x'; 11]));
        assert!(decode(Some(&header("gzip")), &body, 10).is_empty());
        let body = Bytes::from(gzip_member(&[b'x'; 10]));
        assert_eq!(decode(Some(&header("gzip")), &body, 10).len(), 10);
    }

    #[test]
    fn corrupt_gzip_is_recorded_empty() {
        let body = Bytes::from_static(b"definitely not gzip");
        assert!(decode(Some(&header("gzip")), &body, 1024).is_empty());
    }

    #[test]
    fn sensitive_api_paths_omit_recorded_bodies() {
        for path in [
            "/api/v1/secrets",
            "/api/v1/secrets/",
            "/api/v1/namespaces/default/secrets",
            "/api/v1/namespaces/default/secrets/db-creds",
            "/api/v1/namespaces/default/secrets/db-creds/status",
            "/api/v1//namespaces/default//secrets/db-creds",
            "/api/v1/namespaces/default/serviceaccounts/app/token",
            "/apis/authentication.k8s.io/v1/tokenreviews",
            "/apis/authentication.k8s.io/v1beta1/tokenreviews",
            "/api/v1/namespaces/default/%73ecrets/db-creds",
            "/api/v1/namespaces/default/pods/..%2Fsecrets/db-creds",
            "/api/v1/namespaces/default/serviceaccounts/app/%74oken",
        ] {
            assert!(omits_recorded_bodies(path), "expected redaction for {path}");
        }
    }

    #[test]
    fn non_sensitive_api_paths_keep_recorded_bodies() {
        for path in [
            "/api/v1/pods",
            "/api/v1/namespaces/default/pods",
            "/api/v1/namespaces/default/pods/secrets",
            "/api/v1/namespaces/secrets/pods",
            "/api/v1/namespaces/default/configmaps/app",
            "/api/v1/namespaces/default/serviceaccounts",
            "/api/v1/namespaces/default/serviceaccounts/app",
            "/api/v1/namespaces/default/serviceaccounts/token",
            "/apis/authentication.k8s.io/v1/selfsubjectreviews",
            "/version",
        ] {
            assert!(
                !omits_recorded_bodies(path),
                "unexpected redaction for {path}"
            );
        }
    }
}
