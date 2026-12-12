//! Signed R2 `PUT` helper and status classification.
use bytes::Bytes;
use chrono::Utc;
use reqwest::Client;

use crate::sigv4::{Header, SigV4Signer, encode_uri_path};
#[derive(Debug)]
pub enum R2Error {
    InvalidEndpoint,
    Transport(String),
    Throttled { status: u16, body: String },
    Status { status: u16, body: String },
}
impl R2Error {
    pub const fn is_backoff_worthy(&self) -> bool {
        matches!(self, Self::Transport(_) | Self::Throttled { .. })
    }
}
impl std::fmt::Display for R2Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidEndpoint => write!(f, "R2 endpoint is not a valid URL"),
            Self::Transport(e) => write!(f, "R2 request transport failure: {e}"),
            Self::Throttled { status, body } => {
                write!(f, "R2 throttled or server error: {status} - {body}")
            }
            Self::Status { status, body } => write!(f, "R2 request failed: {status} - {body}"),
        }
    }
}
impl std::error::Error for R2Error {}
pub const fn is_throttle_status(status: u16) -> bool {
    status == 429 || status >= 500
}
#[allow(clippy::too_many_arguments)]
pub async fn put_object(
    client: &Client,
    signer: &SigV4Signer,
    endpoint: &str,
    host: &str,
    bucket: &str,
    key: &str,
    body: Bytes,
    meta: &[Header],
) -> Result<(), R2Error> {
    if host.is_empty() {
        return Err(R2Error::InvalidEndpoint);
    }
    let uri = encode_uri_path(bucket, key);
    let signed = signer.sign("PUT", host, &uri, "", meta, &body, Utc::now());
    let req = signed
        .into_iter()
        .fold(client.put(format!("{endpoint}{uri}")).body(body), |r, (k, v)| r.header(k, v));
    let resp = req.send().await.map_err(|e| R2Error::Transport(e.to_string()))?;
    if resp.status().is_success() {
        return Ok(());
    }
    let (status, body) = (resp.status().as_u16(), resp.text().await.unwrap_or_default());
    Err(if is_throttle_status(status) {
        R2Error::Throttled { status, body }
    } else {
        R2Error::Status { status, body }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn backoff_classification() {
        assert!(R2Error::Transport("t".into()).is_backoff_worthy());
        assert!(R2Error::Throttled { status: 429, body: String::new() }.is_backoff_worthy());
        assert!(R2Error::Throttled { status: 503, body: String::new() }.is_backoff_worthy());
        assert!(!R2Error::Status { status: 403, body: String::new() }.is_backoff_worthy());
        assert!(!R2Error::InvalidEndpoint.is_backoff_worthy());
    }
}
