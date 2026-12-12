//! Minimal AWS SigV4 signer (`s3`, region `auto`) and URI path encoders for R2.
use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC};
use sha2::{Digest, Sha256};
type HmacSha256 = Hmac<Sha256>;
const ALGORITHM: &str = "AWS4-HMAC-SHA256";
const REQUEST_TYPE: &str = "aws4_request";
const REGION: &str = "auto";
const URI_SEGMENT: &AsciiSet =
    &NON_ALPHANUMERIC.remove(b'-').remove(b'_').remove(b'.').remove(b'~');
pub type Header = (String, String);
#[derive(Clone)]
pub struct SigV4Signer {
    access_key_id: String,
    secret_access_key: String,
    region: String,
    service: String,
}
impl std::fmt::Debug for SigV4Signer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SigV4Signer")
            .field("access_key_id", &"[redacted]")
            .field("secret_access_key", &"[redacted]")
            .field("region", &self.region)
            .field("service", &self.service)
            .finish()
    }
}
impl SigV4Signer {
    pub fn new(access_key_id: String, secret_access_key: String) -> Self {
        Self { access_key_id, secret_access_key, region: REGION.into(), service: "s3".into() }
    }
    #[allow(clippy::too_many_arguments)]
    pub fn sign(
        &self,
        method: &str,
        host: &str,
        uri: &str,
        query: &str,
        extra: &[Header],
        payload: &[u8],
        now: DateTime<Utc>,
    ) -> Vec<Header> {
        let (amz_date, date_stamp, phash) = (
            now.format("%Y%m%dT%H%M%SZ").to_string(),
            now.format("%Y%m%d").to_string(),
            hex::encode(Sha256::digest(payload)),
        );
        let mut hs = vec![
            ("host".into(), host.into()),
            ("x-amz-content-sha256".into(), phash.clone()),
            ("x-amz-date".into(), amz_date.clone()),
        ];
        hs.extend(extra.iter().cloned());
        hs.sort_by(|a, b| a.0.cmp(&b.0));
        let canon_h: String = hs.iter().map(|(k, v)| format!("{k}:{}\n", v.trim())).collect();
        let signed_h: String = hs.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>().join(";");
        let canon_req = format!("{method}\n{uri}\n{query}\n{canon_h}\n{signed_h}\n{phash}");
        let scope = format!("{date_stamp}/{}/{}/{REQUEST_TYPE}", self.region, self.service);
        let to_sign = format!(
            "{ALGORITHM}\n{amz_date}\n{scope}\n{}",
            hex::encode(Sha256::digest(canon_req.as_bytes()))
        );
        let sig = hex::encode(hmac(&self.signing_key(&date_stamp), to_sign.as_bytes()));
        let auth = format!(
            "{ALGORITHM} Credential={}/{scope}, SignedHeaders={signed_h}, Signature={sig}",
            self.access_key_id
        );
        let mut out: Vec<Header> = hs.into_iter().filter(|(k, _)| k != "host").collect();
        out.push(("authorization".into(), auth));
        out
    }
    fn signing_key(&self, date: &str) -> Vec<u8> {
        [date.as_bytes(), self.region.as_bytes(), self.service.as_bytes(), REQUEST_TYPE.as_bytes()]
            .into_iter()
            .fold(format!("AWS4{}", self.secret_access_key).into_bytes(), |k, d| hmac(&k, d))
    }
}
fn hmac(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC key");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}
pub fn encode_uri_path(bucket: &str, key: &str) -> String {
    format!("/{}{}", encode_segment(bucket), encode_key_path(key))
}
pub fn encode_key_path(key: &str) -> String {
    key.split('/').map(|s| format!("/{}", encode_segment(s))).collect()
}
fn encode_segment(segment: &str) -> String {
    percent_encoding::utf8_percent_encode(segment, URI_SEGMENT).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn aws_signing_key_uri_encoding_and_golden_sigv4() {
        let aws = SigV4Signer {
            access_key_id: "AKIDEXAMPLE".into(),
            secret_access_key: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY".into(), /* pragma: allowlist secret */
            region: "us-east-1".into(),
            service: "iam".into(),
        };
        assert_eq!(
            hex::encode(aws.signing_key("20150830")),
            "c4afb1cc5771d871763a393e44b703571b55cc28424d1a5e86da6ed3c154a4b9"
        );
        assert_eq!(encode_uri_path("b", "a b/c:d"), "/b/a%20b/c%3Ad");
        assert_eq!(
            encode_uri_path("bucket", "block/2000_2999/2045.0xabc"),
            format!("/bucket{}", encode_key_path("block/2000_2999/2045.0xabc"))
        );
        let signer = SigV4Signer::new("access".into(), "secret".into());
        let now = DateTime::parse_from_rfc3339("2026-06-13T12:00:00Z").unwrap().with_timezone(&Utc);
        let headers = signer.sign(
            "PUT",
            "acc.r2.cloudflarestorage.com",
            "/witness-testnet/block/2000_2999/2045.0xabc",
            "",
            &[("x-amz-meta-compression".into(), "zstd".into())],
            b"payload",
            now,
        );
        let expected = [
            (
                "x-amz-content-sha256",
                "239f59ed55e737c77147cf55ad0c1b030b6d7ee748a7426952f9b852d5a935e5",
            ),
            ("x-amz-date", "20260613T120000Z"),
            ("x-amz-meta-compression", "zstd"),
            (
                "authorization",
                "AWS4-HMAC-SHA256 Credential=access/20260613/auto/s3/aws4_request, \
                 SignedHeaders=host;x-amz-content-sha256;x-amz-date;x-amz-meta-compression, \
                 Signature=dbbe53136588499c6798a928641af52e8dedf930a8cdd20cf138d4f8281fb167",
            ),
        ];
        assert_eq!(headers.len(), expected.len());
        for (k, v) in expected {
            assert_eq!(headers.iter().find(|(hk, _)| hk == k).map(|(_, hv)| hv.as_str()), Some(v));
        }
    }
}
