//! Shared validation of `--r2-*` CLI/env flags across all binaries.
use eyre::{Result, bail};
use stateless_r2::fetch::CfAccessCredentials;

use crate::RedactedSecret;
#[derive(Clone, Copy)]
pub struct R2Flag<'a> {
    pub name: &'a str,
    pub value: Option<&'a str>,
}
impl<'a> R2Flag<'a> {
    pub const fn new(name: &'a str, value: Option<&'a str>) -> Self {
        Self { name, value }
    }
    const fn is_set(&self) -> bool {
        self.value.is_some()
    }
}
#[derive(Clone, Copy)]
pub struct R2TuningFlag<'a> {
    pub name: &'a str,
    pub set: bool,
}
impl<'a> R2TuningFlag<'a> {
    pub const fn new(name: &'a str, set: bool) -> Self {
        Self { name, set }
    }
}
#[derive(Clone, Copy)]
pub struct R2CountFlag<'a> {
    pub name: &'a str,
    pub value: Option<usize>,
}
impl<'a> R2CountFlag<'a> {
    pub const fn new(name: &'a str, value: Option<usize>) -> Self {
        Self { name, value }
    }
}
pub struct R2Flags<'a> {
    pub endpoint: R2Flag<'a>,
    pub bucket: R2Flag<'a>,
    pub access_key_id: R2Flag<'a>,
    pub secret_access_key: R2Flag<'a>,
    pub custom_domain: R2Flag<'a>,
    pub access_client_id: R2Flag<'a>,
    pub access_client_secret: R2Flag<'a>,
    pub connections: R2Flag<'a>,
    pub max_concurrent_requests: R2CountFlag<'a>,
    pub tuning: &'a [R2TuningFlag<'a>],
}
/// Validated R2 target configuration. `Debug` redacts credentials.
#[derive(Debug)]
pub enum R2Config {
    None,
    S3 {
        endpoint: String,
        bucket: String,
        access_key_id: String,
        secret_access_key: RedactedSecret,
        max_concurrent_requests: Option<usize>,
    },
    CustomDomain {
        domain: String,
        access: Option<CfAccessCredentials>,
        connections: usize,
        max_concurrent_requests: Option<usize>,
    },
}
impl R2Config {
    pub const fn is_configured(&self) -> bool {
        !matches!(self, Self::None)
    }
}
/// Validates `--r2-*` flags and selects S3, CustomDomain, or None, naming every offending flag.
pub fn validate_r2_flags(f: &R2Flags<'_>) -> Result<R2Config> {
    let s3_creds = [f.bucket, f.access_key_id, f.secret_access_key];
    for flag in [
        f.endpoint,
        f.bucket,
        f.access_key_id,
        f.secret_access_key,
        f.custom_domain,
        f.access_client_id,
        f.access_client_secret,
        f.connections,
    ] {
        if flag.value.is_some_and(str::is_empty) {
            bail!(
                "{} is set but empty (empty env var injection?): unset it or give it a value",
                flag.name
            );
        }
    }
    let names_of = |want: bool| -> String {
        s3_creds
            .iter()
            .filter(|x| x.is_set() == want)
            .map(|x| x.name)
            .collect::<Vec<_>>()
            .join(", ")
    };
    let is_custom = match (f.custom_domain.value, f.endpoint.value) {
        (Some(_), Some(_)) => bail!(
            "{} and {} are mutually exclusive R2 targets: configure exactly one",
            f.endpoint.name,
            f.custom_domain.name
        ),
        (Some(_), None) => {
            let left = names_of(true);
            if !left.is_empty() {
                bail!("{} replaces the S3 target: unset the leftover {left}", f.custom_domain.name);
            }
            Some(true)
        }
        (None, Some(_)) => {
            let miss = names_of(false);
            if !miss.is_empty() {
                bail!("{} needs the whole S3 credential set; missing: {miss}", f.endpoint.name);
            }
            Some(false)
        }
        (None, None) => {
            let present = names_of(true);
            if !present.is_empty() {
                bail!("{} is required alongside {present}", f.endpoint.name);
            }
            None
        }
    };
    let (id, secret) = (f.access_client_id, f.access_client_secret);
    match (id.is_set(), secret.is_set()) {
        (false, false) => {}
        (true, false) => {
            bail!("{} is set without {}: configure both or neither", id.name, secret.name)
        }
        (false, true) => {
            bail!("{} is set without {}: configure both or neither", secret.name, id.name)
        }
        (true, true) if is_custom != Some(true) => bail!(
            "{} and {} apply only to {}: configure that target, or unset the pair",
            id.name,
            secret.name,
            f.custom_domain.name
        ),
        (true, true) => {}
    }
    let connections = match f.connections.value {
        None => 1,
        Some(raw) => {
            let count = raw.parse::<usize>().map_err(|_| {
                eyre::eyre!(
                    "{} must be a whole number of connections, got {raw:?}",
                    f.connections.name
                )
            })?;
            if count == 0 {
                bail!("{} must be at least 1", f.connections.name);
            }
            if is_custom == Some(false) {
                bail!("{} applies only to {}", f.connections.name, f.custom_domain.name);
            }
            if let Some(max) = f.max_concurrent_requests.value &&
                count > max
            {
                bail!(
                    "{} ({count}) exceeds {} ({max})",
                    f.connections.name,
                    f.max_concurrent_requests.name
                );
            }
            count
        }
    };
    let orphan: Vec<&str> = f
        .tuning
        .iter()
        .filter(|t| t.set)
        .map(|t| t.name)
        .chain(f.connections.value.map(|_| f.connections.name))
        .chain(f.max_concurrent_requests.value.map(|_| f.max_concurrent_requests.name))
        .collect();
    if is_custom.is_none() && !orphan.is_empty() {
        bail!(
            "{} only applies once an R2 target is configured: set one, or unset the flag",
            orphan.join(", ")
        );
    }
    let max_concurrent_requests = f.max_concurrent_requests.value;
    Ok(match is_custom {
        None => R2Config::None,
        Some(false) => R2Config::S3 {
            endpoint: f.endpoint.value.unwrap().to_owned(),
            bucket: f.bucket.value.unwrap().to_owned(),
            access_key_id: f.access_key_id.value.unwrap().to_owned(),
            secret_access_key: f.secret_access_key.value.unwrap().into(),
            max_concurrent_requests,
        },
        Some(true) => R2Config::CustomDomain {
            domain: f.custom_domain.value.unwrap().to_owned(),
            access: id.value.zip(secret.value).map(|(c, s)| CfAccessCredentials {
                client_id: c.to_owned(),
                client_secret: s.to_owned(),
            }),
            connections,
            max_concurrent_requests,
        },
    })
}
#[macro_export]
macro_rules! validate_r2_args {
    ($args:expr $(, ($name:expr, $set:expr))*) => {{
        let tuning = [$($crate::R2TuningFlag::new($name, $set)),*];
        $crate::validate_r2_flags(&$crate::R2Flags {
            endpoint: $crate::R2Flag::new("--r2-endpoint", $args.r2_endpoint.as_deref()),
            bucket: $crate::R2Flag::new("--r2-bucket", $args.r2_bucket.as_deref()),
            access_key_id: $crate::R2Flag::new("--r2-access-key-id", $args.r2_access_key_id.as_deref()),
            secret_access_key: $crate::R2Flag::new("--r2-secret-access-key", $args.r2_secret_access_key.as_ref().map(AsRef::as_ref)),
            custom_domain: $crate::R2Flag::new("--r2-custom-domain", $args.r2_custom_domain.as_deref()),
            access_client_id: $crate::R2Flag::new("--r2-access-client-id", $args.r2_access_client_id.as_ref().map(AsRef::as_ref)),
            access_client_secret: $crate::R2Flag::new("--r2-access-client-secret", $args.r2_access_client_secret.as_ref().map(AsRef::as_ref)),
            connections: $crate::R2Flag::new("--r2-connections", $args.r2_connections.as_deref()),
            max_concurrent_requests: $crate::R2CountFlag::new("--r2-max-concurrent-requests", $args.r2_max_concurrent_requests),
            tuning: &tuning,
        })
    }};
}

#[cfg(test)]
mod tests {
    use super::*;
    #[derive(Default)]
    struct Cfg<'a> {
        ep: Option<&'a str>,
        b: Option<&'a str>,
        k: Option<&'a str>,
        s: Option<&'a str>,
        dom: Option<&'a str>,
        cid: Option<&'a str>,
        csec: Option<&'a str>,
        conns: Option<&'a str>,
        max: Option<usize>,
        tuning: &'a [R2TuningFlag<'a>],
    }
    impl<'a> Cfg<'a> {
        fn run(&'a self) -> Result<R2Config> {
            let f = |n, v| R2Flag::new(n, v);
            validate_r2_flags(&R2Flags {
                endpoint: f("--r2-endpoint", self.ep),
                bucket: f("--r2-bucket", self.b),
                access_key_id: f("--r2-access-key-id", self.k),
                secret_access_key: f("--r2-secret-access-key", self.s),
                custom_domain: f("--r2-custom-domain", self.dom),
                access_client_id: f("--r2-access-client-id", self.cid),
                access_client_secret: f("--r2-access-client-secret", self.csec),
                connections: f("--r2-connections", self.conns),
                max_concurrent_requests: R2CountFlag::new("--r2-max-concurrent-requests", self.max),
                tuning: self.tuning,
            })
        }
    }
    #[test]
    fn r2_flag_validation_matrix() {
        const DOM: Option<&str> = Some("https://w.example.com");
        let s3 = || Cfg {
            ep: Some("https://acc.r2.cloudflarestorage.com"),
            b: Some("b"),
            k: Some("k"),
            s: Some("s"),
            ..Default::default()
        };
        let tune = &[R2TuningFlag::new("--r2-connect-timeout-ms", true)][..];
        assert!(!Cfg::default().run().unwrap().is_configured());
        let s3_cfg = Cfg { max: Some(48), ..s3() }.run().unwrap();
        let dbg = format!("{s3_cfg:?}");
        assert!(
            !dbg.contains("\"s\"") &&
                dbg.contains("[redacted]") &&
                matches!(s3_cfg, R2Config::S3 { max_concurrent_requests: Some(48), .. })
        );
        let dom_cfg = Cfg {
            dom: DOM,
            cid: Some("t"),
            csec: Some("s"),
            conns: Some("8"),
            max: Some(48),
            tuning: tune,
            ..Default::default()
        }
        .run()
        .unwrap();
        assert!(matches!(dom_cfg, R2Config::CustomDomain { connections: 8, access: Some(_), .. }));
        let d = Cfg::default;
        let cases: [(Cfg<'_>, &[&str]); 15] = [
            (Cfg { dom: Some(""), ..s3() }, &["--r2-custom-domain", "set but empty"]),
            (Cfg { dom: DOM, conns: Some(""), ..d() }, &["--r2-connections", "empty"]),
            (Cfg { dom: DOM, conns: Some("0"), ..d() }, &["--r2-connections", "at least 1"]),
            (Cfg { dom: DOM, conns: Some("x"), ..d() }, &["--r2-connections", "whole number"]),
            (Cfg { conns: Some("4"), ..s3() }, &["--r2-connections", "--r2-custom-domain"]),
            (
                Cfg { dom: DOM, conns: Some("8"), max: Some(4), ..d() },
                &["--r2-connections", "--r2-max-concurrent-requests"],
            ),
            (Cfg { dom: DOM, ..s3() }, &["--r2-endpoint", "--r2-custom-domain"]),
            (Cfg { dom: DOM, b: Some("b"), ..d() }, &["--r2-bucket"]),
            (
                Cfg { ep: s3().ep, ..d() },
                &["--r2-bucket", "--r2-access-key-id", "--r2-secret-access-key"],
            ),
            (Cfg { b: Some("b"), ..d() }, &["--r2-endpoint", "--r2-bucket"]),
            (
                Cfg { dom: DOM, cid: Some("t"), ..d() },
                &["--r2-access-client-id", "--r2-access-client-secret"],
            ),
            (Cfg { dom: DOM, csec: Some("s"), ..d() }, &["--r2-access-client-id"]),
            (Cfg { cid: Some("t"), csec: Some("s"), ..s3() }, &["--r2-custom-domain"]),
            (Cfg { max: Some(48), ..d() }, &["--r2-max-concurrent-requests"]),
            (Cfg { tuning: tune, ..d() }, &["--r2-connect-timeout-ms"]),
        ];
        for (cfg, needles) in cases {
            let msg = cfg.run().unwrap_err().to_string();
            for n in needles {
                assert!(msg.contains(n), "expected {n} in: {msg}");
            }
        }
    }
}
