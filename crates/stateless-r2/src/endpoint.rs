//! Bare R2 origin (`scheme://host[:port]`) parsing.
use reqwest::Url;
/// Parses a bare R2 origin (`scheme://host[:port]`), returning empty strings if invalid or
/// carrying path/query/fragment/userinfo.
pub fn parse_endpoint(endpoint: &str) -> (String, String) {
    let empty = || (String::new(), String::new());
    let Ok(url) = Url::parse(endpoint.trim_end_matches('/')) else { return empty() };
    let Some(host_str) = url.host_str() else { return empty() };
    if !matches!(url.path(), "" | "/") ||
        url.query().is_some() ||
        url.fragment().is_some() ||
        !url.username().is_empty() ||
        url.password().is_some()
    {
        return empty();
    }
    let host = match url.port() {
        Some(port) => format!("{host_str}:{port}"),
        None => host_str.to_string(),
    };
    (format!("{}://{host}", url.scheme()), host)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parses_bare_origins_and_rejects_extras() {
        assert_eq!(
            parse_endpoint("https://acc.r2.cloudflarestorage.com/"),
            ("https://acc.r2.cloudflarestorage.com".into(), "acc.r2.cloudflarestorage.com".into())
        );
        assert_eq!(
            parse_endpoint("http://localhost:9000"),
            ("http://localhost:9000".into(), "localhost:9000".into())
        );
        for bad in [
            "not a url",
            "https://acc.r2.cloudflarestorage.com/witness-testnet",
            "https://secret@acc.r2.cloudflarestorage.com",
            "https://u:p@acc.r2.cloudflarestorage.com",
            "https://acc.r2.cloudflarestorage.com/?x=1",
            "https://acc.r2.cloudflarestorage.com/#frag",
        ] {
            assert_eq!(parse_endpoint(bad), (String::new(), String::new()), "{bad}");
        }
    }
}
