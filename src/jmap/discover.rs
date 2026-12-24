//! Finding the JMAP session of an email address (RFC 8620 §2.2).

use anyhow::{anyhow, bail};
use hickory_resolver::{TokioResolver, proto::rr::RData};
use reqwest::StatusCode;
use serde::Deserialize;

/// Returns the lower-cased domain of an email address.
pub fn domain(address: &str) -> anyhow::Result<String> {
    let list =
        mailparse::addrparse(address.trim()).map_err(|e| anyhow!("invalid email address: {e}"))?;
    let addr = match list.extract_single_info() {
        Some(info) => info.addr,
        None => bail!("invalid email address: {address:?}"),
    };
    let (_, d) = addr
        .rsplit_once('@')
        .ok_or_else(|| anyhow!("invalid email address: {address:?}"))?;
    let d = d.trim_end_matches('.').to_ascii_lowercase();
    if d.is_empty() || d.len() > 253 || !d.contains('.') || d.starts_with('.') {
        bail!("invalid email domain {d:?}");
    }
    if !d
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '.')
    {
        bail!("invalid email domain {d:?}");
    }
    Ok(d)
}

/// Lists the well-known URLs to probe: SRV targets first, then the domain itself.
async fn candidates(domain: &str) -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(resolver) = TokioResolver::builder_tokio().map(|b| b.build())
        && let Ok(resolver) = resolver
        && let Ok(lookup) = resolver.srv_lookup(format!("_jmap._tcp.{domain}.")).await
    {
        let mut srvs: Vec<_> = lookup
            .answers()
            .iter()
            .filter_map(|r| match &r.data {
                RData::SRV(s) => Some(s.clone()),
                _ => None,
            })
            .collect();
        srvs.sort_by_key(|s| (s.priority, std::cmp::Reverse(s.weight)));
        for s in srvs {
            let target = s
                .target
                .to_ascii()
                .trim_end_matches('.')
                .to_ascii_lowercase();
            if target.is_empty() {
                continue;
            }
            let hostport = if s.port == 443 {
                target
            } else {
                format!("{target}:{}", s.port)
            };
            out.push(format!("https://{hostport}/.well-known/jmap"));
        }
    }
    out.push(format!("https://{domain}/.well-known/jmap"));
    out
}

/// Finds the JMAP session URL for an email address.
pub async fn session_url(http: &reqwest::Client, address: &str) -> anyhow::Result<String> {
    let domain = domain(address)?;
    let mut errs = Vec::new();
    for c in candidates(&domain).await {
        match probe(http, &c).await {
            Ok(u) => return Ok(u),
            Err(e) => errs.push(format!("{e:#}")),
        }
    }
    bail!("no JMAP server found for {domain}: {}", errs.join("; "))
}

/// Finds the JMAP session URL of a mail server given by its address, such as
/// `https://mail.example.com`. DNS has no say in which server that is, beyond its certificate.
pub async fn session_url_at(http: &reqwest::Client, server: &url::Url) -> anyhow::Result<String> {
    probe(http, server.join("/.well-known/jmap")?.as_str()).await
}

/// Follows the well-known redirect chain; its unauthenticated end is the session resource.
async fn probe(http: &reqwest::Client, well_known: &str) -> anyhow::Result<String> {
    let resp = http.get(well_known).send().await?;
    let final_url = resp.url().to_string();
    match resp.status() {
        StatusCode::UNAUTHORIZED => Ok(final_url),
        StatusCode::OK => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct S {
                #[serde(default)]
                api_url: String,
            }
            match resp.json::<S>().await {
                Ok(s) if !s.api_url.is_empty() => Ok(final_url),
                _ => bail!("{well_known}: not a JMAP session"),
            }
        }
        s => bail!("{well_known}: unexpected HTTP {}", s.as_u16()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domains() {
        assert_eq!(domain("Alice <alice@Example.COM>").unwrap(), "example.com");
        assert_eq!(domain("bob@mail.example.org.").unwrap(), "mail.example.org");
        assert!(domain("nobody").is_err());
        assert!(domain("a@localhost").is_err());
        assert!(domain("a@exa_mple.com").is_err());
        assert!(domain("a@b.com, c@d.com").is_err());
    }
}
