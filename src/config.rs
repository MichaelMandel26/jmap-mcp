//! Command line and environment configuration.
//!
//! Every flag can also be set with an environment variable `JMAP_MCP_<FLAG>`, so a
//! deployment of the Go original (`kOlapsis/jmap-mcp`) keeps working unchanged.

use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    sync::Arc,
};

use anyhow::{Context, bail, ensure};
use clap::{Args, Parser, Subcommand};

use crate::{agents, netguard};

#[derive(Debug, Parser)]
#[command(
    name = "jmap-rmcp",
    version,
    about = "MCP server giving AI assistants access to JMAP mailboxes (Stalwart and others)",
    long_about = None
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
    #[command(flatten)]
    pub global: Global,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Serve MCP over Streamable HTTP (OAuth bridge, or static credentials when --jmap-server is set)
    Serve(Box<ServeArgs>),
    /// Serve MCP on standard input and output (needs static credentials)
    Stdio(StaticArgs),
    /// Print the token protecting the /admin page
    AdminToken,
    /// Exit 0 when the local HTTP server answers /healthz
    Healthcheck {
        /// Listen address of the server to probe
        #[arg(long, env = "JMAP_MCP_LISTEN", default_value = "0.0.0.0:8080")]
        listen: String,
    },
    /// Read a PDF on standard input and write its pages' text as JSON. The
    /// server runs this itself, in a child limited in memory and CPU time.
    #[command(hide = true)]
    PdfText {
        /// Address space limit in bytes, lowered by tests
        #[arg(long)]
        max_memory: Option<u64>,
    },
}

#[derive(Debug, Args, Clone)]
pub struct Global {
    /// Data directory holding the master key and the database
    #[arg(long, env = "JMAP_MCP_DATA_DIR", global = true)]
    pub data_dir: Option<PathBuf>,
    /// PostgreSQL connection URL, e.g. postgres://user:password@host/db (default: SQLite in the data directory)
    #[arg(
        long,
        env = "JMAP_MCP_DATABASE_URL",
        global = true,
        hide_env_values = true
    )]
    pub database_url: Option<String>,
    /// Extra CA certificate (PEM) to verify the PostgreSQL server's TLS certificate
    #[arg(long, env = "JMAP_MCP_DATABASE_CA_FILE", global = true)]
    pub database_ca_file: Option<PathBuf>,
    /// Master key (32 bytes, base64 or hex) instead of master.key in the data directory
    #[arg(
        long,
        env = "JMAP_MCP_MASTER_KEY",
        global = true,
        hide_env_values = true
    )]
    pub master_key: Option<String>,
    /// Log level: trace, debug, info, warn or error (or a tracing filter)
    #[arg(
        long,
        env = "JMAP_MCP_LOG_LEVEL",
        default_value = "info",
        global = true
    )]
    pub log_level: String,
    /// Register send_email (every message is still confirmed by the user)
    #[arg(long, env = "JMAP_MCP_ENABLE_SEND", global = true)]
    pub enable_send: bool,
    /// S3 endpoint archive_attachment puts originals at, such as http://127.0.0.1:9000 (plain
    /// HTTP, path-style). The tool is offered only with the endpoint, the bucket and both keys.
    #[arg(long, env = "JMAP_MCP_S3_ENDPOINT", global = true)]
    pub s3_endpoint: Option<String>,
    /// Bucket archive_attachment puts originals in
    #[arg(long, env = "JMAP_MCP_S3_BUCKET", global = true)]
    pub s3_bucket: Option<String>,
    /// Region the archive's requests are signed for
    #[arg(
        long,
        env = "JMAP_MCP_S3_REGION",
        default_value = "us-east-1",
        global = true
    )]
    pub s3_region: String,
    /// Access key that may put objects in the archive's bucket; it needs nothing else
    #[arg(
        long,
        env = "JMAP_MCP_S3_ACCESS_KEY",
        global = true,
        hide_env_values = true
    )]
    pub s3_access_key: Option<String>,
    /// Secret of that key
    #[arg(
        long,
        env = "JMAP_MCP_S3_SECRET_KEY",
        global = true,
        hide_env_values = true
    )]
    pub s3_secret_key: Option<String>,
    /// Where the mail server serves its file storage over WebDAV, such as
    /// https://mail.example.com/dav/file for Stalwart. File tools then return a link to each file
    #[arg(long, env = "JMAP_MCP_FILES_URL", global = true)]
    pub files_url: Option<String>,
    /// Allow mail servers on private or loopback addresses (disables part of the SSRF protection)
    #[arg(long, env = "JMAP_MCP_ALLOW_PRIVATE_NETWORKS", global = true)]
    pub allow_private_networks: bool,
    /// Development only: accept plain http:// mail servers
    #[arg(long, env = "JMAP_MCP_DEV_ALLOW_HTTP", global = true, hide = true)]
    pub dev_allow_http: bool,
    /// Development only: skip TLS certificate verification of mail servers
    #[arg(long, env = "JMAP_MCP_DEV_INSECURE_TLS", global = true, hide = true)]
    pub dev_insecure_tls: bool,
    /// Development only: comma-separated host=ip or host=ip:port overrides for outbound connections
    #[arg(long, env = "JMAP_MCP_DEV_RESOLVE", global = true, hide = true)]
    pub dev_resolve: Option<String>,
}

#[derive(Debug, Args, Clone)]
pub struct ServeArgs {
    /// HTTP listen address
    #[arg(long, env = "JMAP_MCP_LISTEN", default_value = "0.0.0.0:8080")]
    pub listen: String,
    /// Public base URL of the server (default: derived from X-Forwarded-* headers)
    #[arg(long, env = "JMAP_MCP_PUBLIC_URL")]
    pub public_url: Option<String>,
    /// Serve MCP statelessly: no MCP sessions for clients on protocol versions before 2026-07-28
    #[arg(long, env = "JMAP_MCP_STATELESS")]
    pub stateless: bool,
    #[command(flatten)]
    pub owner: OwnerArgs,
    #[command(flatten)]
    pub agents: AgentArgs,
    #[command(flatten)]
    pub static_creds: StaticArgs,
}

/// The one person the OAuth bridge serves, and the credentials it reads their mailbox with.
#[derive(Debug, Args, Clone, Default)]
pub struct OwnerArgs {
    /// Email address of the only person who may sign in. They prove who they are at their mail
    /// server, which is asked for nothing but that
    #[arg(long, env = "JMAP_MCP_OWNER")]
    pub owner: Option<String>,
    /// Address of the owner's mail server, such as https://mail.example.com. The owner signs in
    /// there, and it gets the app password
    #[arg(long, env = "JMAP_MCP_OWNER_SERVER")]
    pub owner_server: Option<String>,
    /// File holding an app password of the owner's mailbox with no other permissions than those in
    /// deploy/app-password-permissions.txt. The server refuses to work with one that can do more
    #[arg(long, env = "JMAP_MCP_OWNER_APP_PASSWORD_FILE")]
    pub owner_app_password_file: Option<PathBuf>,
    /// Let Claude Code sign in too. Its redirect goes to a port of the computer it runs on, where
    /// any local program could listen
    #[arg(long, env = "JMAP_MCP_ALLOW_CLAUDE_CODE")]
    pub allow_claude_code: bool,
}

impl OwnerArgs {
    /// The owner, or None when neither setting is given.
    pub fn config(&self) -> anyhow::Result<Option<crate::owner::Owner>> {
        let email = self.owner.as_deref().unwrap_or_default().trim();
        let server = self.owner_server.as_deref().unwrap_or_default().trim();
        let (file, server) = match (
            email.is_empty(),
            &self.owner_app_password_file,
            server.is_empty(),
        ) {
            (true, None, true) => return Ok(None),
            (false, Some(f), false) => (f, server),
            _ => bail!(
                "the owner needs all of JMAP_MCP_OWNER, JMAP_MCP_OWNER_SERVER and JMAP_MCP_OWNER_APP_PASSWORD_FILE"
            ),
        };
        let server = url::Url::parse(server)
            .ok()
            .filter(|u| u.scheme() == "https" && u.has_host() && u.username().is_empty())
            .context("JMAP_MCP_OWNER_SERVER must be an address such as https://mail.example.com")?;
        crate::jmap::discover::domain(email).context("JMAP_MCP_OWNER")?;
        let password = std::fs::read_to_string(file)
            .with_context(|| format!("reading the app password from {}", file.display()))?
            .trim()
            .to_string();
        ensure!(!password.is_empty(), "{} is empty", file.display());
        Ok(Some(crate::owner::Owner::new(
            email,
            server,
            password,
            self.allow_claude_code,
        )))
    }
}

/// Agents that sign in to the OAuth bridge as themselves. All four settings, or none.
#[derive(Debug, Args, Clone, Default)]
pub struct AgentArgs {
    /// OpenID Connect issuer whose access tokens agents present on /mcp, exactly as it names itself
    #[arg(long, env = "JMAP_MCP_AGENT_ISSUER")]
    pub agent_issuer: Option<String>,
    /// Audience an agent's token must carry, such as https://mcp.example.com/mcp
    #[arg(long, env = "JMAP_MCP_AGENT_AUDIENCE")]
    pub agent_audience: Option<String>,
    /// The agents, as comma-separated name=subject: the name people see when they allow an agent,
    /// and the "sub" claim of its tokens
    #[arg(long, env = "JMAP_MCP_AGENTS")]
    pub agents: Option<String>,
    /// Comma-separated issuers of the mail servers agents may be used with
    #[arg(long, env = "JMAP_MCP_AGENT_MAIL_ISSUERS")]
    pub agent_mail_issuers: Option<String>,
}

impl AgentArgs {
    /// The settings, or None when none is given.
    pub fn config(&self) -> anyhow::Result<Option<agents::Config>> {
        let get = |v: &Option<String>| {
            let v = v.as_deref().unwrap_or_default().trim();
            (!v.is_empty()).then(|| v.to_string())
        };
        let (issuer, audience, list, mail) = match (
            get(&self.agent_issuer),
            get(&self.agent_audience),
            get(&self.agents),
            get(&self.agent_mail_issuers),
        ) {
            (None, None, None, None) => return Ok(None),
            (Some(i), Some(a), Some(l), Some(m)) => (i, a, l, m),
            _ => bail!(
                "agents need all of JMAP_MCP_AGENT_ISSUER, JMAP_MCP_AGENT_AUDIENCE, JMAP_MCP_AGENTS and JMAP_MCP_AGENT_MAIL_ISSUERS"
            ),
        };
        let mut agents: Vec<agents::Agent> = Vec::new();
        for entry in items(&list) {
            let (name, subject) = entry
                .split_once('=')
                .map(|(n, s)| (n.trim(), s.trim()))
                .filter(|(n, s)| !n.is_empty() && !s.is_empty())
                .with_context(|| format!("JMAP_MCP_AGENTS: {entry:?} is not name=subject"))?;
            ensure!(
                !agents
                    .iter()
                    .any(|a| a.name == name || a.subject == subject),
                "JMAP_MCP_AGENTS: {entry:?} repeats a name or a subject"
            );
            agents.push(agents::Agent {
                name: name.into(),
                subject: subject.into(),
            });
        }
        ensure!(!agents.is_empty(), "JMAP_MCP_AGENTS names no agent");
        let mut mail_issuers = Vec::new();
        for i in items(&mail) {
            url::Url::parse(i)
                .with_context(|| format!("JMAP_MCP_AGENT_MAIL_ISSUERS: {i:?} is not a URL"))?;
            mail_issuers.push(agents::mail_issuer(i).to_string());
        }
        ensure!(
            !mail_issuers.is_empty(),
            "JMAP_MCP_AGENT_MAIL_ISSUERS names no issuer"
        );
        Ok(Some(agents::Config {
            issuer,
            audience,
            agents,
            mail_issuers,
        }))
    }
}

/// The entries of a comma-separated list.
fn items(s: &str) -> impl Iterator<Item = &str> {
    s.split(',').map(str::trim).filter(|s| !s.is_empty())
}

/// Static credentials: one JMAP account configured by the operator instead of the OAuth bridge.
#[derive(Debug, Args, Clone, Default)]
pub struct StaticArgs {
    /// JMAP server: an email address (discovered through DNS SRV and /.well-known/jmap) or the JMAP session URL
    #[arg(long, env = "JMAP_MCP_JMAP_SERVER")]
    pub jmap_server: Option<String>,
    /// JMAP user name for HTTP Basic authentication (for Stalwart, the account name or email address)
    #[arg(long, env = "JMAP_MCP_JMAP_USERNAME")]
    pub jmap_username: Option<String>,
    /// JMAP password for HTTP Basic authentication; use an app password
    #[arg(long, env = "JMAP_MCP_JMAP_PASSWORD", hide_env_values = true)]
    pub jmap_password: Option<String>,
    /// JMAP bearer token, instead of a user name and password
    #[arg(long, env = "JMAP_MCP_JMAP_TOKEN", hide_env_values = true)]
    pub jmap_token: Option<String>,
    /// Bearer token MCP clients must present on /mcp in static mode (comma-separated for several)
    #[arg(long, env = "JMAP_MCP_API_TOKEN", hide_env_values = true)]
    pub api_token: Option<String>,
    /// Email address shown for the static account (default: the JMAP user name of the session)
    #[arg(long, env = "JMAP_MCP_JMAP_EMAIL")]
    pub jmap_email: Option<String>,
}

/// How the static account authenticates to the JMAP server.
#[derive(Debug, Clone)]
pub enum StaticAuth {
    Basic { username: String, password: String },
    Bearer(String),
}

impl StaticArgs {
    pub fn enabled(&self) -> bool {
        self.jmap_server.is_some()
    }

    pub fn auth(&self) -> anyhow::Result<StaticAuth> {
        match (&self.jmap_token, &self.jmap_username, &self.jmap_password) {
            (Some(t), None, None) => Ok(StaticAuth::Bearer(t.clone())),
            (None, Some(u), Some(p)) => Ok(StaticAuth::Basic {
                username: u.clone(),
                password: p.clone(),
            }),
            (None, None, None) => {
                bail!("--jmap-server needs --jmap-username and --jmap-password, or --jmap-token")
            }
            _ => bail!("give either --jmap-username with --jmap-password, or --jmap-token"),
        }
    }

    pub fn api_tokens(&self) -> Vec<String> {
        self.api_token
            .as_deref()
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .map(str::to_owned)
            .collect()
    }
}

impl Global {
    pub fn data_dir(&self) -> anyhow::Result<PathBuf> {
        if let Some(d) = &self.data_dir {
            return Ok(d.clone());
        }
        let base = std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
            .context("no data directory: pass --data-dir")?;
        Ok(base.join("jmap-mcp"))
    }

    /// Whether a PostgreSQL database is configured.
    pub fn uses_postgres(&self) -> bool {
        self.database_url
            .as_deref()
            .is_some_and(|u| !u.trim().is_empty())
    }

    /// The database: PostgreSQL when configured, otherwise SQLite in the data directory.
    pub fn db_target(&self) -> anyhow::Result<crate::db::Target> {
        Ok(match self.database_url.as_deref().map(str::trim) {
            Some(url) if !url.is_empty() => crate::db::Target::Postgres {
                url: url.to_string(),
                ca_file: self.database_ca_file.clone(),
            },
            _ => crate::db::Target::Sqlite(self.data_dir()?),
        })
    }

    /// The master key, from the configuration or else master.key in the data directory (created
    /// on first start), and where it came from.
    pub fn master(&self) -> anyhow::Result<([u8; 32], String)> {
        if let Some(k) = self.master_key.as_deref().filter(|k| !k.trim().is_empty()) {
            return Ok((
                crate::store::parse_master_key(k)?,
                "JMAP_MCP_MASTER_KEY".into(),
            ));
        }
        let (k, path) = crate::store::master_key(&self.data_dir()?)?;
        Ok((k, path.display().to_string()))
    }

    pub fn net(&self) -> anyhow::Result<netguard::Options> {
        let mut resolve = HashMap::new();
        if let Some(r) = &self.dev_resolve {
            for kv in r.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                let (host, ip) = kv
                    .split_once('=')
                    .with_context(|| format!("invalid --dev-resolve entry {kv:?}"))?;
                // The Go form host:port=ip:port is accepted too.
                let host = host.rsplit_once(':').map_or(host, |(h, p)| {
                    if p.parse::<u16>().is_ok() { h } else { host }
                });
                let ip = ip
                    .parse::<SocketAddr>()
                    .or_else(|_| ip.parse::<IpAddr>().map(|ip| SocketAddr::new(ip, 0)))?;
                resolve.insert(host.to_ascii_lowercase(), ip);
            }
        }
        Ok(netguard::Options {
            allow_private: self.allow_private_networks,
            allow_http: self.dev_allow_http,
            insecure_tls: self.dev_insecure_tls,
            resolve,
        })
    }

    /// The base of the links to files; empty counts as unset.
    pub fn files_url(&self) -> anyhow::Result<Option<Arc<str>>> {
        files_url(self.files_url.as_deref())
    }
}

fn files_url(v: Option<&str>) -> anyhow::Result<Option<Arc<str>>> {
    let Some(v) = v.map(str::trim).filter(|v| !v.is_empty()) else {
        return Ok(None);
    };
    let url: url::Url = v.parse().context("JMAP_MCP_FILES_URL is not a URL")?;
    // People open the links with their mail password.
    ensure!(
        url.scheme() == "https" && url.query().is_none() && url.fragment().is_none(),
        "JMAP_MCP_FILES_URL must be a plain https:// address, such as https://mail.example.com/dav/file"
    );
    Ok(Some(v.trim_end_matches('/').into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agent_settings() {
        let args = |issuer: &str, audience: &str, agents: &str, mail: &str| AgentArgs {
            agent_issuer: Some(issuer.into()),
            agent_audience: Some(audience.into()),
            agents: Some(agents.into()),
            agent_mail_issuers: Some(mail.into()),
        };
        let (id, aud, mail) = (
            "https://id.example.test",
            "https://mcp.example.test/mcp",
            "https://mail.example.test",
        );
        assert!(AgentArgs::default().config().unwrap().is_none());
        assert!(args("", "", " ", "").config().unwrap().is_none());
        let c = args(id, aud, "House hold=a1, Other=x==", &format!("{mail}/,"))
            .config()
            .unwrap()
            .unwrap();
        assert_eq!(c.issuer, id);
        assert_eq!(c.audience, aud);
        assert_eq!(c.mail_issuers, [mail]);
        let agents: Vec<_> = c
            .agents
            .iter()
            .map(|a| (a.name.as_str(), a.subject.as_str()))
            .collect();
        assert_eq!(agents, [("House hold", "a1"), ("Other", "x==")]);
        for bad in [
            args(id, "", "A=a", mail),
            args("", aud, "A=a", mail),
            args(id, aud, "", mail),
            args(id, aud, "A=a", ""),
            args(id, aud, ",", mail),
            args(id, aud, "a1", mail),
            args(id, aud, "=a1", mail),
            args(id, aud, "A=", mail),
            args(id, aud, "A=a,B=a", mail),
            args(id, aud, "A=a,A=b", mail),
            args(id, aud, "A=a", ","),
            args(id, aud, "A=a", "mail.example.test"),
        ] {
            assert!(bad.config().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn files_urls() {
        assert!(files_url(None).unwrap().is_none());
        assert!(files_url(Some(" ")).unwrap().is_none());
        assert_eq!(
            files_url(Some("https://mail.example.test/dav/file/"))
                .unwrap()
                .as_deref(),
            Some("https://mail.example.test/dav/file")
        );
        assert!(files_url(Some("http://mail.example.test/dav/file")).is_err());
        assert!(files_url(Some("https://mail.example.test/dav/file?x=1")).is_err());
        assert!(files_url(Some("mail.example.test")).is_err());
    }
}
