//! jmap-rmcp: an MCP server giving AI assistants access to JMAP mailboxes.

mod agents;
mod archive;
mod backend;
mod config;
mod db;
mod http;
mod jmap;
mod jscal;
mod mailauth;
mod mailview;
mod netguard;
mod owner;
mod pdf;
mod store;
mod tools;

use std::{process::ExitCode, sync::Arc};

use anyhow::{Context, bail};
use clap::Parser;
use tokio_util::sync::CancellationToken;
use tracing_subscriber::EnvFilter;

use crate::{
    agents::Agents,
    backend::{LinkMode, OAuthBackend, StaticBackend},
    config::{Cli, Command, Global, ServeArgs, StaticArgs},
    mailauth::Env,
    store::{Keys, Store},
    tools::{MailServer, Options, UserCtx},
};

fn main() -> ExitCode {
    let cli = Cli::parse();
    // Before the runtime: the PDF reader is one thread, and limits its own
    // address space, which a runtime's worker threads would use up.
    if let Command::PdfText { max_memory } = cli.command {
        return pdf::child(max_memory);
    }
    // Logs go to stderr: in stdio mode, stdout carries the protocol.
    // A bare level applies to this program (dependencies log warnings only); a full directive
    // list such as "info,rmcp=debug" is used as is.
    let level = &cli.global.log_level;
    let directives = if level.contains(['=', ',']) {
        level.clone()
    } else {
        format!("warn,jmap_rmcp={level}")
    };
    let filter =
        EnvFilter::try_new(directives).unwrap_or_else(|_| EnvFilter::new("warn,jmap_rmcp=info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .init();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    match rt.block_on(run(cli)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!("{e:#}");
            eprintln!("error: {e:#}");
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> anyhow::Result<()> {
    let g = cli.global;
    match cli.command {
        Command::Serve(args) => serve(&g, *args).await,
        Command::Stdio(args) => stdio(&g, args).await,
        Command::AdminToken => {
            let (master, _) = g.master()?;
            println!("{}", http::admin_token(&Keys::new(master)));
            Ok(())
        }
        Command::Healthcheck { listen } => healthcheck(&listen).await,
        Command::PdfText { .. } => bail!("pdf-text runs before the runtime starts"),
    }
}

fn shutdown_token() -> CancellationToken {
    let ct = CancellationToken::new();
    let c = ct.clone();
    tokio::spawn(async move {
        #[cfg(unix)]
        {
            let mut term =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                    .expect("SIGTERM handler");
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {},
                _ = term.recv() => {},
            }
        }
        #[cfg(not(unix))]
        let _ = tokio::signal::ctrl_c().await;
        tracing::info!("shutting down");
        c.cancel();
    });
    ct
}

/// This build cannot send, so asking for it is a mistake worth stopping at.
fn send_enabled(g: &Global) -> anyhow::Result<bool> {
    if g.enable_send && tools::policy::LOCKED {
        bail!("this server cannot send mail: leave out --enable-send (JMAP_MCP_ENABLE_SEND)");
    }
    Ok(g.enable_send)
}

async fn serve(g: &Global, args: ServeArgs) -> anyhow::Result<()> {
    let send_enabled = send_enabled(g)?;
    let owner = args.owner.config()?.map(Arc::new);
    let env = Env::new(g.net()?);
    let agents = args.agents.config()?;
    #[allow(clippy::type_complexity)]
    let (auth, backend, keys, mode, db): (
        http::Auth,
        Arc<dyn tools::Backend>,
        Keys,
        &'static str,
        Option<Arc<Store>>,
    ) = if args.static_creds.enabled() {
        if owner.is_some() {
            bail!(
                "leave out either the owner (JMAP_MCP_OWNER...) or the static credentials (JMAP_MCP_JMAP_...)"
            );
        }
        if agents.is_some() {
            bail!(
                "agents sign in to the OAuth bridge: leave out either their settings (JMAP_MCP_AGENT...) or the static credentials"
            );
        }
        let tokens = args.static_creds.api_tokens();
        if tokens.is_empty() {
            bail!(
                "static credentials mode needs --api-token (JMAP_MCP_API_TOKEN): the bearer token MCP clients send"
            );
        }
        if let Some(short) = tokens.iter().find(|t| t.len() < 16) {
            bail!(
                "API token {:?}… is too short: use at least 16 random characters",
                &short[..short.len().min(3)]
            );
        }
        // A persistent key keeps attachment links and pending confirmations valid across restarts;
        // without a writable data directory, an ephemeral one does.
        let (keys, db) = match g.master() {
            Ok((m, _)) => (Keys::new(m), open_store(g, m).await?),
            Err(e) if !g.uses_postgres() => {
                tracing::warn!("no persistent key ({e:#}): using an ephemeral one");
                (Keys::new(rand::random()), None)
            }
            Err(e) => return Err(e.context("a database needs a master key")),
        };
        let b =
            StaticBackend::connect(&args.static_creds, &env, keys.clone(), LinkMode::Http).await?;
        (
            http::Auth::Static { tokens },
            Arc::new(b),
            keys,
            "static",
            db,
        )
    } else {
        if owner.is_none() && tools::policy::LOCKED {
            bail!(
                "this server serves one person: set JMAP_MCP_OWNER, JMAP_MCP_OWNER_SERVER and JMAP_MCP_OWNER_APP_PASSWORD_FILE"
            );
        }
        if owner.is_some() && agents.is_some() {
            bail!("agents cannot be used on a server with an owner (JMAP_MCP_AGENT...)");
        }
        let (master, source) = g.master()?;
        tracing::info!(key = %source, "master key loaded");
        let target = g.db_target()?;
        let st = Arc::new(
            Store::open(&target, master)
                .await
                .with_context(|| format!("opening the database ({})", target.describe()))?,
        );
        tracing::info!(database = %target.describe(), "database ready");
        let agents = match agents {
            Some(c) => {
                // The issuer is the operator's, not a user's, so it may be on a private network:
                // outside the guard that keeps mail servers off private addresses.
                let net = netguard::Options {
                    allow_private: true,
                    ..g.net()?
                };
                Some(Arc::new(Agents::new(c, Env::new(net))?))
            }
            None => None,
        };
        if let Some(a) = agents.clone() {
            let names: Vec<_> = a.list().iter().map(|a| a.name.as_str()).collect();
            tracing::info!(issuer = %a.issuer(), agents = %names.join(", "), "agents may sign in");
            // Now, so that a wrong issuer shows in the log before an agent calls.
            tokio::spawn(async move { a.prepare().await });
        }
        let mut b = OAuthBackend::new(st.clone(), env.clone(), agents);
        if let Some(o) = &owner {
            b = b.with_owner(o.clone());
            tracing::info!(owner = %o.email, "only the owner may sign in");
            // Now, so that a wrong app password shows before the first call. A mail server that is
            // down is no reason to stop: the same check runs on every call.
            match b.owner_account(o).await {
                Ok(_) => tracing::info!(
                    "the app password works and has no more permissions than it should"
                ),
                Err(e) if e.is::<owner::TooPowerful>() => return Err(e),
                Err(e) => tracing::warn!("the owner's mailbox cannot be opened yet: {e:#}"),
            }
        }
        let b = Arc::new(b);
        (
            http::Auth::OAuth {
                store: st.clone(),
                backend: b.clone(),
            },
            b,
            Keys::new(master),
            "oauth",
            Some(st),
        )
    };
    let server = MailServer::new(Options {
        backend: backend.clone(),
        send_enabled,
        archive: archive(g)?,
        files_url: g.files_url()?,
        mode,
        state_key: keys.key("mrtr-request-state"),
        default_user: None,
        checkpoints: Arc::new(tools::Checkpoints::new(db)),
    });
    let app = http::App::new(
        args.public_url.clone(),
        auth,
        backend,
        keys,
        env,
        send_enabled,
        owner,
    );
    http::serve(app, server, &args.listen, args.stateless, shutdown_token()).await
}

/// The attachment archive the settings name, if any.
fn archive(g: &Global) -> anyhow::Result<Option<Arc<archive::Archive>>> {
    let archive = archive::Archive::from_global(g)?;
    if let Some(a) = &archive {
        tracing::info!(bucket = %a.uri(""), "archive_attachment is offered");
    }
    Ok(archive.map(Arc::new))
}

async fn stdio(g: &Global, args: StaticArgs) -> anyhow::Result<()> {
    use rmcp::ServiceExt;
    if !args.enabled() {
        bail!(
            "stdio mode needs static credentials: --jmap-server with --jmap-username/--jmap-password or --jmap-token"
        );
    }
    let env = Env::new(g.net()?);
    let keys = Keys::new(rand::random());
    let dir = std::env::temp_dir().join(format!("jmap-rmcp-{}", std::process::id()));
    let b =
        Arc::new(StaticBackend::connect(&args, &env, keys.clone(), LinkMode::TempFile(dir)).await?);
    // Checkpoints of whats_new outlive the process when the data directory is usable.
    let db = match g.master() {
        Ok((m, _)) => open_store(g, m).await?,
        Err(e) if g.uses_postgres() => return Err(e.context("a database needs a master key")),
        Err(e) => {
            tracing::warn!("no data directory ({e:#}): whats_new checkpoints are kept in memory");
            None
        }
    };
    let server = MailServer::new(Options {
        backend: b,
        send_enabled: send_enabled(g)?,
        archive: archive(g)?,
        files_url: g.files_url()?,
        mode: "stdio",
        state_key: keys.key("mrtr-request-state"),
        default_user: Some(UserCtx {
            user_id: store::LOCAL_USER.into(),
            base_url: None,
            agent: None,
        }),
        checkpoints: Arc::new(tools::Checkpoints::new(db)),
    });
    let running = server.serve(rmcp::transport::stdio()).await?;
    running.waiting().await?;
    Ok(())
}

/// Opens the database for whats_new checkpoints in static and stdio modes. A configured
/// PostgreSQL database must open; without one, a failing SQLite file only means the checkpoints
/// stay in memory.
async fn open_store(g: &Global, master: [u8; 32]) -> anyhow::Result<Option<Arc<Store>>> {
    let target = g.db_target()?;
    match Store::open(&target, master).await {
        Ok(s) => {
            tracing::info!(database = %target.describe(), "database ready");
            Ok(Some(Arc::new(s)))
        }
        Err(e) if g.uses_postgres() => {
            Err(e.context(format!("opening the database ({})", target.describe())))
        }
        Err(e) => {
            tracing::warn!(
                "cannot open the database ({e:#}): whats_new checkpoints are kept in memory"
            );
            Ok(None)
        }
    }
}

async fn healthcheck(listen: &str) -> anyhow::Result<()> {
    let port = listen
        .rsplit(':')
        .next()
        .context("invalid listen address")?;
    let resp = reqwest::Client::builder()
        .no_proxy()
        .timeout(std::time::Duration::from_secs(3))
        .build()?
        .get(format!("http://127.0.0.1:{port}/healthz"))
        .send()
        .await?;
    if !resp.status().is_success() {
        bail!("healthz: HTTP {}", resp.status().as_u16());
    }
    Ok(())
}
