//! HTTP mode: MCP over Streamable HTTP, protected either by the built-in OAuth authorization
//! server (the bridge) or by static bearer tokens.

mod agents;
mod oauth;
mod pages;

pub use pages::admin_token;

use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use axum::{
    Router,
    body::Body,
    extract::{ConnectInfo, Path, Request, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::get,
};
use rmcp::transport::streamable_http_server::{
    StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
};
use subtle::ConstantTimeEq;
use tokio_util::sync::CancellationToken;

use crate::{
    agents::Agents,
    backend::{OAuthBackend, verify_attachment},
    mailauth::Env,
    netguard,
    owner::Owner,
    store::{self, Keys, Store},
    tools::{Backend, MailServer, UserCtx},
};

pub const MCP_SCOPE: &str = "mail";

/// How /mcp is protected.
pub enum Auth {
    /// The OAuth bridge.
    OAuth {
        store: Arc<Store>,
        backend: Arc<OAuthBackend>,
    },
    /// Static bearer tokens (static credentials mode).
    Static { tokens: Vec<String> },
}

pub struct App {
    pub public_url: Option<String>,
    pub auth: Auth,
    pub backend: Arc<dyn Backend>,
    pub keys: Keys,
    pub env: Env,
    pub enable_send: bool,
    /// The one person who may sign in, when there is one.
    pub owner: Option<Arc<Owner>>,
    limiter: RateLimiter,
    sessions: Arc<LocalSessionManager>,
    agent_sessions: agents::Sessions,
    cimd: Mutex<HashMap<String, (store::Client, Instant)>>,
}

impl App {
    pub fn new(
        public_url: Option<String>,
        auth: Auth,
        backend: Arc<dyn Backend>,
        keys: Keys,
        env: Env,
        enable_send: bool,
        owner: Option<Arc<Owner>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            public_url: public_url.map(|u| u.trim_end_matches('/').to_string()),
            auth,
            backend,
            keys,
            env,
            enable_send,
            owner,
            limiter: RateLimiter::new(60, Duration::from_secs(60)),
            sessions: Arc::default(),
            agent_sessions: agents::Sessions::default(),
            cimd: Mutex::new(HashMap::new()),
        })
    }

    /// The public base URL: --public-url, or the X-Forwarded-* headers set by the reverse proxy.
    pub fn base(&self, headers: &HeaderMap) -> String {
        if let Some(u) = &self.public_url {
            return u.clone();
        }
        base_from_headers(headers)
    }

    pub fn resource(&self, headers: &HeaderMap) -> String {
        format!("{}/mcp", self.base(headers))
    }

    fn oauth(&self) -> Option<(&Arc<Store>, &Arc<OAuthBackend>)> {
        match &self.auth {
            Auth::OAuth { store, backend } => Some((store, backend)),
            Auth::Static { .. } => None,
        }
    }

    /// The agents that sign in as themselves, when the operator listed any.
    fn agents(&self) -> Option<(&Arc<Store>, &Arc<Agents>)> {
        let (store, backend) = self.oauth()?;
        Some((store, backend.agents.as_ref()?))
    }
}

fn first_value(v: Option<&HeaderValue>) -> String {
    v.and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .split(',')
        .next()
        .unwrap_or_default()
        .trim()
        .to_string()
}

fn valid_host(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 255
        && h.chars()
            .all(|c| c.is_ascii_alphanumeric() || ".-:[]".contains(c))
}

pub fn base_from_headers(h: &HeaderMap) -> String {
    let mut proto = "http".to_string();
    let p = first_value(h.get("x-forwarded-proto"));
    if p == "https" || p == "http" {
        proto = p;
    }
    let mut host = first_value(h.get(header::HOST));
    let fh = first_value(h.get("x-forwarded-host"));
    if valid_host(&fh) {
        host = fh;
    }
    if !valid_host(&host) {
        host = "localhost".into();
    }
    let mut prefix = first_value(h.get("x-forwarded-prefix"));
    if !prefix.starts_with('/') || prefix.contains(['"', '\'', '<', '>', ' ', '?', '#', '\\']) {
        prefix.clear();
    }
    format!("{proto}://{host}{}", prefix.trim_end_matches('/'))
}

/// Keys rate limits on the peer address, or on the address a reverse proxy on a private network
/// reports: a client reaching the server directly cannot pick its own key.
pub fn client_ip(peer: SocketAddr, headers: &HeaderMap) -> String {
    let ip = peer.ip();
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        v4 => v4,
    };
    if netguard::public_addr(ip) {
        return ip.to_string();
    }
    if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok())
        && let Some(last) = xff.split(',').next_back()
        && let Ok(fwd) = last.trim().parse::<IpAddr>()
    {
        return fwd.to_string();
    }
    ip.to_string()
}

struct RateLimiter {
    limit: u32,
    window: Duration,
    hits: Mutex<HashMap<String, (Instant, u32)>>,
}

impl RateLimiter {
    fn new(limit: u32, window: Duration) -> Self {
        Self {
            limit,
            window,
            hits: Mutex::new(HashMap::new()),
        }
    }

    fn allow(&self, key: &str) -> bool {
        let mut hits = self.hits.lock().unwrap();
        let now = Instant::now();
        if hits.len() > 10_000 {
            hits.retain(|_, (start, _)| now.duration_since(*start) < self.window);
        }
        let e = hits.entry(key.to_string()).or_insert((now, 0));
        if now.duration_since(e.0) >= self.window {
            *e = (now, 0);
        }
        e.1 += 1;
        e.1 <= self.limit
    }
}

async fn rate_limit(
    State(app): State<Arc<App>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    req: Request,
    next: Next,
) -> Response {
    if !app.limiter.allow(&client_ip(peer, req.headers())) {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            [(header::RETRY_AFTER, "60")],
            "too many requests\n",
        )
            .into_response();
    }
    next.run(req).await
}

const CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; img-src 'self'; form-action 'self' https: http://localhost:* http://127.0.0.1:*; frame-ancestors 'none'; base-uri 'none'";

async fn security_headers(req: Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CSP),
    );
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

/// Rejects cross-origin form posts (like Go's http.CrossOriginProtection).
async fn cross_origin_protection(
    State(app): State<Arc<App>>,
    req: Request,
    next: Next,
) -> Response {
    if req.method() != Method::GET
        && req.method() != Method::HEAD
        && req.method() != Method::OPTIONS
    {
        let h = req.headers();
        let fetch_site = h.get("sec-fetch-site").and_then(|v| v.to_str().ok());
        let blocked = match fetch_site {
            Some(s) => s != "same-origin" && s != "none",
            None => match h.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
                Some(origin) => {
                    let host = url::Url::parse(origin).ok().and_then(|u| {
                        u.host_str().map(|hs| match u.port() {
                            Some(p) => format!("{hs}:{p}"),
                            None => hs.to_string(),
                        })
                    });
                    let base_host = url::Url::parse(&app.base(h)).ok().and_then(|u| {
                        u.host_str().map(|hs| match u.port() {
                            Some(p) => format!("{hs}:{p}"),
                            None => hs.to_string(),
                        })
                    });
                    let req_host = h
                        .get(header::HOST)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned);
                    host.is_none() || (host != base_host && host != req_host)
                }
                None => false,
            },
        };
        if blocked {
            return (StatusCode::FORBIDDEN, "cross-origin request refused\n").into_response();
        }
    }
    next.run(req).await
}

/// Logs method, path and status only: query strings carry codes and are never logged.
async fn log_requests(req: Request, next: Next) -> Response {
    let start = Instant::now();
    let method = req.method().clone();
    let mut path = req.uri().path().to_string();
    if path.starts_with("/attachments/") {
        path = "/attachments/…".into();
    }
    let resp = next.run(req).await;
    tracing::debug!(%method, %path, status = resp.status().as_u16(), ms = start.elapsed().as_millis() as u64, "http");
    resp
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    let v = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = v.split_once(' ')?;
    scheme
        .eq_ignore_ascii_case("bearer")
        .then(|| token.trim())
        .filter(|t| !t.is_empty())
}

fn unauthorized(app: &App, headers: &HeaderMap, error: Option<&str>) -> Response {
    let base = app.base(headers);
    let mut v = match &app.auth {
        Auth::OAuth { .. } => {
            format!(
                r#"Bearer resource_metadata="{base}/.well-known/oauth-protected-resource/mcp", scope="{MCP_SCOPE}""#
            )
        }
        Auth::Static { .. } => r#"Bearer realm="jmap-rmcp""#.to_string(),
    };
    if let Some(e) = error {
        v.push_str(&format!(r#", error="{e}""#));
    }
    let mut resp = (StatusCode::UNAUTHORIZED, "unauthorized\n").into_response();
    if let Ok(h) = HeaderValue::from_str(&v) {
        resp.headers_mut().insert(header::WWW_AUTHENTICATE, h);
    }
    resp
}

/// Normalizes a resource URI for comparison (RFC 8707: scheme and host are case-insensitive).
pub fn same_resource(a: &str, b: &str) -> bool {
    match (url::Url::parse(a), url::Url::parse(b)) {
        (Ok(x), Ok(y)) => {
            x.scheme() == y.scheme()
                && x.host_str() == y.host_str()
                && x.port_or_known_default() == y.port_or_known_default()
                && x.path().trim_end_matches('/') == y.path().trim_end_matches('/')
                && x.query() == y.query()
        }
        _ => false,
    }
}

/// Authenticates /mcp requests and attaches the caller to the request.
async fn mcp_auth(State(app): State<Arc<App>>, mut req: Request, next: Next) -> Response {
    let headers = req.headers().clone();
    let Some(token) = bearer(&headers) else {
        return unauthorized(&app, &headers, None);
    };
    let base = app.base(&headers);
    let agents = app.agents().filter(|_| agents::may_be_agent(token));
    let mut agent = None;
    let user_id = match (&app.auth, agents) {
        (Auth::Static { tokens }, _) => {
            let ok = tokens
                .iter()
                .any(|t| bool::from(t.as_bytes().ct_eq(token.as_bytes())));
            if !ok {
                return unauthorized(&app, &headers, Some("invalid_token"));
            }
            store::LOCAL_USER.to_string()
        }
        (Auth::OAuth { backend, .. }, Some((_, agents))) => {
            match agents::authenticate(agents, backend, &headers, token).await {
                Ok((user_id, a)) => {
                    agent = Some(a);
                    user_id
                }
                Err(refusal) => return refusal.response(&app, &headers),
            }
        }
        (Auth::OAuth { store, .. }, None) => {
            let g = match store.token(token, store::ACCESS_TOKEN).await {
                Ok(g) => g,
                Err(_) => return unauthorized(&app, &headers, Some("invalid_token")),
            };
            if !same_resource(&g.resource, &format!("{base}/mcp")) {
                return unauthorized(&app, &headers, Some("invalid_token"));
            }
            if !g.scope.split_whitespace().any(|s| s == MCP_SCOPE) {
                let mut resp = (StatusCode::FORBIDDEN, "insufficient scope\n").into_response();
                resp.headers_mut().insert(
                    header::WWW_AUTHENTICATE,
                    HeaderValue::from_str(&format!(
                        r#"Bearer error="insufficient_scope", scope="{MCP_SCOPE}""#
                    ))
                    .unwrap(),
                );
                return resp;
            }
            g.user_id
        }
    };
    let user = UserCtx {
        user_id,
        base_url: Some(base),
        agent,
    };
    let session = agents::session_id(&headers);
    if session.is_some_and(|id| !app.agent_sessions.permits(id, &user)) {
        return agents::unknown_session();
    }
    req.extensions_mut().insert(user.clone());
    let resp = next.run(req).await;
    if user.agent.is_none() {
        return resp;
    }
    if session.is_none()
        && let Some(id) = agents::session_id(resp.headers())
    {
        app.agent_sessions.opened(id, &user, &app.sessions).await;
    }
    agents::until_withdrawn(&app, user, resp)
}

/// Serves a signed, short-lived attachment download.
async fn attachment(State(app): State<Arc<App>>, Path(token): Path<String>) -> Response {
    let not_found = || (StatusCode::NOT_FOUND, "invalid or expired link\n").into_response();
    let Some(c) = verify_attachment(&app.keys, &token) else {
        return not_found();
    };
    // A link made for an agent stops with its permission.
    if let Some(agent) = &c.agent {
        let Some((_, backend)) = app.oauth() else {
            return not_found();
        };
        match backend.agent_account(agent, &c.email).await {
            Ok(Some(a)) if a.user_id == c.user => {}
            Ok(_) => return not_found(),
            Err(_) => return (StatusCode::SERVICE_UNAVAILABLE, "unavailable\n").into_response(),
        }
    }
    let user = UserCtx {
        user_id: c.user.clone(),
        base_url: None,
        agent: None,
    };
    let accts = match app.backend.accounts(&user).await {
        Ok(a) => a,
        Err(_) => return (StatusCode::SERVICE_UNAVAILABLE, "unavailable\n").into_response(),
    };
    let Some(acct) = accts.into_iter().find(|a| a.email == c.email) else {
        return not_found();
    };
    let resp = match acct
        .client
        .download(&c.account, &c.blob, &c.name, &c.content_type)
        .await
    {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!("attachment download failed: {e:#}");
            return (StatusCode::BAD_GATEWAY, "download failed\n").into_response();
        }
    };
    let name = if c.name.is_empty() {
        "attachment".to_string()
    } else {
        c.name
    };
    let ascii: String = name
        .chars()
        .map(|ch| {
            if ch.is_ascii_graphic() && ch != '"' && ch != '\\' || ch == ' ' {
                ch
            } else {
                '_'
            }
        })
        .collect();
    let disposition = format!(
        "attachment; filename=\"{ascii}\"; filename*=UTF-8''{}",
        url::form_urlencoded::byte_serialize(name.as_bytes())
            .collect::<String>()
            .replace('+', "%20")
    );
    let mut out = Response::new(Body::from_stream(resp.bytes_stream()));
    let h = out.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    if let Ok(v) = HeaderValue::from_str(&disposition) {
        h.insert(header::CONTENT_DISPOSITION, v);
    }
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("sandbox; default-src 'none'"),
    );
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    out
}

/// Builds every route.
pub fn router(app: Arc<App>, server: MailServer, stateless: bool, ct: CancellationToken) -> Router {
    // Host validation guards local servers against DNS rebinding; bearer tokens already do here,
    // and the guard would reject a reverse proxy on 127.0.0.1 forwarding a public Host.
    let config = StreamableHttpServerConfig::default()
        .disable_allowed_hosts()
        .with_legacy_session_mode(!stateless)
        .with_cancellation_token(ct);
    let mcp = StreamableHttpService::new(
        move || Ok(server.for_session()),
        app.sessions.clone(),
        config,
    );

    let mut r = Router::new()
        .route("/healthz", get(|| async { "ok\n" }))
        .route(
            "/",
            get(pages::home).layer(middleware::from_fn(security_headers)),
        )
        .route("/attachments/{token}", get(attachment))
        .merge(
            Router::new()
                .route_service("/mcp", mcp)
                .layer(middleware::from_fn_with_state(app.clone(), mcp_auth)),
        );

    if app.oauth().is_some() {
        let mut forms = Router::new();
        if app.agents().is_some() {
            forms = forms.route(
                "/connect",
                get(agents::connect).post(agents::connect_submit),
            );
        }
        let forms = forms
            .route(
                "/authorize",
                get(oauth::authorize).post(oauth::authorize_submit),
            )
            .route("/callback", get(oauth::callback))
            .route("/admin", get(pages::admin).post(pages::admin))
            .layer(middleware::from_fn_with_state(
                app.clone(),
                cross_origin_protection,
            ))
            .layer(middleware::from_fn(security_headers));
        let mut limited = Router::new();
        // Claude names itself with a metadata document, so with an owner nobody needs to register,
        // and strangers cannot fill the database.
        if app.owner.is_none() {
            limited = limited.route("/register", axum::routing::post(oauth::register));
        }
        let limited = limited
            .route("/token", axum::routing::post(oauth::token))
            .route("/revoke", axum::routing::post(oauth::revoke))
            .merge(forms)
            .layer(middleware::from_fn_with_state(app.clone(), rate_limit));
        r = r
            .route(
                "/.well-known/oauth-protected-resource",
                get(oauth::resource_metadata),
            )
            .route(
                "/.well-known/oauth-protected-resource/mcp",
                get(oauth::resource_metadata),
            )
            .route(
                "/.well-known/oauth-authorization-server",
                get(oauth::auth_server_metadata),
            )
            .route(
                "/.well-known/oauth-authorization-server/mcp",
                get(oauth::auth_server_metadata),
            )
            .merge(limited);
    }
    r.layer(middleware::from_fn(log_requests)).with_state(app)
}

/// Serves until ct is cancelled.
pub async fn serve(
    app: Arc<App>,
    server: MailServer,
    listen: &str,
    stateless: bool,
    ct: CancellationToken,
) -> anyhow::Result<()> {
    if let Some((store, _)) = app.oauth() {
        let store = store.clone();
        let ct = ct.clone();
        tokio::spawn(async move {
            let mut t = tokio::time::interval(Duration::from_secs(600));
            loop {
                tokio::select! {
                    _ = ct.cancelled() => return,
                    _ = t.tick() => if let Err(e) = store.purge().await { tracing::warn!("purging expired records: {e:#}") },
                }
            }
        });
    }
    let listener = tokio::net::TcpListener::bind(listen).await?;
    tracing::info!(addr = %listener.local_addr()?, public_url = ?app.public_url, send_enabled = app.enable_send,
        mode = if app.oauth().is_some() { "oauth" } else { "static" }, "listening");
    let router = router(app, server, stateless, ct.clone());
    axum::serve(
        listener,
        router.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move { ct.cancelled().await })
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.insert(
                axum::http::HeaderName::from_bytes(k.as_bytes()).unwrap(),
                HeaderValue::from_str(v).unwrap(),
            );
        }
        h
    }

    #[test]
    fn base_urls() {
        assert_eq!(
            base_from_headers(&headers(&[("host", "localhost:8080")])),
            "http://localhost:8080"
        );
        assert_eq!(
            base_from_headers(&headers(&[
                ("host", "127.0.0.1:8080"),
                ("x-forwarded-proto", "https"),
                ("x-forwarded-host", "mcp.example.com"),
                ("x-forwarded-prefix", "/mail/")
            ])),
            "https://mcp.example.com/mail"
        );
        assert_eq!(
            base_from_headers(&headers(&[("host", "evil\"<>")])),
            "http://localhost"
        );
        assert_eq!(
            base_from_headers(&headers(&[
                ("host", "a.example"),
                ("x-forwarded-prefix", "/x\"><script>")
            ])),
            "http://a.example"
        );
    }

    #[test]
    fn client_ips() {
        let h = headers(&[("x-forwarded-for", "1.2.3.4, 9.9.9.9")]);
        assert_eq!(client_ip("8.8.8.8:1".parse().unwrap(), &h), "8.8.8.8");
        assert_eq!(client_ip("10.0.0.2:1".parse().unwrap(), &h), "9.9.9.9");
        assert_eq!(
            client_ip("127.0.0.1:1".parse().unwrap(), &HeaderMap::new()),
            "127.0.0.1"
        );
    }

    #[test]
    fn resources() {
        assert!(same_resource(
            "https://MCP.example.com/mcp",
            "https://mcp.example.com:443/mcp/"
        ));
        assert!(!same_resource(
            "https://mcp.example.com/mcp",
            "https://other.example.com/mcp"
        ));
    }

    const INIT: &str = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}"#;

    /// A bridge with two connected mailboxes, anna's and ben's, and no mail server behind them.
    struct Bridge {
        url: String,
        store: Arc<Store>,
        http: reqwest::Client,
        accounts: HashMap<&'static str, store::Account>,
        _dir: tempfile::TempDir,
    }

    const MAIL: &str = "https://mail.example.com";

    impl Bridge {
        async fn start() -> Self {
            use crate::{
                agents::tests as idp,
                mailauth::{MailToken, Meta, Registration},
                tools::{Checkpoints, Options},
            };
            let dir = tempfile::tempdir().unwrap();
            let target = crate::db::Target::Sqlite(dir.path().into());
            let store = Arc::new(Store::open(&target, [3; 32]).await.unwrap());
            let host = store::Host {
                meta: Meta {
                    issuer: MAIL.into(),
                    ..Default::default()
                },
                registration: Registration::default(),
            };
            store
                .save_host(MAIL, crate::backend::HOST_KIND, &host)
                .await
                .unwrap();
            let mut accounts = HashMap::new();
            for name in ["anna", "ben"] {
                let mut a = store::Account {
                    id: String::new(),
                    user_id: store.upsert_user(MAIL, name).await.unwrap(),
                    email: format!("{name}@example.com"),
                    issuer: MAIL.into(),
                    session_url: format!("{MAIL}/jmap/session"),
                    token: MailToken {
                        access_token: name.into(),
                        ..Default::default()
                    },
                    is_default: false,
                };
                a.id = store.save_account(&a).await.unwrap();
                accounts.insert(name, a);
            }
            // The mail server's name leads to a closed port.
            let closed = (
                "mail.example.com".to_string(),
                "127.0.0.1:1".parse().unwrap(),
            );
            let env = Env::new(netguard::Options {
                resolve: HashMap::from([closed]),
                ..Default::default()
            });
            let agents = Some(Arc::new(idp::agents()));
            let backend = Arc::new(OAuthBackend::new(store.clone(), env.clone(), agents));
            let server = MailServer::new(Options {
                backend: backend.clone(),
                send_enabled: false,
                archive: None,
                files_url: None,
                mode: "oauth",
                state_key: [4; 32],
                default_user: None,
                checkpoints: Arc::new(Checkpoints::new(None)),
            });
            let auth = Auth::OAuth {
                store: store.clone(),
                backend: backend.clone(),
            };
            let public = idp::AUDIENCE.trim_end_matches("/mcp").to_string();
            let app = App::new(
                Some(public),
                auth,
                backend,
                store.keys.clone(),
                env,
                false,
                None,
            );
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}/mcp", l.local_addr().unwrap());
            let r = router(app, server, false, CancellationToken::new());
            tokio::spawn(async move {
                axum::serve(l, r.into_make_service_with_connect_info::<SocketAddr>()).await
            });
            Self {
                url,
                store,
                http: reqwest::Client::builder().no_proxy().build().unwrap(),
                accounts,
                _dir: dir,
            }
        }

        async fn allow(&self, name: &str) {
            let a = &self.accounts[name];
            self.store
                .allow_agent(
                    crate::agents::tests::ISSUER,
                    "agent-1",
                    MAIL,
                    &a.email,
                    &a.id,
                )
                .await
                .unwrap();
        }

        async fn withdraw(&self, name: &str) {
            self.store
                .withdraw_all_agents(&self.accounts[name].id)
                .await
                .unwrap();
        }

        fn request(
            &self,
            method: Method,
            token: &str,
            mailbox: Option<&str>,
            session: Option<&str>,
        ) -> reqwest::RequestBuilder {
            let mut r = self
                .http
                .request(method.clone(), &self.url)
                .bearer_auth(token)
                .header("accept", "application/json, text/event-stream")
                .header("content-type", "application/json");
            if method == Method::POST {
                r = r.body(INIT);
            }
            if let Some(m) = mailbox {
                r = r.header("Jmap-Mcp-Mailbox", m);
            }
            if let Some(s) = session {
                r = r.header("Mcp-Session-Id", s);
            }
            r
        }

        async fn status(&self, r: reqwest::RequestBuilder) -> u16 {
            r.send().await.unwrap().status().as_u16()
        }

        /// Opens an MCP session and returns its id.
        async fn open(&self, token: &str, mailbox: Option<&str>) -> String {
            let r = self.request(Method::POST, token, mailbox, None);
            let r = r.send().await.unwrap();
            assert_eq!(r.status(), 200);
            let id = r.headers()["mcp-session-id"].to_str().unwrap().to_string();
            r.bytes().await.unwrap();
            id
        }

        /// An assistant's access token.
        async fn assistant(&self, name: &str) -> String {
            let g = store::Grant {
                user_id: self.accounts[name].user_id.clone(),
                resource: crate::agents::tests::AUDIENCE.into(),
                scope: MCP_SCOPE.into(),
                ..Default::default()
            };
            let t = store::random_token("jmcp_at_");
            self.store
                .save_token(&t, store::ACCESS_TOKEN, &g, Duration::from_secs(60))
                .await
                .unwrap();
            t
        }
    }

    #[tokio::test]
    async fn an_agent_is_refused_the_same_way_for_every_reason() {
        use crate::agents::tests as idp;
        let b = Bridge::start().await;
        let token = idp::token(&idp::claims());
        b.allow("anna").await;
        b.open(&token, Some("Anna@example.com")).await;

        // ben allowed it, but the mail server ended that sign-in.
        let mut ended = b.accounts["ben"].token.clone();
        ended.expiry = Some(1);
        let answer = async |mailbox: Option<&str>| {
            let r = b.request(Method::POST, &token, mailbox, None);
            let r = r.send().await.unwrap();
            let mut h = r.headers().clone();
            h.remove("date");
            (r.status().as_u16(), h, r.text().await.unwrap())
        };
        let none = answer(None).await;
        assert_eq!(none.0, 403);
        assert_eq!(answer(Some("nobody@example.com")).await, none);
        assert_eq!(answer(Some("ben@example.com")).await, none);
        b.allow("ben").await;
        b.store
            .update_token(&b.accounts["ben"].id, &ended)
            .await
            .unwrap();
        assert_eq!(answer(Some("ben@example.com")).await, none);
        let left = b
            .store
            .allowed_agents(idp::ISSUER, &b.accounts["ben"].id)
            .await;
        assert!(left.unwrap().is_empty(), "the permission ended with it");
        b.withdraw("anna").await;
        assert_eq!(answer(Some("anna@example.com")).await, none);

        // A token that does not count gets the answer any other bad token gets.
        b.allow("anna").await;
        let mut bad = idp::claims();
        bad["sub"] = "agent-2".into();
        for t in [idp::token(&bad), "nonsense".into(), "a.b.c".into()] {
            let r = b.request(Method::POST, &t, Some("anna@example.com"), None);
            assert_eq!(b.status(r).await, 401, "{t}");
        }
    }

    #[tokio::test]
    async fn an_attachment_link_ends_with_the_agents_permission() {
        use crate::{backend::attachment_url, mailview::Attachment, tools};
        let b = Bridge::start().await;
        let anna = &b.accounts["anna"];
        let link = |agent: Option<&str>| {
            let user = UserCtx {
                user_id: anna.user_id.clone(),
                base_url: Some(b.url.trim_end_matches("/mcp").into()),
                agent: agent.map(|subject| tools::AgentCtx {
                    name: "Household".into(),
                    subject: subject.into(),
                    mailbox: anna.email.clone(),
                    account_id: anna.id.clone(),
                }),
            };
            let creds = crate::mailauth::StaticCredentials::basic("u", "p");
            let acct = tools::Account {
                email: anna.email.clone(),
                client: Arc::new(crate::jmap::Client::new(
                    reqwest::Client::new(),
                    netguard::Options::default(),
                    "https://x/".into(),
                    Arc::new(creds),
                )),
                is_default: true,
            };
            let att = Attachment {
                id: "B1".into(),
                name: "f.pdf".into(),
                content_type: "application/pdf".into(),
                size: 3,
            };
            b.http
                .get(attachment_url(&b.store.keys, &user, &acct, "acc1", &att).unwrap())
        };
        // 502: the link is good, and only the mail server is missing here.
        assert_eq!(b.status(link(None)).await, 502);
        assert_eq!(b.status(link(Some("agent-1"))).await, 404);
        b.allow("anna").await;
        assert_eq!(b.status(link(Some("agent-1"))).await, 502);
        assert_eq!(b.status(link(Some("agent-2"))).await, 404);
        b.withdraw("anna").await;
        assert_eq!(b.status(link(Some("agent-1"))).await, 404);
        assert_eq!(b.status(link(None)).await, 502);
    }

    #[tokio::test]
    async fn a_session_belongs_to_one_agent_and_mailbox() {
        use crate::agents::tests as idp;
        let b = Bridge::start().await;
        let token = idp::token(&idp::claims());
        b.allow("anna").await;
        b.allow("ben").await;
        let (anna, ben) = (Some("anna@example.com"), Some("ben@example.com"));
        let session = b.open(&token, anna).await;
        let s = Some(session.as_str());
        let assistant = b.assistant("anna").await;
        for m in [Method::GET, Method::POST, Method::DELETE] {
            let r = b.request(m.clone(), &token, ben, s);
            assert_eq!(b.status(r).await, 404, "{m} for the other mailbox");
            let r = b.request(m.clone(), &assistant, None, s);
            assert_eq!(b.status(r).await, 404, "{m} by an assistant");
        }
        // Nor does an agent get into an assistant's session, even for the same mailbox.
        let theirs = b.open(&assistant, None).await;
        let r = b.request(Method::GET, &token, anna, Some(&theirs));
        assert_eq!(b.status(r).await, 404);
        // The header means nothing with an assistant's token.
        let r = b.request(
            Method::GET,
            &assistant,
            Some("nobody@example.com"),
            Some(&theirs),
        );
        assert_eq!(b.status(r).await, 200);

        // Its own session works, and an open stream ends when the permission does.
        let r = b
            .request(Method::GET, &token, anna, s)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
        b.withdraw("anna").await;
        let end = tokio::time::timeout(Duration::from_secs(15), r.bytes()).await;
        assert!(end.is_ok(), "the stream stayed open");
        let r = b.request(Method::GET, &token, anna, s);
        assert_eq!(b.status(r).await, 403);
    }

    #[test]
    fn rate_limits() {
        let l = RateLimiter::new(2, Duration::from_secs(60));
        assert!(l.allow("a") && l.allow("a") && !l.allow("a") && l.allow("b"));
    }
}
