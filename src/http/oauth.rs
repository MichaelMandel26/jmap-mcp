//! The minimal OAuth 2.1 authorization server for MCP clients, and the leg to the mail server.
//!
//! MCP clients get tokens issued by the bridge for the bridge (RFC 8414 metadata, PKCE S256,
//! RFC 8707 resource indicators, RFC 7591 dynamic registration, Client ID Metadata Documents,
//! rotating refresh tokens). The sign-in page asks for the email address, discovers the mail
//! server and sends the user to its own authorization page; only when the mail server returns
//! does the bridge issue its code. Mail-server tokens never leave the bridge.

use std::{
    collections::HashMap,
    sync::Arc,
    time::{Duration, Instant},
};

use axum::{
    Form, Json,
    extract::{Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Redirect, Response},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use subtle::ConstantTimeEq;
use url::Url;

use super::{App, MCP_SCOPE, agents, pages, same_resource};
use crate::{
    agents::mail_issuer,
    backend::HOST_KIND,
    jmap::{self, discover},
    mailauth::{self, RegisterError, StaticCredentials},
    owner,
    store::{self, Grant, Host, StoreError, random_token},
};

const ACCESS_TTL: Duration = Duration::from_secs(3600);
const REFRESH_TTL: Duration = Duration::from_secs(30 * 24 * 3600);
const CODE_TTL: Duration = Duration::from_secs(300);
const REQUEST_TTL: Duration = Duration::from_secs(900);
const AUTH_COOKIE: &str = "jmap_mcp_auth";

fn json_response(status: StatusCode, v: Value) -> Response {
    let mut r = (status, Json(v)).into_response();
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

fn oauth_error(status: StatusCode, code: &str, desc: &str) -> Response {
    json_response(status, json!({"error": code, "error_description": desc}))
}

fn cors(mut r: Response) -> Response {
    r.headers_mut().insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    r
}

pub async fn resource_metadata(State(app): State<Arc<App>>, headers: HeaderMap) -> Response {
    cors(json_response(
        StatusCode::OK,
        json!({
            "resource": app.resource(&headers),
            "authorization_servers": [app.base(&headers)],
            "scopes_supported": [MCP_SCOPE],
            "bearer_methods_supported": ["header"],
            "resource_name": "JMAP mail (jmap-rmcp)",
        }),
    ))
}

pub async fn auth_server_metadata(State(app): State<Arc<App>>, headers: HeaderMap) -> Response {
    let b = app.base(&headers);
    let mut meta = json!({
            "issuer": b,
            "authorization_endpoint": format!("{b}/authorize"),
            "token_endpoint": format!("{b}/token"),
            "registration_endpoint": format!("{b}/register"),
            "revocation_endpoint": format!("{b}/revoke"),
            "scopes_supported": [MCP_SCOPE],
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "token_endpoint_auth_methods_supported": ["none", "client_secret_basic", "client_secret_post"],
            "code_challenge_methods_supported": ["S256"],
            "client_id_metadata_document_supported": true,
            "service_documentation": "https://github.com/emillindfors/jmap-rmcp",
            "authorization_response_iss_parameter_supported": true,
    });
    if app.owner.is_some()
        && let Some(m) = meta.as_object_mut()
    {
        m.remove("registration_endpoint");
    }
    cors(json_response(StatusCode::OK, meta))
}

fn is_loopback(host: &str) -> bool {
    matches!(host, "localhost" | "127.0.0.1" | "[::1]" | "::1")
}

/// Accepts https URLs, http loopback URLs and private-use schemes (RFC 8252), never fragments.
pub fn valid_redirect_uri(raw: &str) -> bool {
    let Ok(u) = Url::parse(raw) else { return false };
    if raw.contains('#') {
        return false;
    }
    match u.scheme() {
        "https" => u.host_str().is_some_and(|h| !h.is_empty()),
        "http" => u.host_str().is_some_and(is_loopback),
        s => s.contains('.'),
    }
}

fn is_loopback_redirect(raw: &str) -> bool {
    Url::parse(raw).is_ok_and(|u| u.scheme() == "http" && u.host_str().is_some_and(is_loopback))
}

/// Compares exactly, except that loopback redirect URIs may use any port (RFC 8252 §7.3).
pub fn redirect_matches(registered: &[String], got: &str) -> bool {
    if registered.iter().any(|r| r == got) {
        return true;
    }
    let Ok(g) = Url::parse(got) else { return false };
    if g.scheme() != "http" || !g.host_str().is_some_and(is_loopback) {
        return false;
    }
    registered.iter().any(|r| {
        Url::parse(r).is_ok_and(|r| {
            r.scheme() == "http"
                && r.host_str() == g.host_str()
                && r.path() == g.path()
                && r.query() == g.query()
        })
    })
}

fn truncate(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

#[derive(Deserialize)]
pub struct RegistrationRequest {
    #[serde(default)]
    redirect_uris: Vec<String>,
    #[serde(default)]
    grant_types: Vec<String>,
    #[serde(default)]
    token_endpoint_auth_method: Option<String>,
    #[serde(default)]
    client_name: Option<String>,
}

pub async fn register(State(app): State<Arc<App>>, body: axum::body::Bytes) -> Response {
    let Some((st, _)) = app.oauth() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if body.len() > 64 << 10 {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_client_metadata",
            "request too large",
        );
    }
    let Ok(req) = serde_json::from_slice::<RegistrationRequest>(&body) else {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_client_metadata",
            "invalid JSON",
        );
    };
    if req.redirect_uris.is_empty() || req.redirect_uris.len() > 10 {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_redirect_uri",
            "between 1 and 10 redirect_uris are required",
        );
    }
    if let Some(u) = req.redirect_uris.iter().find(|u| !valid_redirect_uri(u)) {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_redirect_uri",
            &format!(
                "redirect URIs must be https, http loopback or a private-use scheme, without fragment: {u}"
            ),
        );
    }
    if let Some(g) = req
        .grant_types
        .iter()
        .find(|g| *g != "authorization_code" && *g != "refresh_token")
    {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_client_metadata",
            &format!("unsupported grant type {g}"),
        );
    }
    let method = req
        .token_endpoint_auth_method
        .filter(|m| !m.is_empty())
        .unwrap_or_else(|| "client_secret_basic".into());
    let mut c = store::Client {
        client_id: random_token("mcp_"),
        client_name: truncate(req.client_name.as_deref().unwrap_or_default(), 200),
        redirect_uris: req.redirect_uris,
        auth_method: method.clone(),
        secret_hash: String::new(),
    };
    let secret = match method.as_str() {
        "none" => None,
        "client_secret_basic" | "client_secret_post" => {
            let s = random_token("");
            c.secret_hash = st.hash(&s);
            Some(s)
        }
        _ => {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_client_metadata",
                &format!("unsupported token_endpoint_auth_method {method}"),
            );
        }
    };
    if let Err(e) = st.save_client(&c).await {
        tracing::error!("saving client: {e:#}");
        return oauth_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error", "");
    }
    let mut resp = json!({
        "client_id": c.client_id, "client_id_issued_at": chrono::Utc::now().timestamp(), "client_name": c.client_name,
        "redirect_uris": c.redirect_uris, "token_endpoint_auth_method": method,
        "grant_types": ["authorization_code", "refresh_token"], "response_types": ["code"],
    });
    if let Some(s) = secret {
        resp["client_secret"] = s.into();
        resp["client_secret_expires_at"] = 0.into();
    }
    json_response(StatusCode::CREATED, resp)
}

/// A client metadata document accepts the public-client flow (PKCE, no client authentication),
/// the only one offered to such clients.
fn accepts_public_client(method: Option<&str>, methods: &[String]) -> bool {
    matches!(method, None | Some("") | Some("none")) || methods.iter().any(|m| m == "none")
}

impl App {
    /// Finds a registered client, or fetches a Client ID Metadata Document for an https client id.
    pub async fn lookup_client(&self, id: &str) -> anyhow::Result<store::Client> {
        let (st, _) = self.oauth().ok_or_else(|| anyhow::anyhow!("no OAuth"))?;
        if !id.starts_with("https://") {
            // With an owner nobody registers; a client from before does not count.
            if self.owner.is_some() {
                anyhow::bail!("not a client of Claude");
            }
            return st.client(id).await;
        }
        if let Some(o) = &self.owner
            && !o.client_allowed(id)
        {
            anyhow::bail!("not a client of Claude");
        }
        if let Some((c, exp)) = self.cimd.lock().unwrap().get(id)
            && Instant::now() < *exp
        {
            return Ok(c.clone());
        }
        let u = Url::parse(id)?;
        if u.path().is_empty() || u.path() == "/" || u.fragment().is_some() {
            anyhow::bail!("invalid client id URL");
        }
        self.env.net.check_url(id)?;
        let resp = self
            .env
            .http
            .get(id)
            .header(header::ACCEPT, "application/json")
            .send()
            .await?;
        if resp.status() != StatusCode::OK {
            anyhow::bail!("client metadata document: HTTP {}", resp.status().as_u16());
        }
        #[derive(Deserialize)]
        struct Doc {
            #[serde(default)]
            client_id: String,
            #[serde(default)]
            client_name: String,
            #[serde(default)]
            redirect_uris: Vec<String>,
            #[serde(default)]
            token_endpoint_auth_method: Option<String>,
            #[serde(default)]
            token_endpoint_auth_methods_supported: Vec<String>,
        }
        let doc: Doc = jmap::read_json(resp, 5 << 10).await?;
        if doc.client_id != id
            || doc.redirect_uris.is_empty()
            || doc.redirect_uris.len() > 10
            || !accepts_public_client(
                doc.token_endpoint_auth_method.as_deref(),
                &doc.token_endpoint_auth_methods_supported,
            )
        {
            anyhow::bail!(
                "client metadata document: client_id mismatch, no redirect_uris or unsupported authentication"
            );
        }
        let prefers_key = doc
            .token_endpoint_auth_method
            .as_deref()
            .is_some_and(|m| !m.is_empty() && m != "none");
        for u in &doc.redirect_uris {
            if !valid_redirect_uri(u) {
                anyhow::bail!("client metadata document: invalid redirect URI");
            }
            // A client preferring a key must not be served as a public client on a loopback
            // redirect: any local program could receive the code there and redeem it.
            if prefers_key && is_loopback_redirect(u) {
                anyhow::bail!(
                    "client metadata document: loopback redirect for a client that prefers key authentication"
                );
            }
        }
        let c = store::Client {
            client_id: id.into(),
            client_name: truncate(&doc.client_name, 200),
            redirect_uris: doc.redirect_uris,
            auth_method: "none".into(),
            secret_hash: String::new(),
        };
        let mut cache = self.cimd.lock().unwrap();
        if cache.len() >= 1000 {
            cache.clear();
        }
        cache.insert(
            id.into(),
            (c.clone(), Instant::now() + Duration::from_secs(600)),
        );
        Ok(c)
    }
}

/// An authorization request between /authorize and /callback.
#[derive(Serialize, Deserialize, Default, Clone)]
pub struct Pending {
    pub client_id: String,
    pub client_name: String,
    pub redirect_uri: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub state: String,
    pub code_challenge: String,
    pub resource: String,
    pub scope: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub email: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub issuer: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub session_url: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub verifier: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub nonce: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub cookie: String,
    /// Started on /connect, by a person and no MCP client: it leads to the agents' page.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub for_agents: bool,
}

/// Sends the client back to its redirect URI with parameters.
fn redirect_with(p: &Pending, base: &str, params: &[(&str, &str)]) -> Response {
    let Ok(mut u) = Url::parse(&p.redirect_uri) else {
        return pages::page(
            StatusCode::BAD_REQUEST,
            "Invalid redirect",
            "The redirect address is invalid.",
            &[],
        );
    };
    {
        let mut q = u.query_pairs_mut();
        for (k, v) in params {
            if !v.is_empty() {
                q.append_pair(k, v);
            }
        }
        if !p.state.is_empty() {
            q.append_pair("state", &p.state);
        }
        q.append_pair("iss", base);
    }
    Redirect::to(u.as_str()).into_response()
}

fn redirect_error(p: &Pending, base: &str, code: &str, desc: &str) -> Response {
    if p.for_agents {
        return pages::page(
            StatusCode::BAD_REQUEST,
            "Not connected",
            &format!(
                "The mailbox was not connected: {}.",
                if desc.is_empty() { code } else { desc }
            ),
            &[],
        );
    }
    redirect_with(p, base, &[("error", code), ("error_description", desc)])
}

pub async fn authorize(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let Some((st, _)) = app.oauth() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let get = |k: &str| q.get(k).map(String::as_str).unwrap_or_default();
    let client = match app.lookup_client(get("client_id")).await {
        Ok(c) => c,
        Err(e) => {
            tracing::info!("unknown client: {e:#}");
            return pages::page(
                StatusCode::BAD_REQUEST,
                "Unknown application",
                "This application is not registered with the bridge.",
                &[],
            );
        }
    };
    let mut redirect = get("redirect_uri").to_string();
    if redirect.is_empty() && client.redirect_uris.len() == 1 {
        redirect = client.redirect_uris[0].clone();
    }
    let allowed = app
        .owner
        .as_ref()
        .is_none_or(|o| redirect_matches(&o.redirect_uris(), &redirect));
    if !allowed || !redirect_matches(&client.redirect_uris, &redirect) {
        return pages::page(
            StatusCode::BAD_REQUEST,
            "Invalid redirect",
            "The redirect address does not match the application's registration.",
            &[],
        );
    }
    let base = app.base(&headers);
    let p = Pending {
        client_id: client.client_id.clone(),
        client_name: client.client_name.clone(),
        redirect_uri: redirect,
        state: get("state").into(),
        code_challenge: get("code_challenge").into(),
        resource: app.resource(&headers),
        scope: MCP_SCOPE.into(),
        ..Default::default()
    };
    if get("response_type") != "code" {
        return redirect_error(
            &p,
            &base,
            "unsupported_response_type",
            "response_type must be code",
        );
    }
    if p.code_challenge.is_empty() || get("code_challenge_method") != "S256" {
        return redirect_error(&p, &base, "invalid_request", "PKCE with S256 is required");
    }
    let res = get("resource");
    if !res.is_empty() && !same_resource(res, &p.resource) {
        return redirect_error(
            &p,
            &base,
            "invalid_target",
            &format!("unknown resource {res}"),
        );
    }
    match start(st, p).await {
        Ok(resp) => resp,
        Err(e) => {
            tracing::error!("saving authorization request: {e:#}");
            pages::page(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Error",
                "Please retry.",
                &[],
            )
        }
    }
}

/// Saves a new sign-in and shows its first page.
pub async fn start(st: &store::Store, p: Pending) -> anyhow::Result<Response> {
    let id = random_token("");
    st.save_auth_request(&id, &p, REQUEST_TTL).await?;
    Ok(pages::login(&id, &p, ""))
}

#[derive(Deserialize)]
pub struct AuthorizeForm {
    #[serde(default)]
    request: String,
    #[serde(default)]
    action: String,
    #[serde(default)]
    email: String,
}

fn expired() -> Response {
    pages::page(
        StatusCode::BAD_REQUEST,
        "Expired",
        "This sign-in request has expired. Start again where you came from.",
        &[],
    )
}

pub async fn authorize_submit(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Form(f): Form<AuthorizeForm>,
) -> Response {
    let Some((st, _)) = app.oauth() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let base = app.base(&headers);
    let Ok(mut p) = st.auth_request::<Pending>(&f.request, false).await else {
        return expired();
    };
    if f.action != "allow" {
        let _ = st.auth_request::<Pending>(&f.request, true).await;
        return redirect_error(&p, &base, "access_denied", "the user denied access");
    }
    let email = f.email.trim().to_string();
    let Ok(domain) = discover::domain(&email) else {
        p.email = email;
        return pages::login(&f.request, &p, "Enter a valid email address.");
    };
    // Before anything is looked up, so that nobody else can make this server call theirs.
    if app.owner.as_ref().is_some_and(|o| !o.is(&email)) {
        p.email = email;
        return pages::login(
            &f.request,
            &p,
            "This address cannot be used here: the server is for its owner only.",
        );
    }
    let found = match &app.owner {
        Some(o) => o.discover(&app.env).await,
        None => app.env.discover(&email).await,
    };
    let srv = match found {
        Ok(s) => s,
        Err(e) => {
            tracing::info!(%domain, "discovery failed: {e:#}");
            p.email = email;
            return pages::login(
                &f.request,
                &p,
                "No compatible mail server was found for this address (JMAP with OAuth is required).",
            );
        }
    };
    if p.for_agents
        && !app
            .agents()
            .is_some_and(|(_, a)| a.trusts_mail_issuer(&srv.meta.issuer))
    {
        tracing::info!(issuer = %srv.meta.issuer, "agents may not be used with this mail server");
        p.email = email;
        return pages::login(
            &f.request,
            &p,
            "Agents cannot be used with the mail server of this address.",
        );
    }
    let callback = format!("{base}/callback");
    let h = match mail_host(&app, &srv.meta, &callback).await {
        Ok(mut h) => {
            // A client that the operator declared brings the server's full list of scopes.
            if app.owner.is_some() {
                owner::identity_only(&mut h.meta);
            }
            h
        }
        Err(e) => {
            tracing::warn!(issuer = %srv.meta.issuer, "mail server registration failed: {e:#}");
            let msg = if matches!(
                e.downcast_ref::<RegisterError>(),
                Some(RegisterError::Unsupported)
            ) {
                format!(
                    "The authorization server {} does not support dynamic client registration. The operator of the bridge must declare an OAuth client there with the redirect address below, then enter it on the /admin page of the bridge.",
                    srv.meta.issuer
                )
            } else {
                format!(
                    "The authorization server {} refused to register this bridge as an OAuth client. The operator of the bridge can declare a client there for the redirect address below, then enter it on the /admin page of the bridge.",
                    srv.meta.issuer
                )
            };
            return pages::page(
                StatusCode::BAD_GATEWAY,
                "Authorization server not ready",
                &msg,
                &[
                    ("Redirect address", callback.as_str()),
                    ("Authorization server", srv.meta.issuer.as_str()),
                ],
            );
        }
    };
    p.email = email.to_lowercase();
    p.issuer = srv.meta.issuer.clone();
    p.session_url = srv.session_url.clone();
    p.verifier = random_token("");
    p.nonce = random_token("");
    p.cookie = random_token("");
    if st
        .save_auth_request(&f.request, &p, REQUEST_TTL)
        .await
        .is_err()
    {
        return pages::page(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Error",
            "Please retry.",
            &[],
        );
    }
    let url = match mailauth::auth_code_url(
        &h.meta,
        &h.registration,
        &callback,
        &f.request,
        &p.verifier,
        &p.email,
        &p.nonce,
    ) {
        Ok(u) => u,
        Err(_) => {
            return pages::page(
                StatusCode::BAD_GATEWAY,
                "Error",
                "The mail server's authorization address is invalid.",
                &[],
            );
        }
    };
    let mut resp = Redirect::to(&url).into_response();
    resp.headers_mut().insert(
        header::SET_COOKIE,
        set_cookie(&base, AUTH_COOKIE, &p.cookie, REQUEST_TTL.as_secs()),
    );
    resp
}

/// A Set-Cookie value; a max_age of 0 deletes the cookie.
pub fn set_cookie(base: &str, name: &str, value: &str, max_age: u64) -> HeaderValue {
    let secure = if base.starts_with("https://") {
        "; Secure"
    } else {
        ""
    };
    HeaderValue::from_str(&format!(
        "{name}={value}; Path=/; Max-Age={max_age}; HttpOnly; SameSite=Lax{secure}"
    ))
    .expect("names and random tokens are valid in a header")
}

/// Returns this bridge's registration at the mail authorization server, registering if needed.
async fn mail_host(app: &App, meta: &mailauth::Meta, callback: &str) -> anyhow::Result<Host> {
    let (st, _) = app.oauth().ok_or_else(|| anyhow::anyhow!("no OAuth"))?;
    match st.host(&meta.issuer, HOST_KIND).await {
        Ok(mut h)
            if h.registration.is_static
                || h.registration.redirect_uris.iter().any(|u| u == callback) =>
        {
            if !h.registration.is_static && h.meta != *meta {
                h.meta = meta.clone();
                st.save_host(&meta.issuer, HOST_KIND, &h).await?;
            }
            return Ok(h);
        }
        Ok(_) => {}
        Err(e) if store::is_not_found(&e) => {}
        Err(e) => return Err(e),
    }
    let reg = app
        .env
        .register(meta, "jmap-rmcp bridge", &[callback.to_string()], true)
        .await?;
    let h = Host {
        meta: meta.clone(),
        registration: reg,
    };
    st.save_host(&meta.issuer, HOST_KIND, &h).await?;
    Ok(h)
}

pub fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .find_map(|kv| {
            let (k, v) = kv.trim().split_once('=')?;
            (k == name).then(|| v.to_string())
        })
}

pub async fn callback(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let Some((st, backend)) = app.oauth() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let get = |k: &str| q.get(k).map(String::as_str).unwrap_or_default();
    let base = app.base(&headers);
    let p: Pending = match st.auth_request(get("state"), true).await {
        Ok(p) if !Pending::issuer_empty(&p) => p,
        _ => return expired(),
    };
    let cookie_ok = cookie_value(&headers, AUTH_COOKIE)
        .is_some_and(|c| bool::from(c.as_bytes().ct_eq(p.cookie.as_bytes())));
    if !cookie_ok {
        return pages::page(
            StatusCode::BAD_REQUEST,
            "Sign-in not started here",
            "This sign-in did not start in this browser. Start again where you came from.",
            &[],
        );
    }
    let mut resp = finish_callback(&app, st, backend, &base, &p, &q).await;
    resp.headers_mut()
        .append(header::SET_COOKIE, set_cookie(&base, AUTH_COOKIE, "", 0));
    resp
}

impl Pending {
    pub fn for_agents() -> Self {
        Self {
            for_agents: true,
            ..Default::default()
        }
    }

    fn issuer_empty(p: &Pending) -> bool {
        p.issuer.is_empty()
    }
}

async fn finish_callback(
    app: &App,
    st: &Arc<store::Store>,
    backend: &Arc<crate::backend::OAuthBackend>,
    base: &str,
    p: &Pending,
    q: &HashMap<String, String>,
) -> Response {
    let get = |k: &str| q.get(k).map(String::as_str).unwrap_or_default();
    if !get("error").is_empty() {
        return redirect_error(
            p,
            base,
            "access_denied",
            &format!("the mail server refused: {}", get("error")),
        );
    }
    let Ok(h) = st.host(&p.issuer, HOST_KIND).await else {
        return redirect_error(p, base, "server_error", "unknown mail server");
    };
    if let Err(e) = mailauth::check_issuer(&h.meta, q.get("iss").map(String::as_str)) {
        return redirect_error(p, base, "access_denied", &e.to_string());
    }
    // Before the other server hears anything from this one.
    if let Some(o) = &app.owner {
        let own = match o.discover(&app.env).await {
            Ok(s) => s.meta.issuer,
            Err(e) => {
                tracing::warn!("the owner's mail server cannot be reached: {e:#}");
                return redirect_error(p, base, "server_error", "the mail server is unavailable");
            }
        };
        if !o.asked(&p.email, &p.issuer, &own) {
            tracing::warn!(issuer = %p.issuer, "a sign-in that was not for the owner came back");
            return redirect_error(
                p,
                base,
                "access_denied",
                "this server is for its owner only",
            );
        }
    }
    let callback = format!("{base}/callback");
    let tok = match app
        .env
        .exchange(
            &h.meta,
            &h.registration,
            &callback,
            get("code"),
            &p.verifier,
        )
        .await
    {
        Ok(t) => t,
        Err(e) => {
            tracing::warn!(issuer = %p.issuer, "mail token exchange failed: {e:#}");
            return redirect_error(
                p,
                base,
                "access_denied",
                "the mail server did not issue a token",
            );
        }
    };
    let identity =
        match mailauth::id_token_identity(&h.meta, &h.registration.client_id, &tok, &p.nonce) {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!(issuer = %p.issuer, "id token rejected: {e:#}");
                return redirect_error(
                    p,
                    base,
                    "access_denied",
                    "the mail server did not issue a valid token",
                );
            }
        };
    if let Some(o) = &app.owner {
        // The token is dropped here: it only proved who signed in.
        let Some(id) = identity.filter(|i| i.verified_email.as_deref().is_some_and(|e| o.is(e)))
        else {
            tracing::warn!(issuer = %p.issuer, "somebody other than the owner signed in");
            return redirect_error(
                p,
                base,
                "access_denied",
                "this server is for its owner only",
            );
        };
        return match st
            .upsert_user(&o.user_issuer(&p.redirect_uri), &id.subject)
            .await
        {
            Ok(user_id) => issue_code(st, base, p, user_id).await,
            Err(e) => Err(e),
        }
        .unwrap_or_else(|e| {
            tracing::error!("completing authorization: {e:#}");
            redirect_error(p, base, "server_error", "")
        });
    }
    let sub = identity.map(|i| i.subject);
    let mail_token = tok.token(None);
    let creds = StaticCredentials::bearer(&mail_token.access_token);
    let session = match creds {
        Ok(c) => {
            let mc = jmap::Client::new(
                app.env.http.clone(),
                app.env.net.clone(),
                p.session_url.clone(),
                Arc::new(c),
            );
            match mc.session().await {
                Ok(s) => mc.mail_account().await.map(|_| s),
                Err(e) => Err(e),
            }
        }
        Err(e) => Err(e),
    };
    let session = match session {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!(issuer = %p.issuer, "mail session check failed: {e:#}");
            return redirect_error(p, base, "access_denied", "the mail account cannot be used");
        }
    };
    // The user is the subject of the verified ID token; without OpenID, the session (same domain as
    // the issuer) names it.
    let subject = sub
        .or_else(|| (!session.username.is_empty()).then(|| session.username.clone()))
        .unwrap_or_else(|| p.email.clone());
    let own_address = session.username.contains('@');
    let email = if own_address {
        session.username.to_lowercase()
    } else {
        p.email.clone()
    };
    // Otherwise the address is only what the person typed, which may be somebody else's.
    if p.for_agents && !own_address {
        return redirect_error(
            p,
            base,
            "access_denied",
            "the mail server does not say which address this mailbox has, which agents need",
        );
    }
    let result = async {
        let user_id = st.upsert_user(&p.issuer, &subject).await?;
        let account_id = st
            .save_account(&store::Account {
                id: String::new(),
                user_id: user_id.clone(),
                email: email.clone(),
                issuer: p.issuer.clone(),
                session_url: p.session_url.clone(),
                token: mail_token,
                is_default: false,
            })
            .await?;
        backend.forget(&account_id);
        if own_address {
            st.address_belongs_to(mail_issuer(&p.issuer), &email, &account_id)
                .await?;
        }
        if p.for_agents {
            let owner = agents::Owner {
                account_id,
                email,
                issuer: p.issuer.clone(),
            };
            return agents::open_page(st, base, &owner).await;
        }
        issue_code(st, base, p, user_id).await
    }
    .await;
    match result {
        Ok(resp) => resp,
        Err(e) => {
            tracing::error!("completing authorization: {e:#}");
            redirect_error(p, base, "server_error", "")
        }
    }
}

/// Sends the client back with a code for a user who signed in.
async fn issue_code(
    st: &store::Store,
    base: &str,
    p: &Pending,
    user_id: String,
) -> anyhow::Result<Response> {
    let code = random_token("jmcp_c_");
    st.save_code(
        &code,
        &Grant {
            user_id,
            client_id: p.client_id.clone(),
            redirect_uri: p.redirect_uri.clone(),
            code_challenge: p.code_challenge.clone(),
            resource: p.resource.clone(),
            scope: p.scope.clone(),
            ..Default::default()
        },
        CODE_TTL,
    )
    .await?;
    tracing::info!(issuer = %p.issuer, client = %p.client_name, "user authorized a client");
    Ok(redirect_with(p, base, &[("code", &code)]))
}

fn form_unescape(s: &str) -> String {
    url::form_urlencoded::parse(format!("x={s}").as_bytes())
        .next()
        .map(|(_, v)| v.into_owned())
        .unwrap_or_default()
}

/// Checks the client credentials of a token or revocation request.
async fn authenticate_client(
    app: &App,
    headers: &HeaderMap,
    form: &HashMap<String, String>,
) -> anyhow::Result<store::Client> {
    let (st, _) = app.oauth().ok_or_else(|| anyhow::anyhow!("no OAuth"))?;
    let basic = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| {
            v.strip_prefix("Basic ")
                .or_else(|| v.strip_prefix("basic "))
        })
        .and_then(|b| STANDARD.decode(b.trim()).ok())
        .and_then(|b| String::from_utf8(b).ok())
        .and_then(|s| {
            s.split_once(':')
                .map(|(a, b)| (form_unescape(a), form_unescape(b)))
        });
    let (id, secret) = match basic {
        Some(pair) => pair,
        None => (
            form.get("client_id").cloned().unwrap_or_default(),
            form.get("client_secret").cloned().unwrap_or_default(),
        ),
    };
    let c = app
        .lookup_client(&id)
        .await
        .map_err(|_| anyhow::anyhow!("unknown client"))?;
    if !c.secret_hash.is_empty()
        && !bool::from(st.hash(&secret).as_bytes().ct_eq(c.secret_hash.as_bytes()))
    {
        anyhow::bail!("invalid client credentials");
    }
    Ok(c)
}

pub async fn token(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let Some((st, _)) = app.oauth() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if body.len() > 64 << 10 {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_request", "invalid form");
    }
    let form: HashMap<String, String> = url::form_urlencoded::parse(&body).into_owned().collect();
    let get = |k: &str| form.get(k).map(String::as_str).unwrap_or_default();
    let client = match authenticate_client(&app, &headers, &form).await {
        Ok(c) => c,
        Err(e) => return oauth_error(StatusCode::UNAUTHORIZED, "invalid_client", &e.to_string()),
    };
    let g = match get("grant_type") {
        "authorization_code" => {
            let v = get("code_verifier");
            if v.len() < 43 || v.len() > 128 {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "invalid code_verifier",
                );
            }
            let g = match st.consume_code(get("code")).await {
                Ok(g) => g,
                Err(_) => {
                    return oauth_error(
                        StatusCode::BAD_REQUEST,
                        "invalid_grant",
                        "invalid or expired code",
                    );
                }
            };
            if g.client_id != client.client_id {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "code issued to another client",
                );
            }
            if g.redirect_uri != get("redirect_uri") {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "redirect_uri mismatch",
                );
            }
            if !bool::from(
                mailauth::s256(v)
                    .as_bytes()
                    .ct_eq(g.code_challenge.as_bytes()),
            ) {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "PKCE verification failed",
                );
            }
            g
        }
        "refresh_token" => match st
            .rotate_refresh(get("refresh_token"), &client.client_id)
            .await
        {
            Ok(g) => g,
            Err(e) => {
                if matches!(e.downcast_ref::<StoreError>(), Some(StoreError::TokenReuse)) {
                    tracing::warn!(client = %client.client_id, "refresh token reuse: token family revoked");
                }
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "invalid refresh token",
                );
            }
        },
        _ => return oauth_error(StatusCode::BAD_REQUEST, "unsupported_grant_type", ""),
    };
    let res = get("resource");
    if !res.is_empty() && !same_resource(res, &g.resource) {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_target",
            "resource mismatch",
        );
    }
    if !st.user_exists(&g.user_id).await {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_grant", "unknown user");
    }
    let (access, refresh) = (random_token("jmcp_at_"), random_token("jmcp_rt_"));
    let saved = match st
        .save_token(&access, store::ACCESS_TOKEN, &g, ACCESS_TTL)
        .await
    {
        Ok(()) => {
            st.save_token(&refresh, store::REFRESH_TOKEN, &g, REFRESH_TTL)
                .await
        }
        Err(e) => Err(e),
    };
    if let Err(e) = saved {
        tracing::error!("saving tokens: {e:#}");
        return oauth_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error", "");
    }
    json_response(
        StatusCode::OK,
        json!({"access_token": access, "token_type": "Bearer", "expires_in": ACCESS_TTL.as_secs(),
               "refresh_token": refresh, "scope": g.scope}),
    )
}

pub async fn revoke(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let Some((st, _)) = app.oauth() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if body.len() > 64 << 10 {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_request", "invalid form");
    }
    let form: HashMap<String, String> = url::form_urlencoded::parse(&body).into_owned().collect();
    let client = match authenticate_client(&app, &headers, &form).await {
        Ok(c) => c,
        Err(e) => return oauth_error(StatusCode::UNAUTHORIZED, "invalid_client", &e.to_string()),
    };
    if st
        .revoke_token(
            form.get("token").map(String::as_str).unwrap_or_default(),
            &client.client_id,
        )
        .await
        .is_err()
    {
        return oauth_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error", "");
    }
    StatusCode::OK.into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redirect_uris() {
        assert!(valid_redirect_uri(
            "https://claude.ai/api/mcp/auth_callback"
        ));
        assert!(valid_redirect_uri("http://127.0.0.1:33418/callback"));
        assert!(valid_redirect_uri("http://localhost/cb"));
        assert!(valid_redirect_uri("com.example.app:/oauth"));
        assert!(!valid_redirect_uri("http://example.com/cb"));
        assert!(!valid_redirect_uri("https://example.com/cb#frag"));
        assert!(!valid_redirect_uri("javascript:alert(1)"));
    }

    #[test]
    fn redirect_matching() {
        let reg = vec![
            "http://127.0.0.1:1234/cb".to_string(),
            "https://app.example/cb".to_string(),
        ];
        assert!(redirect_matches(&reg, "http://127.0.0.1:9999/cb"));
        assert!(redirect_matches(&reg, "https://app.example/cb"));
        assert!(!redirect_matches(&reg, "https://app.example/cb2"));
        assert!(!redirect_matches(&reg, "http://127.0.0.1:9999/other"));
    }

    #[test]
    fn public_clients() {
        assert!(accepts_public_client(None, &[]));
        assert!(accepts_public_client(
            Some("private_key_jwt"),
            &["none".into(), "private_key_jwt".into()]
        ));
        assert!(!accepts_public_client(Some("client_secret_basic"), &[]));
    }

    #[test]
    fn cookies() {
        let mut h = HeaderMap::new();
        h.insert(
            header::COOKIE,
            HeaderValue::from_static("a=1; jmap_mcp_auth=xyz; b=2"),
        );
        assert_eq!(cookie_value(&h, AUTH_COOKIE).as_deref(), Some("xyz"));
    }
}
