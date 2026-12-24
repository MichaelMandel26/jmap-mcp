//! A thin JMAP (RFC 8620 / RFC 8621) client.
//!
//! Method arguments are built as JSON; responses are decoded into the typed structs of
//! [`types`]. Session capabilities stay raw so unknown server extensions never break decoding.

pub mod discover;
pub mod types;

use std::{
    collections::{BTreeSet, HashMap},
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::{Context, anyhow};
use futures::future::BoxFuture;
use reqwest::{StatusCode, header};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Value, json};

use crate::netguard;

pub const CAP_CORE: &str = "urn:ietf:params:jmap:core";
pub const CAP_MAIL: &str = "urn:ietf:params:jmap:mail";
pub const CAP_SUBMISSION: &str = "urn:ietf:params:jmap:submission";
pub const CAP_VACATION: &str = "urn:ietf:params:jmap:vacationresponse";
pub const CAP_SIEVE: &str = "urn:ietf:params:jmap:sieve";
pub const CAP_CALENDARS: &str = "urn:ietf:params:jmap:calendars";
pub const CAP_CALENDARS_PARSE: &str = "urn:ietf:params:jmap:calendars:parse";
pub const CAP_CONTACTS: &str = "urn:ietf:params:jmap:contacts";
pub const CAP_CONTACTS_PARSE: &str = "urn:ietf:params:jmap:contacts:parse";
pub const CAP_FILENODE: &str = "urn:ietf:params:jmap:filenode";
pub const CAP_BLOB: &str = "urn:ietf:params:jmap:blob";
pub const CAP_PRINCIPALS: &str = "urn:ietf:params:jmap:principals";
pub const CAP_AVAILABILITY: &str = "urn:ietf:params:jmap:principals:availability";

const MAX_RESPONSE_BYTES: usize = 32 << 20;

/// Errors with a meaning for the caller; anything else travels as a plain `anyhow::Error`.
#[derive(Debug, thiserror::Error)]
pub enum JmapError {
    #[error("the mail server rejected the authorization; reconnect the account")]
    Unauthorized,
    #[error("jmap: HTTP {status}{}{}", .kind.as_deref().map(|t| format!(" {t}")).unwrap_or_default(), .detail.as_deref().map(|d| format!(": {d}")).unwrap_or_default())]
    Http {
        status: u16,
        kind: Option<String>,
        detail: Option<String>,
    },
    #[error("jmap {kind}{}", .description.as_deref().map(|d| format!(": {d}")).unwrap_or_default())]
    Method {
        kind: String,
        description: Option<String>,
    },
}

/// Supplies the Authorization header of JMAP requests (static credentials or refreshing OAuth tokens).
pub trait Credentials: Send + Sync {
    fn authorization(&self) -> BoxFuture<'_, anyhow::Result<header::HeaderValue>>;
}

/// The subset of the JMAP session resource this project reads.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)] // deserialized for completeness
pub struct Session {
    #[serde(default)]
    pub capabilities: HashMap<String, Value>,
    #[serde(default)]
    pub accounts: HashMap<String, SessionAccount>,
    #[serde(default)]
    pub primary_accounts: HashMap<String, String>,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub api_url: String,
    #[serde(default)]
    pub download_url: String,
    #[serde(default)]
    pub upload_url: String,
    #[serde(default)]
    pub event_source_url: String,
    #[serde(default)]
    pub state: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)] // deserialized for completeness
pub struct SessionAccount {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub is_personal: bool,
    #[serde(default)]
    pub is_read_only: bool,
    #[serde(default)]
    pub account_capabilities: HashMap<String, Value>,
}

/// Talks to one JMAP server with one set of credentials.
pub struct Client {
    http: reqwest::Client,
    net: netguard::Options,
    pub session_url: String,
    creds: Arc<dyn Credentials>,
    session: Mutex<Option<Arc<Session>>>,
}

impl Client {
    pub fn new(
        http: reqwest::Client,
        net: netguard::Options,
        session_url: String,
        creds: Arc<dyn Credentials>,
    ) -> Self {
        Self {
            http,
            net,
            session_url,
            creds,
            session: Mutex::new(None),
        }
    }

    async fn send(&self, req: reqwest::RequestBuilder) -> anyhow::Result<reqwest::Response> {
        let req = req.build()?;
        self.net.check_parsed(req.url())?;
        let auth = self.creds.authorization().await?;
        let mut req = req;
        req.headers_mut().insert(header::AUTHORIZATION, auth);
        Ok(self.http.execute(req).await?)
    }

    /// Whether the credentials can be used, refreshing them if they expired. Sends the mail
    /// server nothing else.
    pub async fn check_credentials(&self) -> anyhow::Result<()> {
        self.creds.authorization().await.map(drop)
    }

    /// Returns the cached JMAP session, fetching it on first use.
    pub async fn session(&self) -> anyhow::Result<Arc<Session>> {
        if let Some(s) = self.session.lock().unwrap().clone() {
            return Ok(s);
        }
        let resp = self
            .send(
                self.http
                    .get(&self.session_url)
                    .header(header::ACCEPT, "application/json"),
            )
            .await
            .context("jmap session")?;
        if resp.status() != StatusCode::OK {
            return Err(http_error(resp).await.into());
        }
        let mut s: Session = read_json(resp, MAX_RESPONSE_BYTES)
            .await
            .context("jmap session")?;
        if s.api_url.is_empty() {
            return Err(anyhow!("jmap session: missing apiUrl"));
        }
        for u in [&mut s.api_url, &mut s.download_url, &mut s.upload_url] {
            *u = resolve_ref(&self.session_url, u);
        }
        let s = Arc::new(s);
        *self.session.lock().unwrap() = Some(s.clone());
        Ok(s)
    }

    /// The session, checked first against the server's current session state (with a Core/echo
    /// call, whose response carries it): accounts others shared with the user since the session
    /// was read appear in it.
    pub async fn fresh_session(&self) -> anyhow::Result<Arc<Session>> {
        if self.session.lock().unwrap().is_some() {
            let mut r = Request::new();
            r.invoke("Core/echo", json!({}));
            // A changed session state drops the cached session.
            self.call(r).await?;
        }
        self.session().await
    }

    /// What Stalwart lets these credentials do, by its own names for it. Asked anew each time.
    pub async fn permissions(&self) -> anyhow::Result<Vec<String>> {
        #[derive(Deserialize)]
        struct Account {
            permissions: Vec<String>,
        }
        let url = resolve_ref(&self.session_url, "/api/account");
        let resp = self
            .send(self.http.get(url))
            .await
            .context("permissions of the app password")?;
        if resp.status() != StatusCode::OK {
            return Err(http_error(resp).await.into());
        }
        let a: Account = read_json(resp, 1 << 20)
            .await
            .context("permissions of the app password")?;
        Ok(a.permissions)
    }

    /// Drops the cached session so the next call refetches it.
    pub fn invalidate(&self) {
        *self.session.lock().unwrap() = None;
    }

    /// Reports whether the session advertises a capability.
    pub async fn has_capability(&self, uri: &str) -> bool {
        self.session()
            .await
            .map(|s| s.capabilities.contains_key(uri))
            .unwrap_or(false)
    }

    /// Returns the primary mail account id.
    pub async fn mail_account(&self) -> anyhow::Result<String> {
        self.primary_account(CAP_MAIL).await
    }

    /// Returns the primary account id for a capability (falling back to the mail account, as
    /// servers that omit an entry keep everything in one account).
    pub async fn primary_account(&self, cap: &str) -> anyhow::Result<String> {
        let s = self.session().await?;
        if !s.capabilities.contains_key(cap) {
            return Err(anyhow!("jmap: the server does not support {cap}"));
        }
        s.primary_accounts
            .get(cap)
            .or_else(|| s.primary_accounts.get(CAP_MAIL))
            .cloned()
            .ok_or_else(|| anyhow!("jmap: the server has no primary account for {cap}"))
    }

    /// Sends a request and returns the decoded response.
    pub async fn call(&self, req: Request) -> anyhow::Result<Response> {
        let s = self.session().await?;
        let mut using = vec![CAP_CORE.to_string()];
        for u in &req.using {
            if !s.capabilities.contains_key(*u) {
                return Err(anyhow!("jmap: the server does not support {u}"));
            }
            using.push((*u).to_string());
        }
        for u in req.using_if_offered.difference(&req.using) {
            if s.capabilities.contains_key(*u) {
                using.push((*u).to_string());
            }
        }
        let body = json!({ "using": using, "methodCalls": req.calls });
        let resp = self
            .send(
                self.http
                    .post(&s.api_url)
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::ACCEPT, "application/json")
                    .body(serde_json::to_vec(&body)?),
            )
            .await
            .context("jmap")?;
        if resp.status() != StatusCode::OK {
            return Err(http_error(resp).await.into());
        }
        let out: RawResponse = read_json(resp, MAX_RESPONSE_BYTES)
            .await
            .context("jmap: decoding response")?;
        if let Some(state) = &out.session_state
            && !state.is_empty()
            && *state != s.state
        {
            self.invalidate();
        }
        Ok(Response {
            calls: out.method_responses,
        })
    }

    /// Stores a blob and returns its id.
    pub async fn upload(
        &self,
        account_id: &str,
        content_type: &str,
        data: Vec<u8>,
    ) -> anyhow::Result<String> {
        let s = self.session().await?;
        let u = s
            .upload_url
            .replace("{accountId}", &path_escape(account_id));
        let resp = self
            .send(
                self.http
                    .post(u)
                    .header(header::CONTENT_TYPE, content_type)
                    .body(data),
            )
            .await
            .context("jmap upload")?;
        if resp.status() != StatusCode::OK && resp.status() != StatusCode::CREATED {
            return Err(http_error(resp).await.into());
        }
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Upload {
            blob_id: String,
        }
        let up: Upload = read_json(resp, 1 << 20).await.context("jmap upload")?;
        Ok(up.blob_id)
    }

    /// Opens a blob for download.
    pub async fn download(
        &self,
        account_id: &str,
        blob_id: &str,
        name: &str,
        content_type: &str,
    ) -> anyhow::Result<reqwest::Response> {
        let s = self.session().await?;
        let name = if name.is_empty() { "attachment" } else { name };
        let content_type = if content_type.is_empty() {
            "application/octet-stream"
        } else {
            content_type
        };
        // The template mixes path and query variables (RFC 8620 §2), so escape for both.
        let u = s
            .download_url
            .replace("{accountId}", &path_escape(account_id))
            .replace("{blobId}", &path_escape(blob_id))
            .replace("{name}", &path_escape(name))
            .replace("{type}", &query_escape(content_type));
        let resp = self.send(self.http.get(u)).await.context("jmap download")?;
        if resp.status() != StatusCode::OK {
            return Err(http_error(resp).await.into());
        }
        Ok(resp)
    }

    /// Opens the server's push stream (RFC 8620 §7.3) for the given data types. The response
    /// is a long-lived text/event-stream; its reader must time out on missing pings itself.
    /// Returns None when the server offers no event source.
    pub async fn event_source(
        &self,
        types: &[&str],
        ping_secs: u64,
    ) -> anyhow::Result<Option<reqwest::Response>> {
        let s = self.session().await?;
        if s.event_source_url.is_empty() {
            return Ok(None);
        }
        let u = s
            .event_source_url
            .replace("{types}", &query_escape(&types.join(",")))
            .replace("{closeafter}", "no")
            .replace("{ping}", &ping_secs.to_string());
        let req = self
            .http
            .get(u)
            .header(header::ACCEPT, "text/event-stream")
            // The client's overall timeout would end the stream.
            .timeout(Duration::from_secs(365 * 24 * 3600));
        let resp = self.send(req).await.context("jmap event source")?;
        if resp.status() != StatusCode::OK {
            if resp.status() == StatusCode::UNAUTHORIZED {
                self.invalidate();
            }
            return Err(http_error(resp).await.into());
        }
        Ok(Some(resp))
    }

    /// Downloads a blob into memory, reading at most `limit` bytes (plus one, to detect overflow).
    pub async fn download_bytes(
        &self,
        account_id: &str,
        blob_id: &str,
        name: &str,
        content_type: &str,
        limit: usize,
    ) -> anyhow::Result<Vec<u8>> {
        use futures::StreamExt;
        let resp = self
            .download(account_id, blob_id, name, content_type)
            .await?;
        let mut out = Vec::new();
        let mut stream = resp.bytes_stream();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk?;
            let room = (limit + 1).saturating_sub(out.len());
            out.extend_from_slice(&chunk[..chunk.len().min(room)]);
            if out.len() > limit {
                break;
            }
        }
        Ok(out)
    }
}

/// A JMAP request under construction.
#[derive(Default)]
pub struct Request {
    using: BTreeSet<&'static str>,
    /// Capabilities named only to a server that offers them.
    using_if_offered: BTreeSet<&'static str>,
    calls: Vec<Value>,
}

impl Request {
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a method call and returns its call id.
    pub fn invoke(&mut self, method: &str, args: Value) -> String {
        let id = format!("c{}", self.calls.len());
        let (object, _) = method.split_once('/').unwrap_or((method, ""));
        match object {
            "Mailbox" | "Email" | "Thread" | "SearchSnippet" => {
                self.using.insert(CAP_MAIL);
            }
            "Identity" | "EmailSubmission" => {
                self.using.insert(CAP_MAIL);
                self.using.insert(CAP_SUBMISSION);
            }
            "VacationResponse" => {
                self.using.insert(CAP_VACATION);
            }
            "SieveScript" => {
                self.using.insert(CAP_SIEVE);
            }
            "Principal" | "ShareNotification" => {
                self.using.insert(CAP_PRINCIPALS);
                if method == "Principal/getAvailability" {
                    self.using.insert(CAP_AVAILABILITY);
                }
            }
            "ParticipantIdentity" | "CalendarEventNotification" => {
                self.using.insert(CAP_CALENDARS);
            }
            "Calendar" | "CalendarEvent" => {
                self.using.insert(CAP_CALENDARS);
                if method == "CalendarEvent/parse" {
                    self.using.insert(CAP_CALENDARS_PARSE);
                }
            }
            "FileNode" => {
                self.using.insert(CAP_FILENODE);
            }
            // Blob/copy is core (RFC 8620), but Stalwart refuses it unless the RFC 9404
            // capability is named; the others are RFC 9404.
            "Blob" if method == "Blob/copy" => {
                self.using_if_offered.insert(CAP_BLOB);
            }
            "Blob" => {
                self.using.insert(CAP_BLOB);
            }
            "AddressBook" | "ContactCard" => {
                self.using.insert(CAP_CONTACTS);
                if method == "ContactCard/parse" {
                    self.using.insert(CAP_CONTACTS_PARSE);
                }
            }
            _ => {}
        }
        self.calls.push(json!([method, args, id]));
        id
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawResponse {
    method_responses: Vec<(String, Value, String)>,
    #[serde(default)]
    session_state: Option<String>,
}

/// A decoded JMAP response.
pub struct Response {
    calls: Vec<(String, Value, String)>,
}

impl Response {
    /// Extracts and decodes the response of a call.
    pub fn get<T: DeserializeOwned>(&self, call_id: &str) -> anyhow::Result<T> {
        for (name, args, id) in &self.calls {
            if id != call_id {
                continue;
            }
            if name == "error" {
                return Err(JmapError::Method {
                    kind: args
                        .get("type")
                        .and_then(Value::as_str)
                        .unwrap_or("unknown")
                        .to_string(),
                    description: args
                        .get("description")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                }
                .into());
            }
            return serde_json::from_value(args.clone())
                .with_context(|| format!("jmap: decoding {name} response"));
        }
        Err(anyhow!("jmap: no response for call {call_id}"))
    }
}

pub(crate) async fn read_json<T: DeserializeOwned>(
    resp: reqwest::Response,
    limit: usize,
) -> anyhow::Result<T> {
    use futures::StreamExt;
    let mut buf = Vec::new();
    let mut stream = resp.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        if buf.len() + chunk.len() > limit {
            return Err(anyhow!("response larger than {limit} bytes"));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(serde_json::from_slice(&buf)?)
}

async fn http_error(resp: reqwest::Response) -> JmapError {
    if resp.status() == StatusCode::UNAUTHORIZED {
        return JmapError::Unauthorized;
    }
    let status = resp.status().as_u16();
    let is_json = resp
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.contains("json"));
    let (mut kind, mut detail) = (None, None);
    if is_json {
        #[derive(Deserialize)]
        struct Problem {
            #[serde(rename = "type")]
            kind: Option<String>,
            detail: Option<String>,
        }
        if let Ok(p) = read_json::<Problem>(resp, 64 << 10).await {
            kind = p.kind;
            detail = p.detail;
        }
    }
    JmapError::Http {
        status,
        kind,
        detail,
    }
}

/// Resolves a path-absolute reference against the session URL without escaping RFC 6570 braces.
fn resolve_ref(base: &str, r: &str) -> String {
    if r.starts_with('/')
        && !r.starts_with("//")
        && let Ok(b) = url::Url::parse(base)
    {
        let mut origin = format!("{}://{}", b.scheme(), b.host_str().unwrap_or_default());
        if let Some(p) = b.port() {
            origin.push_str(&format!(":{p}"));
        }
        return origin + r;
    }
    r.to_string()
}

fn escape(s: &str, keep: &[u8], space_plus: bool) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || keep.contains(&b) {
            out.push(b as char);
        } else if b == b' ' && space_plus {
            out.push('+');
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Escapes a path segment like Go's url.PathEscape.
pub fn path_escape(s: &str) -> String {
    escape(s, b"-_.~$&+=:@", false)
}

/// Escapes a query value like Go's url.QueryEscape.
pub fn query_escape(s: &str) -> String {
    escape(s, b"-_.~", true)
}

/// Flattens the per-record failures of a /set response into one error, or returns None.
pub fn set_errors<'a>(
    groups: impl IntoIterator<Item = &'a Option<HashMap<String, types::SetError>>>,
) -> Option<String> {
    let mut msgs: Vec<String> = groups
        .into_iter()
        .flatten()
        .flat_map(|g| g.iter())
        .map(|(id, e)| {
            let mut m = format!("{id}: {}", e.kind);
            if let Some(d) = &e.description {
                m.push_str(&format!(" ({d})"));
            }
            if let Some(p) = &e.properties {
                m.push_str(&format!(" properties={}", p.join(",")));
            }
            m
        })
        .collect();
    if msgs.is_empty() {
        return None;
    }
    msgs.sort();
    Some(format!("jmap: {}", msgs.join("; ")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refs() {
        assert_eq!(
            resolve_ref(
                "https://mail.example.com:8443/jmap/session",
                "/jmap/download/{accountId}/{blobId}/{name}?accept={type}"
            ),
            "https://mail.example.com:8443/jmap/download/{accountId}/{blobId}/{name}?accept={type}"
        );
        assert_eq!(
            resolve_ref("https://a.example/", "https://b.example/api"),
            "https://b.example/api"
        );
    }

    #[test]
    fn escapes() {
        assert_eq!(path_escape("my file/ä.pdf"), "my%20file%2F%C3%A4.pdf");
        assert_eq!(
            query_escape("text/plain; charset=utf-8"),
            "text%2Fplain%3B+charset%3Dutf-8"
        );
    }

    #[test]
    fn method_errors() {
        let r = Response {
            calls: vec![(
                "error".into(),
                json!({"type": "invalidArguments", "description": "bad"}),
                "c0".into(),
            )],
        };
        let e = r.get::<Value>("c0").unwrap_err();
        assert_eq!(e.to_string(), "jmap invalidArguments: bad");
    }
}
