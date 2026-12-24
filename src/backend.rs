//! Where accounts come from: the OAuth bridge database, or static credentials.

use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::{Context, anyhow, bail};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use futures::future::BoxFuture;
use serde::{Deserialize, Serialize};

use crate::{
    agents::{Agents, mail_issuer},
    config::{StaticArgs, StaticAuth},
    jmap::{self, discover},
    mailauth::{self, Env, SignInEnded, StaticCredentials, TokenSource},
    mailview::Attachment,
    owner::{self, Owner},
    store::{self, Keys, Store},
    tools::{Account, Backend, UserCtx, policy::LOCKED},
};

pub const HOST_KIND: &str = "web";
pub const ATTACHMENT_TTL: Duration = Duration::from_secs(15 * 60);

/// What a signed attachment URL stands for.
#[derive(Serialize, Deserialize)]
pub struct AttachmentClaims {
    #[serde(rename = "u")]
    pub user: String,
    #[serde(rename = "m")]
    pub email: String,
    #[serde(rename = "a")]
    pub account: String,
    #[serde(rename = "b")]
    pub blob: String,
    #[serde(rename = "n", default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(rename = "t", default, skip_serializing_if = "String::is_empty")]
    pub content_type: String,
    /// Subject of the agent the link was made for.
    #[serde(rename = "g", default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
    #[serde(rename = "e")]
    pub expires: i64,
}

/// Returns a short-lived signed URL served by this server at /attachments/.
pub fn attachment_url(
    keys: &Keys,
    user: &UserCtx,
    acct: &Account,
    account_id: &str,
    att: &Attachment,
) -> anyhow::Result<String> {
    let base = user
        .base_url
        .as_deref()
        .ok_or_else(|| anyhow!("the public URL of the server is unknown"))?;
    let claims = AttachmentClaims {
        user: user.user_id.clone(),
        email: acct.email.clone(),
        account: account_id.into(),
        blob: att.id.clone(),
        name: att.name.clone(),
        content_type: att.content_type.clone(),
        agent: user.agent.as_ref().map(|a| a.subject.clone()),
        expires: chrono::Utc::now().timestamp() + ATTACHMENT_TTL.as_secs() as i64,
    };
    let p = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims)?);
    let sig = keys.sign("attachment-url", p.as_bytes());
    Ok(format!(
        "{}/attachments/{p}.{sig}",
        base.trim_end_matches('/')
    ))
}

/// Verifies a signed attachment token and returns its claims.
pub fn verify_attachment(keys: &Keys, token: &str) -> Option<AttachmentClaims> {
    let (p, sig) = token.split_once('.')?;
    if !keys.verify("attachment-url", p.as_bytes(), sig) {
        return None;
    }
    let c: AttachmentClaims = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(p).ok()?).ok()?;
    (chrono::Utc::now().timestamp() <= c.expires).then_some(c)
}

/// Accounts of the OAuth bridge: per user, tokens from the encrypted database.
pub struct OAuthBackend {
    pub store: Arc<Store>,
    pub env: Env,
    /// Agents that sign in as themselves, when the operator listed any.
    pub agents: Option<Arc<Agents>>,
    clients: Mutex<HashMap<String, Arc<jmap::Client>>>,
    /// The one person served, whose mailbox is read with an app password.
    owner: Option<Arc<Owner>>,
}

impl OAuthBackend {
    pub fn new(store: Arc<Store>, env: Env, agents: Option<Arc<Agents>>) -> Self {
        Self {
            store,
            env,
            agents,
            clients: Mutex::new(HashMap::new()),
            owner: None,
        }
    }

    pub fn with_owner(mut self, owner: Arc<Owner>) -> Self {
        self.owner = Some(owner);
        self
    }

    /// The owner's mailbox, opened with the app password after checking what it may do.
    pub async fn owner_account(&self, owner: &Owner) -> anyhow::Result<Account> {
        let cached = self.clients.lock().unwrap().get(&owner.email).cloned();
        let client = match cached {
            Some(c) => c,
            None => {
                let url = owner.session_url(&self.env).await?;
                let c = Arc::new(jmap::Client::new(
                    self.env.http.clone(),
                    self.env.net.clone(),
                    url,
                    Arc::new(StaticCredentials::basic(&owner.email, owner.password())),
                ));
                self.clients
                    .lock()
                    .unwrap()
                    .insert(owner.email.clone(), c.clone());
                c
            }
        };
        owner::check_permissions(&client.permissions().await?)?;
        let session = client.session().await?;
        if session.username.contains('@') && !owner.is(&session.username) {
            bail!("the app password belongs to another mailbox than the owner's");
        }
        Ok(Account {
            email: owner.email.clone(),
            client,
            is_default: true,
        })
    }

    /// Drops the cached client of an account after its owner re-authorized.
    pub fn forget(&self, account_id: &str) {
        self.clients.lock().unwrap().remove(account_id);
    }

    /// The mailbox with this address, if its owner allowed the agent there.
    pub async fn agent_account(
        &self,
        subject: &str,
        email: &str,
    ) -> anyhow::Result<Option<store::Account>> {
        let Some(agents) = self.agents.as_ref().filter(|a| a.find(subject).is_some()) else {
            return Ok(None);
        };
        let mut found = self
            .store
            .agent_accounts(agents.issuer(), subject, email)
            .await?;
        found.retain(|a| agents.trusts_mail_issuer(&a.issuer));
        if found.len() > 1 {
            tracing::warn!(mailbox = %email, "several of the agents' mail servers have this address: none is used");
            return Ok(None);
        }
        Ok(found.pop())
    }

    /// Whether the mail server still renews the sign-in behind a mailbox. Once it refuses, what
    /// the owner allowed there ends with the sign-in.
    pub async fn sign_in_lasts(&self, a: &store::Account) -> anyhow::Result<bool> {
        match self.client(a).await?.check_credentials().await {
            Err(e) if e.downcast_ref::<SignInEnded>().is_some() => {
                self.store.withdraw_all_agents(&a.id).await?;
                Ok(false)
            }
            // Anything else, such as a mail server that is down, is for the call itself to report.
            _ => Ok(true),
        }
    }

    /// Allows exactly these of the listed agents in a mailbox whose address its mail server gave.
    pub async fn set_allowed_agents(
        &self,
        account_id: &str,
        issuer: &str,
        email: &str,
        subjects: &[String],
    ) -> anyhow::Result<()> {
        let agents = self.agents.as_ref().context("no agents are configured")?;
        for a in agents.list() {
            if subjects.contains(&a.subject) {
                self.store
                    .allow_agent(
                        agents.issuer(),
                        &a.subject,
                        mail_issuer(issuer),
                        email,
                        account_id,
                    )
                    .await?;
            } else {
                self.store
                    .withdraw_agent(agents.issuer(), &a.subject, account_id)
                    .await?;
            }
        }
        Ok(())
    }

    async fn client(&self, a: &store::Account) -> anyhow::Result<Arc<jmap::Client>> {
        if let Some(c) = self.clients.lock().unwrap().get(&a.id) {
            return Ok(c.clone());
        }
        let h = self.store.host(&a.issuer, HOST_KIND).await?;
        let tokens = Arc::new(AccountTokens {
            store: self.store.clone(),
            account_id: a.id.clone(),
        });
        let creds = TokenSource::new(
            self.env.clone(),
            h.meta,
            h.registration,
            a.token.clone(),
            Some(tokens),
        );
        let c = Arc::new(jmap::Client::new(
            self.env.http.clone(),
            self.env.net.clone(),
            a.session_url.clone(),
            Arc::new(creds),
        ));
        self.clients.lock().unwrap().insert(a.id.clone(), c.clone());
        Ok(c)
    }
}

/// The stored token of one account.
struct AccountTokens {
    store: Arc<Store>,
    account_id: String,
}

impl mailauth::TokenStore for AccountTokens {
    fn load(&self) -> BoxFuture<'_, Option<mailauth::MailToken>> {
        Box::pin(async move {
            match self.store.account_token(&self.account_id).await {
                Ok(t) => t,
                Err(e) => {
                    tracing::warn!("reading the stored mail token: {e:#}");
                    None
                }
            }
        })
    }

    fn save<'a>(&'a self, t: &'a mailauth::MailToken) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            if let Err(e) = self.store.update_token(&self.account_id, t).await {
                tracing::error!("saving refreshed mail token: {e:#}");
            }
        })
    }
}

impl Backend for OAuthBackend {
    fn accounts<'a>(&'a self, user: &'a UserCtx) -> BoxFuture<'a, anyhow::Result<Vec<Account>>> {
        Box::pin(async move {
            if let Some(o) = &self.owner {
                // Only a sign-in as this owner counts, not one from before the owner was set.
                let issuer = self.store.user_issuer(&user.user_id).await?;
                if !issuer.is_some_and(|i| o.accepts(&i)) {
                    bail!("this sign-in is not the owner's: sign in again");
                }
                return Ok(vec![self.owner_account(o).await?]);
            }
            let mut out = Vec::new();
            for a in self.store.accounts(&user.user_id).await? {
                // An agent has the one mailbox it named, whatever else its owner connected.
                if user.agent.as_ref().is_some_and(|g| g.account_id != a.id) {
                    continue;
                }
                out.push(Account {
                    client: self.client(&a).await?,
                    email: a.email,
                    is_default: a.is_default,
                });
            }
            Ok(out)
        })
    }

    fn set_default<'a>(
        &'a self,
        user: &'a UserCtx,
        email: &'a str,
    ) -> BoxFuture<'a, anyhow::Result<()>> {
        Box::pin(async move {
            if let Some(o) = &self.owner {
                return if o.is(email) {
                    Ok(())
                } else {
                    Err(anyhow!("unknown account {email:?}"))
                };
            }
            if let Some(g) = &user.agent {
                // Its only mailbox is its default; the owner's own choice stays.
                return if email.eq_ignore_ascii_case(&g.mailbox) {
                    Ok(())
                } else {
                    Err(anyhow!("unknown account {email:?}"))
                };
            }
            self.store
                .set_default(&user.user_id, email)
                .await
                .map_err(|_| anyhow!("unknown account {email:?}"))
        })
    }

    fn attachment_link<'a>(
        &'a self,
        user: &'a UserCtx,
        acct: &'a Account,
        account_id: &'a str,
        att: &'a Attachment,
    ) -> BoxFuture<'a, anyhow::Result<String>> {
        Box::pin(async move { attachment_url(&self.store.keys, user, acct, account_id, att) })
    }

    fn allowed<'a>(&'a self, user: &'a UserCtx) -> BoxFuture<'a, anyhow::Result<bool>> {
        Box::pin(async move {
            let Some(g) = &user.agent else {
                return Ok(true);
            };
            let a = self.agent_account(&g.subject, &g.mailbox).await?;
            Ok(a.is_some_and(|a| a.id == g.account_id))
        })
    }
}

/// How large attachments are handed out in static mode.
pub enum LinkMode {
    /// Signed URL served by the HTTP server.
    Http,
    /// Private temporary file (stdio).
    TempFile(PathBuf),
}

/// One account configured by the operator.
pub struct StaticBackend {
    account: Account,
    keys: Keys,
    links: LinkMode,
}

impl StaticBackend {
    /// Discovers the server if needed and checks the credentials against the JMAP session.
    pub async fn connect(
        args: &StaticArgs,
        env: &Env,
        keys: Keys,
        links: LinkMode,
    ) -> anyhow::Result<Self> {
        let server = args
            .jmap_server
            .as_deref()
            .context("--jmap-server is required")?;
        let session_url = if server.contains('@') && !server.contains("://") {
            discover::session_url(&env.http, server).await?
        } else {
            env.net.check_url(server)?;
            server.to_string()
        };
        let creds: Arc<dyn jmap::Credentials> = match args.auth()? {
            StaticAuth::Basic { username, password } => {
                Arc::new(StaticCredentials::basic(&username, &password))
            }
            StaticAuth::Bearer(t) => Arc::new(StaticCredentials::bearer(&t)?),
        };
        let client = Arc::new(jmap::Client::new(
            env.http.clone(),
            env.net.clone(),
            session_url.clone(),
            creds,
        ));
        let session = client
            .session()
            .await
            .with_context(|| format!("connecting to {session_url}"))?;
        client.mail_account().await?;
        if LOCKED {
            owner::check_permissions(&client.permissions().await?)?;
        }
        let email = match (&args.jmap_email, &args.jmap_username) {
            (Some(e), _) => e.clone(),
            _ if session.username.contains('@') => session.username.clone(),
            (None, Some(u)) if u.contains('@') => u.clone(),
            _ if !session.username.is_empty() => session.username.clone(),
            _ => bail!("cannot tell the email address of the account: pass --jmap-email"),
        };
        tracing::info!(%session_url, account = %email, "static JMAP account connected");
        Ok(Self {
            account: Account {
                email: email.to_lowercase(),
                client,
                is_default: true,
            },
            keys,
            links,
        })
    }
}

impl Backend for StaticBackend {
    fn accounts<'a>(&'a self, _user: &'a UserCtx) -> BoxFuture<'a, anyhow::Result<Vec<Account>>> {
        Box::pin(async move {
            if LOCKED {
                owner::check_permissions(&self.account.client.permissions().await?)?;
            }
            Ok(vec![self.account.clone()])
        })
    }

    fn set_default<'a>(
        &'a self,
        _user: &'a UserCtx,
        email: &'a str,
    ) -> BoxFuture<'a, anyhow::Result<()>> {
        let ok = email.eq_ignore_ascii_case(&self.account.email);
        Box::pin(std::future::ready(if ok {
            Ok(())
        } else {
            Err(anyhow!("unknown account {email:?}"))
        }))
    }

    fn attachment_link<'a>(
        &'a self,
        user: &'a UserCtx,
        acct: &'a Account,
        account_id: &'a str,
        att: &'a Attachment,
    ) -> BoxFuture<'a, anyhow::Result<String>> {
        Box::pin(async move {
            match &self.links {
                LinkMode::Http => attachment_url(&self.keys, user, acct, account_id, att),
                LinkMode::TempFile(dir) => save_temp(dir, acct, account_id, att).await,
            }
        })
    }
}

/// Downloads an attachment into a private file and returns its path.
async fn save_temp(
    dir: &std::path::Path,
    acct: &Account,
    account_id: &str,
    att: &Attachment,
) -> anyhow::Result<String> {
    use futures::StreamExt;
    use tokio::io::AsyncWriteExt;
    tokio::fs::create_dir_all(dir).await?;
    let safe: String = att
        .name
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || ".-_ ".contains(c) {
                c
            } else {
                '_'
            }
        })
        .collect::<String>()
        .trim_start_matches('.')
        .to_string();
    let file = tempfile::Builder::new()
        .prefix("att-")
        .suffix(&format!(
            "-{}",
            if safe.is_empty() {
                "attachment".into()
            } else {
                safe
            }
        ))
        .tempfile_in(dir)?;
    let (_, path) = file.keep()?;
    let resp = acct
        .client
        .download(account_id, &att.id, &att.name, &att.content_type)
        .await?;
    let mut out = tokio::fs::File::create(&path).await?;
    let mut stream = resp.bytes_stream();
    while let Some(chunk) = stream.next().await {
        out.write_all(&chunk?).await?;
    }
    out.flush().await?;
    Ok(path.display().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attachment_tokens() {
        let keys = Keys::new([7u8; 32]);
        let user = UserCtx {
            user_id: "u1".into(),
            base_url: Some("https://mcp.example.com/".into()),
            agent: None,
        };
        let acct = Account {
            email: "a@example.com".into(),
            client: Arc::new(jmap::Client::new(
                reqwest::Client::new(),
                Default::default(),
                "https://x/".into(),
                Arc::new(StaticCredentials::basic("u", "p")),
            )),
            is_default: true,
        };
        let att = Attachment {
            id: "B1".into(),
            name: "f.pdf".into(),
            content_type: "application/pdf".into(),
            size: 3,
        };
        let url = attachment_url(&keys, &user, &acct, "acc1", &att).unwrap();
        let token = url
            .strip_prefix("https://mcp.example.com/attachments/")
            .unwrap();
        let c = verify_attachment(&keys, token).unwrap();
        assert_eq!(
            (c.user.as_str(), c.blob.as_str(), c.account.as_str()),
            ("u1", "B1", "acc1")
        );
        assert!(verify_attachment(&Keys::new([8u8; 32]), token).is_none());
        let (p, s) = token.split_once('.').unwrap();
        assert!(verify_attachment(&keys, &format!("{p}x.{s}")).is_none());
    }
}
