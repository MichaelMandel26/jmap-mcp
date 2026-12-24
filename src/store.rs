//! Bridge state in SQLite or PostgreSQL ([`crate::db`]), with secrets encrypted by AES-256-GCM.
//!
//! A 32-byte master key (in the data directory) derives every other key with HKDF-SHA256:
//! the database encryption key, the token hashing key, the attachment URL key and so on.
//! Issued tokens and codes are stored only as keyed hashes.

use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    time::Duration,
};

use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use anyhow::{Context, anyhow, bail};
use base64::{Engine, engine::general_purpose::STANDARD, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, Mac};
use rand::RngCore;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::Sha256;

use crate::{
    db::{Db, Row, Target, params},
    mailauth::{MailToken, Meta, Registration},
};

/// Errors callers act upon.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("not found")]
    NotFound,
    #[error("refresh token or code reuse")]
    TokenReuse,
}

pub fn is_not_found(e: &anyhow::Error) -> bool {
    matches!(e.downcast_ref::<StoreError>(), Some(StoreError::NotFound))
}

/// Derives purpose-specific keys from the master key.
#[derive(Clone)]
pub struct Keys {
    master: [u8; 32],
}

impl Keys {
    pub fn new(master: [u8; 32]) -> Self {
        Self { master }
    }

    /// Derives a 32-byte key for a purpose.
    pub fn key(&self, purpose: &str) -> [u8; 32] {
        let hk = hkdf::Hkdf::<Sha256>::new(None, &self.master);
        let mut out = [0u8; 32];
        hk.expand(format!("jmap-mcp {purpose}").as_bytes(), &mut out)
            .expect("32 bytes is a valid HKDF length");
        out
    }

    /// HMAC-SHA256 of data with a derived key, base64url.
    pub fn sign(&self, purpose: &str, data: &[u8]) -> String {
        let mut m =
            <Hmac<Sha256> as Mac>::new_from_slice(&self.key(purpose)).expect("any key length");
        m.update(data);
        URL_SAFE_NO_PAD.encode(m.finalize().into_bytes())
    }

    /// Verifies a signature produced by [`Keys::sign`] in constant time.
    pub fn verify(&self, purpose: &str, data: &[u8], sig: &str) -> bool {
        use subtle::ConstantTimeEq;
        self.sign(purpose, data)
            .as_bytes()
            .ct_eq(sig.as_bytes())
            .into()
    }
}

/// Loads the master key of dir, or generates it (mode 0600) on first start.
pub fn master_key(dir: &Path) -> anyhow::Result<([u8; 32], PathBuf)> {
    fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
    let path = dir.join("master.key");
    match fs::read_to_string(&path) {
        Ok(s) => {
            let k = STANDARD.decode(s.trim()).ok().filter(|k| k.len() == 32);
            let k = k.ok_or_else(|| anyhow!("invalid master key in {}", path.display()))?;
            Ok((k.try_into().unwrap(), path))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let mut k = [0u8; 32];
            rand::rngs::OsRng.fill_bytes(&mut k);
            let mut opts = fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut f = opts
                .open(&path)
                .with_context(|| format!("creating {}", path.display()))?;
            writeln!(f, "{}", STANDARD.encode(k))?;
            Ok((k, path))
        }
        Err(e) => Err(e.into()),
    }
}

/// Parses a master key given in configuration: 32 bytes as base64 (standard or URL-safe) or hex.
pub fn parse_master_key(s: &str) -> anyhow::Result<[u8; 32]> {
    let s = s.trim();
    let bytes = STANDARD
        .decode(s)
        .or_else(|_| URL_SAFE_NO_PAD.decode(s.trim_end_matches('=')))
        .ok()
        .filter(|b| b.len() == 32)
        .or_else(|| hex::decode(s).ok().filter(|b| b.len() == 32));
    bytes
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| anyhow!("invalid master key: give 32 bytes as base64 or hex (for example from `openssl rand -base64 32`)"))
}

/// A URL-safe random string with a prefix.
pub fn random_token(prefix: &str) -> String {
    let mut b = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut b);
    format!("{prefix}{}", URL_SAFE_NO_PAD.encode(b))
}

fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

fn norm_email(e: &str) -> String {
    e.trim().to_lowercase()
}

/// The bridge database.
pub struct Store {
    db: Db,
    aead: Aes256Gcm,
    pub keys: Keys,
}

/// A discovered authorization server and this bridge's registration there.
#[derive(Debug, Clone)]
pub struct Host {
    pub meta: Meta,
    pub registration: Registration,
}

/// A connected mail account with its mail-server token.
#[derive(Debug, Clone)]
pub struct Account {
    pub id: String,
    pub user_id: String,
    pub email: String,
    pub issuer: String,
    pub session_url: String,
    pub token: MailToken,
    pub is_default: bool,
}

/// An MCP client registered at the bridge (RFC 7591).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Client {
    pub client_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub client_name: String,
    pub redirect_uris: Vec<String>,
    #[serde(rename = "token_endpoint_auth_method")]
    pub auth_method: String,
    #[serde(skip)]
    pub secret_hash: String,
}

/// What an authorization code or token stands for.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[allow(dead_code)] // deserialized for completeness
pub struct Grant {
    pub user_id: String,
    pub client_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub redirect_uri: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub code_challenge: String,
    pub resource: String,
    pub scope: String,
    #[serde(skip)]
    pub expires_at: i64,
    #[serde(skip)]
    pub family: String,
}

pub const ACCESS_TOKEN: &str = "access";
pub const REFRESH_TOKEN: &str = "refresh";
const USED_REFRESH: &str = "refresh_used";

/// The user of static-credential mode.
pub const LOCAL_USER: &str = "local";

impl Store {
    /// Opens (creating and migrating) the database and checks that it was set up with the same
    /// master key.
    pub async fn open(target: &Target, master: [u8; 32]) -> anyhow::Result<Self> {
        let db = Db::open(target).await?;
        let keys = Keys::new(master);
        let aead = Aes256Gcm::new_from_slice(&keys.key("db-encryption")).expect("32-byte key");
        let s = Self { db, aead, keys };
        s.check_key().await?;
        Ok(s)
    }

    /// Every instance sharing a database must use the same master key: tokens sealed with
    /// another key could not be read.
    async fn check_key(&self) -> anyhow::Result<()> {
        let check = self.keys.sign("key-check", b"jmap-mcp");
        self.db
            .exec(
                "INSERT INTO settings (name, value) VALUES ('key_check', $1) ON CONFLICT (name) DO NOTHING",
                params![&check],
            )
            .await?;
        let stored = self
            .db
            .opt("SELECT value FROM settings WHERE name = 'key_check'", &[])
            .await?
            .context("db: key check missing")?
            .text(0)?;
        if stored != check {
            bail!(
                "the master key is not the one this database was set up with: give every instance the same key \
                 (JMAP_MCP_MASTER_KEY, or master.key in the data directory)"
            );
        }
        Ok(())
    }

    /// Keyed hash of a secret, used to store issued tokens and codes.
    pub fn hash(&self, secret: &str) -> String {
        let mut m = <Hmac<Sha256> as Mac>::new_from_slice(&self.keys.key("token-hash"))
            .expect("any key length");
        m.update(secret.as_bytes());
        hex::encode(m.finalize().into_bytes())
    }

    /// Encrypts v as JSON, bound to aad.
    pub fn seal<T: Serialize>(&self, aad: &str, v: &T) -> anyhow::Result<Vec<u8>> {
        let plain = serde_json::to_vec(v)?;
        let mut nonce = [0u8; 12];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let ct = self
            .aead
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &plain,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| anyhow!("store: encryption failed"))?;
        let mut out = nonce.to_vec();
        out.extend(ct);
        Ok(out)
    }

    /// Decrypts what [`Store::seal`] produced with the same aad.
    pub fn unseal<T: DeserializeOwned>(&self, aad: &str, data: &[u8]) -> anyhow::Result<T> {
        if data.len() < 12 {
            bail!("store: ciphertext too short");
        }
        let plain = self
            .aead
            .decrypt(
                Nonce::from_slice(&data[..12]),
                Payload {
                    msg: &data[12..],
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| anyhow!("store: cannot decrypt (was the master key replaced?)"))?;
        Ok(serde_json::from_slice(&plain)?)
    }

    /// The saved state (JSON) of a whats_new checkpoint.
    pub async fn checkpoint(
        &self,
        user_id: &str,
        account: &str,
        name: &str,
    ) -> anyhow::Result<Option<String>> {
        self.db
            .opt(
                "SELECT data FROM checkpoints WHERE user_id = $1 AND account = $2 AND name = $3",
                params![user_id, norm_email(account), name],
            )
            .await?
            .map(|r| r.text(0))
            .transpose()
    }

    /// Saves the state of a whats_new checkpoint.
    pub async fn save_checkpoint(
        &self,
        user_id: &str,
        account: &str,
        name: &str,
        data: &str,
    ) -> anyhow::Result<()> {
        self.db
            .exec(
                "INSERT INTO checkpoints (user_id, account, name, data, updated_at) VALUES ($1, $2, $3, $4, $5)
                 ON CONFLICT (user_id, account, name) DO UPDATE SET data = excluded.data, updated_at = excluded.updated_at",
                params![user_id, norm_email(account), name, data, now()],
            )
            .await?;
        Ok(())
    }

    /// Deletes expired codes, requests and tokens.
    pub async fn purge(&self) -> anyhow::Result<()> {
        let t = now();
        for q in [
            "DELETE FROM auth_requests WHERE expires_at < $1",
            "DELETE FROM auth_codes WHERE expires_at < $1",
            "DELETE FROM tokens WHERE expires_at < $1",
        ] {
            self.db.exec(q, params![t]).await?;
        }
        Ok(())
    }

    // ----- users -----

    /// Returns the id of the user identified by (issuer, subject), creating it if needed.
    pub async fn upsert_user(&self, issuer: &str, subject: &str) -> anyhow::Result<String> {
        let id = if issuer.is_empty() && subject == LOCAL_USER {
            LOCAL_USER.to_string()
        } else {
            random_token("u_")
        };
        self.db
            .exec(
                "INSERT INTO users (id, issuer, subject, created_at) VALUES ($1, $2, $3, $4) ON CONFLICT (issuer, subject) DO NOTHING",
                params![id, issuer, subject, now()],
            )
            .await?;
        self.db
            .opt(
                "SELECT id FROM users WHERE issuer = $1 AND subject = $2",
                params![issuer, subject],
            )
            .await?
            .context("db: user missing after insert")?
            .text(0)
    }

    /// The issuer a user signed in at, as given to [`Store::upsert_user`].
    pub async fn user_issuer(&self, id: &str) -> anyhow::Result<Option<String>> {
        self.db
            .opt("SELECT issuer FROM users WHERE id = $1", params![id])
            .await?
            .map(|r| r.text(0))
            .transpose()
    }

    pub async fn user_exists(&self, id: &str) -> bool {
        self.db
            .opt("SELECT 1 FROM users WHERE id = $1", params![id])
            .await
            .ok()
            .flatten()
            .is_some()
    }

    // ----- hosts -----

    /// Returns the stored registration at an authorization server; kind separates redirect URI sets.
    pub async fn host(&self, issuer: &str, kind: &str) -> anyhow::Result<Host> {
        let row = self
            .db
            .opt(
                "SELECT metadata, registration FROM hosts WHERE issuer = $1 AND kind = $2",
                params![issuer, kind],
            )
            .await?
            .ok_or(StoreError::NotFound)?;
        Ok(Host {
            meta: serde_json::from_str(&row.text(0)?)?,
            registration: self.unseal(&format!("host:{issuer}:{kind}"), &row.blob(1)?)?,
        })
    }

    pub async fn save_host(&self, issuer: &str, kind: &str, h: &Host) -> anyhow::Result<()> {
        let meta = serde_json::to_string(&h.meta)?;
        let reg = self.seal(&format!("host:{issuer}:{kind}"), &h.registration)?;
        self.db
            .exec(
                "INSERT INTO hosts (issuer, kind, metadata, registration, updated_at) VALUES ($1, $2, $3, $4, $5)
                 ON CONFLICT (issuer, kind) DO UPDATE SET metadata = excluded.metadata, registration = excluded.registration, updated_at = excluded.updated_at",
                params![issuer, kind, meta, reg, now()],
            )
            .await?;
        Ok(())
    }

    /// Lists the issuers whose registration was entered by the operator.
    pub async fn static_hosts(&self, kind: &str) -> anyhow::Result<Vec<String>> {
        let rows = self
            .db
            .query(
                "SELECT issuer, registration FROM hosts WHERE kind = $1 ORDER BY issuer",
                params![kind],
            )
            .await?;
        let mut out = Vec::new();
        for r in rows {
            let issuer = r.text(0)?;
            let reg: Option<Registration> = self
                .unseal(&format!("host:{issuer}:{kind}"), &r.blob(1)?)
                .ok();
            if reg.is_some_and(|r| r.is_static) {
                out.push(issuer);
            }
        }
        Ok(out)
    }

    // ----- accounts -----

    /// Lists the accounts of a user; accounts whose token cannot be decrypted are skipped.
    pub async fn accounts(&self, user_id: &str) -> anyhow::Result<Vec<Account>> {
        let rows = self
            .db
            .query(
                "SELECT id, user_id, email, issuer, session_url, token, is_default FROM accounts WHERE user_id = $1 ORDER BY created_at, email",
                params![user_id],
            )
            .await?;
        self.read_accounts(rows)
    }

    /// Accounts from (id, user_id, email, issuer, session_url, token, is_default); those whose
    /// token cannot be decrypted are skipped.
    fn read_accounts(&self, rows: Vec<Row>) -> anyhow::Result<Vec<Account>> {
        let mut out = Vec::new();
        for r in rows {
            let id = r.text(0)?;
            let Ok(token) = self.unseal(&format!("account:{id}"), &r.blob(5)?) else {
                continue;
            };
            out.push(Account {
                user_id: r.text(1)?,
                email: r.text(2)?,
                issuer: r.text(3)?,
                session_url: r.text(4)?,
                token,
                is_default: r.int(6)? != 0,
                id,
            });
        }
        Ok(out)
    }

    /// Creates or replaces the account (user, email) and returns its id.
    pub async fn save_account(&self, a: &Account) -> anyhow::Result<String> {
        let email = norm_email(&a.email);
        let existing = self
            .db
            .opt(
                "SELECT id FROM accounts WHERE user_id = $1 AND email = $2",
                params![&a.user_id, &email],
            )
            .await?;
        let id = match existing {
            Some(r) => r.text(0)?,
            None => random_token("a_"),
        };
        let tok = self.seal(&format!("account:{id}"), &a.token)?;
        self.db
            .exec(
                "INSERT INTO accounts (id, user_id, email, issuer, session_url, token, created_at, updated_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $7)
                 ON CONFLICT (id) DO UPDATE SET issuer = excluded.issuer, session_url = excluded.session_url, token = excluded.token, updated_at = excluded.updated_at",
                params![&id, &a.user_id, email, &a.issuer, &a.session_url, tok, now()],
            )
            .await?;
        Ok(id)
    }

    /// The stored token of an account.
    pub async fn account_token(&self, account_id: &str) -> anyhow::Result<Option<MailToken>> {
        match self
            .db
            .opt(
                "SELECT token FROM accounts WHERE id = $1",
                params![account_id],
            )
            .await?
        {
            Some(r) => Ok(Some(
                self.unseal(&format!("account:{account_id}"), &r.blob(0)?)?,
            )),
            None => Ok(None),
        }
    }

    /// Replaces the stored token of an account after a refresh.
    pub async fn update_token(&self, account_id: &str, t: &MailToken) -> anyhow::Result<()> {
        let tok = self.seal(&format!("account:{account_id}"), t)?;
        self.db
            .exec(
                "UPDATE accounts SET token = $1, updated_at = $2 WHERE id = $3",
                params![tok, now(), account_id],
            )
            .await?;
        Ok(())
    }

    /// Marks one account of the user as the default (one statement, so atomic).
    pub async fn set_default(&self, user_id: &str, email: &str) -> anyhow::Result<()> {
        let n = self
            .db
            .exec(
                "UPDATE accounts SET is_default = CASE WHEN email = $2 THEN 1 ELSE 0 END
                 WHERE user_id = $1 AND EXISTS (SELECT 1 FROM accounts a WHERE a.user_id = $1 AND a.email = $2)",
                params![user_id, norm_email(email)],
            )
            .await?;
        if n == 0 {
            return Err(StoreError::NotFound.into());
        }
        Ok(())
    }

    // ----- agents allowed in a mailbox -----

    /// The accounts with this address whose owner allowed the agent, at most one for each mail
    /// server.
    pub async fn agent_accounts(
        &self,
        agent_issuer: &str,
        agent_subject: &str,
        email: &str,
    ) -> anyhow::Result<Vec<Account>> {
        let rows = self
            .db
            .query(
                "SELECT a.id, a.user_id, a.email, a.issuer, a.session_url, a.token, a.is_default
                 FROM agent_permissions p JOIN accounts a ON a.id = p.account_id
                 WHERE p.agent_issuer = $1 AND p.agent_subject = $2 AND p.email = $3",
                params![agent_issuer, agent_subject, norm_email(email)],
            )
            .await?;
        self.read_accounts(rows)
    }

    /// The subjects of the agents allowed in an account.
    pub async fn allowed_agents(
        &self,
        agent_issuer: &str,
        account_id: &str,
    ) -> anyhow::Result<Vec<String>> {
        self.db
            .query(
                "SELECT agent_subject FROM agent_permissions WHERE agent_issuer = $1 AND account_id = $2",
                params![agent_issuer, account_id],
            )
            .await?
            .iter()
            .map(|r| r.text(0))
            .collect()
    }

    /// Allows an agent in an account. The address must be the one the mail server gave for it.
    pub async fn allow_agent(
        &self,
        agent_issuer: &str,
        agent_subject: &str,
        mail_issuer: &str,
        email: &str,
        account_id: &str,
    ) -> anyhow::Result<()> {
        self.db
            .exec(
                "INSERT INTO agent_permissions (agent_issuer, agent_subject, mail_issuer, email, account_id, created_at) VALUES ($1, $2, $3, $4, $5, $6)
                 ON CONFLICT (agent_issuer, agent_subject, mail_issuer, email) DO UPDATE SET account_id = excluded.account_id, created_at = excluded.created_at",
                params![
                    agent_issuer,
                    agent_subject,
                    mail_issuer,
                    norm_email(email),
                    account_id,
                    now()
                ],
            )
            .await?;
        Ok(())
    }

    pub async fn withdraw_agent(
        &self,
        agent_issuer: &str,
        agent_subject: &str,
        account_id: &str,
    ) -> anyhow::Result<()> {
        self.db
            .exec(
                "DELETE FROM agent_permissions WHERE agent_issuer = $1 AND agent_subject = $2 AND account_id = $3",
                params![agent_issuer, agent_subject, account_id],
            )
            .await?;
        Ok(())
    }

    /// Withdraws every agent from an account.
    pub async fn withdraw_all_agents(&self, account_id: &str) -> anyhow::Result<()> {
        self.db
            .exec(
                "DELETE FROM agent_permissions WHERE account_id = $1",
                params![account_id],
            )
            .await?;
        Ok(())
    }

    /// The mail server just gave this address for this account. If it once belonged to another
    /// account, what that one's owner allowed no longer holds for it.
    pub async fn address_belongs_to(
        &self,
        mail_issuer: &str,
        email: &str,
        account_id: &str,
    ) -> anyhow::Result<()> {
        self.db
            .exec(
                "DELETE FROM agent_permissions WHERE mail_issuer = $1 AND email = $2 AND account_id <> $3",
                params![mail_issuer, norm_email(email), account_id],
            )
            .await?;
        Ok(())
    }

    // ----- MCP clients -----

    pub async fn save_client(&self, c: &Client) -> anyhow::Result<()> {
        let meta = serde_json::to_string(c)?;
        self.db
            .exec(
                "INSERT INTO mcp_clients (client_id, secret_hash, metadata, created_at) VALUES ($1, $2, $3, $4)",
                params![&c.client_id, &c.secret_hash, meta, now()],
            )
            .await?;
        Ok(())
    }

    pub async fn client(&self, id: &str) -> anyhow::Result<Client> {
        let row = self
            .db
            .opt(
                "SELECT secret_hash, metadata FROM mcp_clients WHERE client_id = $1",
                params![id],
            )
            .await?
            .ok_or(StoreError::NotFound)?;
        let mut c: Client = serde_json::from_str(&row.text(1)?)?;
        c.secret_hash = row.text(0)?;
        Ok(c)
    }

    // ----- pending authorization requests -----

    /// Stores (or replaces) an encrypted pending authorization request.
    pub async fn save_auth_request<T: Serialize>(
        &self,
        id: &str,
        v: &T,
        ttl: Duration,
    ) -> anyhow::Result<()> {
        let data = self.seal(&format!("authreq:{id}"), v)?;
        self.db
            .exec(
                "INSERT INTO auth_requests (id, data, expires_at) VALUES ($1, $2, $3) ON CONFLICT (id) DO UPDATE SET data = excluded.data",
                params![id, data, now() + ttl.as_secs() as i64],
            )
            .await?;
        Ok(())
    }

    /// Loads a pending authorization request; with consume it is deleted (once).
    pub async fn auth_request<T: DeserializeOwned>(
        &self,
        id: &str,
        consume: bool,
    ) -> anyhow::Result<T> {
        let sql = if consume {
            "DELETE FROM auth_requests WHERE id = $1 AND expires_at >= $2 RETURNING data"
        } else {
            "SELECT data FROM auth_requests WHERE id = $1 AND expires_at >= $2"
        };
        let row = self
            .db
            .opt(sql, params![id, now()])
            .await?
            .ok_or(StoreError::NotFound)?;
        self.unseal(&format!("authreq:{id}"), &row.blob(0)?)
    }

    // ----- codes and tokens -----

    pub async fn save_code(&self, code: &str, g: &Grant, ttl: Duration) -> anyhow::Result<()> {
        let data = serde_json::to_string(g)?;
        self.db
            .exec(
                "INSERT INTO auth_codes (code_hash, user_id, data, expires_at) VALUES ($1, $2, $3, $4)",
                params![self.hash(code), &g.user_id, data, now() + ttl.as_secs() as i64],
            )
            .await?;
        Ok(())
    }

    /// Redeems an authorization code once. The code is kept until it expires: presenting it again
    /// revokes the tokens issued from it (RFC 9700 §4.5) and returns [`StoreError::TokenReuse`].
    pub async fn consume_code(&self, code: &str) -> anyhow::Result<Grant> {
        let h = self.hash(code);
        let family = random_token("");
        // Claiming the code is one statement: of two concurrent redemptions, one wins.
        if let Some(r) = self
            .db
            .opt(
                "UPDATE auth_codes SET family = $1 WHERE code_hash = $2 AND family = '' AND expires_at >= $3 RETURNING data",
                params![&family, &h, now()],
            )
            .await?
        {
            let mut g: Grant = serde_json::from_str(&r.text(0)?)?;
            g.family = family;
            return Ok(g);
        }
        let used = self
            .db
            .opt(
                "SELECT family FROM auth_codes WHERE code_hash = $1 AND expires_at >= $2 AND family != ''",
                params![&h, now()],
            )
            .await?;
        match used {
            Some(r) => {
                self.db
                    .exec("DELETE FROM tokens WHERE family = $1", params![r.text(0)?])
                    .await?;
                Err(StoreError::TokenReuse.into())
            }
            None => Err(StoreError::NotFound.into()),
        }
    }

    pub async fn save_token(
        &self,
        token: &str,
        kind: &str,
        g: &Grant,
        ttl: Duration,
    ) -> anyhow::Result<()> {
        self.db
            .exec(
                "INSERT INTO tokens (token_hash, kind, user_id, client_id, resource, scope, family, expires_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
                params![
                    self.hash(token),
                    kind,
                    &g.user_id,
                    &g.client_id,
                    &g.resource,
                    &g.scope,
                    &g.family,
                    now() + ttl.as_secs() as i64
                ],
            )
            .await?;
        Ok(())
    }

    /// Returns a valid token of the given kind.
    pub async fn token(&self, token: &str, kind: &str) -> anyhow::Result<Grant> {
        let r = self
            .db
            .opt(
                "SELECT user_id, client_id, resource, scope, family, expires_at FROM tokens WHERE token_hash = $1 AND kind = $2 AND expires_at >= $3",
                params![self.hash(token), kind, now()],
            )
            .await?
            .ok_or(StoreError::NotFound)?;
        grant(&r)
    }

    /// Marks a refresh token of client_id as used and returns its grant. Presenting an already
    /// rotated token revokes every token of its family (RFC 9700 §4.14.2).
    pub async fn rotate_refresh(&self, token: &str, client_id: &str) -> anyhow::Result<Grant> {
        let h = self.hash(token);
        if let Some(r) = self
            .db
            .opt(
                "UPDATE tokens SET kind = $1 WHERE token_hash = $2 AND kind = $3 AND client_id = $4 AND expires_at >= $5
                 RETURNING user_id, client_id, resource, scope, family, expires_at",
                params![USED_REFRESH, &h, REFRESH_TOKEN, client_id, now()],
            )
            .await?
        {
            return grant(&r);
        }
        let used = self
            .db
            .opt(
                "SELECT family FROM tokens WHERE token_hash = $1 AND kind = $2 AND client_id = $3 AND expires_at >= $4",
                params![&h, USED_REFRESH, client_id, now()],
            )
            .await?;
        match used {
            Some(r) => {
                self.db
                    .exec("DELETE FROM tokens WHERE family = $1", params![r.text(0)?])
                    .await?;
                Err(StoreError::TokenReuse.into())
            }
            None => Err(StoreError::NotFound.into()),
        }
    }

    /// Deletes a token of client_id; revoking a refresh token revokes its whole family.
    pub async fn revoke_token(&self, token: &str, client_id: &str) -> anyhow::Result<()> {
        let h = self.hash(token);
        let row = self
            .db
            .opt(
                "SELECT family, kind FROM tokens WHERE token_hash = $1 AND client_id = $2",
                params![&h, client_id],
            )
            .await?;
        match row {
            None => {}
            Some(r) if r.text(1)? == ACCESS_TOKEN => {
                self.db
                    .exec("DELETE FROM tokens WHERE token_hash = $1", params![&h])
                    .await?;
            }
            Some(r) => {
                self.db
                    .exec("DELETE FROM tokens WHERE family = $1", params![r.text(0)?])
                    .await?;
            }
        }
        Ok(())
    }
}

/// A grant from (user_id, client_id, resource, scope, family, expires_at).
fn grant(r: &Row) -> anyhow::Result<Grant> {
    Ok(Grant {
        user_id: r.text(0)?,
        client_id: r.text(1)?,
        resource: r.text(2)?,
        scope: r.text(3)?,
        family: r.text(4)?,
        expires_at: r.int(5)?,
        ..Default::default()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The stores to test: SQLite, and PostgreSQL in a fresh schema when
    /// JMAP_MCP_TEST_DATABASE_URL is set.
    async fn stores() -> Vec<(Option<tempfile::TempDir>, Store)> {
        let dir = tempfile::tempdir().unwrap();
        let (k, _) = master_key(dir.path()).unwrap();
        let mut out = vec![(
            None,
            Store::open(&Target::Sqlite(dir.path().into()), k)
                .await
                .unwrap(),
        )];
        if let Ok(url) = std::env::var("JMAP_MCP_TEST_DATABASE_URL") {
            let schema = format!("t_{}", hex::encode(rand::random::<[u8; 6]>()));
            let (c, conn) = tokio_postgres::connect(&url, tokio_postgres::NoTls)
                .await
                .unwrap();
            tokio::spawn(conn);
            c.batch_execute(&format!("CREATE SCHEMA {schema}"))
                .await
                .unwrap();
            let sep = if url.contains('?') { '&' } else { '?' };
            let url = format!("{url}{sep}options=-c%20search_path%3D{schema}");
            out.push((
                None,
                Store::open(&Target::Postgres { url, ca_file: None }, k)
                    .await
                    .unwrap(),
            ));
        }
        out[0].0 = Some(dir);
        out
    }

    #[test]
    fn master_key_is_stable() {
        let dir = tempfile::tempdir().unwrap();
        let (a, _) = master_key(dir.path()).unwrap();
        let (b, _) = master_key(dir.path()).unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn master_key_parsing() {
        let k = [7u8; 32];
        assert_eq!(parse_master_key(&STANDARD.encode(k)).unwrap(), k);
        assert_eq!(
            parse_master_key(&format!(" {}\n", URL_SAFE_NO_PAD.encode(k))).unwrap(),
            k
        );
        assert_eq!(parse_master_key(&hex::encode(k)).unwrap(), k);
        assert!(parse_master_key("short").is_err());
    }

    #[tokio::test]
    async fn seal_roundtrip_and_aad() {
        for (_d, s) in stores().await {
            let ct = s.seal("a", &"secret").unwrap();
            assert_eq!(s.unseal::<String>("a", &ct).unwrap(), "secret");
            assert!(s.unseal::<String>("b", &ct).is_err());
        }
    }

    #[tokio::test]
    async fn other_master_key_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let t = Target::Sqlite(dir.path().into());
        Store::open(&t, [1; 32]).await.unwrap();
        assert!(Store::open(&t, [1; 32]).await.is_ok());
        let err = Store::open(&t, [2; 32]).await.err().unwrap();
        assert!(err.to_string().contains("master key"), "{err}");
    }

    #[tokio::test]
    async fn accounts_and_default() {
        for (_d, s) in stores().await {
            let u = s
                .upsert_user("https://auth.example.com", "sub1")
                .await
                .unwrap();
            assert_eq!(
                s.upsert_user("https://auth.example.com", "sub1")
                    .await
                    .unwrap(),
                u
            );
            assert!(s.user_exists(&u).await);
            assert!(!s.user_exists("u_nobody").await);
            let tok = MailToken {
                access_token: "at".into(),
                ..Default::default()
            };
            for e in ["A@example.com", "b@example.com"] {
                s.save_account(&Account {
                    id: String::new(),
                    user_id: u.clone(),
                    email: e.into(),
                    issuer: "https://auth.example.com".into(),
                    session_url: "https://mail.example.com/jmap/session".into(),
                    token: tok.clone(),
                    is_default: false,
                })
                .await
                .unwrap();
            }
            s.set_default(&u, "B@example.com").await.unwrap();
            let accts = s.accounts(&u).await.unwrap();
            assert_eq!(accts.len(), 2);
            assert_eq!(accts[0].email, "a@example.com");
            assert_eq!(accts[0].token.access_token, "at");
            assert!(accts[1].is_default && !accts[0].is_default);
            assert!(s.set_default(&u, "nobody@example.com").await.is_err());
            assert!(s.accounts(&u).await.unwrap()[1].is_default);
            let id = accts[0].id.clone();
            s.update_token(
                &id,
                &MailToken {
                    access_token: "new".into(),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
            assert_eq!(s.accounts(&u).await.unwrap()[0].token.access_token, "new");
        }
    }

    #[tokio::test]
    async fn agent_permissions() {
        const ID: &str = "https://id.example.com";
        const MAIL: &str = "https://mail.example.com";
        for (_d, s) in stores().await {
            let mut ids = Vec::new();
            for (issuer, sub, email) in [
                (MAIL, "anna", "anna@example.com"),
                (MAIL, "ben", "ben@example.com"),
                ("https://other.example", "x", "anna@example.com"),
            ] {
                let user_id = s.upsert_user(issuer, sub).await.unwrap();
                let a = Account {
                    id: String::new(),
                    user_id,
                    email: email.into(),
                    issuer: issuer.into(),
                    session_url: format!("{issuer}/jmap/session"),
                    token: MailToken::default(),
                    is_default: false,
                };
                ids.push(s.save_account(&a).await.unwrap());
            }
            let [anna, ben, other] = &ids[..] else {
                unreachable!()
            };
            let found = async |issuer: &str, agent: &str, email: &str| {
                let a = s.agent_accounts(issuer, agent, email).await.unwrap();
                a.into_iter().map(|a| a.id).collect::<Vec<_>>()
            };
            // Connecting a mailbox allows nothing.
            assert!(found(ID, "a1", "anna@example.com").await.is_empty());
            for _ in 0..2 {
                s.allow_agent(ID, "a1", MAIL, "Anna@example.com", anna)
                    .await
                    .unwrap();
            }
            assert_eq!(found(ID, "a1", "ANNA@example.com").await, [anna.as_str()]);
            assert!(found(ID, "a1", "ben@example.com").await.is_empty());
            assert!(found(ID, "a2", "anna@example.com").await.is_empty());
            assert!(
                found("https://id2", "a1", "anna@example.com")
                    .await
                    .is_empty()
            );
            assert_eq!(s.allowed_agents(ID, anna).await.unwrap(), ["a1"]);
            assert!(s.allowed_agents(ID, ben).await.unwrap().is_empty());

            s.withdraw_agent(ID, "a1", ben).await.unwrap();
            assert_eq!(found(ID, "a1", "anna@example.com").await.len(), 1);
            s.withdraw_agent(ID, "a1", anna).await.unwrap();
            assert!(found(ID, "a1", "anna@example.com").await.is_empty());

            // The address passes to another account of the same mail server.
            s.allow_agent(ID, "a1", MAIL, "anna@example.com", anna)
                .await
                .unwrap();
            s.address_belongs_to("https://other.example", "anna@example.com", other)
                .await
                .unwrap();
            assert_eq!(found(ID, "a1", "anna@example.com").await, [anna.as_str()]);
            s.address_belongs_to(MAIL, "anna@example.com", anna)
                .await
                .unwrap();
            assert_eq!(found(ID, "a1", "anna@example.com").await, [anna.as_str()]);
            s.address_belongs_to(MAIL, "Anna@example.com", ben)
                .await
                .unwrap();
            assert!(found(ID, "a1", "anna@example.com").await.is_empty());

            s.allow_agent(ID, "a1", MAIL, "ben@example.com", ben)
                .await
                .unwrap();
            s.allow_agent(ID, "a2", MAIL, "ben@example.com", ben)
                .await
                .unwrap();
            s.withdraw_all_agents(ben).await.unwrap();
            assert!(s.allowed_agents(ID, ben).await.unwrap().is_empty());
        }
    }

    #[tokio::test]
    async fn code_replay_revokes_tokens() {
        for (_d, s) in stores().await {
            let u = s.upsert_user("iss", "sub").await.unwrap();
            let g = Grant {
                user_id: u,
                client_id: "c".into(),
                resource: "r".into(),
                scope: "mail".into(),
                ..Default::default()
            };
            s.save_code("code1", &g, Duration::from_secs(60))
                .await
                .unwrap();
            let g = s.consume_code("code1").await.unwrap();
            assert!(!g.family.is_empty() && g.scope == "mail");
            s.save_token("at1", ACCESS_TOKEN, &g, Duration::from_secs(60))
                .await
                .unwrap();
            assert!(s.token("at1", ACCESS_TOKEN).await.is_ok());
            let err = s.consume_code("code1").await.unwrap_err();
            assert!(matches!(err.downcast_ref(), Some(StoreError::TokenReuse)));
            assert!(s.token("at1", ACCESS_TOKEN).await.is_err());
            assert!(is_not_found(&s.consume_code("nope").await.unwrap_err()));
        }
    }

    #[tokio::test]
    async fn refresh_rotation_and_reuse() {
        for (_d, s) in stores().await {
            let u = s.upsert_user("iss", "sub").await.unwrap();
            let g = Grant {
                user_id: u,
                client_id: "c".into(),
                family: "f".into(),
                ..Default::default()
            };
            s.save_token("rt1", REFRESH_TOKEN, &g, Duration::from_secs(60))
                .await
                .unwrap();
            s.save_token("at1", ACCESS_TOKEN, &g, Duration::from_secs(60))
                .await
                .unwrap();
            assert!(s.rotate_refresh("rt1", "other").await.is_err());
            let g2 = s.rotate_refresh("rt1", "c").await.unwrap();
            assert_eq!(g2.family, "f");
            assert!(matches!(
                s.rotate_refresh("rt1", "c")
                    .await
                    .unwrap_err()
                    .downcast_ref(),
                Some(StoreError::TokenReuse)
            ));
            assert!(s.token("at1", ACCESS_TOKEN).await.is_err());
        }
    }

    #[tokio::test]
    async fn revoke() {
        for (_d, s) in stores().await {
            let u = s.upsert_user("iss", "sub").await.unwrap();
            let g = Grant {
                user_id: u,
                client_id: "c".into(),
                family: "f2".into(),
                ..Default::default()
            };
            for (t, k) in [
                ("a1", ACCESS_TOKEN),
                ("a2", ACCESS_TOKEN),
                ("r1", REFRESH_TOKEN),
            ] {
                s.save_token(t, k, &g, Duration::from_secs(60))
                    .await
                    .unwrap();
            }
            s.revoke_token("a1", "c").await.unwrap();
            assert!(s.token("a1", ACCESS_TOKEN).await.is_err());
            assert!(s.token("a2", ACCESS_TOKEN).await.is_ok());
            s.revoke_token("r1", "other").await.unwrap();
            assert!(s.token("r1", REFRESH_TOKEN).await.is_ok());
            s.revoke_token("r1", "c").await.unwrap();
            assert!(s.token("a2", ACCESS_TOKEN).await.is_err());
        }
    }

    #[tokio::test]
    async fn auth_requests_consume_once() {
        for (_d, s) in stores().await {
            s.save_auth_request("r1", &"pending", Duration::from_secs(60))
                .await
                .unwrap();
            assert_eq!(
                s.auth_request::<String>("r1", false).await.unwrap(),
                "pending"
            );
            assert_eq!(
                s.auth_request::<String>("r1", true).await.unwrap(),
                "pending"
            );
            assert!(s.auth_request::<String>("r1", true).await.is_err());
        }
    }

    #[tokio::test]
    async fn clients_hosts_checkpoints() {
        for (_d, s) in stores().await {
            let c = Client {
                client_id: "mcp_1".into(),
                client_name: "T".into(),
                redirect_uris: vec!["http://127.0.0.1/cb".into()],
                auth_method: "none".into(),
                secret_hash: "h".into(),
            };
            s.save_client(&c).await.unwrap();
            let back = s.client("mcp_1").await.unwrap();
            assert_eq!(
                (back.client_name.as_str(), back.secret_hash.as_str()),
                ("T", "h")
            );
            assert!(is_not_found(&s.client("mcp_2").await.unwrap_err()));
            assert!(s.checkpoint("u", "A@x", "n").await.unwrap().is_none());
            s.save_checkpoint("u", "A@x", "n", "{\"a\":1}")
                .await
                .unwrap();
            s.save_checkpoint("u", "a@x", "n", "{\"a\":2}")
                .await
                .unwrap();
            assert_eq!(
                s.checkpoint("u", "a@X", "n").await.unwrap().unwrap(),
                "{\"a\":2}"
            );
            assert!(is_not_found(
                &s.host("https://x", "bridge").await.unwrap_err()
            ));
            assert!(s.static_hosts("bridge").await.unwrap().is_empty());
            s.purge().await.unwrap();
        }
    }
}
