//! The one person this server is for.
//!
//! The owner signs in at their own mail server, which is only asked who they are. The mailbox is
//! read with an app password that the mail server itself keeps from sending, so neither a mistake
//! here nor an assistant that a mail talked into something can send.

use url::Url;

use crate::{
    jmap::discover,
    mailauth::{Env, Meta, Server},
};

/// Where Claude on the web, desktop and phone receives the authorization code.
const CLAUDE_REDIRECT: &str = "https://claude.ai/api/mcp/auth_callback";
/// Where Claude Code receives it, on any port.
const CLAUDE_CODE_REDIRECTS: [&str; 2] = ["http://localhost/callback", "http://127.0.0.1/callback"];
/// The host Claude's client metadata documents are on.
const CLAUDE_HOST: &str = "claude.ai";

pub struct Owner {
    /// In lower case.
    pub email: String,
    /// The owner's mail server. Set by the operator rather than looked up in DNS, whose answers
    /// can be forged: this server says who the owner is, and gets the app password.
    server: Url,
    password: String,
    claude_code: bool,
}

impl Owner {
    pub fn new(email: &str, server: Url, password: String, claude_code: bool) -> Self {
        Self {
            email: email.trim().to_lowercase(),
            server,
            password,
            claude_code,
        }
    }

    pub fn password(&self) -> &str {
        &self.password
    }

    pub fn is(&self, email: &str) -> bool {
        self.email == email.trim().to_lowercase()
    }

    pub async fn session_url(&self, env: &Env) -> anyhow::Result<String> {
        discover::session_url_at(&env.http, &self.server).await
    }

    /// The server the owner signs in at, which is only asked who they are.
    pub async fn discover(&self, env: &Env) -> anyhow::Result<Server> {
        let mut s = env.discover_at(self.session_url(env).await?).await?;
        identity_only(&mut s.meta);
        Ok(s)
    }

    /// The issuer the owner's sign-ins are stored under. No URL looks like it, so a sign-in made
    /// without an owner, or as an earlier one, never opens this mailbox. Claude Code's have their
    /// own, so that they end when it is no longer allowed.
    pub fn user_issuer(&self, redirect_uri: &str) -> String {
        let kind = if redirect_uri == CLAUDE_REDIRECT {
            "owner"
        } else {
            "owner-claude-code"
        };
        format!("{kind}:{}:{}", self.email, self.server)
    }

    /// Whether a finished sign-in proves that this is the owner: it was started for them, it went
    /// to their mail server, and that server confirmed their address. The first two do not follow
    /// from the last: a sign-in from before the owner was set may be with any mail server.
    pub fn proven(&self, typed: &str, asked: &str, server: &str, confirmed: Option<&str>) -> bool {
        self.is(typed) && asked == server && confirmed.is_some_and(|e| self.is(e))
    }

    /// Whether sign-ins stored under this issuer open the mailbox.
    pub fn accepts(&self, issuer: &str) -> bool {
        issuer == self.user_issuer(CLAUDE_REDIRECT)
            || self.claude_code && issuer == self.user_issuer(CLAUDE_CODE_REDIRECTS[0])
    }

    pub fn redirect_uris(&self) -> Vec<String> {
        let mut out = vec![CLAUDE_REDIRECT.to_string()];
        if self.claude_code {
            out.extend(CLAUDE_CODE_REDIRECTS.map(str::to_owned));
        }
        out
    }

    /// Whether a client id names a metadata document of Claude's.
    pub fn client_allowed(&self, id: &str) -> bool {
        Url::parse(id).is_ok_and(|u| {
            u.scheme() == "https"
                && u.host_str() == Some(CLAUDE_HOST)
                && u.port().is_none()
                && u.username().is_empty()
                && u.password().is_none()
        })
    }
}

/// Leaves the mail server nothing to grant but the owner's identity.
pub fn identity_only(m: &mut Meta) {
    m.scopes_supported.retain(|s| s == "openid" || s == "email");
}

/// What the app password may do, by Stalwart's names. The list the operator creates it from.
const PERMISSIONS: &str = include_str!("../deploy/app-password-permissions.txt");

/// The app password may do more than it should.
#[derive(Debug, thiserror::Error)]
#[error(
    "the app password may do more than it should ({0}): create one with only the permissions in deploy/app-password-permissions.txt (see \"The app password\" in the README)"
)]
pub struct TooPowerful(String);

/// Refuses credentials with any permission that is not on the list, whatever it is for.
pub fn check_permissions(has: &[String]) -> anyhow::Result<()> {
    // Every app password has some, so an empty answer says nothing about this one.
    anyhow::ensure!(
        !has.is_empty(),
        "the mail server does not say what the app password may do"
    );
    let extra: Vec<&str> = has
        .iter()
        .map(String::as_str)
        .filter(|p| !PERMISSIONS.lines().any(|l| l == *p))
        .collect();
    if extra.is_empty() {
        return Ok(());
    }
    let mut text = extra[..extra.len().min(5)].join(", ");
    if extra.len() > 5 {
        text.push_str(&format!(" and {} more", extra.len() - 5));
    }
    Err(TooPowerful(text).into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn who_may_sign_in() {
        let server = || Url::parse("https://mail.example.com").unwrap();
        let o = Owner::new(" Anna@Example.com ", server(), "p".into(), false);
        assert!(o.is("anna@example.COM"));
        assert!(!o.is("ben@example.com"));
        assert_eq!(o.redirect_uris(), [CLAUDE_REDIRECT]);
        assert_eq!(
            Owner::new("a@b.c", server(), "p".into(), true)
                .redirect_uris()
                .len(),
            3
        );
        assert!(o.client_allowed("https://claude.ai/oauth/claude-code-client-metadata"));
        for id in [
            "https://claude.ai.evil.test/x",
            "https://evil.test/claude.ai",
            "https://claude.ai:8443/x",
            "https://a@claude.ai/x",
            "http://claude.ai/x",
            "mcp_123",
        ] {
            assert!(!o.client_allowed(id), "{id}");
        }
    }

    #[test]
    fn a_sign_in_ends_with_the_setting_it_needed() {
        let server = || Url::parse("https://mail.example.com").unwrap();
        let with = Owner::new("a@b.c", server(), "p".into(), true);
        let without = Owner::new("a@b.c", server(), "p".into(), false);
        let web = with.user_issuer(CLAUDE_REDIRECT);
        let code = with.user_issuer("http://localhost:3118/callback");
        assert!(with.accepts(&web) && with.accepts(&code));
        assert!(without.accepts(&web) && !without.accepts(&code));
        assert!(!with.accepts("https://mail.example.com"));
        let other = Owner::new("x@b.c", server(), "p".into(), true);
        assert!(!other.accepts(&web) && !other.accepts(&code));
        let moved = Url::parse("https://other.example.com").unwrap();
        assert!(!Owner::new("a@b.c", moved, "p".into(), true).accepts(&web));
    }

    #[test]
    fn who_is_the_owner() {
        let server = Url::parse("https://mail.example.com").unwrap();
        let o = Owner::new("a@b.c", server, "p".into(), false);
        let (own, evil) = ("https://mail.example.com", "https://evil.test");
        assert!(o.proven("a@b.c", own, own, Some("A@b.c")));
        assert!(!o.proven("a@b.c", evil, own, Some("a@b.c")));
        assert!(!o.proven("x@evil.test", own, own, Some("a@b.c")));
        assert!(!o.proven("a@b.c", own, own, Some("x@b.c")));
        assert!(!o.proven("a@b.c", own, own, None));
    }

    #[test]
    fn only_listed_permissions_pass() {
        let list = |extra: &[&str]| -> Vec<String> {
            PERMISSIONS
                .lines()
                .chain(extra.iter().copied())
                .map(str::to_owned)
                .collect()
        };
        assert!(check_permissions(&list(&[])).is_ok());
        assert!(check_permissions(&[]).is_err());
        for p in [
            "emailSend",
            "jmapEmailSubmissionCreate",
            "jmapEmailDestroy",
            "jmapMailboxCreate",
            "somethingNew",
        ] {
            let e = check_permissions(&list(&[p])).unwrap_err();
            assert!(e.is::<TooPowerful>() && e.to_string().contains(p));
        }
    }
}
