//! The one person this server is for.
//!
//! The owner signs in at their own mail server, which is only asked who they are. The mailbox is
//! read with an app password that the mail server itself keeps from sending, so neither a mistake
//! here nor an assistant that a mail talked into something can send.

use url::Url;

use crate::{
    jmap::{CAP_SIEVE, CAP_SUBMISSION, CAP_VACATION, Session},
    mailauth::Meta,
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
    password: String,
    claude_code: bool,
}

impl Owner {
    pub fn new(email: &str, password: String, claude_code: bool) -> Self {
        Self {
            email: email.trim().to_lowercase(),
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

    /// The issuer the owner's sign-ins are stored under. No URL looks like it, so a sign-in made
    /// without an owner, or as an earlier one, never opens this mailbox.
    pub fn user_issuer(&self) -> String {
        format!("owner:{}", self.email)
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

/// The app password may do more than it should.
#[derive(Debug, thiserror::Error)]
#[error(
    "the app password can {0}: create one without those permissions (see \"The app password\" in the README)"
)]
pub struct TooPowerful(String);

/// Refuses credentials that the mail server lets send mail, or make it send mail later.
pub fn check_session(s: &Session) -> Result<(), TooPowerful> {
    let offered = |cap: &str| {
        s.primary_accounts.contains_key(cap)
            || s.accounts
                .values()
                .any(|a| a.account_capabilities.contains_key(cap))
    };
    let too_much: Vec<&str> = [
        (CAP_SUBMISSION, "send mail"),
        (CAP_SIEVE, "use mail filters"),
        (CAP_VACATION, "use the automatic reply"),
    ]
    .into_iter()
    .filter(|(cap, _)| offered(cap))
    .map(|(_, what)| what)
    .collect();
    if too_much.is_empty() {
        Ok(())
    } else {
        Err(TooPowerful(too_much.join(", ")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn who_may_sign_in() {
        let o = Owner::new(" Anna@Example.com ", "p".into(), false);
        assert!(o.is("anna@example.COM"));
        assert!(!o.is("ben@example.com"));
        assert_eq!(o.redirect_uris(), [CLAUDE_REDIRECT]);
        assert_eq!(
            Owner::new("a@b.c", "p".into(), true).redirect_uris().len(),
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
    fn credentials_that_can_send_are_refused() {
        let session = |caps: &[&str]| -> Session {
            let caps: serde_json::Map<_, _> =
                caps.iter().map(|c| (c.to_string(), json!({}))).collect();
            serde_json::from_value(json!({"accounts": {"a": {"accountCapabilities": caps}}}))
                .unwrap()
        };
        assert!(check_session(&session(&[crate::jmap::CAP_MAIL])).is_ok());
        for cap in [CAP_SUBMISSION, CAP_SIEVE, CAP_VACATION] {
            assert!(check_session(&session(&[crate::jmap::CAP_MAIL, cap])).is_err());
        }
    }
}
