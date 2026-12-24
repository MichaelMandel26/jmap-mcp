//! Filter suggestions: when mail from the same sender or list is moved to the same mailbox again
//! and again, offer a Sieve rule that files it on delivery.
//!
//! `move_emails` records, per user and mail account, who each moved email came from (its List-Id
//! when it has one, otherwise its sender) and where it went. Three or more emails from one source
//! moved to one mailbox within 30 days make a suggestion. Installing one adds the rule to the
//! active Sieve script (or a new script) after the same confirmation `sieve_scripts` asks for;
//! a declined or installed rule is never suggested again.

use std::collections::{HashMap, HashSet};

use chrono::Utc;
use rmcp::model::{CallToolResult, Tool, ToolAnnotations};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::{
    MailServer, Stop, UNTRUSTED, accounts::MailContext, dialog::Dialog, json, read::mailbox_paths,
    tool,
};
use crate::jmap::{self, Request, types::*};

/// Where the learned moves are kept, beside the whats_new checkpoints.
const STATE_NAME: &str = "#filter-suggestions";
const WINDOW_SECS: i64 = 30 * 24 * 3600;
/// Emails from one source moved to one mailbox before a rule is suggested.
pub(super) const THRESHOLD: usize = 3;
const MAX_MOVES: usize = 2000;
/// Mailboxes a rule never files into: moving mail there is not filing it.
const NO_RULE_ROLES: &[&str] = &["inbox", "trash", "junk", "drafts", "sent", "outbox"];
/// Name of the script created when no script is active.
const SCRIPT_NAME: &str = "jmap-rmcp filters";
const MARKER: &str = "# jmap-rmcp rule ";
/// The script Stalwart writes for the out-of-office reply and activates while the reply is on.
const MANAGED_SCRIPT: &str = "managed";
const VACATION_WARNING: &str = " The automatic out-of-office reply is on now, and the server runs one filter script at a time: installing this rule turns the reply off.";

pub fn suggest_tool() -> Tool {
    tool::<SuggestInput>(
        "suggest_filters",
        format!(
            "Suggest filtering rules learned from how mail is filed: when {THRESHOLD} or more emails from the same sender (or mailing list) \
were moved with move_emails to the same folder within 30 days, a Sieve rule is proposed that files such mail on delivery. \
action list (default) shows the suggestions with their Sieve code; install (id) adds the rule to the active Sieve script, after the \
user's explicit confirmation; decline (id) drops a suggestion for good. Offer a suggestion to the user rather than installing it unasked.{UNTRUSTED}"
        ),
        ToolAnnotations::with_title("Filter suggestions").destructive(false),
    )
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SuggestInput {
    /// Email address of the connected account to use; defaults to the default account
    #[serde(default)]
    pub account: Option<String>,
    /// list (default), install or decline
    #[serde(default)]
    pub action: Option<String>,
    /// Suggestion id, for install and decline
    #[serde(default)]
    pub id: Option<String>,
    /// Only when the client cannot ask the user itself: set it after the user explicitly approved the rule
    #[serde(default)]
    pub confirm: bool,
}

/// What a rule matches.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Source {
    /// The sender's address.
    From(String),
    /// The id of a mailing list (the part of List-Id between angle brackets).
    ListId(String),
}

impl Source {
    /// The source of an email: its list when it came through one, otherwise its sender.
    pub(super) fn of(e: &Email, list_id: Option<&str>, own: &str) -> Option<Self> {
        if let Some(l) = list_id.and_then(parse_list_id) {
            return Some(Self::ListId(l));
        }
        let from = e.from.as_ref()?.first()?.email.trim().to_lowercase();
        (!from.is_empty() && !from.eq_ignore_ascii_case(own) && from.contains('@'))
            .then_some(Self::From(from))
    }

    fn describe(&self) -> String {
        match self {
            Self::From(a) => format!("mail from {a}"),
            Self::ListId(l) => format!("mail from the list {l}"),
        }
    }

    fn test(&self) -> String {
        match self {
            Self::From(a) => format!("address :is \"from\" {}", sieve_str(a)),
            Self::ListId(l) => format!(
                "header :contains \"list-id\" {}",
                sieve_str(&format!("<{l}>"))
            ),
        }
    }
}

/// "Name <list.example.org>" → "list.example.org".
fn parse_list_id(h: &str) -> Option<String> {
    let h = h.trim();
    let id = match (h.rfind('<'), h.rfind('>')) {
        (Some(a), Some(b)) if a < b => &h[a + 1..b],
        _ => h,
    };
    let id = id.trim().to_lowercase();
    (!id.is_empty() && !id.contains(char::is_whitespace) && id.len() <= 255).then_some(id)
}

fn sieve_str(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct Move {
    at: i64,
    email: String,
    #[serde(flatten)]
    source: Source,
    mailbox: String,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub(super) struct State {
    #[serde(default)]
    moves: Vec<Move>,
    /// Ids of rules the user declined or that were installed.
    #[serde(default)]
    done: Vec<String>,
}

/// A rule worth suggesting.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct Suggestion {
    pub id: String,
    pub source: Source,
    pub mailbox: String,
    pub count: usize,
}

fn rule_id(source: &Source, mailbox: &str) -> String {
    let (k, v) = match source {
        Source::From(a) => ("from", a),
        Source::ListId(l) => ("list", l),
    };
    let sum = Sha256::digest(format!("{k}\0{v}\0{mailbox}").as_bytes());
    hex::encode(&sum[..5])
}

impl State {
    /// Records moves (email id, its source, the target mailbox) at time `now`.
    pub(super) fn record(&mut self, now: i64, moved: Vec<(String, Source)>, mailbox: &str) {
        let ids: HashSet<&str> = moved.iter().map(|(id, _)| id.as_str()).collect();
        // Only the latest move of an email counts.
        self.moves.retain(|m| !ids.contains(m.email.as_str()));
        self.moves
            .extend(moved.into_iter().map(|(email, source)| Move {
                at: now,
                email,
                source,
                mailbox: mailbox.to_string(),
            }));
        self.prune(now);
    }

    fn prune(&mut self, now: i64) {
        self.moves.retain(|m| now - m.at <= WINDOW_SECS);
        if self.moves.len() > MAX_MOVES {
            let cut = self.moves.len() - MAX_MOVES;
            self.moves.drain(..cut);
        }
    }

    /// Rules for sources moved to one mailbox at least THRESHOLD times, most moves first.
    /// `allowed` says whether a mailbox can be filed into.
    pub(super) fn suggestions(&self, now: i64, allowed: impl Fn(&str) -> bool) -> Vec<Suggestion> {
        let mut counts: HashMap<(&Source, &str), usize> = HashMap::new();
        for m in self.moves.iter().filter(|m| now - m.at <= WINDOW_SECS) {
            *counts.entry((&m.source, m.mailbox.as_str())).or_default() += 1;
        }
        let mut out: Vec<Suggestion> = counts
            .into_iter()
            .filter(|(_, n)| *n >= THRESHOLD)
            .map(|((source, mailbox), count)| Suggestion {
                id: rule_id(source, mailbox),
                source: source.clone(),
                mailbox: mailbox.to_string(),
                count,
            })
            .filter(|s| !self.done.contains(&s.id) && allowed(&s.mailbox))
            .collect();
        out.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.id.cmp(&b.id)));
        out
    }

    /// Never suggests this rule again; forgets the moves behind it.
    fn finish(&mut self, s: &Suggestion) {
        if !self.done.contains(&s.id) {
            self.done.push(s.id.clone());
        }
        self.moves
            .retain(|m| !(m.source == s.source && m.mailbox == s.mailbox));
    }
}

/// The Sieve rule of a suggestion, filing into `path`.
fn rule_text(s: &Suggestion, path: &str) -> String {
    format!(
        "{MARKER}{}: {} to {path}\nif {} {{\n    fileinto {};\n}}\n",
        s.id,
        s.source.describe(),
        s.source.test(),
        sieve_str(path)
    )
}

/// Whether a script's require statements already load `ext`. Only the leading requires count.
fn requires(script: &str, ext: &str) -> bool {
    let mut rest = script;
    loop {
        rest = rest.trim_start();
        if let Some(r) = rest.strip_prefix('#') {
            rest = r.split_once('\n').map_or("", |(_, r)| r);
        } else if let Some(r) = rest.strip_prefix("/*") {
            rest = r.split_once("*/").map_or("", |(_, r)| r);
        } else if rest.len() >= 7 && rest[..7].eq_ignore_ascii_case("require") {
            let Some((stmt, r)) = rest.split_once(';') else {
                return false;
            };
            if stmt.contains(&format!("\"{ext}\"")) {
                return true;
            }
            rest = r;
        } else {
            return false;
        }
    }
}

/// The active script with the rule added at its end (rules already there keep running first),
/// loading fileinto if needed.
fn add_rule(script: &str, rule: &str) -> String {
    let mut out = String::new();
    if !requires(script, "fileinto") {
        out.push_str("require \"fileinto\";\n");
    }
    out.push_str(script.trim_end());
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out.push('\n');
    out.push_str(rule);
    out
}

impl MailServer {
    async fn filter_state(&self, user: &str, account: &str) -> anyhow::Result<State> {
        Ok(
            match self
                .inner
                .checkpoints
                .load_raw(user, account, STATE_NAME)
                .await?
            {
                Some(d) => serde_json::from_str(&d).unwrap_or_default(),
                None => State::default(),
            },
        )
    }

    async fn update_filter_state<T>(
        &self,
        user: &str,
        account: &str,
        f: impl FnOnce(&mut State) -> T,
    ) -> anyhow::Result<T> {
        let store = &self.inner.checkpoints;
        let _g = store.state_lock.lock().await;
        let mut st = self.filter_state(user, account).await?;
        let out = f(&mut st);
        store
            .save_raw(user, account, STATE_NAME, serde_json::to_string(&st)?)
            .await?;
        Ok(out)
    }

    /// Learns from emails moved by move_emails. Failures only cost a suggestion.
    pub(super) async fn learn_moves(
        &self,
        user: &str,
        m: &MailContext,
        moved: Vec<(String, Source)>,
        mailbox: &str,
    ) {
        if moved.is_empty()
            || !super::policy::allowed("suggest_filters")
            || !m.c().has_capability(jmap::CAP_SIEVE).await
        {
            return;
        }
        let now = Utc::now().timestamp();
        if let Err(e) = self
            .update_filter_state(user, &m.acct.email, |st| st.record(now, moved, mailbox))
            .await
        {
            tracing::warn!("recording moves for filter suggestions: {e:#}");
        }
    }

    /// Current suggestions with the paths of their mailboxes.
    async fn current_suggestions(
        &self,
        user: &str,
        m: &MailContext,
    ) -> anyhow::Result<(Vec<Suggestion>, HashMap<String, String>)> {
        let st = self.filter_state(user, &m.acct.email).await?;
        if st.moves.len() < THRESHOLD {
            return Ok((vec![], HashMap::new()));
        }
        let list = m.mailboxes().await?;
        let paths = mailbox_paths(&list);
        let ok: HashSet<&str> = list
            .iter()
            .filter(|b| {
                b.role
                    .as_deref()
                    .is_none_or(|r| !NO_RULE_ROLES.contains(&r.to_ascii_lowercase().as_str()))
            })
            .map(|b| b.id.as_str())
            .collect();
        let s = st.suggestions(Utc::now().timestamp(), |id| ok.contains(id));
        Ok((s, paths))
    }

    /// For whats_new: a short note on pending suggestions, if any.
    pub(super) async fn filter_hint(&self, user: &str, m: &MailContext) -> Option<Value> {
        if !m.c().has_capability(jmap::CAP_SIEVE).await {
            return None;
        }
        let (s, paths) = self.current_suggestions(user, m).await.ok()?;
        let items: Vec<Value> = s
            .iter()
            .map(|s| json!({"id": s.id, "rule": format!("file {} into {}", s.source.describe(), paths[&s.mailbox])}))
            .collect();
        (!items.is_empty()).then(|| json!(items))
    }

    pub(super) async fn suggest_filters(
        &self,
        d: &mut Dialog<'_>,
        input: SuggestInput,
    ) -> Result<CallToolResult, Stop> {
        let m = self.mail(d, input.account.as_deref()).await?;
        if !m.c().has_capability(jmap::CAP_SIEVE).await {
            return Err(Stop::msg("this account does not support Sieve scripts"));
        }
        let user = d.user.user_id.clone();
        let (list, paths) = self.current_suggestions(&user, &m).await?;
        let action = input
            .action
            .as_deref()
            .unwrap_or("list")
            .trim()
            .to_ascii_lowercase();
        if action == "list" {
            let items: Vec<Value> = list
                .iter()
                .map(|s| {
                    json!({"id": s.id, "description": format!("File {} into {}", s.source.describe(), paths[&s.mailbox]),
                           "emails_moved": s.count, "sieve": rule_text(s, &paths[&s.mailbox])})
                })
                .collect();
            let mut out = json!({"account": m.acct.email, "suggestions": items});
            if list.is_empty() {
                out["note"] = format!(
                    "No suggestions yet: a rule is suggested once {THRESHOLD} emails from the same sender or list have been moved to the same folder with move_emails within 30 days."
                )
                .into();
            } else {
                out["next_step"] = "Ask the user whether to install a suggestion (install) or never show it again (decline).".into();
            }
            return json(&out);
        }
        let id = input.id.as_deref().map(str::trim).unwrap_or_default();
        let Some(s) = list.iter().find(|s| s.id == id) else {
            return Err(Stop::msg(format!(
                "unknown suggestion {id:?}; call suggest_filters to list them"
            )));
        };
        let path = &paths[&s.mailbox];
        match action.as_str() {
            "decline" => {
                self.update_filter_state(&user, &m.acct.email, |st| st.finish(s))
                    .await?;
                json(&json!({"declined": s.id}))
            }
            "install" => {
                let rule = rule_text(s, path);
                let scripts = m.sieve_scripts().await?;
                // Stalwart keeps the out-of-office reply in a script of its own, active while the
                // reply is on: never edit that one.
                let user_active = scripts
                    .iter()
                    .find(|x| x.is_active && x.name.as_deref() != Some(MANAGED_SCRIPT));
                let managed_active = scripts
                    .iter()
                    .any(|x| x.is_active && x.name.as_deref() == Some(MANAGED_SCRIPT));
                let (target, name, content) = match user_active {
                    Some(a) => {
                        let cur = m.sieve_content(a).await?;
                        (
                            Some(a.id.clone()),
                            a.name.clone().unwrap_or_default(),
                            add_rule(&cur, &rule),
                        )
                    }
                    None => {
                        let existing = scripts
                            .iter()
                            .find(|x| x.name.as_deref() == Some(SCRIPT_NAME));
                        let content = match existing {
                            Some(x) => add_rule(&m.sieve_content(x).await?, &rule),
                            None => format!("require \"fileinto\";\n\n{rule}"),
                        };
                        (
                            existing.map(|x| x.id.clone()),
                            SCRIPT_NAME.to_string(),
                            content,
                        )
                    }
                };
                let mut msg = format!(
                    "Add this filtering rule to the Sieve script {name:?} on {}{}? From now on, {} is filed into {path} on delivery.",
                    m.acct.email,
                    if user_active.is_some() {
                        ""
                    } else {
                        " and make the script active"
                    },
                    s.source.describe(),
                );
                if managed_active {
                    msg.push_str(VACATION_WARNING);
                }
                msg.push_str(&format!("\n\n{rule}"));
                d.confirm_or_arg(
                    "confirm_sieve",
                    &msg,
                    input.confirm,
                    "Changing filtering rules",
                )
                .await?;
                // A replaced script keeps its name; a new one gets SCRIPT_NAME.
                let new_name = if target.is_none() { name.as_str() } else { "" };
                let script_id = m
                    .save_sieve(target.as_deref(), new_name, content, true)
                    .await?;
                self.update_filter_state(&user, &m.acct.email, |st| st.finish(s))
                    .await?;
                let mut out = json!({"installed": s.id, "script": name, "script_id": script_id, "rule": rule});
                if managed_active {
                    out["note"] = "The automatic out-of-office reply was turned off: the server runs one filter script at a time. \
Turning the reply on again (vacation_response) stops these filters until it is turned off."
                        .into();
                }
                json(&out)
            }
            _ => Err(Stop::msg(format!(
                "unknown action {action:?}: use list, install or decline"
            ))),
        }
    }
}

/// The sources of emails, read before a move: (email id, source), leaving out emails already in
/// the target mailbox.
pub(super) async fn sources(
    m: &MailContext,
    ids: &[String],
    target: &str,
) -> anyhow::Result<Vec<(String, Source)>> {
    let mut r = Request::new();
    let gid = r.invoke(
        "Email/get",
        json!({"accountId": m.id, "ids": ids, "properties": ["id", "from", "mailboxIds", "header:List-Id:asText"]}),
    );
    let resp = m.c().call(r).await?;
    let raw: Value = resp.get(&gid)?;
    let mut out = Vec::new();
    for v in raw["list"].as_array().into_iter().flatten() {
        let e: Email = serde_json::from_value(v.clone())?;
        if e.mailbox_ids.len() == 1 && e.mailbox_ids.contains_key(target) {
            continue;
        }
        let list_id = v["header:List-Id:asText"].as_str();
        if let Some(src) = Source::of(&e, list_id, &m.acct.email) {
            out.push((e.id, src));
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn email(from: &str) -> Email {
        Email {
            id: "x".into(),
            from: Some(vec![EmailAddress::new("", from)]),
            ..Default::default()
        }
    }

    #[test]
    fn three_moves_make_one_suggestion() {
        let mut st = State::default();
        let src = Source::From("shop@example.org".into());
        let now = 1_800_000_000;
        st.record(now, vec![("e1".into(), src.clone())], "rcpt");
        st.record(now + 10, vec![("e2".into(), src.clone())], "rcpt");
        assert!(st.suggestions(now + 10, |_| true).is_empty());
        // Moving the same email again does not count twice.
        st.record(now + 20, vec![("e2".into(), src.clone())], "rcpt");
        assert!(st.suggestions(now + 20, |_| true).is_empty());
        st.record(now + 30, vec![("e3".into(), src.clone())], "rcpt");
        let s = st.suggestions(now + 30, |_| true);
        assert_eq!(s.len(), 1);
        assert_eq!((s[0].count, s[0].mailbox.as_str()), (3, "rcpt"));
        assert_eq!(s[0].source, src);
        // Not into a mailbox a rule may not file into.
        assert!(st.suggestions(now + 30, |b| b != "rcpt").is_empty());
        // Older than 30 days: forgotten.
        assert!(st.suggestions(now + 31 * 86400, |_| true).is_empty());
        // Declined: never again, even after more moves.
        let first = s[0].clone();
        st.finish(&first);
        for i in 4..10 {
            st.record(now + 40 + i, vec![(format!("e{i}"), src.clone())], "rcpt");
        }
        assert!(st.suggestions(now + 50, |_| true).is_empty());
        // Another mailbox is another rule.
        for i in 0..3 {
            st.record(now + 60, vec![(format!("f{i}"), src.clone())], "other");
        }
        assert_eq!(st.suggestions(now + 60, |_| true).len(), 1);
    }

    #[test]
    fn moved_elsewhere_counts_where_it_went() {
        let mut st = State::default();
        let src = Source::From("a@b.c".into());
        for i in 0..3 {
            st.record(1, vec![(format!("e{i}"), src.clone())], "one");
        }
        st.record(2, vec![("e0".into(), src.clone())], "two");
        assert!(st.suggestions(2, |_| true).is_empty());
    }

    #[test]
    fn sources() {
        assert_eq!(
            Source::of(&email("Shop@Example.org"), None, "me@x.y"),
            Some(Source::From("shop@example.org".into()))
        );
        assert_eq!(
            Source::of(&email("a@b.c"), Some("News <News.Example.org>"), "me@x.y"),
            Some(Source::ListId("news.example.org".into()))
        );
        assert_eq!(Source::of(&email("me@x.y"), None, "me@x.y"), None);
        assert_eq!(
            parse_list_id("list.example.org"),
            Some("list.example.org".into())
        );
        assert_eq!(parse_list_id("  "), None);
    }

    #[test]
    fn rules() {
        let s = Suggestion {
            id: "abc".into(),
            source: Source::From("x\"y@b.c".into()),
            mailbox: "m".into(),
            count: 3,
        };
        let r = rule_text(&s, "Bills/Power");
        assert!(
            r.contains("if address :is \"from\" \"x\\\"y@b.c\" {"),
            "{r}"
        );
        assert!(r.contains("fileinto \"Bills/Power\";"));
        let l = Suggestion {
            source: Source::ListId("news.example.org".into()),
            ..s
        };
        assert!(
            rule_text(&l, "Lists").contains("header :contains \"list-id\" \"<news.example.org>\"")
        );

        assert!(requires(
            "# c\nrequire [\"fileinto\", \"vacation\"];\nif true {}",
            "fileinto"
        ));
        assert!(requires("/* x */ require \"fileinto\";", "fileinto"));
        assert!(!requires(
            "require \"vacation\";\nfileinto \"x\";",
            "fileinto"
        ));
        assert!(!requires("if true { }\nrequire \"fileinto\";", "fileinto"));
        let added = add_rule("require \"vacation\";\nkeep;", "RULE\n");
        assert_eq!(
            added,
            "require \"fileinto\";\nrequire \"vacation\";\nkeep;\n\nRULE\n"
        );
        assert_eq!(
            add_rule("require \"fileinto\";\n", "RULE\n"),
            "require \"fileinto\";\n\nRULE\n"
        );
    }
}
