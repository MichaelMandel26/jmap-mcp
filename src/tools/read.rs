//! Read-only tools: mailboxes, search, emails, threads, attachments.

use std::collections::HashMap;

use base64::Engine;
use chrono::{DateTime, NaiveDate, NaiveDateTime, Utc};
use rmcp::model::{CallToolResult, ContentBlock, ResourceContents, Tool, ToolAnnotations};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{
    MailServer, Stop, UNTRUSTED, accounts::MailContext, dialog::Dialog, json, read_only, tool,
};
use crate::{
    jmap::{Request, types::*},
    mailview::{self, Attachment},
};

const DEFAULT_LIMIT: u64 = 20;
const MAX_LIMIT: u64 = 100;
const DEFAULT_BODY_LEN: usize = 10_000;
const MAX_BODY_LEN: usize = 200_000;
const INLINE_TEXT_MAX: u64 = 512 << 10;
const INLINE_IMAGE_MAX: u64 = 1 << 20;
/// The largest scan sent as a file. korps shows a file up to 4 MiB to its
/// model, and names a larger one without sending it.
const INLINE_PDF_MAX: u64 = 4 << 20;

pub fn tools() -> Vec<Tool> {
    vec![
        tool::<ListMailboxesInput>(
            "list_mailboxes",
            "List the mailboxes (folders) of an account with their role (inbox, sent, drafts, trash, archive, junk), path, total and unread counts.".into(),
            read_only("List mailboxes"),
        ),
        tool::<SearchInput>(
            "search_emails",
            format!("Search emails by text, sender, recipient, subject, mailbox, date range, unread or flagged state, label, attachments and size. Returns compact summaries (id, thread, date, from, subject, preview, flags, labels, attachment count) with pagination.{UNTRUSTED}"),
            read_only("Search emails"),
        ),
        tool::<GetEmailInput>(
            "get_email",
            format!("Get one email: useful headers, plain-text body (HTML converted when there is no text version, cut to max_body_length with body_truncated set) and the list of attachments (id, name, type, size).{UNTRUSTED}"),
            read_only("Read email"),
        ),
        tool::<GetThreadInput>(
            "get_thread",
            format!("Get the emails of a conversation in chronological order, as summaries or (full=true) complete messages.{UNTRUSTED}"),
            read_only("Read conversation"),
        ),
        tool::<GetAttachmentInput>(
            "get_attachment",
            format!("Get an attachment of an email. Text and small images are returned inline. A PDF is returned as its text; a scanned PDF, which has no text, as the file itself for you to read. Larger or other binary files are returned as a short-lived download link or a local file path.{UNTRUSTED}"),
            read_only("Get attachment"),
        ),
    ]
}

impl MailContext {
    /// Fetches all mailboxes of the account.
    pub async fn mailboxes(&self) -> anyhow::Result<Vec<Mailbox>> {
        let mut r = Request::new();
        let id = r.invoke("Mailbox/get", json!({"accountId": self.id}));
        let resp = self.c().call(r).await?;
        Ok(resp.get::<GetResponse<Mailbox>>(&id)?.list)
    }

    /// Fetches complete emails in the given order.
    pub async fn fetch_full(&self, ids: &[String], max_chars: usize) -> anyhow::Result<Vec<Email>> {
        let mut r = Request::new();
        let gid = r.invoke(
            "Email/get",
            json!({
                "accountId": self.id, "ids": ids, "properties": mailview::FULL_PROPERTIES,
                "bodyProperties": mailview::BODY_PROPERTIES, "fetchTextBodyValues": true, "fetchHTMLBodyValues": true,
                "maxBodyValueBytes": max_chars * 4 + 1024,
            }),
        );
        let resp = self.c().call(r).await?;
        let list = resp.get::<GetResponse<Email>>(&gid)?.list;
        let out = order(ids, list);
        if out.is_empty() && !ids.is_empty() {
            anyhow::bail!("email {} not found", ids[0]);
        }
        Ok(out)
    }

    /// An attachment of an email, by the id get_email lists.
    pub async fn attachment(
        &self,
        email_id: &str,
        attachment_id: &str,
    ) -> Result<Attachment, Stop> {
        let mut r = Request::new();
        let gid = r.invoke(
            "Email/get",
            json!({"accountId": self.id, "ids": [email_id], "properties": ["id", "attachments"],
                   "bodyProperties": ["blobId", "name", "type", "size"]}),
        );
        let resp = self.c().call(r).await?;
        let g: GetResponse<Email> = resp.get(&gid)?;
        let e = g
            .list
            .first()
            .ok_or_else(|| Stop::msg(format!("email {email_id} not found")))?;
        mailview::attachments(e)
            .into_iter()
            .find(|a| a.id == attachment_id)
            .ok_or_else(|| {
                Stop::msg(format!(
                    "attachment {attachment_id} not found in email {email_id}"
                ))
            })
    }

    pub async fn fetch_summaries(&self, ids: &[String]) -> anyhow::Result<Vec<Email>> {
        let mut r = Request::new();
        let gid = r.invoke(
            "Email/get",
            json!({"accountId": self.id, "ids": ids, "properties": mailview::SUMMARY_PROPERTIES, "bodyProperties": ["blobId"]}),
        );
        let resp = self.c().call(r).await?;
        Ok(order(ids, resp.get::<GetResponse<Email>>(&gid)?.list))
    }
}

fn order(ids: &[String], list: Vec<Email>) -> Vec<Email> {
    let mut by_id: HashMap<String, Email> = list.into_iter().map(|e| (e.id.clone(), e)).collect();
    ids.iter().filter_map(|id| by_id.remove(id)).collect()
}

/// Maps mailbox ids to "Parent/Child" paths.
pub fn mailbox_paths(list: &[Mailbox]) -> HashMap<String, String> {
    let by_id: HashMap<&str, &Mailbox> = list.iter().map(|m| (m.id.as_str(), m)).collect();
    list.iter()
        .map(|mb| {
            let mut parts = vec![mb.name.as_str()];
            let mut seen = vec![mb.id.as_str()];
            let mut parent = mb.parent_id.as_deref().and_then(|p| by_id.get(p));
            while let Some(p) = parent {
                if seen.contains(&p.id.as_str()) {
                    break;
                }
                seen.push(&p.id);
                parts.insert(0, &p.name);
                parent = p.parent_id.as_deref().and_then(|pp| by_id.get(pp));
            }
            (mb.id.clone(), parts.join("/"))
        })
        .collect()
}

/// Resolves a mailbox by id, role, path or name.
pub fn find_mailbox<'a>(list: &'a [Mailbox], r: &str) -> anyhow::Result<&'a Mailbox> {
    let r = r.trim();
    let paths = mailbox_paths(list);
    let matchers: [&dyn Fn(&Mailbox) -> bool; 4] = [
        &|m| m.id == r,
        &|m| m.role.as_deref().is_some_and(|x| x.eq_ignore_ascii_case(r)),
        &|m| paths[&m.id].eq_ignore_ascii_case(r),
        &|m| m.name.eq_ignore_ascii_case(r),
    ];
    for f in matchers {
        if let Some(m) = list.iter().find(|m| f(m)) {
            return Ok(m);
        }
    }
    let mut names: Vec<&String> = paths.values().collect();
    names.sort();
    anyhow::bail!(
        "unknown mailbox {r:?}; available: {}",
        names
            .iter()
            .map(|s| s.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    )
}

#[derive(Deserialize, JsonSchema, Default)]
#[serde(deny_unknown_fields)]
pub struct ListMailboxesInput {
    /// Email address of the connected account to use; defaults to the default account
    #[serde(default)]
    pub account: Option<String>,
}

#[derive(Deserialize, JsonSchema, Default)]
#[serde(deny_unknown_fields)]
pub struct SearchInput {
    /// Email address of the connected account to use; defaults to the default account
    #[serde(default)]
    pub account: Option<String>,
    /// Full-text search in headers and body
    #[serde(default)]
    pub text: Option<String>,
    /// Sender address or name contains
    #[serde(default)]
    pub from: Option<String>,
    /// Recipient (To, Cc or Bcc) contains
    #[serde(default)]
    pub to: Option<String>,
    /// Subject contains
    #[serde(default)]
    pub subject: Option<String>,
    /// Restrict to a mailbox: id, role (inbox, sent, drafts, trash, archive, junk) or name
    #[serde(default)]
    pub mailbox: Option<String>,
    /// Received at or after this date (YYYY-MM-DD or RFC 3339)
    #[serde(default)]
    pub after: Option<String>,
    /// Received before this date (YYYY-MM-DD or RFC 3339)
    #[serde(default)]
    pub before: Option<String>,
    /// true for unread emails only, false for read emails only
    #[serde(default)]
    pub unread: Option<bool>,
    /// true for flagged emails only, false for unflagged only
    #[serde(default)]
    pub flagged: Option<bool>,
    /// Only emails with this label
    #[serde(default)]
    pub label: Option<String>,
    /// Only emails with attachments
    #[serde(default)]
    pub has_attachment: bool,
    /// Minimum size in bytes
    #[serde(default)]
    pub min_size: Option<u64>,
    /// Maximum size in bytes
    #[serde(default)]
    pub max_size: Option<u64>,
    /// newest (default), oldest, largest, smallest, sender or subject
    #[serde(default)]
    pub sort: Option<String>,
    /// Zero-based index of the first result
    #[serde(default)]
    pub position: Option<i64>,
    /// Number of results, default 20, maximum 100
    #[serde(default)]
    pub limit: Option<u64>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetEmailInput {
    /// Email address of the connected account to use; defaults to the default account
    #[serde(default)]
    pub account: Option<String>,
    /// Email id
    pub id: String,
    /// Maximum body length in characters, default 10000
    #[serde(default)]
    pub max_body_length: Option<usize>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetThreadInput {
    /// Email address of the connected account to use; defaults to the default account
    #[serde(default)]
    pub account: Option<String>,
    /// Thread id (the thread field of an email)
    pub thread_id: String,
    /// Return complete messages instead of summaries
    #[serde(default)]
    pub full: bool,
    /// With full=true, maximum body length per message in characters, default 10000
    #[serde(default)]
    pub max_body_length: Option<usize>,
    /// Zero-based index of the first message
    #[serde(default)]
    pub position: Option<usize>,
    /// Number of messages, default 20, maximum 100
    #[serde(default)]
    pub limit: Option<u64>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetAttachmentInput {
    /// Email address of the connected account to use; defaults to the default account
    #[serde(default)]
    pub account: Option<String>,
    /// Id of the email holding the attachment
    pub email_id: String,
    /// Attachment id as listed by get_email
    pub attachment_id: String,
    /// For text attachments, maximum length in characters, default 10000
    #[serde(default)]
    pub max_length: Option<usize>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ArchiveAttachmentInput {
    /// Email address of the connected account to use; defaults to the default account
    #[serde(default)]
    pub account: Option<String>,
    /// Id of the email holding the attachment
    pub email_id: String,
    /// Attachment id as listed by get_email
    pub attachment_id: String,
}

/// archive_attachment, offered only when an archive is configured.
pub fn archive_tool() -> Tool {
    tool::<ArchiveAttachmentInput>(
        "archive_attachment",
        format!(
            "Keep an attachment (email_id and attachment_id from get_email) as an original in the archive, such as an invoice or a receipt. The file is copied on the server, not through the assistant, and kept under the SHA-256 of its bytes: archiving the same file again keeps one copy. Returns `original`, its address (s3://bucket/<sha256>.<ext>), to give to whatever records it, with its hash, size, name and type. At most {} MB.{UNTRUSTED}",
            crate::archive::MAX_BYTES >> 20
        ),
        ToolAnnotations::with_title("Archive attachment")
            .read_only(false)
            .destructive(false)
            .idempotent(true)
            .open_world(true),
    )
}

/// Parses YYYY-MM-DD, YYYY-MM-DDTHH:MM:SS (UTC) or RFC 3339.
pub fn parse_date(s: &str) -> anyhow::Result<DateTime<Utc>> {
    if let Ok(t) = DateTime::parse_from_rfc3339(s) {
        return Ok(t.with_timezone(&Utc));
    }
    if let Ok(t) = NaiveDateTime::parse_from_str(s, "%Y-%m-%dT%H:%M:%S") {
        return Ok(t.and_utc());
    }
    if let Ok(d) = NaiveDate::parse_from_str(s, "%Y-%m-%d") {
        return Ok(d.and_hms_opt(0, 0, 0).unwrap().and_utc());
    }
    anyhow::bail!("invalid date {s:?}: use YYYY-MM-DD or RFC 3339")
}

pub fn utc_date(t: &DateTime<Utc>) -> String {
    t.format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

fn sort_comparator(s: &str) -> Option<Value> {
    let (prop, asc) = match s {
        "" | "newest" => ("receivedAt", false),
        "oldest" => ("receivedAt", true),
        "largest" => ("size", false),
        "smallest" => ("size", true),
        "sender" => ("from", true),
        "subject" => ("subject", true),
        _ => return None,
    };
    Some(json!({"property": prop, "isAscending": asc}))
}

fn clamp_limit(l: Option<u64>) -> u64 {
    match l {
        None | Some(0) => DEFAULT_LIMIT,
        Some(l) => l.min(MAX_LIMIT),
    }
}

fn body_limit(n: Option<usize>) -> usize {
    match n {
        None | Some(0) => DEFAULT_BODY_LEN,
        Some(n) => n.min(MAX_BODY_LEN),
    }
}

fn non_empty(s: &Option<String>) -> Option<&str> {
    s.as_deref().filter(|s| !s.is_empty())
}

pub fn is_text(t: &str) -> bool {
    let mt = media_type(t);
    mt.starts_with("text/")
        || mt == "message/rfc822"
        || mt == "application/json"
        || mt == "application/xml"
        || mt.ends_with("+json")
        || mt.ends_with("+xml")
}

pub fn media_type(t: &str) -> String {
    t.split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase()
}

#[derive(Serialize)]
struct MailboxView {
    id: String,
    path: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    role: String,
    total: u64,
    unread: u64,
}

impl MailServer {
    pub(super) async fn list_mailboxes(
        &self,
        d: &mut Dialog<'_>,
        input: ListMailboxesInput,
    ) -> Result<CallToolResult, Stop> {
        let m = self.mail(d, input.account.as_deref()).await?;
        let list = m.mailboxes().await?;
        let paths = mailbox_paths(&list);
        let mut out: Vec<MailboxView> = list
            .iter()
            .map(|mb| MailboxView {
                id: mb.id.clone(),
                path: paths[&mb.id].clone(),
                role: mb.role.clone().unwrap_or_default(),
                total: mb.total_emails,
                unread: mb.unread_emails,
            })
            .collect();
        out.sort_by(|a, b| a.path.cmp(&b.path));
        json(&json!({"account": m.acct.email, "mailboxes": out}))
    }

    pub(super) async fn search_emails(
        &self,
        d: &mut Dialog<'_>,
        input: SearchInput,
    ) -> Result<CallToolResult, Stop> {
        let m = self.mail(d, input.account.as_deref()).await?;
        let sort = input
            .sort
            .as_deref()
            .unwrap_or_default()
            .to_ascii_lowercase();
        let sort =
            sort_comparator(&sort).ok_or_else(|| Stop::msg(format!("invalid sort {sort:?}")))?;
        let mut cond = serde_json::Map::new();
        for (k, v) in [
            ("text", &input.text),
            ("from", &input.from),
            ("to", &input.to),
            ("subject", &input.subject),
        ] {
            if let Some(v) = non_empty(v) {
                cond.insert(k.into(), v.into());
            }
        }
        if input.has_attachment {
            cond.insert("hasAttachment".into(), true.into());
        }
        if let Some(n) = input.min_size.filter(|n| *n > 0) {
            cond.insert("minSize".into(), n.into());
        }
        if let Some(n) = input.max_size.filter(|n| *n > 0) {
            cond.insert("maxSize".into(), n.into());
        }
        if let Some(a) = non_empty(&input.after) {
            cond.insert("after".into(), utc_date(&parse_date(a)?).into());
        }
        if let Some(b) = non_empty(&input.before) {
            cond.insert("before".into(), utc_date(&parse_date(b)?).into());
        }
        let list = m.mailboxes().await?;
        if let Some(mb) = non_empty(&input.mailbox) {
            cond.insert(
                "inMailbox".into(),
                find_mailbox(&list, mb)?.id.clone().into(),
            );
        }
        let mut conds = vec![Value::Object(cond.clone())];
        let mut keyword = |kw: &str, want: Option<bool>, invert: bool| {
            if let Some(w) = want {
                let key = if w != invert {
                    "hasKeyword"
                } else {
                    "notKeyword"
                };
                conds.push(json!({ key: kw }));
            }
        };
        keyword("$seen", input.unread, true);
        keyword("$flagged", input.flagged, false);
        if let Some(l) = non_empty(&input.label) {
            conds.push(json!({"hasKeyword": super::write::label(l)?}));
        }
        let filter = if conds.len() > 1 {
            json!({"operator": "AND", "conditions": conds})
        } else {
            Value::Object(cond)
        };

        let limit = clamp_limit(input.limit);
        let mut r = Request::new();
        let qid = r.invoke(
            "Email/query",
            json!({"accountId": m.id, "filter": filter, "sort": [sort], "position": input.position.unwrap_or(0).max(0),
                   "limit": limit, "calculateTotal": true}),
        );
        let gid = r.invoke(
            "Email/get",
            json!({"accountId": m.id, "#ids": {"resultOf": qid, "name": "Email/query", "path": "/ids"},
                   "properties": mailview::SUMMARY_PROPERTIES, "bodyProperties": ["blobId"]}),
        );
        let resp = m.c().call(r).await?;
        let q: QueryResponse = resp.get(&qid)?;
        let g: GetResponse<Email> = resp.get(&gid)?;
        let paths = mailbox_paths(&list);
        let emails: Vec<_> = order(&q.ids, g.list)
            .iter()
            .map(|e| mailview::summarize(e, &paths))
            .collect();
        let total = q.total.unwrap_or(q.position + q.ids.len() as u64);
        let mut result = json!({"account": m.acct.email, "position": q.position, "total": total, "emails": emails});
        let next = q.position + q.ids.len() as u64;
        if next < total {
            result["next_position"] = next.into();
        }
        json(&result)
    }

    pub(super) async fn get_email(
        &self,
        d: &mut Dialog<'_>,
        input: GetEmailInput,
    ) -> Result<CallToolResult, Stop> {
        let m = self.mail(d, input.account.as_deref()).await?;
        let limit = body_limit(input.max_body_length);
        let list = m.mailboxes().await?;
        let es = m.fetch_full(std::slice::from_ref(&input.id), limit).await?;
        json(&mailview::full(&es[0], &mailbox_paths(&list), limit))
    }

    pub(super) async fn get_thread(
        &self,
        d: &mut Dialog<'_>,
        input: GetThreadInput,
    ) -> Result<CallToolResult, Stop> {
        let m = self.mail(d, input.account.as_deref()).await?;
        let mut r = Request::new();
        let tid = r.invoke(
            "Thread/get",
            json!({"accountId": m.id, "ids": [input.thread_id]}),
        );
        let resp = m.c().call(r).await?;
        let t: GetResponse<Thread> = resp.get(&tid)?;
        let all = t
            .list
            .into_iter()
            .next()
            .ok_or_else(|| Stop::msg(format!("thread {} not found", input.thread_id)))?
            .email_ids;
        let start = input.position.unwrap_or(0).min(all.len());
        let end = (start + clamp_limit(input.limit) as usize).min(all.len());
        let ids = &all[start..end];
        let list = m.mailboxes().await?;
        let paths = mailbox_paths(&list);
        let mut result =
            json!({"thread": input.thread_id, "total": all.len(), "position": start, "emails": []});
        if end < all.len() {
            result["next_position"] = end.into();
        }
        if ids.is_empty() {
            return json(&result);
        }
        if input.full {
            let limit = body_limit(input.max_body_length);
            let es = m.fetch_full(ids, limit).await?;
            let msgs: Vec<_> = es
                .iter()
                .map(|e| mailview::full(e, &paths, limit))
                .collect();
            result["emails"] = serde_json::to_value(msgs).map_err(anyhow::Error::from)?;
        } else {
            let es = m.fetch_summaries(ids).await?;
            let sums: Vec<_> = es.iter().map(|e| mailview::summarize(e, &paths)).collect();
            result["emails"] = serde_json::to_value(sums).map_err(anyhow::Error::from)?;
        }
        json(&result)
    }

    pub(super) async fn get_attachment(
        &self,
        d: &mut Dialog<'_>,
        input: GetAttachmentInput,
    ) -> Result<CallToolResult, Stop> {
        let m = self.mail(d, input.account.as_deref()).await?;
        let att = m.attachment(&input.email_id, &input.attachment_id).await?;
        self.blob_result(d, &m.acct, &m.id, &att, input.max_length)
            .await
    }

    pub(super) async fn archive_attachment(
        &self,
        d: &mut Dialog<'_>,
        input: ArchiveAttachmentInput,
    ) -> Result<CallToolResult, Stop> {
        use sha2::{Digest, Sha256};
        let archive = self
            .inner
            .archive
            .clone()
            .ok_or_else(|| Stop::msg("no archive is configured"))?;
        let m = self.mail(d, input.account.as_deref()).await?;
        let att = m.attachment(&input.email_id, &input.attachment_id).await?;
        let max = crate::archive::MAX_BYTES;
        let too_large = || {
            Stop::msg(format!(
                "{} is larger than the archive takes ({} MB); nothing was archived",
                att.name,
                max >> 20
            ))
        };
        if att.size > max {
            return Err(too_large());
        }
        // download_bytes reads one byte past its limit, so a file the server
        // undercounted shows as too large rather than as a truncated original.
        let data = m
            .acct
            .client
            .download_bytes(&m.id, &att.id, &att.name, &att.content_type, max as usize)
            .await?;
        if data.len() as u64 > max {
            return Err(too_large());
        }
        let sha = hex::encode(Sha256::digest(&data));
        let key = crate::archive::key_for(&sha, &att.name, &att.content_type);
        let size = data.len();
        archive
            .put(&key, data, &media_type(&att.content_type))
            .await?;
        json(&json!({
            "original": archive.uri(&key),
            "sha256": sha,
            "size": size,
            "name": att.name,
            "type": att.content_type,
        }))
    }

    /// A blob as a tool result: text inline (cut to max_length), images as images, a PDF as its
    /// text or a scan as the file itself, other or large files as a short-lived link.
    pub(super) async fn blob_result(
        &self,
        d: &Dialog<'_>,
        acct: &super::Account,
        account_id: &str,
        att: &Attachment,
        max_length: Option<usize>,
    ) -> Result<CallToolResult, Stop> {
        let mt = media_type(&att.content_type);
        if is_pdf(&mt, &att.name)
            && att.size <= crate::pdf::MAX_PDF
            && let Some(result) = self.pdf_result(acct, account_id, att, max_length).await?
        {
            return Ok(result);
        }
        let image = mt.starts_with("image/");
        let inline = (is_text(&att.content_type) && att.size <= INLINE_TEXT_MAX)
            || (image && att.size <= INLINE_IMAGE_MAX);
        if !inline {
            let link = self
                .inner
                .backend
                .attachment_link(&d.user, acct, account_id, att)
                .await?;
            return json(
                &json!({"name": att.name, "type": att.content_type, "size": att.size, "location": link}),
            );
        }
        let limit = INLINE_TEXT_MAX.max(INLINE_IMAGE_MAX) as usize;
        let data = acct
            .client
            .download_bytes(account_id, &att.id, &att.name, &att.content_type, limit)
            .await?;
        if image {
            let b64 = base64::engine::general_purpose::STANDARD.encode(&data);
            return Ok(CallToolResult::success(vec![ContentBlock::image(b64, mt)]));
        }
        let text = String::from_utf8_lossy(&data);
        let (content, truncated) = mailview::truncate(&text, body_limit(max_length));
        json(
            &json!({"name": att.name, "type": att.content_type, "size": att.size, "content": content, "truncated": truncated}),
        )
    }

    /// A PDF as a tool result: its text layer as text, so a number in it is exact. A scan has
    /// no text layer, and a PDF the reader fails on may still be readable to the client: either
    /// is sent as the file itself, for a client that reads PDFs. `None` when it is too large to
    /// send, and the PDF is linked like any other file.
    async fn pdf_result(
        &self,
        acct: &super::Account,
        account_id: &str,
        att: &Attachment,
        max_length: Option<usize>,
    ) -> Result<Option<CallToolResult>, Stop> {
        let max = crate::pdf::MAX_PDF;
        let data = acct
            .client
            .download_bytes(
                account_id,
                &att.id,
                &att.name,
                &att.content_type,
                max as usize,
            )
            .await?;
        if data.len() as u64 > max {
            return Ok(None);
        }
        let (pages, read) = match crate::pdf::read(&data).await {
            crate::pdf::Text::Pages(pages) if crate::pdf::has_text_layer(&pages) => {
                let text = crate::pdf::text(&pages);
                let (content, truncated) = mailview::truncate(&text, body_limit(max_length));
                return json(&json!({
                    "name": att.name, "type": att.content_type, "size": att.size,
                    "pages": pages.len(), "read": "the PDF's text layer",
                    "content": content, "truncated": truncated,
                }))
                .map(Some);
            }
            crate::pdf::Text::Pages(pages) => (
                Some(pages.len()),
                "it has no text layer, so it is likely a scan".to_string(),
            ),
            crate::pdf::Text::Unreadable(why) => {
                tracing::info!(attachment = %att.name, "the PDF reader failed: {why}");
                (None, format!("its text could not be read: {why}"))
            }
        };
        if data.len() as u64 > INLINE_PDF_MAX {
            return Ok(None);
        }
        let note = json!({
            "name": att.name, "type": att.content_type, "size": att.size, "pages": pages,
            "read": format!("{read}. The file is attached for you to read."),
        });
        let blob = base64::engine::general_purpose::STANDARD.encode(&data);
        let file = ResourceContents::blob(blob, attachment_uri(&att.name))
            .with_mime_type("application/pdf");
        Ok(Some(CallToolResult::success(vec![
            ContentBlock::text(note.to_string()),
            ContentBlock::resource(file),
        ])))
    }
}

/// Whether an attachment is a PDF: by its type, or by its name when the sender's mail program
/// gave it no type of its own.
fn is_pdf(media_type: &str, name: &str) -> bool {
    media_type == "application/pdf"
        || (media_type == "application/octet-stream" && name.to_ascii_lowercase().ends_with(".pdf"))
}

/// A name for a file sent with a result. Not its download link, which is a credential for as
/// long as it lasts, and would travel with the file to whatever reads it.
fn attachment_uri(name: &str) -> String {
    let mut uri = url::Url::parse("jmap-mcp://attachment").expect("a valid URL");
    if let Ok(mut path) = uri.path_segments_mut() {
        path.push(name);
    }
    uri.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pdf_is_known_by_its_type_or_its_name() {
        assert!(is_pdf("application/pdf", "faktura"));
        assert!(is_pdf("application/octet-stream", "Faktura.PDF"));
        assert!(!is_pdf("application/octet-stream", "faktura.zip"));
        assert!(!is_pdf("image/png", "scan.pdf"));
    }

    #[test]
    fn a_sent_file_is_named_by_a_uri_that_is_not_its_link() {
        assert_eq!(
            attachment_uri("Faktura 4711/ø.pdf"),
            "jmap-mcp://attachment/Faktura%204711%2F%C3%B8.pdf"
        );
    }

    fn mb(id: &str, name: &str, parent: Option<&str>, role: Option<&str>) -> Mailbox {
        Mailbox {
            id: id.into(),
            name: name.into(),
            parent_id: parent.map(Into::into),
            role: role.map(Into::into),
            ..Default::default()
        }
    }

    #[test]
    fn paths_and_lookup() {
        let list = vec![
            mb("a", "Inbox", None, Some("inbox")),
            mb("b", "Projects", None, None),
            mb("c", "Rust", Some("b"), None),
            mb("x", "Loop1", Some("y"), None),
            mb("y", "Loop2", Some("x"), None),
        ];
        let p = mailbox_paths(&list);
        assert_eq!(p["c"], "Projects/Rust");
        assert!(p["x"].contains("Loop1"));
        assert_eq!(find_mailbox(&list, "INBOX").unwrap().id, "a");
        assert_eq!(find_mailbox(&list, "projects/rust").unwrap().id, "c");
        assert_eq!(find_mailbox(&list, "rust").unwrap().id, "c");
        assert_eq!(find_mailbox(&list, "b").unwrap().id, "b");
        assert!(
            find_mailbox(&list, "nope")
                .unwrap_err()
                .to_string()
                .contains("Projects/Rust")
        );
    }

    #[test]
    fn dates() {
        assert_eq!(
            utc_date(&parse_date("2026-01-02").unwrap()),
            "2026-01-02T00:00:00Z"
        );
        assert_eq!(
            utc_date(&parse_date("2026-01-02T10:00:00+02:00").unwrap()),
            "2026-01-02T08:00:00Z"
        );
        assert!(parse_date("yesterday").is_err());
    }

    #[test]
    fn text_types() {
        assert!(is_text("text/plain; charset=utf-8"));
        assert!(is_text("application/ld+json"));
        assert!(!is_text("application/pdf"));
    }
}
