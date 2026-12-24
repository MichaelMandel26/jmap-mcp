//! Compact, model-friendly views of JMAP emails.

use std::collections::HashMap;

use chrono::{DateTime, SecondsFormat, Utc};
use serde::Serialize;

use crate::jmap::types::{Email, EmailAddress};

/// Email properties needed by [`summarize`].
pub const SUMMARY_PROPERTIES: &[&str] = &[
    "id",
    "threadId",
    "mailboxIds",
    "keywords",
    "receivedAt",
    "from",
    "to",
    "subject",
    "preview",
    "hasAttachment",
    "attachments",
    "size",
];

/// Email properties needed by [`full`].
pub const FULL_PROPERTIES: &[&str] = &[
    "id",
    "threadId",
    "mailboxIds",
    "keywords",
    "receivedAt",
    "sentAt",
    "from",
    "to",
    "cc",
    "bcc",
    "replyTo",
    "sender",
    "subject",
    "messageId",
    "inReplyTo",
    "references",
    "textBody",
    "htmlBody",
    "attachments",
    "bodyValues",
    "size",
    "hasAttachment",
    "preview",
];

/// Body part properties fetched with [`FULL_PROPERTIES`].
pub const BODY_PROPERTIES: &[&str] = &[
    "partId",
    "blobId",
    "size",
    "name",
    "type",
    "charset",
    "disposition",
    "cid",
];

/// The compact form of an email returned by searches.
#[derive(Debug, Serialize, PartialEq)]
pub struct Summary {
    pub id: String,
    pub thread: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub date: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub from: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub to: Vec<String>,
    pub subject: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub preview: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub flags: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub labels: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub mailboxes: Vec<String>,
    #[serde(skip_serializing_if = "is_zero_usize")]
    pub attachments: usize,
    #[serde(skip_serializing_if = "is_zero_u64")]
    pub size: u64,
}

/// A downloadable part.
#[derive(Debug, Clone, Serialize, serde::Deserialize, PartialEq)]
pub struct Attachment {
    pub id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(default, rename = "type", skip_serializing_if = "String::is_empty")]
    pub content_type: String,
    pub size: u64,
}

/// The full form of an email.
#[derive(Debug, Serialize)]
pub struct Message {
    pub id: String,
    pub thread: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub mailboxes: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub flags: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub labels: Vec<String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub received_at: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub sent_at: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub from: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub sender: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub reply_to: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub to: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub cc: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub bcc: Vec<String>,
    pub subject: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub message_id: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub in_reply_to: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub references: Vec<String>,
    pub body: String,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub body_truncated: bool,
    pub body_length: usize,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub body_from_html: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<Attachment>,
}

fn is_zero_usize(n: &usize) -> bool {
    *n == 0
}

fn is_zero_u64(n: &u64) -> bool {
    *n == 0
}

/// Formats an address as "Name <addr>".
pub fn address(a: &EmailAddress) -> String {
    match a.name.as_deref() {
        None | Some("") => a.email.clone(),
        Some(n) if n == a.email => a.email.clone(),
        Some(n) => format!("{n} <{}>", a.email),
    }
}

/// Formats a list of addresses.
pub fn addresses(list: Option<&Vec<EmailAddress>>) -> Vec<String> {
    list.into_iter()
        .flatten()
        .map(address)
        .filter(|s| !s.is_empty())
        .collect()
}

/// Maps JMAP keywords to short flag names; unread is the absence of $seen.
pub fn flags(kw: &HashMap<String, bool>) -> Vec<String> {
    let has = |k: &str| kw.get(k).copied().unwrap_or(false);
    let mut out = Vec::new();
    if !has("$seen") {
        out.push("unread".to_string());
    }
    for (k, name) in [
        ("$flagged", "flagged"),
        ("$draft", "draft"),
        ("$answered", "answered"),
        ("$forwarded", "forwarded"),
        ("$junk", "junk"),
    ] {
        if has(k) {
            out.push(name.to_string());
        }
    }
    out.sort();
    out
}

/// Whether a keyword means something to mail servers or programs, so that it is not a label. Some
/// programs mark spam without the $.
pub fn reserved_keyword(k: &str) -> bool {
    let k = k.to_ascii_lowercase();
    k.starts_with(['$', '\\']) || matches!(&*k, "junk" | "nonjunk" | "notjunk")
}

/// The labels of an email: the keywords that people and their programs chose.
pub fn labels(kw: &HashMap<String, bool>) -> Vec<String> {
    let mut out: Vec<String> = kw
        .iter()
        .filter(|(k, set)| **set && !reserved_keyword(k))
        .map(|(k, _)| k.clone())
        .collect();
    out.sort();
    out
}

/// Maps the mailbox ids of an email to mailbox paths.
pub fn mailbox_names(ids: &HashMap<String, bool>, names: &HashMap<String, String>) -> Vec<String> {
    let mut out: Vec<String> = ids
        .iter()
        .filter(|(_, v)| **v)
        .map(|(id, _)| names.get(id).cloned().unwrap_or_else(|| id.clone()))
        .collect();
    out.sort();
    out
}

pub fn date(t: Option<&DateTime<Utc>>) -> String {
    t.map(|t| t.to_rfc3339_opts(SecondsFormat::Secs, true))
        .unwrap_or_default()
}

/// Builds the compact form of an email.
pub fn summarize(e: &Email, mailboxes: &HashMap<String, String>) -> Summary {
    let n_att = e.attachments.as_ref().map_or(0, Vec::len);
    Summary {
        id: e.id.clone(),
        thread: e.thread_id.clone().unwrap_or_default(),
        date: date(e.received_at.as_ref()),
        from: e
            .from
            .as_ref()
            .and_then(|f| f.first())
            .map(address)
            .unwrap_or_default(),
        to: addresses(e.to.as_ref()),
        subject: e.subject.clone().unwrap_or_default(),
        preview: e.preview.clone().unwrap_or_default(),
        flags: flags(&e.keywords),
        labels: labels(&e.keywords),
        mailboxes: mailbox_names(&e.mailbox_ids, mailboxes),
        attachments: if n_att == 0 && e.has_attachment {
            1
        } else {
            n_att
        },
        size: e.size,
    }
}

/// Lists the attachments of an email.
pub fn attachments(e: &Email) -> Vec<Attachment> {
    e.attachments
        .iter()
        .flatten()
        .filter_map(|p| {
            Some(Attachment {
                id: p.blob_id.clone()?,
                name: p.name.clone().unwrap_or_default(),
                content_type: p.content_type.clone().unwrap_or_default(),
                size: p.size,
            })
        })
        .collect()
}

/// Builds the complete form of an email, with its body cut to `max_chars` characters.
pub fn full(e: &Email, mailboxes: &HashMap<String, String>, max_chars: usize) -> Message {
    let (body, from_html, server_truncated) = body_text(e);
    let body_length = body.chars().count();
    let (body, truncated) = truncate(&body, max_chars);
    Message {
        id: e.id.clone(),
        thread: e.thread_id.clone().unwrap_or_default(),
        mailboxes: mailbox_names(&e.mailbox_ids, mailboxes),
        flags: flags(&e.keywords),
        labels: labels(&e.keywords),
        received_at: date(e.received_at.as_ref()),
        sent_at: date(e.sent_at.as_ref()),
        from: addresses(e.from.as_ref()),
        sender: addresses(e.sender.as_ref()),
        reply_to: addresses(e.reply_to.as_ref()),
        to: addresses(e.to.as_ref()),
        cc: addresses(e.cc.as_ref()),
        bcc: addresses(e.bcc.as_ref()),
        subject: e.subject.clone().unwrap_or_default(),
        message_id: e.message_id.clone().unwrap_or_default(),
        in_reply_to: e.in_reply_to.clone().unwrap_or_default(),
        references: e.references.clone().unwrap_or_default(),
        body: body.to_string(),
        body_truncated: truncated || server_truncated,
        body_length,
        body_from_html: from_html,
        attachments: attachments(e),
    }
}

/// Returns the plain text of an email, converting HTML when no text part exists.
pub fn body_text(e: &Email) -> (String, bool, bool) {
    let parts = match &e.text_body {
        Some(p) if !p.is_empty() => p,
        _ => match &e.html_body {
            Some(p) => p,
            None => return (String::new(), false, false),
        },
    };
    let (mut out, mut from_html, mut truncated) = (String::new(), false, false);
    for p in parts {
        let Some(v) = p.part_id.as_ref().and_then(|id| e.body_values.get(id)) else {
            continue;
        };
        truncated |= v.is_truncated;
        let mut s = v.value.clone();
        if p.content_type
            .as_deref()
            .is_some_and(|t| t.eq_ignore_ascii_case("text/html"))
        {
            s = html_to_text(&s);
            from_html = true;
        }
        if !out.is_empty() {
            out.push_str("\n\n");
        }
        out.push_str(s.trim());
    }
    (out, from_html, truncated)
}

/// Renders HTML as plain text without executing anything.
///
/// Tables are read one cell to a line. Email lays out its pages with nested
/// tables, and drawn as a grid they came out as box drawing, with every row
/// padded to the widest cell in its column. A booking confirmation was then
/// mostly borders and spaces. Runs of blank lines, which spacer cells leave,
/// are kept to one.
pub fn html_to_text(html: &str) -> String {
    let text = html2text::config::plain_no_decorate()
        .link_footnotes(false)
        .raw_mode(true)
        .allow_width_overflow()
        .string_from_read(html.as_bytes(), 1_000_000)
        .unwrap_or_default();
    let mut lines: Vec<&str> = Vec::new();
    for line in text.lines().map(str::trim_end) {
        if line.is_empty() && lines.last().is_none_or(|last| last.is_empty()) {
            continue;
        }
        lines.push(line);
    }
    while lines.last().is_some_and(|last| last.is_empty()) {
        lines.pop();
    }
    lines.join("\n")
}

/// Cuts s to at most `max` characters; 0 means no limit.
pub fn truncate(s: &str, max: usize) -> (&str, bool) {
    if max == 0 {
        return (s, false);
    }
    match s.char_indices().nth(max) {
        Some((i, _)) => (&s[..i], true),
        None => (s, false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jmap::types::{BodyPart, BodyValue};

    #[test]
    fn addresses_format() {
        assert_eq!(
            address(&EmailAddress::new("Alice", "a@x.com")),
            "Alice <a@x.com>"
        );
        assert_eq!(address(&EmailAddress::new("", "a@x.com")), "a@x.com");
        assert_eq!(address(&EmailAddress::new("a@x.com", "a@x.com")), "a@x.com");
    }

    #[test]
    fn flag_names() {
        let kw = HashMap::from([("$seen".to_string(), true), ("$flagged".to_string(), true)]);
        assert_eq!(flags(&kw), vec!["flagged"]);
        assert_eq!(flags(&HashMap::new()), vec!["unread"]);
        let kw = ["$seen", "work", "$junk", "NonJunk", "home"].map(|k| (k.to_string(), true));
        assert_eq!(labels(&HashMap::from(kw)), vec!["home", "work"]);
    }

    #[test]
    fn truncation() {
        assert_eq!(truncate("héllo", 2), ("hé", true));
        assert_eq!(truncate("héllo", 5), ("héllo", false));
        assert_eq!(truncate("héllo", 0), ("héllo", false));
    }

    /// A booking email laid out with nested tables, as airlines and shops
    /// send them. The data is made up.
    const LAYOUT_TABLES: &str = r#"<html><body>
<table width="100%" cellpadding="0" cellspacing="0" border="0"><tr><td align="center">
  <table width="600" cellpadding="0" cellspacing="0" border="0">
    <tr><td><img src="https://example.com/logo.png" alt="Airline"></td>
        <td align="right">Booking reference: ABC123</td></tr>
    <tr><td colspan="2">
      <table width="100%" cellpadding="8" border="0">
        <tr><td><b>Flight</b></td><td><b>Departure</b></td><td><b>Arrival</b></td></tr>
        <tr><td>XY 601</td><td>Bergen 2027-01-14 07:00</td><td>Oslo 2027-01-14 07:55</td></tr>
        <tr><td>XY 4401</td><td>Oslo 2027-01-14 09:10</td><td>Stockholm 2027-01-14 10:15</td></tr>
      </table>
    </td></tr>
    <tr><td colspan="2"><p>Passenger: Jane Doe</p></td></tr>
  </table>
</td></tr></table>
</body></html>"#;

    #[test]
    fn layout_tables_render_as_text() {
        let text = html_to_text(LAYOUT_TABLES);
        for want in [
            "Booking reference: ABC123",
            "XY 601",
            "Bergen 2027-01-14 07:00",
            "Stockholm 2027-01-14 10:15",
            "Passenger: Jane Doe",
        ] {
            assert!(text.lines().any(|l| l.trim() == want), "{want:?} in {text}");
        }
        assert!(
            !text.chars().any(|c| ('\u{2500}'..='\u{257f}').contains(&c)),
            "no box drawing: {text}"
        );
        assert!(!text.contains("\n\n\n"), "{text}");
    }

    /// Laid out as a grid, every row is padded to the widest cell in its
    /// column, so a paragraph in one row tripled the size of the table.
    #[test]
    fn a_wide_cell_does_not_pad_the_rows_below_it() {
        let para = "Thank you for flying with us. ".repeat(60);
        let html = format!(
            "<table><tr><td><p>{para}</p></td><td></td></tr>\
             <tr><td>Gate</td><td>B12</td></tr>\
             <tr><td>&nbsp;</td><td height=\"20\"></td></tr>\
             <tr><td>Seat</td><td>14C</td></tr></table>"
        );
        let text = html_to_text(&html);
        assert!(
            text.chars().count() < para.len() + 100,
            "{} chars for {} of text",
            text.chars().count(),
            para.len() + 13
        );
        assert!(text.contains("B12") && text.contains("14C"), "{text}");
        assert!(!text.contains("\n\n\n"), "{text:?}");
    }

    #[test]
    fn html_bodies() {
        let e = Email {
            id: "e1".into(),
            html_body: Some(vec![BodyPart {
                part_id: Some("1".into()),
                content_type: Some("text/html".into()),
                ..Default::default()
            }]),
            body_values: HashMap::from([(
                "1".to_string(),
                BodyValue {
                    value: "<p>Hello <b>world</b></p><script>alert(1)</script><ul><li>one</li></ul><a href=\"https://x\">link</a>"
                        .into(),
                    is_truncated: false,
                },
            )]),
            ..Default::default()
        };
        let (text, from_html, truncated) = body_text(&e);
        assert!(from_html && !truncated);
        assert!(text.contains("Hello world"), "{text}");
        assert!(text.contains("one"), "{text}");
        assert!(!text.contains("alert"), "{text}");
        assert!(!text.contains("https://x"), "{text}");
    }
}
