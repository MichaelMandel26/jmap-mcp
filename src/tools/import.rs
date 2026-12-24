//! Adding the calendar (.ics) and contact (.vcf) attachments of an email.
//!
//! The mail server parses the files itself (CalendarEvent/parse, ContactCard/parse). Imported
//! events become private copies: participants and scheduling properties are dropped, so nothing
//! is ever sent to the organizer. An event already in the calendar (same UID) is updated, which
//! is how airlines and booking sites deliver schedule changes and cancellations.

use std::collections::{BTreeSet, HashMap, HashSet};

use rmcp::model::{CallToolResult, Tool, ToolAnnotations};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use super::{
    MailServer, Stop,
    approve::{MAX_QUESTION, describe, named, readers},
    calendar::{CalContext, CalendarInfo, all_occurrences, event_view, repetition},
    contacts::{BookInfo, ContactsContext, card_view},
    dialog::Dialog,
    json,
    tasks::is_task,
    tool,
};
use crate::jmap::{self, Request, types::GetResponse};

pub fn import_tool() -> Tool {
    tool::<ImportInput>(
        "import_from_email",
        "Add the calendar (.ics, e.g. a flight, hotel or meeting invitation) and contact (.vcf) attachments of an email to the calendar and address book. Events already in the calendar (same UID) are updated, so a schedule change or cancellation from the same sender replaces the old version. Imported events are private copies: no reply or invitation is sent. When the email has no such attachment, read it with get_email and use create_event or create_contact instead.".into(),
        ToolAnnotations::with_title("Import from email").destructive(false).idempotent(true).open_world(true),
    )
}

#[derive(Deserialize, JsonSchema, Default)]
#[serde(deny_unknown_fields)]
pub struct ImportInput {
    /// Email address of the connected account to use; defaults to the default account
    #[serde(default)]
    pub account: Option<String>,
    /// Email id
    pub email_id: String,
    /// Only this attachment (id from get_email); default every calendar and contact attachment
    #[serde(default)]
    pub attachment_id: Option<String>,
    /// Calendar name or id; default the default calendar
    #[serde(default)]
    pub calendar: Option<String>,
    /// Address book name or id; default the default address book
    #[serde(default)]
    pub address_book: Option<String>,
    /// Reminders for imported events, in minutes before the start (replaces those in the file)
    #[serde(default)]
    pub reminders_minutes: Option<Vec<u32>>,
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Kind {
    Calendar,
    Contact,
}

#[derive(Debug, Clone)]
struct Part {
    blob_id: String,
    name: String,
    kind: Kind,
}

fn kind_of(content_type: &str, name: &str) -> Option<Kind> {
    let t = content_type.to_ascii_lowercase();
    let n = name.to_ascii_lowercase();
    if matches!(
        t.as_str(),
        "text/calendar" | "application/ics" | "text/x-vcalendar" | "application/calendar"
    ) || n.ends_with(".ics")
        || n.ends_with(".vcs")
    {
        return Some(Kind::Calendar);
    }
    if matches!(
        t.as_str(),
        "text/vcard" | "text/x-vcard" | "text/directory" | "application/vcard"
    ) || n.ends_with(".vcf")
    {
        return Some(Kind::Contact);
    }
    None
}

/// The kinds of importable parts ("calendar", "contact") in a body structure.
pub(super) fn importable(structure: &Value, out: &mut Vec<&'static str>) {
    let mut parts = Vec::new();
    find_parts(structure, &mut parts);
    for p in parts {
        let k = match p.kind {
            Kind::Calendar => "calendar",
            Kind::Contact => "contact",
        };
        if !out.contains(&k) {
            out.push(k);
        }
    }
}

/// Calendar and contact parts of a body structure, in order, without duplicates.
fn find_parts(structure: &Value, out: &mut Vec<Part>) {
    if let Some(subs) = structure["subParts"].as_array() {
        for s in subs {
            find_parts(s, out);
        }
        return;
    }
    let (Some(blob), t) = (
        structure["blobId"].as_str(),
        structure["type"].as_str().unwrap_or_default(),
    ) else {
        return;
    };
    let name = structure["name"].as_str().unwrap_or_default();
    if let Some(kind) = kind_of(t, name)
        && !out.iter().any(|p| p.blob_id == blob)
    {
        out.push(Part {
            blob_id: blob.to_string(),
            name: name.to_string(),
            kind,
        });
    }
}

/// Properties of a parsed event that make it a scheduling message rather than a private event,
/// that the server sets, or that make it send something.
const DROPPED: &[&str] = &[
    "id",
    "baseEventId",
    "calendarIds",
    "isDraft",
    "isOrigin",
    "method",
    "participants",
    "organizerCalendarAddress",
    "replyTo",
    "sentBy",
    "requestStatus",
    "iCalendar",
    "created",
    "updated",
    "mayInviteSelf",
    "mayInviteOthers",
    "hideAttendees",
    "utcStart",
    "utcEnd",
    "blobId",
    // The server sends reminders of the kind "email" itself, to whom and with the words the file
    // says, whatever this server may do. Patches in other languages could bring them back.
    "alerts",
    "useDefaultAlerts",
    "localizations",
];

/// Whether a property, or a patch of something inside it ("alerts/a1/action"), is dropped.
fn dropped(key: &str) -> bool {
    let top = key.trim_start_matches('/').split('/').next();
    top.is_some_and(|t| DROPPED.contains(&t))
}

/// Properties cleared on an update when the new version no longer has them.
const RESET: &[&str] = &[
    "due",
    "description",
    "locations",
    "virtualLocations",
    "recurrenceRule",
    "recurrenceRules",
    "excludedRecurrenceRules",
    "recurrenceOverrides",
    "links",
    "status",
    "showWithoutTime",
    "timeZone",
    "endTimeZone",
];

/// Makes a parsed event a private event: drops scheduling and server-set properties and nulls.
pub fn private_event(mut ev: Value) -> (Value, Option<String>) {
    let method = ev["method"].as_str().map(str::to_ascii_lowercase);
    if let Some(m) = ev.as_object_mut() {
        m.retain(|k, v| !v.is_null() && !dropped(k));
        if let Some(Value::Object(ov)) = m.get_mut("recurrenceOverrides") {
            for o in ov.values_mut() {
                if let Some(o) = o.as_object_mut() {
                    o.retain(|k, _| !dropped(k));
                }
            }
        }
    }
    (ev, method)
}

/// The changes turning `old` into `new` (top-level properties).
fn diff(old: &Value, new: &Value) -> Map<String, Value> {
    let mut patch = Map::new();
    if let Some(n) = new.as_object() {
        for (k, v) in n {
            if k == "uid" || k == "@type" {
                continue;
            }
            if old.get(k) != Some(v) {
                patch.insert(k.clone(), v.clone());
            }
        }
    }
    for k in RESET {
        if new.get(*k).is_none() && old.get(*k).is_some_and(|v| !v.is_null()) {
            patch.insert((*k).to_string(), Value::Null);
        }
    }
    // A task has a due date or a duration, not both.
    if new.get("due").is_some() && old.get("duration").is_some_and(|v| !v.is_null()) {
        patch.insert("duration".into(), Value::Null);
    }
    patch
}

/// When the reminders of an event go off.
fn offsets(ev: &Value) -> BTreeSet<&str> {
    ev["alerts"]
        .as_object()
        .into_iter()
        .flat_map(|m| m.values())
        .filter_map(|a| a["trigger"]["offset"].as_str())
        .collect()
}

fn is_cancelled(ev: &Value, method: Option<&str>) -> bool {
    method == Some("cancel") || ev["status"].as_str() == Some("cancelled")
}

impl MailServer {
    pub(super) async fn import_from_email(
        &self,
        d: &mut Dialog<'_>,
        input: ImportInput,
    ) -> Result<CallToolResult, Stop> {
        let m = self.mail(d, input.account.as_deref()).await?;
        let mut r = Request::new();
        let g = r.invoke(
            "Email/get",
            json!({"accountId": m.id, "ids": [input.email_id], "properties": ["id", "subject", "bodyStructure"],
                   "bodyProperties": ["partId", "blobId", "size", "name", "type", "subParts"]}),
        );
        let email = m
            .c()
            .call(r)
            .await?
            .get::<GetResponse<Value>>(&g)?
            .list
            .into_iter()
            .next()
            .ok_or_else(|| Stop::msg(format!("email {} not found", input.email_id)))?;
        let mut parts = Vec::new();
        find_parts(&email["bodyStructure"], &mut parts);
        if let Some(a) = input.attachment_id.as_deref().filter(|a| !a.is_empty()) {
            parts.retain(|p| p.blob_id == a);
            if parts.is_empty() {
                return Err(Stop::msg(format!(
                    "attachment {a} is not a calendar (.ics) or contact (.vcf) file of this email"
                )));
            }
        }
        if parts.is_empty() {
            return Err(Stop::msg(
                "this email has no calendar (.ics) or contact (.vcf) attachment: read it with get_email and use create_event or create_contact",
            ));
        }

        // First everything is looked at, then the user is asked once, and only then is anything
        // written: newer clients run the whole call again with the answer.
        let mut steps = Vec::new();
        let mut calendars = None;
        let mut contacts = None;
        let cal_parts: Vec<&Part> = parts.iter().filter(|p| p.kind == Kind::Calendar).collect();
        if !cal_parts.is_empty() {
            let cal = self.cal(d, Some(&m.acct.email)).await?;
            if !cal.c().has_capability(jmap::CAP_CALENDARS_PARSE).await {
                return Err(Stop::msg(
                    "the mail server cannot read calendar files (JMAP calendar parsing is not offered)",
                ));
            }
            let calendar = cal.calendar(input.calendar.as_deref()).await?;
            let names: Names = cal
                .calendars()
                .await?
                .into_iter()
                .map(|c| (c.id, c.name))
                .collect();
            let shared = cal.read_by_others().await?;
            let blobs = copy_blobs(&cal.acct.client, &m.id, &cal.id, &cal_parts).await?;
            let mut r = Request::new();
            let p = r.invoke(
                "CalendarEvent/parse",
                json!({"accountId": cal.id, "blobIds": blobs}),
            );
            let parsed = cal.c().call(r).await?.get::<Value>(&p)?;
            let mut found = Vec::new();
            for (part, blob) in cal_parts.iter().zip(&blobs) {
                let events = parsed["parsed"][blob]
                    .as_array()
                    .cloned()
                    .unwrap_or_default();
                if events.is_empty() {
                    steps.push(Step::Report(json!({"file": part.name, "action": "skipped", "reason": "no event could be read from this file"})));
                    continue;
                }
                for (i, mut ev) in events.into_iter().enumerate() {
                    ensure_uid(&mut ev, &part.blob_id, i);
                    match not_an_event(&ev) {
                        Some(reason) => steps
                            .push(Step::Report(json!({"kind": "event", "action": "skipped",
                            "reason": reason, "title": ev["title"], "start": ev["start"]}))),
                        None => found.push(ev),
                    }
                }
            }
            let newest = newest(&found);
            for (i, ev) in found.into_iter().enumerate() {
                if !newest.contains(&i) {
                    steps.push(Step::Report(json!({"kind": "event", "action": "skipped",
                        "reason": "this email has the same event again, in this or a newer version", "title": ev["title"]})));
                    continue;
                }
                let reminders = input.reminders_minutes.as_deref();
                steps.push(plan_event(&cal, &calendar, ev, reminders, &names, &shared).await?);
            }
            calendars = Some((cal, names));
        }

        let card_parts: Vec<&Part> = parts.iter().filter(|p| p.kind == Kind::Contact).collect();
        if !card_parts.is_empty() {
            let con = self.contacts(d, Some(&m.acct.email)).await?;
            if !con.c().has_capability(jmap::CAP_CONTACTS_PARSE).await {
                return Err(Stop::msg(
                    "the mail server cannot read contact files (JMAP contact parsing is not offered)",
                ));
            }
            let book = con.book(input.address_book.as_deref()).await?;
            let names: Names = con
                .books()
                .await?
                .into_iter()
                .map(|b| (b.id, b.name))
                .collect();
            let mut seen = HashSet::new();
            let blobs = copy_blobs(&con.acct.client, &m.id, &con.id, &card_parts).await?;
            let mut r = Request::new();
            let p = r.invoke(
                "ContactCard/parse",
                json!({"accountId": con.id, "blobIds": blobs}),
            );
            let parsed = con.c().call(r).await?.get::<Value>(&p)?;
            for (part, blob) in card_parts.iter().zip(&blobs) {
                let cards = parsed["parsed"][blob]
                    .as_array()
                    .cloned()
                    .unwrap_or_default();
                if cards.is_empty() {
                    steps.push(Step::Report(json!({"file": part.name, "action": "skipped", "reason": "no contact could be read from this file"})));
                    continue;
                }
                for (i, mut card) in cards.into_iter().enumerate() {
                    ensure_uid(&mut card, &part.blob_id, i);
                    steps.push(plan_contact(&con, &book, card, &mut seen, &names).await?);
                }
            }
            contacts = Some((con, names));
        }

        // One question, with as much as fits. What does not is asked when the import is repeated.
        let mut msg = String::from("An email wants this. Allow it?");
        let mut asking = false;
        let mut others = 0;
        for step in &mut steps {
            let Step::Write { ask, undone, .. } = step else {
                continue;
            };
            let Some(part) = ask else {
                others += 1;
                continue;
            };
            let room = MAX_QUESTION - OTHERS_ROOM - msg.chars().count();
            if part.chars().count() + 2 <= room {
                msg.push_str("\n\n");
                msg.push_str(part);
                asking = true;
            } else {
                undone["reason"] = if asking {
                    "there was no room for this in the question: import the email again once this is settled, or tell the user"
                } else {
                    "this is too long to show the user, who has to approve it"
                }
                .into();
                *step = Step::Report(undone.take());
            }
        }
        let refused = if !asking {
            None
        } else {
            if others > 0 {
                msg.push_str(&format!(
                    "\n\nWhatever you answer, {others} new entries from this email are added where only you can read them."
                ));
            }
            match d
                .approve("confirm_import", &msg, "This part of the import")
                .await
            {
                Ok(()) => None,
                Err(Stop::Error(e)) => Some(format!("{e:#}")),
                Err(other) => return Err(other),
            }
        };
        let mut results = Vec::new();
        for step in steps {
            let (ask, mut undone, write) = match step {
                Step::Report(r) => {
                    results.push(r);
                    continue;
                }
                Step::Write { ask, undone, write } => (ask, undone, write),
            };
            // One item that fails does not hide what became of the others.
            let failed = match (ask.and(refused.as_ref()), write) {
                (Some(reason), _) => reason.clone(),
                (None, write) => match write.run(calendars.as_ref(), contacts.as_ref()).await {
                    Ok(r) => {
                        results.push(r);
                        continue;
                    }
                    Err(e) => e.text(),
                },
            };
            undone["reason"] = failed.into();
            results.push(undone);
        }
        json(&json!({"account": m.acct.email, "email": email["subject"], "results": results}))
    }
}

/// Left free in a question for the line about what happens without it.
const OTHERS_ROOM: usize = 200;

/// Stalwart does not translate the repetition of a task without a start, so an import would lose it.
fn repeats_without_start(ev: &Value) -> bool {
    is_task(ev) && ev["start"].is_null() && repetition(ev).is_some()
}

const REPEATS_WITHOUT_START: &str =
    "a repeating task without a start cannot be imported: tell the user";

/// Why something in a calendar file is not an event of its own. It has the UID of the event it is
/// about, and must not take its place.
fn not_an_event(ev: &Value) -> Option<&'static str> {
    if !ev["recurrenceId"].is_null() {
        return Some(
            "this changes or cancels one date of a repeating event, which cannot be imported: tell the user",
        );
    }
    if repeats_without_start(ev) {
        return Some(REPEATS_WITHOUT_START);
    }
    let reply = ev["method"]
        .as_str()
        .is_some_and(|m| m.eq_ignore_ascii_case("reply"));
    reply.then_some("this is a reply to an invitation, not an event")
}

/// Which of these events to use when some have the same UID, by position: the highest version, and
/// of equal ones a cancellation, then the last.
fn newest(events: &[Value]) -> HashSet<usize> {
    let mut best: HashMap<&str, (u64, bool, usize)> = HashMap::new();
    for (i, ev) in events.iter().enumerate() {
        let cancelled = is_cancelled(ev, ev["method"].as_str());
        let version = (ev["sequence"].as_u64().unwrap_or(0), cancelled, i);
        let b = best
            .entry(ev["uid"].as_str().unwrap_or_default())
            .or_insert(version);
        *b = version.max(*b);
    }
    best.into_values().map(|(_, _, i)| i).collect()
}

/// What to do with one item of a file.
enum Step {
    /// Nothing but tell.
    Report(Value),
    Write {
        /// Its part of the question, when the user has to approve it.
        ask: Option<String>,
        /// What to tell when it was not done, without the reason.
        undone: Value,
        write: Write,
    },
}

enum Write {
    NewEvent(Value),
    ChangeEvent {
        id: String,
        patch: Map<String, Value>,
        cancelled: bool,
    },
    NewContact(Value),
}

type Names = HashMap<String, String>;

impl Write {
    /// Writes it, and returns what to tell. An error means that it was not written.
    async fn run(
        self,
        calendars: Option<&(CalContext, Names)>,
        contacts: Option<&(ContactsContext, Names)>,
    ) -> Result<Value, Stop> {
        let calendars = || calendars.ok_or_else(|| Stop::msg("no calendar"));
        match self {
            Write::NewEvent(ev) => {
                let (cal, names) = calendars()?;
                let id = cal.create(ev).await?;
                Ok(
                    json!({"kind": "event", "action": "created", "event": show_event(cal, &id, names).await}),
                )
            }
            Write::ChangeEvent {
                id,
                patch,
                cancelled,
            } => {
                let (cal, names) = calendars()?;
                let changed: Vec<String> = patch.keys().cloned().collect();
                cal.update(&id, patch).await?;
                let event = show_event(cal, &id, names).await;
                Ok(if cancelled {
                    json!({"kind": "event", "action": "cancelled",
                        "note": "the event is kept, marked cancelled; delete it with delete_event if the user wants",
                        "event": event})
                } else {
                    json!({"kind": "event", "action": "updated", "changed": changed, "event": event})
                })
            }
            Write::NewContact(card) => {
                let (con, names) = contacts.ok_or_else(|| Stop::msg("no address book"))?;
                let id = con.create(card).await?;
                let contact = match con.card(&id).await {
                    Ok(c) => card_view(&c, names, false),
                    Err(e) => unread(&id, &e),
                };
                Ok(json!({"kind": "contact", "action": "created", "contact": contact}))
            }
        }
    }
}

/// An event that was just written, as the server has it.
async fn show_event(cal: &CalContext, id: &str, names: &Names) -> Value {
    match cal.event(id).await {
        Ok(ev) => event_view(&ev, names, false),
        Err(e) => unread(id, &e),
    }
}

/// Something that was written but could not be read again.
fn unread(id: &str, e: &Stop) -> Value {
    json!({"id": id, "note": format!("saved, but reading it again failed: {}", e.text())})
}

/// What a contact in a file means for the address book. `seen` holds what identifies the contacts
/// of this email so far.
async fn plan_contact(
    con: &ContactsContext,
    book: &BookInfo,
    mut card: Value,
    seen: &mut HashSet<String>,
    names: &Names,
) -> Result<Step, Stop> {
    if let Some(o) = card.as_object_mut() {
        o.retain(|k, v| {
            !v.is_null() && !matches!(k.as_str(), "id" | "addressBookIds" | "vCard" | "blobId")
        });
    }
    let emails: Vec<String> = card["emails"]
        .as_object()
        .into_iter()
        .flat_map(|e| e.values())
        .filter_map(|e| e["address"].as_str().map(str::to_owned))
        .collect();
    // A contact may have the same address twice, for home and work.
    let mut own: HashSet<String> = emails.iter().map(|e| e.trim().to_lowercase()).collect();
    own.insert(format!("uid:{}", card["uid"]));
    let twice = !seen.is_disjoint(&own);
    seen.extend(own);
    if twice {
        return Ok(Step::Report(
            json!({"kind": "contact", "action": "skipped", "reason": "this email has the contact twice",
            "contact": card_view(&card, names, false)}),
        ));
    }
    let known = if emails.is_empty() {
        let filter = json!({"uid": card["uid"]});
        let (ids, _) = con.query_in(&book.account, filter, 5).await?;
        con.cards(&ids).await?
    } else {
        con.with_emails_in(&book.account, &emails).await?
    };
    if let Some(existing) = known.into_iter().next() {
        return Ok(Step::Report(json!({"kind": "contact", "action": "exists",
            "reason": "this contact exists; use update_contact to add details",
            "contact": card_view(&existing, names, false)})));
    }
    card["addressBookIds"] = json!({book.id.clone(): true});
    if card.get("@type").is_none() {
        card["@type"] = "Card".into();
    }
    Ok(Step::Write {
        ask: book.place().addition(&card),
        undone: json!({"kind": "contact", "action": "not_created", "contact": card_view(&card, names, false)}),
        write: Write::NewContact(card),
    })
}

/// Makes blobs of the mail account readable in another account (Blob/copy), when they differ.
async fn copy_blobs(
    c: &jmap::Client,
    from: &str,
    to: &str,
    parts: &[&Part],
) -> anyhow::Result<Vec<String>> {
    let ids: Vec<String> = parts.iter().map(|p| p.blob_id.clone()).collect();
    if from == to {
        return Ok(ids);
    }
    let mut r = Request::new();
    let cp = r.invoke(
        "Blob/copy",
        json!({"fromAccountId": from, "accountId": to, "blobIds": ids}),
    );
    let resp = c.call(r).await?.get::<Value>(&cp)?;
    ids.iter()
        .map(|id| {
            resp["copied"][id]
                .as_str()
                .map(str::to_owned)
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "could not copy the attachment to the calendar or contacts account"
                    )
                })
        })
        .collect()
}

/// Gives something in a file an identifier if it has none, the same each time the file is read.
/// An import that is repeated must find what it added.
fn ensure_uid(item: &mut Value, blob: &str, index: usize) {
    if item["uid"].as_str().is_none_or(str::is_empty) {
        let sum = Sha256::digest(format!("{blob}\u{0}{index}").as_bytes());
        item["uid"] = format!("import-{}", hex::encode(&sum[..16])).into();
    }
}

/// The change an email wants to make to an event that is already in the calendar. The user has to
/// approve it: anyone who knows or guesses its UID can write such an attachment, and neither the
/// sender's address nor the organizer named in the file proves where it came from.
fn change_event(
    old: &Value,
    patch: Map<String, Value>,
    cancelled: bool,
    names: &Names,
    shared: &BTreeSet<String>,
) -> Step {
    let view = event_view(old, names, false);
    let ask = super::policy::LOCKED.then(|| {
        format!(
            "Change the {} {} ({}{})?{}\n{}",
            if is_task(old) { "task" } else { "event" },
            named(view["title"].as_str().unwrap_or_default()),
            view["start"]
                .as_str()
                .or(view["due"].as_str())
                .unwrap_or("no date"),
            all_occurrences(old),
            readers(shared, old, "calendarIds"),
            describe(old, &patch)
        )
    });
    Step::Write {
        ask,
        undone: json!({"kind": "event", "action": "not_changed", "wanted_change": patch, "event": view}),
        write: Write::ChangeEvent {
            id: old["id"].as_str().unwrap_or_default().to_string(),
            patch,
            cancelled,
        },
    }
}

/// What an event in a file means for the calendar.
async fn plan_event(
    cal: &CalContext,
    calendar: &CalendarInfo,
    parsed: Value,
    reminders: Option<&[u32]>,
    names: &Names,
    shared: &BTreeSet<String>,
) -> Result<Step, Stop> {
    let (mut ev, method) = private_event(parsed);
    if let Some(m) = reminders {
        ev["alerts"] = super::calendar::alerts_value(m);
        ev["useDefaultAlerts"] = false.into();
    }
    let cancelled = is_cancelled(&ev, method.as_deref());
    let uid = ev["uid"].as_str().map(str::to_owned);
    let existing = match &uid {
        Some(u) => {
            let (ids, _) = cal
                .query_in(&calendar.account, json!({"uid": u}), 5)
                .await?;
            cal.events(&ids)
                .await?
                .into_iter()
                .find(|e| e["uid"].as_str() == Some(u.as_str()))
        }
        None => None,
    };
    let Some(old) = existing else {
        if cancelled {
            return Ok(Step::Report(
                json!({"kind": "event", "action": "skipped", "reason": "this is a cancellation of an event that is not in the calendar",
                "title": ev["title"]}),
            ));
        }
        ev["calendarIds"] = json!({calendar.id.clone(): true});
        if ev.get("@type").is_none() {
            ev["@type"] = "Event".into();
        }
        return Ok(Step::Write {
            ask: calendar.place().addition(&ev),
            undone: json!({"kind": "event", "action": "not_created", "title": ev["title"]}),
            write: Write::NewEvent(ev),
        });
    };
    if is_task(&old) != is_task(&ev) {
        return Ok(Step::Report(
            json!({"kind": "event", "action": "skipped", "reason": "something else in the calendar has the identifier of this one",
            "title": ev["title"], "event": event_view(&old, names, false)}),
        ));
    }
    if repeats_without_start(&old) {
        return Ok(Step::Report(
            json!({"kind": "event", "action": "skipped", "reason": REPEATS_WITHOUT_START,
            "title": ev["title"], "event": event_view(&old, names, false)}),
        ));
    }
    let (old_seq, new_seq) = (
        old["sequence"].as_u64().unwrap_or(0),
        ev["sequence"].as_u64().unwrap_or(0),
    );
    if new_seq < old_seq {
        return Ok(Step::Report(
            json!({"kind": "event", "action": "unchanged", "reason": "the calendar has a newer version of this event",
            "event": event_view(&old, names, false)}),
        ));
    }
    if cancelled {
        if old["status"].as_str() == Some("cancelled") {
            return Ok(Step::Report(
                json!({"kind": "event", "action": "unchanged", "reason": "already cancelled", "event": event_view(&old, names, false)}),
            ));
        }
        let mut patch = Map::new();
        patch.insert("status".into(), "cancelled".into());
        if new_seq > old_seq {
            patch.insert("sequence".into(), new_seq.into());
        }
        return Ok(change_event(&old, patch, true, names, shared));
    }
    let mut patch = diff(&old, &ev);
    // The server stores a reminder with less detail than it was given.
    if offsets(&old) == offsets(&ev) {
        patch.remove("alerts");
        patch.remove("useDefaultAlerts");
    }
    if patch.is_empty() || (super::policy::LOCKED && describe(&old, &patch).is_empty()) {
        return Ok(Step::Report(
            json!({"kind": "event", "action": "unchanged", "event": event_view(&old, names, false)}),
        ));
    }
    Ok(change_event(&old, patch, false, names, shared))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinds() {
        assert_eq!(kind_of("text/calendar", ""), Some(Kind::Calendar));
        assert_eq!(
            kind_of("application/octet-stream", "Booking.ICS"),
            Some(Kind::Calendar)
        );
        assert_eq!(kind_of("text/vcard", ""), Some(Kind::Contact));
        assert_eq!(kind_of("text/plain", "notes.txt"), None);
    }

    #[test]
    fn parts_in_structure() {
        let s = json!({"type": "multipart/mixed", "subParts": [
            {"type": "multipart/alternative", "subParts": [
                {"type": "text/plain", "blobId": "b1"},
                {"type": "text/calendar", "blobId": "b2"}]},
            {"type": "application/ics", "name": "invite.ics", "blobId": "b2"},
            {"type": "text/x-vcard", "name": "carol.vcf", "blobId": "b3"}]});
        let mut out = Vec::new();
        find_parts(&s, &mut out);
        assert_eq!(
            out.iter()
                .map(|p| (p.blob_id.as_str(), p.kind))
                .collect::<Vec<_>>(),
            vec![("b2", Kind::Calendar), ("b3", Kind::Contact)]
        );
    }

    #[test]
    fn replies_and_single_dates_are_not_events() {
        assert!(not_an_event(&json!({"uid": "a", "method": "request"})).is_none());
        assert!(not_an_event(&json!({"uid": "a", "method": "REPLY"})).is_some());
        let one = json!({"uid": "a", "method": "cancel", "recurrenceId": "2027-01-12T10:00:00"});
        assert!(not_an_event(&one).is_some());
    }

    #[test]
    fn the_newest_version_counts() {
        let ev = |uid: &str, sequence: u64, method: &str| json!({"uid": uid, "sequence": sequence, "method": method});
        let events = [
            ev("a", 2, "request"),
            ev("a", 1, "request"),
            ev("b", 0, "cancel"),
            ev("b", 0, "request"),
            ev("c", 0, "request"),
        ];
        assert_eq!(newest(&events), HashSet::from([0, 2, 4]));
    }

    #[test]
    fn private_copies() {
        let parsed = json!({"@type": "Event", "uid": "u1", "title": "Flight", "method": "request", "id": null,
            "alerts": {"a": {"action": "email"}}, "useDefaultAlerts": true, "localizations": {"de": {"alerts/a/action": "email"}},
            "recurrenceOverrides": {"2027-01-01T10:00:00": {"title": "Late", "alerts": {}, "alerts/a/action": "email", "/participants/x": {}}},
            "participants": {"p": {}}, "organizerCalendarAddress": "mailto:x@y", "start": "2026-12-22T10:15:00", "isDraft": null});
        let (ev, method) = private_event(parsed);
        assert_eq!(method.as_deref(), Some("request"));
        assert!(
            ev.get("participants").is_none()
                && ev.get("id").is_none()
                && ev.get("method").is_none()
        );
        assert_eq!(ev["uid"], "u1");
        // Nothing the server would send later stays, not even for a single occurrence.
        let all = ev.to_string();
        for word in [
            "alerts",
            "useDefaultAlerts",
            "localizations",
            "participants",
        ] {
            assert!(!all.contains(word), "{word} in {all}");
        }
        assert_eq!(
            ev["recurrenceOverrides"]["2027-01-01T10:00:00"],
            json!({"title": "Late"})
        );
        let old = json!({"id": "e", "uid": "u1", "title": "Flight", "start": "2026-12-22T09:00:00", "description": "old", "alerts": {"a": {}}});
        let p = diff(&old, &ev);
        assert_eq!(p.get("start"), Some(&json!("2026-12-22T10:15:00")));
        assert_eq!(p.get("description"), Some(&Value::Null));
        assert!(!p.contains_key("title") && !p.contains_key("uid") && !p.contains_key("alerts"));
        assert!(is_cancelled(&json!({"status": "cancelled"}), None));
        assert!(is_cancelled(&json!({}), Some("cancel")));
    }
}
