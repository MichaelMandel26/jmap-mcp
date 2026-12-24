//! Address books and contacts (JMAP Contacts RFC 9610, JSContact RFC 9553).

use std::{
    collections::{BTreeSet, HashMap},
    sync::Arc,
};

use rmcp::model::{CallToolResult, Tool, ToolAnnotations};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Map, Value, json};

use super::{
    Account, MailServer, Stop,
    approve::{Place, describe, named, readers},
    calendar::{CalContext, set_error_text},
    dialog::Dialog,
    json, read_only, tool,
};
use crate::{
    jmap::{self, Client, Request, types::GetResponse},
    jscal,
};

pub fn tools() -> Vec<Tool> {
    vec![
        tool::<ListAddressBooksInput>(
            "list_address_books",
            "List the address books of the account, with the default one.".into(),
            read_only("List address books"),
        ),
        tool::<SearchContactsInput>(
            "search_contacts",
            "Find contacts by text (any field), name or email address; without criteria, list contacts. Results show emails, phones and birthdays. Text and name search can miss contacts changed in the last few seconds.".into(),
            read_only("Search contacts"),
        ),
        tool::<GetContactInput>("get_contact", "Get one contact in full.".into(), read_only("Get contact")),
        tool::<CreateContactInput>(
            "create_contact",
            "Add a contact. A contact with one of the same email addresses is not created twice: the existing one is returned, to be changed with update_contact. Set add_birthday_event to also put a yearly birthday in the calendar.".into(),
            ToolAnnotations::with_title("Create contact").destructive(false).open_world(true),
        ),
        tool::<UpdateContactInput>(
            "update_contact",
            "Change a contact: only the fields given change. Use birthday to add or change a birthday (YYYY-MM-DD, or --MM-DD without year), add_emails / add_phones / add_note to add, remove_emails / remove_phones to remove; an empty string clears birthday, organization or job_title. Set add_birthday_event to also put a yearly birthday in the calendar.".into(),
            ToolAnnotations::with_title("Update contact").destructive(false).open_world(true),
        ),
        tool::<DeleteContactInput>(
            "delete_contact",
            "Delete contacts. Requires the user's explicit confirmation.".into(),
            ToolAnnotations::with_title("Delete contacts").destructive(true).open_world(true),
        ),
    ]
}

#[derive(Deserialize, JsonSchema, Default)]
#[serde(deny_unknown_fields)]
pub struct ListAddressBooksInput {
    /// Email address of the connected account to use; defaults to the default account
    #[serde(default)]
    pub account: Option<String>,
}

#[derive(Deserialize, JsonSchema, Default)]
#[serde(deny_unknown_fields)]
pub struct SearchContactsInput {
    /// Email address of the connected account to use; defaults to the default account
    #[serde(default)]
    pub account: Option<String>,
    /// Text in any field
    #[serde(default)]
    pub text: Option<String>,
    /// Text in the name
    #[serde(default)]
    pub name: Option<String>,
    /// Email address (or part of it)
    #[serde(default)]
    pub email: Option<String>,
    /// Address book name or id; default all
    #[serde(default)]
    pub address_book: Option<String>,
    /// Maximum number of contacts (default 50, at most 200)
    #[serde(default)]
    pub limit: Option<usize>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetContactInput {
    /// Email address of the connected account to use; defaults to the default account
    #[serde(default)]
    pub account: Option<String>,
    /// Contact id (from search_contacts)
    pub id: String,
}

/// An email address with an optional label.
#[derive(Deserialize, JsonSchema, Clone)]
#[serde(deny_unknown_fields)]
pub struct EmailIn {
    pub address: String,
    /// home, work or other
    #[serde(default)]
    pub label: Option<String>,
}

/// A phone number with an optional label.
#[derive(Deserialize, JsonSchema, Clone)]
#[serde(deny_unknown_fields)]
pub struct PhoneIn {
    pub number: String,
    /// mobile, home, work or fax
    #[serde(default)]
    pub label: Option<String>,
}

#[derive(Deserialize, JsonSchema, Default)]
#[serde(deny_unknown_fields)]
pub struct CreateContactInput {
    /// Email address of the connected account to use; defaults to the default account
    #[serde(default)]
    pub account: Option<String>,
    /// Address book name or id; default the default address book
    #[serde(default)]
    pub address_book: Option<String>,
    /// Full name as displayed; computed from the name parts when omitted
    #[serde(default)]
    pub full_name: Option<String>,
    #[serde(default)]
    pub given_name: Option<String>,
    #[serde(default)]
    pub surname: Option<String>,
    #[serde(default)]
    pub nickname: Option<String>,
    #[serde(default)]
    pub emails: Vec<EmailIn>,
    #[serde(default)]
    pub phones: Vec<PhoneIn>,
    /// YYYY-MM-DD, or --MM-DD when the year is unknown
    #[serde(default)]
    pub birthday: Option<String>,
    /// Company or organization
    #[serde(default)]
    pub organization: Option<String>,
    #[serde(default)]
    pub job_title: Option<String>,
    /// Postal address, as one text
    #[serde(default)]
    pub address: Option<String>,
    #[serde(default)]
    pub note: Option<String>,
    /// Also create a yearly all-day birthday event in the calendar
    #[serde(default)]
    pub add_birthday_event: bool,
    /// Create even when a contact with one of the email addresses exists
    #[serde(default)]
    pub allow_duplicate: bool,
}

#[derive(Deserialize, JsonSchema, Default)]
#[serde(deny_unknown_fields)]
pub struct UpdateContactInput {
    /// Email address of the connected account to use; defaults to the default account
    #[serde(default)]
    pub account: Option<String>,
    /// Contact id
    pub id: String,
    #[serde(default)]
    pub full_name: Option<String>,
    #[serde(default)]
    pub given_name: Option<String>,
    #[serde(default)]
    pub surname: Option<String>,
    /// Replaces the nicknames; empty string clears
    #[serde(default)]
    pub nickname: Option<String>,
    #[serde(default)]
    pub add_emails: Vec<EmailIn>,
    /// Addresses to remove
    #[serde(default)]
    pub remove_emails: Vec<String>,
    #[serde(default)]
    pub add_phones: Vec<PhoneIn>,
    /// Numbers to remove
    #[serde(default)]
    pub remove_phones: Vec<String>,
    /// YYYY-MM-DD or --MM-DD; empty string removes the birthday
    #[serde(default)]
    pub birthday: Option<String>,
    #[serde(default)]
    pub organization: Option<String>,
    #[serde(default)]
    pub job_title: Option<String>,
    /// Replaces the postal addresses with this one; empty string clears
    #[serde(default)]
    pub address: Option<String>,
    /// Appends a note
    #[serde(default)]
    pub add_note: Option<String>,
    /// Also create a yearly all-day birthday event in the calendar (not twice)
    #[serde(default)]
    pub add_birthday_event: bool,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DeleteContactInput {
    /// Email address of the connected account to use; defaults to the default account
    #[serde(default)]
    pub account: Option<String>,
    /// Contact ids
    pub ids: Vec<String>,
    /// Only when the client cannot ask the user itself: set it after the user explicitly approved the deletion
    #[serde(default)]
    pub confirm: bool,
}

/// The contacts account of a connected login.
/// The address-book accounts of a connected login: its own, and those others share with it.
/// Address books and contacts of a shared account are named "account/id".
pub struct ContactsContext {
    pub acct: Account,
    pub id: String,
    /// Other accounts with address books, shared with the user: (account id, owner's name).
    pub shared: Vec<(String, String)>,
}

#[derive(Debug, Clone)]
pub struct BookInfo {
    /// The id shown to the assistant ("account/id" in a shared account).
    pub id: String,
    pub raw_id: String,
    pub account: String,
    pub owner: Option<String>,
    pub share_with: Map<String, Value>,
    pub may_share: bool,
    pub name: String,
    pub is_default: bool,
    pub may_write: bool,
}

impl BookInfo {
    pub fn place(&self) -> Place<'_> {
        Place {
            kind: "address book",
            name: &self.name,
            others: self.owner.is_some() || !self.share_with.is_empty(),
        }
    }
}

impl ContactsContext {
    /// Only the user's own address books.
    pub fn primary(acct: Account, id: String) -> Self {
        Self {
            acct,
            id,
            shared: vec![],
        }
    }

    pub fn c(&self) -> &Arc<Client> {
        &self.acct.client
    }

    fn account_ids(&self) -> impl Iterator<Item = &str> {
        std::iter::once(self.id.as_str()).chain(self.shared.iter().map(|(a, _)| a.as_str()))
    }

    pub fn qualify(&self, account: &str, id: &str) -> String {
        if account == self.id {
            id.to_string()
        } else {
            format!("{account}/{id}")
        }
    }

    pub fn split(&self, shown: &str) -> Result<(String, String), Stop> {
        match shown.split_once('/') {
            None => Ok((self.id.clone(), shown.to_string())),
            Some((a, id)) if self.shared.iter().any(|(x, _)| x == a) => {
                Ok((a.to_string(), id.to_string()))
            }
            Some(_) => Err(Stop::msg(format!(
                "unknown id {shown:?}: the address book it belongs to is not shared with this account (any more)"
            ))),
        }
    }

    fn show_card(&self, account: &str, mut card: Value) -> Value {
        if account == self.id {
            return card;
        }
        if let Some(id) = card["id"].as_str() {
            card["id"] = self.qualify(account, id).into();
        }
        if let Some(b) = card["addressBookIds"].as_object() {
            card["addressBookIds"] = Value::Object(
                b.iter()
                    .map(|(k, v)| (self.qualify(account, k), v.clone()))
                    .collect(),
            );
        }
        card
    }

    fn split_book_ids(&self, ids: &Value) -> Result<(String, Value), Stop> {
        let mut account: Option<String> = None;
        let mut out = Map::new();
        for (k, v) in ids.as_object().into_iter().flatten() {
            let (a, id) = self.split(k)?;
            if account.as_ref().is_some_and(|x| *x != a) {
                return Err(Stop::msg(
                    "a contact cannot be in address books of different owners",
                ));
            }
            account = Some(a);
            out.insert(id, v.clone());
        }
        Ok((
            account.unwrap_or_else(|| self.id.clone()),
            Value::Object(out),
        ))
    }

    pub async fn books(&self) -> anyhow::Result<Vec<BookInfo>> {
        let mut r = Request::new();
        let calls: Vec<(String, String)> = self
            .account_ids()
            .map(|a| {
                (
                    a.to_string(),
                    r.invoke("AddressBook/get", json!({"accountId": a})),
                )
            })
            .collect();
        let resp = self.c().call(r).await?;
        let mut out = Vec::new();
        for (account, g) in calls {
            let list = match resp.get::<GetResponse<Value>>(&g) {
                Ok(l) => l.list,
                Err(e) if account != self.id => {
                    tracing::debug!("address books of shared account {account}: {e:#}");
                    continue;
                }
                Err(e) => return Err(e),
            };
            let owner = self
                .shared
                .iter()
                .find(|(a, _)| *a == account)
                .map(|(_, n)| n.clone());
            out.extend(list.iter().map(|b| {
                let raw: String = b["id"].as_str().unwrap_or_default().into();
                BookInfo {
                    id: self.qualify(&account, &raw),
                    raw_id: raw,
                    account: account.clone(),
                    owner: owner.clone(),
                    share_with: b["shareWith"].as_object().cloned().unwrap_or_default(),
                    may_share: b["myRights"]["mayShare"].as_bool().unwrap_or(false),
                    name: b["name"].as_str().unwrap_or_default().into(),
                    is_default: b["isDefault"].as_bool().unwrap_or(false),
                    may_write: b["myRights"].is_null()
                        || b["myRights"]["mayWrite"].as_bool().unwrap_or(false),
                }
            }));
        }
        Ok(out)
    }

    pub async fn book(&self, name: Option<&str>) -> Result<BookInfo, Stop> {
        let books = self.books().await?;
        if let Some(n) = name.map(str::trim).filter(|n| !n.is_empty()) {
            let names = books
                .iter()
                .map(|b| b.name.clone())
                .collect::<Vec<_>>()
                .join(", ");
            return books
                .iter()
                .find(|b| b.id == n)
                .or_else(|| {
                    books
                        .iter()
                        .find(|b| b.owner.is_none() && b.name.eq_ignore_ascii_case(n))
                })
                .or_else(|| books.iter().find(|b| b.name.eq_ignore_ascii_case(n)))
                .cloned()
                .ok_or_else(|| {
                    Stop::msg(format!(
                        "unknown address book {n:?}; address books: {names}"
                    ))
                });
        }
        books
            .iter()
            .find(|b| b.owner.is_none() && b.is_default && b.may_write)
            .or_else(|| books.iter().find(|b| b.owner.is_none() && b.may_write))
            .cloned()
            .ok_or_else(|| Stop::msg("this account has no writable address book"))
    }

    /// Contacts by shown id, with shown ids.
    pub async fn cards(&self, ids: &[String]) -> anyhow::Result<Vec<Value>> {
        let mut by_account: Vec<(String, Vec<String>)> = Vec::new();
        for shown in ids {
            let Ok((a, id)) = self.split(shown) else {
                continue;
            };
            match by_account.iter_mut().find(|(x, _)| *x == a) {
                Some((_, v)) => v.push(id),
                None => by_account.push((a, vec![id])),
            }
        }
        if by_account.is_empty() {
            return Ok(vec![]);
        }
        let mut r = Request::new();
        let calls: Vec<(String, String)> = by_account
            .iter()
            .map(|(a, ids)| {
                (
                    a.clone(),
                    r.invoke("ContactCard/get", json!({"accountId": a, "ids": ids})),
                )
            })
            .collect();
        let resp = self.c().call(r).await?;
        let mut out = Vec::new();
        for (a, g) in calls {
            for card in resp.get::<GetResponse<Value>>(&g)?.list {
                out.push(self.show_card(&a, card));
            }
        }
        Ok(out)
    }

    pub async fn card(&self, id: &str) -> Result<Value, Stop> {
        self.cards(&[id.to_string()])
            .await?
            .into_iter()
            .next()
            .ok_or_else(|| Stop::msg(format!("contact {id} not found")))
    }

    /// Contacts of one account matching a filter; shown ids.
    pub async fn query_in(
        &self,
        account: &str,
        filter: Value,
        limit: usize,
    ) -> anyhow::Result<(Vec<String>, Option<u64>)> {
        let mut r = Request::new();
        let q = r.invoke(
            "ContactCard/query",
            json!({"accountId": account, "filter": filter, "limit": limit, "calculateTotal": true}),
        );
        let resp = self.c().call(r).await?.get::<Value>(&q)?;
        let ids = resp["ids"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|i| i.as_str().map(|i| self.qualify(account, i)))
            .collect();
        Ok((ids, resp["total"].as_u64()))
    }

    /// Creates a contact in the account of its address book; returns its shown id.
    pub async fn create(&self, mut card: Value) -> Result<String, Stop> {
        let (account, books) = self.split_book_ids(&card["addressBookIds"])?;
        card["addressBookIds"] = books;
        let mut r = Request::new();
        let s = r.invoke(
            "ContactCard/set",
            json!({"accountId": account, "create": {"k": card}}),
        );
        let resp = self.c().call(r).await?.get::<Value>(&s)?;
        if let Some(id) = resp["created"]["k"]["id"].as_str() {
            return Ok(self.qualify(&account, id));
        }
        Err(Stop::msg(format!(
            "the server refused the contact: {}",
            set_error_text(&resp["notCreated"]["k"])
        )))
    }

    pub async fn update(&self, shown: &str, mut patch: Map<String, Value>) -> Result<(), Stop> {
        let (account, id) = self.split(shown)?;
        if let Some(b) = patch.get("addressBookIds").cloned() {
            let (a, books) = self.split_book_ids(&b)?;
            if a != account {
                return Err(Stop::msg(
                    "a contact cannot be moved to an address book of another owner",
                ));
            }
            patch.insert("addressBookIds".into(), books);
        }
        let id = id.as_str();
        let mut r = Request::new();
        let s = r.invoke(
            "ContactCard/set",
            json!({"accountId": account, "update": {id: patch}}),
        );
        let resp = self.c().call(r).await?.get::<Value>(&s)?;
        if resp["updated"].get(id).is_some() {
            return Ok(());
        }
        Err(Stop::msg(format!(
            "the server refused the change: {}",
            set_error_text(&resp["notUpdated"][id])
        )))
    }

    /// The shown ids of the address books that people other than the user can read.
    pub async fn read_by_others(&self) -> anyhow::Result<BTreeSet<String>> {
        let list = self.books().await?;
        Ok(list
            .into_iter()
            .filter(|b| b.place().others)
            .map(|b| b.id)
            .collect())
    }

    /// Contacts of one account having one of these email addresses (case-insensitive). The server's email
    /// filter goes through the full-text index, which servers such as Stalwart update a few
    /// seconds after a write, so contacts not found that way are looked for by listing them.
    pub async fn with_emails_in(
        &self,
        account: &str,
        emails: &[String],
    ) -> anyhow::Result<Vec<Value>> {
        let matches = |c: &Value| {
            c["emails"]
                .as_object()
                .into_iter()
                .flat_map(|m| m.values())
                .any(|v| {
                    v["address"].as_str().is_some_and(|a| {
                        emails
                            .iter()
                            .any(|e| a.trim().eq_ignore_ascii_case(e.trim()))
                    })
                })
        };
        let mut ids = Vec::new();
        for e in emails {
            for id in self.query_in(account, json!({"email": e}), 10).await?.0 {
                if !ids.contains(&id) {
                    ids.push(id);
                }
            }
        }
        let found: Vec<Value> = self
            .cards(&ids)
            .await?
            .into_iter()
            .filter(|c| matches(c))
            .collect();
        if !found.is_empty() {
            return Ok(found);
        }
        const PAGE: usize = 500;
        let mut position = 0;
        while position < 10_000 {
            let mut r = Request::new();
            let q = r.invoke(
                "ContactCard/query",
                json!({"accountId": account, "position": position, "limit": PAGE}),
            );
            let g = r.invoke(
                "ContactCard/get",
                json!({"accountId": account, "#ids": {"resultOf": q, "name": "ContactCard/query", "path": "/ids"},
                       "properties": ["id", "emails"]}),
            );
            let resp = self.c().call(r).await?;
            let list = resp.get::<GetResponse<Value>>(&g)?.list;
            let n = list.len();
            let hits: Vec<String> = list
                .iter()
                .filter(|c| matches(c))
                .filter_map(|c| c["id"].as_str().map(|i| self.qualify(account, i)))
                .collect();
            if !hits.is_empty() {
                return self.cards(&hits).await;
            }
            if n < PAGE {
                break;
            }
            position += PAGE;
        }
        Ok(vec![])
    }
}

/// The display name of a card.
pub fn card_name(c: &Value) -> String {
    let n = &c["name"];
    if let Some(full) = n["full"].as_str().filter(|f| !f.trim().is_empty()) {
        return full.trim().to_string();
    }
    let parts: Vec<&str> = n["components"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|p| p["kind"].as_str() != Some("separator"))
        .filter_map(|p| p["value"].as_str())
        .collect();
    if !parts.is_empty() {
        return parts.join(" ");
    }
    if let Some(org) = c["organizations"]
        .as_object()
        .and_then(|o| o.values().find_map(|v| v["name"].as_str()))
    {
        return org.to_string();
    }
    c["emails"]
        .as_object()
        .and_then(|e| e.values().find_map(|v| v["address"].as_str()))
        .unwrap_or("(no name)")
        .to_string()
}

fn label_of(v: &Value) -> Option<String> {
    if let Some(l) = v["label"].as_str().filter(|l| !l.is_empty()) {
        return Some(l.to_string());
    }
    let mut out: Vec<String> = Vec::new();
    for key in ["features", "contexts"] {
        for (k, on) in v[key].as_object().into_iter().flatten() {
            if on.as_bool() == Some(true) {
                out.push(if k == "private" {
                    "home".into()
                } else {
                    k.clone()
                });
            }
        }
    }
    (!out.is_empty()).then(|| out.join(", "))
}

fn values_with_labels(c: &Value, prop: &str, field: &str) -> Vec<Value> {
    c[prop]
        .as_object()
        .into_iter()
        .flat_map(|m| m.values())
        .filter_map(|v| {
            let val = v[field].as_str()?;
            Some(match label_of(v) {
                Some(l) => json!({field: val, "label": l}),
                None => json!({field: val}),
            })
        })
        .collect()
}

fn birthday_of(c: &Value) -> Option<String> {
    c["anniversaries"]
        .as_object()?
        .values()
        .find(|a| a["kind"].as_str() == Some("birth"))
        .and_then(|a| jscal::format_partial_date(&a["date"]))
}

/// A view of a card for the assistant.
pub fn card_view(c: &Value, books: &HashMap<String, String>, full: bool) -> Value {
    let mut v = json!({"id": c["id"], "name": card_name(c)});
    let emails = values_with_labels(c, "emails", "address");
    if !emails.is_empty() {
        v["emails"] = emails.into();
    }
    let phones = values_with_labels(c, "phones", "number");
    if !phones.is_empty() {
        v["phones"] = phones.into();
    }
    if let Some(b) = birthday_of(c) {
        v["birthday"] = b.into();
    }
    let orgs: Vec<&str> = c["organizations"]
        .as_object()
        .into_iter()
        .flat_map(|m| m.values())
        .filter_map(|o| o["name"].as_str())
        .collect();
    if !orgs.is_empty() {
        v["organization"] = orgs.join("; ").into();
    }
    if let Some(k) = c["kind"].as_str().filter(|k| *k != "individual") {
        v["kind"] = k.into();
    }
    if !full {
        return v;
    }
    let titles: Vec<&str> = c["titles"]
        .as_object()
        .into_iter()
        .flat_map(|m| m.values())
        .filter_map(|t| t["name"].as_str())
        .collect();
    if !titles.is_empty() {
        v["job_title"] = titles.join("; ").into();
    }
    let nicks: Vec<&str> = c["nicknames"]
        .as_object()
        .into_iter()
        .flat_map(|m| m.values())
        .filter_map(|t| t["name"].as_str())
        .collect();
    if !nicks.is_empty() {
        v["nicknames"] = json!(nicks);
    }
    let addrs: Vec<String> = c["addresses"]
        .as_object()
        .into_iter()
        .flat_map(|m| m.values())
        .filter_map(|a| {
            a["full"].as_str().map(str::to_owned).or_else(|| {
                let parts: Vec<&str> = a["components"]
                    .as_array()?
                    .iter()
                    .filter(|p| p["kind"].as_str() != Some("separator"))
                    .filter_map(|p| p["value"].as_str())
                    .collect();
                (!parts.is_empty()).then(|| parts.join(", "))
            })
        })
        .collect();
    if !addrs.is_empty() {
        v["addresses"] = json!(addrs);
    }
    let others: Vec<Value> = c["anniversaries"]
        .as_object()
        .into_iter()
        .flat_map(|m| m.values())
        .filter(|a| a["kind"].as_str() != Some("birth"))
        .filter_map(|a| Some(json!({"kind": a["kind"].as_str().unwrap_or("other"), "date": jscal::format_partial_date(&a["date"])?})))
        .collect();
    if !others.is_empty() {
        v["anniversaries"] = others.into();
    }
    let notes: Vec<&str> = c["notes"]
        .as_object()
        .into_iter()
        .flat_map(|m| m.values())
        .filter_map(|n| n["note"].as_str())
        .collect();
    if !notes.is_empty() {
        v["notes"] = json!(notes);
    }
    let links: Vec<&str> = ["links", "onlineServices"]
        .iter()
        .flat_map(|k| c[*k].as_object().into_iter().flat_map(|m| m.values()))
        .filter_map(|l| l["uri"].as_str().or_else(|| l["user"].as_str()))
        .collect();
    if !links.is_empty() {
        v["links"] = json!(links);
    }
    let names: Vec<String> = c["addressBookIds"]
        .as_object()
        .into_iter()
        .flat_map(|m| m.keys())
        .map(|id| books.get(id).cloned().unwrap_or_else(|| id.clone()))
        .collect();
    if !names.is_empty() {
        v["address_books"] = json!(names);
    }
    if let Some(u) = c["uid"].as_str() {
        v["uid"] = u.into();
    }
    v
}

fn email_entry(e: &EmailIn) -> Result<Value, Stop> {
    let a = e.address.trim();
    if !a.contains('@') || a.contains(char::is_whitespace) {
        return Err(Stop::msg(format!("invalid email address {a:?}")));
    }
    let mut v = json!({"@type": "EmailAddress", "address": a});
    match e
        .label
        .as_deref()
        .map(|l| l.trim().to_ascii_lowercase())
        .as_deref()
    {
        None | Some("") => {}
        Some("home" | "private" | "personal") => v["contexts"] = json!({"private": true}),
        Some("work") => v["contexts"] = json!({"work": true}),
        Some(other) => v["label"] = other.into(),
    }
    Ok(v)
}

fn phone_entry(p: &PhoneIn) -> Result<Value, Stop> {
    let n = p.number.trim();
    if n.is_empty() {
        return Err(Stop::msg("empty phone number"));
    }
    let mut v = json!({"@type": "Phone", "number": n});
    match p
        .label
        .as_deref()
        .map(|l| l.trim().to_ascii_lowercase())
        .as_deref()
    {
        None | Some("") => {}
        Some("mobile" | "cell") => v["features"] = json!({"mobile": true}),
        Some("fax") => v["features"] = json!({"fax": true}),
        Some("home" | "private") => v["contexts"] = json!({"private": true}),
        Some("work") => v["contexts"] = json!({"work": true}),
        Some(other) => v["label"] = other.into(),
    }
    Ok(v)
}

fn birthday_entry(s: &str) -> Result<Value, Stop> {
    let date = jscal::parse_partial_date(s).ok_or_else(|| {
        Stop::msg(format!(
            "invalid birthday {s:?}: use YYYY-MM-DD, or --MM-DD without year"
        ))
    })?;
    Ok(json!({"@type": "Anniversary", "kind": "birth", "date": date}))
}

/// A JSContact Name from a full name and/or parts.
fn name_value(full: Option<&str>, given: Option<&str>, surname: Option<&str>) -> Option<Value> {
    let clean = |s: Option<&str>| {
        s.map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    };
    let (full, given, surname) = (clean(full), clean(given), clean(surname));
    let mut comps = Vec::new();
    if let Some(g) = &given {
        comps.push(json!({"@type": "NameComponent", "kind": "given", "value": g}));
    }
    if let Some(s) = &surname {
        comps.push(json!({"@type": "NameComponent", "kind": "surname", "value": s}));
    }
    if full.is_none() && comps.is_empty() {
        return None;
    }
    let mut n = json!({"@type": "Name"});
    if !comps.is_empty() {
        n["components"] = comps.into();
        n["isOrdered"] = true.into();
    }
    match full {
        Some(f) => n["full"] = f.into(),
        None => {
            n["full"] = [given, surname]
                .into_iter()
                .flatten()
                .collect::<Vec<_>>()
                .join(" ")
                .into();
        }
    }
    Some(n)
}

/// Adds entries to a JSContact map under fresh keys.
fn add_entries(map: &mut Map<String, Value>, prefix: &str, entries: Vec<Value>) {
    for e in entries {
        let mut i = map.len() + 1;
        while map.contains_key(&format!("{prefix}{i}")) {
            i += 1;
        }
        map.insert(format!("{prefix}{i}"), e);
    }
}

fn single(prefix: &str, v: Value) -> Value {
    json!({format!("{prefix}1"): v})
}

impl MailServer {
    pub(super) async fn contacts(
        &self,
        d: &mut Dialog<'_>,
        account: Option<&str>,
    ) -> Result<ContactsContext, Stop> {
        let acct = self.account(d, account).await?;
        if !acct.client.has_capability(jmap::CAP_CONTACTS).await {
            return Err(Stop::msg(format!(
                "the account {} has no address book (JMAP Contacts is not offered)",
                acct.email
            )));
        }
        let id = acct.client.primary_account(jmap::CAP_CONTACTS).await?;
        let session = acct.client.fresh_session().await?;
        let mut shared: Vec<(String, String)> = session
            .accounts
            .iter()
            .filter(|(k, v)| **k != id && v.account_capabilities.contains_key(jmap::CAP_CONTACTS))
            .map(|(k, v)| (k.clone(), v.name.clone()))
            .collect();
        shared.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
        Ok(ContactsContext { acct, id, shared })
    }

    pub(super) async fn list_address_books(
        &self,
        d: &mut Dialog<'_>,
        input: ListAddressBooksInput,
    ) -> Result<CallToolResult, Stop> {
        let c = self.contacts(d, input.account.as_deref()).await?;
        let who = super::sharing::principal_names(&c.acct).await;
        let out: Vec<Value> = c
            .books()
            .await?
            .iter()
            .map(|b| {
                let mut v = json!({"id": b.id, "name": b.name});
                if b.is_default && b.owner.is_none() {
                    v["default"] = true.into();
                }
                if !b.may_write {
                    v["read_only"] = true.into();
                }
                if let Some(o) = &b.owner {
                    v["owner"] = o.clone().into();
                }
                if !b.share_with.is_empty() {
                    v["shared_with"] = super::sharing::shared_with_view(&b.share_with, &who);
                }
                v
            })
            .collect();
        json(&json!({"account": c.acct.email, "address_books": out}))
    }

    pub(super) async fn search_contacts(
        &self,
        d: &mut Dialog<'_>,
        input: SearchContactsInput,
    ) -> Result<CallToolResult, Stop> {
        let c = self.contacts(d, input.account.as_deref()).await?;
        let mut filter = Map::new();
        for (k, v) in [
            ("text", &input.text),
            ("name", &input.name),
            ("email", &input.email),
        ] {
            if let Some(v) = v.as_deref().map(str::trim).filter(|v| !v.is_empty()) {
                filter.insert(k.into(), v.into());
            }
        }
        let books = c.books().await?;
        let mut accounts: Vec<String> = std::iter::once(c.id.clone())
            .chain(c.shared.iter().map(|(a, _)| a.clone()))
            .collect();
        let mut book_id = None;
        if let Some(n) = input
            .address_book
            .as_deref()
            .filter(|n| !n.trim().is_empty())
        {
            let b = c.book(Some(n)).await?;
            filter.insert("inAddressBook".into(), b.raw_id.clone().into());
            accounts = vec![b.account.clone()];
            book_id = Some(b.id);
        }
        let limit = input.limit.unwrap_or(50).clamp(1, 200);
        let email_only = filter.keys().all(|k| k == "email" || k == "inAddressBook");
        let mut ids = Vec::new();
        let mut total: Option<u64> = None;
        for a in &accounts {
            if ids.len() >= limit {
                break;
            }
            match c
                .query_in(a, Value::Object(filter.clone()), limit - ids.len())
                .await
            {
                Ok((found, t)) => {
                    ids.extend(found);
                    total = Some(total.unwrap_or(0) + t.unwrap_or(0));
                }
                Err(e) if *a != c.id => tracing::debug!("contacts of shared account {a}: {e:#}"),
                Err(e) => return Err(e.into()),
            }
        }
        let mut cards = c.cards(&ids).await?;
        // The email filter goes through the full-text index, which can lag a few seconds
        // behind writes: look a missing address up directly.
        if ids.is_empty()
            && email_only
            && let Some(e) = input
                .email
                .as_deref()
                .map(str::trim)
                .filter(|e| !e.is_empty())
        {
            cards = c.with_emails_in(&accounts[0], &[e.to_owned()]).await?;
            cards.retain(|k| {
                book_id
                    .as_ref()
                    .is_none_or(|b| k["addressBookIds"].get(b).is_some())
            });
            cards.truncate(limit);
            ids = cards
                .iter()
                .filter_map(|k| k["id"].as_str().map(str::to_owned))
                .collect();
        }
        let names: HashMap<String, String> = books.into_iter().map(|b| (b.id, b.name)).collect();
        let by_id: HashMap<&str, &Value> = cards
            .iter()
            .filter_map(|k| Some((k["id"].as_str()?, k)))
            .collect();
        let out: Vec<Value> = ids
            .iter()
            .filter_map(|id| by_id.get(id.as_str()))
            .map(|k| card_view(k, &names, false))
            .collect();
        let mut res = json!({"account": c.acct.email, "contacts": out});
        if let Some(t) = total.filter(|t| *t as usize > out.len()) {
            res["total"] = t.into();
        }
        json(&res)
    }

    pub(super) async fn get_contact(
        &self,
        d: &mut Dialog<'_>,
        input: GetContactInput,
    ) -> Result<CallToolResult, Stop> {
        let c = self.contacts(d, input.account.as_deref()).await?;
        let card = c.card(&input.id).await?;
        let names: HashMap<String, String> = c
            .books()
            .await?
            .into_iter()
            .map(|b| (b.id, b.name))
            .collect();
        json(&card_view(&card, &names, true))
    }

    pub(super) async fn create_contact(
        &self,
        d: &mut Dialog<'_>,
        input: CreateContactInput,
    ) -> Result<CallToolResult, Stop> {
        let c = self.contacts(d, input.account.as_deref()).await?;
        let name = name_value(
            input.full_name.as_deref(),
            input.given_name.as_deref(),
            input.surname.as_deref(),
        );
        let organization = input
            .organization
            .as_deref()
            .map(str::trim)
            .filter(|o| !o.is_empty());
        if name.is_none() && organization.is_none() && input.emails.is_empty() {
            return Err(Stop::msg(
                "give at least a name, an organization or an email address",
            ));
        }
        let emails: Vec<Value> = input
            .emails
            .iter()
            .map(email_entry)
            .collect::<Result<_, _>>()?;
        let phones: Vec<Value> = input
            .phones
            .iter()
            .map(phone_entry)
            .collect::<Result<_, _>>()?;
        let birthday = input
            .birthday
            .as_deref()
            .filter(|b| !b.trim().is_empty())
            .map(birthday_entry)
            .transpose()?;

        let book = c.book(input.address_book.as_deref()).await?;
        if !input.allow_duplicate && !input.emails.is_empty() {
            let addrs: Vec<String> = input
                .emails
                .iter()
                .map(|e| e.address.trim().to_string())
                .collect();
            if let Some(existing) = c
                .with_emails_in(&book.account, &addrs)
                .await?
                .into_iter()
                .next()
            {
                let names: HashMap<String, String> = c
                    .books()
                    .await?
                    .into_iter()
                    .map(|b| (b.id, b.name))
                    .collect();
                return json(&json!({
                    "created": false,
                    "reason": "a contact with this email address exists: change it with update_contact, or pass allow_duplicate",
                    "contact": card_view(&existing, &names, false),
                }));
            }
        }

        let kind = if name.is_none() && organization.is_some() {
            "org"
        } else {
            "individual"
        };
        let mut card = json!({"@type": "Card", "version": "1.0", "kind": kind, "addressBookIds": {book.id.clone(): true}});
        if let Some(n) = &name {
            card["name"] = n.clone();
        }
        let mut emap = Map::new();
        add_entries(&mut emap, "e", emails);
        if !emap.is_empty() {
            card["emails"] = emap.into();
        }
        let mut pmap = Map::new();
        add_entries(&mut pmap, "p", phones);
        if !pmap.is_empty() {
            card["phones"] = pmap.into();
        }
        if let Some(b) = &birthday {
            card["anniversaries"] = json!({"birth": b});
        }
        if let Some(o) = organization {
            card["organizations"] = single("o", json!({"@type": "Organization", "name": o}));
        }
        if let Some(t) = input
            .job_title
            .as_deref()
            .map(str::trim)
            .filter(|t| !t.is_empty())
        {
            card["titles"] = single("t", json!({"@type": "Title", "kind": "title", "name": t}));
        }
        if let Some(n) = input
            .nickname
            .as_deref()
            .map(str::trim)
            .filter(|t| !t.is_empty())
        {
            card["nicknames"] = single("n", json!({"@type": "Nickname", "name": n}));
        }
        if let Some(a) = input
            .address
            .as_deref()
            .map(str::trim)
            .filter(|t| !t.is_empty())
        {
            card["addresses"] = single("a", json!({"@type": "Address", "full": a}));
        }
        if let Some(n) = input
            .note
            .as_deref()
            .map(str::trim)
            .filter(|t| !t.is_empty())
        {
            card["notes"] = single("n", json!({"@type": "Note", "note": n}));
        }
        d.approve_place(book.place(), &card).await?;
        let id = c.create(card).await?;
        let created = c.card(&id).await?;
        let names: HashMap<String, String> = [(book.id.clone(), book.name.clone())].into();
        let mut out = json!({"created": true, "account": c.acct.email, "contact": card_view(&created, &names, false)});
        if input.add_birthday_event {
            out["birthday_event"] = self.birthday_event(d, &c.acct, &created).await?;
        }
        json(&out)
    }

    pub(super) async fn update_contact(
        &self,
        d: &mut Dialog<'_>,
        input: UpdateContactInput,
    ) -> Result<CallToolResult, Stop> {
        let c = self.contacts(d, input.account.as_deref()).await?;
        let card = c.card(&input.id).await?;
        let mut patch = Map::new();

        if input.full_name.is_some() || input.given_name.is_some() || input.surname.is_some() {
            let comp = |kind: &str| {
                card["name"]["components"]
                    .as_array()
                    .and_then(|a| a.iter().find(|p| p["kind"].as_str() == Some(kind)))
                    .and_then(|p| p["value"].as_str().map(str::to_owned))
            };
            let given = input.given_name.clone().or_else(|| comp("given"));
            let surname = input.surname.clone().or_else(|| comp("surname"));
            // A new full name wins; changed parts recompute it.
            let full = input.full_name.clone().or_else(|| {
                (input.given_name.is_none() && input.surname.is_none())
                    .then(|| card["name"]["full"].as_str().map(str::to_owned))
                    .flatten()
            });
            match name_value(full.as_deref(), given.as_deref(), surname.as_deref()) {
                Some(n) => patch.insert("name".into(), n),
                None => return Err(Stop::msg("the name cannot be empty")),
            };
        }

        if !input.add_emails.is_empty() || !input.remove_emails.is_empty() {
            let mut m = card["emails"].as_object().cloned().unwrap_or_default();
            m.retain(|_, v| {
                !v["address"].as_str().is_some_and(|a| {
                    input
                        .remove_emails
                        .iter()
                        .any(|r| r.trim().eq_ignore_ascii_case(a))
                })
            });
            let mut new = Vec::new();
            for e in &input.add_emails {
                let exists = m.values().any(|v| {
                    v["address"]
                        .as_str()
                        .is_some_and(|a| a.eq_ignore_ascii_case(e.address.trim()))
                });
                if !exists {
                    new.push(email_entry(e)?);
                }
            }
            add_entries(&mut m, "e", new);
            patch.insert(
                "emails".into(),
                if m.is_empty() { Value::Null } else { m.into() },
            );
        }

        if !input.add_phones.is_empty() || !input.remove_phones.is_empty() {
            let digits = |s: &str| s.chars().filter(|c| c.is_ascii_digit()).collect::<String>();
            let mut m = card["phones"].as_object().cloned().unwrap_or_default();
            m.retain(|_, v| {
                !v["number"].as_str().is_some_and(|n| {
                    input
                        .remove_phones
                        .iter()
                        .any(|r| digits(r) == digits(n) && !digits(n).is_empty())
                })
            });
            let mut new = Vec::new();
            for p in &input.add_phones {
                let exists = m.values().any(|v| {
                    v["number"]
                        .as_str()
                        .is_some_and(|n| digits(n) == digits(&p.number))
                });
                if !exists {
                    new.push(phone_entry(p)?);
                }
            }
            add_entries(&mut m, "p", new);
            patch.insert(
                "phones".into(),
                if m.is_empty() { Value::Null } else { m.into() },
            );
        }

        if let Some(b) = &input.birthday {
            let mut m = card["anniversaries"]
                .as_object()
                .cloned()
                .unwrap_or_default();
            m.retain(|_, a| a["kind"].as_str() != Some("birth"));
            if !b.trim().is_empty() {
                m.insert(
                    if m.contains_key("birth") {
                        "birth2".into()
                    } else {
                        "birth".into()
                    },
                    birthday_entry(b)?,
                );
            }
            patch.insert(
                "anniversaries".into(),
                if m.is_empty() { Value::Null } else { m.into() },
            );
        }

        let replace = |patch: &mut Map<String, Value>,
                       prop: &str,
                       prefix: &str,
                       v: &Option<String>,
                       entry: &dyn Fn(&str) -> Value| {
            if let Some(v) = v {
                let v = v.trim();
                patch.insert(
                    prop.into(),
                    if v.is_empty() {
                        Value::Null
                    } else {
                        single(prefix, entry(v))
                    },
                );
            }
        };
        replace(
            &mut patch,
            "organizations",
            "o",
            &input.organization,
            &|v| json!({"@type": "Organization", "name": v}),
        );
        replace(
            &mut patch,
            "titles",
            "t",
            &input.job_title,
            &|v| json!({"@type": "Title", "kind": "title", "name": v}),
        );
        replace(
            &mut patch,
            "nicknames",
            "n",
            &input.nickname,
            &|v| json!({"@type": "Nickname", "name": v}),
        );
        replace(
            &mut patch,
            "addresses",
            "a",
            &input.address,
            &|v| json!({"@type": "Address", "full": v}),
        );

        if let Some(n) = input
            .add_note
            .as_deref()
            .map(str::trim)
            .filter(|n| !n.is_empty())
        {
            let mut m = card["notes"].as_object().cloned().unwrap_or_default();
            add_entries(&mut m, "n", vec![json!({"@type": "Note", "note": n})]);
            patch.insert("notes".into(), m.into());
        }

        if patch.is_empty() && !input.add_birthday_event {
            return Err(Stop::msg("nothing to change: give at least one field"));
        }
        if !patch.is_empty() {
            if super::policy::LOCKED {
                let changes = describe(&card, &patch);
                if changes.is_empty() {
                    return Err(Stop::msg(
                        "the contact is already like that: nothing to change",
                    ));
                }
                let shared = c.read_by_others().await?;
                d.approve(
                    "confirm_update_contact",
                    &format!(
                        "Change the contact {}?{}\n{changes}",
                        named(&card_name(&card)),
                        readers(&shared, &card, "addressBookIds"),
                    ),
                    "Changing a contact",
                )
                .await?;
            }
            c.update(&input.id, patch).await?;
        }
        let updated = c.card(&input.id).await?;
        let names: HashMap<String, String> = c
            .books()
            .await?
            .into_iter()
            .map(|b| (b.id, b.name))
            .collect();
        let mut out = json!({"updated": true, "contact": card_view(&updated, &names, false)});
        if input.add_birthday_event {
            out["birthday_event"] = self.birthday_event(d, &c.acct, &updated).await?;
        }
        json(&out)
    }

    pub(super) async fn delete_contact(
        &self,
        d: &mut Dialog<'_>,
        input: DeleteContactInput,
    ) -> Result<CallToolResult, Stop> {
        let c = self.contacts(d, input.account.as_deref()).await?;
        if input.ids.is_empty() {
            return Err(Stop::msg("ids is required"));
        }
        let cards = c.cards(&input.ids).await?;
        if cards.is_empty() {
            return Err(Stop::msg("none of these contacts exist"));
        }
        let shared = c.read_by_others().await?;
        let lines: Vec<String> = cards
            .iter()
            .map(|k| {
                let emails: Vec<String> = values_with_labels(k, "emails", "address")
                    .iter()
                    .filter_map(|e| e["address"].as_str().map(str::to_owned))
                    .collect();
                format!(
                    "- {} {}.{}",
                    named(&card_name(k)),
                    named(&emails.join(", ")),
                    readers(&shared, k, "addressBookIds")
                )
            })
            .collect();
        let msg = format!("Delete {} contact(s)?\n{}", cards.len(), lines.join("\n"));
        d.approve_or_arg(
            "confirm_delete_contact",
            &msg,
            input.confirm,
            "Deleting contacts",
        )
        .await?;
        let mut by_account: Vec<(String, Vec<String>)> = Vec::new();
        for k in &cards {
            let (a, id) = c.split(k["id"].as_str().unwrap_or_default())?;
            match by_account.iter_mut().find(|(x, _)| *x == a) {
                Some((_, v)) => v.push(id),
                None => by_account.push((a, vec![id])),
            }
        }
        let mut r = Request::new();
        let calls: Vec<String> = by_account
            .iter()
            .map(|(a, ids)| r.invoke("ContactCard/set", json!({"accountId": a, "destroy": ids})))
            .collect();
        let resp = c.c().call(r).await?;
        let mut raw = json!({"destroyed": [], "notDestroyed": {}});
        for s in &calls {
            let part = resp.get::<Value>(s)?;
            for d in part["destroyed"].as_array().into_iter().flatten() {
                raw["destroyed"].as_array_mut().unwrap().push(d.clone());
            }
            for (k, v) in part["notDestroyed"].as_object().into_iter().flatten() {
                raw["notDestroyed"][k] = v.clone();
            }
        }
        let destroyed = raw["destroyed"].as_array().map_or(0, |a| a.len());
        if let Some(fail) = raw["notDestroyed"].as_object().filter(|m| !m.is_empty()) {
            let errs: Vec<String> = fail
                .iter()
                .map(|(id, e)| format!("{id}: {}", set_error_text(e)))
                .collect();
            return Err(Stop::msg(format!(
                "{destroyed} deleted; failed: {}",
                errs.join("; ")
            )));
        }
        json(&json!({"destroyed": destroyed}))
    }

    /// Puts a yearly all-day birthday event for a card in the default calendar, once.
    async fn birthday_event(
        &self,
        d: &mut Dialog<'_>,
        acct: &Account,
        card: &Value,
    ) -> Result<Value, Stop> {
        let Some(date) = card["anniversaries"]
            .as_object()
            .and_then(|m| m.values().find(|a| a["kind"].as_str() == Some("birth")))
            .map(|a| a["date"].clone())
        else {
            return Ok(json!({"created": false, "reason": "the contact has no birthday"}));
        };
        let (Some(month), Some(day)) = (date["month"].as_u64(), date["day"].as_u64()) else {
            return Ok(json!({"created": false, "reason": "the birthday has no month and day"}));
        };
        let cal = self.cal(d, Some(&acct.email)).await?;
        let name = card_name(card);
        let title = format!("{name}'s birthday");
        // Start at the next anniversary: servers index a limited number of occurrences from the start.
        let today = chrono::Utc::now().date_naive();
        let first = jscal::next_anniversary(month as u32, day as u32, today)
            .ok_or_else(|| Stop::msg("invalid birthday date"))?;
        if let Some(existing) = existing_birthday(&cal, &title, first).await? {
            return Ok(
                json!({"created": false, "reason": "a birthday event already exists", "id": existing}),
            );
        }
        let calendar = cal.calendar(None).await?;
        // No question here: the contact is already saved, and asking would run the call again.
        if super::policy::LOCKED && calendar.place().others {
            return Ok(
                json!({"created": false, "reason": "other people can read the default calendar: use create_event, which asks the user"}),
            );
        }
        let ev = json!({
            "@type": "Event",
            "calendarIds": {calendar.id.clone(): true},
            "title": title,
            "start": first.format("%Y-%m-%dT00:00:00").to_string(),
            "showWithoutTime": true,
            "duration": "P1D",
            "freeBusyStatus": "free",
            "recurrenceRule": {"@type": "RecurrenceRule", "frequency": "yearly"},
        });
        let mut ev = ev;
        if let Some(y) = date["year"].as_u64() {
            ev["description"] = format!("Born {y}").into();
        }
        let id = cal.create(ev).await?;
        Ok(
            json!({"created": true, "id": id, "calendar": calendar.name, "title": title, "first": first.format("%Y-%m-%d").to_string()}),
        )
    }
}

/// An event with this title on the first occurrence's day (a time-range query: the text index
/// can lag behind recent writes).
async fn existing_birthday(
    cal: &CalContext,
    title: &str,
    first: chrono::NaiveDate,
) -> anyhow::Result<Option<String>> {
    let day =
        chrono::TimeZone::from_utc_datetime(&chrono::Utc, &first.and_time(chrono::NaiveTime::MIN));
    let filter = json!({
        "after": jscal::utc_string(&(day - chrono::Duration::hours(14))),
        "before": jscal::utc_string(&(day + chrono::Duration::hours(38))),
    });
    let (ids, _) = cal.query(filter, 100).await?;
    // Older yearly events, from the text index: same title, same month and day.
    let (older, _) = cal.query(json!({"text": title}), 20).await?;
    let ids: Vec<String> = ids.into_iter().chain(older).collect();
    let md = first.format("-%m-%dT00:00:00").to_string();
    Ok(cal.events(&ids).await?.into_iter().find_map(|e| {
        let same_title = e["title"]
            .as_str()
            .is_some_and(|t| t.eq_ignore_ascii_case(title));
        let same_day = e["start"].as_str().and_then(|s| s.get(4..)) == Some(md.as_str());
        (same_title && same_day)
            .then(|| e["id"].as_str().map(str::to_owned))
            .flatten()
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn views() {
        let c = json!({
            "id": "b", "kind": "individual",
            "name": {"components": [{"kind": "given", "value": "Carol"}, {"kind": "surname", "value": "Example"}]},
            "emails": {"e1": {"address": "carol@example.org", "contexts": {"work": true}}},
            "phones": {"p1": {"number": "+47 400 00 000", "features": {"mobile": true}}},
            "anniversaries": {"bd": {"kind": "birth", "date": {"@type": "PartialDate", "month": 5, "day": 3}}},
            "notes": {"n1": {"note": "Likes coffee"}},
            "addressBookIds": {"ab": true},
        });
        let books: HashMap<String, String> = [("ab".to_string(), "Personal".to_string())].into();
        let v = card_view(&c, &books, true);
        assert_eq!(v["name"], "Carol Example");
        assert_eq!(
            v["emails"],
            json!([{"address": "carol@example.org", "label": "work"}])
        );
        assert_eq!(v["phones"][0]["label"], "mobile");
        assert_eq!(v["birthday"], "--05-03");
        assert_eq!(v["notes"], json!(["Likes coffee"]));
        assert_eq!(v["address_books"], json!(["Personal"]));
        assert!(card_view(&c, &books, false).get("notes").is_none());
    }

    #[test]
    fn building() {
        let n = name_value(None, Some("Dave"), Some("Builder")).unwrap();
        assert_eq!(n["full"], "Dave Builder");
        assert_eq!(n["components"][1]["kind"], "surname");
        assert!(name_value(Some(" "), None, None).is_none());
        assert_eq!(
            email_entry(&EmailIn {
                address: "a@b.c".into(),
                label: Some("Home".into())
            })
            .ok()
            .unwrap()["contexts"],
            json!({"private": true})
        );
        assert!(
            email_entry(&EmailIn {
                address: "nope".into(),
                label: None
            })
            .is_err()
        );
        assert_eq!(
            phone_entry(&PhoneIn {
                number: "123".into(),
                label: Some("cell".into())
            })
            .ok()
            .unwrap()["features"],
            json!({"mobile": true})
        );
        assert_eq!(
            birthday_entry("1990-05-03").ok().unwrap()["date"]["year"],
            1990
        );
        assert!(birthday_entry("May 3").is_err());
        let mut m = Map::new();
        m.insert("e1".into(), json!({}));
        add_entries(&mut m, "e", vec![json!({"x": 1}), json!({"x": 2})]);
        assert_eq!(m.len(), 3);
        assert!(m.contains_key("e2") && m.contains_key("e3"));
    }
}
