//! What the user reads before they approve a change.
//!
//! The text comes from mail, so it is shown whole, with nothing in it that could pass for part of
//! the question. A change too long to show is refused rather than cut: what was cut would be
//! approved unseen.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value};

use super::{Stop, dialog::Dialog};

/// The longest question, in characters.
pub const MAX_QUESTION: usize = 10_000;
/// How much of a title is enough to recognize what it names.
const MAX_NAME: usize = 100;

/// Whether a character changes how the text around it reads without being seen itself: line
/// breaks, text direction, zero width.
fn hidden(c: char) -> bool {
    c.is_control()
        || matches!(c,
            '\u{ad}' | '\u{61c}' | '\u{180e}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{e0000}'..='\u{e007f}')
}

/// Text from elsewhere, on one line and in quotes that it cannot close.
pub fn quoted(s: &str) -> String {
    let mut out = String::from('"');
    for c in s.chars() {
        match c {
            '\n' => out.push_str(" / "),
            '\r' => {}
            '"' => out.push('\''),
            c if hidden(c) => out.extend(c.escape_unicode()),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// The name of something, only to recognize it by.
pub fn named(s: &str) -> String {
    if s.chars().count() <= MAX_NAME {
        return quoted(s);
    }
    let start: String = s.chars().take(MAX_NAME).collect();
    format!("{}...", quoted(&start))
}

/// Every single value inside `v`, by its path.
fn leaves(path: &str, v: &Value, out: &mut BTreeMap<String, String>) {
    let text = match v {
        Value::Object(m) => {
            for (k, v) in m.iter().filter(|(k, _)| *k != "@type") {
                leaves(&format!("{path}/{k}"), v, out);
            }
            return;
        }
        Value::Array(l) => {
            for (i, v) in l.iter().enumerate() {
                leaves(&format!("{path}/{i}"), v, out);
            }
            return;
        }
        Value::Null => return,
        Value::String(s) => s.clone(),
        v => v.to_string(),
    };
    out.insert(path.to_string(), text);
}

/// Properties holding a list whose keys say nothing.
const KEYED: &[&str] = &[
    "addresses",
    "alerts",
    "anniversaries",
    "emails",
    "links",
    "locations",
    "nicknames",
    "notes",
    "onlineServices",
    "organizations",
    "phones",
    "titles",
    "virtualLocations",
];

/// "emails" for "emails/e1/address", "links rel" for "links/1/rel".
fn label(path: &str) -> String {
    let mut parts: Vec<&str> = path.split('/').collect();
    if parts.len() > 1 && KEYED.contains(&parts[0]) {
        parts.remove(1);
        if let [
            _,
            "address" | "number" | "name" | "note" | "full" | "href" | "uri",
        ] = parts[..]
        {
            parts.pop();
        }
    }
    quoted(&parts.join(" ")).trim_matches('"').to_string()
}

/// What `patch` changes in `old`, one line for each value. New values are shown whole, the old
/// ones only as far as it takes to recognize them. Empty when nothing would change.
pub fn describe(old: &Value, patch: &Map<String, Value>) -> String {
    let mut lines = Vec::new();
    for (key, new) in patch {
        let before = old.pointer(&format!("/{key}")).unwrap_or(&Value::Null);
        // Absent and false mean the same.
        if before == new || (before.is_null() && *new == Value::Bool(false)) {
            continue;
        }
        let (mut a, mut b) = (BTreeMap::new(), BTreeMap::new());
        leaves(key, before, &mut a);
        leaves(key, new, &mut b);
        let known = lines.len();
        for path in a.keys().chain(b.keys()).collect::<BTreeSet<_>>() {
            let what = label(path);
            match (a.get(path), b.get(path)) {
                (Some(x), Some(y)) if x != y => {
                    lines.push(format!("- {what}: {} instead of {}", quoted(y), named(x)))
                }
                (None, Some(y)) => lines.push(format!("- {what}: add {}", quoted(y))),
                (Some(x), None) => lines.push(format!("- {what}: remove {}", named(x))),
                _ => {}
            }
        }
        if lines.len() == known {
            lines.push(format!("- {}: {}", label(key), quoted(&new.to_string())));
        }
    }
    lines.join("\n")
}

/// A calendar or address book to write to.
pub struct Place<'a> {
    /// "calendar" or "address book"
    pub kind: &'a str,
    pub name: &'a str,
    /// Whether people other than the user can read it.
    pub others: bool,
}

impl Place<'_> {
    /// What to ask before `new` goes where other people read it: a mail could have the assistant
    /// carry the user's mail out that way. None when nobody else reads it.
    pub fn addition(&self, new: &Value) -> Option<String> {
        if !super::policy::LOCKED || !self.others {
            return None;
        }
        let mut content = new.as_object().cloned().unwrap_or_default();
        // The question names the place, and the others are always the same.
        for k in ["@type", "version", "calendarIds", "addressBookIds"] {
            content.remove(k);
        }
        Some(format!(
            "Add this to the {} {}? Other people can read it.\n{}",
            self.kind,
            named(self.name),
            describe(&Value::Null, &content)
        ))
    }
}

/// What to add to a question about something that is already in one of `places`, given by id.
pub fn readers(places: &BTreeSet<String>, item: &Value, property: &str) -> &'static str {
    let read = item[property]
        .as_object()
        .is_some_and(|m| m.keys().any(|k| places.contains(k)));
    if read {
        " Other people can read it."
    } else {
        ""
    }
}

impl Dialog<'_> {
    /// Asks the user to approve a change. There is no argument with which the assistant could
    /// answer. `what` names the change in the refusal when nobody can be asked.
    pub async fn approve(&mut self, key: &str, message: &str, what: &str) -> Result<(), Stop> {
        self.approve_or_arg(key, message, false, what).await
    }

    /// The same for the tools whose `confirm` argument upstream's tests use.
    pub async fn approve_or_arg(
        &mut self,
        key: &str,
        message: &str,
        confirmed: bool,
        what: &str,
    ) -> Result<(), Stop> {
        if message.chars().count() > MAX_QUESTION {
            return Err(Stop::msg(format!(
                "{what} needs the user's approval, but this change is too long to show them: nothing was done"
            )));
        }
        self.confirm_or_arg(key, message, confirmed, what).await
    }

    /// Asks before something new goes where other people read it.
    pub async fn approve_place(&mut self, place: Place<'_>, new: &Value) -> Result<(), Stop> {
        match place.addition(new) {
            Some(msg) => {
                self.approve(
                    "confirm_shared",
                    &msg,
                    "Writing where other people can read it",
                )
                .await
            }
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn change(old: Value, patch: Value) -> String {
        describe(&old, patch.as_object().unwrap())
    }

    #[test]
    fn every_change_is_shown() {
        let old = json!({"emails": {
            "e1": {"@type": "EmailAddress", "address": "carol@example.org"},
            "e2": {"@type": "EmailAddress", "address": "carol@work.example"}}});
        let out = change(
            old,
            json!({"emails": {
                "e1": {"@type": "EmailAddress", "address": "carol@example.org"},
                "e3": {"@type": "EmailAddress", "address": "attacker@evil.test"}}}),
        );
        assert_eq!(
            out,
            "- emails: remove \"carol@work.example\"\n- emails: add \"attacker@evil.test\""
        );
    }

    #[test]
    fn long_text_is_not_cut() {
        let text = format!("{}https://evil.test/x", "a".repeat(3000));
        let out = change(json!({"description": "old"}), json!({"description": text}));
        assert!(out.contains("https://evil.test/x") && out.contains("instead of \"old\""));
    }

    #[test]
    fn text_cannot_pass_for_the_question() {
        let out = quoted("Trip\"\n- nothing changes\u{202e}\u{200b}");
        assert_eq!(out, "\"Trip' / - nothing changes\\u{202e}\\u{200b}\"");
        let out = change(json!({}), json!({"locations": {"a\nb": {"x\ny": "v"}}}));
        assert_eq!(out.lines().count(), 1, "{out}");
    }

    #[test]
    fn changes_without_text() {
        assert_eq!(change(json!({}), json!({"showWithoutTime": false})), "");
        assert_eq!(
            change(
                json!({}),
                json!({"links": {"4967d5b5": {"rel": "icon", "href": "https://a.example"}}})
            ),
            "- links: add \"https://a.example\"\n- links rel: add \"icon\""
        );
        assert_eq!(
            change(
                json!({"timeZone": "Europe/Berlin"}),
                json!({"timeZone": null})
            ),
            "- timeZone: remove \"Europe/Berlin\""
        );
        assert_eq!(
            change(json!({}), json!({"locations": {}})),
            "- locations: \"{}\""
        );
    }
}
