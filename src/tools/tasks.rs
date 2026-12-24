//! Tasks (JSCalendar Task, RFC 8984).
//!
//! They live in calendars, as entries of another type than events, and other programs see them as
//! VTODO over CalDAV. No server filter tells them from events, so listing goes through the
//! calendars.

use std::collections::HashMap;

use chrono::{DateTime, Utc};
use rmcp::model::{CallToolResult, Tool, ToolAnnotations};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Map, Value, json};

use super::{
    MailServer, Stop,
    approve::{describe, named, readers},
    calendar::{CalContext, repetition},
    dialog::Dialog,
    json, read_only, tool,
};
use crate::{
    jmap::{Request, types::GetResponse},
    jscal::{self, Start},
    mailview::truncate,
};

pub fn tools() -> Vec<Tool> {
    vec![
        tool::<ListTasksInput>(
            "list_tasks",
            format!(
                "List tasks (to-dos) from the calendars, the ones due first at the top and those without a due date at the end. Finished tasks are left out unless asked for.{}",
                super::UNTRUSTED_CAL
            ),
            read_only("List tasks"),
        ),
        tool::<CreateTaskInput>(
            "create_task",
            "Add a task (to-do), with or without a due date. An open task with the same title and due date is not created twice.".into(),
            ToolAnnotations::with_title("Create task").destructive(false).open_world(true),
        ),
        tool::<CompleteTaskInput>(
            "complete_task",
            "Mark tasks as done, or with done=false as open again.".into(),
            ToolAnnotations::with_title("Complete tasks").destructive(false).idempotent(true).open_world(true),
        ),
        tool::<UpdateTaskInput>(
            "update_task",
            "Change a task: only the fields given change. An empty string clears due or description. The user confirms first. Use complete_task to mark it as done, and delete_event to delete it.".into(),
            ToolAnnotations::with_title("Update task").destructive(true).idempotent(true).open_world(true),
        ),
    ]
}

#[derive(Deserialize, JsonSchema, Default)]
#[serde(deny_unknown_fields)]
pub struct ListTasksInput {
    /// Email address of the connected account to use; defaults to the default account
    #[serde(default)]
    pub account: Option<String>,
    /// Only this calendar (name or id)
    #[serde(default)]
    pub calendar: Option<String>,
    /// Only tasks with this text in the title or description
    #[serde(default)]
    pub text: Option<String>,
    /// Only tasks due before this date or time (YYYY-MM-DD or YYYY-MM-DDTHH:MM), overdue ones included
    #[serde(default)]
    pub due_before: Option<String>,
    /// IANA time zone of due_before and of "overdue", e.g. Europe/Oslo; default UTC
    #[serde(default)]
    pub time_zone: Option<String>,
    /// Finished and cancelled tasks too
    #[serde(default)]
    pub include_done: bool,
    /// Maximum number of tasks, 1 to 200; default 50
    #[serde(default)]
    pub limit: Option<usize>,
}

#[derive(Deserialize, JsonSchema, Default)]
#[serde(deny_unknown_fields)]
pub struct CreateTaskInput {
    /// Email address of the connected account to use; defaults to the default account
    #[serde(default)]
    pub account: Option<String>,
    pub title: String,
    /// When it is due: YYYY-MM-DD for a day, or a local time YYYY-MM-DDTHH:MM with time_zone
    #[serde(default)]
    pub due: Option<String>,
    /// IANA time zone of due, e.g. Europe/Oslo
    #[serde(default)]
    pub time_zone: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    /// high, medium or low
    #[serde(default)]
    pub priority: Option<String>,
    /// Calendar name or id; default the default calendar
    #[serde(default)]
    pub calendar: Option<String>,
    /// Create even when an open task with the same title and due date exists
    #[serde(default)]
    pub allow_duplicate: bool,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CompleteTaskInput {
    /// Email address of the connected account to use; defaults to the default account
    #[serde(default)]
    pub account: Option<String>,
    /// Task ids
    pub ids: Vec<String>,
    /// false opens finished tasks again
    #[serde(default = "yes")]
    pub done: bool,
}

fn yes() -> bool {
    true
}

#[derive(Deserialize, JsonSchema, Default)]
#[serde(deny_unknown_fields)]
pub struct UpdateTaskInput {
    /// Email address of the connected account to use; defaults to the default account
    #[serde(default)]
    pub account: Option<String>,
    /// Task id
    pub id: String,
    #[serde(default)]
    pub title: Option<String>,
    /// New due date or time (same forms as create_task); an empty string removes it
    #[serde(default)]
    pub due: Option<String>,
    /// IANA time zone of due; defaults to the one the task has
    #[serde(default)]
    pub time_zone: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    /// high, medium, low or none
    #[serde(default)]
    pub priority: Option<String>,
}

pub fn is_task(entry: &Value) -> bool {
    entry["@type"].as_str() == Some("Task")
}

fn is_done(task: &Value) -> bool {
    matches!(
        task["progress"].as_str(),
        Some("completed" | "cancelled" | "failed")
    )
}

/// A time of a task. All of its times share one zone, and are either all days or all times.
fn time(task: &Value, local: chrono::NaiveDateTime) -> Start {
    Start {
        local,
        time_zone: task["timeZone"].as_str().map(str::to_owned),
        all_day: task["showWithoutTime"].as_bool() == Some(true),
    }
}

fn local(task: &Value, property: &str) -> Option<chrono::NaiveDateTime> {
    chrono::NaiveDateTime::parse_from_str(task[property].as_str()?, "%Y-%m-%dT%H:%M:%S").ok()
}

pub fn due(task: &Value) -> Option<Start> {
    if let Some(l) = local(task, "due") {
        return Some(time(task, l));
    }
    // Some programs give the start and how long it takes.
    let start = time(task, local(task, "start")?);
    let takes = jscal::parse_duration(task["duration"].as_str()?)?;
    let end = jscal::end_local(&start, takes, None);
    Some(time(task, end))
}

/// Whether two due dates mean the same, also when given in different zones.
fn same_due(a: Option<&Start>, b: Option<&Start>) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => a == b || (a.utc().is_some() && a.utc() == b.utc()),
        (a, b) => a.is_none() && b.is_none(),
    }
}

/// The moment from which a task is late, with times that name no zone read in `zone`. A task due
/// on a day is late once the day is over.
fn late_from(due: &Start, zone: Option<&str>) -> Option<DateTime<Utc>> {
    let end = if due.all_day {
        due.local + chrono::Duration::days(1)
    } else {
        due.local
    };
    let zone = due.time_zone.as_deref().or(zone).unwrap_or("Etc/UTC");
    jscal::to_utc(&end, Some(zone))
}

/// iCalendar counts from 1, the highest, to 9.
fn priority_name(p: u64) -> Option<&'static str> {
    match p {
        1..=4 => Some("high"),
        5 => Some("medium"),
        6..=9 => Some("low"),
        _ => None,
    }
}

fn priority_value(s: &str) -> Result<Value, Stop> {
    match s.trim().to_ascii_lowercase().as_str() {
        "" | "none" => Ok(Value::Null),
        "high" => Ok(1.into()),
        "medium" => Ok(5.into()),
        "low" => Ok(9.into()),
        other => Err(Stop::msg(format!(
            "unknown priority {other:?}: use high, medium, low or none"
        ))),
    }
}

/// A task as the assistant sees it.
pub fn task_view(task: &Value, cals: &HashMap<String, String>, full: bool) -> Value {
    let mut v = json!({
        "type": "task",
        "id": task["id"],
        "title": task["title"].as_str().unwrap_or("(no title)"),
        "done": is_done(task),
    });
    if let Some(d) = due(task) {
        v["due"] = jscal::display_local(&d.local_string(), d.all_day).into();
        if let Some(z) = d.time_zone.filter(|_| !d.all_day) {
            v["time_zone"] = z.into();
        }
    }
    if let Some(l) = local(task, "start") {
        v["start"] = jscal::display_local(&jscal::local_string(&l), time(task, l).all_day).into();
    }
    if let Some(r) = repetition(task) {
        v["recurrence"] = r.into();
    }
    if let Some(p) = task["priority"].as_u64().and_then(priority_name) {
        v["priority"] = p.into();
    }
    if let Some(p) = task["progress"]
        .as_str()
        .filter(|p| !matches!(*p, "needs-action" | "completed"))
    {
        v["progress"] = p.into();
    }
    if let Some(desc) = task["description"]
        .as_str()
        .filter(|d| !d.trim().is_empty())
    {
        let (d, cut) = truncate(desc.trim(), if full { 20_000 } else { 300 });
        v["description"] = d.into();
        if cut {
            v["description_truncated"] = true.into();
        }
    }
    let names: Vec<&String> = task["calendarIds"]
        .as_object()
        .into_iter()
        .flat_map(|c| c.keys())
        .map(|id| cals.get(id).unwrap_or(id))
        .collect();
    if !names.is_empty() {
        v["calendars"] = json!(names);
    }
    v
}

/// Sets when a new task is due.
fn set_due(entry: &mut Map<String, Value>, due: &Start) {
    entry.insert("due".into(), due.local_string().into());
    if let Some(z) = &due.time_zone {
        entry.insert("timeZone".into(), z.clone().into());
    }
    if due.all_day {
        entry.insert("showWithoutTime".into(), true.into());
    }
}

/// Changes when a task is due, or removes it. A task with a start keeps the start as it is: both
/// share the zone, and are either both days or both times.
fn change_due(old: &Value, patch: &mut Map<String, Value>, due: Option<Start>) -> Result<(), Stop> {
    // A task has a due date or a duration, not both.
    if !old["duration"].is_null() {
        patch.insert("duration".into(), Value::Null);
    }
    let Some(start) = local(old, "start").map(|l| time(old, l)) else {
        let zone = due.as_ref().and_then(|d| d.time_zone.clone());
        let day = due.as_ref().is_some_and(|d| d.all_day);
        patch.insert("due".into(), due.map(|d| d.local_string()).into());
        patch.insert("timeZone".into(), zone.into());
        patch.insert("showWithoutTime".into(), day.into());
        return Ok(());
    };
    let Some(due) = due else {
        patch.insert("due".into(), Value::Null);
        return Ok(());
    };
    if due.all_day != start.all_day {
        return Err(Stop::msg(if start.all_day {
            "this task starts on a day without a time: give due as YYYY-MM-DD"
        } else {
            "this task starts at a time: give due with a time, as YYYY-MM-DDTHH:MM"
        }));
    }
    if start.time_zone.is_none() && due.time_zone.is_some() && !due.all_day {
        return Err(Stop::msg(
            "this task has no time zone: give due as YYYY-MM-DDTHH:MM without one",
        ));
    }
    let local = match (due.utc(), start.time_zone.as_deref()) {
        (Some(utc), Some(z)) if !due.all_day => utc.with_timezone(&jscal::tz(z)?).naive_local(),
        _ => due.local,
    };
    if local < start.local {
        return Err(Stop::msg("due is before the start of the task"));
    }
    patch.insert("due".into(), jscal::local_string(&local).into());
    Ok(())
}

fn parse_due(s: &str, zone: Option<&str>) -> Result<Start, Stop> {
    let when = jscal::parse_when(s).ok_or_else(|| {
        Stop::msg(format!(
            "invalid due {s:?}: use YYYY-MM-DD, YYYY-MM-DDTHH:MM or an RFC 3339 time with offset"
        ))
    })?;
    Ok(jscal::resolve(&when, zone)?)
}

fn given(s: &Option<String>) -> Option<&str> {
    s.as_deref().map(str::trim).filter(|s| !s.is_empty())
}

/// How many calendar entries are looked through for tasks, in one account.
const MAX_ENTRIES: usize = 10_000;
const PAGE: usize = 500;

/// The tasks of an account, with shown ids, and whether there may be more.
async fn tasks_in(
    c: &CalContext,
    account: &str,
    calendar: Option<&str>,
) -> anyhow::Result<(Vec<Value>, bool)> {
    let filter = match calendar {
        Some(id) => json!({"inCalendar": id}),
        None => json!({}),
    };
    let mut out = Vec::new();
    let mut position = 0;
    while position < MAX_ENTRIES {
        let mut r = Request::new();
        let q = r.invoke(
            "CalendarEvent/query",
            json!({"accountId": account, "filter": filter, "position": position, "limit": PAGE}),
        );
        let page = c.c().call(r).await?.get::<Value>(&q)?;
        let ids = page["ids"].as_array().cloned().unwrap_or_default();
        if ids.is_empty() {
            return Ok((out, false));
        }
        position += ids.len();
        let mut r = Request::new();
        let g = r.invoke(
            "CalendarEvent/get",
            json!({"accountId": account, "ids": ids, "properties": ["id", "@type", "title", "description", "start", "duration", "due",
                "timeZone", "showWithoutTime", "progress", "priority", "calendarIds", "recurrenceRule", "recurrenceRules", "recurrenceOverrides", "iCalendar"]}),
        );
        let list = c.c().call(r).await?.get::<GetResponse<Value>>(&g)?.list;
        out.extend(
            list.into_iter()
                .filter(is_task)
                .map(|t| c.show_event(account, t)),
        );
    }
    Ok((out, true))
}

async fn calendar_names(c: &CalContext) -> anyhow::Result<HashMap<String, String>> {
    let list = c.calendars().await?;
    Ok(list.into_iter().map(|c| (c.id, c.name)).collect())
}

/// The entry with this id, if it is a task.
async fn task(c: &CalContext, id: &str) -> Result<Value, Stop> {
    let t = c.event(id).await?;
    if is_task(&t) {
        Ok(t)
    } else {
        Err(Stop::msg(format!("{id} is an event, not a task")))
    }
}

impl MailServer {
    pub(super) async fn list_tasks(
        &self,
        d: &mut Dialog<'_>,
        input: ListTasksInput,
    ) -> Result<CallToolResult, Stop> {
        let c = self.cal(d, input.account.as_deref()).await?;
        let zone = given(&input.time_zone);
        if let Some(z) = zone {
            jscal::tz(z)?;
        }
        let before = given(&input.due_before)
            .map(|b| jscal::bound(b, zone))
            .transpose()?;
        let text = given(&input.text).map(str::to_lowercase);
        let limit = input.limit.unwrap_or(50).clamp(1, 200);

        let (mut found, mut more);
        if let Some(name) = given(&input.calendar) {
            let cal = c.calendar(Some(name)).await?;
            (found, more) = tasks_in(&c, &cal.account, Some(&cal.raw_id)).await?;
        } else {
            (found, more) = tasks_in(&c, &c.id, None).await?;
            for (account, _) in &c.shared {
                match tasks_in(&c, account, None).await {
                    Ok((list, cut)) => {
                        found.extend(list);
                        more |= cut;
                    }
                    // A calendar shared and then unshared: the account is gone.
                    Err(e) => tracing::debug!("tasks of shared account {account}: {e:#}"),
                }
            }
        }
        let now = Utc::now();
        let mut found: Vec<(Option<DateTime<Utc>>, Value)> = found
            .into_iter()
            .filter(|t| input.include_done || !is_done(t))
            .filter(|t| {
                text.as_ref().is_none_or(|x| {
                    ["title", "description"].iter().any(|p| {
                        t[*p]
                            .as_str()
                            .is_some_and(|s| s.to_lowercase().contains(x.as_str()))
                    })
                })
            })
            .map(|t| (due(&t).and_then(|d| late_from(&d, zone)), t))
            .filter(|(late, t)| {
                before.is_none_or(|b| {
                    // "Before a day" leaves out what is due on it.
                    let day = due(t).is_some_and(|d| d.all_day);
                    late.is_some_and(|l| if day { l <= b } else { l < b })
                })
            })
            .collect();
        found.sort_by_key(|(late, _)| (late.is_none(), *late));
        let total = found.len();
        let names = calendar_names(&c).await?;
        let tasks: Vec<Value> = found
            .iter()
            .take(limit)
            .map(|(late, t)| {
                let mut v = task_view(t, &names, false);
                if !is_done(t) && late.is_some_and(|l| l <= now) {
                    v["overdue"] = true.into();
                }
                v
            })
            .collect();
        let mut out = json!({"account": c.acct.email, "tasks": tasks});
        if total > limit {
            out["total"] = total.into();
        }
        if more {
            out["note"] = format!(
                "only the first {MAX_ENTRIES} entries of a calendar account were looked at"
            )
            .into();
        }
        json(&out)
    }

    pub(super) async fn create_task(
        &self,
        d: &mut Dialog<'_>,
        input: CreateTaskInput,
    ) -> Result<CallToolResult, Stop> {
        let c = self.cal(d, input.account.as_deref()).await?;
        let title = input.title.trim();
        if title.is_empty() {
            return Err(Stop::msg("title is required"));
        }
        let cal = c.calendar(input.calendar.as_deref()).await?;
        let zone = given(&input.time_zone).or(cal.time_zone.as_deref());
        let when = given(&input.due).map(|s| parse_due(s, zone)).transpose()?;
        let names = calendar_names(&c).await?;
        if !input.allow_duplicate {
            let (tasks, _) = tasks_in(&c, &cal.account, None).await?;
            let same = tasks.iter().find(|t| {
                !is_done(t)
                    && same_due(due(t).as_ref(), when.as_ref())
                    && t["title"]
                        .as_str()
                        .is_some_and(|x| x.trim().to_lowercase() == title.to_lowercase())
            });
            if let Some(same) = same {
                return json(&json!({
                    "created": false,
                    "reason": "an open task with the same title and due date exists; pass allow_duplicate to create another",
                    "task": task_view(same, &names, false),
                }));
            }
        }
        let mut entry = Map::new();
        entry.insert("@type".into(), "Task".into());
        entry.insert("calendarIds".into(), json!({cal.id.clone(): true}));
        entry.insert("title".into(), title.into());
        if let Some(when) = &when {
            set_due(&mut entry, when);
        }
        if let Some(desc) = given(&input.description) {
            entry.insert("description".into(), desc.into());
        }
        if let Some(p) = &input.priority {
            entry.insert("priority".into(), priority_value(p)?);
        }
        entry.retain(|_, v| !v.is_null());
        let entry = Value::Object(entry);
        d.approve_place(cal.place(), &entry).await?;
        let id = c.create(entry).await?;
        json(
            &json!({"created": true, "account": c.acct.email, "task": task_view(&c.event(&id).await?, &names, false)}),
        )
    }

    /// Needs no approval: the same tool opens the task again. Only how far a started task had come
    /// is lost then. A repeating task is refused, because it is one entry for all dates.
    pub(super) async fn complete_task(
        &self,
        d: &mut Dialog<'_>,
        input: CompleteTaskInput,
    ) -> Result<CallToolResult, Stop> {
        let c = self.cal(d, input.account.as_deref()).await?;
        if input.ids.is_empty() {
            return Err(Stop::msg("ids is required"));
        }
        // All are looked up first, so that a wrong id changes nothing.
        let mut tasks = Vec::new();
        for id in &input.ids {
            let t = task(&c, id).await?;
            if repetition(&t).is_some() {
                return Err(Stop::msg(format!(
                    "the task {} repeats, and marking it here would mark every date: nothing was done. The user can mark a single date in their own program",
                    named(t["title"].as_str().unwrap_or_default())
                )));
            }
            tasks.push(t);
        }
        let names = calendar_names(&c).await?;
        let mut out = Vec::new();
        for (id, t) in input.ids.iter().zip(tasks) {
            let as_wanted = if input.done {
                t["progress"].as_str() == Some("completed")
            } else {
                !is_done(&t)
            };
            if !as_wanted {
                let (progress, percent) = if input.done {
                    ("completed", json!(100))
                } else {
                    ("needs-action", Value::Null)
                };
                let mut patch = Map::new();
                patch.insert("progress".into(), progress.into());
                patch.insert("percentComplete".into(), percent);
                // One that fails does not hide what became of the others.
                if let Err(e) = c.update(id, patch).await {
                    let mut v = task_view(&t, &names, false);
                    v["error"] = e.text().into();
                    out.push(v);
                    continue;
                }
            }
            out.push(match c.event(id).await {
                Ok(t) => task_view(&t, &names, false),
                Err(e) => json!({"id": id, "done": input.done, "note": format!("saved, but reading it again failed: {}", e.text())}),
            });
        }
        json(&json!({"account": c.acct.email, "tasks": out}))
    }

    pub(super) async fn update_task(
        &self,
        d: &mut Dialog<'_>,
        input: UpdateTaskInput,
    ) -> Result<CallToolResult, Stop> {
        let c = self.cal(d, input.account.as_deref()).await?;
        let old = task(&c, &input.id).await?;
        let mut patch = Map::new();
        if let Some(t) = &input.title {
            if t.trim().is_empty() {
                return Err(Stop::msg("the title cannot be empty"));
            }
            patch.insert("title".into(), t.trim().into());
        }
        match &input.due {
            Some(s) if s.trim().is_empty() => change_due(&old, &mut patch, None)?,
            Some(s) => {
                let zone = given(&input.time_zone).or(old["timeZone"].as_str());
                change_due(&old, &mut patch, Some(parse_due(s, zone)?))?;
            }
            None if input.time_zone.is_some() => {
                return Err(Stop::msg("time_zone needs due"));
            }
            None => {}
        }
        if let Some(desc) = &input.description {
            let desc = desc.trim();
            let v = (!desc.is_empty()).then_some(desc);
            patch.insert("description".into(), v.into());
        }
        if let Some(p) = &input.priority {
            patch.insert("priority".into(), priority_value(p)?);
        }
        let changes = describe(&old, &patch);
        if changes.is_empty() {
            return Err(Stop::msg("nothing to change"));
        }
        if super::policy::LOCKED {
            let msg = format!(
                "Change the task {}{}?{}\n{changes}",
                named(old["title"].as_str().unwrap_or_default()),
                super::calendar::all_occurrences(&old),
                readers(&c.read_by_others().await?, &old, "calendarIds"),
            );
            d.approve("confirm_update_task", &msg, "Changing a task")
                .await?;
        }
        c.update(&input.id, patch).await?;
        let names = calendar_names(&c).await?;
        json(
            &json!({"updated": true, "task": task_view(&c.event(&input.id).await?, &names, false)}),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn views() {
        let t = json!({"@type": "Task", "id": "t", "title": "Taxes", "due": "2027-01-12T10:00:00", "timeZone": "Europe/Berlin",
            "priority": 1, "progress": "needs-action", "calendarIds": {"c": true}});
        let names = HashMap::from([("c".to_string(), "Private".to_string())]);
        assert_eq!(
            task_view(&t, &names, false),
            json!({"type": "task", "id": "t", "title": "Taxes", "done": false, "due": "2027-01-12T10:00",
                "time_zone": "Europe/Berlin", "priority": "high", "calendars": ["Private"]})
        );
    }

    #[test]
    fn a_day_is_late_when_it_is_over() {
        let mut entry = Map::new();
        set_due(&mut entry, &parse_due("2027-01-12", None).unwrap());
        let day = due(&Value::Object(entry)).unwrap();
        assert!(day.all_day);
        let at = |zone| jscal::utc_string(&late_from(&day, zone).unwrap());
        assert_eq!(at(None), "2027-01-13T00:00:00Z");
        assert_eq!(at(Some("Europe/Berlin")), "2027-01-12T23:00:00Z");
    }

    fn changed(old: Value, due: Option<Start>) -> Result<Value, Stop> {
        let mut patch = Map::new();
        change_due(&old, &mut patch, due)?;
        Ok(patch.into())
    }

    #[test]
    fn a_due_date_alone_takes_its_zone_with_it() {
        let old = json!({"due": "2027-01-12T10:00:00", "timeZone": "Europe/Berlin"});
        assert_eq!(
            changed(old, None).unwrap(),
            json!({"due": null, "timeZone": null, "showWithoutTime": false})
        );
    }

    #[test]
    fn the_start_stays_when_the_due_date_changes() {
        let old =
            json!({"start": "2027-01-10T10:00:00", "duration": "P1D", "timeZone": "Europe/Berlin"});
        assert_eq!(due(&old).unwrap().local_string(), "2027-01-11T10:00:00");
        assert_eq!(
            changed(old.clone(), None).unwrap(),
            json!({"due": null, "duration": null})
        );
        let utc = parse_due("2027-01-12T10:00:00Z", None).unwrap();
        assert_eq!(
            changed(old.clone(), Some(utc)).unwrap(),
            json!({"due": "2027-01-12T11:00:00", "duration": null})
        );
        for wrong in ["2027-01-12", "2027-01-09T10:00"] {
            let due = parse_due(wrong, Some("Europe/Berlin")).unwrap();
            assert!(changed(old.clone(), Some(due)).is_err(), "{wrong}");
        }
    }

    #[test]
    fn a_task_without_a_zone_takes_no_time_in_one() {
        let old = json!({"start": "2027-01-10T10:00:00"});
        let at = |zone| {
            changed(
                old.clone(),
                Some(parse_due("2027-01-13T10:00", zone).unwrap()),
            )
        };
        assert!(at(Some("Europe/Berlin")).is_err());
        assert_eq!(at(None).unwrap(), json!({"due": "2027-01-13T10:00:00"}));
    }

    #[test]
    fn a_task_on_single_dates_shows_that_it_repeats() {
        let task =
            json!({"@type": "Task", "id": "a", "recurrenceOverrides": {"2027-01-10T10:00:00": {}}});
        let view = task_view(&task, &HashMap::new(), false);
        assert_eq!(view["recurrence"], "on several dates");
    }

    #[test]
    fn equal_due_dates() {
        let at = |s| parse_due(s, Some("Europe/Berlin")).unwrap();
        let utc = parse_due("2027-01-12T09:00:00Z", None).unwrap();
        assert!(same_due(Some(&at("2027-01-12T10:00")), Some(&utc)));
        assert!(!same_due(Some(&at("2027-01-12T11:00")), Some(&utc)));
        assert!(!same_due(None, Some(&utc)) && same_due(None, None));
    }
}
