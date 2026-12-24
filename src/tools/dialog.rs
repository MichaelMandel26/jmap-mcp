//! Asking the user: choices (which account, which sender) and confirmations (send, permanent
//! deletion, filtering rules, out-of-office).
//!
//! On protocol 2026-07-28 a server may not send requests during a tool call: the tool returns an
//! `InputRequiredResult` and the client retries with the answers (SEP-2322, multi round-trip
//! requests). The answers collected so far travel in `requestState`, sealed with an HMAC key and
//! bound to the user, the tool and its arguments. Older clients get a classic `elicitation/create` request.

use std::collections::BTreeMap;

use rmcp::{RoleServer, model::*, service::RequestContext};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::UserCtx;

/// Why a tool stopped before producing a result.
pub enum Stop {
    /// A failure reported to the model as a tool error.
    Error(anyhow::Error),
    /// The client must ask the user and retry.
    Input(InputRequiredResult),
    /// The client cannot ask the user.
    NoElicitation,
}

impl Stop {
    pub fn msg(m: impl Into<String>) -> Self {
        Stop::Error(anyhow::anyhow!(m.into()))
    }

    pub fn text(&self) -> String {
        match self {
            Stop::Error(e) => format!("{e:#}"),
            Stop::Input(_) => "input required".into(),
            Stop::NoElicitation => "the client cannot ask the user".into(),
        }
    }
}

impl std::fmt::Debug for Stop {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.text())
    }
}

impl<E: Into<anyhow::Error>> From<E> for Stop {
    fn from(e: E) -> Self {
        Stop::Error(e.into())
    }
}

#[derive(Serialize, Deserialize, Default)]
struct State {
    bind: String,
    #[serde(default)]
    answers: BTreeMap<String, Value>,
    #[serde(default)]
    asked: Vec<String>,
}

pub struct Dialog<'a> {
    ctx: &'a RequestContext<RoleServer>,
    codec: &'a RequestStateCodec,
    bind: String,
    answers: BTreeMap<String, Value>,
    pub user: UserCtx,
}

const MRTR_VERSION: &str = "2026-07-28";

impl<'a> Dialog<'a> {
    pub fn new(
        ctx: &'a RequestContext<RoleServer>,
        codec: &'a RequestStateCodec,
        bind: String,
        user: UserCtx,
        request_state: Option<&str>,
        input_responses: Option<&InputResponses>,
    ) -> anyhow::Result<Self> {
        let mut answers = BTreeMap::new();
        if let Some(sealed) = request_state.filter(|s| !s.is_empty()) {
            let st: State = codec
                .open_json(sealed)
                .map_err(|_| anyhow::anyhow!("invalid or expired request state"))?;
            if st.bind != bind {
                anyhow::bail!("invalid request state");
            }
            answers = st.answers;
            // Only answers to the questions this server asked last round are taken.
            for (k, v) in input_responses.into_iter().flatten() {
                if st.asked.contains(k) {
                    answers.insert(k.clone(), v.clone());
                }
            }
        }
        Ok(Self {
            ctx,
            codec,
            bind,
            answers,
            user,
        })
    }

    fn can_elicit(&self) -> bool {
        match self.ctx.client_capabilities().and_then(|c| c.elicitation) {
            Some(e) => e.form.is_some() || e.url.is_none(),
            None => false,
        }
    }

    fn mrtr(&self) -> bool {
        self.ctx
            .protocol_version()
            .is_some_and(|v| v.as_str() >= MRTR_VERSION)
    }

    /// Returns the user's answer for key, or stops to ask for it.
    pub async fn ask(
        &mut self,
        key: &str,
        message: &str,
        schema: Value,
    ) -> Result<ElicitResult, Stop> {
        if let Some(v) = self.answers.get(key) {
            return serde_json::from_value(v.clone())
                .map_err(|e| Stop::msg(format!("invalid answer: {e}")));
        }
        if !self.can_elicit() {
            return Err(Stop::NoElicitation);
        }
        let requested_schema: ElicitationSchema = serde_json::from_value(schema)
            .map_err(|e| Stop::msg(format!("elicitation schema: {e}")))?;
        let params = ElicitRequestParams::FormElicitationParams {
            meta: None,
            message: message.into(),
            requested_schema,
        };
        if !self.mrtr() {
            let r = self
                .ctx
                .peer
                .create_elicitation(params)
                .await
                .map_err(|e| Stop::msg(format!("elicitation failed: {e}")))?;
            self.answers.insert(
                key.into(),
                serde_json::to_value(&r).map_err(anyhow::Error::from)?,
            );
            return Ok(r);
        }
        let state = State {
            bind: self.bind.clone(),
            answers: self.answers.clone(),
            asked: vec![key.to_string()],
        };
        let opts = rmcp::model::SealOptions::new().ttl(std::time::Duration::from_secs(15 * 60));
        let sealed = self
            .codec
            .seal_json_with(&state, &opts)
            .map_err(|e| Stop::msg(e.to_string()))?;
        let mut requests = InputRequests::new();
        requests.insert(
            key.to_string(),
            InputRequest::Elicitation(ElicitRequest::new(params)),
        );
        Err(Stop::Input(InputRequiredResult::new(
            Some(requests),
            Some(sealed),
        )))
    }

    /// Asks the user to pick one of options.
    pub async fn choose(
        &mut self,
        key: &str,
        message: &str,
        options: &[String],
    ) -> Result<String, Stop> {
        let r = self
            .ask(
                key,
                message,
                json!({
                    "type": "object",
                    "properties": {"choice": {"type": "string", "enum": options}},
                    "required": ["choice"],
                }),
            )
            .await?;
        if r.action != ElicitationAction::Accept {
            return Err(Stop::msg("the user declined to choose"));
        }
        let c = r
            .content
            .as_ref()
            .and_then(|c| c.get("choice"))
            .and_then(Value::as_str)
            .unwrap_or_default();
        options
            .iter()
            .find(|o| *o == c)
            .cloned()
            .ok_or_else(|| Stop::msg(format!("invalid choice {c:?}")))
    }

    /// Asks the user to approve an action; fails if the user refuses.
    pub async fn confirm(&mut self, key: &str, message: &str) -> Result<(), Stop> {
        let r = self
            .ask(
                key,
                message,
                json!({
                    "type": "object",
                    "properties": {"confirm": {"type": "boolean", "description": "Check to proceed"}},
                    "required": ["confirm"],
                }),
            )
            .await?;
        let ok = r
            .content
            .as_ref()
            .and_then(|c| c.get("confirm"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if r.action != ElicitationAction::Accept || !ok {
            return Err(Stop::msg("the user did not confirm; nothing was done"));
        }
        Ok(())
    }

    /// Asks through elicitation, and fails when the client cannot ask: only the user approves,
    /// never the assistant with a confirm argument (which upstream accepts). The answer is keyed
    /// by a hash of the message and bound to the arguments of the call, so an approval only covers
    /// the exact action it showed.
    pub async fn confirm_or_arg(
        &mut self,
        key: &str,
        message: &str,
        confirmed: bool,
        what: &str,
    ) -> Result<(), Stop> {
        let sum = Sha256::digest(message.as_bytes());
        match self
            .confirm(&format!("{key}:{}", hex::encode(&sum[..8])), message)
            .await
        {
            Err(Stop::NoElicitation) if confirmed && !super::policy::LOCKED => Ok(()),
            Err(Stop::NoElicitation) if super::policy::LOCKED => Err(Stop::msg(format!(
                "{what} needs the user's approval, and this client cannot ask them: nothing was done. Tell the user what is waiting; do not try another way"
            ))),
            Err(Stop::NoElicitation) => Err(Stop::msg(format!(
                "{what} needs the user's explicit approval: show the user exactly what will happen, and call again with confirm=true only after they agree"
            ))),
            other => other,
        }
    }
}
