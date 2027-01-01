//! In a JSON-RPC call the top-level `id` numbers the message, not a record.
//! Anyone can put the same words around a plain request, so the gateway takes
//! them at their word only for an origin that has answered in kind.
use std::collections::{HashSet, VecDeque};

use serde::{Deserialize, Deserializer, de::IgnoredAny};
use serde_json::Value;

use super::{Kinds, kind};
use crate::context::{ContextKey, Digest16};
use crate::engine::Delivery;

/// Bounds the first words of addresses that are kept per site.
const SEGMENTS: usize = 256;
/// Requests whose answers are still awaited. One that is lost teaches nothing.
const AWAITED: usize = 1024;

/// What the origin has shown about JSON-RPC.
#[derive(Debug, Default)]
pub(crate) struct Envelopes {
    /// It answered a call in an envelope.
    spoken: bool,
    /// First words of addresses under which it took a JSON write and answered
    /// without one.
    plain: HashSet<Digest16>,
    awaited: VecDeque<(u128, Asked)>,
}

/// How the top-level `id` of a call to one address reads.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Stance {
    /// The origin has not answered a call yet. A read may go on, and a change
    /// counts as not read in full.
    #[default]
    Unsure,
    Message,
    Object,
    /// `Unsure`, and the request was read as a call all the same.
    Leaned,
}

/// What the answer to one request can teach.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Asked {
    /// The `id` of a complete call.
    id: Option<Digest16>,
    /// The first word of its address, if it writes a JSON document.
    writes: Option<Digest16>,
}

impl Asked {
    /// A request with a JSON document, if its answer can teach anything.
    pub(super) fn new(
        key: &ContextKey,
        method: &str,
        path: &str,
        document: &Value,
    ) -> Option<Self> {
        let id = call_id(document).map(|id| digest(key, id));
        let writes = matches!(method, "POST" | "PUT" | "PATCH").then(|| first_word(key, path));
        (id.is_some() || writes.is_some()).then_some(Self { id, writes })
    }
}

/// The `id` of a document that is a call and nothing else.
pub(super) fn call_id(document: &Value) -> Option<&Value> {
    let map = document.as_object()?;
    let only = map
        .keys()
        .all(|name| matches!(name.as_str(), "jsonrpc" | "method" | "params" | "id"));
    let call = map.get("jsonrpc").is_some_and(Value::is_string)
        && map.get("method").is_some_and(Value::is_string)
        && map.contains_key("params");
    (only && call).then(|| map.get("id")).flatten()
}

fn digest(key: &ContextKey, id: &Value) -> Digest16 {
    key.mac("business.envelope.id", id.to_string().as_bytes())
}

fn first_word(key: &ContextKey, path: &str) -> Digest16 {
    let word = path.split('/').find(|word| !word.is_empty());
    let word = word.unwrap_or_default().to_ascii_lowercase();
    key.mac("business.envelope.address", word.as_bytes())
}

impl Envelopes {
    pub(crate) fn stance(&self, key: &ContextKey, path: &str, kinds: &Kinds) -> Stance {
        let plain = self.plain.len() >= SEGMENTS || self.plain.contains(&first_word(key, path));
        let named = || {
            path.split('/')
                .filter_map(|word| kind(key, word))
                .any(|kind| kinds.contains(&kind))
        };
        // An address that names records of this site keeps its ids as well.
        if plain || !self.spoken && named() {
            Stance::Object
        } else if self.spoken {
            Stance::Message
        } else {
            Stance::Unsure
        }
    }

    pub(crate) fn expect(&mut self, request: u128, asked: Asked) {
        if self.awaited.len() >= AWAITED {
            self.awaited.pop_front();
        }
        self.awaited.push_back((request, asked));
    }

    /// What the answer to this request may teach. It is asked for once.
    pub(crate) fn answered(&mut self, request: u128) -> Option<Asked> {
        let at = self.awaited.iter().rposition(|(own, _)| *own == request)?;
        self.awaited.remove(at).map(|(_, asked)| asked)
    }

    pub(crate) fn learn(
        &mut self,
        key: &ContextKey,
        asked: Asked,
        status: u16,
        content_type: Option<&str>,
        delivery: Delivery,
        body: &[u8],
    ) {
        // A stored file may be whatever somebody uploaded.
        if !(200..300).contains(&status)
            || delivery != Delivery::Answer
            || !content_type.is_some_and(|media| media.to_ascii_lowercase().contains("json"))
        {
            return;
        }
        let body = body.trim_ascii();
        let replies = match body.first() {
            Some(b'{') => serde_json::from_slice::<Reply>(body).map(|reply| vec![reply]),
            Some(b'[') => serde_json::from_slice::<Vec<Reply>>(body),
            _ => return,
        };
        if let Some(id) = asked.id
            && body.starts_with(b"{")
            && let Ok([reply]) = replies.as_deref()
            && reply.envelope()
            && digest(key, &reply.id) == id
        {
            self.spoken = true;
        }
        if let Some(address) = asked.writes
            && self.plain.len() < SEGMENTS
        {
            let plain = match replies {
                Ok(replies) => !replies.iter().all(Reply::envelope),
                // A list of numbers is an answer too; a broken body is none.
                Err(_) => serde_json::from_slice::<IgnoredAny>(body).is_ok(),
            };
            if plain {
                self.plain.insert(address);
            }
        }
    }
}

/// The top of an answer. The rest is not kept.
#[derive(Deserialize)]
struct Reply {
    #[serde(default, deserialize_with = "present")]
    jsonrpc: Option<IgnoredAny>,
    #[serde(default, deserialize_with = "present")]
    result: Option<IgnoredAny>,
    #[serde(default, deserialize_with = "present")]
    error: Option<IgnoredAny>,
    // What a call has: an answer that repeats the request is none.
    #[serde(default, deserialize_with = "present")]
    method: Option<IgnoredAny>,
    #[serde(default, deserialize_with = "present")]
    params: Option<IgnoredAny>,
    #[serde(default)]
    id: Value,
}

impl Reply {
    fn envelope(&self) -> bool {
        self.jsonrpc.is_some()
            && (self.result.is_some() || self.error.is_some())
            && self.method.is_none()
            && self.params.is_none()
    }
}

/// A `result` of `null` is a result.
fn present<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<IgnoredAny>, D::Error> {
    IgnoredAny::deserialize(deserializer).map(Some)
}
