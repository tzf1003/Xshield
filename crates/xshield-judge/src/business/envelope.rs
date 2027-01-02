//! In a JSON-RPC call the top-level `id` numbers the message, not a record.
//! Anyone can put the same words around a plain request, so the gateway takes
//! them at their word only where the origin has answered in kind: one origin
//! often has both, `/api/rpc` beside `/api/patients`.
use std::collections::{HashSet, VecDeque};

use serde::{Deserialize, Deserializer, de::IgnoredAny};
use serde_json::Value;

use super::{Kinds, kind};
use crate::context::{ContextKey, Digest16};
use crate::engine::{Delivery, Observation};

/// Bounds the beginnings of addresses that are kept per site, in each set.
/// `plain` may go on where calls were answered, and so hold twice as many.
const ADDRESSES: usize = 1024;
/// Words of an address that are looked at, from the front.
const DEPTH: usize = 8;
/// Requests whose answers are still awaited. One that is lost teaches nothing.
const AWAITED: usize = 1024;

/// What the origin has shown about JSON-RPC.
#[derive(Debug, Default)]
pub(crate) struct Envelopes {
    /// Beginnings of the addresses that answered a call in an envelope.
    spoken: HashSet<Digest16>,
    /// Those that two different addresses begin with, as in
    /// `/call/patients/read` and `/call/orders/read`.
    shared: HashSet<Digest16>,
    /// Beginnings of the addresses that answered anything in plain JSON.
    plain: HashSet<Digest16>,
    /// First words of the addresses that did so for a JSON write.
    written: HashSet<Digest16>,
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
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Asked {
    /// The `id` of a complete call.
    id: Option<Digest16>,
    /// It writes a JSON document.
    writes: bool,
}

impl Asked {
    /// A request with a JSON document, if its answer can teach anything.
    pub(super) fn new(key: &ContextKey, method: &str, document: &Value) -> Option<Self> {
        let id = call_id(document).map(|id| digest(key, id));
        let writes = matches!(method, "POST" | "PUT" | "PATCH");
        (id.is_some() || writes).then_some(Self { id, writes })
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

fn words(path: &str) -> impl Iterator<Item = &str> {
    path.split('/').filter(|word| !word.is_empty()).take(DEPTH)
}

/// The address cut after its first word, after its second, and so on, up to
/// the whole. `/patients/7001` and `/patients/7002` are one address.
fn beginnings(key: &ContextKey, path: &str) -> Vec<Digest16> {
    let mut address = String::new();
    let mut cuts = Vec::new();
    for word in words(path) {
        address.push('/');
        for c in word.chars() {
            match c {
                '0'..='9' if address.ends_with('#') => {}
                '0'..='9' => address.push('#'),
                c => address.push(c.to_ascii_lowercase()),
            }
        }
        cuts.push(key.mac("business.envelope.address", address.as_bytes()));
    }
    if cuts.is_empty() {
        cuts.push(key.mac("business.envelope.address", b"/"));
    }
    cuts
}

/// How many words of an address have been seen at the front of another.
fn reach(seen: &HashSet<Digest16>, address: &[Digest16]) -> usize {
    (address.iter().rposition(|cut| seen.contains(cut))).map_or(0, |at| at + 1)
}

fn note(seen: &mut HashSet<Digest16>, address: &[Digest16]) {
    for cut in address {
        if seen.len() < ADDRESSES {
            seen.insert(*cut);
        }
    }
}

impl Envelopes {
    /// An address that has answered in an envelope numbers its messages. For
    /// another, the nearest one that has answered decides. A word for records
    /// of this site says more than one neighbour does, and less than two.
    pub(crate) fn stance(&self, key: &ContextKey, path: &str, kinds: &Kinds) -> Stance {
        let address = beginnings(key, path);
        let spoken = reach(&self.spoken, &address);
        let plain = reach(&self.plain, &address);
        let named = words(path)
            .enumerate()
            .filter(|(_, word)| kind(key, word).is_some_and(|kind| kinds.contains(&kind)))
            .last()
            .map_or(0, |(at, _)| at + 1);
        if spoken == address.len()
            || spoken > plain && spoken >= named
            || reach(&self.shared, &address) > plain
        {
            Stance::Message
        } else if named > 0 || self.written.contains(&address[0]) {
            Stance::Object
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
        asked: Option<Asked>,
        answer: &Observation<'_>,
    ) {
        let media = answer.content_type.unwrap_or_default();
        // A stored file may be whatever somebody uploaded.
        if !(200..300).contains(&answer.status)
            || answer.delivery != Delivery::Answer
            || !media.to_ascii_lowercase().contains("json")
        {
            return;
        }
        let asked = asked.unwrap_or_default();
        let address = beginnings(key, answer.path);
        // Most answers come from an address that is known by now. A full set
        // still takes the beginnings where a call was answered.
        let plain = reach(&self.plain, &address);
        let known = plain == address.len()
            || self.plain.len() >= ADDRESSES && reach(&self.spoken, &address) <= plain;
        if asked.id.is_none() && !asked.writes && known {
            return;
        }
        let body = answer.body.trim_ascii();
        let replies = match body.first() {
            Some(b'{') => serde_json::from_slice::<Reply>(body).map(|reply| vec![reply]),
            Some(b'[') => serde_json::from_slice::<Vec<Reply>>(body),
            _ => return,
        };
        let plain = match &replies {
            Ok(replies) => !replies.iter().all(Reply::envelope),
            // A list of numbers is an answer too; a broken body is none.
            Err(_) => serde_json::from_slice::<IgnoredAny>(body).is_ok(),
        };
        if plain {
            for cut in &address {
                if self.plain.len() < ADDRESSES || self.spoken.contains(cut) {
                    self.plain.insert(*cut);
                }
            }
            if asked.writes {
                note(&mut self.written, &address[..1]);
            }
        } else if let Some(id) = asked.id
            && body.starts_with(b"{")
            && let Ok([reply]) = replies.as_deref()
            && digest(key, &reply.id) == id
        {
            let known = reach(&self.spoken, &address);
            if known > 0 && known < address.len() {
                note(&mut self.shared, &address[known - 1..known]);
            }
            note(&mut self.spoken, &address);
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
