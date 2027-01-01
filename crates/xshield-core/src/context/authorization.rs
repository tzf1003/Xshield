//! Site authorization rules. A trusted source names a complete response position
//! in the current session. Each value at an object position needs that evidence.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::value::RawValue;

use super::config::is_plain_path;
use super::objects::{KEY_MAX, role_label};
use crate::path_template::MAX_PATH_BYTES;

const RULES_MAX: usize = 256;
const SOURCES_MAX: usize = 32;
const FIELDS_MAX: usize = 64;
const FLOW_STEPS_MAX: usize = 32;
const FLOW_TTL_MAX: u32 = 3_600;
// Match the positions the judge can extract from a complete JSON document.
const FIELD_MAX: usize = 128;
const DEPTH_MAX: usize = 16;
const BODY_MAX: usize = 1024 * 1024;

/// The optional `authorization` section of a site configuration.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Authorization {
    /// Each operation must have a unique method and path match.
    #[serde(deserialize_with = "read_rules")]
    pub rules: Vec<Rule>,
}

/// Permissions and field restrictions for one operation.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    /// Uppercase HTTP method and path, for example `PATCH /orders/{id}`.
    pub key: String,
    /// One of `read`, `create`, `update`, `delete`, `export`, `approve` or `grant`.
    pub action: String,
    /// Required session role label.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub role: Option<String>,
    /// Request position to compare with the session's organisation.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub tenant: Option<String>,
    /// Position of the requested object or objects, e.g. `body.items[].id`.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub object: Option<String>,
    /// Trusted response positions, e.g. `GET /mine data[].id`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<String>,
    /// Permitted JSON request leaves. A request may supply a subset.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub write_fields: Vec<String>,
    /// JSON response leaves that must be absent.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deny_response_fields: Vec<String>,
    /// Transition committed on success.
    #[serde(
        default,
        deserialize_with = "read_flow",
        skip_serializing_if = "Option::is_none"
    )]
    pub flow: Option<FlowStep>,
}

/// One transition in a named session flow.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct FlowStep {
    /// Flow whose state this transition reads and updates.
    pub name: String,
    /// Accepted prior states. Empty starts the flow.
    #[serde(default)]
    pub from: Vec<String>,
    /// State after success. Empty finishes the flow and consumes its state.
    #[serde(default)]
    pub to: String,
    /// Single request value that binds this transition to the object.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub bind: Option<String>,
    /// Single JSON response field to capture for subsequent steps.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub capture: Option<String>,
    /// Lifetime in seconds of the state created by this step.
    pub ttl_seconds: u32,
}

// Only omission selects the default. An explicit null could erase a restriction.
fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

// A derived struct also accepts positional arrays. Require named fields at
// both levels and preserve duplicate keys until the typed reader sees them.
fn record<T: de::DeserializeOwned, E: de::Error>(raw: &RawValue) -> Result<T, E> {
    if !raw.get().starts_with('{') {
        return Err(E::custom("expected an authorization object"));
    }
    serde_json::from_str(raw.get()).map_err(E::custom)
}

fn read_rules<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<Rule>, D::Error> {
    Vec::<Box<RawValue>>::deserialize(d)?
        .iter()
        .map(|raw| record(raw))
        .collect()
}

fn read_flow<'de, D: Deserializer<'de>>(d: D) -> Result<Option<FlowStep>, D::Error> {
    let raw = Box::<RawValue>::deserialize(d)?;
    record(&raw).map(Some)
}

impl Authorization {
    /// Check a complete policy before installing it on a site. Rules with the
    /// same method must be disjoint, including intersections of two templates.
    #[must_use]
    pub fn validate(&self) -> bool {
        if !(1..=RULES_MAX).contains(&self.rules.len()) {
            return false;
        }
        let mut routes = Vec::new();
        let mut flows: BTreeMap<&str, Vec<&FlowStep>> = BTreeMap::new();
        for rule in &self.rules {
            let Some((method, path)) = parse_key(&rule.key) else {
                return false;
            };
            if !rule.valid(path)
                || routes
                    .iter()
                    .any(|&(other, template)| method == other && paths_overlap(template, path))
            {
                return false;
            }
            routes.push((method, path));
            if let Some(step) = &rule.flow {
                flows.entry(&step.name).or_default().push(step);
            }
        }
        flows.values().all(|steps| valid_flow(steps))
    }

    /// Match the request method and path, preserving case and trailing slashes.
    /// Even on an unvalidated policy, two matches never resolve by list order.
    #[must_use]
    pub fn find(&self, method: &str, path: &str) -> Option<&Rule> {
        if !literal_path(path) {
            return None;
        }
        let mut matched = self
            .rules
            .iter()
            .filter(|rule| matches_path(&rule.key, method, path));
        let rule = matched.next()?;
        matched.next().is_none().then_some(rule)
    }
}

/// Match the method and route part of a trusted source. The caller must also
/// compare the source's field path with the exact position in the response.
#[must_use]
pub fn matches_key(key: &str, method: &str, path: &str) -> bool {
    // Check the route first: a session may have many unrelated source slots.
    matches_path(key, method, path) && literal_path(path)
}

fn matches_path(key: &str, method: &str, path: &str) -> bool {
    key.split_once(' ').is_some_and(|(verb, template)| {
        verb == method && paths_overlap(template, path) && parse_key(key).is_some()
    })
}

pub(super) fn literal_path(path: &str) -> bool {
    path.len() <= MAX_PATH_BYTES
        && is_plain_path(path)
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/-._~,".contains(&b))
}

pub(super) fn parse_key(key: &str) -> Option<(&str, &str)> {
    let (method, path) = key.split_once(' ')?;
    if !matches!(
        method,
        "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS"
    ) || path.len() > MAX_PATH_BYTES
        || !is_plain_path(path)
    {
        return None;
    }
    let mut placeholder = false;
    for part in path.split('/') {
        if part == "{id}" && !placeholder {
            placeholder = true;
        } else if !part
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
        {
            return None;
        }
    }
    Some((method, path))
}

pub(super) fn paths_overlap(left: &str, right: &str) -> bool {
    if !left.contains('{') && !right.contains('{') {
        return left == right;
    }
    let mut parts = right.split('/');
    left.split('/').all(|a| {
        parts.next().is_some_and(|b| {
            a == b || (a == "{id}" && !b.is_empty()) || (b == "{id}" && !a.is_empty())
        })
    }) && parts.next().is_none()
}

impl Rule {
    fn valid(&self, path: &str) -> bool {
        matches!(
            self.action.as_str(),
            "read" | "create" | "update" | "delete" | "export" | "approve" | "grant"
        ) && self
            .role
            .as_deref()
            .is_none_or(|role| role_label(role).as_deref() == Some(role))
            && self
                .tenant
                .as_deref()
                .is_none_or(|at| request_position(path, at, false))
            && self
                .object
                .as_deref()
                .is_none_or(|at| request_position(path, at, true))
            && self.object.is_none() == self.sources.is_empty()
            && valid_list(&self.sources, SOURCES_MAX, source_position)
            && valid_list(&self.write_fields, FIELDS_MAX, json_path)
            && valid_list(&self.deny_response_fields, FIELDS_MAX, json_path)
            && self.flow.as_ref().is_none_or(|step| step.valid(path))
    }

    /// Whether this operation needs fresh authorization evidence.
    #[must_use]
    pub fn high_risk(&self) -> bool {
        self.action != "read"
            || self.role.is_some()
            || self.tenant.is_some()
            || self.object.is_some()
            || !self.sources.is_empty()
            || !self.write_fields.is_empty()
            || !self.deny_response_fields.is_empty()
            || self.flow.is_some()
    }

    /// Check that a document has exactly one complete JSON value and that every
    /// position can be read unambiguously before extracting snapshot evidence.
    /// The document may contain at most 1 MiB and 16 levels of objects or arrays.
    /// Keys use ASCII letters, digits, `_` and `-`. Paths use `.` and `[]`.
    #[must_use]
    pub fn valid_document(body: &[u8]) -> bool {
        FieldPolicy::Document.check(body)
    }

    /// Check that no object of a document repeats a key, within the same size
    /// and depth. Keys may use any character, as in `{"@type": ".."}`, so the
    /// paths of such a document are not unique.
    #[must_use]
    pub fn readable_document(body: &[u8]) -> bool {
        FieldPolicy::Read.check(body)
    }

    /// Check every leaf of a complete JSON request when a write list is set.
    /// Empty containers can clear stored data and have no permitted leaf.
    #[must_use]
    pub fn write_allowed(&self, body: &[u8]) -> bool {
        self.write_fields.is_empty() || FieldPolicy::Write(&self.write_fields).check(body)
    }

    /// Check a complete JSON response when the rule restricts disclosure.
    #[must_use]
    pub fn response_allowed(&self, body: &[u8]) -> bool {
        self.deny_response_fields.is_empty()
            || FieldPolicy::Response(&self.deny_response_fields).check(body)
    }
}

fn valid_list(list: &[String], max: usize, valid: fn(&str) -> bool) -> bool {
    let mut seen = BTreeSet::new();
    list.len() <= max && list.iter().all(|item| valid(item) && seen.insert(item))
}

fn source_position(source: &str) -> bool {
    source.len() <= KEY_MAX
        && source
            .rsplit_once(' ')
            .is_some_and(|(key, field)| parse_key(key).is_some() && json_path(field))
}

fn request_position(path: &str, at: &str, array: bool) -> bool {
    if let Some(index) = at.strip_prefix("path[").and_then(|s| s.strip_suffix(']')) {
        return index.parse::<usize>().is_ok_and(|i| {
            i.to_string() == index && i < path.split('/').filter(|s| !s.is_empty()).count()
        });
    }
    if let Some(field) = at.strip_prefix("query.") {
        return !field.contains('[') && json_path(field);
    }
    let Some(body) = at.strip_prefix("body") else {
        return false;
    };
    if body.starts_with("[]") {
        return array && json_path(body);
    }
    body.strip_prefix('.')
        .is_some_and(|s| !s.starts_with('[') && json_path(s) && (array || !s.contains('[')))
}

fn field_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

// Each object member and each array step uses one level. A root array has
// no member name before its first `[]`.
fn json_path(path: &str) -> bool {
    if path.is_empty() || path.len() > FIELD_MAX {
        return false;
    }
    let mut depth = 0;
    for (index, mut part) in path.split('.').enumerate() {
        while let Some(inner) = part.strip_suffix("[]") {
            depth += 1;
            part = inner;
        }
        if field_name(part) {
            depth += 1;
        } else if !(index == 0 && part.is_empty() && depth > 0) {
            return false;
        }
    }
    depth <= DEPTH_MAX
}

impl FlowStep {
    fn valid(&self, path: &str) -> bool {
        let label = |s: &str| s.len() <= 64 && field_name(s);
        label(&self.name)
            && (1..=FLOW_TTL_MAX).contains(&self.ttl_seconds)
            && valid_list(&self.from, FLOW_STEPS_MAX, label)
            && (label(&self.to)
                || (self.to.is_empty() && !self.from.is_empty() && self.capture.is_none()))
            && self
                .bind
                .as_deref()
                .is_none_or(|at| request_position(path, at, false))
            && self
                .capture
                .as_deref()
                .is_none_or(|field| json_path(field) && !field.contains('['))
    }
}

fn valid_flow(steps: &[&FlowStep]) -> bool {
    if steps.len() > FLOW_STEPS_MAX {
        return false;
    }
    let inputs: BTreeSet<_> = steps.iter().flat_map(|step| &step.from).collect();
    let mut pending: BTreeSet<_> = steps
        .iter()
        .map(|step| &step.to)
        .filter(|to| !to.is_empty())
        .collect();
    // Each state needs both a producer and a successor in this flow. Removing
    // states in topological order then proves that every path starts and ends,
    // even when a cycle also has an entry and a separate way out.
    if inputs != pending {
        return false;
    }
    let mut bound = BTreeSet::new();
    while !pending.is_empty() {
        let Some(ready) = pending.iter().copied().find(|state| {
            steps
                .iter()
                .filter(|step| &step.to == *state)
                .all(|step| step.from.iter().all(|prior| !pending.contains(prior)))
        }) else {
            return false;
        };
        pending.remove(ready);
        // A start can bind its request. Later steps carry the prior binding
        // forward unless a capture supplies a new one. A join must preserve
        // the binding on every incoming path before a successor may use it.
        if steps.iter().filter(|step| &step.to == ready).all(|step| {
            step.capture.is_some()
                || if step.from.is_empty() {
                    step.bind.is_some()
                } else {
                    step.from.iter().all(|prior| bound.contains(prior))
                }
        }) {
            bound.insert(ready);
        }
    }
    steps
        .iter()
        .all(|step| step.bind.is_none() || step.from.iter().all(|prior| bound.contains(prior)))
}

#[derive(Clone, Copy)]
enum FieldPolicy<'a> {
    Read,
    Document,
    Write(&'a [String]),
    Response(&'a [String]),
}

impl FieldPolicy<'_> {
    fn check(self, body: &[u8]) -> bool {
        if body.len() > BODY_MAX {
            return false;
        }
        let mut decoder = serde_json::Deserializer::from_slice(body);
        let root = Document {
            policy: self,
            path: "",
            depth: 0,
        };
        root.deserialize(&mut decoder).is_ok() && decoder.end().is_ok()
    }
}

// Check members while decoding. A map built by `serde_json::Value` would have
// already lost duplicate keys. Sibling array elements share a path but each
// object has its own set of decoded keys.
#[derive(Clone, Copy)]
struct Document<'a> {
    policy: FieldPolicy<'a>,
    path: &'a str,
    depth: usize,
}

impl Document<'_> {
    fn leaf<E: de::Error>(self) -> Result<(), E> {
        if let FieldPolicy::Write(fields) = self.policy
            && !fields.iter().any(|field| field == self.path)
        {
            return Err(E::custom("unlisted write field"));
        }
        Ok(())
    }

    fn container<E: de::Error>(self, empty: bool) -> Result<(), E> {
        if self.depth >= DEPTH_MAX || (empty && matches!(self.policy, FieldPolicy::Write(_))) {
            return Err(E::custom("invalid JSON container"));
        }
        Ok(())
    }
}

impl<'de> DeserializeSeed<'de> for Document<'_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, decoder: D) -> Result<(), D::Error> {
        if self.depth > DEPTH_MAX || self.path.len() > FIELD_MAX {
            return Err(de::Error::custom("JSON path limit exceeded"));
        }
        // Deny the named field even if its value changes from a scalar into a container.
        if let FieldPolicy::Response(fields) = self.policy
            && fields.iter().any(|field| field == self.path)
        {
            return Err(de::Error::custom("restricted response field"));
        }
        decoder.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Document<'_> {
    type Value = ();

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON value with unambiguous field paths")
    }

    fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<(), M::Error> {
        let mut keys = BTreeSet::new();
        let mut path = self.path.to_owned();
        if !path.is_empty() {
            path.push('.');
        }
        let prefix = path.len();
        while let Some(key) = map.next_key::<String>()? {
            if !matches!(self.policy, FieldPolicy::Read) {
                if !field_name(&key) {
                    return Err(de::Error::custom("ambiguous JSON key"));
                }
                path.truncate(prefix);
                path.push_str(&key);
            }
            if !keys.insert(key) {
                return Err(de::Error::custom("duplicate JSON key"));
            }
            map.next_value_seed(Document {
                path: &path,
                depth: self.depth + 1,
                policy: self.policy,
            })?;
        }
        self.container(keys.is_empty())
    }

    fn visit_seq<S: SeqAccess<'de>>(self, mut seq: S) -> Result<(), S::Error> {
        let path = format!("{}[]", self.path);
        let item = Document {
            path: &path,
            depth: self.depth + 1,
            policy: self.policy,
        };
        let mut empty = true;
        while seq.next_element_seed(item)?.is_some() {
            empty = false;
        }
        self.container(empty)
    }

    fn visit_str<E: de::Error>(self, _: &str) -> Result<(), E> {
        self.leaf()
    }

    fn visit_bool<E: de::Error>(self, _: bool) -> Result<(), E> {
        self.leaf()
    }

    fn visit_i64<E: de::Error>(self, _: i64) -> Result<(), E> {
        self.leaf()
    }

    fn visit_u64<E: de::Error>(self, _: u64) -> Result<(), E> {
        self.leaf()
    }

    fn visit_f64<E: de::Error>(self, _: f64) -> Result<(), E> {
        self.leaf()
    }

    fn visit_unit<E: de::Error>(self) -> Result<(), E> {
        self.leaf()
    }
}
