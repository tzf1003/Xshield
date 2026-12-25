//! Narrow local-only adapter for the exported context model. Incoming option
//! values are compared under a keyed tag; only per-login aliases leave the edge.
//! Text is restricted to static offer/control labels, never submitted field values.
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use serde_json::{Map, Value, json};
use xshield_core::context::SiteSpec;
use xshield_core::context::business::{BusinessInput, PageReport};

use super::{Control, RequestEvidence, Target, kind, secret};
use crate::context::{ContextKey, Digest16, label, request_number};
use crate::engine::RequestFacts;
use crate::jev::JevPort;
use crate::trace::carries_credential;
use crate::values::{business_document, media_kind};

pub(crate) const MODEL: &str = "xshield-context-v1";
const CHOICE_PATH: &str = "/orders/applyChoice";
const MAX_BYTES: usize = 64 * 1024;

pub(crate) fn generation(port: &impl JevPort) -> Option<u64> {
    let generation = port.generation();
    if port.model() != MODEL || port.route() != "custom" {
        return None;
    }
    let uri = port.endpoint().parse::<http::Uri>().ok()?;
    (endpoint(&uri) && port.generation() == generation).then_some(generation)
}

pub(crate) fn endpoint(uri: &http::Uri) -> bool {
    uri.scheme_str() == Some("http")
        && uri.host() == Some("127.0.0.1")
        && uri.port_u16().is_some()
        && uri.path() == "/judge"
        && uri.query().is_none()
}

// This frame is outside the ordinary model state and never copied to JevRecord.
// A generation change between extraction, async queuing and sending invalidates it.
#[derive(Clone, PartialEq)]
pub(crate) struct Frame {
    generation: u64,
    // Only a verified, fixed protocol command may replace the generic path
    // template. No part of its spelling comes from a submitted field.
    pub(crate) fixed_path: Option<&'static str>,
    data: Arc<[u8]>,
    values_omitted: bool,
}

impl Frame {
    pub(crate) fn for_analysis(&self) -> Self {
        Self {
            values_omitted: true,
            ..self.clone()
        }
    }

    pub(crate) fn attach(&self, generation: u64, body: &mut Vec<u8>) -> bool {
        if generation != self.generation || body.last() != Some(&b'}') {
            return false;
        }
        let Some(fields) = self.data.strip_prefix(b"{") else {
            return false;
        };
        body.pop();
        body.extend_from_slice(b",\"local_context\":{");
        if self.values_omitted {
            body.extend_from_slice(b"\"values_omitted\":true,");
        }
        body.extend_from_slice(fields);
        body.push(b'}');
        true
    }
}

pub(crate) struct Capture {
    generation: u64,
    inspection: &'static str,
    pub(super) input: Option<Value>,
}

impl Capture {
    pub(crate) fn freeze(self, business: &BusinessInput) -> Option<Frame> {
        let verified = !business.incomplete
            && match self.inspection {
                "order_form" | "named_form" => self.input.is_some() && business.action == "option",
                "login" | "shell" => business.action == "entry" && business.targets.is_empty(),
                "list" => business.action == "list" && business.targets.is_empty(),
                _ => false,
            };
        let value = json!({"version":1, "inspection": if verified {self.inspection} else {"unverified"},
            "input":self.input});
        let bytes = serde_json::to_vec(&value).ok()?;
        (bytes.len() <= MAX_BYTES).then(|| Frame {
            generation: self.generation,
            fixed_path: (verified && self.inspection == "order_form").then_some(CHOICE_PATH),
            data: bytes.into(),
            values_omitted: false,
        })
    }
}

#[derive(Clone)]
pub(super) struct Offer {
    pub description: String,
    pub right: &'static str,
}
#[derive(Clone)]
pub(super) struct Offers(pub Arc<BTreeMap<Digest16, Offer>>);

impl std::fmt::Debug for Offers {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("Offers").field(&self.0.len()).finish()
    }
}

fn tag(key: &ContextKey, value: &str) -> Option<Digest16> {
    let hex = value.strip_prefix("op_")?;
    (hex.len() == 16
        && hex
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()))
    .then(|| key.mac("local.option", value.as_bytes()))
}

fn static_text(text: &str, site: &SiteSpec, credentials: [Option<&str>; 2]) -> bool {
    !text.trim().is_empty()
        && text.chars().count() <= 120
        && text.chars().all(|c| {
            c.is_ascii_alphabetic()
                || ('\u{3400}'..='\u{9fff}').contains(&c)
                || " -_，。、；：！？（）《》·,.:!?();".contains(c)
        })
        && !secret(site, text)
        && !credentials.into_iter().any(|c| carries_credential(text, c))
}

pub(super) fn offers(
    key: &ContextKey,
    site: &SiteSpec,
    row: &Map<String, Value>,
    credentials: [Option<&str>; 2],
) -> Option<Offers> {
    let values = row.get("options")?.as_array()?;
    if values.len() > 8 || secret(site, "options") || secret(site, "description") {
        return None;
    }
    let mut offers = BTreeMap::new();
    for item in values {
        let id = tag(key, item.get("value")?.as_str()?)?;
        let description = item.get("description")?.as_str()?;
        if !static_text(description, site, credentials) || offers.contains_key(&id) {
            return None;
        }
        let right = match item.get("right")?.as_str()? {
            "yes" => "yes",
            "no" => "no",
            "withdrawn" => "withdrawn",
            "unspecified" => "unspecified",
            _ => return None,
        };
        offers.insert(
            id,
            Offer {
                description: description.to_owned(),
                right,
            },
        );
    }
    Some(Offers(Arc::new(offers)))
}

pub(super) struct Display {
    pub page: u128,
    pub source: u128,
    pub seq: u32,
    pub control: Control,
    pub label: String,
    pub panel: String,
    pub hint: String,
}

pub(super) struct Selection {
    pub op: Digest16,
    pub command: String,
    pub at: u64,
    pub display: HashMap<Digest16, Display>,
}
impl std::fmt::Debug for Selection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Selection").finish_non_exhaustive()
    }
}

fn word(text: &str) -> bool {
    text.len() <= 63
        && text.starts_with(|c: char| c.is_ascii_alphabetic())
        && text.bytes().all(|c| c.is_ascii_alphabetic() || c == b'_')
}

// serde_json::Value uses a sorted map. Preserve the actual field sequence
// for the language channel after duplicate keys and types have been checked.
#[derive(serde::Deserialize)]
struct NamedFields {
    #[serde(deserialize_with = "field_sequence")]
    fields: Vec<String>,
}

fn field_sequence<'de, D: serde::Deserializer<'de>>(de: D) -> Result<Vec<String>, D::Error> {
    struct Names;
    impl<'de> serde::de::Visitor<'de> for Names {
        type Value = Vec<String>;
        fn expecting(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            out.write_str("a map of selected fields")
        }
        fn visit_map<A: serde::de::MapAccess<'de>>(
            self,
            mut map: A,
        ) -> Result<Self::Value, A::Error> {
            let mut names = Vec::new();
            while let Some((name, _)) = map.next_entry::<String, bool>()? {
                names.push(name);
            }
            Ok(names)
        }
    }
    de.deserialize_map(Names)
}

struct Form {
    selected: Selection,
    targets: Vec<Target>,
    fields: Vec<String>,
    inspection: &'static str,
}

fn displays(
    key: &ContextKey,
    site: &SiteSpec,
    credential: Option<&str>,
    page: Option<&PageReport>,
    targets: &[Target],
    op: Digest16,
) -> Option<HashMap<Digest16, Display>> {
    let mut display = HashMap::new();
    if let Some(page) = page {
        for item in &page.items {
            let Some(choice) = &item.selection else {
                continue;
            };
            let id = key.mac("value", item.object.as_bytes());
            if item.action != "option"
                || !targets.iter().any(|t| t.id == id)
                || tag(key, &choice.op) != Some(op)
            {
                continue;
            }
            if ![&choice.label, &choice.panel, &choice.hint]
                .iter()
                .all(|s| static_text(s, site, [credential, None]))
                || display.contains_key(&id)
            {
                return None;
            }
            let control = match item.state.as_str() {
                "enabled" => Control::Enabled,
                "disabled" => Control::Disabled,
                "hidden" => Control::Hidden,
                "unknown" => Control::Unknown,
                _ => return None,
            };
            display.insert(
                id,
                Display {
                    page: request_number(&page.page),
                    source: request_number(&item.source),
                    seq: page.seq,
                    control,
                    label: choice.label.clone(),
                    panel: choice.panel.clone(),
                    hint: choice.hint.clone(),
                },
            );
        }
    }
    Some(display)
}

fn selection(
    key: &ContextKey,
    site: &SiteSpec,
    req: &RequestFacts<'_>,
    page: Option<&PageReport>,
) -> Option<Form> {
    if req.content_type.map(media_kind).as_deref() != Some("application/json")
        || req.body.len() > 4096
    {
        return None;
    }
    let doc = business_document(req.body)?;
    let form = doc.as_object()?;
    if secret(site, "option") {
        return None;
    }
    let op = tag(key, form.get("option")?.as_str()?)?;
    let (name, ids): (&str, &[Value]) = match (form.get("orderId"), form.get("orderIds")) {
        (Some(id), None) => ("orderId", std::slice::from_ref(id)),
        (None, Some(ids)) => ("orderIds", ids.as_array()?),
        _ => return None,
    };
    if !(1..=32).contains(&ids.len()) || secret(site, name) {
        return None;
    }
    let (command, fields, inspection) = if req.path == CHOICE_PATH && form.len() == 2 {
        (
            "applyChoice",
            vec![name.to_owned(), "option".to_owned()],
            "order_form",
        )
    } else {
        let cmd = req.path.strip_prefix("/orders/form/")?;
        let data = form.get("fields")?.as_object()?;
        if form.len() != 3
            || !word(cmd)
            || secret(site, cmd)
            || carries_credential(cmd, req.credential)
            || !(1..=8).contains(&data.len())
            || data.iter().any(|(k, v)| {
                !word(k)
                    || secret(site, k)
                    || carries_credential(k, req.credential)
                    || v.as_bool() != Some(true)
            })
        {
            return None;
        }
        (
            cmd,
            serde_json::from_slice::<NamedFields>(req.body).ok()?.fields,
            "named_form",
        )
    };
    let mut targets = Vec::with_capacity(ids.len());
    let order = kind(key, "orders")?;
    for value in ids {
        let number = value.as_u64()?;
        if !(1..=9_007_199_254_740_991).contains(&number) {
            return None;
        }
        let id = key.mac("value", number.to_string().as_bytes());
        let target = Target {
            id,
            kind: Some(order),
        };
        if targets.contains(&target) {
            return None;
        }
        targets.push(target);
    }
    let display = displays(key, site, req.credential, page, &targets, op)?;
    Some(Form {
        selected: Selection {
            op,
            display,
            command: command.to_owned(),
            at: req.now_ms,
        },
        targets,
        fields,
        inspection,
    })
}

impl RequestEvidence<'_> {
    /// Validate the whole lab protocol independently of model answers. Other
    /// payloads have no content-safety determination from this adapter.
    pub(super) fn capture(
        &mut self,
        generation: u64,
        site: &SiteSpec,
        req: &RequestFacts<'_>,
        page: Option<&PageReport>,
    ) -> Capture {
        let mut out = Capture {
            generation,
            inspection: "unverified",
            input: None,
        };
        if req.query.is_some()
            || !req.method_overrides.is_empty()
            || req.body_over_limit
            || req.route.is_some_and(|r| r.logical_path() != req.path)
            || self.input.incomplete
        {
            return out;
        }
        let entry = site.matching_method_entry(req.method, req.path).is_some();
        out.inspection = match (req.method, req.path) {
            ("POST", "/login") if req.body.is_empty() && entry => "login",
            ("GET", "/") if req.body.is_empty() && entry => "shell",
            ("GET", "/orders") if req.body.is_empty() => "list",
            ("POST", path) if !entry && path.starts_with("/orders/") => {
                let Some(Form {
                    selected,
                    targets,
                    fields,
                    inspection,
                }) = selection(self.key, site, req, page)
                else {
                    return out;
                };
                self.input.action = "option".into();
                self.targets = targets;
                for field in fields {
                    self.add_field(&field, None);
                }
                self.fields.selection = Some(Box::new(selected));
                self.sent.extend(self.targets.iter().map(|t| t.id));
                inspection
            }
            _ => "unverified",
        };
        out
    }
}

pub(super) fn alias(key: &ContextKey, domain: &str, generation: u128, value: Digest16) -> String {
    let mut message = [0; 32];
    message[..16].copy_from_slice(&generation.to_be_bytes());
    message[16..].copy_from_slice(&value);
    label(&key.mac(domain, &message))
}
