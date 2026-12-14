//! Versioned visitor actions. A rule describes one fixed request and the
//! complete page release that offers it (visitor-function-evidence §4.2).

use serde::{Deserialize, Deserializer, Serialize, de};
use serde_json::value::RawValue;

use super::config::{ConfigError, SessionCredential, SiteSpec, is_plain_path};
use super::objects::Tier;
use super::route::{Body, RequestView, Route, Source};
use crate::kind::same_field;
use crate::path_template::MAX_PATH_BYTES;

const ACTION_KEY: &str = "POST /rest/chat";
const ACTION_PATH: &str = "/rest/chat";
const REPORT_PATH: &str = "/_xshield/visitor-v1.js";
const REPORT_HEADER: &str = "X-Xshield-Action";
const SCRIPTS_MAX: usize = 8;

/// Whether the gateway only records eligibility or applies the rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", try_from = "String")]
pub enum ActionMode {
    /// Evaluate the evidence while preserving the site's original decision.
    Preview,
    /// Submit eligible requests for judgement.
    Active,
}

impl TryFrom<String> for ActionMode {
    type Error = ConfigError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        match value.as_str() {
            "preview" => Ok(Self::Preview),
            "active" => Ok(Self::Active),
            _ => Err(ConfigError::VisitorActions("invalid_mode")),
        }
    }
}

/// Anonymous operations confirmed for one site version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VisitorActions {
    /// Evaluation mode, independent of site enforcement.
    pub mode: ActionMode,
    /// Collect optional browser diagnostics.
    #[serde(default)]
    pub diagnostics: bool,
    /// The pilot accepts exactly one rule.
    #[serde(deserialize_with = "objects")]
    pub rules: Vec<ActionRule>,
}

/// A fixed operation, its release and its accepted request shape.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionRule {
    /// HTTP method and exact target path.
    pub key: String,
    /// Required origin responses.
    #[serde(deserialize_with = "object")]
    pub from: ActionFrom,
    /// Closed JSON body schema.
    #[serde(deserialize_with = "object")]
    pub json: ActionJson,
}

/// A public entry page and its required scripts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionFrom {
    /// Exact GET entry path.
    pub entry: String,
    /// Lowercase SHA-256 of the original HTML bytes.
    pub html_sha256: String,
    /// All scripts that must match this page release.
    #[serde(deserialize_with = "objects")]
    pub scripts: Vec<ActionScript>,
}

/// One script in the release.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionScript {
    /// Exact same-origin path.
    pub path: String,
    /// Lowercase SHA-256 of the uncompressed script.
    pub sha256: String,
}

/// Request body shape for the chat operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionJson {
    /// One descriptor applied to every element of the nonempty messages array.
    #[serde(deserialize_with = "objects")]
    pub messages: Vec<ActionMessage>,
}

/// The two fields required on each message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionMessage {
    /// Allowed role names.
    pub role: Vec<String>,
    /// The literal type name `string`.
    pub content: String,
}

// Keep duplicate keys visible to the derived struct readers. A struct would
// also accept an array of positional fields, so require a JSON object first.
fn object<'de, D: Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<T, D::Error> {
    struct Object<T>(std::marker::PhantomData<T>);

    impl<'de, T: Deserialize<'de>> de::Visitor<'de> for Object<T> {
        type Value = T;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a visitor action object")
        }

        fn visit_map<M: de::MapAccess<'de>>(self, map: M) -> Result<T, M::Error> {
            T::deserialize(de::value::MapAccessDeserializer::new(map))
        }
    }

    d.deserialize_map(Object(std::marker::PhantomData))
}

fn objects<'de, D: Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<Vec<T>, D::Error> {
    #[derive(Deserialize)]
    #[serde(bound(deserialize = "T: Deserialize<'de>"))]
    struct Item<T>(#[serde(deserialize_with = "object")] T);

    Ok(Vec::<Item<T>>::deserialize(d)?
        .into_iter()
        .map(|item| item.0)
        .collect())
}

pub(super) fn read_section<'de, D: Deserializer<'de>>(
    d: D,
) -> Result<Option<Result<VisitorActions, ConfigError>>, D::Error> {
    let raw = Box::<RawValue>::deserialize(d)?;
    let section = object(&mut serde_json::Deserializer::from_str(raw.get()))
        .map_err(|_| ConfigError::VisitorActions("invalid_shape"));
    Ok(Some(section))
}

fn digest(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn local_path(path: &str) -> bool {
    path.len() <= MAX_PATH_BYTES
        && path != REPORT_PATH
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/_-.".contains(&b))
        && is_plain_path(path)
}

impl ActionRule {
    fn validate(&self) -> Result<(), ConfigError> {
        if self.key != ACTION_KEY || !local_path(&self.from.entry) {
            return Err(ConfigError::VisitorActions("invalid_path"));
        }
        let scripts = &self.from.scripts;
        if !digest(&self.from.html_sha256) || !(1..=SCRIPTS_MAX).contains(&scripts.len()) {
            return Err(ConfigError::VisitorActions("invalid_release"));
        }
        for (index, script) in scripts.iter().enumerate() {
            if !local_path(&script.path)
                || !matches!(script.path.rsplit_once('.'), Some((_, "js" | "mjs")))
                || script.path == self.from.entry
                || scripts[..index].iter().any(|s| s.path == script.path)
                || !digest(&script.sha256)
            {
                return Err(ConfigError::VisitorActions("invalid_script"));
            }
        }
        let [message] = self.json.messages.as_slice() else {
            return Err(ConfigError::VisitorActions("invalid_messages"));
        };
        if message.content != "string"
            || !(1..=2).contains(&message.role.len())
            || message.role.windows(2).any(|pair| pair[0] == pair[1])
            || !message
                .role
                .iter()
                .all(|r| matches!(r.as_str(), "user" | "assistant"))
        {
            return Err(ConfigError::VisitorActions("invalid_messages"));
        }
        Ok(())
    }
}

impl SiteSpec {
    /// Validate both full site writes and independent object/function table edits.
    ///
    /// # Errors
    /// Returns the visitor configuration issue that prevents publication.
    pub fn validate_visitor_actions(&self) -> Result<(), ConfigError> {
        let Some(actions) = self.visitor_actions() else {
            return Ok(());
        };
        let [rule] = actions.rules.as_slice() else {
            return Err(ConfigError::VisitorActions("invalid_rules"));
        };
        rule.validate()?;
        self.check_action_policy(rule)
    }

    fn reserved_action_transport(&self) -> bool {
        let credential_clash = match self.session() {
            SessionCredential::Header(name) => name.eq_ignore_ascii_case(REPORT_HEADER),
            SessionCredential::Cookie(name) => {
                matches!(name.as_str(), "xshield-visitor" | "__Host-xshield-visitor")
            }
        };
        credential_clash
            || self.is_entry(REPORT_PATH)
            || self.is_bypass(REPORT_PATH)
            || self.names_interface(REPORT_PATH)
            || self.objects().knows_function("OPTIONS", REPORT_PATH)
            || self.routes().iter().flat_map(Route::name_from).flatten().any(|source| {
                matches!(source, Source::Header(name) if name.eq_ignore_ascii_case(REPORT_HEADER))
            })
    }

    // Resolving also accounts for an exact route whose subpaths are unknown.
    fn names_interface(&self, path: &str) -> bool {
        if self.routes().is_empty() {
            return false;
        }
        self.resolve(&RequestView {
            path,
            query: None,
            headers: &[],
            body: Body::Unread,
        })
        .api()
        .is_some()
    }

    /// Recheck the effective policy after a change to the site's object map.
    /// Required scripts may be bypassed, but the page must pass an exact entry.
    #[must_use]
    pub fn action_conflict(&self, rule: &ActionRule) -> bool {
        self.check_action_policy(rule).is_err()
    }

    fn check_action_policy(&self, rule: &ActionRule) -> Result<(), ConfigError> {
        if self.reserved_action_transport() {
            return Err(ConfigError::VisitorActions("reserved_transport"));
        }
        let entry = rule.from.entry.as_str();
        if rule.key != ACTION_KEY
            || self.matching_entry(entry) != Some(entry)
            || self.is_bypass(entry)
            || self.names_interface(entry)
            || self.is_entry(ACTION_PATH)
            || self.is_bypass(ACTION_PATH)
            || self.names_interface(ACTION_PATH)
            || rule
                .from
                .scripts
                .iter()
                .any(|s| self.names_interface(&s.path))
            || self
                .objects()
                .function_of("POST", ACTION_PATH)
                .is_some_and(|f| f.tier == Some(Tier::Admin))
            || self
                .objects()
                .slots()
                .iter()
                .any(|slot| !slot.paused && action_slot(&slot.key))
            || self.advanced().field_kinds().iter().any(|field| {
                ["role", "content"]
                    .iter()
                    .any(|name| same_field(field.field(), name))
                    && (field.scope().is_empty()
                        || field.scope().iter().any(|p| p.matches(ACTION_PATH)))
            })
        {
            return Err(ConfigError::VisitorActions("policy_conflict"));
        }
        Ok(())
    }
}

// Exclude the entire endpoint, even if the object is outside today's message
// shape. A template position can cover a literal segment of the action path.
fn action_slot(key: &str) -> bool {
    let Some((template, _)) = key.strip_prefix("POST ").and_then(|s| s.split_once(' ')) else {
        return false;
    };
    let mut segments = template.split('/');
    ACTION_PATH.split('/').all(|part| {
        segments
            .next()
            .is_some_and(|s| s.eq_ignore_ascii_case(part) || matches!(s, "{id}" | "{name}"))
    }) && segments.next().is_none()
}
