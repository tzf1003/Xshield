//! Versioned visitor actions. A rule describes one fixed request and the
//! complete page release that offers it (visitor-function-evidence §4.2).

use serde::{Deserialize, Deserializer, Serialize, de};
use serde_json::value::RawValue;

use super::config::{ConfigError, SessionCredential, SiteSpec, is_plain_path};
use super::objects::Tier;
use super::route::{Body, RequestView, Route, Source};
use crate::kind::same_field;
use crate::path_template::MAX_PATH_BYTES;

const LEGACY_CHAT: &str = "POST /rest/chat";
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
    /// Ordered operations, numbered from one for browser diagnostics.
    #[serde(deserialize_with = "objects")]
    pub rules: Vec<ActionRule>,
}

/// A fixed operation, its release and its accepted request shape.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionRule {
    /// HTTP method and exact target path.
    pub key: String,
    /// Optional client route for correlation only.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub route: String,
    /// Required origin responses.
    #[serde(deserialize_with = "object")]
    pub from: ActionFrom,
    /// Closed JSON body schema.
    #[serde(deserialize_with = "object")]
    pub json: ActionJson,
    /// Optional, independently previewable second operation.
    #[serde(
        default,
        deserialize_with = "optional_object",
        skip_serializing_if = "Option::is_none"
    )]
    pub continuation: Option<Continuation>,
}

fn optional_object<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> Result<Option<T>, D::Error> {
    object(d).map(Some)
}

/// An anonymous POST bound to the result of a successful creation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Continuation {
    /// Whether to require this evidence before judging.
    pub mode: ActionMode,
    /// Exact POST and path, even when covered by a broader entry.
    pub key: String,
    /// Closed scalar request shape.
    #[serde(deserialize_with = "nonempty_objects")]
    pub fields: Vec<ActionField>,
    /// Positive integer field in the 201 response.
    pub created: String,
    /// Destination of the new identifier.
    pub into: String,
    /// Optional public selection constrained by the creation request.
    #[serde(
        default,
        deserialize_with = "optional_object",
        skip_serializing_if = "Option::is_none"
    )]
    pub selection: Option<Selection>,
}

/// A public collection and the choice carried into a second request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Selection {
    /// Exact GET path.
    pub list: String,
    /// Response array and integer field, for example data[].id.
    pub items: String,
    /// Field on the root POST.
    pub chosen: String,
    /// Field on the following POST.
    pub into: String,
}

impl Continuation {
    /// Exact path of the follow-up operation.
    #[must_use]
    pub fn target(&self) -> &str {
        self.key.strip_prefix("POST ").unwrap_or_default()
    }
}

impl VisitorActions {
    /// A single root owns each continuation.
    #[must_use]
    pub fn successor(&self, method: &str, path: &str) -> Option<(&ActionRule, &Continuation)> {
        self.rules.iter().find_map(|rule| {
            let next = rule.continuation.as_ref()?;
            (next.key.split_once(' ') == Some((method, path))).then_some((rule, next))
        })
    }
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

/// A closed request shape, with compatibility for the original message schema.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionJson {
    /// One descriptor applied to every element of the nonempty messages array.
    #[serde(
        default,
        deserialize_with = "nonempty_objects",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub messages: Vec<ActionMessage>,
    /// Required leaf fields for a fixed JSON object.
    #[serde(
        default,
        deserialize_with = "nonempty_objects",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub fields: Vec<ActionField>,
}

/// A required scalar in a closed JSON object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionField {
    /// Dot-separated property path.
    pub path: String,
    /// JSON scalar type.
    pub kind: String,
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

fn nonempty_objects<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> Result<Vec<T>, D::Error> {
    let items = objects(d)?;
    if items.is_empty() {
        return Err(de::Error::custom("empty action descriptor"));
    }
    Ok(items)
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
    /// Exact target path for this POST.
    #[must_use]
    pub fn target(&self) -> &str {
        self.key.strip_prefix("POST ").unwrap_or_default()
    }

    fn validate(&self) -> Result<(), ConfigError> {
        if !local_path(self.target())
            || !local_path(&self.from.entry)
            || (!self.route.is_empty()
                && !local_path(self.route.strip_prefix('#').unwrap_or(&self.route)))
        {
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
        if self.key != LEGACY_CHAT {
            let fields = &self.json.fields;
            if !self.json.messages.is_empty()
                || !(1..=32).contains(&fields.len())
                || fields.iter().enumerate().any(|(index, field)| {
                    field.path.len() > 128
                        || field.path.split('.').count() > 5
                        || field.path.split('.').any(|part| {
                            part.is_empty()
                                || !part.bytes().all(|byte| {
                                    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-')
                                })
                                || matches!(part, "__proto__" | "constructor" | "prototype")
                        })
                        || !matches!(field.kind.as_str(), "string" | "number" | "boolean")
                        || fields[..index].iter().any(|other| {
                            other.path == field.path
                                || other.path.starts_with(&format!("{}.", field.path))
                                || field.path.starts_with(&format!("{}.", other.path))
                        })
                })
            {
                return Err(ConfigError::VisitorActions("invalid_fields"));
            }
            return Ok(());
        }
        if !self.json.fields.is_empty() {
            return Err(ConfigError::VisitorActions("invalid_fields"));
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
        if !(1..=32).contains(&actions.rules.len()) {
            return Err(ConfigError::VisitorActions("invalid_rules"));
        }
        let mut entries = std::collections::BTreeSet::new();
        for (index, rule) in actions.rules.iter().enumerate() {
            rule.validate()?;
            entries.insert(&rule.from.entry);
            if entries.len() > 4
                || actions.rules[..index].iter().any(|other| {
                    other.key == rule.key
                        || (other.from.entry == rule.from.entry && other.from != rule.from)
                        || other.from.scripts.iter().any(|script| {
                            rule.from.scripts.iter().any(|next| {
                                script.path == next.path && script.sha256 != next.sha256
                            })
                        })
                })
            {
                return Err(ConfigError::VisitorActions("invalid_rules"));
            }
            self.check_action_policy(rule)?;
            if let Some(next) = &rule.continuation {
                self.check_continuation(actions, rule, next)?;
            }
        }
        Ok(())
    }

    fn check_continuation(
        &self,
        actions: &VisitorActions,
        rule: &ActionRule,
        next: &Continuation,
    ) -> Result<(), ConfigError> {
        let numeric = |fields: &[ActionField], path: &str| {
            fields
                .iter()
                .any(|item| item.path == path && item.kind == "number")
        };
        let valid = |path: &str| {
            path.len() <= 128
                && path.split('.').count() <= 5
                && path.split('.').all(|part| {
                    !part.is_empty()
                        && part
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
                })
        };
        if rule.json.fields.is_empty()
            || next.key == LEGACY_CHAT
            || !valid(&next.created)
            || next.fields.iter().any(|field| {
                field
                    .path
                    .split('.')
                    .any(|part| part.eq_ignore_ascii_case("answer"))
            }) && !self
                .advanced()
                .secret_fields()
                .iter()
                .any(|word| "answer".contains(word))
            || !numeric(&next.fields, &next.into)
            || rule.json.fields.iter().any(|f| {
                f.path.eq_ignore_ascii_case(&next.created)
                    || same_field(&f.path, next.created.rsplit('.').next().unwrap_or_default())
                    || same_field(&f.path, &next.into)
            })
            || actions.rules.iter().any(|r| r.key == next.key)
            || actions
                .rules
                .iter()
                .filter_map(|r| r.continuation.as_ref())
                .filter(|c| c.key == next.key)
                .count()
                != 1
            || next.selection.as_ref().is_some_and(|s| {
                !local_path(&s.list)
                    || self.matching_method_entry("GET", &s.list).is_none()
                    || self.matching_method_bypass("GET", &s.list).is_some()
                    || self.names_interface(&s.list)
                    || self
                        .objects()
                        .function_of("GET", &s.list)
                        .is_some_and(|f| f.tier == Some(Tier::Admin))
                    || !s
                        .items
                        .split_once("[].")
                        .is_some_and(|(array, leaf)| valid(array) && valid(leaf))
                    || !numeric(&rule.json.fields, &s.chosen)
                    || !numeric(&next.fields, &s.into)
                    || s.into == next.into
            })
        {
            return Err(ConfigError::VisitorActions("invalid_continuation"));
        }
        let child = ActionRule {
            key: next.key.clone(),
            json: ActionJson {
                fields: next.fields.clone(),
                messages: vec![],
            },
            continuation: None,
            ..rule.clone()
        };
        child.validate()?;
        self.check_target(&child, true)
    }

    fn reserved_action_transport(&self) -> bool {
        let credential_clash = match self.session() {
            SessionCredential::Header(name) => name.eq_ignore_ascii_case(REPORT_HEADER),
            SessionCredential::Cookie(name) => {
                matches!(name.as_str(), "xshield-visitor" | "__Host-xshield-visitor")
            }
        };
        credential_clash
            || self.matching_method_entry("GET", REPORT_PATH).is_some()
            || self.matching_method_bypass("GET", REPORT_PATH).is_some()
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
            || rule.continuation.as_ref().is_some_and(|next| {
                self.visitor_actions()
                    .is_none_or(|actions| self.check_continuation(actions, rule, next).is_err())
            })
    }

    fn check_action_policy(&self, rule: &ActionRule) -> Result<(), ConfigError> {
        self.check_target(rule, false)
    }

    fn check_target(&self, rule: &ActionRule, child: bool) -> Result<(), ConfigError> {
        if self.reserved_action_transport() {
            return Err(ConfigError::VisitorActions("reserved_transport"));
        }
        let entry = rule.from.entry.as_str();
        let target = rule.target();
        if !local_path(target)
            || !self.is_exact_entry(entry)
            || self.matching_method_bypass("GET", entry).is_some()
            || self.names_interface(entry)
            || (!child && self.matching_method_entry("POST", target).is_some())
            || self.matching_method_bypass("POST", target).is_some()
            || self.names_interface(target)
            || rule
                .from
                .scripts
                .iter()
                .any(|s| self.names_interface(&s.path))
            || self
                .objects()
                .function_of("POST", target)
                .is_some_and(|f| f.tier == Some(Tier::Admin))
            || self
                .objects()
                .slots()
                .iter()
                .any(|slot| !slot.paused && action_slot(&slot.key, target))
            || self.advanced().field_kinds().iter().any(|field| {
                ["role", "content"]
                    .into_iter()
                    .filter(|_| !rule.json.messages.is_empty())
                    .chain(
                        rule.json
                            .fields
                            .iter()
                            .flat_map(|item| item.path.split('.')),
                    )
                    .any(|name| same_field(field.field(), name))
                    && (field.scope().is_empty() || field.scope().iter().any(|p| p.matches(target)))
            })
        {
            return Err(ConfigError::VisitorActions("policy_conflict"));
        }
        Ok(())
    }
}

// Exclude the entire endpoint, even if the object is outside today's message
// shape. A template position can cover a literal segment of the action path.
fn action_slot(key: &str, target: &str) -> bool {
    let Some((template, _)) = key.strip_prefix("POST ").and_then(|s| s.split_once(' ')) else {
        return false;
    };
    let mut segments = template.split('/');
    target.split('/').all(|part| {
        segments
            .next()
            .is_some_and(|s| s.eq_ignore_ascii_case(part) || matches!(s, "{id}" | "{name}"))
    }) && segments.next().is_none()
}
