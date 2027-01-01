//! Minimal v4 site configuration (docs/03 section 3.2).
//!
//! Context capacity and the other limits that shape gateway memory or the Jev
//! input contract are code defaults, not site options. The judging parameters a
//! site may override (Jev timeout, call limits, allow cache time, extra
//! redaction words, synonyms) live in the optional `advanced` section
//! (docs/07 section 7.6).

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::value::RawValue;
use sha2::{Digest, Sha256};

use super::actions::{self, VisitorActions};
use super::advanced::{Advanced, AdvancedDto};
use super::authorization::{Authorization, literal_path, parse_key, paths_overlap};
use super::objects::{IdentityRole, ObjectMap, ObjectMapDto, ObjectsIssue, ObjectsPlace};
use super::route::{self, Body, ROUTES_MAX, RequestView, Resolved, Route, Source, overlaps};
use super::takeover::{SiteTakeover, TakeoverError, TakeoverReason};

const NAME_MAX: usize = 64;
const HOSTS_MAX: usize = 16;
const HOST_MAX: usize = 253;
const PATTERNS_MAX: usize = 64;
const PATTERN_MAX: usize = 256;
const CREDENTIAL_NAME_MAX: usize = 64;

/// Why a site configuration was rejected. Messages never echo configured values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigError {
    /// The document is not valid JSON for the site schema (unknown field, wrong type).
    Malformed,
    /// `name` is empty, too long or contains characters outside `[a-z0-9_-]`.
    Name,
    /// `hosts` is empty, too long, or holds an invalid host name.
    Hosts,
    /// `origin` is not a plain `http(s)://host[:port]` URL.
    Origin,
    /// `session` names no credential or an invalid cookie/header name.
    Session,
    /// `entries` is empty or holds an invalid pattern.
    Entries,
    /// `bypass` holds an invalid pattern.
    Bypass,
    /// Invalid authorization rules, or a protected route is also public.
    Authorization,
    /// `routes` holds an invalid route, too many routes, or two routes that overlap.
    Routes,
    /// Invalid visitor action shape, or a conflict with the site's access policy.
    VisitorActions(&'static str),
    /// `advanced` holds an out of range number, an invalid or too short word, a
    /// synonym group that is not two different words, or too many entries.
    Advanced,
    /// `objects` names an undeclared or malformed kind, repeats a position, or
    /// holds more entries than the object map allows. The issue says which part.
    Objects(ObjectsIssue),
    /// `takeover` holds a recipe that cannot be read or a secret entry that is not valid.
    /// The error names the item.
    Takeover(TakeoverError),
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Malformed => "SITE_CONFIG_MALFORMED",
            Self::Name => "SITE_CONFIG_NAME_INVALID",
            Self::Hosts => "SITE_CONFIG_HOSTS_INVALID",
            Self::Origin => "SITE_CONFIG_ORIGIN_INVALID",
            Self::Session => "SITE_CONFIG_SESSION_INVALID",
            Self::Entries => "SITE_CONFIG_ENTRIES_INVALID",
            Self::Bypass => "SITE_CONFIG_BYPASS_INVALID",
            Self::Authorization => "SITE_CONFIG_AUTHORIZATION_INVALID",
            Self::Routes => "SITE_CONFIG_ROUTES_INVALID",
            Self::VisitorActions(_) => "SITE_CONFIG_VISITOR_ACTIONS_INVALID",
            Self::Advanced => "SITE_CONFIG_ADVANCED_INVALID",
            Self::Objects(_) => "SITE_CONFIG_OBJECTS_INVALID",
            Self::Takeover(_) => "SITE_CONFIG_TAKEOVER_INVALID",
        })
    }
}

impl std::error::Error for ConfigError {}

/// Whether blocked requests are enforced or only recorded (docs/00 section 0.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    /// Judge and record; always forward. The default for a new site.
    #[default]
    Observe,
    /// Return 403 for requests judged unsafe.
    Enforce,
}

/// Site policies for service failures and inconclusive model answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OnJevUnavailable {
    /// Refuse the request. The default.
    #[default]
    Deny,
    /// Forward the request and mark it as not judged in the decision log.
    Allow,
}

/// Opt in to a fresh Jev decision for each business request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BusinessAi {
    /// Lifetime of evidence for one object and action, in minutes.
    pub evidence_ttl_minutes: u32,
    /// Policy for an explicit UNKNOWN answer. Service faults use the site policy.
    pub on_unknown: OnJevUnavailable,
}

impl Default for BusinessAi {
    fn default() -> Self {
        Self {
            evidence_ttl_minutes: 8 * 60,
            on_unknown: OnJevUnavailable::Deny,
        }
    }
}

// Only absence selects legacy behaviour. Keep duplicate fields visible to serde
// and reject null and positional arrays, including the empty array.
fn read_business_ai<'de, D: Deserializer<'de>>(d: D) -> Result<Option<BusinessAi>, D::Error> {
    let raw = Box::<RawValue>::deserialize(d)?;
    if !raw.get().starts_with('{') {
        return Err(serde::de::Error::custom("expected business_ai object"));
    }
    let policy: BusinessAi = serde_json::from_str(raw.get()).map_err(serde::de::Error::custom)?;
    if !(1..=24 * 60).contains(&policy.evidence_ttl_minutes) {
        return Err(serde::de::Error::custom("invalid evidence lifetime"));
    }
    Ok(Some(policy))
}

/// What to do with a request whose body is longer than the gateway reads
/// (`REQUEST_BODY_MAX`, docs/01 section 1.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OnBodyOverLimit {
    /// Judge the first `REQUEST_BODY_MAX` bytes and forward the rest unjudged,
    /// marked `body_over_limit` in the decision log. The default.
    #[default]
    Allow,
    /// Refuse the request with 413, whatever the site's mode.
    Reject,
}

impl OnBodyOverLimit {
    /// Whether this is the default, which the stored form leaves out.
    #[must_use]
    pub fn is_default(&self) -> bool {
        *self == Self::Allow
    }
}

/// Where the origin's session credential travels.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionCredential {
    /// A cookie name, for example `SESSIONID`.
    Cookie(String),
    /// A request header name, for example `Authorization`.
    Header(String),
}

/// An exact path, or a prefix when it ends in `*`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PathPattern(String);

impl PathPattern {
    /// Parses a pattern: absolute path, no query, `*` only as the last byte.
    ///
    /// # Errors
    /// Returns `None` for empty, relative, oversized, control-byte, query,
    /// dot-segment or interior-wildcard patterns.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        let literal = raw.strip_suffix('*').unwrap_or(raw);
        let valid = !raw.is_empty()
            && raw.len() <= PATTERN_MAX
            && raw.starts_with('/')
            && !literal.contains(['*', '?', '#', '\\'])
            && !literal
                .bytes()
                .any(|byte| byte.is_ascii_control() || byte == b' ')
            && !has_dot_segment(literal);
        valid.then(|| Self(raw.to_owned()))
    }

    /// The pattern as configured.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Whether the pattern is a prefix (ends in `*`).
    #[must_use]
    pub fn is_prefix(&self) -> bool {
        self.0.ends_with('*')
    }

    /// The pattern without its trailing `*`: the whole path of an exact pattern.
    #[must_use]
    pub fn stem(&self) -> &str {
        self.0.strip_suffix('*').unwrap_or(&self.0)
    }

    /// Whether `path` (without query) is covered by this pattern.
    ///
    /// A path with dot segments, doubled slashes, a backslash, a path parameter
    /// (`;`), a control byte or an encoded slash/dot/backslash never matches: a bypass or entry must not
    /// be reachable through a spelling the origin may resolve differently.
    #[must_use]
    pub fn matches(&self, path: &str) -> bool {
        if !is_plain_path(path) {
            return false;
        }
        match self.0.strip_suffix('*') {
            Some(prefix) => path.starts_with(prefix),
            None => path == self.0,
        }
    }
}

fn has_dot_segment(path: &str) -> bool {
    path.split('/')
        .any(|segment| segment == "." || segment == "..")
}

/// True when `path` has one unambiguous spelling.
#[must_use]
pub fn is_plain_path(path: &str) -> bool {
    if !path.starts_with('/')
        || path.contains("//")
        || path.contains(['\\', '?', '#', ';'])
        || path.bytes().any(|byte| byte.is_ascii_control())
        || has_dot_segment(path)
    {
        return false;
    }
    if !path.contains('%') {
        return true;
    }
    let lower = path.to_ascii_lowercase();
    !["%2e", "%2f", "%5c", "%00"]
        .iter()
        .any(|bad| lower.contains(bad))
}

/// Keep the two entry grammars separate. Routes, field scopes and legacy
/// sites all share `PathPattern` and retain its exact and prefix semantics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
enum Entries {
    Paths(Vec<PathPattern>),
    Methods(Vec<String>),
}

impl Entries {
    fn parse(raw: Vec<String>) -> Option<Self> {
        if raw.len() > PATTERNS_MAX {
            return None;
        }
        if raw.first()?.starts_with('/') {
            return parse_patterns(&raw).map(Self::Paths);
        }
        for (index, key) in raw.iter().enumerate() {
            parse_key(key)?;
            if raw[..index].contains(key) {
                return None;
            }
        }
        Some(Self::Methods(raw))
    }

    // Policy conflicts can involve templates on both sides. Request paths are
    // checked as literals before using this same segment comparison.
    fn overlapping(&self, method: &str, path: &str) -> Option<&str> {
        let Self::Methods(keys) = self else {
            return None;
        };
        keys.iter().find_map(|key| {
            let (verb, template) = key.split_once(' ')?;
            (verb == method && paths_overlap(template, path)).then_some(key.as_str())
        })
    }
}

fn static_file(pattern: &PathPattern) -> bool {
    let path = pattern.as_str();
    let Some((_, extension)) = path.rsplit_once('.') else {
        return false;
    };
    literal_path(path)
        && matches!(
            extension,
            "js" | "mjs"
                | "css"
                | "woff"
                | "woff2"
                | "ttf"
                | "ico"
                | "png"
                | "jpg"
                | "jpeg"
                | "webp"
                | "svg"
                | "gif"
        )
}

// Refer to the first declaration of a source by rule and position. The
// validated table owns the strings, including the response field paths.
type SourcePosition = (usize, usize);

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct MethodSources {
    exact: BTreeMap<String, Vec<SourcePosition>>,
    templates: BTreeMap<String, Vec<SourcePosition>>,
}

impl MethodSources {
    // Each route's positions are already in declaration order. Only merge
    // and sort when more than one route describes this response.
    fn matching(&self, path: &str) -> Cow<'_, [SourcePosition]> {
        let mut positions = Cow::Borrowed(self.exact.get(path).map_or(&[][..], Vec::as_slice));
        for (template, slots) in &self.templates {
            if paths_overlap(template, path) {
                if positions.is_empty() {
                    positions = Cow::Borrowed(slots);
                } else {
                    positions.to_mut().extend_from_slice(slots);
                }
            }
        }
        if let Cow::Owned(merged) = &mut positions {
            merged.sort_unstable();
        }
        positions
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct CompiledPolicy {
    site_digest: [u8; 32],
    version: Option<i64>,
    digest: [u8; 32],
    scope: String,
    sources: BTreeMap<String, MethodSources>,
    identities: BTreeMap<String, Vec<IdentityRole>>,
}

impl CompiledPolicy {
    // Always start from the normalized site, even when rebinding a loaded spec.
    fn bind_version(&mut self, name: &str, version: Option<i64>, strict: bool) {
        self.version = version;
        let digest = match version {
            Some(version) => Sha256::new()
                .chain_update(self.site_digest)
                .chain_update(version.to_be_bytes())
                .finalize(),
            None => self.site_digest.into(),
        };
        // The cache digest follows the full configuration. A path-only
        // session can span several such revisions within one generation.
        self.scope = if strict {
            format!("{name}:{digest:x}")
        } else {
            version.map_or_else(String::new, |v| format!("{name}:legacy:{v}"))
        };
        self.digest = digest.into();
    }

    fn index_identities(&mut self, objects: &ObjectMap) {
        for slot in objects.slots() {
            if !slot.paused
                && let Some(role) = slot.identity
                && let Some((route, _)) = slot.key.rsplit_once(' ')
            {
                self.identities
                    .entry(route.to_owned())
                    .or_default()
                    .push(role);
            }
        }
    }

    fn index_sources(&mut self, policy: &Authorization) {
        let mut seen = BTreeSet::new();
        for (rule, operation) in policy.rules.iter().enumerate() {
            for (position, slot) in operation.sources.iter().enumerate() {
                if !seen.insert(slot) {
                    continue;
                }
                let mut parts = slot.split(' ');
                let (Some(method), Some(path)) = (parts.next(), parts.next()) else {
                    continue;
                };
                let routes = self.sources.entry(method.to_owned()).or_default();
                let index = if path.contains('{') {
                    &mut routes.templates
                } else {
                    &mut routes.exact
                };
                index
                    .entry(path.to_owned())
                    .or_default()
                    .push((rule, position));
            }
        }
    }
}

/// A validated site (docs/03 section 3.2). Deserializing re-validates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "SiteSpecDto")]
pub struct SiteSpec {
    name: String,
    hosts: Vec<String>,
    origin: String,
    session: SessionCredential,
    entries: Entries,
    bypass: Vec<PathPattern>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    routes: Vec<Route>,
    #[serde(skip_serializing_if = "Option::is_none")]
    visitor_actions: Option<VisitorActions>,
    #[serde(skip_serializing_if = "Option::is_none")]
    business_ai: Option<BusinessAi>,
    #[serde(skip_serializing_if = "Option::is_none")]
    authorization: Option<Authorization>,
    mode: Mode,
    on_jev_unavailable: OnJevUnavailable,
    #[serde(skip_serializing_if = "OnBodyOverLimit::is_default")]
    on_body_over_limit: OnBodyOverLimit,
    #[serde(skip_serializing_if = "Advanced::is_empty")]
    advanced: Advanced,
    #[serde(skip_serializing_if = "ObjectMap::is_empty")]
    objects: ObjectMap,
    #[serde(skip_serializing_if = "Option::is_none")]
    takeover: Option<SiteTakeover>,
    #[serde(skip)]
    compiled: CompiledPolicy,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RouteDto {
    path: String,
    name_from: Vec<Vec<String>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SiteSpecDto {
    name: String,
    hosts: Vec<String>,
    origin: String,
    session: SessionCredential,
    entries: Vec<String>,
    #[serde(default)]
    bypass: Vec<String>,
    #[serde(default)]
    routes: Vec<RouteDto>,
    #[serde(default, deserialize_with = "actions::read_section")]
    visitor_actions: Option<Result<VisitorActions, ConfigError>>,
    #[serde(default, deserialize_with = "read_business_ai")]
    business_ai: Option<BusinessAi>,
    #[serde(default, deserialize_with = "read_authorization")]
    authorization: Option<Result<Authorization, ConfigError>>,
    #[serde(default)]
    mode: Mode,
    #[serde(default)]
    on_jev_unavailable: OnJevUnavailable,
    #[serde(default)]
    on_body_over_limit: OnBodyOverLimit,
    // Read as a raw value: serde would otherwise take a JSON array as the
    // positional form of a struct, and reject `null` outright.
    #[serde(default)]
    advanced: Option<serde_json::Value>,
    // The object map is read as a raw value too, so that its own errors are
    // reported as `SITE_CONFIG_OBJECTS_INVALID` and not as a malformed site.
    #[serde(default)]
    objects: Option<serde_json::Value>,
    #[serde(default, deserialize_with = "read_takeover")]
    takeover: Option<Result<SiteTakeover, ConfigError>>,
}

// Keep duplicate fields visible to the typed reader. Only omission disables
// authorization, and a positional array cannot stand in for the section.
fn read_authorization<'de, D: Deserializer<'de>>(
    d: D,
) -> Result<Option<Result<Authorization, ConfigError>>, D::Error> {
    let raw = Box::<RawValue>::deserialize(d)?;
    let section = if raw.get().starts_with('{') {
        serde_json::from_str(raw.get()).map_err(|_| ConfigError::Authorization)
    } else {
        Err(ConfigError::Authorization)
    };
    Ok(Some(section))
}

// Read from the text, as authorization is, so that a repeated member is seen and only omission
// means there is no takeover.
fn read_takeover<'de, D: Deserializer<'de>>(
    d: D,
) -> Result<Option<Result<SiteTakeover, ConfigError>>, D::Error> {
    let raw = Box::<RawValue>::deserialize(d)?;
    Ok(Some(
        SiteTakeover::from_json(raw.get()).map_err(ConfigError::Takeover),
    ))
}

impl TryFrom<SiteSpecDto> for SiteSpec {
    type Error = ConfigError;

    fn try_from(dto: SiteSpecDto) -> Result<Self, ConfigError> {
        if !valid_name(&dto.name) {
            return Err(ConfigError::Name);
        }
        if dto.hosts.is_empty()
            || dto.hosts.len() > HOSTS_MAX
            || !dto.hosts.iter().all(|host| valid_host(host))
        {
            return Err(ConfigError::Hosts);
        }
        if !valid_origin(&dto.origin) {
            return Err(ConfigError::Origin);
        }
        let credential = match &dto.session {
            SessionCredential::Cookie(name) | SessionCredential::Header(name) => name,
        };
        if !valid_token(credential) {
            return Err(ConfigError::Session);
        }
        let entries = Entries::parse(dto.entries).ok_or(ConfigError::Entries)?;
        if dto.bypass.len() > PATTERNS_MAX {
            return Err(ConfigError::Bypass);
        }
        let bypass = parse_patterns(&dto.bypass).ok_or(ConfigError::Bypass)?;
        if matches!(entries, Entries::Methods(_)) && !bypass.iter().all(static_file) {
            return Err(ConfigError::Bypass);
        }
        let routes = parse_routes(&dto.routes)?;
        let advanced = match dto.advanced {
            None | Some(serde_json::Value::Null) => Advanced::default(),
            Some(section @ serde_json::Value::Object(_)) => {
                let section: AdvancedDto =
                    serde_json::from_value(section).map_err(|_| ConfigError::Malformed)?;
                Advanced::try_from(section)?
            }
            Some(_) => return Err(ConfigError::Malformed),
        };
        let objects = match dto.objects {
            None | Some(serde_json::Value::Null) => ObjectMap::default(),
            Some(section @ serde_json::Value::Object(_)) => {
                let section: ObjectMapDto = serde_json::from_value(section).map_err(|_| {
                    ConfigError::Objects(ObjectsIssue {
                        place: ObjectsPlace::Section,
                        reason: None,
                    })
                })?;
                ObjectMap::try_from(section)?
            }
            // A JSON array would be read as the positional form of the struct.
            Some(_) => {
                return Err(ConfigError::Objects(ObjectsIssue {
                    place: ObjectsPlace::Section,
                    reason: None,
                }));
            }
        };
        let hosts = dto
            .hosts
            .iter()
            .map(|host| host.to_ascii_lowercase())
            .collect();
        let mut site = Self {
            name: dto.name,
            hosts,
            origin: dto.origin,
            session: dto.session,
            entries,
            bypass,
            routes,
            visitor_actions: dto.visitor_actions.transpose()?,
            business_ai: dto.business_ai,
            authorization: dto.authorization.transpose()?,
            mode: dto.mode,
            on_jev_unavailable: dto.on_jev_unavailable,
            on_body_over_limit: dto.on_body_over_limit,
            advanced,
            objects,
            takeover: dto.takeover.transpose()?,
            compiled: CompiledPolicy::default(),
        };
        site.validate_business_ai()?;
        site.validate_visitor_actions()?;
        site.validate_authorization()?;
        site.compile_policy();
        Ok(site)
    }
}

impl SiteSpec {
    /// Parses and validates one site from its JSON form.
    ///
    /// # Errors
    /// [`ConfigError::Malformed`] for syntax, type or unknown-field problems,
    /// otherwise the first invalid section.
    pub fn from_json(text: &str) -> Result<Self, ConfigError> {
        let dto: SiteSpecDto = serde_json::from_str(text).map_err(|_| ConfigError::Malformed)?;
        dto.try_into()
    }

    /// Parses and validates one site from an already parsed JSON document, for
    /// callers that hold a `serde_json::Value` (a `jsonb` column).
    ///
    /// # Errors
    /// The same as [`SiteSpec::from_json`].
    pub fn from_value(value: &serde_json::Value) -> Result<Self, ConfigError> {
        let dto: SiteSpecDto =
            SiteSpecDto::deserialize(value).map_err(|_| ConfigError::Malformed)?;
        dto.try_into()
    }

    /// Site name, unique per deployment.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Host names (lowercase) the gateway routes to this site.
    #[must_use]
    pub fn hosts(&self) -> &[String] {
        &self.hosts
    }

    /// Origin base URL.
    #[must_use]
    pub fn origin(&self) -> &str {
        &self.origin
    }

    /// Where the session credential is carried.
    #[must_use]
    pub fn session(&self) -> &SessionCredential {
        &self.session
    }

    /// Enforcement mode.
    #[must_use]
    pub fn mode(&self) -> Mode {
        self.mode
    }

    /// Policy for service failures and, on legacy sites only, UNKNOWN.
    #[must_use]
    pub fn on_jev_unavailable(&self) -> OnJevUnavailable {
        self.on_jev_unavailable
    }

    /// The site's per-request business policy, absent on legacy sites.
    #[must_use]
    pub fn business_ai(&self) -> Option<&BusinessAi> {
        self.business_ai.as_ref()
    }

    /// Check the policy on a full site write or after replacing the object map.
    /// Legacy sites keep their original entry and transport rules.
    ///
    /// # Errors
    /// Returns the section that conflicts with method entries or hook transport.
    pub fn validate_business_ai(&self) -> Result<(), ConfigError> {
        const SCRIPT: &str = "/_xshield/visitor-v1.js";
        if self.business_ai.is_none() {
            return Ok(());
        }
        let reserved_header = |name: &str| {
            name.eq_ignore_ascii_case("x-xshield-page")
                || name.eq_ignore_ascii_case("x-xshield-action")
        };
        let reserved_path = |key: &str| {
            key.split_whitespace()
                .nth(1)
                .is_some_and(|path| paths_overlap(path, SCRIPT))
        };
        match self.session() {
            SessionCredential::Header(name)
                if reserved_header(name) || name.eq_ignore_ascii_case("cookie") =>
            {
                return Err(ConfigError::Session);
            }
            SessionCredential::Cookie(name)
                if matches!(name.as_str(), "xshield-visitor" | "__Host-xshield-visitor") =>
            {
                return Err(ConfigError::Session);
            }
            _ => {}
        }
        let Entries::Methods(keys) = &self.entries else {
            return Err(ConfigError::Entries);
        };
        // A root wildcard migrated to a lone parameter still makes every
        // single-segment page an entry. Require a named route for public reads.
        if keys.iter().any(|key| {
            reserved_path(key)
                || matches!(
                    key.as_str(),
                    "GET /{id}" | "GET /{id}/" | "HEAD /{id}" | "HEAD /{id}/"
                )
        }) {
            return Err(ConfigError::Entries);
        }
        if self.matching_method_bypass("GET", SCRIPT).is_some() {
            return Err(ConfigError::Bypass);
        }
        if self
            .resolve(&RequestView {
                path: SCRIPT,
                query: None,
                headers: &[],
                body: Body::Unread,
            })
            .api()
            .is_some()
            || self
                .routes()
                .iter()
                .flat_map(Route::name_from)
                .flatten()
                .any(|source| matches!(source, Source::Header(name) if reserved_header(name)))
        {
            return Err(ConfigError::Routes);
        }
        if self.authorization().is_some_and(|policy| {
            policy.rules.iter().any(|rule| {
                reserved_path(&rule.key) || rule.sources.iter().any(|source| reserved_path(source))
            })
        }) {
            return Err(ConfigError::Authorization);
        }
        if self.objects().knows_function("OPTIONS", SCRIPT) {
            return Err(ConfigError::Objects(ObjectsIssue {
                place: ObjectsPlace::Section,
                reason: None,
            }));
        }
        Ok(())
    }

    /// Behaviour for a request body longer than the gateway reads.
    #[must_use]
    pub fn on_body_over_limit(&self) -> OnBodyOverLimit {
        self.on_body_over_limit
    }

    /// The site level judging parameters; empty when the site sets none.
    #[must_use]
    pub fn advanced(&self) -> &Advanced {
        &self.advanced
    }

    /// The site's object map (the object-map design note); empty before learning.
    #[must_use]
    pub fn objects(&self) -> &ObjectMap {
        &self.objects
    }

    /// The site's confirmed visitor actions, when configured.
    #[must_use]
    pub fn visitor_actions(&self) -> Option<&VisitorActions> {
        self.visitor_actions.as_ref()
    }

    /// The site's validated authorization policy, when configured.
    #[must_use]
    pub fn authorization(&self) -> Option<&Authorization> {
        self.authorization.as_ref()
    }

    fn validate_authorization(&self) -> Result<(), ConfigError> {
        let Some(policy) = self.authorization() else {
            return Ok(());
        };
        if !self.strict_entries() || !policy.validate() {
            return Err(ConfigError::Authorization);
        }
        // A visitor may submit either POST without a business session. A
        // continuation can tighten a public entry, but both POSTs must stay
        // separate from operations that require a business identity.
        if let Some(actions) = self.visitor_actions() {
            for action in &actions.rules {
                if policy.find("POST", action.target()).is_some()
                    || action
                        .continuation
                        .as_ref()
                        .is_some_and(|next| policy.find("POST", next.target()).is_some())
                {
                    return Err(ConfigError::Authorization);
                }
            }
        }
        for rule in &policy.rules {
            let (method, path) = rule.key.split_once(' ').ok_or(ConfigError::Authorization)?;
            if self.entries.overlapping(method, path).is_some()
                || (matches!(method, "GET" | "HEAD")
                    && self.bypass.iter().any(|p| paths_overlap(p.as_str(), path)))
            {
                return Err(ConfigError::Authorization);
            }
        }
        Ok(())
    }

    /// The site's takeover recipes and the stored secrets they name, when it has any.
    #[must_use]
    pub fn takeover(&self) -> Option<&SiteTakeover> {
        self.takeover.as_ref()
    }

    /// The same site with these takeover secret names standing for these stored secrets.
    ///
    /// # Errors
    /// [`ConfigError::Takeover`] when the site has no takeover section, or a name or id does not
    /// fit it.
    pub fn with_takeover_secrets(
        mut self,
        stored: BTreeMap<String, String>,
    ) -> Result<Self, ConfigError> {
        let takeover = self.takeover.take().ok_or_else(|| {
            ConfigError::Takeover(TakeoverError {
                at: "section".to_owned(),
                reason: TakeoverReason::Parts,
            })
        })?;
        self.takeover = Some(
            takeover
                .with_secrets(stored)
                .map_err(ConfigError::Takeover)?,
        );
        self.compile_policy();
        Ok(self)
    }

    /// The same site with its object map replaced. The learning task writes its automatic
    /// pauses with it, and the result is stored as a new configuration version.
    #[must_use]
    pub fn with_objects(mut self, objects: ObjectMap) -> Self {
        self.objects = objects;
        self.compile_policy();
        self
    }

    /// Bind strict sessions and cache keys to the loaded configuration version.
    /// Restoring an earlier configuration still starts a new session scope.
    #[must_use]
    pub fn with_policy_version(mut self, version: i64) -> Self {
        if self.strict_entries() {
            self.compiled.bind_version(&self.name, Some(version), true);
        }
        self
    }

    /// Install a new release after the gateway's initial load. Only uninterrupted
    /// path-only refreshes carry their session namespace into the next release.
    /// A missing predecessor may be a removed site returning under its old name.
    pub fn bind_session_generation(&mut self, previous: Option<&Self>, generation: i64) {
        let strict = self.strict_entries();
        let version = match previous {
            Some(old) if !strict && !old.strict_entries() && old.name == self.name => {
                old.compiled.version
            }
            _ => Some(generation),
        };
        self.compiled.bind_version(&self.name, version, strict);
    }

    /// SHA-256 over the normalized site and its session generation, when bound.
    #[must_use]
    pub fn policy_digest(&self) -> &[u8] {
        &self.compiled.digest
    }

    /// Strict sessions belong to one release. Path-only sessions keep the same
    /// scope across edits, starting with the site name on initial load.
    #[must_use]
    pub fn policy_scope(&self) -> &str {
        if self.compiled.scope.is_empty() {
            self.name()
        } else {
            &self.compiled.scope
        }
    }

    /// Active identity slots for an exact `METHOD /template` key on a strict site,
    /// in object map order.
    #[must_use]
    pub fn authorization_identities(&self, route: &str) -> &[IdentityRole] {
        self.compiled
            .identities
            .get(route)
            .map_or(&[], Vec::as_slice)
    }

    /// Unique `METHOD /template field` sources for this response, in declaration order.
    #[must_use]
    pub fn authorization_sources(&self, method: &str, path: &str) -> Vec<&str> {
        let (Some(policy), Some(routes)) =
            (self.authorization(), self.compiled.sources.get(method))
        else {
            return Vec::new();
        };
        if !literal_path(path) {
            return Vec::new();
        }
        routes
            .matching(path)
            .iter()
            .map(|&(rule, source)| policy.rules[rule].sources[source].as_str())
            .collect()
    }

    fn compile_policy(&mut self) {
        // Include the normalized site, in particular the identity slots in
        // `objects`. Serde skips the compiled data.
        let version = self.compiled.version;
        self.compiled = CompiledPolicy::default();
        let mut hash = Sha256::new();
        if serde_json::to_writer(&mut hash, &self).is_err() {
            // The current fields are JSON-safe and the hash writer is infallible.
            // Keep policies distinct if a future type cannot be encoded.
            hash.update(format!("\0{self:?}"));
        }
        self.compiled.site_digest = hash.finalize().into();
        let strict = self.strict_entries();
        self.compiled.bind_version(&self.name, version, strict);
        if strict {
            self.compiled.index_identities(&self.objects);
        }
        if let Some(policy) = &self.authorization {
            self.compiled.index_sources(policy);
        }
    }

    /// Whether every entry requires its explicitly configured HTTP method.
    #[must_use]
    pub fn strict_entries(&self) -> bool {
        matches!(self.entries, Entries::Methods(_))
    }

    /// Whether the site explicitly names this GET page, regardless of ordering.
    #[must_use]
    pub fn is_exact_entry(&self, path: &str) -> bool {
        match &self.entries {
            Entries::Paths(paths) => paths.iter().any(|p| !p.is_prefix() && p.matches(path)),
            Entries::Methods(keys) => {
                !path.contains('{')
                    && keys
                        .iter()
                        .any(|key| key.strip_prefix("GET ") == Some(path))
            }
        }
    }

    /// The part of `path` below the directory that the application lives in, if
    /// that name holds a digit: `/patients/101` of `/his3/patients/101`, once an
    /// entry such as `GET /his3/login` spells `his3` out.
    #[must_use]
    pub fn below_home<'a>(&self, path: &'a str) -> &'a str {
        let full = path.split(['?', '#']).next().unwrap_or_default();
        let spelled = |entry: &str| {
            let (mut at, mut end) = (0, 0);
            for (own, sent) in entry.split('/').zip(full.split('/')) {
                if own != sent {
                    break;
                }
                at += sent.len();
                if sent.bytes().any(|b| b.is_ascii_digit()) {
                    end = at;
                }
                at += 1;
            }
            end
        };
        let end = match &self.entries {
            Entries::Paths(paths) => paths.iter().map(|p| spelled(p.stem())).max(),
            Entries::Methods(keys) => keys
                .iter()
                .filter_map(|key| key.split_once(' '))
                .map(|(_, entry)| spelled(entry))
                .max(),
        };
        path.get(end.unwrap_or_default()..).unwrap_or(path)
    }

    /// The configured entry, including the method and template on strict sites.
    /// Path-only sites retain their original method-independent matching.
    #[must_use]
    pub fn matching_method_entry(&self, method: &str, path: &str) -> Option<&str> {
        match &self.entries {
            Entries::Paths(_) => self.matching_entry(path),
            Entries::Methods(_) if literal_path(path) => self.entries.overlapping(method, path),
            Entries::Methods(_) => None,
        }
    }

    /// Whether a function template intersects an entry. For request paths use
    /// [`Self::matching_method_entry`], which requires a literal path on strict sites.
    #[must_use]
    pub fn function_overlaps_entry(&self, method: &str, template: &str) -> bool {
        if !self.strict_entries() {
            return self.is_entry(template);
        }
        // A merged function's `{name}` spans one nonempty segment, just like
        // `{id}` in the entry grammar.
        let template = if template.contains("{name}") {
            Cow::Owned(template.replace("{name}", "{id}"))
        } else {
            Cow::Borrowed(template)
        };
        self.entries.overlapping(method, &template).is_some()
    }

    /// The method-independent entry for a legacy site. Use
    /// [`Self::matching_method_entry`] for requests.
    #[must_use]
    pub fn matching_entry(&self, path: &str) -> Option<&str> {
        let Entries::Paths(paths) = &self.entries else {
            return None;
        };
        paths
            .iter()
            .find(|pattern| pattern.matches(path))
            .map(PathPattern::as_str)
    }

    /// Strict sites can exempt only a GET or HEAD of an explicitly listed file.
    #[must_use]
    pub fn matching_method_bypass(&self, method: &str, path: &str) -> Option<&str> {
        if !self.strict_entries() {
            return self.matching_bypass(path);
        }
        if !matches!(method, "GET" | "HEAD") {
            return None;
        }
        self.bypass
            .iter()
            .map(PathPattern::as_str)
            .find(|p| *p == path)
    }

    /// The method-independent bypass for a legacy site.
    #[must_use]
    pub fn matching_bypass(&self, path: &str) -> Option<&str> {
        if self.strict_entries() {
            return None;
        }
        self.bypass
            .iter()
            .find(|pattern| pattern.matches(path))
            .map(PathPattern::as_str)
    }

    /// Whether `path` is an entry for every method.
    #[must_use]
    pub fn is_entry(&self, path: &str) -> bool {
        self.matching_entry(path).is_some()
    }

    /// Whether `path` skips judging for every method.
    #[must_use]
    pub fn is_bypass(&self, path: &str) -> bool {
        self.matching_bypass(path).is_some()
    }

    /// The routes that name interfaces from the request, in configured order.
    #[must_use]
    pub fn routes(&self) -> &[Route] {
        &self.routes
    }

    /// The logical path of a request and its interface name (docs/header-routes-design
    /// section 2). A site without routes resolves every request to its URL path.
    #[must_use]
    pub fn resolve(&self, request: &RequestView<'_>) -> Resolved {
        route::resolve(&self.routes, request)
    }

    /// Whether the route covering `path`, if any, needs the body to name the request.
    #[must_use]
    pub fn names_from_body(&self, path: &str) -> bool {
        route::names_from_body(&self.routes, path)
    }
}

fn parse_patterns(raw: &[String]) -> Option<Vec<PathPattern>> {
    raw.iter()
        .map(|pattern| PathPattern::parse(pattern))
        .collect()
}

/// Validates each route, then refuses any two that overlap: a request must
/// belong to one route, and a logical path to one interface.
fn parse_routes(raw: &[RouteDto]) -> Result<Vec<Route>, ConfigError> {
    if raw.len() > ROUTES_MAX {
        return Err(ConfigError::Routes);
    }
    let routes = raw
        .iter()
        .map(|route| Route::parse(&route.path, &route.name_from).ok_or(ConfigError::Routes))
        .collect::<Result<Vec<_>, _>>()?;
    for (index, first) in routes.iter().enumerate() {
        if routes[index + 1..]
            .iter()
            .any(|second| overlaps(first, second))
        {
            return Err(ConfigError::Routes);
        }
    }
    Ok(routes)
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= NAME_MAX
        && name.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-' || byte == b'_'
        })
}

fn valid_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= HOST_MAX
        && !host.starts_with(['.', '-'])
        && !host.ends_with(['.', '-'])
        && !host.contains("..")
        && host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'.')
}

fn valid_token(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= CREDENTIAL_NAME_MAX
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
}

fn valid_origin(origin: &str) -> bool {
    let Some(rest) = origin
        .strip_prefix("http://")
        .or_else(|| origin.strip_prefix("https://"))
    else {
        return false;
    };
    let (host, port) = rest
        .rsplit_once(':')
        .map_or((rest, None), |(host, port)| (host, Some(port)));
    valid_host(host)
        && port.is_none_or(|port| {
            !port.is_empty() && port.len() <= 5 && port.bytes().all(|byte| byte.is_ascii_digit())
        })
}

#[cfg(test)]
mod tests {
    use super::super::objects::ObjectsReason;
    use super::*;

    const MINIMAL: &str = r#"{
        "name": "emr",
        "hosts": ["EMR.example.com"],
        "origin": "http://10.0.0.5:8080",
        "session": {"cookie": "SESSIONID"},
        "entries": ["/login", "/api/home", "/share/*"]
    }"#;

    #[test]
    fn minimal_site_gets_safe_defaults() {
        let site = SiteSpec::from_json(MINIMAL).unwrap();
        assert_eq!(site.mode(), Mode::Observe);
        assert_eq!(site.on_jev_unavailable(), OnJevUnavailable::Deny);
        assert_eq!(site.hosts(), ["emr.example.com"]);
        assert!(!site.is_bypass("/static/app.js"));
    }

    #[test]
    fn entries_match_exact_or_prefix() {
        let site = SiteSpec::from_json(MINIMAL).unwrap();
        assert!(site.is_entry("/login"));
        assert!(!site.is_entry("/login/extra"));
        assert!(site.is_entry("/share/abc123"));
        assert!(!site.is_entry("/api/patients/8"));
    }

    #[test]
    fn ambiguous_spellings_never_match_a_pattern() {
        let site = SiteSpec::from_json(MINIMAL).unwrap();
        for path in [
            "/share/../api/patients/8",
            "/share//x",
            "/share/%2e%2e/api",
            "/share/%2F",
            "/share/a\\b",
            "/share/a\u{0}b",
            "share/x",
        ] {
            assert!(!site.is_entry(path), "{path:?}");
        }
    }

    #[test]
    fn bypass_is_prefix_matched_and_defaults_empty() {
        let text = MINIMAL.replace(
            "\"entries\"",
            "\"bypass\": [\"/static/*\", \"/favicon.ico\"], \"entries\"",
        );
        let site = SiteSpec::from_json(&text).unwrap();
        assert!(site.is_bypass("/static/app.js"));
        assert!(site.is_bypass("/favicon.ico"));
        assert!(!site.is_bypass("/static/../api/patients"));
        // Servlet containers resolve `..;/` and `;x/..` as dot segments.
        assert!(!site.is_bypass("/static/..;/api/patients"));
        assert!(!site.is_bypass("/static/;x/../api/patients"));
    }

    #[test]
    fn modes_parse() {
        let text = MINIMAL.replace(
            "\"entries\"",
            "\"mode\": \"enforce\", \"on_jev_unavailable\": \"allow\", \"entries\"",
        );
        let site = SiteSpec::from_json(&text).unwrap();
        assert_eq!(site.mode(), Mode::Enforce);
        assert_eq!(site.on_jev_unavailable(), OnJevUnavailable::Allow);
    }

    #[test]
    fn a_body_over_the_limit_is_allowed_unless_the_site_says_reject() {
        let site = SiteSpec::from_json(MINIMAL).unwrap();
        assert_eq!(site.on_body_over_limit(), OnBodyOverLimit::Allow);
        // The default is left out of the stored form, so an existing site keeps its version.
        assert!(
            !serde_json::to_string(&site)
                .unwrap()
                .contains("on_body_over_limit")
        );
        let text = MINIMAL.replace(
            "\"entries\"",
            "\"on_body_over_limit\": \"reject\", \"entries\"",
        );
        let site = SiteSpec::from_json(&text).unwrap();
        assert_eq!(site.on_body_over_limit(), OnBodyOverLimit::Reject);
        let stored = serde_json::to_string(&site).unwrap();
        assert!(stored.contains(r#""on_body_over_limit":"reject""#));
        assert_eq!(SiteSpec::from_json(&stored).unwrap(), site);
        let explicit = MINIMAL.replace(
            "\"entries\"",
            "\"on_body_over_limit\": \"allow\", \"entries\"",
        );
        assert_eq!(
            SiteSpec::from_json(&explicit).unwrap().on_body_over_limit(),
            OnBodyOverLimit::Allow
        );
        for bad in ["\"deny\"", "true", "null", "1"] {
            let text = MINIMAL.replace(
                "\"entries\"",
                &format!("\"on_body_over_limit\": {bad}, \"entries\""),
            );
            assert_eq!(
                SiteSpec::from_json(&text),
                Err(ConfigError::Malformed),
                "{bad}"
            );
        }
    }

    #[test]
    fn invalid_sections_are_rejected() {
        let cases = [
            (
                MINIMAL.replace("\"emr\"", "\"Bad Name\""),
                ConfigError::Name,
            ),
            (
                MINIMAL.replace("[\"EMR.example.com\"]", "[]"),
                ConfigError::Hosts,
            ),
            (
                MINIMAL.replace("EMR.example.com", "a..b"),
                ConfigError::Hosts,
            ),
            (
                MINIMAL.replace("http://10.0.0.5:8080", "http://user@host/x"),
                ConfigError::Origin,
            ),
            (MINIMAL.replace("http://", "ftp://"), ConfigError::Origin),
            (
                MINIMAL.replace("SESSIONID", "bad name"),
                ConfigError::Session,
            ),
            (
                MINIMAL.replace("[\"/login\", \"/api/home\", \"/share/*\"]", "[]"),
                ConfigError::Entries,
            ),
            (
                MINIMAL.replace("\"/login\"", "\"login\""),
                ConfigError::Entries,
            ),
            (
                MINIMAL.replace("\"/login\"", "\"/lo*gin\""),
                ConfigError::Entries,
            ),
            (
                MINIMAL.replace("\"name\"", "\"extra\": 1, \"name\""),
                ConfigError::Malformed,
            ),
            ("not json".to_owned(), ConfigError::Malformed),
        ];
        for (text, expected) in cases {
            assert_eq!(SiteSpec::from_json(&text).unwrap_err(), expected, "{text}");
        }
    }

    #[test]
    fn site_round_trips_through_json() {
        let site = SiteSpec::from_json(MINIMAL).unwrap();
        let text = serde_json::to_string(&site).unwrap();
        // The stored form is the struct's own layout and must re-validate.
        let again: SiteSpec = serde_json::from_str(&text).unwrap();
        assert_eq!(site, again);
    }

    #[test]
    fn the_object_map_is_validated_as_its_own_section() {
        let with = |objects: &str| {
            MINIMAL.replace(
                "\"entries\"",
                &format!("\"objects\": {objects}, \"entries\""),
            )
        };
        let text = with(
            r#"{"classes":[{"id":"doctor","name":"医生"}],
                "slots":[{"key":"GET /doctor/{id} path[1]","class":"doctor","source":"admin"}]}"#,
        );
        let site = SiteSpec::from_json(&text).unwrap();
        assert_eq!(
            site.objects().class_of("GET /doctor/{id} path[1]"),
            Some("doctor")
        );
        let again: SiteSpec = serde_json::from_str(&serde_json::to_string(&site).unwrap()).unwrap();
        assert_eq!(again.objects(), site.objects());
        // A position of an undeclared kind, a repeated position, and a section
        // that is not an object are each refused as the objects section, and the
        // refusal names the part that is wrong.
        let refused = [
            (
                r#"{"classes":[],"slots":[{"key":"GET /d path[1]","class":"doctor","source":"admin"}]}"#,
                ObjectsPlace::Slot(0),
                Some(ObjectsReason::ClassUnknown),
            ),
            (
                r#"{"classes":[{"id":"doctor","name":"医生"}],"slots":[
                {"key":"GET /d path[1]","class":"doctor","source":"admin"},
                {"key":"GET /d path[1]","class":"doctor","source":"rule"}]}"#,
                ObjectsPlace::Slot(1),
                Some(ObjectsReason::DuplicateKey),
            ),
            ("[]", ObjectsPlace::Section, None),
        ];
        for (objects, place, reason) in refused {
            assert_eq!(
                SiteSpec::from_json(&with(objects)).unwrap_err(),
                ConfigError::Objects(ObjectsIssue { place, reason }),
                "{objects}"
            );
        }
    }

    #[test]
    fn the_functions_are_read_in_the_objects_section() {
        let with = |objects: &str| {
            MINIMAL.replace(
                "\"entries\"",
                &format!("\"objects\": {objects}, \"entries\""),
            )
        };
        let site = SiteSpec::from_json(&with(
            r#"{"functions":[
                {"key":"POST /api/admin/export","source":"rule","tier":"admin","reliability":"high"},
                {"key":"GET /api/patients/{id}","source":"admin"}]}"#,
        ))
        .unwrap();
        assert_eq!(site.objects().functions().len(), 2);
        assert!(site.objects().admin_only("POST", "/api/admin/export"));
        let again: SiteSpec = serde_json::from_str(&serde_json::to_string(&site).unwrap()).unwrap();
        assert_eq!(again.objects(), site.objects());
        // An entry with a field it does not know is refused as the objects section.
        assert_eq!(
            SiteSpec::from_json(&with(
                r#"{"functions":[{"key":"GET /a","source":"admin","paused":true}]}"#
            ))
            .unwrap_err(),
            ConfigError::Objects(ObjectsIssue {
                place: ObjectsPlace::Section,
                reason: None,
            }),
        );
        // A refused entry names itself and the reason.
        assert_eq!(
            SiteSpec::from_json(&with(
                r#"{"functions":[{"key":"get /a","source":"admin"}]}"#
            ))
            .unwrap_err(),
            ConfigError::Objects(ObjectsIssue {
                place: ObjectsPlace::Function(0),
                reason: Some(ObjectsReason::KeyInvalid),
            }),
        );
    }

    #[test]
    fn routes_are_optional_validated_and_round_trip() {
        let plain = SiteSpec::from_json(MINIMAL).unwrap();
        assert!(plain.routes().is_empty());
        assert!(!serde_json::to_string(&plain).unwrap().contains("routes"));

        let text = MINIMAL.replace(
            "\"entries\"",
            "\"routes\": [{\"path\": \"/gw\", \"name_from\": [[\"header.X-Service-Id\"], [\"query.action\", \"body.action\"]]}], \"entries\"",
        );
        let site = SiteSpec::from_json(&text).unwrap();
        assert_eq!(site.routes().len(), 1);
        let again: SiteSpec = serde_json::from_str(&serde_json::to_string(&site).unwrap()).unwrap();
        assert_eq!(site, again);

        let overlapping = MINIMAL.replace(
            "\"entries\"",
            "\"routes\": [{\"path\": \"/gw\", \"name_from\": [[\"header.X\"]]}, {\"path\": \"/gw/x\", \"name_from\": [[\"header.X\"]]}], \"entries\"",
        );
        assert_eq!(
            SiteSpec::from_json(&overlapping).unwrap_err(),
            ConfigError::Routes
        );
        let path_is_no_source = MINIMAL.replace(
            "\"entries\"",
            "\"routes\": [{\"path\": \"/gw\", \"name_from\": [[\"path.1\"]]}], \"entries\"",
        );
        assert_eq!(
            SiteSpec::from_json(&path_is_no_source).unwrap_err(),
            ConfigError::Routes
        );
        let unknown_field = MINIMAL.replace(
            "\"entries\"",
            "\"routes\": [{\"path\": \"/gw\", \"name_from\": [[\"header.X\"]], \"x\": 1}], \"entries\"",
        );
        assert_eq!(
            SiteSpec::from_json(&unknown_field).unwrap_err(),
            ConfigError::Malformed
        );
    }

    const TAKEOVER: &str = r#"{"recipes":[{"name":"login","when":{"path":["/login"]},
        "request":{"data":"json:d | base64 | aes-ecb secret:k"}}],
        "secrets":{"k":"00000000000000000000000000000000"}}"#;

    fn with_section(section: &str) -> String {
        format!(
            r#"{},"takeover":{section}}}"#,
            MINIMAL.trim_end().trim_end_matches('}')
        )
    }

    #[test]
    fn the_takeover_section_is_kept_and_its_digest_follows_its_secrets() {
        let plain = SiteSpec::from_json(MINIMAL).unwrap();
        assert!(plain.takeover().is_none());
        assert!(!serde_json::to_string(&plain).unwrap().contains("takeover"));

        let site = SiteSpec::from_json(&with_section(TAKEOVER)).unwrap();
        assert_ne!(site.policy_digest(), plain.policy_digest());
        // A stored document comes back with its members in another order.
        let stored = serde_json::to_value(&site).unwrap();
        let reread = SiteSpec::from_value(&stored).unwrap();
        assert_eq!(reread, site);
        assert_eq!(reread.policy_digest(), site.policy_digest());

        let rekeyed = site
            .clone()
            .with_takeover_secrets(BTreeMap::from([("k".to_owned(), "1".repeat(32))]))
            .unwrap();
        assert_ne!(rekeyed.policy_digest(), site.policy_digest());

        let relearned = site.clone().with_objects(ObjectMap::default());
        assert_eq!(relearned.takeover(), site.takeover());
    }

    #[test]
    fn an_invalid_takeover_section_is_reported_as_its_own() {
        for (section, field) in [
            ("null", "takeover"),
            ("[]", "takeover"),
            ("{}", "takeover.recipes"),
            (
                r#"{"recipes":[{"name":"r","when":{"path":["/a"]},
                   "request":{"let":{"key":"header:k | rot13"},"data":"body | aes-ecb key"}}]}"#,
                "takeover.recipes[0].request.let.key",
            ),
        ] {
            let error = SiteSpec::from_json(&with_section(section)).expect_err("rejected");
            assert_eq!(error.to_string(), "SITE_CONFIG_TAKEOVER_INVALID");
            let ConfigError::Takeover(issue) = error else {
                panic!("{section}: {error:?}");
            };
            assert_eq!(issue.field(), field, "{section}");
        }
        let twice = with_section(&format!(r#"{TAKEOVER},"takeover":{TAKEOVER}"#));
        assert_eq!(SiteSpec::from_json(&twice), Err(ConfigError::Malformed));
        let plain = SiteSpec::from_json(MINIMAL).unwrap();
        assert!(matches!(
            plain.with_takeover_secrets(BTreeMap::new()),
            Err(ConfigError::Takeover(_))
        ));
    }
}
