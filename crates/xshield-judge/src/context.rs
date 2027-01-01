//! Session context: what the origin has shown one session (docs/01 section 1.2).
//!
//! Values are stored only as keyed hashes. The store lives in gateway memory;
//! a restart empties it and users re-enter through an entry.

use std::collections::hash_map::Entry;
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::fmt::Write as _;

use sha2::{Digest, Sha256};
use zeroize::Zeroize;

use xshield_core::context::{ADMIN_ROLE, IdentityRole, LoginUnbound, TraceIdentity, role_label};
use xshield_core::kind::{Rules, Shown, Used, affinity, declares, shown_as};

use crate::values::{ResponseValue, is_id_like};

/// Most values remembered per session.
pub const SEEN_MAX: usize = 5_000;
/// Most origins of one value kept.
pub const SOURCES_MAX: usize = 6;
/// Most recent requests kept per session.
pub const RECENT_MAX: usize = 50;
/// A session with no traffic for this long is dropped.
pub const IDLE_MAX_MS: u64 = 24 * 60 * 60 * 1000;
/// Most sessions held at once.
pub const SESSIONS_MAX: usize = 20_000;
/// Values at least this long are specific enough to fast-allow when seen (the rule lives in
/// `xshield_core::kind`, where the impact preview reads it too).
pub use xshield_core::kind::LONG_VALUE_CHARS;
/// Default time a positive judgement is reused, in minutes (docs/01 section
/// 1.4 step 5). A site may change it with `advanced.allow_cache_minutes`.
pub const CACHE_MINUTES: u32 = 10;
const ENTRIES_MAX: usize = 16;
const CACHE_MAX: usize = 512;
/// Most JSON login responses held for a credential no session has taken yet (docs/01 section
/// 1.7). Past it the oldest goes.
pub const HELD_LOGINS_MAX: usize = 1_000;
/// Most values all held logins keep together. A login response can carry as many values as a
/// response may (see `values::RESPONSE_VALUES_MAX`), and any anonymous entry response with a
/// long value is held, so the count of logins alone does not bound memory. Past it the oldest
/// goes.
pub const HELD_VALUES_MAX: usize = 20_000;
/// How long a held login waits for its credential, in milliseconds (docs/01 section 1.7).
pub const HELD_LOGIN_MS: u64 = 5 * 60 * 1000;
/// The shortest value a login response may carry as the session credential (docs/01 section 1.7).
pub const LOGIN_CREDENTIAL_CHARS: usize = 16;
/// Most credentials one context holds besides the one that founded it. A reissued credential is
/// another key of the same session; the seventeenth pushes the oldest one out (docs/01 section 1.2).
pub const ALIASES_MAX: usize = 16;
/// The source a value taken from a login response is shown under (docs/01 section 1.7).
pub const LOGIN_SOURCE: &str = "登录响应";

/// A keyed hash of a value or credential.
pub type Digest16 = [u8; 16];

/// Keyed hashing for values, sessions and cache keys.
///
/// Precomputes the inner and outer SHA-256 pad states once so every [`ContextKey::mac`]
/// call avoids key setup and heap allocations.
#[derive(Clone)]
pub struct ContextKey {
    inner: Sha256,
    outer: Sha256,
}

impl ContextKey {
    /// Wraps the secret from `XSHIELD_CONTEXT_KEY_HEX`.
    #[must_use]
    pub fn new(mut secret: Vec<u8>) -> Self {
        const BLOCK: usize = 64;
        let mut block = [0u8; BLOCK];
        if secret.len() > BLOCK {
            block[..32].copy_from_slice(&Sha256::digest(&secret));
        } else {
            block[..secret.len()].copy_from_slice(&secret);
        }
        secret.zeroize();
        let mut inner_pad = [0x36u8; BLOCK];
        let mut outer_pad = [0x5cu8; BLOCK];
        for (index, byte) in block.iter().enumerate() {
            inner_pad[index] ^= byte;
            outer_pad[index] ^= byte;
        }
        let inner = Sha256::new().chain_update(inner_pad);
        let outer = Sha256::new().chain_update(outer_pad);
        block.zeroize();
        inner_pad.zeroize();
        outer_pad.zeroize();
        Self { inner, outer }
    }

    /// HMAC-SHA256 over `domain`, a NUL, then `message`, truncated to 16 bytes.
    #[must_use]
    pub fn mac(&self, domain: &str, message: &[u8]) -> Digest16 {
        let mut inner = self.inner.clone();
        inner.update(domain.as_bytes());
        inner.update([0]);
        inner.update(message);
        let inner_hash = inner.finalize();
        let mut outer = self.outer.clone();
        outer.update(inner_hash);
        let full = outer.finalize();
        let mut out = [0u8; 16];
        out.copy_from_slice(&full[..16]);
        out
    }
}

impl std::fmt::Debug for ContextKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("ContextKey(..)")
    }
}

#[cfg(test)]
fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut block = [0u8; BLOCK];
    if key.len() > BLOCK {
        block[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut inner_pad = [0x36u8; BLOCK];
    let mut outer_pad = [0x5cu8; BLOCK];
    for (index, byte) in block.iter().enumerate() {
        inner_pad[index] ^= byte;
        outer_pad[index] ^= byte;
    }
    let inner = Sha256::new()
        .chain_update(inner_pad)
        .chain_update(message)
        .finalize();
    Sha256::new()
        .chain_update(outer_pad)
        .chain_update(inner)
        .finalize()
        .into()
}

/// Hex of the first 8 digest bytes: the log-safe session label (16 digits).
#[must_use]
pub fn label(digest: &Digest16) -> String {
    digest[..8].iter().fold(String::new(), |mut text, byte| {
        let _ = write!(text, "{byte:02x}");
        text
    })
}

/// The number a gateway request id (`req_` and 32 hex digits) stands for;
/// 0 when the text is not one.
#[must_use]
pub fn request_number(id: &str) -> u128 {
    id.strip_prefix("req_")
        .filter(|hex| hex.len() == 32)
        .and_then(|hex| u128::from_str_radix(hex, 16).ok())
        .unwrap_or(0)
}

/// The request id a number stands for; `None` for 0, which means unknown.
#[must_use]
pub fn request_text(number: u128) -> Option<String> {
    (number != 0).then(|| format!("req_{number:032x}"))
}

/// The request whose response showed values to a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Source<'a> {
    /// `METHOD /path`, as the state shows it.
    pub request: &'a str,
    /// `request` with the credential of the session it was sent under taken out of its path, when
    /// that path carried it; `None` when `request` shows nothing to hide. This is the text a
    /// sighting is displayed by: `request` keeps the path as it was, for the positions matched on it
    /// and for repeats. The credential is not kept by the session (only its digest), so a text
    /// that is shown later cannot be scrubbed of it unless it was made without it here.
    pub shown: Option<&'a str>,
    /// The gateway request id as a number; 0 when unknown.
    pub request_id: u128,
    /// When the response was observed, Unix milliseconds.
    pub at_ms: u64,
    /// The keyed digest of the organisation the session was in when the response was observed: the
    /// one the response itself declared, or else the one the session already held. `None` when it
    /// had none.
    pub org: Option<Digest16>,
}

/// Where a value was seen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Origin {
    /// Field name it appeared under.
    pub field: String,
    /// The position in the response (see [`ResponseValue::at`]); empty when unknown.
    pub at: String,
    /// The request that returned it, for example `GET /api/patients`.
    pub request: String,
    /// `request` as it may be shown, when its path carried the session credential the request was
    /// sent under (see [`Source::shown`]); `None` when `request` itself may be shown.
    pub shown: Option<String>,
    /// That request's id as a number; 0 for values learned before a restart.
    pub request_id: u128,
    /// When that response was observed, Unix milliseconds; 0 when unknown.
    pub at_ms: u64,
    /// The organisation the session was in when that response was observed (see [`Source::org`]);
    /// `None` when it had none or the value was learned before a restart.
    pub seen_org: Option<Digest16>,
}

/// What this session knows about one request value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seen {
    /// Up to [`SOURCES_MAX`] origins, newest last; id fields outlast others.
    pub origins: Vec<Origin>,
}

/// What an origin shows a value as, for the kind rules.
fn as_shown(origin: &Origin) -> Shown<'_> {
    Shown {
        field: &origin.field,
        request: &origin.request,
    }
}

impl Origin {
    /// The request as it may be shown to Jev or in a record.
    #[must_use]
    pub fn shown_request(&self) -> &str {
        self.shown.as_deref().unwrap_or(&self.request)
    }
}

impl Seen {
    /// Adds an origin. The same field at the same position of the same request
    /// is one origin: the first sighting is kept and a repeat changes nothing but the organisation
    /// (docs/07 section 7.7.1). `(field, position, request)` decides a repeat,
    /// so the state's `seen_as` stays the same however often a list is fetched,
    /// while one field name at two positions of a response is two origins.
    fn note(&mut self, origin: Origin) {
        if let Some(known) = self.origins.iter_mut().find(|known| {
            known.field == origin.field && known.at == origin.at && known.request == origin.request
        }) {
            // The organisation is the one thing a repeat refreshes: a list fetched again after the
            // session changed organisation no longer proves a right under the old one.
            if origin.seen_org.is_some() {
                known.seen_org = origin.seen_org;
            }
            return;
        }
        if self.origins.len() >= SOURCES_MAX {
            let drop = self.eviction_index();
            self.origins.remove(drop);
        }
        self.origins.push(origin);
    }

    /// The origin that makes room when all [`SOURCES_MAX`] are kept. Small
    /// numbers repeat everywhere, so noise (a field that is not id-like, such
    /// as a stock count or an ETA) goes first, and id-like origins stay while
    /// any noise remains. Among the candidates, the oldest origin of the request
    /// that holds the most origins goes. One response that repeats an id at
    /// many positions therefore makes room from its own origins, and another
    /// response's origin goes only once no response holds more.
    fn eviction_index(&self) -> usize {
        let noise_exists = self.origins.iter().any(|origin| !is_id_like(&origin.field));
        let mut chosen: Option<(usize, usize)> = None;
        for (index, origin) in self.origins.iter().enumerate() {
            if noise_exists && is_id_like(&origin.field) {
                continue;
            }
            let held = self
                .origins
                .iter()
                .filter(|other| other.request == origin.request)
                .count();
            // Only a strictly larger share replaces the candidate, so on a tie
            // the older origin, met first, stays chosen.
            if chosen.is_none_or(|(_, best)| held > best) {
                chosen = Some((index, held));
            }
        }
        chosen.map_or(0, |(index, _)| index)
    }

    /// Whether the value is safe to fast-allow for the request that uses it.
    /// Only an id-like field shows an object reference, or a field the site
    /// declares an identifier: a value seen only under a name, a text or a note
    /// field never counts, so an echoed search query or a comment does not. A
    /// long value (at least [`LONG_VALUE_CHARS`]) then counts whatever kind of
    /// object its field names. A short value collides across unrelated objects
    /// (basket 1, product 1), so it also needs the origin to show it as the kind
    /// the request names for it (see `xshield_core::kind`).
    #[must_use]
    pub fn is_specific(&self, used: Used<'_>, rules: &Rules) -> bool {
        self.is_shown_as(used, rules, None, |_| None)
    }

    /// [`Seen::is_specific`] with the object map (the object-map design note).
    /// `request_object` is the kind the map gives the request position, and
    /// `origin_object` the kind it gives each origin's position; both are `None`
    /// where the map is silent.
    ///
    /// Where the map speaks for both sides, the two kinds decide and names do
    /// not (`doc_id` mapped to a document never counts as a doctor). Where it
    /// speaks for one side, the other side's name must name that kind. Where it
    /// is silent on both, the name rules of [`Seen::is_specific`] apply
    /// unchanged. A position the map gives a kind counts as an identifier
    /// whatever its field is called.
    #[must_use]
    pub fn is_shown_as<'a>(
        &self,
        used: Used<'_>,
        rules: &Rules,
        request_object: Option<&str>,
        origin_object: impl Fn(&Origin) -> Option<&'a str>,
    ) -> bool {
        let long = used.value.chars().count() >= LONG_VALUE_CHARS;
        self.origins.iter().any(|origin| {
            shown_as(
                used,
                as_shown(origin),
                request_object,
                origin_object(origin),
                rules,
                long,
            )
        })
    }

    /// The origins that show the value as the kind of object the request names for it: the
    /// ones [`Seen::is_shown_as`] counts, one by one. The tiers judge these, since a public
    /// sighting may count for some requests and not for others.
    #[must_use]
    pub fn shown_origins<'a>(
        &self,
        used: Used<'_>,
        rules: &Rules,
        request_object: Option<&str>,
        origin_object: impl Fn(&Origin) -> Option<&'a str>,
    ) -> Vec<&Origin> {
        let long = used.value.chars().count() >= LONG_VALUE_CHARS;
        self.origins
            .iter()
            .filter(|origin| {
                shown_as(
                    used,
                    as_shown(origin),
                    request_object,
                    origin_object(origin),
                    rules,
                    long,
                )
            })
            .collect()
    }

    /// The origins ordered for the model, most useful last: ones of the same
    /// kind of object as the request, then id fields, then the rest. The
    /// model sees only the last few, so a recent unrelated match (a stock
    /// count) must not push out the product list that really showed the id.
    #[must_use]
    pub fn ranked(&self, used: Used<'_>, rules: &Rules) -> Vec<&Origin> {
        let mut origins: Vec<&Origin> = self.origins.iter().collect();
        origins.sort_by_key(|origin| {
            let shown = as_shown(origin);
            u8::from(is_id_like(&origin.field) || declares(shown, rules))
                + 2 * u8::from(affinity(shown, used, rules))
        });
        origins
    }
}

/// One remembered request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recent {
    /// HTTP method.
    pub method: String,
    /// Path without query.
    pub path: String,
    /// Origin status.
    pub status: u16,
    /// The request id as a number; 0 when unknown.
    pub request_id: u128,
    /// When the response was observed, Unix milliseconds.
    pub at_ms: u64,
}

/// An entry the session passed, and the request that passed it first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryPass {
    /// The entry path.
    pub path: String,
    /// When the session first passed it, Unix milliseconds.
    pub at_ms: u64,
    /// The request that passed it; 0 when unknown.
    pub request_id: u128,
}

/// A positive judgement the cache reuses until `until_ms`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CachedAllow {
    until_ms: u64,
    /// The request id of the Jev allow that produced it; 0 when unknown.
    source: u128,
}

/// Who a session is, as the origin's identity positions declared it (docs/01 section 1.2).
/// The user and the organization are keyed hashes of their ids, so the gateway never keeps an
/// id; the role is its label. A kind the session has not shown is `None`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SessionIdentity {
    user: Option<Digest16>,
    org: Option<Digest16>,
    role: Option<String>,
}

/// Domains of the identity hashes: a user id and an organization id that happen to be equal
/// are different things and hash apart.
const USER_DOMAIN: &str = "identity.user";
const ORG_DOMAIN: &str = "identity.org";

/// Precomputed keyed hashes for one identity claim so `observe` can hash outside the site lock.
#[derive(Debug, Clone)]
pub(crate) struct PreparedClaim {
    pub(crate) role: IdentityRole,
    identity_digest: Option<Digest16>,
    role_label: Option<String>,
}

impl SessionIdentity {
    /// Precomputes the keyed digests and role label for each claim outside any lock.
    #[must_use]
    pub(crate) fn prepare_claims(
        key: &ContextKey,
        claims: &[(IdentityRole, &str)],
    ) -> Vec<PreparedClaim> {
        claims
            .iter()
            .map(|(kind, value)| {
                let (identity_digest, role_label) = match kind {
                    IdentityRole::User => (Some(key.mac(USER_DOMAIN, value.as_bytes())), None),
                    IdentityRole::Org => (Some(key.mac(ORG_DOMAIN, value.as_bytes())), None),
                    IdentityRole::Role => (None, role_label(value)),
                };
                PreparedClaim {
                    role: *kind,
                    identity_digest,
                    role_label,
                }
            })
            .collect()
    }

    /// Aggregates precomputed claims whose echoes were already filtered out.
    #[must_use]
    pub(crate) fn from_prepared(claims: &[PreparedClaim]) -> Self {
        let mut users = BTreeSet::new();
        let mut orgs = BTreeSet::new();
        let mut roles = BTreeSet::new();
        for claim in claims {
            match claim.role {
                IdentityRole::User => {
                    if let Some(digest) = claim.identity_digest {
                        users.insert(digest);
                    }
                }
                IdentityRole::Org => {
                    if let Some(digest) = claim.identity_digest {
                        orgs.insert(digest);
                    }
                }
                IdentityRole::Role => {
                    if let Some(label) = &claim.role_label {
                        roles.insert(label.clone());
                    }
                }
            }
        }
        Self {
            user: only(&users),
            org: only(&orgs),
            role: only(&roles),
        }
    }

    /// What one response declares: `claims` are its values at the site's identity positions,
    /// each with its kind. A kind counts only when its positions hold exactly one distinct value.
    /// A response that lists several ids declares none, because a list is not who the session is.
    #[must_use]
    pub fn declared(key: &ContextKey, claims: &[(IdentityRole, &str)]) -> Self {
        let mut users = BTreeSet::new();
        let mut orgs = BTreeSet::new();
        let mut roles = BTreeSet::new();
        for (kind, value) in claims {
            match kind {
                IdentityRole::User => {
                    users.insert(key.mac(USER_DOMAIN, value.as_bytes()));
                }
                IdentityRole::Org => {
                    orgs.insert(key.mac(ORG_DOMAIN, value.as_bytes()));
                }
                IdentityRole::Role => roles.extend(role_label(value)),
            }
        }
        Self {
            user: only(&users),
            org: only(&orgs),
            role: only(&roles),
        }
    }

    /// Takes over what `declared` says: a kind it declares replaces the session's, and a kind it
    /// does not declare is kept. An identity response is read on every call, so a switch of
    /// organization without a new login shows at once.
    pub fn update(&mut self, declared: &SessionIdentity) {
        if let Some(user) = declared.user {
            self.user = Some(user);
        }
        if let Some(org) = declared.org {
            self.org = Some(org);
        }
        if let Some(role) = &declared.role {
            self.role = Some(role.clone());
        }
    }

    /// Whether the session's declared role is an administrator's ([`ADMIN_ROLE`], docs/07 section
    /// 7.4.7). Only a declared role counts: a session that has shown none is not an administrator.
    #[must_use]
    pub fn is_admin(&self) -> bool {
        self.role.as_deref() == Some(ADMIN_ROLE)
    }

    /// The identity as a decision record carries it, or `None` while the session has shown none.
    #[must_use]
    pub fn tag(&self) -> Option<TraceIdentity> {
        (self.user.is_some() || self.org.is_some() || self.role.is_some()).then(|| TraceIdentity {
            user: self.user.as_ref().map(label),
            org: self.org.as_ref().map(label),
            role: self.role.clone(),
        })
    }

    /// The keyed digest of the session's declared organisation, if any.
    #[must_use]
    pub(crate) fn org_digest(&self) -> Option<Digest16> {
        self.org
    }

    /// The keyed digest of the session's declared user, if any.
    #[must_use]
    pub(crate) fn user_digest(&self) -> Option<Digest16> {
        self.user
    }

    /// Whether `value`, at a user-class position, is an id other than `user`.
    #[must_use]
    pub(crate) fn is_other_user_digest(
        user: Option<Digest16>,
        key: &ContextKey,
        value: &str,
    ) -> bool {
        user.is_some_and(|user| user != key.mac(USER_DOMAIN, value.as_bytes()))
    }

    /// Whether `value`, at a user-class position, is an id other than the session's own user
    /// (W6). Nothing is other while the session has shown no user, so a site without an identity
    /// position states no exposure.
    #[must_use]
    pub fn is_other_user(&self, key: &ContextKey, value: &str) -> bool {
        Self::is_other_user_digest(self.user, key, value)
    }
}

/// The one member of a set, or `None` when the set is empty or holds several.
fn only<T: Clone + Ord>(set: &BTreeSet<T>) -> Option<T> {
    if set.len() == 1 {
        set.iter().next().cloned()
    } else {
        None
    }
}

/// Everything remembered about one session.
#[derive(Debug)]
pub struct SessionContext {
    started_ms: u64,
    last_ms: u64,
    pub(crate) assets: HashMap<Digest16, u128>,
    pub(crate) styles: Option<Box<crate::engine::styles::Page>>,
    pub(crate) flows: crate::engine::flow::Flows,
    pub(crate) permissions: Option<Box<crate::engine::authorization::Permissions>>,
    /// Populated only for an authenticated session on a business AI site.
    pub(crate) business: Option<Box<crate::business::Evidence>>,
    pub(crate) pages: crate::actions::Pages,
    seen: HashMap<Digest16, Seen>,
    order: VecDeque<Digest16>,
    recent: VecDeque<Recent>,
    entries: Vec<EntryPass>,
    cache: HashMap<Digest16, CachedAllow>,
    /// Who the session is, as its identity responses declared it.
    identity: SessionIdentity,
    /// The login response this session took its values from, when its credential set it up.
    login: Option<u128>,
    /// Registered POST response that created this specific runtime context.
    /// This is a local audit reference, independent of JSON login learning.
    pub(crate) context_start: Option<u128>,
    /// Why the credential that set this session up took no login response's values.
    login_unbound: Option<LoginUnbound>,
    /// The source address group of the request or response that created the session, as a keyed
    /// hash (the address itself is not kept). It decides whose session goes when the table is full
    /// and whose Jev calls a session's calls are added to. The zero digest for a context that is
    /// not a table session. A later request from another address does not change it.
    origin: Digest16,
    /// The credentials the origin reissued to this session, oldest first (see
    /// [`ContextStore::add_alias`]). The credential that founded the context is its id, not an alias.
    aliases: Vec<Alias>,
    /// The key the session's Jev calls are counted under, besides each credential's own, once it
    /// has an alias: the budget key of the credential it had then. `None` while it has none, so
    /// the calls are counted under the requesting credential's key only.
    budget: Option<Digest16>,
}

/// One reissued credential of a context, as the keyed hash of its session key.
#[derive(Debug, Clone, Copy)]
struct Alias {
    id: Digest16,
    /// Whether a request has already arrived under it.
    used: bool,
}

impl SessionContext {
    fn new(now_ms: u64) -> Self {
        Self {
            started_ms: now_ms,
            last_ms: now_ms,
            assets: HashMap::new(),
            styles: None,
            flows: crate::engine::flow::Flows::default(),
            permissions: None,
            business: None,
            pages: crate::actions::Pages::default(),
            seen: HashMap::new(),
            order: VecDeque::new(),
            recent: VecDeque::new(),
            entries: Vec::new(),
            cache: HashMap::new(),
            identity: SessionIdentity::default(),
            login: None,
            context_start: None,
            login_unbound: None,
            origin: Digest16::default(),
            aliases: Vec::new(),
            budget: None,
        }
    }

    /// The key the session's Jev calls are counted under, besides each credential's own, once it
    /// has been reissued a credential.
    #[must_use]
    pub(crate) fn budget(&self) -> Option<Digest16> {
        self.budget
    }

    /// The login response this session took its values from, when its credential set it up.
    #[must_use]
    pub fn login_request(&self) -> Option<u128> {
        self.login
    }

    /// Why the credential that set this session up took no login response's values.
    #[must_use]
    pub fn login_unbound(&self) -> Option<LoginUnbound> {
        self.login_unbound
    }

    /// Who the session is, as its identity responses declared it.
    #[must_use]
    pub fn identity(&self) -> &SessionIdentity {
        &self.identity
    }

    /// A configured identity endpoint replaces each declared claim, including
    /// an absent or ambiguous value. Legacy sites keep incremental updates.
    pub(crate) fn refresh_identity(
        &mut self,
        claims: &[PreparedClaim],
        replace: &[IdentityRole],
    ) -> bool {
        let old = self.identity.clone();
        for kind in replace {
            match kind {
                IdentityRole::User => self.identity.user = None,
                IdentityRole::Role => self.identity.role = None,
                IdentityRole::Org => self.identity.org = None,
            }
        }
        self.identity
            .update(&SessionIdentity::from_prepared(claims));
        self.identity_changed(&old, true)
    }

    pub(crate) fn role(&self) -> Option<&str> {
        self.identity.role.as_deref()
    }

    /// Records what a successful response declares about the session (W1). `claims` are its
    /// values at the site's identity positions, with any echoes of the request already removed.
    pub fn declare_identity(&mut self, key: &ContextKey, claims: &[(IdentityRole, &str)]) {
        self.merge_identity(&SessionIdentity::declared(key, claims), false);
    }

    /// Records precomputed identity claims without computing HMACs inside the lock.
    pub(crate) fn declare_identity_prepared(&mut self, claims: &[PreparedClaim]) {
        self.merge_identity(&SessionIdentity::from_prepared(claims), true);
    }

    fn merge_identity(&mut self, claims: &SessionIdentity, observing: bool) {
        if self.business.is_none() {
            self.identity.update(claims);
            return;
        }
        let old = self.identity.clone();
        self.identity.update(claims);
        self.identity_changed(&old, observing);
    }

    // Compare the final set of claims, including an explicitly cleared role.
    // Invalidate at the change itself so A -> B -> A cannot reuse an A snapshot.
    fn identity_changed(&mut self, old: &SessionIdentity, observing: bool) -> bool {
        let changed = self.identity != *old;
        if changed && let Some(evidence) = &mut self.business {
            evidence.retire(observing);
        }
        changed
    }

    /// Seconds since the session was first seen.
    #[must_use]
    pub fn age_seconds(&self, now_ms: u64) -> u64 {
        now_ms.saturating_sub(self.started_ms) / 1000
    }

    /// What is known about `value`, if anything.
    #[must_use]
    pub fn lookup(&self, key: &ContextKey, value: &str) -> Option<&Seen> {
        self.seen.get(&key.mac("value", value.as_bytes()))
    }

    /// What is known about a value whose keyed `digest` was already computed.
    #[must_use]
    pub(crate) fn lookup_digest(&self, digest: &Digest16) -> Option<&Seen> {
        self.seen.get(digest)
    }

    /// Records the values of a successful response (with any echoes of the
    /// request already removed) and returns how many of them the session had
    /// not seen before.
    pub fn remember(
        &mut self,
        key: &ContextKey,
        source: &Source<'_>,
        values: &[ResponseValue],
    ) -> usize {
        let mut new = 0;
        for value in values {
            let digest = key.mac("value", value.value.as_bytes());
            let origin = Origin {
                field: value.field.clone(),
                at: value.at.clone(),
                request: source.request.to_owned(),
                shown: source.shown.map(str::to_owned),
                request_id: source.request_id,
                at_ms: source.at_ms,
                seen_org: source.org.or(self.identity.org),
            };
            if self.learn(digest, origin) {
                new += 1;
            }
        }
        new
    }

    /// Records response values whose keyed `digests` were computed outside the lock.
    pub(crate) fn remember_digests(
        &mut self,
        source: &Source<'_>,
        values: &[ResponseValue],
        digests: &[Digest16],
    ) -> usize {
        let mut new = 0;
        for (value, &digest) in values.iter().zip(digests) {
            let origin = Origin {
                field: value.field.clone(),
                at: value.at.clone(),
                request: source.request.to_owned(),
                shown: source.shown.map(str::to_owned),
                request_id: source.request_id,
                at_ms: source.at_ms,
                seen_org: source.org.or(self.identity.org),
            };
            if self.learn(digest, origin) {
                new += 1;
            }
        }
        new
    }

    /// Learns one value under `origin`; a value it has seen gains the origin.
    /// Returns whether the value is new to the session.
    fn learn(&mut self, digest: Digest16, origin: Origin) -> bool {
        if let Some(seen) = self.seen.get_mut(&digest) {
            seen.note(origin);
            return false;
        }
        if self.order.len() >= SEEN_MAX
            && let Some(oldest) = self.order.pop_front()
        {
            self.seen.remove(&oldest);
        }
        self.seen.insert(
            digest,
            Seen {
                origins: vec![origin],
            },
        );
        self.order.push_back(digest);
        true
    }

    /// Takes the values, identity and operation evidence of the login that set this session up (docs/01
    /// section 1.7). The credential is not a value of the session, so it is left out. Each value
    /// shows the login response as its source.
    fn take_login(&mut self, credential: &Digest16, login: HeldLogin) {
        self.login = Some(login.request_id);
        self.identity.update(&login.identity);
        // The original response time determines expiry, even if binding took several minutes.
        if let Some(evidence) = login.business {
            evidence.publish(self);
        }
        for value in login.values {
            if value.digest == *credential {
                continue;
            }
            let origin = Origin {
                field: value.field,
                at: value.at,
                request: LOGIN_SOURCE.to_owned(),
                shown: None,
                request_id: login.request_id,
                at_ms: login.at_ms,
                seen_org: self.identity.org,
            };
            self.learn(value.digest, origin);
        }
    }

    /// Records why the credential that set this session up took no login response.
    fn refuse_login(&mut self, reason: LoginUnbound) {
        self.login_unbound = Some(reason);
    }

    /// Appends one request to the recent list.
    pub fn record_request(&mut self, recent: Recent) {
        if self.recent.len() == RECENT_MAX {
            self.recent.pop_front();
        }
        self.recent.push_back(recent);
    }

    /// The last `limit` requests, oldest first.
    #[must_use]
    pub fn recent(&self, limit: usize) -> Vec<&Recent> {
        let skip = self.recent.len().saturating_sub(limit);
        self.recent.iter().skip(skip).collect()
    }

    /// Notes that the session reached an entry path. Returns `true` the first
    /// time the session passes it.
    pub fn pass_entry(&mut self, path: &str, at_ms: u64, request_id: u128) -> bool {
        if self.entries.len() >= ENTRIES_MAX || self.entries.iter().any(|known| known.path == path)
        {
            return false;
        }
        self.entries.push(EntryPass {
            path: path.to_owned(),
            at_ms,
            request_id,
        });
        true
    }

    /// Entry paths reached so far, in the order first reached.
    #[must_use]
    pub fn entries_passed(&self) -> &[EntryPass] {
        &self.entries
    }

    /// The request id of the Jev allow that `cache_key` reuses, while that
    /// judgement is within its window. `Some(0)` when that request's id is
    /// unknown.
    #[must_use]
    pub fn cached_allow(&self, cache_key: &Digest16, now_ms: u64) -> Option<u128> {
        self.cache
            .get(cache_key)
            .filter(|entry| entry.until_ms > now_ms)
            .map(|entry| entry.source)
    }

    /// Remembers a positive judgement from request `source` for `ttl_ms`.
    /// Entries keep the time they were written with, so a later change of the
    /// site's cache time does not shorten or extend them.
    pub fn cache_allow(&mut self, cache_key: Digest16, now_ms: u64, ttl_ms: u64, source: u128) {
        if self.cache.len() >= CACHE_MAX {
            self.cache.retain(|_, entry| entry.until_ms > now_ms);
            if self.cache.len() >= CACHE_MAX {
                self.cache.clear();
            }
        }
        self.cache.insert(
            cache_key,
            CachedAllow {
                until_ms: now_ms + ttl_ms,
                source,
            },
        );
    }

    /// Number of remembered values.
    #[must_use]
    pub fn seen_len(&self) -> usize {
        self.seen.len()
    }
}

/// One value of a held login response: its keyed hash, where it appeared, and whether it is long
/// enough to be a credential. No text is kept (docs/01 section 1.7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldValue {
    /// The keyed hash of the value, keyed the way [`SessionContext`] keys its values.
    pub digest: Digest16,
    /// The field it appeared under.
    pub field: String,
    /// Its position in the response (see [`ResponseValue::at`]).
    pub at: String,
    /// Whether it is at least [`LOGIN_CREDENTIAL_CHARS`] characters long.
    pub candidate: bool,
}

/// A JSON login response held for the credential it issues.
struct HeldLogin {
    /// The site whose login this is. Only a credential of the same site takes it: the values and
    /// the identity of a login belong to the site that answered it.
    site: String,
    request_id: u128,
    at_ms: u64,
    values: Vec<HeldValue>,
    /// The keyed hashes of its long credential candidates (see
    /// [`ResponseFacts::credentials`](crate::values::ResponseFacts::credentials)). They are no
    /// values: the credential that takes the login is not learned, and the rest go with the login.
    credentials: Vec<Digest16>,
    /// The identity the response declares, in the form the session keeps it: keyed hashes and
    /// role labels only, with the values the request sent left out.
    identity: SessionIdentity,
    /// Parsed, keyed facts awaiting a unique credential match in this policy scope.
    business: Option<crate::business::OriginEvidence>,
}

impl std::fmt::Debug for HeldLogin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HeldLogin")
            .field("request_id", &self.request_id)
            .field("at_ms", &self.at_ms)
            .field("weight", &self.weight())
            .finish_non_exhaustive()
    }
}

impl HeldLogin {
    /// What the login counts for under [`HELD_VALUES_MAX`]: its values and its long candidates.
    fn weight(&self) -> usize {
        self.values.len() + self.credentials.len()
    }
}

/// The held login responses, oldest first. Memory only: a restart loses them.
#[derive(Debug, Default)]
struct HeldLogins {
    logins: VecDeque<HeldLogin>,
    /// The weight of all the held logins together, kept under [`HELD_VALUES_MAX`].
    values: usize,
}

impl HeldLogins {
    fn hold(&mut self, login: HeldLogin) {
        let weight = login.weight();
        if weight > HELD_VALUES_MAX {
            return;
        }
        while !self.logins.is_empty()
            && (self.logins.len() >= HELD_LOGINS_MAX || self.values + weight > HELD_VALUES_MAX)
        {
            self.forget_oldest();
        }
        self.values += weight;
        self.logins.push_back(login);
    }

    fn forget_oldest(&mut self) {
        if let Some(oldest) = self.logins.pop_front() {
            self.values -= oldest.weight();
        }
    }

    /// Whether a single live held login of `site` offers `token` as a candidate.
    fn has_claimable(&self, site: &str, token: &Digest16, now_ms: u64) -> bool {
        self.logins
            .iter()
            .filter(|login| {
                now_ms.saturating_sub(login.at_ms) <= HELD_LOGIN_MS && carries(login, site, token)
            })
            .take(2)
            .count()
            == 1
    }

    /// Takes the one live held login of `site` that offers `token` as a candidate. Two live ones
    /// make the credential ambiguous; when none is live but one has expired, the credential is
    /// expired. Otherwise no held login offers it.
    fn claim(
        &mut self,
        site: &str,
        token: &Digest16,
        now_ms: u64,
    ) -> Result<HeldLogin, LoginUnbound> {
        let live: Vec<usize> = self
            .logins
            .iter()
            .enumerate()
            .filter(|(_, login)| {
                now_ms.saturating_sub(login.at_ms) <= HELD_LOGIN_MS && carries(login, site, token)
            })
            .map(|(index, _)| index)
            .collect();
        match live.as_slice() {
            [index] => {
                let login = self.logins.remove(*index).ok_or(LoginUnbound::Unmatched)?;
                self.values -= login.weight();
                Ok(login)
            }
            [] if self.logins.iter().any(|login| carries(login, site, token)) => {
                Err(LoginUnbound::Expired)
            }
            [] => Err(LoginUnbound::Unmatched),
            _ => Err(LoginUnbound::Ambiguous),
        }
    }
}

/// Whether a held login of `site` offers `token` as a candidate credential: a short candidate
/// value, or a long one.
fn carries(login: &HeldLogin, site: &str, token: &Digest16) -> bool {
    login.site == site
        && (login.credentials.contains(token)
            || login
                .values
                .iter()
                .any(|value| value.candidate && value.digest == *token))
}

/// Takes one session out of the count of `origin`.
fn forget_origin(origins: &mut HashMap<Digest16, usize>, origin: &Digest16) {
    if let Some(count) = origins.get_mut(origin) {
        *count = count.saturating_sub(1);
        if *count == 0 {
            origins.remove(origin);
        }
    }
}

/// Accumulates a per-origin session count delta for the judge's global origin table.
fn note_origin_delta(deltas: &mut HashMap<Digest16, isize>, origin: Digest16, delta: isize) {
    let entry = deltas.entry(origin).or_insert(0);
    *entry += delta;
    if *entry == 0 {
        deltas.remove(&origin);
    }
}

/// All sessions of one gateway process, and the JSON login responses held for their credentials.
#[derive(Debug, Default)]
pub struct ContextStore {
    sessions: HashMap<Digest16, SessionContext>,
    /// How many of `sessions` each origin created, kept with the table so that choosing whom to
    /// evict does not have to count them (see [`ContextStore::make_room`]).
    origins: HashMap<Digest16, usize>,
    /// Unsynced changes to `origins` since the previous [`ContextStore::take_origin_deltas`].
    origin_deltas: HashMap<Digest16, isize>,
    held: HeldLogins,
    /// Reissued credential to the id of the context it belongs to. Each context lists its own
    /// (`SessionContext::aliases`); every removal of a context takes its entries out.
    aliases: HashMap<Digest16, Digest16>,
}

/// The context a credential's session key names (see [`ContextStore::resolve`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Resolved {
    /// The id of the context.
    pub id: Digest16,
    /// The credential is an alias and this is the first request to arrive under it.
    pub first_use: bool,
}

impl ContextStore {
    /// An empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The session for `id`, created when absent, and recorded as created from the address group
    /// `origin`. Expired sessions are replaced by fresh ones. When the table is full the session
    /// that goes belongs to the origin with the most sessions (see [`ContextStore::make_room`]).
    pub fn session(&mut self, id: Digest16, origin: Digest16, now_ms: u64) -> &mut SessionContext {
        if self
            .sessions
            .get(&id)
            .is_some_and(|session| now_ms.saturating_sub(session.last_ms) > IDLE_MAX_MS)
        {
            self.remove_session(&id);
        }
        if !self.sessions.contains_key(&id) && self.sessions.len() >= SESSIONS_MAX {
            self.make_room(now_ms);
        }
        if !self.sessions.contains_key(&id) {
            // A key that names a context is not an alias of another one.
            self.drop_alias(&id);
        }
        let session = match self.sessions.entry(id) {
            Entry::Occupied(slot) => slot.into_mut(),
            Entry::Vacant(slot) => {
                *self.origins.entry(origin).or_insert(0) += 1;
                note_origin_delta(&mut self.origin_deltas, origin, 1);
                let mut session = SessionContext::new(now_ms);
                session.origin = origin;
                slot.insert(session)
            }
        };
        session.last_ms = now_ms;
        session
    }

    /// Takes the session `id` out of the table, and out of the count of its origin. Its aliases go
    /// with it.
    pub(crate) fn remove_session(&mut self, id: &Digest16) {
        if let Some(session) = self.sessions.remove(id) {
            forget_origin(&mut self.origins, &session.origin);
            note_origin_delta(&mut self.origin_deltas, session.origin, -1);
            for alias in &session.aliases {
                self.aliases.remove(&alias.id);
            }
        }
    }

    /// Takes `alias` out of the alias table and out of the list of the context that held it.
    fn drop_alias(&mut self, alias: &Digest16) {
        if let Some(owner) = self.aliases.remove(alias)
            && let Some(context) = self.sessions.get_mut(&owner)
        {
            context.aliases.retain(|held| held.id != *alias);
        }
    }

    /// Maps the session key of a request's credential to the context it belongs to: the context it
    /// names, or the one it was reissued into. A stale alias (its context is gone or idle) is
    /// dropped and names nothing. The first request to arrive under an alias is told so, once.
    pub fn resolve(&mut self, id: Digest16, now_ms: u64) -> Option<Resolved> {
        if self.contains(&id, now_ms) {
            return Some(Resolved {
                id,
                first_use: false,
            });
        }
        let owner = *self.aliases.get(&id)?;
        if !self.contains(&owner, now_ms) {
            self.drop_alias(&id);
            return None;
        }
        let context = self.sessions.get_mut(&owner)?;
        let mut first_use = false;
        if let Some(alias) = context.aliases.iter_mut().find(|alias| alias.id == id) {
            first_use = !alias.used;
            alias.used = true;
        }
        Some(Resolved {
            id: owner,
            first_use,
        })
    }

    /// The id of the live context a credential's session key belongs to, without marking an alias
    /// as used.
    #[must_use]
    pub fn owner_of(&self, id: &Digest16, now_ms: u64) -> Option<Digest16> {
        if self.contains(id, now_ms) {
            return Some(*id);
        }
        self.aliases
            .get(id)
            .copied()
            .filter(|owner| self.contains(owner, now_ms))
    }

    /// The keyed digest of the user the live context `id` declared, if any; nothing is marked active.
    #[must_use]
    pub(crate) fn user_of(&self, id: &Digest16, now_ms: u64) -> Option<Digest16> {
        self.sessions
            .get(id)
            .filter(|session| now_ms.saturating_sub(session.last_ms) <= IDLE_MAX_MS)
            .and_then(|session| session.identity.user_digest())
    }

    /// Makes `alias` another key of the live context `context`. Nothing happens unless the key has
    /// no owner (neither a live context nor a live context's alias), so a credential another
    /// session holds is never taken over. From now on the context counts its Jev calls under
    /// `budget` as well as under each credential's own key, unless it has one already. At
    /// [`ALIASES_MAX`] aliases the oldest goes.
    pub fn add_alias(
        &mut self,
        context: Digest16,
        alias: Digest16,
        budget: Digest16,
        now_ms: u64,
    ) -> bool {
        if alias == context
            || !self.contains(&context, now_ms)
            || self.owner_of(&alias, now_ms).is_some()
        {
            return false;
        }
        // What is left under the key is stale: an idle context or an alias of one.
        self.remove_session(&alias);
        self.drop_alias(&alias);
        let Some(held) = self.sessions.get_mut(&context) else {
            return false;
        };
        held.budget.get_or_insert(budget);
        held.aliases.push(Alias {
            id: alias,
            used: false,
        });
        self.aliases.insert(alias, context);
        if held.aliases.len() > ALIASES_MAX {
            let oldest = held.aliases.remove(0);
            self.aliases.remove(&oldest.id);
        }
        true
    }

    /// Takes `alias` out of the live context that holds it, when it is not the one `except`.
    /// Returns whether it did: the key was an alias of another context.
    pub fn take_alias_from_other(
        &mut self,
        alias: &Digest16,
        except: Digest16,
        now_ms: u64,
    ) -> bool {
        let Some(owner) = self.aliases.get(alias).copied() else {
            return false;
        };
        if owner == except || !self.contains(&owner, now_ms) {
            return false;
        }
        self.drop_alias(alias);
        true
    }

    /// Drops idle sessions and updates per-origin counts.
    pub(crate) fn prune_expired(&mut self, now_ms: u64) {
        let origins = &mut self.origins;
        let deltas = &mut self.origin_deltas;
        let aliases = &mut self.aliases;
        self.sessions.retain(|_, session| {
            let live = now_ms.saturating_sub(session.last_ms) <= IDLE_MAX_MS;
            if !live {
                forget_origin(origins, &session.origin);
                note_origin_delta(deltas, session.origin, -1);
                for alias in &session.aliases {
                    aliases.remove(&alias.id);
                }
            }
            live
        });
    }

    /// Whether any per-origin counts changed since the last [`ContextStore::take_origin_deltas`].
    #[must_use]
    pub(crate) fn has_origin_deltas(&self) -> bool {
        !self.origin_deltas.is_empty()
    }

    /// Drains pending per-origin session count deltas since the previous drain.
    pub(crate) fn take_origin_deltas(&mut self) -> HashMap<Digest16, isize> {
        std::mem::take(&mut self.origin_deltas)
    }

    /// The least recently active `(last_ms, id)` in this store among origins matching `tied`
    /// (or any origin when `most <= 1`).
    #[must_use]
    pub(crate) fn oldest_session_for(
        &self,
        most: usize,
        tied: &HashSet<Digest16>,
    ) -> Option<(u64, Digest16)> {
        self.oldest_candidate(|origin| most <= 1 || tied.contains(origin))
    }

    /// Whether `site` currently holds a single live login matching `token`.
    #[must_use]
    pub(crate) fn has_claimable_login(&self, site: &str, token: &Digest16, now_ms: u64) -> bool {
        self.held.has_claimable(site, token, now_ms)
    }

    /// Frees one place in a full table. Expired sessions go first. When that is not enough, the
    /// session that goes is the least recently active one of the origin that has the most
    /// sessions; of origins with as many, the one that holds the least recently active session of
    /// the table. One address that makes any number of sessions therefore only pushes out its own,
    /// and a session of another address goes only when that address has as many as the largest.
    /// When every session has the same origin this is the table's least recently active session.
    /// It is one pass over the table, as it was when the least recently active session of the whole
    /// table went.
    pub(crate) fn make_room(&mut self, now_ms: u64) {
        self.prune_expired(now_ms);
        if self.sessions.len() < SESSIONS_MAX {
            return;
        }
        let most = self.origins.values().copied().max().unwrap_or(0);
        let victim = if most <= 1 {
            // One session each: every origin is as large as the largest.
            self.oldest_session(|_| true)
        } else {
            let largest: Vec<Digest16> = self
                .origins
                .iter()
                .filter(|(_, count)| **count == most)
                .map(|(origin, _)| *origin)
                .collect();
            if let [only] = largest.as_slice() {
                self.oldest_session(|origin| origin == only)
            } else {
                let tied: HashSet<Digest16> = largest.into_iter().collect();
                self.oldest_session(|origin| tied.contains(origin))
            }
        };
        if let Some(victim) = victim {
            self.remove_session(&victim);
        }
    }

    /// The least recently active session whose origin `wanted` accepts. The session id is the
    /// last tie-break, so the choice does not depend on the map's order.
    fn oldest_session(&self, wanted: impl Fn(&Digest16) -> bool) -> Option<Digest16> {
        self.oldest_candidate(wanted).map(|(_, id)| id)
    }

    fn oldest_candidate(&self, wanted: impl Fn(&Digest16) -> bool) -> Option<(u64, Digest16)> {
        let mut oldest: Option<(u64, Digest16)> = None;
        for (id, session) in &self.sessions {
            // Most sessions are younger than the best so far: say so before anything else.
            if oldest.is_some_and(|(last_ms, _)| session.last_ms > last_ms) {
                continue;
            }
            let candidate = (session.last_ms, *id);
            if oldest.is_none_or(|best| candidate < best) && wanted(&session.origin) {
                oldest = Some(candidate);
            }
        }
        oldest
    }

    /// The origin the live session `id` was created from, or `None` when there is no such session.
    #[must_use]
    pub fn origin_of(&self, id: &Digest16, now_ms: u64) -> Option<Digest16> {
        self.sessions
            .get(id)
            .filter(|session| now_ms.saturating_sub(session.last_ms) <= IDLE_MAX_MS)
            .map(|session| session.origin)
    }

    /// The live session for `id`, marked as active now, or `None`: nothing is created.
    pub fn existing(&mut self, id: Digest16, now_ms: u64) -> Option<&mut SessionContext> {
        let session = self
            .sessions
            .get_mut(&id)
            .filter(|session| now_ms.saturating_sub(session.last_ms) <= IDLE_MAX_MS)?;
        session.last_ms = now_ms;
        Some(session)
    }

    /// Whether a live session exists for `id`.
    #[must_use]
    pub fn contains(&self, id: &Digest16, now_ms: u64) -> bool {
        self.sessions
            .get(id)
            .is_some_and(|session| now_ms.saturating_sub(session.last_ms) <= IDLE_MAX_MS)
    }

    /// Holds a JSON login response of `site` until the credential it issues starts a session (docs/01
    /// section 1.7). Only the keyed hashes and field names of its values are kept, the keyed hashes
    /// of its long credential candidates, and the identity it declares in the same keyed form.
    pub fn hold_login(
        &mut self,
        site: &str,
        request_id: u128,
        at_ms: u64,
        values: Vec<HeldValue>,
        credentials: Vec<Digest16>,
        identity: SessionIdentity,
    ) {
        self.hold_login_with_evidence(
            site,
            request_id,
            at_ms,
            (values, credentials, identity),
            None,
        );
    }

    pub(crate) fn hold_login_with_evidence(
        &mut self,
        site: &str,
        request_id: u128,
        at_ms: u64,
        (values, credentials, identity): (Vec<HeldValue>, Vec<Digest16>, SessionIdentity),
        business: Option<crate::business::OriginEvidence>,
    ) {
        self.held.hold(HeldLogin {
            site: site.to_owned(),
            request_id,
            at_ms,
            values,
            credentials,
            identity,
            business,
        });
    }

    /// Starts the session `id` of `site`, created from the address group `origin`, for a credential
    /// that no live session holds, taking the values of the held login of that site that issued it
    /// (docs/01 section 1.7). `token` is the keyed hash of the credential's text. A live session is
    /// left as it is.
    pub fn start_session(
        &mut self,
        site: &str,
        id: Digest16,
        origin: Digest16,
        token: Digest16,
        now_ms: u64,
    ) {
        if self.contains(&id, now_ms) {
            return;
        }
        let claim = self.held.claim(site, &token, now_ms);
        let session = self.session(id, origin, now_ms);
        match claim {
            Ok(login) => session.take_login(&token, login),
            Err(reason) => session.refuse_login(reason),
        }
    }

    /// Starts the session `id` of `site` from the held login that issued its credential, as
    /// [`ContextStore::start_session`] does, but only then: the login response is the origin's
    /// word that the credential is real. When no held login can start it, nothing is created and
    /// the reason is returned. `None` when the session is live or was started.
    pub fn start_from_login(
        &mut self,
        site: &str,
        id: Digest16,
        origin: Digest16,
        token: Digest16,
        now_ms: u64,
    ) -> Option<LoginUnbound> {
        if self.contains(&id, now_ms) {
            return None;
        }
        match self.held.claim(site, &token, now_ms) {
            Ok(login) => {
                self.session(id, origin, now_ms).take_login(&token, login);
                None
            }
            Err(reason) => Some(reason),
        }
    }

    /// Number of sessions held.
    #[must_use]
    pub fn len(&self) -> usize {
        self.sessions.len()
    }

    /// The sessions the per-origin counts add up to: always [`ContextStore::len`].
    #[cfg(test)]
    fn counted(&self) -> usize {
        self.origins.values().sum()
    }

    /// Whether no session is held.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.sessions.is_empty()
    }
}

#[cfg(test)]
mod tests {
    /// The site the held logins below belong to.
    const SITE: &str = "juice";

    /// The address group the sessions of the tests below were created from, unless a test is
    /// about origins.
    const HOME: Digest16 = [1; 16];

    /// The use of a value as the engine makes it: a path value carries the index
    /// of its segment.
    fn used<'a>(value: &'a str, path: &'a str, key: Option<&'a str>) -> Used<'a> {
        let segment = key.is_none().then(|| {
            path.split('/')
                .filter(|part| !part.is_empty())
                .position(|part| part == value)
        });
        Used {
            value,
            path,
            key,
            segment: segment.flatten(),
        }
    }

    use super::*;

    fn key() -> ContextKey {
        ContextKey::new(vec![7; 32])
    }

    fn at(request: &str) -> Source<'_> {
        Source {
            request,
            shown: None,
            request_id: 0,
            at_ms: 0,
            org: None,
        }
    }

    fn response(field: &str, value: &str) -> ResponseValue {
        ResponseValue {
            at: field.to_owned(),
            field: field.to_owned(),
            value: value.to_owned(),
        }
    }

    #[test]
    fn hmac_matches_rfc_4231_case_2() {
        let mac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        let hex = mac.iter().fold(String::new(), |mut text, byte| {
            let _ = write!(text, "{byte:02x}");
            text
        });
        assert_eq!(
            hex,
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn mac_separates_domains_and_keys() {
        let a = key();
        assert_ne!(a.mac("value", b"x"), a.mac("session", b"x"));
        assert_ne!(
            a.mac("value", b"x"),
            ContextKey::new(vec![8; 32]).mac("value", b"x")
        );
        assert_eq!(a.mac("value", b"x"), a.mac("value", b"x"));
        // Keys longer than the SHA-256 block size (64 bytes) match raw HMAC-SHA256.
        let long_secret = vec![0x42; 80];
        let long_key = ContextKey::new(long_secret.clone());
        let expected = hmac_sha256(&long_secret, b"value\0hello");
        assert_eq!(long_key.mac("value", b"hello"), expected[..16]);
    }

    /// The id of the `n`th session, and the address group of the `n`th address, of the tests
    /// that fill the table.
    fn session_id(n: u32) -> Digest16 {
        key().mac("session", &n.to_be_bytes())
    }

    fn address(n: u32) -> Digest16 {
        key().mac("address-group", &n.to_be_bytes())
    }

    /// The size of a full table, as the number the tests count sessions with.
    fn table() -> u32 {
        u32::try_from(SESSIONS_MAX).unwrap()
    }

    /// Whether the live table holds all the sessions of these ids.
    fn all_present(store: &ContextStore, ids: impl Iterator<Item = u32>, now_ms: u64) -> bool {
        ids.into_iter()
            .all(|n| store.contains(&session_id(n), now_ms))
    }

    #[test]
    fn a_full_table_pushes_out_the_largest_address_not_the_oldest_session() {
        let mut store = ContextStore::new();
        // 1,000 addresses with one session each, all active before anything else.
        for n in 0..1_000 {
            store.session(session_id(n), address(n), u64::from(n));
        }
        // One address fills the rest of the table, then keeps making sessions.
        let attacker = address(1_000_000);
        for n in 0..19_000 {
            store.session(session_id(10_000 + n), attacker, 10_000 + u64::from(n));
        }
        assert_eq!(store.len(), SESSIONS_MAX);
        assert_eq!(store.counted(), SESSIONS_MAX);
        for n in 0..5_000 {
            store.session(session_id(100_000 + n), attacker, 100_000 + u64::from(n));
        }
        assert_eq!(store.len(), SESSIONS_MAX);
        assert_eq!(store.counted(), SESSIONS_MAX);
        assert!(
            all_present(&store, 0..1_000, 200_000),
            "the sessions of the other addresses are all still there"
        );
        // Its own oldest ones are what went.
        assert!(!store.contains(&session_id(10_000), 200_000));
        assert!(store.contains(&session_id(100_000 + 4_999), 200_000));
    }

    #[test]
    fn the_smallest_address_survives_while_two_large_ones_compete() {
        let mut store = ContextStore::new();
        let (big, other, small) = (address(1), address(2), address(3));
        for n in 0..50 {
            store.session(session_id(n), small, u64::from(n));
        }
        for n in 0..10_000 {
            store.session(session_id(1_000 + n), big, 1_000 + u64::from(n));
        }
        for n in 0..9_950 {
            store.session(session_id(100_000 + n), other, 100_000 + u64::from(n));
        }
        assert_eq!(store.len(), SESSIONS_MAX);
        assert_eq!(store.counted(), SESSIONS_MAX);
        for n in 0..2_000 {
            store.session(session_id(200_000 + n), big, 200_000 + u64::from(n));
            store.session(session_id(300_000 + n), other, 300_000 + u64::from(n));
        }
        assert_eq!(store.len(), SESSIONS_MAX);
        assert_eq!(store.counted(), SESSIONS_MAX);
        assert!(all_present(&store, 0..50, 400_000));
    }

    #[test]
    fn with_one_address_for_every_session_the_least_recently_active_goes() {
        let mut store = ContextStore::new();
        for n in 0..table() {
            store.session(session_id(n), HOME, u64::from(n));
        }
        // The oldest session is used again, so the next oldest is now the one that goes.
        assert!(store.existing(session_id(0), 50_000).is_some());
        store.session(session_id(1_000_000), HOME, 60_000);
        assert_eq!(store.len(), SESSIONS_MAX);
        assert_eq!(store.counted(), SESSIONS_MAX);
        assert!(store.contains(&session_id(0), 60_000));
        assert!(!store.contains(&session_id(1), 60_000));
        assert!(store.contains(&session_id(2), 60_000));
    }

    #[test]
    fn of_two_equally_large_addresses_the_one_with_the_oldest_session_loses_one() {
        let mut store = ContextStore::new();
        let (first, second) = (address(1), address(2));
        // `second` holds the oldest session of the table; both hold half of it.
        for n in 0..(table() / 2) {
            store.session(session_id(n), second, 10 + u64::from(n));
            store.session(session_id(100_000 + n), first, 11 + u64::from(n));
        }
        store.session(session_id(1_000_000), address(3), 500_000);
        assert_eq!(store.len(), SESSIONS_MAX);
        assert_eq!(store.counted(), SESSIONS_MAX);
        assert!(!store.contains(&session_id(0), 500_000));
        assert!(store.contains(&session_id(100_000), 500_000));
        // `second` has one session less now, so `first` is the largest and loses its oldest.
        store.session(session_id(1_000_001), address(3), 500_001);
        assert!(!store.contains(&session_id(100_000), 500_001));
        assert!(store.contains(&session_id(1), 500_001));
    }

    #[test]
    fn expired_sessions_go_before_any_live_one_and_the_counts_follow() {
        let mut store = ContextStore::new();
        let (old, young) = (address(1), address(2));
        // 100 sessions that will have been idle for a day, and the rest of the table, all `young`.
        for n in 0..100 {
            store.session(session_id(n), old, 0);
        }
        for n in 0..(table() - 100) {
            store.session(session_id(1_000 + n), young, 10 + u64::from(n));
        }
        assert_eq!(store.len(), SESSIONS_MAX);
        let now = IDLE_MAX_MS + 5;
        store.session(session_id(900_000), address(3), now);
        assert_eq!(store.len(), SESSIONS_MAX - 100 + 1);
        assert_eq!(store.counted(), store.len());
        assert!(all_present(&store, 1_000..1_000 + 10, now));
        // An expired session that is asked for again starts over, and is counted once.
        store.session(session_id(1_000), young, now + 1);
        store.session(session_id(1_000), address(4), now + 2);
        assert_eq!(store.len(), SESSIONS_MAX - 100 + 1);
        assert_eq!(store.counted(), store.len());
    }

    #[test]
    fn a_session_keeps_the_origin_that_created_it() {
        let mut store = ContextStore::new();
        let id = session_id(1);
        store.session(id, address(1), 1);
        store.session(id, address(2), 2);
        assert_eq!(store.origin_of(&id, 2), Some(address(1)));
        // Once it has expired a new session starts under the origin of the request that finds it.
        store.session(id, address(2), IDLE_MAX_MS + 10);
        assert_eq!(store.origin_of(&id, IDLE_MAX_MS + 10), Some(address(2)));
        assert_eq!(store.origin_of(&session_id(9), 2), None);
    }

    #[test]
    fn remembered_values_are_found_with_origins() {
        let key = key();
        let mut store = ContextStore::new();
        let id = key.mac("session", b"cookie");
        let session = store.session(id, HOME, 0);
        session.remember(
            &key,
            &at("GET /api/patients"),
            &[response("id", "7"), response("age", "8")],
        );
        let seen = session.lookup(&key, "7").unwrap();
        assert_eq!(seen.origins[0].field, "id");
        assert!(seen.is_specific(used("7", "/api/patients/7", None), &Rules::default()));
        assert!(
            !session
                .lookup(&key, "8")
                .unwrap()
                .is_specific(used("8", "/api/patients/8", None), &Rules::default())
        );
        assert!(session.lookup(&key, "9").is_none());
    }

    #[test]
    fn the_field_name_decides_the_kind_and_the_best_origin_comes_last() {
        let key = key();
        let mut store = ContextStore::new();
        let session = store.session(key.mac("session", b"cookie"), HOME, 0);
        session.remember(
            &key,
            &at("GET /rest/products/search"),
            &[response("id", "1")],
        );
        session.remember(&key, &at("GET /api/Deliverys"), &[response("id", "1")]);
        session.remember(
            &key,
            &at("GET /api/Quantitys/"),
            &[response("quantity", "1")],
        );
        let seen = session.lookup(&key, "1").unwrap();
        assert!(seen.is_specific(
            used("1", "/rest/basket/22/checkout", Some("deliveryMethodId")),
            &Rules::default()
        ));
        assert!(!seen.is_specific(
            used("1", "/rest/basket/22/checkout", Some("couponId")),
            &Rules::default()
        ));
        assert!(seen.is_specific(
            used("1", "/api/BasketItems/", Some("ProductId")),
            &Rules::default()
        ));
        let ranked = seen.ranked(
            used("1", "/api/BasketItems/", Some("ProductId")),
            &Rules::default(),
        );
        assert_eq!(ranked.last().unwrap().request, "GET /rest/products/search");
        assert_eq!(ranked[0].field, "quantity");
    }

    #[test]
    fn a_payment_id_is_a_card_the_list_showed() {
        let key = key();
        let mut store = ContextStore::new();
        let session = store.session(key.mac("session", b"cookie"), HOME, 0);
        session.remember(&key, &at("GET /api/Cards"), &[response("id", "7")]);
        let seen = session.lookup(&key, "7").unwrap();
        assert!(seen.is_specific(
            used("7", "/rest/basket/22/checkout", Some("paymentId")),
            &Rules::default()
        ));
        assert!(!seen.is_specific(
            used("7", "/rest/basket/22/checkout", Some("addressId")),
            &Rules::default()
        ));
    }

    #[test]
    fn a_kind_word_inside_another_word_is_a_different_kind() {
        let key = key();
        let mut store = ContextStore::new();
        let session = store.session(key.mac("session", b"cookie"), HOME, 0);
        session.remember(&key, &at("GET /api/docs"), &[response("doc_id", "2")]);
        session.remember(
            &key,
            &at("GET /api/visits"),
            &[response("outpatient_id", "3"), response("clinical_id", "4")],
        );
        let document = session.lookup(&key, "2").unwrap();
        assert!(!document.is_specific(used("2", "/doctor/2", None), &Rules::default()));
        assert!(document.is_specific(used("2", "/docs/2", None), &Rules::default()));
        assert!(
            !session
                .lookup(&key, "3")
                .unwrap()
                .is_specific(used("3", "/patients/3", None), &Rules::default())
        );
        assert!(
            !session
                .lookup(&key, "4")
                .unwrap()
                .is_specific(used("4", "/clinic/4", None), &Rules::default())
        );
    }

    #[test]
    fn a_lower_case_id_compound_names_the_kind_before_its_ending() {
        let key = key();
        let mut store = ContextStore::new();
        let session = store.session(key.mac("session", b"cookie"), HOME, 0);
        session.remember(
            &key,
            &at("GET /api/home"),
            &[response("doctorid", "1"), response("doctorno", "5")],
        );
        let doctor = session.lookup(&key, "1").unwrap();
        assert!(doctor.is_specific(used("1", "/doctor/1", None), &Rules::default()));
        assert!(doctor.is_specific(
            used("1", "/api/doctors/1", Some("doctorId")),
            &Rules::default()
        ));
        assert!(
            session
                .lookup(&key, "5")
                .unwrap()
                .is_specific(used("5", "/api/doctors/5", None), &Rules::default())
        );
    }

    #[test]
    fn long_values_need_an_id_field_to_show_them() {
        let shown_as = |field: &str| Seen {
            origins: vec![Origin {
                field: field.into(),
                at: String::new(),
                request: "GET /x".into(),
                shown: None,
                request_id: 0,
                at_ms: 0,
                seen_org: None,
            }],
        };
        assert!(
            shown_as("patient_id").is_specific(used("P-0000042", "/x", None), &Rules::default())
        );
        assert!(!shown_as("name").is_specific(used("P-0000042", "/x", None), &Rules::default()));
        assert!(!shown_as("query").is_specific(used("P-0000042", "/x", None), &Rules::default()));
        assert!(!shown_as("name").is_specific(used("alice", "/x", None), &Rules::default()));
    }

    #[test]
    fn short_ids_only_count_for_the_same_kind_of_object() {
        let key = key();
        let mut store = ContextStore::new();
        let session = store.session(key.mac("session", b"cookie"), HOME, 0);
        session.remember(&key, &at("GET /api/Deliverys"), &[response("id", "1")]);
        session.remember(
            &key,
            &at("GET /rest/basket/22"),
            &[response("BasketItem.id", "9"), response("BasketId", "22")],
        );
        let delivery = session.lookup(&key, "1").unwrap();
        assert!(delivery.is_specific(used("1", "/api/Deliverys/1", None), &Rules::default()));
        assert!(!delivery.is_specific(used("1", "/rest/basket/1", None), &Rules::default()));
        session.remember(
            &key,
            &at("GET /rest/basket/22"),
            &[response("Products.id", "1")],
        );
        let both = session.lookup(&key, "1").unwrap();
        assert!(!both.is_specific(used("1", "/rest/basket/1", None), &Rules::default()));
        assert!(both.is_specific(used("1", "/api/Products/1", None), &Rules::default()));
        let item = session.lookup(&key, "9").unwrap();
        assert!(item.is_specific(used("9", "/api/BasketItems/9", None), &Rules::default()));
        assert!(session.lookup(&key, "22").unwrap().is_specific(
            used("22", "/rest/basket/22/checkout", None),
            &Rules::default()
        ));
    }

    #[test]
    fn a_path_value_takes_the_route_word_right_before_it() {
        let key = key();
        let mut store = ContextStore::new();
        let session = store.session(key.mac("session", b"cookie"), HOME, 0);
        session.remember(
            &key,
            &at("GET /api/doctors"),
            &[response("id", "7"), response("id", "9")],
        );
        let doctor_7 = session.lookup(&key, "7").unwrap();
        let doctor_9 = session.lookup(&key, "9").unwrap();
        let rules = Rules::default();
        let segment = |value, path, segment| Used {
            value,
            path,
            key: None,
            segment: Some(segment),
        };
        // `9` is a doctor in `/api/doctors/9`, but a file in the next path.
        assert!(doctor_9.is_specific(segment("9", "/api/doctors/9", 2), &rules));
        assert!(!doctor_9.is_specific(segment("9", "/api/doctors/7/files/9", 4), &rules));
        assert!(doctor_7.is_specific(segment("7", "/api/doctors/7/files/9", 2), &rules));
        // An id segment between a route word and the value does not hide the word.
        assert!(doctor_9.is_specific(segment("9", "/api/doctors/7/9", 3), &rules));
        // The engine decodes a segment before it is compared: `%39` is the 9 at
        // segment 4, and its route word is `files`.
        assert!(!doctor_9.is_specific(segment("9", "/api/doctors/7/files/%39", 4), &rules));
        // A value in two segments must name its kind in both of them.
        assert!(doctor_7.is_specific(segment("7", "/api/doctors/7/doctors/7", 4), &rules));
        assert!(!doctor_7.is_specific(segment("7", "/api/doctors/7/files/7", 4), &rules));
        // A segment with no route word before it takes the whole path.
        assert!(doctor_7.is_specific(segment("7", "/7/doctors", 0), &rules));
        // A named parameter still decides by its name.
        assert!(doctor_9.is_specific(used("9", "/api/files", Some("doctorId")), &rules));
    }

    #[test]
    fn a_declared_name_that_looks_like_no_id_is_an_identifier() {
        let key = key();
        let mut store = ContextStore::new();
        let session = store.session(key.mac("session", b"cookie"), HOME, 0);
        session.remember(&key, &at("GET /api/home"), &[response("doc", "2")]);
        let seen = session.lookup(&key, "2").unwrap();
        let spec = xshield_core::context::SiteSpec::from_json(
            r#"{"name":"emr","hosts":["emr.test"],"origin":"http://o:1","session":{"cookie":"SID"},
               "entries":["/login"],"advanced":{"field_kinds":[{"field":"doc","kind":"doctor"}]}}"#,
        )
        .unwrap();
        let declared = Rules::of(spec.advanced());
        assert!(!is_id_like("doc"));
        assert!(!seen.is_specific(used("2", "/doctor/2", None), &Rules::default()));
        assert!(seen.is_specific(used("2", "/doctor/2", None), &declared));
    }

    #[test]
    fn origins_are_deduplicated_and_capped() {
        let key = key();
        let mut session = SessionContext::new(0);
        for index in 0..=SOURCES_MAX + 2 {
            session.remember(&key, &at(&format!("GET /r{index}")), &[response("id", "7")]);
        }
        let last = format!("GET /r{}", SOURCES_MAX + 2);
        session.remember(&key, &at(&last), &[response("id", "7")]);
        let seen = session.lookup(&key, "7").unwrap();
        assert_eq!(seen.origins.len(), SOURCES_MAX);
        assert_eq!(seen.origins.last().unwrap().request, last);
    }

    #[test]
    fn noise_origins_are_dropped_before_id_origins() {
        let key = key();
        let mut session = SessionContext::new(0);
        session.remember(&key, &at("GET /api/Products"), &[response("id", "1")]);
        for index in 0..SOURCES_MAX + 3 {
            session.remember(
                &key,
                &at(&format!("GET /s{index}")),
                &[response("quantity", "1")],
            );
        }
        let seen = session.lookup(&key, "1").unwrap();
        assert_eq!(seen.origins.len(), SOURCES_MAX);
        assert_eq!(seen.origins[0].request, "GET /api/Products");
    }

    #[test]
    fn one_response_repeating_an_id_does_not_push_out_another_responses_origin() {
        let key = key();
        let mut session = SessionContext::new(0);
        session.remember(&key, &at("GET /api/Products"), &[response("id", "1")]);
        // The same id at many positions of one response, as nested baskets
        // repeat a product id.
        let repeats: Vec<ResponseValue> = (0..SOURCES_MAX + 2)
            .map(|index| ResponseValue {
                at: format!("items[{index}].product.id"),
                field: "id".to_owned(),
                value: "1".to_owned(),
            })
            .collect();
        session.remember(&key, &at("GET /api/Baskets"), &repeats);
        let seen = session.lookup(&key, "1").unwrap();
        assert_eq!(seen.origins.len(), SOURCES_MAX);
        assert_eq!(seen.origins[0].request, "GET /api/Products");
        assert_eq!(seen.origins.last().unwrap().request, "GET /api/Baskets");
    }

    #[test]
    fn oldest_values_are_evicted_at_capacity() {
        let key = key();
        let mut session = SessionContext::new(0);
        let batch: Vec<_> = (0..SEEN_MAX + 3)
            .map(|i| response("id", &format!("v{i}")))
            .collect();
        session.remember(&key, &at("GET /x"), &batch);
        assert_eq!(session.seen_len(), SEEN_MAX);
        assert!(session.lookup(&key, "v0").is_none());
        assert!(
            session
                .lookup(&key, &format!("v{}", SEEN_MAX + 2))
                .is_some()
        );
    }

    #[test]
    fn a_repeated_field_from_one_request_keeps_its_first_origin() {
        let key = key();
        let mut store = ContextStore::new();
        let session = store.session(key.mac("session", b"cookie"), HOME, 0);
        for index in 0..10u128 {
            let source = Source {
                request: "GET /api/patients",
                shown: None,
                request_id: 100 + index,
                at_ms: 1_000 + u64::try_from(index).unwrap(),
                org: None,
            };
            session.remember(&key, &source, &[response("id", "7")]);
        }
        let seen = session.lookup(&key, "7").unwrap();
        assert_eq!(seen.origins.len(), 1);
        assert_eq!(
            seen.origins[0].request_id, 100,
            "the first sighting is kept"
        );
        assert_eq!(seen.origins[0].at_ms, 1_000);
        let other = Source {
            request: "GET /api/Cards",
            shown: None,
            request_id: 200,
            at_ms: 2_000,
            org: None,
        };
        session.remember(&key, &other, &[response("id", "7")]);
        assert_eq!(session.lookup(&key, "7").unwrap().origins.len(), 2);
    }

    #[test]
    fn recent_requests_are_bounded_and_ordered() {
        let mut session = SessionContext::new(0);
        for index in 0..RECENT_MAX + 5 {
            session.record_request(Recent {
                request_id: 0,
                at_ms: 0,
                method: "GET".into(),
                path: format!("/{index}"),
                status: 200,
            });
        }
        let last = session.recent(3);
        assert_eq!(last.len(), 3);
        assert_eq!(last[2].path, format!("/{}", RECENT_MAX + 4));
        assert_eq!(session.recent(1000).len(), RECENT_MAX);
    }

    #[test]
    fn entries_are_deduplicated_and_capped() {
        let mut session = SessionContext::new(0);
        for index in 0..ENTRIES_MAX + 4 {
            session.pass_entry(&format!("/e{}", index % (ENTRIES_MAX + 2)), 0, 0);
        }
        session.pass_entry("/e0", 0, 0);
        assert_eq!(session.entries_passed().len(), ENTRIES_MAX);
    }

    #[test]
    fn positive_judgements_expire() {
        const CACHE_MS: u64 = 600_000;
        let key = key();
        let mut session = SessionContext::new(0);
        let cache_key = key.mac("cache", b"GET /x");
        assert!(session.cached_allow(&cache_key, 0).is_none());
        session.cache_allow(cache_key, 1_000, CACHE_MS, 1);
        assert!(
            session
                .cached_allow(&cache_key, 1_000 + CACHE_MS - 1)
                .is_some()
        );
        assert!(session.cached_allow(&cache_key, 1_000 + CACHE_MS).is_none());
    }

    #[test]
    fn idle_sessions_start_over() {
        let key = key();
        let mut store = ContextStore::new();
        let id = key.mac("session", b"c");
        store
            .session(id, HOME, 0)
            .remember(&key, &at("GET /x"), &[response("id", "7")]);
        assert!(store.contains(&id, IDLE_MAX_MS));
        assert!(!store.contains(&id, IDLE_MAX_MS + 1));
        let fresh = store.session(id, HOME, IDLE_MAX_MS + 1);
        assert!(fresh.lookup(&key, "7").is_none());
        assert_eq!(fresh.age_seconds(IDLE_MAX_MS + 1), 0);
    }

    #[test]
    fn labels_never_expose_more_than_eight_bytes() {
        assert_eq!(label(&[0xab; 16]), "abababababababab");
    }

    #[test]
    fn one_field_at_two_positions_is_two_origins_and_a_repeat_is_not_one_more() {
        let key = key();
        let mut store = ContextStore::new();
        let session = store.session(key.mac("session", b"cookie"), HOME, 0);
        let response = |position: &str| ResponseValue {
            field: "doc_id".into(),
            value: "5".into(),
            at: position.into(),
        };
        session.remember(&key, &at("GET /api/records/7"), &[response("doc_id")]);
        session.remember(
            &key,
            &at("GET /api/records/7"),
            &[response("attachments[].doc_id")],
        );
        assert_eq!(session.lookup(&key, "5").unwrap().origins.len(), 2);
        session.remember(&key, &at("GET /api/records/7"), &[response("doc_id")]);
        assert_eq!(session.lookup(&key, "5").unwrap().origins.len(), 2);
    }

    /// A value of a held login, as the engine keeps it: keyed, with its field and position.
    fn held(key: &ContextKey, text: &str, field: &str) -> HeldValue {
        HeldValue {
            digest: key.mac("value", text.as_bytes()),
            field: field.into(),
            at: field.into(),
            candidate: text.chars().count() >= LOGIN_CREDENTIAL_CHARS,
        }
    }

    #[test]
    fn a_held_login_is_taken_by_the_one_credential_it_carries_and_its_text_stays_out() {
        let key = key();
        let mut store = ContextStore::new();
        let token = "credential-token-0001";
        store.hold_login(
            SITE,
            7,
            0,
            vec![held(&key, token, "token"), held(&key, "6", "bid")],
            Vec::new(),
            SessionIdentity::default(),
        );
        let id = key.mac("session", token.as_bytes());
        store.start_session(SITE, id, HOME, key.mac("value", token.as_bytes()), 1);
        let session = store.session(id, HOME, 1);
        assert_eq!(session.login_request(), Some(7));
        assert_eq!(session.login_unbound(), None);
        let origin = &session
            .lookup(&key, "6")
            .expect("the basket is taken")
            .origins[0];
        assert_eq!(origin.request, LOGIN_SOURCE);
        assert_eq!(origin.request_id, 7);
        assert!(
            session.lookup(&key, token).is_none(),
            "the credential is not a value"
        );
        assert!(
            store.held.logins.is_empty(),
            "a taken login is no longer held"
        );
        assert_eq!(store.held.values, 0, "its values leave the budget with it");
    }

    #[test]
    fn only_a_unique_live_login_publishes_business_evidence() {
        let key = key();
        let site = xshield_core::context::SiteSpec::from_json(
            r#"{"name":"desk","hosts":["desk.test"],"origin":"http://o:1",
                "session":{"cookie":"SID"},"entries":["POST /login"],"business_ai":{}}"#,
        )
        .unwrap();
        let scope = site.policy_scope();
        let token = "x".repeat(LOGIN_CREDENTIAL_CHARS);
        let digest = key.mac("value", token.as_bytes());
        let id = key.mac("session", token.as_bytes());
        let body =
            serde_json::json!({"token":token, "orders":[{"id":42, "canEdit":true}]}).to_string();
        for (copies, claimed_scope, now, reason) in [
            (1, scope, 1, None),
            (2, scope, 1, Some(LoginUnbound::Ambiguous)),
            (1, scope, HELD_LOGIN_MS + 1, Some(LoginUnbound::Expired)),
            (1, "other", 1, Some(LoginUnbound::Unmatched)),
        ] {
            let mut store = ContextStore::new();
            for request in 1..=copies {
                let response = crate::engine::Observation {
                    request_id: &request_text(request).unwrap(),
                    credential: None,
                    location: None,
                    issued_credential: None,
                    client: "",
                    method: "POST",
                    path: "/login",
                    status: 200,
                    route: None,
                    content_type: Some("application/json"),
                    body: body.as_bytes(),
                    unread: None,
                    would_block: false,
                    now_ms: 0,
                    sent: &[],
                    typed: &[],
                    echo: &[],
                    skip_learning: false,
                    password: false,
                    delivery: crate::engine::Delivery::Answer,
                };
                let evidence = crate::business::OriginEvidence::extract(&key, &site, &response);
                store.hold_login_with_evidence(
                    scope,
                    request,
                    response.now_ms,
                    (
                        vec![held(&key, &token, "token")],
                        vec![],
                        SessionIdentity::default(),
                    ),
                    Some(evidence),
                );
            }
            if reason.is_some() {
                assert_eq!(
                    store.start_from_login(claimed_scope, id, HOME, digest, now),
                    reason
                );
                assert!(store.is_empty());
            }
            // An entry can independently establish a session even when the login cannot bind.
            store.start_session(claimed_scope, id, HOME, digest, now);
            let session = store.existing(id, now).unwrap();
            assert_eq!(session.login_unbound(), reason);
            assert_eq!(session.business.is_some(), reason.is_none());
        }
    }

    #[test]
    fn a_held_login_declares_the_identity_it_stated_to_the_session_it_starts_and_no_other() {
        let key = key();
        let mut store = ContextStore::new();
        let token = "credential-token-0001";
        let identity = SessionIdentity::declared(&key, &[(IdentityRole::User, "alice-0042")]);
        store.hold_login(
            SITE,
            7,
            0,
            vec![held(&key, token, "token")],
            Vec::new(),
            identity,
        );
        let id = key.mac("session", token.as_bytes());
        store.start_session(SITE, id, HOME, key.mac("value", token.as_bytes()), 1);
        assert!(
            store
                .session(id, HOME, 1)
                .identity()
                .tag()
                .is_some_and(|tag| tag.user.is_some()),
            "the session takes the user the login stated"
        );
        let forged = b"forged-session-token";
        store.start_session(
            SITE,
            key.mac("session", forged),
            HOME,
            key.mac("value", forged),
            1,
        );
        assert_eq!(
            store
                .session(key.mac("session", forged), HOME, 1)
                .identity()
                .tag(),
            None,
            "a credential the login did not issue states no identity"
        );
    }

    #[test]
    fn a_short_value_is_never_a_credential_a_login_can_give() {
        let key = key();
        let mut store = ContextStore::new();
        let short = "123456789012345";
        store.hold_login(
            SITE,
            7,
            0,
            vec![held(&key, short, "code")],
            Vec::new(),
            SessionIdentity::default(),
        );
        let id = key.mac("session", short.as_bytes());
        store.start_session(SITE, id, HOME, key.mac("value", short.as_bytes()), 1);
        assert_eq!(
            store.session(id, HOME, 1).login_unbound(),
            Some(LoginUnbound::Unmatched)
        );
        assert_eq!(
            store.held.logins.len(),
            1,
            "the held login waits for its window"
        );
    }

    #[test]
    fn two_live_logins_for_one_credential_are_ambiguous_and_both_stay_held() {
        let key = key();
        let mut store = ContextStore::new();
        let token = "shared-credential-0001";
        store.hold_login(
            SITE,
            1,
            0,
            vec![held(&key, token, "token")],
            Vec::new(),
            SessionIdentity::default(),
        );
        store.hold_login(
            SITE,
            2,
            10,
            vec![held(&key, token, "token")],
            Vec::new(),
            SessionIdentity::default(),
        );
        let id = key.mac("session", token.as_bytes());
        store.start_session(SITE, id, HOME, key.mac("value", token.as_bytes()), 20);
        let session = store.session(id, HOME, 20);
        assert_eq!(session.login_unbound(), Some(LoginUnbound::Ambiguous));
        assert_eq!(session.login_request(), None);
        assert_eq!(store.held.logins.len(), 2);
    }

    #[test]
    fn a_login_past_its_window_is_expired_for_its_credential() {
        let key = key();
        let mut store = ContextStore::new();
        let token = "expiring-credential-1";
        store.hold_login(
            SITE,
            1,
            0,
            vec![held(&key, token, "token")],
            Vec::new(),
            SessionIdentity::default(),
        );
        let id = key.mac("session", token.as_bytes());
        let late = HELD_LOGIN_MS + 1;
        store.start_session(SITE, id, HOME, key.mac("value", token.as_bytes()), late);
        assert_eq!(
            store.session(id, HOME, late).login_unbound(),
            Some(LoginUnbound::Expired)
        );
    }

    #[test]
    fn the_held_logins_are_capped_and_the_oldest_goes_first() {
        let key = key();
        let mut store = ContextStore::new();
        let token = |index: usize| format!("credential-number-{index:08}");
        for index in 0..=HELD_LOGINS_MAX {
            store.hold_login(
                SITE,
                index as u128 + 1,
                0,
                vec![held(&key, &token(index), "token")],
                Vec::new(),
                SessionIdentity::default(),
            );
        }
        assert_eq!(store.held.logins.len(), HELD_LOGINS_MAX);
        let first = token(0);
        let id = key.mac("session", first.as_bytes());
        store.start_session(SITE, id, HOME, key.mac("value", first.as_bytes()), 1);
        assert_eq!(
            store.session(id, HOME, 1).login_unbound(),
            Some(LoginUnbound::Unmatched),
            "the first login was pushed out"
        );
        let last = token(HELD_LOGINS_MAX);
        let id = key.mac("session", last.as_bytes());
        store.start_session(SITE, id, HOME, key.mac("value", last.as_bytes()), 1);
        assert_eq!(
            store.session(id, HOME, 1).login_request(),
            Some(HELD_LOGINS_MAX as u128 + 1)
        );
    }

    #[test]
    fn a_login_held_for_one_site_is_not_taken_by_another_site() {
        let key = key();
        let mut store = ContextStore::new();
        let token = "credential-token-0001";
        store.hold_login(
            "alpha",
            7,
            0,
            vec![held(&key, token, "token")],
            Vec::new(),
            SessionIdentity::default(),
        );
        let id = key.mac("session", token.as_bytes());
        store.start_session("beta", id, HOME, key.mac("value", token.as_bytes()), 1);
        assert_eq!(
            store.session(id, HOME, 1).login_unbound(),
            Some(LoginUnbound::Unmatched),
            "the login of another site does not start the session"
        );
        assert_eq!(
            store.held.logins.len(),
            1,
            "the login stays held for the site that answered it"
        );
    }

    #[test]
    fn the_values_of_the_held_logins_are_kept_under_one_budget() {
        let key = key();
        let mut store = ContextStore::new();
        let per_login = crate::values::RESPONSE_VALUES_MAX;
        let logins = HELD_VALUES_MAX / per_login + 1;
        for index in 0..logins {
            let values = (0..per_login)
                .map(|slot| {
                    held(
                        &key,
                        &format!("value-{index:04}-{slot:04}-0123456789"),
                        "field",
                    )
                })
                .collect();
            store.hold_login(
                SITE,
                index as u128 + 1,
                0,
                values,
                Vec::new(),
                SessionIdentity::default(),
            );
        }
        assert!(store.held.values <= HELD_VALUES_MAX);
        assert_eq!(store.held.logins.len(), HELD_VALUES_MAX / per_login);
        assert_eq!(
            store.held.logins.front().map(|login| login.request_id),
            Some(2),
            "the oldest login went first"
        );
        let counted: usize = store
            .held
            .logins
            .iter()
            .map(|login| login.values.len())
            .sum();
        assert_eq!(
            counted, store.held.values,
            "the count tracks the held values"
        );
    }

    #[test]
    fn long_candidates_count_toward_the_held_total() {
        let key = key();
        let mut store = ContextStore::new();
        // Each login holds one short value and thirty-nine long candidates: forty items in all.
        let per_login = 40;
        let logins = HELD_VALUES_MAX / per_login + 10;
        let long = |login: usize, slot: usize| {
            format!("long-candidate-{login:04}-{slot:02}-{}", "Z".repeat(160))
        };
        for login in 0..logins {
            let values = vec![held(&key, &format!("value-{login:04}"), "field")];
            let credentials = (0..per_login - 1)
                .map(|slot| key.mac("value", long(login, slot).as_bytes()))
                .collect();
            store.hold_login(
                SITE,
                login as u128 + 1,
                0,
                values,
                credentials,
                SessionIdentity::default(),
            );
        }
        assert!(store.held.values <= HELD_VALUES_MAX);
        assert_eq!(store.held.logins.len(), HELD_VALUES_MAX / per_login);
        assert_eq!(
            store.held.logins.front().map(|login| login.request_id),
            Some(11),
            "the oldest ten went first"
        );
        let counted: usize = store.held.logins.iter().map(HeldLogin::weight).sum();
        assert_eq!(
            counted, store.held.values,
            "the long candidates count toward the total too"
        );
        // A login taken by one of its long candidates gives its whole weight back.
        let before = store.held.values;
        let newest = long(logins - 1, 0);
        let id = key.mac("session", newest.as_bytes());
        store.start_session(SITE, id, HOME, key.mac("value", newest.as_bytes()), 1);
        assert_eq!(
            store.session(id, HOME, 1).login_request(),
            Some(logins as u128)
        );
        assert_eq!(store.held.values, before - per_login);
    }

    /// A store with one live context `session_id(1)`, and the key `session_id(2)` as its alias.
    fn store_with_alias() -> ContextStore {
        let mut store = ContextStore::new();
        store.session(session_id(1), address(1), 0);
        assert!(store.add_alias(session_id(1), session_id(2), session_id(9), 0));
        store
    }

    #[test]
    fn an_alias_resolves_to_its_context() {
        let mut store = store_with_alias();
        assert_eq!(store.owner_of(&session_id(2), 1), Some(session_id(1)));
        let found = store.resolve(session_id(2), 1).expect("the alias resolves");
        assert_eq!(found.id, session_id(1));
        let own = store.resolve(session_id(1), 1).expect("the context itself");
        assert_eq!((own.id, own.first_use), (session_id(1), false));
        assert!(store.resolve(session_id(3), 1).is_none());
        assert_eq!(store.len(), 1, "an alias is not a context");
    }

    #[test]
    fn the_first_use_of_an_alias_is_reported_once() {
        let mut store = store_with_alias();
        assert!(store.resolve(session_id(2), 1).unwrap().first_use);
        assert!(!store.resolve(session_id(2), 2).unwrap().first_use);
    }

    #[test]
    fn the_seventeenth_alias_pushes_out_the_first() {
        let mut store = ContextStore::new();
        store.session(session_id(1), address(1), 0);
        for n in 0..=u32::try_from(ALIASES_MAX).unwrap() {
            assert!(store.add_alias(session_id(1), session_id(100 + n), session_id(9), 0));
        }
        assert_eq!(store.owner_of(&session_id(100), 1), None);
        for n in 1..=u32::try_from(ALIASES_MAX).unwrap() {
            assert_eq!(
                store.owner_of(&session_id(100 + n), 1),
                Some(session_id(1)),
                "alias {n}"
            );
        }
    }

    #[test]
    fn a_key_with_an_owner_is_not_taken_as_an_alias() {
        let mut store = store_with_alias();
        store.session(session_id(5), address(5), 0);
        // Another live context's key, and the key of another context's alias.
        assert!(!store.add_alias(session_id(1), session_id(5), session_id(9), 0));
        assert!(!store.add_alias(session_id(5), session_id(2), session_id(9), 0));
        assert_eq!(store.owner_of(&session_id(2), 1), Some(session_id(1)));
        assert!(store.contains(&session_id(5), 1));
        // Nothing is an alias of itself or of a context that is not live.
        assert!(!store.add_alias(session_id(1), session_id(1), session_id(9), 0));
        assert!(!store.add_alias(session_id(77), session_id(78), session_id(9), 0));
    }

    #[test]
    fn an_idle_context_takes_its_aliases_with_it() {
        let mut store = store_with_alias();
        let later = IDLE_MAX_MS + 1;
        assert_eq!(store.owner_of(&session_id(2), later), None);
        assert!(store.resolve(session_id(2), later).is_none());
        store.prune_expired(later);
        assert_eq!(store.len(), 0);
        assert!(store.aliases.is_empty());
    }

    #[test]
    fn forgetting_a_context_removes_every_alias() {
        let mut store = store_with_alias();
        assert!(store.add_alias(session_id(1), session_id(3), session_id(9), 0));
        store.remove_session(&session_id(1));
        assert!(store.aliases.is_empty());
        assert_eq!(store.owner_of(&session_id(2), 1), None);
        assert_eq!(store.owner_of(&session_id(3), 1), None);
    }

    #[test]
    fn eviction_at_capacity_removes_the_aliases() {
        let mut store = ContextStore::new();
        store.session(session_id(0), address(0), 0);
        assert!(store.add_alias(session_id(0), session_id(900_000), session_id(9), 0));
        for n in 1..u32::try_from(SESSIONS_MAX).unwrap() {
            store.session(session_id(n), address(n), u64::from(n));
        }
        assert_eq!(store.len(), SESSIONS_MAX);
        // One more session pushes the oldest, the one that holds the alias, out.
        store.session(session_id(800_000), address(800_000), 1_000_000);
        assert!(!store.contains(&session_id(0), 1_000_000));
        assert!(store.aliases.is_empty());
        assert_eq!(store.owner_of(&session_id(900_000), 1_000_000), None);
    }

    #[test]
    fn a_context_counts_its_calls_under_the_first_budget_key_it_got() {
        let mut store = store_with_alias();
        assert_eq!(
            store
                .existing(session_id(1), 1)
                .and_then(|held| held.budget()),
            Some(session_id(9))
        );
        assert!(store.add_alias(session_id(1), session_id(3), session_id(8), 0));
        assert_eq!(
            store
                .existing(session_id(1), 1)
                .and_then(|held| held.budget()),
            Some(session_id(9))
        );
    }

    #[test]
    fn a_context_that_comes_in_under_an_alias_key_replaces_the_alias() {
        let mut store = store_with_alias();
        store.session(session_id(2), address(2), 1);
        assert!(store.contains(&session_id(2), 1));
        assert!(store.aliases.is_empty());
        assert_eq!(store.owner_of(&session_id(2), 1), Some(session_id(2)));
    }

    #[test]
    fn taking_an_alias_from_another_context_leaves_the_context_alone() {
        let mut store = store_with_alias();
        assert!(!store.take_alias_from_other(&session_id(2), session_id(1), 1));
        assert_eq!(store.owner_of(&session_id(2), 1), Some(session_id(1)));
        assert!(store.take_alias_from_other(&session_id(2), session_id(5), 1));
        assert_eq!(store.owner_of(&session_id(2), 1), None);
        assert!(store.contains(&session_id(1), 1));
    }
}
