//! The Host to site table, and what each site's load reported (docs/07 section 7.7.3).

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use http::Uri;
use serde::Serialize;
use tokio::sync::Notify;
use xshield_core::context::SiteSpec;
use xshield_judge::takeover::{Engine, Keys, PageKey, SwapKey};

static NEXT_POLICY: AtomicI64 = AtomicI64::new(1);

/// The stable code for a site whose origin is not an http(s) authority.
pub const ORIGIN_INVALID: &str = "SITE_CONFIG_ORIGIN_INVALID";

/// The stable code for a site that lost its host to an earlier site.
pub const HOST_TAKEN: &str = "SITE_HOST_TAKEN";

/// The stable code for a site whose stored takeover secrets cannot be read or opened.
pub const SECRET_UNREADABLE: &str = "SITE_SECRET_UNREADABLE";

/// The stable code for a site whose takeover recipes cannot be loaded with its secrets.
pub const TAKEOVER_INVALID: &str = "SITE_CONFIG_TAKEOVER_INVALID";

/// The takeover recipes of a site and the keys they are run with.
pub struct Opener {
    /// `None` for a site whose takeover was removed: pages that are open still wrap with the
    /// gateway's keys.
    engine: Option<Engine>,
    /// Every pair the gateway holds for the site, those of keys no longer listed too: a page
    /// that is open still wraps with them.
    swap: Vec<SwapKey>,
    /// The private keys of the site's page scripts.
    page: Vec<PageKey>,
}

impl Opener {
    /// Recipes that need no keys besides their own secrets.
    #[must_use]
    pub fn new(engine: Engine) -> Self {
        Self::with_keys(engine, Vec::new(), Vec::new())
    }

    /// Recipes with the gateway's key pairs and the page private keys.
    #[must_use]
    pub fn with_keys(engine: Engine, swap: Vec<SwapKey>, page: Vec<PageKey>) -> Self {
        Self {
            engine: Some(engine),
            swap,
            page,
        }
    }

    /// The gateway's key pairs of a site that has no recipes.
    #[must_use]
    pub fn keys_only(swap: Vec<SwapKey>) -> Self {
        Self {
            engine: None,
            swap,
            page: Vec::new(),
        }
    }

    /// The loaded recipes.
    #[must_use]
    pub fn engine(&self) -> Option<&Engine> {
        self.engine.as_ref()
    }

    /// The keys to open and wrap back with.
    #[must_use]
    pub fn keys(&self) -> Keys<'_> {
        Keys {
            swap: &self.swap,
            page: &self.page,
        }
    }
}

impl std::fmt::Debug for Opener {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Opener")
            .field("swap", &self.swap.len())
            .field("page", &self.page.len())
            .finish_non_exhaustive()
    }
}

/// A site together with the parsed origin address, the version it was loaded at and
/// when this process loaded that version.
#[derive(Debug, Clone)]
pub struct EdgeSite {
    spec: SiteSpec,
    version: i64,
    source_id: i64,
    generation: i64,
    loaded_at_millis: i64,
    address: (String, u16),
    tls: bool,
    takeover: Option<Arc<Opener>>,
}

/// Why a site cannot be served.
#[derive(Debug, PartialEq, Eq)]
pub struct OriginError(pub String);

impl std::fmt::Display for OriginError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{ORIGIN_INVALID}: {}", self.0)
    }
}

impl std::error::Error for OriginError {}

impl EdgeSite {
    /// Parses `spec.origin()` (`http(s)://host[:port]`, no path) and records the
    /// configuration `version` the site was loaded at, and when it was loaded.
    ///
    /// # Errors
    /// [`OriginError`] when the origin is not an http(s) authority.
    pub fn new(spec: SiteSpec, version: i64, loaded_at_millis: i64) -> Result<Self, OriginError> {
        let fail = |why: &str| OriginError(format!("{}: {why}", spec.name()));
        let uri: Uri = spec.origin().parse().map_err(|_| fail("not a valid URL"))?;
        let tls = match uri.scheme_str() {
            Some("https") => true,
            Some("http") => false,
            _ => return Err(fail("scheme must be http or https")),
        };
        if uri.path_and_query().is_some_and(|p| p.as_str() != "/") || uri.query().is_some() {
            return Err(fail("origin must not carry a path or query"));
        }
        let host = uri.host().ok_or_else(|| fail("missing host"))?.to_owned();
        let port = uri.port_u16().unwrap_or(if tls { 443 } else { 80 });
        // A file rollback has the original content hash. Give every newly
        // installed policy a separate process-local session generation even
        // if the same bytes are installed twice in one millisecond. Unchanged
        // sites keep their existing Arc when the loader polls the source.
        let source_id = NEXT_POLICY.fetch_add(1, Ordering::Relaxed);
        Ok(Self {
            spec: spec.with_policy_version(source_id),
            version,
            source_id,
            generation: source_id,
            loaded_at_millis,
            address: (host, port),
            tls,
            takeover: None,
        })
    }

    /// The validated configuration.
    #[must_use]
    pub fn spec(&self) -> &SiteSpec {
        &self.spec
    }

    /// The same site with the takeover recipes of its configuration loaded.
    #[must_use]
    pub fn with_takeover(mut self, opener: Arc<Opener>) -> Self {
        self.takeover = Some(opener);
        self
    }

    /// The loaded takeover recipes, absent on a site without them.
    #[must_use]
    pub fn takeover(&self) -> Option<&Arc<Opener>> {
        self.takeover.as_ref()
    }

    /// The configuration version this site was loaded at.
    #[must_use]
    pub fn version(&self) -> i64 {
        self.version
    }

    /// Process-local release identity for issuing and looking up visitor cookies.
    /// The audit version can repeat when a file is restored.
    #[must_use]
    pub fn visitor_generation(&self) -> i64 {
        self.generation
    }

    /// When this process loaded that version, Unix milliseconds.
    #[must_use]
    pub fn loaded_at_millis(&self) -> i64 {
        self.loaded_at_millis
    }

    /// Origin host and port.
    #[must_use]
    pub fn address(&self) -> (&str, u16) {
        (&self.address.0, self.address.1)
    }

    /// Whether the origin is reached over TLS.
    #[must_use]
    pub fn tls(&self) -> bool {
        self.tls
    }
}

/// What the table reports about one site, for the heartbeat (docs/07 section 7.7.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SiteStatus {
    /// The version the site serves, when it serves one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<i64>,
    /// When this instance loaded `version`, Unix milliseconds; absent with it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub loaded_at_millis: Option<i64>,
    /// Why the newest version is not in service; absent when all is well.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl SiteStatus {
    /// A site serving `version`, which this instance loaded at `loaded_at_millis`,
    /// without trouble.
    #[must_use]
    pub fn serving(version: i64, loaded_at_millis: i64) -> Self {
        Self {
            version: Some(version),
            loaded_at_millis: Some(loaded_at_millis),
            error: None,
        }
    }

    /// A site whose newest version could not be used; `served` is the site still in
    /// service, when there is one.
    #[must_use]
    pub fn failed(served: Option<&EdgeSite>, code: &str) -> Self {
        Self {
            version: served.map(EdgeSite::version),
            loaded_at_millis: served.map(EdgeSite::loaded_at_millis),
            error: Some(code.to_owned()),
        }
    }
}

/// Shared, atomically replaced routing table, with the status of every site.
#[derive(Default)]
pub struct SiteTable {
    // Serialize publishers separately from readers. Keep only the current
    // installations, keyed by site name even when hosts move or conflict.
    installed: Mutex<Option<HashMap<String, Arc<EdgeSite>>>>,
    routes: RwLock<Arc<HashMap<String, Arc<EdgeSite>>>>,
    statuses: RwLock<BTreeMap<String, SiteStatus>>,
    changed: Arc<Notify>,
}

impl SiteTable {
    /// An empty table: every request is unrouted until sites are loaded.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Replaces the whole table. When two sites claim one host the first in
    /// the given order keeps it; the loser's name is returned.
    pub fn replace(&self, mut sites: Vec<Arc<EdgeSite>>) -> Vec<String> {
        self.install(&mut sites)
    }

    // Update the loader's Arcs in place so it shares the published configuration.
    pub(crate) fn install<'a>(
        &self,
        sites: impl IntoIterator<Item = &'a mut Arc<EdgeSite>>,
    ) -> Vec<String> {
        let mut installed = self
            .installed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut next = HashMap::new();
        let mut routes = HashMap::new();
        let mut conflicts = Vec::new();
        for site in sites {
            if let Some(current) = installed.as_ref() {
                let previous = current.get(site.spec().name());
                if let Some(active) = previous.filter(|old| old.source_id == site.source_id) {
                    *site = Arc::clone(active);
                } else {
                    // A caller may even reinstall the original Arc after a rollback.
                    // Bind the published copy, leaving in-flight requests untouched.
                    let release = Arc::make_mut(site);
                    release.generation = NEXT_POLICY.fetch_add(1, Ordering::Relaxed);
                    release.spec.bind_session_generation(
                        previous.map(|old| old.spec()),
                        release.generation,
                    );
                }
            }
            let mut lost = false;
            for host in site.spec().hosts() {
                if routes.contains_key(host) {
                    lost = true;
                } else {
                    routes.insert(host.clone(), Arc::clone(site));
                }
            }
            if lost {
                conflicts.push(site.spec().name().to_owned());
            }
            next.insert(site.spec().name().to_owned(), Arc::clone(site));
        }
        *installed = Some(next);
        *self
            .routes
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Arc::new(routes);
        drop(installed);
        self.changed.notify_one();
        conflicts
    }

    /// Replaces the status of every site. Wakes the heartbeat only when a
    /// status actually differs.
    pub fn set_statuses(&self, statuses: BTreeMap<String, SiteStatus>) {
        let mut current = self
            .statuses
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if *current != statuses {
            *current = statuses;
            self.changed.notify_one();
        }
    }

    /// Every site's status, by site name.
    #[must_use]
    pub fn statuses(&self) -> BTreeMap<String, SiteStatus> {
        self.statuses
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Wakes a waiter when the routes or a status change.
    #[must_use]
    pub fn changed(&self) -> Arc<Notify> {
        Arc::clone(&self.changed)
    }

    /// The site for a `Host` header value (any case, optional port).
    #[must_use]
    pub fn find(&self, host: &str) -> Option<Arc<EdgeSite>> {
        let bare = host.rsplit_once(':').map_or(host, |(name, port)| {
            if port.bytes().all(|byte| byte.is_ascii_digit()) {
                name
            } else {
                host
            }
        });
        let routes = Arc::clone(
            &self
                .routes
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        routes.get(&bare.to_ascii_lowercase()).cloned()
    }

    /// Number of host names served.
    #[must_use]
    pub fn len(&self) -> usize {
        self.routes
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    /// Whether no host is served.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use xshield_judge::context::ContextKey;
    use xshield_judge::engine::{Judge, Observation, RequestFacts};
    use xshield_judge::jev::{JevFailure, JevPort};

    use super::*;

    struct FakeJev;

    #[async_trait::async_trait]
    impl JevPort for FakeJev {
        fn model(&self) -> String {
            "fake".into()
        }
        fn route(&self) -> String {
            "fake".into()
        }
        fn endpoint(&self) -> String {
            String::new()
        }
        fn endpoint_host(&self) -> String {
            String::new()
        }
        fn default_timeout(&self) -> Duration {
            Duration::from_secs(1)
        }
        async fn ask(&self, _: Vec<u8>, _: Duration) -> Result<Vec<u8>, JevFailure> {
            panic!("a missing session must be rejected locally")
        }
    }

    fn site(name: &str, host: &str, origin: &str) -> Result<Arc<EdgeSite>, String> {
        let json = format!(
            r#"{{"name":"{name}","hosts":["{host}"],"origin":"{origin}","session":{{"cookie":"sid"}},"entries":["/login"]}}"#
        );
        let spec = SiteSpec::from_json(&json).map_err(|e| e.to_string())?;
        EdgeSite::new(spec, 7, 1_700)
            .map(Arc::new)
            .map_err(|e| e.to_string())
    }

    #[test]
    fn reloading_identical_strict_configuration_creates_a_fresh_scope() {
        let install = |entry: &str, version| {
            let spec = SiteSpec::from_value(&serde_json::json!({
                "name":"orders", "hosts":["orders.test"], "origin":"http://o:1",
                "session":{"cookie":"SID"}, "entries":[entry]
            }))
            .unwrap();
            EdgeSite::new(spec, version, 1700).unwrap()
        };
        let original = install("GET /login", -7);
        let next = install("GET /start", 8);
        let restored = install("GET /login", -7);
        assert_ne!(original.spec().policy_scope(), next.spec().policy_scope());
        assert_ne!(
            original.spec().policy_scope(),
            restored.spec().policy_scope()
        );
        assert_eq!(original.version(), restored.version());
        assert_eq!(
            install("/login", 1).spec().policy_scope(),
            install("/login", 2).spec().policy_scope()
        );
    }

    fn migration() -> (Arc<EdgeSite>, Arc<EdgeSite>) {
        let mut input = serde_json::json!({
            "name":"a", "hosts":["a.test"], "origin":"http://o:1", "mode":"enforce",
            "session":{"cookie":"sid"}, "entries":["/login"]
        });
        let legacy =
            Arc::new(EdgeSite::new(SiteSpec::from_value(&input).unwrap(), 7, 1700).unwrap());
        input["entries"] = serde_json::json!(["POST /login"]);
        input["business_ai"] = serde_json::json!({});
        let strict =
            Arc::new(EdgeSite::new(SiteSpec::from_value(&input).unwrap(), 8, 1700).unwrap());
        (legacy, strict)
    }

    #[test]
    fn reinstalling_a_strict_site_retires_its_previous_generation() {
        let table = SiteTable::new();
        let (legacy, strict) = migration();
        table.replace(vec![Arc::clone(&strict)]);
        table.replace(vec![Arc::clone(&legacy)]);
        let first = table.find("a.test").unwrap();
        table.replace(vec![Arc::clone(&strict)]);
        let second = table.find("a.test").unwrap();
        assert_ne!(second.spec().policy_scope(), strict.spec().policy_scope());
        assert_ne!(second.visitor_generation(), strict.visitor_generation());
        table.replace(vec![strict]);
        assert!(Arc::ptr_eq(&second, &table.find("a.test").unwrap()));
        table.replace(vec![]);
        table.replace(vec![legacy]);
        let restored = table.find("a.test").unwrap();
        assert_ne!(first.spec().policy_scope(), restored.spec().policy_scope());
        assert_ne!(first.visitor_generation(), restored.visitor_generation());
        let rebuilt = restored
            .spec()
            .clone()
            .with_objects(restored.spec().objects().clone());
        assert_eq!(rebuilt.policy_scope(), restored.spec().policy_scope());
    }

    #[tokio::test]
    async fn a_legacy_session_and_its_revocation_stay_in_their_own_release() {
        let table = SiteTable::new();
        let (legacy, strict) = migration();
        let judge = Judge::new(ContextKey::new(vec![1; 32]), FakeJev);
        let login = Observation {
            request_id: "req_00000000000000000000000000000001",
            credential: Some("synthetic-session"),
            location: None,
            issued_credential: None,
            client: "192.0.2.1",
            method: "POST",
            path: "/login",
            status: 200,
            route: None,
            content_type: Some("application/json"),
            body: br#"{"id":42}"#,
            unread: None,
            would_block: false,
            now_ms: 1,
            sent: &[],
            typed: &[],
            echo: &[],
            skip_learning: false,
            password: false,
            delivery: xshield_judge::engine::Delivery::Answer,
        };
        table.replace(vec![Arc::clone(&legacy)]);
        judge.observe(legacy.spec(), &login);
        assert_eq!(judge.session_count(), 1);
        table.replace(vec![strict]);
        table.replace(vec![Arc::clone(&legacy)]);
        let restored = table.find("a.test").unwrap();
        let request = RequestFacts {
            request_id: "req_00000000000000000000000000000002",
            credential: login.credential,
            client: login.client,
            method: "GET",
            path: "/orders/42",
            now_ms: 2,
            query: None,
            content_type: None,
            body: b"",
            route: None,
            request_headers: &[],
            headers: &[],
            method_overrides: &[],
            body_over_limit: false,
        };
        let result = judge.judge(restored.spec(), &request).await;
        assert!(result.record.trace.unrecognized_credential);
        assert_eq!(result.refuse_status, 401);

        // A fresh login may reuse the same credential. A delayed revocation
        // belongs to the release that sent the original request.
        judge.observe(restored.spec(), &Observation { now_ms: 3, ..login });
        assert_eq!(judge.session_count(), 2);
        judge.revoke_credential(legacy.spec(), request.credential, 4);
        assert_eq!(judge.session_count(), 1);
        judge.revoke_credential(restored.spec(), request.credential, 5);
        assert_eq!(judge.session_count(), 0);
    }

    #[test]
    fn origin_forms() {
        let plain = site("a", "a.test", "http://10.0.0.5:8080").expect("plain");
        assert_eq!(plain.address(), ("10.0.0.5", 8080));
        assert!(!plain.tls());
        assert_eq!(plain.version(), 7);
        assert_eq!(plain.loaded_at_millis(), 1_700);
        let secure = site("b", "b.test", "https://origin.test").expect("secure");
        assert_eq!(secure.address(), ("origin.test", 443));
        assert!(secure.tls());
        assert!(site("c", "c.test", "ftp://x").is_err());
        assert!(site("d", "d.test", "http://x/app").is_err());
    }

    #[test]
    fn lookup_ignores_case_and_port_and_first_site_wins() {
        let table = SiteTable::new();
        assert!(table.find("a.test").is_none());
        let conflicts = table.replace(vec![
            site("one", "a.test", "http://127.0.0.1:1").expect("one"),
            site("two", "a.test", "http://127.0.0.1:2").expect("two"),
        ]);
        assert_eq!(conflicts, vec!["two".to_owned()]);
        assert_eq!(
            table.find("A.Test:8443").expect("found").spec().name(),
            "one"
        );
        assert!(table.find("other.test").is_none());
        assert_eq!(table.len(), 1);
    }

    #[tokio::test]
    async fn statuses_wake_the_waiter_only_when_they_change() {
        let table = SiteTable::new();
        let changed = table.changed();
        let mut statuses = BTreeMap::new();
        statuses.insert("a".to_owned(), SiteStatus::serving(1, 1_700));
        table.set_statuses(statuses.clone());
        assert_eq!(table.statuses(), statuses);
        // The change left a permit, so the waiter wakes once.
        tokio::time::timeout(Duration::from_millis(100), changed.notified())
            .await
            .expect("woken by the change");
        // An identical set is not a change: nothing wakes the waiter.
        table.set_statuses(statuses);
        assert!(
            tokio::time::timeout(Duration::from_millis(100), changed.notified())
                .await
                .is_err()
        );
    }

    #[test]
    fn a_status_serializes_with_only_the_fields_it_has() {
        let served =
            serde_json::to_value(SiteStatus::serving(12, 1_793_537_900_000)).expect("json");
        assert_eq!(
            served,
            serde_json::json!({"version": 12, "loaded_at_millis": 1_793_537_900_000_i64})
        );
        let failed = serde_json::to_value(SiteStatus::failed(None, ORIGIN_INVALID)).expect("json");
        assert_eq!(
            failed,
            serde_json::json!({"error": "SITE_CONFIG_ORIGIN_INVALID"})
        );
    }
}
