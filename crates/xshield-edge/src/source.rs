//! Where sites come from: the control plane's `site_configs` table, or a JSON
//! file for development and tests.

use std::collections::hash_map::DefaultHasher;
use std::collections::{BTreeMap, HashMap};
use std::hash::{Hash, Hasher};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use sqlx::{PgPool, Row};
use xshield_core::context::SiteSpec;
use xshield_core::context::takeover::SiteTakeover;
use xshield_judge::takeover::{Engine, OriginKey, PageKey, SwapKey, SwapPair};
use xshield_postgres::key_seal::KeySealer;
use xshield_postgres::{site_secret_store, site_swap_store};
use zeroize::Zeroizing;

use crate::sites::{
    EdgeSite, HOST_TAKEN, ORIGIN_INVALID, Opener, SECRET_UNREADABLE, SiteStatus, SiteTable,
    TAKEOVER_INVALID,
};

/// How often the table is re-read.
pub const REFRESH_INTERVAL: Duration = Duration::from_secs(5);

/// A site source.
#[derive(Clone)]
pub enum SiteSource {
    /// `SELECT name, spec, version FROM site_configs`.
    Postgres(PgPool),
    /// A JSON array of site specs, re-read when the file changes. The takeover secrets they name
    /// are read from the file beside it, `<name>.secrets.json`: `{"<id>": "<text>"}`. The
    /// gateway's private key for each origin key it swaps is in the same file, under the origin
    /// key's fingerprint.
    File(PathBuf),
}

/// Loads sites and swaps them into a [`SiteTable`] when they change.
pub struct SiteLoader {
    source: SiteSource,
    table: Arc<SiteTable>,
    known: HashMap<String, (i64, Arc<EdgeSite>)>,
    losers: Vec<String>,
    last_file: Option<String>,
    /// The version each site was last rejected at, with its status code. A rejected
    /// version is logged once; its status is still published on every read.
    rejected: HashMap<String, (i64, String)>,
    /// Opens the takeover secrets the database stores.
    sealer: Option<Arc<KeySealer>>,
}

/// Why a site was not loaded: the stable code for its status, and the detail for stderr.
struct Rejection {
    code: String,
    detail: String,
}

impl SiteLoader {
    /// A loader that has not read anything yet.
    #[must_use]
    pub fn new(source: SiteSource, table: Arc<SiteTable>) -> Self {
        Self {
            source,
            table,
            known: HashMap::new(),
            losers: Vec::new(),
            last_file: None,
            rejected: HashMap::new(),
            sealer: None,
        }
    }

    /// The same loader, able to open the takeover secrets the database stores.
    #[must_use]
    pub fn with_sealer(mut self, sealer: Arc<KeySealer>) -> Self {
        self.sealer = Some(sealer);
        self
    }

    /// Reads the source once, replaces the routes when a site changed, and
    /// publishes every site's status.
    ///
    /// A site that fails validation keeps its previous version, so a bad edit
    /// never takes a site offline; its status then carries both the version it
    /// still serves and the error.
    ///
    /// # Errors
    /// A message when the source cannot be read at all; the table is then left as it was.
    pub async fn refresh(&mut self) -> Result<(), String> {
        let rows = match &self.source {
            SiteSource::Postgres(pool) => read_rows(pool).await?,
            SiteSource::File(path) => match read_file(path, self.last_file.as_deref())? {
                Some((text, rows)) => {
                    self.last_file = Some(text);
                    rows
                }
                None => return Ok(()),
            },
        };
        // A version read for the first time is loaded now; one already loaded keeps the
        // time it was loaded at.
        let now = i64::try_from(crate::sink::now_millis()).unwrap_or(i64::MAX);
        let mut next: HashMap<String, (i64, Arc<EdgeSite>)> = HashMap::new();
        let mut statuses: BTreeMap<String, SiteStatus> = BTreeMap::new();
        let mut next_rejected: HashMap<String, (i64, String)> = HashMap::new();
        for (name, version, value) in rows {
            if let Some((known_version, site)) = self.known.get(&name)
                && *known_version == version
            {
                statuses.insert(
                    name.clone(),
                    SiteStatus::serving(version, site.loaded_at_millis()),
                );
                next.insert(name, (version, Arc::clone(site)));
                continue;
            }
            match self.build(&value, version, now).await {
                Ok(site) => {
                    statuses.insert(name.clone(), SiteStatus::serving(version, now));
                    next.insert(name, (version, Arc::new(site)));
                }
                Err(rejection) => {
                    // The same bad version is read again on every refresh until the site
                    // changes; it is logged only the first time it is seen.
                    let repeated = self
                        .rejected
                        .get(&name)
                        .is_some_and(|(seen, _)| *seen == version);
                    if !repeated {
                        eprintln!("xshield-edge: site {name} not loaded: {}", rejection.detail);
                    }
                    let previous = self.known.get(&name).cloned();
                    let served = previous.as_ref().map(|(_, site)| &**site);
                    statuses.insert(name.clone(), SiteStatus::failed(served, &rejection.code));
                    next_rejected.insert(name.clone(), (version, rejection.code));
                    if let Some(previous) = previous {
                        next.insert(name, previous);
                    }
                }
            }
        }
        let changed = next.len() != self.known.len()
            || next.iter().any(|(name, (version, _))| {
                self.known
                    .get(name)
                    .is_none_or(|(known_version, _)| known_version != version)
            });
        if changed {
            let mut ordered: Vec<_> = next.iter_mut().collect();
            ordered.sort_by(|a, b| a.0.cmp(b.0));
            self.losers = self
                .table
                .install(ordered.into_iter().map(|(_, (_, site))| site));
            for loser in &self.losers {
                eprintln!("xshield-edge: site {loser} shares a host with an earlier site");
            }
        }
        for loser in &self.losers {
            if let Some(status) = statuses.get_mut(loser)
                && status.error.is_none()
            {
                status.error = Some(HOST_TAKEN.to_owned());
            }
        }
        self.table.set_statuses(statuses);
        self.known = next;
        self.rejected = next_rejected;
        Ok(())
    }

    async fn build(
        &self,
        value: &serde_json::Value,
        version: i64,
        loaded_at_millis: i64,
    ) -> Result<EdgeSite, Rejection> {
        let spec = SiteSpec::from_value(value).map_err(|error| {
            let code = error.to_string();
            Rejection {
                detail: code.clone(),
                code,
            }
        })?;
        let site = EdgeSite::new(spec, version, loaded_at_millis).map_err(|error| Rejection {
            code: ORIGIN_INVALID.to_owned(),
            detail: error.to_string(),
        })?;
        let Some(section) = site.spec().takeover() else {
            // A page that is open still wraps with the gateway's keys after the takeover was
            // removed, so they stay until the site goes.
            let pairs = self
                .stored_pairs(site.spec().name())
                .await
                .and_then(|pairs| swap_of(&pairs))
                .map_err(|why| unreadable(&why))?;
            return Ok(if pairs.is_empty() {
                site
            } else {
                site.with_takeover(Arc::new(Opener::keys_only(pairs)))
            });
        };
        let opener = self.load_takeover(site.spec().name(), section).await?;
        Ok(site.with_takeover(Arc::new(opener)))
    }

    /// The recipes with their secrets and keys. The rejection names them, never their text.
    async fn load_takeover(&self, site: &str, section: &SiteTakeover) -> Result<Opener, Rejection> {
        let file = self.secrets_file(section).map_err(|why| unreadable(&why))?;
        let texts = self
            .secrets(site, section, file.as_ref())
            .await
            .map_err(|why| unreadable(&why))?;
        let swap = self
            .swap_keys(site, section, file.as_ref())
            .await
            .map_err(|why| unreadable(&why))?;
        let page = page_keys(section, &texts).map_err(|why| unreadable(&why))?;
        let takeover = section.takeover().clone();
        let invalid = |why: String| Rejection {
            code: TAKEOVER_INVALID.to_owned(),
            detail: format!("{TAKEOVER_INVALID}: {why}"),
        };
        // Loading derives keys from passwords, which can take a while.
        let engine = tokio::task::spawn_blocking(move || Engine::load(takeover, texts))
            .await
            .map_err(|error| invalid(error.to_string()))?
            .map_err(|error| invalid(error.to_string()))?;
        Ok(Opener::with_keys(engine, swap, page))
    }

    /// The secrets file of the file source, when the section names anything kept there.
    fn secrets_file(&self, section: &SiteTakeover) -> Result<Option<SecretsFile>, String> {
        let SiteSource::File(path) = &self.source else {
            return Ok(None);
        };
        if section.secrets().is_empty() && section.swap().is_empty() {
            return Ok(None);
        }
        let path = path.with_extension("secrets.json");
        let file = Zeroizing::new(
            std::fs::read_to_string(&path)
                .map_err(|error| format!("{}: {error}", path.display()))?,
        );
        // A parse error may quote what it read, so only the fact is reported.
        let stored: BTreeMap<String, String> = serde_json::from_str(&file)
            .map_err(|_| format!("{}: not an object of texts", path.display()))?;
        let texts = stored
            .into_iter()
            .map(|(id, text)| (id, Zeroizing::new(text)))
            .collect();
        Ok(Some(SecretsFile { path, texts }))
    }

    /// The text of every secret the section lists, by name.
    async fn secrets(
        &self,
        site: &str,
        section: &SiteTakeover,
        file: Option<&SecretsFile>,
    ) -> Result<BTreeMap<String, Zeroizing<String>>, String> {
        let listed = section.secrets();
        if listed.is_empty() {
            return Ok(BTreeMap::new());
        }
        let mut texts = BTreeMap::new();
        match &self.source {
            SiteSource::Postgres(pool) => {
                let keys = self.sealer.as_deref().ok_or("no context secret")?;
                let ids: Vec<String> = listed.values().cloned().collect();
                let stored = site_secret_store::load(pool, site, &ids)
                    .await
                    .map_err(|error| error.to_string())?;
                for (name, id) in listed {
                    let row = stored
                        .get(id)
                        .ok_or_else(|| format!("{name} is not stored"))?;
                    let text = site_secret_store::open(keys, site, id, row)
                        .map_err(|_| format!("{name} does not open"))?;
                    texts.insert(name.clone(), text);
                }
            }
            SiteSource::File(_) => {
                let file = file.ok_or("no secrets file")?;
                // Two names may hold one id.
                for (name, id) in listed {
                    let text = file
                        .texts
                        .get(id)
                        .ok_or_else(|| format!("{name} is not in {}", file.path.display()))?;
                    texts.insert(name.clone(), text.clone());
                }
            }
        }
        Ok(texts)
    }

    /// The pairs the store holds for the site: none for a file, which holds no more than the
    /// site lists. One that does not open is left out with a message.
    async fn stored_pairs(&self, site: &str) -> Result<Vec<SwapPair>, String> {
        let SiteSource::Postgres(pool) = &self.source else {
            return Ok(Vec::new());
        };
        let rows = site_swap_store::load(pool, site)
            .await
            .map_err(|error| error.to_string())?;
        if rows.is_empty() {
            return Ok(Vec::new());
        }
        let keys = self.sealer.as_deref().ok_or("no context secret")?;
        let mut pairs = Vec::new();
        for row in rows {
            let pair = site_swap_store::open(keys, site, &row)
                .ok()
                .and_then(|text| SwapPair::decode(&text).ok());
            match pair {
                Some(pair) => pairs.push(pair),
                None => eprintln!(
                    "xshield-edge: site {site}: key pair {} is not usable",
                    row.id
                ),
            }
        }
        Ok(pairs)
    }

    /// Every key pair the site has, each listed origin key among them. A pair the store holds for
    /// a key that is no longer listed is kept, and one that does not open is left out with a
    /// message: a listed key without a pair that opens is what fails the load.
    async fn swap_keys(
        &self,
        site: &str,
        section: &SiteTakeover,
        file: Option<&SecretsFile>,
    ) -> Result<Vec<SwapKey>, String> {
        let mut pairs = Vec::new();
        match &self.source {
            SiteSource::Postgres(_) => pairs = self.stored_pairs(site).await?,
            SiteSource::File(_) => {
                for entry in section.swap() {
                    let origin = OriginKey::parse(&entry.key)
                        .map_err(|_| "a swapped key is not a public key")?;
                    let fingerprint = origin.fingerprint();
                    let text = file
                        .and_then(|file| file.texts.get(&fingerprint))
                        .ok_or_else(|| format!("no gateway key for {fingerprint}"))?;
                    let pair = SwapPair::from_text(origin, text, entry.place.written())
                        .map_err(|_| format!("the gateway key for {fingerprint} does not fit"))?;
                    pairs.push(pair);
                }
            }
        }
        for entry in section.swap() {
            let origin =
                OriginKey::parse(&entry.key).map_err(|_| "a swapped key is not a public key")?;
            let fingerprint = origin.fingerprint();
            if !pairs
                .iter()
                .any(|pair| pair.origin().fingerprint() == fingerprint)
            {
                return Err(format!("no key pair for {fingerprint}"));
            }
        }
        swap_of(&pairs)
    }

    /// Refreshes forever at [`REFRESH_INTERVAL`], reporting failures on stderr.
    pub async fn run(mut self) {
        loop {
            if let Err(error) = self.refresh().await {
                eprintln!("xshield-edge: site refresh failed: {error}");
            }
            tokio::time::sleep(REFRESH_INTERVAL).await;
        }
    }
}

fn swap_of(pairs: &[SwapPair]) -> Result<Vec<SwapKey>, String> {
    pairs
        .iter()
        .map(|pair| {
            pair.key()
                .map_err(|_| "a key pair does not load".to_owned())
        })
        .collect()
}

fn unreadable(why: &str) -> Rejection {
    Rejection {
        code: SECRET_UNREADABLE.to_owned(),
        detail: format!("{SECRET_UNREADABLE}: {why}"),
    }
}

/// `<name>.secrets.json` as read.
struct SecretsFile {
    path: PathBuf,
    texts: BTreeMap<String, Zeroizing<String>>,
}

/// The private keys of the section's page entries.
fn page_keys(
    section: &SiteTakeover,
    texts: &BTreeMap<String, Zeroizing<String>>,
) -> Result<Vec<PageKey>, String> {
    section
        .page()
        .iter()
        .map(|entry| {
            texts
                .get(&entry.key)
                .and_then(|text| PageKey::from_text(text).ok())
                .ok_or_else(|| format!("{} is not a private key", entry.key))
        })
        .collect()
}

type Rows = Vec<(String, i64, serde_json::Value)>;

async fn read_rows(pool: &PgPool) -> Result<Rows, String> {
    let rows = sqlx::query("SELECT name, spec, version FROM site_configs ORDER BY name")
        .fetch_all(pool)
        .await
        .map_err(|e| e.to_string())?;
    rows.iter()
        .map(|row| {
            let name: String = row.try_get("name").map_err(|e| e.to_string())?;
            let spec: serde_json::Value = row.try_get("spec").map_err(|e| e.to_string())?;
            let version: i64 = row.try_get("version").map_err(|e| e.to_string())?;
            Ok((name, version, spec))
        })
        .collect()
}

/// `None` when the file is byte-identical to the previous read.
fn read_file(path: &PathBuf, previous: Option<&str>) -> Result<Option<(String, Rows)>, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if previous == Some(text.as_str()) {
        return Ok(None);
    }
    let values: Vec<serde_json::Value> =
        serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut rows = Vec::new();
    for value in values {
        let name = value
            .get("name")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| format!("{}: a site without a name", path.display()))?
            .to_owned();
        // The file has no version column: a spec's version is a hash of its text.
        let mut hasher = DefaultHasher::new();
        value.to_string().hash(&mut hasher);
        let version = i64::from_ne_bytes(hasher.finish().to_ne_bytes());
        rows.push((name, version, value));
    }
    Ok(Some((text, rows)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use xshield_core::context::takeover::PublicKey;

    fn spec(name: &str, host: &str) -> String {
        format!(
            r#"{{"name":"{name}","hosts":["{host}"],"origin":"http://127.0.0.1:9","session":{{"cookie":"sid"}},"entries":["/login"]}}"#
        )
    }

    #[tokio::test]
    async fn file_source_loads_changes_and_keeps_old_on_bad_edit() {
        let dir = std::env::temp_dir().join(format!("xshield-edge-sites-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("sites.json");
        std::fs::write(&path, format!("[{}]", spec("a", "a.test"))).expect("write");
        let table = Arc::new(SiteTable::new());
        let mut loader = SiteLoader::new(SiteSource::File(path.clone()), Arc::clone(&table));
        loader.refresh().await.expect("first");
        assert!(table.find("a.test").is_some());
        let first = table.statuses()["a"].clone();
        assert_eq!(first.error, None);

        std::fs::write(
            &path,
            format!("[{},{}]", spec("a", "a.test"), spec("b", "b.test")),
        )
        .expect("write");
        loader.refresh().await.expect("second");
        assert!(table.find("b.test").is_some());

        // An invalid origin for "a" must not take it offline; its status keeps
        // the version it serves and names the error.
        let bad = spec("a", "a.test").replace("http://127.0.0.1:9", "ftp://x");
        std::fs::write(&path, format!("[{bad},{}]", spec("b", "b.test"))).expect("write");
        loader.refresh().await.expect("third");
        assert!(table.find("a.test").is_some());
        let stale = &table.statuses()["a"];
        assert_eq!(stale.version, first.version);
        assert_eq!(stale.loaded_at_millis, first.loaded_at_millis);
        assert_eq!(stale.error.as_deref(), Some(ORIGIN_INVALID));

        // A removed site disappears.
        std::fs::write(&path, format!("[{}]", spec("b", "b.test"))).expect("write");
        loader.refresh().await.expect("fourth");
        assert!(table.find("a.test").is_none());
        assert!(!table.statuses().contains_key("a"));
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn file_rollback_retires_only_the_migrated_sites_session_scope() {
        let path =
            std::env::temp_dir().join(format!("xshield-rollback-{}.json", std::process::id()));
        let table = Arc::new(SiteTable::new());
        let mut loader = SiteLoader::new(SiteSource::File(path.clone()), Arc::clone(&table));
        let legacy = spec("a", "a.test");
        let other = spec("b", "b.test");
        let edit = legacy.replace("/login", "/signin");
        let business = legacy.replace(r#""/login"]"#, r#""POST /login"],"business_ai":{}"#);
        let write = |site: &str| {
            std::fs::write(&path, format!("[{site},{other}]")).unwrap();
        };
        write(&legacy);
        loader.refresh().await.unwrap();
        let original = table.find("a.test").unwrap();
        let untouched = table.find("b.test").unwrap();
        write(&edit);
        loader.refresh().await.unwrap();
        let edited = table.find("a.test").unwrap();
        assert_eq!(edited.spec().policy_scope(), original.spec().policy_scope());

        let mut previous = edited;
        for _ in 0..2 {
            write(&business);
            loader.refresh().await.unwrap();
            let enabled = table.find("a.test").unwrap();
            assert!(enabled.spec().business_ai().is_some());
            assert_ne!(
                enabled.spec().policy_scope(),
                previous.spec().policy_scope()
            );
            write(&legacy);
            loader.refresh().await.unwrap();
            let restored = table.find("a.test").unwrap();
            assert_eq!(restored.version(), original.version());
            assert_ne!(restored.visitor_generation(), original.visitor_generation());
            assert_ne!(
                restored.spec().policy_digest(),
                original.spec().policy_digest()
            );
            assert_ne!(
                restored.spec().policy_scope(),
                original.spec().policy_scope()
            );
            assert_ne!(
                restored.spec().policy_scope(),
                previous.spec().policy_scope()
            );
            assert_ne!(
                restored.spec().policy_scope(),
                enabled.spec().policy_scope()
            );
            assert_eq!(
                serde_json::to_value(restored.spec()).unwrap(),
                serde_json::to_value(original.spec()).unwrap()
            );
            assert!(Arc::ptr_eq(&untouched, &table.find("b.test").unwrap()));
            write(&edit);
            loader.refresh().await.unwrap();
            previous = table.find("a.test").unwrap();
            assert_ne!(
                previous.spec().policy_digest(),
                restored.spec().policy_digest()
            );
            assert_eq!(
                previous.spec().policy_scope(),
                restored.spec().policy_scope()
            );
        }
        std::fs::remove_file(path).unwrap();
    }

    #[tokio::test]
    async fn a_site_keeps_its_load_time_until_its_version_changes() {
        let dir = std::env::temp_dir().join(format!("xshield-edge-loaded-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("sites.json");
        std::fs::write(&path, format!("[{}]", spec("a", "a.test"))).expect("write");
        let table = Arc::new(SiteTable::new());
        let mut loader = SiteLoader::new(SiteSource::File(path.clone()), Arc::clone(&table));
        loader.refresh().await.expect("first");
        let first_load = table.statuses()["a"].loaded_at_millis.expect("a load time");

        // The same version, read again later, keeps the time it was first loaded at.
        tokio::time::sleep(Duration::from_millis(5)).await;
        loader.refresh().await.expect("same");
        assert_eq!(table.statuses()["a"].loaded_at_millis, Some(first_load));

        // A new version is loaded now.
        let changed = spec("a", "a.test").replace("/login", "/signin");
        std::fs::write(&path, format!("[{changed}]")).expect("write");
        loader.refresh().await.expect("changed");
        let status = &table.statuses()["a"];
        assert!(status.loaded_at_millis.is_some_and(|at| at > first_load));
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn a_host_taken_by_an_earlier_site_is_reported() {
        let table = Arc::new(SiteTable::new());
        let dir = std::env::temp_dir().join(format!("xshield-edge-taken-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("sites.json");
        std::fs::write(
            &path,
            format!(
                "[{},{}]",
                spec("a", "shared.test"),
                spec("b", "shared.test")
            ),
        )
        .expect("write");
        let mut loader = SiteLoader::new(SiteSource::File(path), Arc::clone(&table));
        loader.refresh().await.expect("refresh");
        let statuses = table.statuses();
        assert_eq!(statuses["a"].error, None);
        assert_eq!(statuses["b"].error.as_deref(), Some(HOST_TAKEN));
        assert!(statuses["b"].version.is_some());
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn a_rejected_version_is_remembered_until_the_site_changes() {
        let dir =
            std::env::temp_dir().join(format!("xshield-edge-rejected-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("sites.json");
        std::fs::write(&path, format!("[{}]", spec("a", "a.test"))).expect("write");
        let table = Arc::new(SiteTable::new());
        let mut loader = SiteLoader::new(SiteSource::File(path.clone()), Arc::clone(&table));
        loader.refresh().await.expect("first");

        let bad = format!(
            "[{}]",
            spec("a", "a.test").replace("http://127.0.0.1:9", "ftp://x")
        );
        std::fs::write(&path, &bad).expect("write");
        loader.refresh().await.expect("bad");
        assert_eq!(table.statuses()["a"].error.as_deref(), Some(ORIGIN_INVALID));
        let (bad_version, code) = loader.rejected["a"].clone();
        assert_eq!(code, ORIGIN_INVALID);

        // The same spec with different bytes is the same version: it is still rejected, it is
        // still recognised, and the table keeps serving the previous version.
        std::fs::write(&path, format!("{bad}\n")).expect("write");
        loader.refresh().await.expect("again");
        assert_eq!(table.statuses()["a"].error.as_deref(), Some(ORIGIN_INVALID));
        assert!(table.find("a.test").is_some());
        assert_eq!(loader.rejected["a"].0, bad_version);

        // Fixing the site clears the remembered rejection.
        std::fs::write(&path, format!("[{}]", spec("a", "a.test"))).expect("write");
        loader.refresh().await.expect("fixed");
        assert!(loader.rejected.is_empty());
        assert_eq!(table.statuses()["a"].error, None);
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn the_file_source_reads_takeover_secrets_from_the_file_beside_it() {
        let dir =
            std::env::temp_dir().join(format!("xshield-edge-takeover-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("sites.json");
        let secrets = dir.join("sites.secrets.json");
        let site = |id: &str| {
            format!(
                r#"[{{"name":"a","hosts":["a.test"],"origin":"http://127.0.0.1:9",
                "session":{{"cookie":"sid"}},"entries":["/login"],"takeover":{{
                "recipes":[{{"name":"login","when":{{"path":["/login"]}},
                "request":{{"data":"json:d | base64 | aes-ecb secret:k"}}}}],
                "secrets":{{"k":"{id}"}}}}}}]"#
            )
        };
        let (first, second) = ("0".repeat(32), "1".repeat(32));
        std::fs::write(&path, site(&first)).expect("write");
        let table = Arc::new(SiteTable::new());
        let mut loader = SiteLoader::new(SiteSource::File(path.clone()), Arc::clone(&table));

        // Without the secrets file the site is not served.
        loader.refresh().await.expect("refresh");
        assert!(table.find("a.test").is_none());
        assert_eq!(
            table.statuses()["a"].error.as_deref(),
            Some(SECRET_UNREADABLE)
        );

        std::fs::write(&secrets, format!(r#"{{"{first}":"0123456789abcdef"}}"#)).expect("write");
        std::fs::write(&path, format!("{}\n", site(&first))).expect("write");
        loader.refresh().await.expect("with the secrets");
        assert!(table.find("a.test").expect("served").takeover().is_some());

        // Two names may hold one id.
        let both = site(&first)
            .replace(
                &format!(r#""k":"{first}""#),
                &format!(r#""k":"{first}","l":"{first}""#),
            )
            .replace("aes-ecb secret:k", "aes-ecb secret:k | aes-ecb secret:l");
        std::fs::write(&path, both).expect("write");
        loader.refresh().await.expect("one id twice");
        assert_eq!(table.statuses()["a"].error, None);

        // A new id is a new version; one that is not in the file keeps the previous version.
        std::fs::write(&path, site(&second)).expect("write");
        loader.refresh().await.expect("missing id");
        assert!(table.find("a.test").expect("served").takeover().is_some());
        assert_eq!(
            table.statuses()["a"].error.as_deref(),
            Some(SECRET_UNREADABLE)
        );
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn the_file_source_reads_the_gateways_key_under_the_origin_keys_fingerprint() {
        let data: serde_json::Value = serde_json::from_str(include_str!(
            "../../xshield-judge/tests/data/takeover/b1.json"
        ))
        .expect("test data");
        let pair = &data["keys"]["swap"][0];
        let (origin, private) = (
            pair["origin"].as_str().expect("key"),
            pair["gateway"].as_str().expect("key"),
        );
        let fingerprint = OriginKey::parse(&PublicKey::Rsa(origin.to_owned()))
            .expect("the origin's key")
            .fingerprint();
        let dir = std::env::temp_dir().join(format!("xshield-edge-swap-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("sites.json");
        let secrets = dir.join("sites.secrets.json");
        let site = serde_json::json!([{
            "name": "a", "hosts": ["a.test"], "origin": "http://127.0.0.1:9",
            "session": {"cookie": "sid"}, "entries": ["/login"],
            "takeover": {
                "recipes": [{"name": "login", "when": {"path": ["/login"]},
                    "request": {"data": "body | base64 | rsa-pkcs1 swap"}}],
                "swap": [{"in": "html", "key": origin}],
            },
        }]);
        std::fs::write(&path, site.to_string()).expect("write");
        let table = Arc::new(SiteTable::new());
        let mut loader = SiteLoader::new(SiteSource::File(path.clone()), Arc::clone(&table));

        // Without the key the site is not served, whether the file is missing or lacks it.
        for contents in [None, Some("{}".to_owned())] {
            if let Some(contents) = contents {
                std::fs::write(&secrets, contents).expect("write");
                std::fs::write(&path, format!("{site}\n")).expect("write");
            }
            loader.refresh().await.expect("refresh");
            assert!(table.find("a.test").is_none());
            assert_eq!(
                table.statuses()["a"].error.as_deref(),
                Some(SECRET_UNREADABLE)
            );
        }

        std::fs::write(
            &secrets,
            serde_json::json!({ fingerprint: private }).to_string(),
        )
        .expect("write");
        std::fs::write(&path, format!("{site}\n\n")).expect("write");
        loader.refresh().await.expect("with the key");
        let served = table.find("a.test").expect("served");
        assert_eq!(served.takeover().expect("loaded").keys().swap.len(), 1);
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn unreadable_source_keeps_the_table() {
        let table = Arc::new(SiteTable::new());
        let mut loader = SiteLoader::new(
            SiteSource::File(PathBuf::from("/nonexistent/xshield-sites.json")),
            Arc::clone(&table),
        );
        assert!(loader.refresh().await.is_err());
    }
}
