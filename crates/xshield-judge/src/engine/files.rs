//! Files that the origin's own pages load. A login may fetch exactly those,
//! without a model call: the page would not work without them, and the
//! address selects nothing beyond what the page already named.
use std::collections::{HashMap, HashSet};

use super::{
    ContextKey, Digest16, JevPort, Judge, Observation, RequestFacts, SiteSpec, SiteState,
    request_number,
};
use crate::assets;
use crate::business::{self, FileAddress, file_address};

/// Bounds the scripts and styles of one site whose parts are known.
const BUNDLES: usize = 2048;
/// A file may change under the same name, so its parts are read again.
const REREAD_MS: u64 = 10 * 60_000;
const PUBLIC_MS: u64 = 24 * 60 * 60_000;

/// What the edge has to do with the file it forwards.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileRead {
    /// Nothing. It names no other file.
    Leaf,
    /// It names other files, so every page load must pass the gateway.
    Bundle,
    /// The same, and its content is needed to learn which.
    Unread,
}

#[derive(Debug)]
struct Bundle {
    at: u64,
    parts: HashSet<Digest16>,
}

/// Shared by all sessions of a site, because the content of a file is.
#[derive(Debug, Default)]
pub(super) struct Files {
    bundles: HashMap<Digest16, Bundle>,
    /// Anyone can load a public page, so its files are open to any login.
    public: business::Files,
}

impl Files {
    pub(super) fn publish(&mut self, files: &HashSet<Digest16>, source: u128, now: u64) {
        for file in files {
            self.public
                .insert(*file, source, now, now.saturating_add(PUBLIC_MS));
        }
    }

    fn learn(&mut self, file: Digest16, parts: HashSet<Digest16>, now: u64) {
        if self.bundles.len() >= BUNDLES && !self.bundles.contains_key(&file) {
            let oldest = self.bundles.iter().min_by_key(|(_, bundle)| bundle.at);
            if let Some(oldest) = oldest.map(|(file, _)| *file) {
                self.bundles.remove(&oldest);
            }
        }
        self.bundles.insert(file, Bundle { at: now, parts });
    }

    /// Whatever loaded a file that names this one.
    fn parent(
        &self,
        mut loaded: impl Iterator<Item = (Digest16, u128)>,
        names: &[Digest16],
    ) -> Option<u128> {
        loaded.find_map(|(file, source)| {
            let parts = &self.bundles.get(&file)?.parts;
            names
                .iter()
                .any(|name| parts.contains(name))
                .then_some(source)
        })
    }

    fn read(&self, file: Digest16, path: &str, now: u64) -> FileRead {
        match self.bundles.get(&file) {
            _ if !assets::names_files(path) => FileRead::Leaf,
            Some(bundle) if now.saturating_sub(bundle.at) < REREAD_MS => {
                if bundle.parts.is_empty() {
                    FileRead::Leaf
                } else {
                    FileRead::Bundle
                }
            }
            _ => FileRead::Unread,
        }
    }
}

fn ttl_ms(site: &SiteSpec) -> u64 {
    site.business_ai()
        .map_or(0, |config| u64::from(config.evidence_ttl_minutes) * 60_000)
}

/// Which page named the file, and what the edge has to do with it.
#[derive(Clone, Copy)]
pub(super) struct Named {
    pub(super) source: u128,
    pub(super) read: FileRead,
}

fn at(
    key: &ContextKey,
    site: &SiteSpec,
    method: &str,
    path: &str,
    query: Option<&str>,
) -> Option<FileAddress> {
    if site.business_ai().is_none() || !matches!(method, "GET" | "HEAD") {
        return None;
    }
    file_address(key, site, path, query)
}

pub(super) fn named(
    key: &ContextKey,
    site: &SiteSpec,
    request: &RequestFacts<'_>,
    state: &mut SiteState,
    session: Option<Digest16>,
) -> Option<Named> {
    let now = request.now_ms;
    let at = at(key, site, request.method, request.path, request.query)?;
    if !request.body.is_empty()
        || request.body_over_limit
        || !request.method_overrides.is_empty()
        || request.route.is_some_and(|route| route.api().is_some())
    {
        return None;
    }
    let SiteState { store, files, .. } = state;
    let mut names = vec![at.file];
    if request.query.is_none() {
        names.extend(assets::hashed(key, request.path));
    }
    let own = session
        .and_then(|id| store.existing(id, now))
        .and_then(|session| session.business.as_mut());
    let source = if let Some(own) = own {
        if own.wrote(&at) {
            return None;
        }
        let source = own.files().named(at.file, now).or_else(|| {
            let source = files.parent(own.files().loaded(now), &names)?;
            let until = now.saturating_add(ttl_ms(site));
            own.files_mut().insert(at.file, source, now, until);
            Some(source)
        });
        if source.is_some() {
            own.files_mut().load(at.file);
        }
        source
    } else {
        None
    };
    let public = files.public.named(at.file, now).or_else(|| {
        let source = files.parent(files.public.loaded(now), &names)?;
        files.publish(&HashSet::from([at.file]), source, now);
        Some(source)
    });
    if public.is_some() {
        files.public.load(at.file);
    }
    Some(Named {
        source: source.or(public)?,
        read: files.read(at.file, request.path, now),
    })
}

impl<J: JevPort> Judge<J> {
    /// Learn what a script or style loads later, from its complete content.
    pub fn observe_file(&self, site: &SiteSpec, obs: &Observation<'_>, query: Option<&str>) {
        let Some(at) = at(&self.key, site, obs.method, obs.path, query)
            .filter(|_| obs.status == 200 && !obs.would_block)
        else {
            return;
        };
        let mime = obs.content_type.unwrap_or_default();
        let mut parts = assets::references(&self.key, obs.path, mime, obs.body, true);
        parts.extend(assets::hashes(&self.key, obs.path, obs.body));
        let entry = self.site(site.name());
        entry.lock().files.learn(at.file, parts, obs.now_ms);
    }

    /// The files of a page that any visitor may open.
    pub(super) fn publish_files(
        &self,
        site: &SiteSpec,
        obs: &Observation<'_>,
        files: &HashSet<Digest16>,
        bundle: bool,
    ) {
        if site.business_ai().is_none() {
            return;
        }
        if bundle {
            self.observe_file(site, obs, None);
        } else if !files.is_empty() {
            let source = request_number(obs.request_id);
            let entry = self.site(site.name());
            entry.lock().files.publish(files, source, obs.now_ms);
        }
    }
}
