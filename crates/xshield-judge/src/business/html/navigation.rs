//! Exact, site-local links used to qualify reads and audit revision comparisons.
//! A directory identifier is insufficient: two documents may share one.
use super::{Reader, Tag, forms, pair};
use crate::business::{Action, Target, checked_operation, kind, kind_words};
use crate::context::ContextKey;
use crate::engine::RequestFacts;

type Mark = [u8; 16];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::business) struct Location {
    pub path: Mark,
    pub query: Option<Mark>,
}

pub(super) fn history(query: &str) -> bool {
    query.split_once('=').is_some_and(|(key, value)| {
        !key.is_empty()
            && key.len() <= 32
            && key.bytes().all(|c| c.is_ascii_alphabetic())
            && matches!(value, "versions" | "history" | "revisions")
    })
}

impl Location {
    fn read(key: &ContextKey, path: &str, query: Option<&str>) -> Option<Self> {
        (forms::path_ok(path) && query.is_none_or(history)).then(|| Self {
            path: key.mac("business.document", path.as_bytes()),
            query: query.map(|q| key.mac("business.query", q.as_bytes())),
        })
    }

    pub(in crate::business::html) fn link(reader: &Reader<'_>, tag: &Tag<'_>) -> Option<Self> {
        if tag.name != "a"
            || ["download", "onclick", "target", "hidden"]
                .iter()
                .any(|k| tag.get(k).is_some())
        {
            return None;
        }
        let href = tag.get("href")?;
        if reader.sensitive(href) {
            return None;
        }
        let (path, query) = href
            .split_once('?')
            .map_or((href, None), |(p, q)| (p, Some(q)));
        Self::read(reader.key, path, query)
    }
}

pub(in crate::business) struct Visit {
    pub location: Location,
    pub nested: Option<crate::business::Target>,
    pub post: bool,
    pub selection: Option<Box<pair::Submission>>,
}

impl Visit {
    // Display the same document across its detail, history and comparison,
    // even if the origin currently proves no more than a folder reference.
    // Lookup and in-flight checks still operate on the original target.
    pub(in crate::business) fn display(&self, targets: &[Target]) -> Option<Target> {
        let [one] = targets else { return None };
        let nested = self.nested?;
        (one.id == nested.id || one.id == self.location.path).then_some(Target {
            id: self.location.path,
            kind: nested.kind,
        })
    }

    pub(in crate::business) fn read(
        key: &ContextKey,
        site: &xshield_core::context::SiteSpec,
        req: &RequestFacts<'_>,
    ) -> Option<Self> {
        // Browser navigation metadata may disqualify a request. It never
        // supplies a link, page observation, identity, or right.
        for (name, expected) in [
            ("sec-fetch-dest", "document"),
            ("sec-fetch-mode", "navigate"),
            ("sec-fetch-site", "same-origin"),
        ] {
            if super::dependency::single(req, name)? != expected {
                return None;
            }
        }
        let location = Location::read(key, req.path, req.query)?;
        let post = match req.method {
            "GET" if req.body.is_empty() => false,
            "POST" if location.query.is_some() => true,
            _ => return None,
        };
        let nested = nested(key, req.path);
        let selection = if post {
            pair::submission(key, site, req).map(Box::new)
        } else {
            None
        };
        Some(Self {
            location,
            nested,
            post,
            selection,
        })
    }
}

// A collection hint preceding a numbered directory can differ from the
// document type on the link. Only its full, unmodified path can resolve it.
fn nested(key: &ContextKey, path: &str) -> Option<crate::business::Target> {
    let id = folder(path)?;
    Some(crate::business::Target {
        id: key.mac("value", id.as_bytes()),
        kind: Some(crate::business::route_kind(key, path)?),
    })
}

fn folder(path: &str) -> Option<String> {
    let (parent, name) = path.rsplit_once('/')?;
    if name.is_empty()
        || !name
            .bytes()
            .all(|c| c.is_ascii_alphabetic() || b"-_".contains(&c))
        || !parent.bytes().any(|c| c.is_ascii_digit())
    {
        return None;
    }
    let (None, Some(id)) = super::link(path)? else {
        return None;
    };
    // A numeric parent is already covered by the normal route template.
    // Keep its resource and endpoint semantics, e.g. /orders/731/summary.
    id.bytes()
        .any(|byte| byte.is_ascii_alphabetic())
        .then_some(id)
}

// Keep plain route words out of this heuristic.
pub(super) fn card_name(s: &str) -> bool {
    (3..=64).contains(&s.len())
        && !s
            .strip_prefix('v')
            .is_some_and(|v| v.bytes().all(|b| b.is_ascii_digit()))
        && s.bytes().any(|b| b.is_ascii_alphabetic())
        && s.bytes()
            .any(|b| b.is_ascii_digit() || b.is_ascii_uppercase())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
        && checked_operation(s) == Ok(None)
}

fn card_shape(path: &str) -> Option<(&str, &str)> {
    let (collection, name) = path.strip_prefix('/')?.split_once('/')?;
    (!collection.is_empty()
        && collection != name
        && collection
            .bytes()
            .all(|b| b.is_ascii_alphabetic() || b"-_".contains(&b))
        && checked_operation(collection) == Ok(None)
        && card_name(name))
    .then_some((collection, name))
}

// Mask a short code even if the column is too short to establish a type.
pub(in crate::business) fn card_path(path: &str) -> Option<(&str, &str)> {
    card_shape(path).filter(|(collection, _)| !kind_words(collection).is_empty())
}

// A collection may lose its inferred type during singularization (news → new).
// Keep an exact local namespace in that case instead of using an untyped ID.
pub(in crate::business) fn card_kind(key: &ContextKey, collection: &str) -> Mark {
    kind(key, collection)
        .unwrap_or_else(|| key.mac("business.card.collection", collection.as_bytes()))
}

// A mixed alphanumeric folder and its children look like literal route
// words to the generic template. Keep only the prefix before that folder.
pub(crate) fn document_template(path: &str) -> Option<String> {
    if let Some((collection, _)) = card_shape(path) {
        let prefix = xshield_core::path_template::function_template(&format!("/{collection}"))?;
        return Some(format!("{prefix}/{{id}}"));
    }
    let id = folder(path)?;
    if !forms::path_ok(path) {
        return None;
    }
    let (root, _) = path.split_once(&format!("/{id}/"))?;
    let prefix = if root.is_empty() {
        String::new()
    } else {
        xshield_core::path_template::function_template(root)?
    };
    Some(format!("{prefix}/{{id}}/{{id}}"))
}

#[derive(Debug, Default, Clone)]
pub(in crate::business) struct Page {
    /// A complete document can have no eligible links or comparison menu.
    pub complete: bool,
    pub links: Vec<(Location, Option<Target>)>,
    pub named: Vec<Named>,
    pub cards: Vec<Card>,
    pub menu: Option<Box<pair::Menu>>,
}

/// A card's internal row ID and public document address are separate keys.
/// Neither may be used as an alias when looking up other operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::business) struct Card {
    pub path: Mark,
    pub target: Target,
    pub owner: Target,
    // Paths containing digits already carry a mandatory object in path_part.
    pub needs_marker: bool,
}

// Keep the claims local to the HTML walk. An ordinary link is also handled
// by the generic control reader, so it cannot be silently retyped as a
// document link. Neither conflicting claim can justify an exact navigation.
#[derive(Default)]
pub(super) struct Destinations(Vec<Destination>);

struct Destination {
    location: Location,
    named: Option<Named>,
    ordinary: Option<Target>,
    conflict: bool,
}

impl Destinations {
    pub(super) fn observe(
        &mut self,
        reader: &Reader<'_>,
        tag: &Tag<'_>,
        caption: &str,
        declared: bool,
    ) {
        let Some(location) = Location::link(reader, tag) else {
            return;
        };
        let nested = tag
            .get("href")
            .filter(|_| location.query.is_none())
            .and_then(|path| nested(reader.key, path));
        let named = if declared {
            let Some(parent) = nested else { return };
            Named::from_link(reader, tag, caption, location, parent.id)
        } else {
            None
        };
        let ordinary = nested.filter(|_| !declared);
        let mut conflict = declared && named.is_none();
        // Even a later destination outside the budget can invalidate a
        // retained claim. Keep its original key so a third alias also fails.
        for prior in &mut self.0 {
            if prior.location != location && ordinary.is_some() && ordinary == prior.ordinary {
                prior.conflict = true;
                conflict = true;
            }
        }
        if let Some(prior) = self.0.iter_mut().find(|d| d.location == location) {
            prior.conflict |= conflict || prior.named != named;
            prior.ordinary = prior.ordinary.or(ordinary);
        } else if self.0.len() < 64 {
            self.0.push(Destination {
                location,
                named,
                ordinary,
                conflict,
            });
        }
    }

    pub(super) fn finish(self) -> Page {
        let mut page = Page::default();
        for item in self.0.into_iter().filter(|item| !item.conflict) {
            page.links.push((item.location, item.ordinary));
            page.named.extend(item.named);
        }
        page
    }
}

/// A structured name and its URL identify one document. The directory is
/// only a hint. The scoped key is deliberately outside the value namespace.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::business) struct Named {
    pub target: Target,
    pub name: Mark,
    pub parent: Mark,
}

impl Named {
    fn from_link(
        reader: &Reader<'_>,
        tag: &Tag<'_>,
        caption: &str,
        location: Location,
        parent: Mark,
    ) -> Option<Self> {
        let owner = tag.id(reader)?;
        let (folder, rest) = owner.id.split_once(':')?;
        let path = tag.get("href")?;
        if reader.sensitive(owner.id)
            || !folder.bytes().any(|c| c.is_ascii_digit())
            || rest.split(':').any(|word| {
                word.is_empty()
                    || !word
                        .bytes()
                        .all(|c| c.is_ascii_alphabetic() || b"-_".contains(&c))
            })
            || !path.ends_with(&format!("/{}", owner.id.replace(':', "/")))
            || tag.attrs.iter().any(|(k, _)| {
                k.starts_with("data-can-")
                    || matches!(k.as_str(), "data-action" | "data-operation" | "formaction")
            })
            || tag
                .attrs
                .iter()
                .filter(|(k, _)| k.strip_prefix("data-").is_some_and(super::id_field))
                .count()
                != 1
            || [tag.get("aria-label").unwrap_or_default(), caption]
                .iter()
                .any(|text| {
                    !matches!(
                        checked_operation(text.trim()),
                        Ok(None | Some(Action::View))
                    )
                })
        {
            return None;
        }
        if parent != reader.key.mac("value", folder.as_bytes()) {
            return None;
        }
        Some(Self {
            target: Target {
                id: location.path,
                kind: owner.kind,
            },
            name: reader.key.mac("value", owner.id.as_bytes()),
            parent,
        })
    }
}
