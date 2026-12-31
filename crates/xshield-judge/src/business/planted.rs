//! Links that a login wrote into its own content, such as a comment. Seeing
//! them on a page later says nothing about what the origin would show.
use std::collections::HashSet;

use super::html::{address, link};
use super::{Action, Target, route_kind};
use crate::context::{ContextKey, Digest16};

/// Bounds the links read from one request and remembered by one session.
const WRITTEN: usize = 64;
const PLANTED: usize = 1024;

/// What following one link would do. The same value for a link as written
/// into a field and as rendered by a page.
pub(super) fn mark(
    key: &ContextKey,
    url: &str,
    action: Option<Action>,
    id: &str,
) -> Option<Digest16> {
    let path = url.split(['?', '#']).next()?.trim_matches('/');
    let action = action
        .filter(|a| *a != Action::View)
        .map_or("", Action::name);
    Some(key.mac(
        "business.planted",
        format!("{path}\0{action}\0{id}").as_bytes(),
    ))
}

pub(super) struct Written {
    mark: Option<Digest16>,
    address: Option<Digest16>,
    // The object, if the address does not name it by itself.
    selected: Option<Target>,
}

/// The local links in one submitted text, as markup or as bare addresses.
pub(super) fn written(key: &ContextKey, text: &str, found: &mut Vec<Written>) {
    let parts =
        text.split(|c: char| c.is_whitespace() || c.is_control() || "\"'<>()[]{}|`,\\".contains(c));
    for part in parts.filter(|part| part.contains('/')) {
        let part = part.trim_end_matches(['.', ';', '!', '。', '，', '；', '、']);
        let local = match part.split_once("//") {
            Some((_, rest)) => rest.find('/').and_then(|at| rest.get(at..)),
            None => part.find('/').and_then(|at| part.get(at..)),
        };
        // `href=patients/9` is relative, `x:/patients/9` is not.
        let whole = part.rsplit('=').next().filter(|s| !s.starts_with('/'));
        for url in local
            .map(str::to_owned)
            .into_iter()
            .chain(whole.map(|s| format!("/{s}")))
        {
            if found.len() >= WRITTEN {
                return;
            }
            // No address that can be evidence contains a colon.
            let url = url.split(':').next().unwrap_or_default();
            let url = url.replace("&amp;", "&");
            let path = url.split(['?', '#']).next().unwrap_or_default();
            let numbered = |text: &str| text.bytes().any(|b| b.is_ascii_digit());
            if !numbered(&url) {
                continue;
            }
            let (action, id) = link(&url).unwrap_or_default();
            found.push(Written {
                mark: id.as_deref().and_then(|id| mark(key, &url, action, id)),
                address: numbered(path).then(|| address(key, "GET", path)).flatten(),
                selected: id
                    .filter(|_| !numbered(path) && matches!(action, None | Some(Action::View)))
                    .map(|id| Target {
                        id: key.mac("value", id.as_bytes()),
                        kind: route_kind(key, path),
                    }),
            });
        }
    }
}

#[derive(Debug, Default)]
pub(super) struct Planted {
    links: HashSet<Digest16>,
    // Past the bound no link is above suspicion.
    full: bool,
}

impl Planted {
    /// Remember the links that this session had not been offered before.
    pub(super) fn record(
        &mut self,
        written: &[Written],
        offered: impl Fn(Digest16) -> bool,
        known: impl Fn(Target) -> bool,
    ) {
        for link in written {
            if link.address.is_some_and(&offered) || link.selected.is_some_and(&known) {
                continue;
            }
            for mark in [link.mark, link.address].into_iter().flatten() {
                self.full |= self.links.len() >= PLANTED && !self.links.contains(&mark);
                if !self.full {
                    self.links.insert(mark);
                }
            }
        }
    }

    pub(super) fn contains(&self, link: Digest16) -> bool {
        self.full || self.links.contains(&link)
    }
}
