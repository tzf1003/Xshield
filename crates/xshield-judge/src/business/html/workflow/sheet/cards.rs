//! Match an empty fragment marker immediately followed by a numbered card.
//! Only a permalink inside that card can explain a read of the marked name.
use super::{Ancestor, Reader, Tag, Target, navigation};
use crate::business::{Action, checked_operation};
use std::collections::HashMap;

type Mark = [u8; 16];

#[derive(Default)]
pub(super) struct Cards {
    // Track duplicates even when the other occurrence isn't a usable marker.
    ids: HashMap<Mark, bool>,
    owners: HashMap<Mark, bool>,
    marker: Option<(usize, Mark)>,
    current: Option<(usize, Target, Mark)>,
    links: Vec<navigation::Card>,
    overflow: bool,
}

impl Cards {
    pub(super) fn end(&mut self, depth: usize) {
        if self.current.is_some_and(|(at, ..)| at >= depth) {
            self.current = None;
        }
        if self.marker.is_some_and(|(at, _)| at > depth) {
            self.marker = None;
        }
    }

    pub(super) fn tag(
        &mut self,
        reader: &Reader<'_>,
        tag: &Tag<'_>,
        caption: &str,
        here: &Ancestor,
        stack: &[Ancestor],
    ) {
        if self.overflow {
            return;
        }
        let before = self.marker.take();
        let depth = stack.len();
        let numbered = tag
            .id(reader)
            .filter(|row| row.id.bytes().all(|b| b.is_ascii_digit()) && !reader.sensitive(row.id));
        if let Some(row) = numbered {
            if self.owners.len() >= 256 {
                self.overflow = true;
                return;
            }
            let key = reader.key.mac("value", row.id.as_bytes());
            self.owners
                .entry(key)
                .and_modify(|v| *v = true)
                .or_insert(false);
        }
        if let Some(name) = tag.get("id").filter(|id| navigation::card_name(id)) {
            if self.ids.len() == 256 {
                self.overflow = true;
                return;
            }
            let id = reader.key.mac("value", name.as_bytes());
            let duplicate = self.ids.insert(id, false).is_some();
            if duplicate {
                self.ids.insert(id, true);
            } else if !here.blocked
                && here.object.is_none()
                && tag.name == "div"
                && caption.trim().is_empty()
                && !reader.sensitive(name)
            {
                self.marker = Some((depth, id));
            }
        }
        if here.blocked {
            return;
        }
        if let Some((at, id)) = before
            && at == depth
            && matches!(tag.name.as_str(), "div" | "article" | "li")
            && let Some(owner) = here.object
            && numbered.is_some()
            && !stack.iter().any(|p| p.object.is_some() || p.name == "form")
        {
            self.current = Some((depth, owner, id));
        }
        let Some((at, owner, id)) = self.current else {
            return;
        };
        if tag.name == "a"
            && here.object == Some(owner)
            && !stack[at..]
                .iter()
                .any(|p| matches!(p.name.as_str(), "a" | "form"))
            && (tag
                .get("rel")
                .is_some_and(|v| v.eq_ignore_ascii_case("bookmark"))
                || tag
                    .get("title")
                    .is_some_and(|v| v.eq_ignore_ascii_case("permalink")))
        {
            if self.links.len() >= 64 {
                self.overflow = true;
            } else if let Some(card) = permalink(reader, tag, caption, owner, id) {
                self.links.push(card);
            } else {
                // A second, incompatible permalink on the same card prevents
                // that card from establishing a unique read.
                self.owners.insert(owner.id, true);
            }
        }
    }

    pub(super) fn finish(self) -> Vec<navigation::Card> {
        if self.overflow {
            return Vec::new();
        }
        self.links
            .iter()
            .copied()
            .filter(|card| {
                self.ids.get(&card.target.id) == Some(&false)
                    && self.owners.get(&card.owner.id) == Some(&false)
                    && self
                        .links
                        .iter()
                        .filter(|link| {
                            card.owner.id == link.owner.id || card.target.id == link.target.id
                        })
                        .count()
                        == 1
            })
            .collect()
    }
}

fn permalink(
    reader: &Reader<'_>,
    tag: &Tag<'_>,
    caption: &str,
    owner: Target,
    marker: Mark,
) -> Option<navigation::Card> {
    let location = navigation::Location::link(reader, tag)?;
    let (collection, name) = navigation::card_path(tag.get("href")?)?;
    if location.query.is_some()
        || tag
            .get("rel")
            .is_some_and(|rel| !rel.eq_ignore_ascii_case("bookmark"))
        || reader.key.mac("value", name.as_bytes()) != marker
        || tag.attrs.iter().any(|(k, _)| {
            k.starts_with("data-")
                || k.starts_with("on")
                || matches!(k.as_str(), "ping" | "formaction")
        })
        || [
            tag.get("aria-label").unwrap_or_default(),
            tag.get("title").unwrap_or_default(),
            caption,
        ]
        .iter()
        .any(|s| !matches!(checked_operation(s.trim()), Ok(None | Some(Action::View))))
    {
        return None;
    }
    Some(navigation::Card {
        path: location.path,
        needs_marker: !name.bytes().any(|b| b.is_ascii_digit()),
        target: Target {
            id: marker,
            kind: Some(navigation::card_kind(reader.key, collection)),
        },
        owner,
    })
}
