//! Names without a digit, such as `port-operations`, that the origin gave to
//! any login of a site. `GET /books/secret-plan` asks for a record if somebody
//! was shown it. `GET /notifications/unread-count` only names a function.
use std::collections::HashSet;

use super::{Digest16, Target};
use crate::context::ContextKey;

/// Bounds each of the two halves kept per site.
const NAMES: usize = 32_768;

/// The oldest half is dropped whenever the newest is full.
#[derive(Debug, Default)]
pub(crate) struct Names {
    recent: HashSet<Digest16>,
    older: HashSet<Digest16>,
}

/// Bounds the kinds of object kept per site.
const KINDS: usize = 4_096;

#[derive(Debug, Default)]
pub(crate) struct Kinds(HashSet<Digest16>);

impl Kinds {
    pub(crate) fn learn(&mut self, kinds: impl Iterator<Item = Digest16>) {
        for kind in kinds {
            if self.0.len() < KINDS {
                self.0.insert(kind);
            }
        }
    }

    /// Past the bound every kind counts as known.
    pub(super) fn contains(&self, kind: &Digest16) -> bool {
        self.0.len() >= KINDS || self.0.contains(kind)
    }
}

/// A name counts below its own collection only: `/user/profile` is not
/// `/settings/profile`.
pub(super) fn tag(key: &ContextKey, target: Target) -> Digest16 {
    let mut bytes = [0; 32];
    bytes[..16].copy_from_slice(&target.id);
    bytes[16..].copy_from_slice(&target.kind.unwrap_or_default());
    key.mac("business.name", &bytes)
}

/// Whether a word could be mistaken for a part of an address.
pub(super) fn word(text: &str) -> bool {
    !text.is_empty() && !text.bytes().any(|b| b.is_ascii_digit())
}

/// Words that never name a record, even if a user is called like that.
pub(super) fn function(word: &str) -> bool {
    matches!(
        word.to_ascii_lowercase().as_str(),
        "me" | "self" | "current" | "profile" | "info" | "mine" | "my" | "whoami"
    )
}

impl Names {
    pub(crate) fn learn(&mut self, names: &[Digest16]) {
        for name in names {
            if self.recent.contains(name) {
                continue;
            }
            if self.recent.len() >= NAMES {
                self.older = std::mem::take(&mut self.recent);
            }
            self.recent.insert(*name);
        }
    }

    pub(super) fn contains(&self, name: &Digest16) -> bool {
        self.recent.contains(name) || self.older.contains(name)
    }
}
