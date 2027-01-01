//! Where an identifier sits below its parents. `/lin/billing/issues/1` and
//! `/lin/ops-notes/issues/1` share an identifier, not an object. A place only
//! narrows evidence: it never supplies an object or a permission.
use super::{Action, ContextKey, Digest16, identifier, kind};
use crate::values::percent_decode;

const PARENTS: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Parent {
    value: Digest16,
    // Carries a digit, or follows a collection word: `projects/alpha`.
    named: bool,
    plural: bool,
}

/// The collection an identifier follows and the segments before it, nearest first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Place {
    collection: Digest16,
    parents: [Option<Parent>; PARENTS],
    // Everything above the parents, zero if there is nothing.
    above: u64,
    depth: usize,
}

fn version(word: &str) -> bool {
    word.strip_prefix('v')
        .is_some_and(|s| !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit()))
}

// Leading words that select an interface of the same application.
fn interface(word: &str) -> bool {
    let word = word.to_ascii_lowercase();
    version(&word)
        || matches!(word.as_str(), "api" | "rest" | "ajax" | "app" | "web")
        || Action::parse(&word).is_some()
}

fn plural(word: &str) -> bool {
    word.len() > 3
        && word.ends_with('s')
        && !word.ends_with("ss")
        && !word.bytes().any(|b| b.is_ascii_digit())
}

impl Place {
    /// Read the decoded path segments that precede an identifier.
    pub(super) fn read<S: AsRef<str>>(key: &ContextKey, before: &[S]) -> Option<Self> {
        let (last, rest) = before.split_last()?;
        let last = last.as_ref();
        if last.bytes().any(|b| b.is_ascii_digit()) {
            return None;
        }
        let collection = kind(key, last)?;
        let start = rest
            .iter()
            .position(|word| !interface(word.as_ref()))
            .unwrap_or(rest.len());
        let rest = rest.get(start..).unwrap_or_default();
        let mut parents = [None; PARENTS];
        for (offset, (slot, word)) in parents.iter_mut().zip(rest.iter().rev()).enumerate() {
            let word = word.as_ref();
            let outer = rest
                .get(..rest.len().saturating_sub(offset + 1))
                .unwrap_or_default();
            *slot = Some(Parent {
                value: key.mac("value", word.as_bytes()),
                named: word.bytes().any(|b| b.is_ascii_digit())
                    || outer.iter().any(|word| plural(word.as_ref())),
                plural: plural(word),
            });
        }
        let above = rest
            .len()
            .checked_sub(PARENTS)
            .and_then(|end| rest.get(..end))
            .filter(|above| !above.is_empty())
            .map_or(0, |above| {
                let above: Vec<_> = above.iter().map(AsRef::as_ref).collect();
                let digest = u128::from_be_bytes(key.mac("value", above.join("/").as_bytes()));
                u64::try_from(digest >> 64).unwrap_or_default()
            });
        Some(Self {
            collection,
            parents,
            above,
            depth: rest.len(),
        })
    }

    /// The place of `id` in a site-local link the origin rendered.
    pub(super) fn link(key: &ContextKey, url: &str, id: &str) -> Option<Self> {
        let path = url.split(['?', '#']).next()?.strip_prefix('/')?;
        let mut before = Vec::new();
        for segment in path.split('/').filter(|s| !s.is_empty()) {
            let segment = percent_decode(segment, false);
            if segment == id {
                return Self::read(key, &before);
            }
            before.push(segment);
        }
        None
    }

    /// The place of the rows a collection endpoint returns. Unlike a link, a
    /// response path can be a filter (`/my/orders`), so it needs a named parent.
    pub(super) fn listing(key: &ContextKey, path: &str) -> Option<Self> {
        let segments: Vec<_> = path
            .split('/')
            .filter(|s| !s.is_empty())
            .map(|s| percent_decode(s, false))
            .collect();
        if !segments.iter().all(|s| identifier(s)) {
            return None;
        }
        Self::read(key, &segments).filter(|place| {
            place
                .parents
                .first()
                .is_some_and(|p| p.is_some_and(|p| p.named))
        })
    }

    pub(super) fn collection(self) -> Digest16 {
        self.collection
    }

    /// `Some(true)` if an object at `other` has a different parent, `Some(false)`
    /// if no parent differs, `None` when the two paths cannot be compared.
    pub(super) fn differs(self, other: Self) -> Option<bool> {
        if self.collection != other.collection {
            return None;
        }
        let mut same = false;
        let mut certain = self.depth == other.depth;
        let mut differs = certain && self.above != other.above;
        for (index, pair) in self.parents.iter().zip(&other.parents).enumerate() {
            let (Some(left), Some(right)) = pair else {
                break;
            };
            if left.value == right.value {
                same = true;
            } else if index == 0 || !(left.plural && right.plural) {
                differs = true;
                certain |= left.named && right.named;
            }
        }
        if !differs {
            return Some(false);
        }
        // One application can list and open an object below unrelated route
        // words. Only comparable parents show that it is another object.
        (certain || same).then_some(true)
    }

    pub(super) fn conflicts(self, other: Self) -> bool {
        self.differs(other) == Some(true)
    }
}
