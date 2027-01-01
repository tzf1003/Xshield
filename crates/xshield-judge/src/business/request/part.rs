//! Which objects a request works on, and which it only names. Only an object
//! that is certainly just named loses the need for a permission of its own.
use super::{ContextKey, Submitted, Target, id_field, kind, leaf};
use crate::values::path_segment;
use xshield_core::context::business::Part;

impl Submitted {
    /// Whether a field names another kind of object than the route works on.
    fn refers(&self, key: &ContextKey, target: Target, at: &str) -> bool {
        let Some(own) = self.collection.filter(|_| !own_number(at)) else {
            return false;
        };
        let name = leaf(at.trim_end_matches("[]"));
        // The word in `postIds` says too little to be a kind, but it is a word.
        kind(key, name).map_or_else(|| other_stem(name), |_| target.kind != Some(own))
    }

    /// Whether a new row brings this number with it: a code that its author
    /// typed, or a random `id` that the browser made. `patientId` refers to
    /// another row, and a plain `id` may overwrite one.
    pub(in crate::business) fn numbers(&self, target: Target) -> bool {
        let Some(at) = self.spot(target) else {
            return false;
        };
        let Some(field) = at.strip_prefix("body.").filter(|f| !f.contains(['.', '['])) else {
            return false;
        };
        let field = field.to_ascii_lowercase().replace(['-', '_'], "");
        if !id_field(&field) {
            return false;
        }
        // `pending_post_id` for `/posts`: the page numbers it before the server.
        if field.starts_with("pending") && target.kind == self.collection {
            return true;
        }
        if matches!(field.as_str(), "id" | "uuid" | "guid") {
            return self.random.contains(&target.id);
        }
        !field.ends_with("id") && !field.ends_with("ids")
    }

    /// Whether the request selects no object that it could change itself.
    pub(in crate::business) fn only_refers(
        &self,
        key: &ContextKey,
        targets: &[Target],
        word: &str,
        below: bool,
    ) -> bool {
        !targets.is_empty()
            && targets.iter().all(|target| {
                self.spot(*target).is_some_and(|at| {
                    // `/patients/3/notes` creates a note below patient 3.
                    if path_segment(&at).is_some() {
                        return below;
                    }
                    self.refers(key, *target, &at)
                        // `/system/post` creates what `postId` names.
                        && stem(leaf(at.trim_end_matches("[]"))).as_deref()
                            != Some(plain(word).trim_end_matches('s'))
                })
            })
    }

    /// The part of every target, in the same order.
    pub(in crate::business) fn parts(
        &self,
        key: &ContextKey,
        targets: &[Target],
        action: &str,
    ) -> Vec<Part> {
        let spots: Vec<_> = targets.iter().map(|target| self.spot(*target)).collect();
        if action == "create" {
            // A plain `id`, or `patientId` below `/patients`, may name a row
            // that the new one replaces.
            return spots
                .iter()
                .map(|at| {
                    let at = at.as_deref().filter(|at| path_segment(at).is_none());
                    let same = |at: &str| {
                        let named = kind(key, leaf(at.trim_end_matches("[]")));
                        named.is_some() && named == self.collection
                    };
                    if at.is_some_and(|at| same(at) || own_number(at)) {
                        Part::Operated
                    } else {
                        Part::Mentioned
                    }
                })
                .collect();
        }
        // `/projects/3/members/9` works on member 9.
        let last = spots
            .iter()
            .flatten()
            .filter_map(|at| path_segment(at))
            .max();
        let mut parts: Vec<_> = targets
            .iter()
            .zip(&spots)
            .map(|(target, at)| {
                let Some(at) = at else {
                    return Part::Operated;
                };
                let named = if let Some(segment) = path_segment(at) {
                    Some(segment) < last
                } else {
                    // Only an edit commonly sends the numbers of other objects.
                    action == "edit" && (self.refers(key, *target, at) || beside(at, &spots))
                };
                if named {
                    Part::Mentioned
                } else {
                    Part::Operated
                }
            })
            .collect();
        if !parts.contains(&Part::Operated) {
            parts.fill(Part::Operated);
        }
        parts
    }
}

/// Whether the same object also has an id: `postCode` beside `postId`.
fn beside(at: &str, spots: &[Option<String>]) -> bool {
    let (row, name) = at.rsplit_once('.').unwrap_or(("", at));
    let name = plain(name);
    let word = ["key", "code", "no", "number"]
        .iter()
        .find_map(|end| name.strip_suffix(end))
        .unwrap_or_default();
    !word.is_empty()
        && spots.iter().flatten().any(|other| {
            other
                .rsplit_once('.')
                .is_some_and(|(at, id)| at == row && plain(id) == format!("{word}id"))
        })
}

fn plain(name: &str) -> String {
    name.to_ascii_lowercase().replace(['-', '_'], "")
}

fn stem(name: &str) -> Option<String> {
    let name = plain(name);
    let stem = name
        .strip_suffix("ids")
        .or_else(|| name.strip_suffix("id"))?;
    Some(stem.to_owned())
}

/// Whether a field such as `postId` has a word of its own. `rowId` has not.
fn other_stem(name: &str) -> bool {
    stem(name).is_some_and(|stem| {
        !matches!(
            stem.as_str(),
            "" | "u"
                | "uu"
                | "gu"
                | "row"
                | "record"
                | "object"
                | "item"
                | "target"
                | "data"
                | "entity"
                | "node"
                | "edge"
                | "request"
                | "input"
                | "param"
                | "key"
                | "ref"
                | "obj"
                | "res"
                | "resource"
                | "biz"
                | "business"
                | "main"
                | "self"
                | "my"
        )
    })
}

/// `id` and `ids` name no other kind of object.
fn own_number(at: &str) -> bool {
    matches!(
        leaf(at.trim_end_matches("[]"))
            .to_ascii_lowercase()
            .as_str(),
        "id" | "ids"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_parent_or_another_kind_in_an_edit_is_just_mentioned() {
        use Part::{Mentioned as M, Operated as O};
        // Kinds: 1 is the collection of the route.
        for (action, spots, expected) in [
            ("view", &[("path[1]", 2), ("path[3]", 1)][..], &[M, O][..]),
            ("delete", &[("path[2]", 1), ("path[2]", 1)], &[O, O]),
            (
                "edit",
                &[("body.orderId", 1), ("body.customerId", 3)],
                &[O, M],
            ),
            ("edit", &[("body.id", 1), ("body.items[].id", 3)], &[O, O]),
            // An added `id` must not excuse the record that is deleted.
            (
                "delete",
                &[("body.id", 1), ("body.applicationId", 3)],
                &[O, O],
            ),
            // Nothing says which one the operation changes.
            (
                "edit",
                &[("body.customerId", 3), ("body.doctorId", 4)],
                &[O, O],
            ),
            ("create", &[("body.doctorId", 4)], &[M]),
        ] {
            let targets: Vec<_> = (0_u8..)
                .zip(spots)
                .map(|(id, (_, kind))| Target {
                    id: [id; 16],
                    kind: Some([*kind; 16]),
                })
                .collect();
            let fields = Submitted {
                collection: Some([1; 16]),
                spots: targets
                    .iter()
                    .zip(spots)
                    .map(|(target, (at, _))| (*target, (*at).to_owned()))
                    .collect(),
                ..Submitted::default()
            };
            assert_eq!(
                fields.parts(&ContextKey::new(vec![3; 32]), &targets, action),
                expected,
                "{action} {spots:?}"
            );
        }
    }
}
