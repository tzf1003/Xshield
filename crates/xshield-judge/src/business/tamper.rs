//! What the page script saw change from outside the page's own code.
//!
//! These reports come from the browser. A mark belongs to the page it was seen
//! on: a later clean report from that page cannot remove it, and a reloaded
//! page starts without it. They only ever add doubt: nothing here grants or
//! refuses a request.

use std::collections::BTreeMap;

use xshield_core::context::business::{BusinessInput, SentBy, SessionTamper, Tamper};

use super::{Action, request::Report};
use crate::context::Digest16;

// Past this many controls the oldest page gives way; with none older, the
// login only remembers that something else changed.
const CONTROLS: usize = 256;

#[derive(Debug, Default)]
pub(super) struct Tampering {
    /// No action means a selection, which any write on the object submits.
    controls: BTreeMap<(u128, Digest16, Option<Action>), Tamper>,
    other: bool,
    watched: bool,
}

impl Tampering {
    pub(super) fn record(&mut self, report: &Report) {
        self.watched = true;
        self.other |= report.tamper.is_some();
        for item in &report.items {
            if let Some(cause) = item.tamper {
                self.keep((report.page, item.id, Some(item.action)), cause);
            }
        }
        for &(id, cause) in &report.forced {
            self.keep((report.page, id, None), cause);
        }
    }

    /// What was done to this control, in the newest report of the page or before.
    pub(super) fn on(&self, page: u128, id: Digest16, action: Option<Action>) -> Option<Tamper> {
        self.controls.get(&(page, id, action)).copied()
    }

    /// Whether anything changed on this page that its own code did not do. A
    /// change without a page counts for every page.
    pub(super) fn altered(&self, page: u128) -> bool {
        self.other || self.controls.keys().any(|(seen, ..)| *seen == page)
    }

    fn keep(&mut self, key: (u128, Digest16, Option<Action>), cause: Tamper) {
        if self.controls.len() >= CONTROLS && !self.controls.contains_key(&key) {
            self.other = true;
            // Page ids are ordered by time.
            match self.controls.first_key_value() {
                Some((oldest, _)) if oldest.0 < key.0 => self.controls.pop_first(),
                _ => return,
            };
        }
        self.controls.insert(key, cause);
    }

    /// Add what is known to `input`, whose targets are `ids` in the same order.
    /// `page` is the page the request reports from, when it says. A request
    /// that does not say is held to every page of the login. `scripted` says
    /// it did not come from the page's own code.
    pub(super) fn apply(
        &mut self,
        input: &mut BusinessInput,
        ids: &[Digest16],
        action: Option<Action>,
        page: Option<u128>,
        scripted: bool,
    ) {
        let here = |seen: u128| page.is_none_or(|page| page == seen);
        input.sent_by = match page {
            None => SentBy::Unobserved,
            Some(_) if scripted => SentBy::Script,
            Some(_) => SentBy::Page,
        };
        let write = action.map_or(input.action == "unknown", |action| action != Action::View);
        let applies = |changed: Option<Action>| match changed {
            Some(changed) => Some(changed) == action,
            None => write,
        };
        for (target, &id) in input.targets.iter_mut().zip(ids) {
            target.tamper = self
                .controls
                .iter()
                .find_map(|(&(seen, at, changed), &cause)| {
                    (here(seen) && at == id && applies(changed)).then_some(cause)
                });
        }
        let elsewhere = self.other
            || self
                .controls
                .keys()
                .any(|&(seen, id, changed)| !here(seen) || !ids.contains(&id) || !applies(changed));
        input.session_tamper = if elsewhere {
            SessionTamper::Other
        } else if self.watched {
            SessionTamper::None
        } else {
            SessionTamper::Unobserved
        };
    }
}

#[cfg(test)]
mod tests {
    use xshield_core::context::business::TargetEvidence;

    use super::*;

    #[test]
    fn a_forced_choice_counts_for_any_write_on_its_object_and_not_for_a_read() {
        let id = Digest16::default();
        let mut tampering = Tampering::default();
        tampering.record(&Report {
            button: None,
            click: None,
            tamper: None,
            scripted: false,
            page: 7,
            seq: 1,
            items: Vec::new(),
            selections: Vec::new(),
            forced: vec![(id, Tamper::DomEdit)],
        });
        for (action, expected) in [
            (Action::Edit, Some(Tamper::DomEdit)),
            (Action::Approve, Some(Tamper::DomEdit)),
            (Action::View, None),
        ] {
            let mut input = BusinessInput {
                targets: vec![TargetEvidence::default()],
                ..BusinessInput::default()
            };
            tampering.apply(&mut input, &[id], Some(action), Some(7), false);
            assert_eq!(input.targets[0].tamper, expected);
        }
    }
}
