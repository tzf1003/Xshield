//! What the page script saw change from outside the page's own code.
//!
//! These reports come from the browser. A mark belongs to the page it was seen
//! on: a later clean report from that page cannot remove it, and a reloaded
//! page starts without it. They only ever add doubt: nothing here grants or
//! refuses a request.

use std::collections::BTreeMap;

use xshield_core::context::business::{BusinessInput, SessionTamper, Tamper};

use super::{Action, request::Report};
use crate::context::Digest16;

// Past this many controls the oldest page gives way; with none older, the
// login only remembers that something else changed.
const CONTROLS: usize = 256;

#[derive(Debug, Default)]
pub(super) struct Tampering {
    controls: BTreeMap<(u128, Digest16, Action), Tamper>,
    other: bool,
    watched: bool,
}

impl Tampering {
    pub(super) fn record(&mut self, report: &Report) {
        self.watched = true;
        self.other |= report.tamper.is_some();
        for item in &report.items {
            if let Some(cause) = item.tamper {
                self.keep((report.page, item.id, item.action), cause);
            }
        }
    }

    fn keep(&mut self, key: (u128, Digest16, Action), cause: Tamper) {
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
        // A write sent from the console is the same as using a control that
        // is not there. A read is only worth remembering.
        let write = action.filter(|action| *action != Action::View);
        if scripted {
            match write {
                Some(action) if !ids.is_empty() => {
                    for &id in ids {
                        self.keep((page.unwrap_or_default(), id, action), Tamper::Script);
                    }
                }
                _ => self.other = true,
            }
        }
        for (target, &id) in input.targets.iter_mut().zip(ids) {
            target.tamper = self
                .controls
                .iter()
                .find_map(|(&(seen, at, changed), &cause)| {
                    (here(seen) && at == id && Some(changed) == action).then_some(cause)
                });
        }
        let elsewhere = self.other
            || self.controls.keys().any(|&(seen, id, changed)| {
                !here(seen) || !ids.contains(&id) || Some(changed) != action
            });
        input.session_tamper = if elsewhere {
            SessionTamper::Other
        } else if self.watched {
            SessionTamper::None
        } else {
            SessionTamper::Unobserved
        };
    }
}
