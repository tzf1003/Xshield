//! What the page script saw change from outside the page's own code.
//!
//! These reports come from the browser. They are kept for the whole login so a
//! later clean report cannot remove them, and only ever add doubt: nothing
//! here grants or refuses a request.

use std::collections::BTreeMap;

use xshield_core::context::business::{BusinessInput, SessionTamper, Tamper};

use super::{Action, request::Report};
use crate::context::Digest16;

// Past this many controls the login only remembers that something else changed.
const CONTROLS: usize = 256;

#[derive(Debug, Default)]
pub(super) struct Tampering {
    controls: BTreeMap<(Digest16, Action), Tamper>,
    other: bool,
    watched: bool,
}

impl Tampering {
    pub(super) fn record(&mut self, report: &Report) {
        self.watched = true;
        self.other |= report.tamper.is_some();
        for item in &report.items {
            if let Some(cause) = item.tamper {
                self.keep(item.id, item.action, cause);
            }
        }
    }

    fn keep(&mut self, id: Digest16, action: Action, cause: Tamper) {
        if self.controls.len() < CONTROLS || self.controls.contains_key(&(id, action)) {
            self.controls.insert((id, action), cause);
        } else {
            self.other = true;
        }
    }

    /// Add what is known to `input`, whose targets are `ids` in the same order.
    /// `scripted` says this request did not come from the page's own code.
    pub(super) fn apply(
        &mut self,
        input: &mut BusinessInput,
        ids: &[Digest16],
        action: Option<Action>,
        scripted: bool,
    ) {
        // A write sent from the console is the same as using a control that
        // is not there. A read is only worth remembering.
        let write = action.filter(|action| *action != Action::View);
        if scripted {
            match write {
                Some(action) if !ids.is_empty() => {
                    for &id in ids {
                        self.keep(id, action, Tamper::Script);
                    }
                }
                _ => self.other = true,
            }
        }
        for (target, &id) in input.targets.iter_mut().zip(ids) {
            target.tamper = action.and_then(|action| self.controls.get(&(id, action)).copied());
        }
        let elsewhere = self.other
            || self
                .controls
                .keys()
                .any(|(id, changed)| !ids.contains(id) || Some(*changed) != action);
        input.session_tamper = if elsewhere {
            SessionTamper::Other
        } else if self.watched {
            SessionTamper::None
        } else {
            SessionTamper::Unobserved
        };
    }
}
