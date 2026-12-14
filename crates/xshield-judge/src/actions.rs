//! Versioned visitor evidence. Only complete origin responses can populate it.
//! The recorder and browser have no write path into this state.

use std::collections::HashSet;

use serde::Deserialize;
use serde_json::value::RawValue;
use sha2::{Digest, Sha256};
use xshield_core::context::trace::TraceAction;
use xshield_core::context::{ActionRule, SiteSpec, Skip};

use crate::context::{ContextKey, Digest16, request_number, request_text};
use crate::engine::{Observation, RequestFacts};
use crate::values::media_kind;

const PAGE_MS: u64 = 30 * 60 * 1000;
const MAX_PAGES: usize = 4;
const MAX_SCRIPTS: usize = 8;

#[derive(Default, Debug)]
pub(crate) struct Pages(Vec<Page>);

#[derive(Debug)]
struct Page {
    authority: Digest16,
    source: u128,
    received: u64,
    changed: bool,
    // A document or a verified import in this chain must declare each script.
    referenced: [bool; MAX_SCRIPTS],
    scripts: [u128; MAX_SCRIPTS],
    count: usize,
}

const _: () = assert!(size_of::<Page>() * MAX_PAGES + size_of::<Pages>() <= 2048);

impl Page {
    fn reason(&self, now: u64) -> &'static str {
        if self.changed {
            "release_changed"
        } else if now.saturating_sub(self.received) >= PAGE_MS {
            "page_expired"
        } else if self.scripts[..self.count].contains(&0) {
            "script_missing"
        } else {
            "action_matched"
        }
    }
}

/// Precomputed outside the site lock; configuration permits a single relation.
pub(crate) struct Evidence {
    authority: Digest16,
    source: u128,
    parent: Option<u128>,
    received: u64,
    matches: bool,
    index: Option<usize>,
    referenced: [bool; MAX_SCRIPTS],
    count: usize,
}

impl Evidence {
    pub(crate) fn prepare(
        site: &SiteSpec,
        key: &ContextKey,
        authority: Option<Digest16>,
        parent: Option<u128>,
        obs: &Observation<'_>,
        complete: bool,
        paths: &HashSet<Digest16>,
    ) -> Option<Self> {
        let rule = site.visitor_actions()?.rules.first()?;
        let authority = authority?;
        if obs.method != "GET"
            || obs.status != 200
            || obs.would_block
            || obs.issued_credential.is_some()
        {
            return None;
        }
        let from = &rule.from;
        let index = from.scripts.iter().position(|s| s.path == obs.path);
        let mime = media_kind(obs.content_type.unwrap_or_default());
        let (expected, mime_ok) = if let Some(i) = index {
            (
                &from.scripts[i].sha256,
                matches!(mime.as_str(), "application/javascript" | "text/javascript"),
            )
        } else if from.entry == obs.path {
            (&from.html_sha256, mime == "text/html")
        } else {
            return None;
        };
        let count = from.scripts.len();
        if !(1..=MAX_SCRIPTS).contains(&count) {
            return None;
        }
        let source = request_number(obs.request_id);
        let matches = complete
            && mime_ok
            && source != 0
            && !obs.skip_learning
            && !obs.body.is_empty()
            && matches!(obs.unread, None | Some(Skip::Bypass))
            && format!("{:x}", Sha256::digest(obs.body)).eq_ignore_ascii_case(expected);
        let mut referenced = [false; MAX_SCRIPTS];
        for (slot, script) in referenced.iter_mut().zip(&from.scripts) {
            *slot = paths.contains(&key.mac("visitor-asset", script.path.as_bytes()));
        }
        Some(Self {
            authority,
            source,
            parent,
            received: obs.now_ms,
            matches,
            index,
            referenced,
            count,
        })
    }
}

impl Pages {
    pub(crate) fn record(&mut self, evidence: &Evidence) {
        let pages = &mut self.0;
        if !evidence.matches {
            for page in pages
                .iter_mut()
                .filter(|p| p.authority == evidence.authority)
            {
                page.changed = true;
            }
        }
        let Some(index) = evidence.index else {
            if pages.len() >= MAX_PAGES {
                pages.remove(0);
            }
            pages.push(Page {
                authority: evidence.authority,
                source: evidence.source,
                received: evidence.received,
                changed: !evidence.matches,
                referenced: evidence.referenced,
                scripts: [0; MAX_SCRIPTS],
                count: evidence.count,
            });
            return;
        };
        let Some(parent) = evidence.parent.filter(|p| *p != 0) else {
            return;
        };
        if let Some(page) = pages.iter_mut().rev().find(|p| {
            !p.changed
                && p.authority == evidence.authority
                && p.referenced[index]
                && (p.source == parent || p.scripts.contains(&parent))
        }) {
            page.scripts[index] = evidence.source;
            for (known, new) in page.referenced.iter_mut().zip(evidence.referenced) {
                *known |= new;
            }
        }
    }

    pub(crate) fn inspect(
        &self,
        authority: Digest16,
        now: u64,
        action: &mut TraceAction,
    ) -> &'static str {
        let mut local = self.0.iter().rev().filter(|p| p.authority == authority);
        let Some(page) = local
            .clone()
            .find(|p| p.reason(now) == "action_matched")
            .or_else(|| local.next())
        else {
            return "page_missing";
        };
        action.page_source = request_text(page.source);
        action.script_sources = page
            .scripts
            .iter()
            .copied()
            .filter_map(request_text)
            .collect();
        page.reason(now)
    }

    pub(crate) fn recheck(&self, authority: Digest16, now: u64, source: &str) -> &'static str {
        let id = request_number(source);
        self.0
            .iter()
            .find(|p| p.authority == authority && p.source == id)
            .map_or("page_missing", |p| p.reason(now))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Chat<'a> {
    #[serde(borrow)]
    messages: Vec<&'a RawValue>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Message {
    role: String,
    #[serde(rename = "content")]
    _content: String,
}

/// Serde structs also accept positional arrays. Check object syntax at both
/// levels and deserialize directly so duplicate keys cannot collapse into one.
pub(crate) fn accepts(rule: &ActionRule, request: &RequestFacts<'_>) -> bool {
    if request.query.is_some()
        || request.body_over_limit
        || !request.method_overrides.is_empty()
        || request
            .route
            .is_some_and(|r| r.api().is_some() || r.is_unknown())
        || media_kind(request.content_type.unwrap_or_default()) != "application/json"
        || !request.body.trim_ascii_start().starts_with(b"{")
    {
        return false;
    }
    let Some(template) = rule.json.messages.first() else {
        return false;
    };
    let Ok(chat) = serde_json::from_slice::<Chat<'_>>(request.body) else {
        return false;
    };
    !chat.messages.is_empty()
        && chat.messages.iter().all(|raw| {
            raw.get().starts_with('{')
                && serde_json::from_str::<Message>(raw.get())
                    .is_ok_and(|message| template.role.contains(&message.role))
        })
}
