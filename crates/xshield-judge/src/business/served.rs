//! Links with parameters and forms that the origin wrote into a page, such as
//! `/patient/delete.do?id=101`. Older systems show every permission that way,
//! and no page script reports what happens when the whole page is replaced.
use super::html::Segment;
use super::reads::Beyond;
use super::{Digest16, Target};
use crate::context::ContextKey;
use crate::engine::RequestFacts;
use crate::values::percent_decode;

/// Bounds the parameters of one form or request.
pub(super) const PAIRS: usize = 256;

/// Bounds the body of a form. ASP.NET keeps the state of the page in it.
const BODY: usize = 1024 * 1024;

/// ASP.NET names the control that sent the form here.
const POSTBACK: [&str; 2] = ["__EVENTTARGET", "__EVENTARGUMENT"];

/// The name of a parameter and its value.
type Pair = (Digest16, Digest16);

pub(super) fn name(key: &ContextKey, text: &str) -> Digest16 {
    key.mac("business.field", text.as_bytes())
}

pub(super) fn pair(key: &ContextKey, field: &str, value: &str) -> Pair {
    (name(key, field), key.mac("value", value.as_bytes()))
}

pub(super) fn postback(field: &str) -> bool {
    POSTBACK.contains(&field)
}

/// The parameters of a request that a link or a form could have sent.
#[derive(Debug, Default)]
pub(super) struct Sent {
    pub address: Option<Digest16>,
    pairs: Vec<Pair>,
    /// The request says which control of the page sent it.
    pub postback: bool,
    /// A GET.
    pub reads: bool,
}

impl Sent {
    pub(super) fn read(key: &ContextKey, req: &RequestFacts<'_>) -> Self {
        let mut sent = Self::default();
        let body = match req.method {
            "GET" | "HEAD" if req.body.is_empty() => Some(""),
            "POST" if super::html::is_form(req) && req.body.len() <= BODY => {
                std::str::from_utf8(req.body).ok()
            }
            _ => None,
        };
        let routed = (req.route).is_some_and(|route| route.logical_path() != req.path);
        let Some(body) = body.filter(|_| req.method_overrides.is_empty() && !routed) else {
            return sent;
        };
        let query = req.query.unwrap_or_default().split('&');
        for part in query.chain(body.split('&')).filter(|part| !part.is_empty()) {
            if !sent.add(key, part) {
                return Self::default();
            }
        }
        sent.reads = req.method != "POST";
        sent.address = super::html::address(key, req.method, req.path);
        sent
    }

    /// What following a link would send.
    pub(super) fn link(key: &ContextKey, path: &str, query: &str) -> Option<Self> {
        let mut sent = Self {
            address: super::html::address(key, "GET", path),
            reads: true,
            ..Self::default()
        };
        let mut parts = query.split('&').filter(|part| !part.is_empty());
        parts.all(|part| sent.add(key, part)).then_some(sent)
    }

    fn add(&mut self, key: &ContextKey, part: &str) -> bool {
        // No form leaves the sign out, and a link only for `/patient?901`.
        let bare = || (!super::request::routed::addresses(part).is_empty()).then_some((part, ""));
        let Some((field, value)) = part.split_once('=').or_else(bare) else {
            return false;
        };
        let field = percent_decode(field, true);
        self.postback |= postback(&field) && !value.is_empty();
        (self.pairs).push(pair(key, &field, &percent_decode(value, true)));
        self.pairs.len() <= PAIRS
    }
}

/// What one link or one form sends.
#[derive(Debug, Clone, Default)]
pub(super) struct Served {
    /// Values that the origin wrote down.
    pub fixed: Vec<Pair>,
    /// Names whose value a person or a script fills in.
    pub open: Vec<Digest16>,
    /// Hidden and text inputs. A browser never leaves one out.
    pub required: Vec<Digest16>,
    /// Objects that an address in one of the fixed values names.
    pub inside: Vec<(Pair, Digest16)>,
    pub segments: Vec<Segment>,
    pub marks: Vec<Digest16>,
    pub follows: Beyond,
}

impl Served {
    pub(super) fn len(&self) -> usize {
        self.fixed.len()
            + self.inside.len()
            + self.open.len()
            + self.required.len()
            + self.marks.len()
    }

    /// Whether this link or form can send these parameters.
    pub(super) fn sends(&self, sent: &Sent) -> bool {
        let count = |name: &Digest16| sent.pairs.iter().filter(|(sent, _)| sent == name).count();
        let inputs = |name: &Digest16| {
            let fixed = self.fixed.iter().map(|(fixed, _)| fixed);
            fixed.chain(&self.open).filter(|own| *own == name).count()
        };
        self.required.iter().all(|name| count(name) > 0)
            && sent.pairs.iter().all(|pair| {
                (self.fixed.contains(pair) || self.open.contains(&pair.0))
                    && count(&pair.0) <= inputs(&pair.0)
            })
    }

    /// Whether the origin itself put this object into the parameters.
    pub(super) fn names(&self, sent: &Sent, target: Target) -> bool {
        (sent.pairs.iter()).any(|pair| {
            pair.1 == target.id && self.fixed.contains(pair)
                || self.inside.contains(&(*pair, target.id))
        })
    }
}
