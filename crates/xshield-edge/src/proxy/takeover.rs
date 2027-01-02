//! Traffic an application encrypts itself (docs/03 section 3.2.4): the site's recipe opens the
//! request before it is judged and the response before it is learned from. The only thing
//! that is forwarded changed is a key the page wrapped for the gateway, wrapped again for the
//! origin.

use std::sync::Arc;

use bytes::Bytes;
use pingora::http::RequestHeader;
use pingora::{ErrorType::InternalError, OrErr as _, Result};
use tokio::sync::OwnedSemaphorePermit;
use xshield_core::context::Resolved;
use xshield_core::context::trace::{SafetyVerdict, TraceTakeover};
use xshield_judge::takeover::{
    Answer, Forward, Judged, Opened, Outcome as Opening, Request, Response, Unlisted, open_unlisted,
};

use super::Inspector;
use crate::judging::OwnedFacts;
use crate::sites::{EdgeSite, Opener};
use xshield_judge::values::{is_json_media, media_kind};

/// A request something was opened in. One a recipe matched is kept until its response has been
/// opened with the same engine: a configuration that changes in between does not change the one
/// in hand.
pub struct Sealed {
    opener: Arc<Opener>,
    found: Found,
}

enum Found {
    /// A recipe was for the request.
    Recipe { name: String, opened: Box<Opened> },
    /// No recipe was, and values wrapped with the gateway's key were opened.
    Unlisted {
        forward: Forward,
        unlisted: Box<Unlisted>,
    },
}

/// What of a response is opened, with the headers the recipe may read from it.
pub struct SealedResponse {
    request: Box<Sealed>,
    headers: Vec<(String, Vec<u8>)>,
}

/// Whether the site judges what it opens: its takeover is there and not paused. Keys are wrapped
/// again either way, as pages that are open keep sending them wrapped for the gateway.
pub(super) fn judges(site: &EdgeSite) -> bool {
    (site.spec().takeover()).is_some_and(|takeover| !takeover.paused())
}

/// Whether the body of a bypassed request is read: a recipe for its path wraps a key again, or
/// the site's pages wrap with the gateway's keys and the body is of a kind that may hold such a
/// value. An upload of another kind goes on as it arrives.
pub(super) fn reads_body(site: &EdgeSite, header: &RequestHeader) -> bool {
    let Some(opener) = site.takeover() else {
        return false;
    };
    if opener
        .engine()
        .is_some_and(|engine| engine.path_swaps(header.uri.path()))
    {
        return true;
    }
    let kind = header
        .headers
        .get("content-type")
        .and_then(|value| value.to_str().ok())
        .map(media_kind)
        .unwrap_or_default();
    !opener.keys().swap.is_empty()
        && (kind.is_empty()
            || kind == "text/plain"
            || kind == "application/x-www-form-urlencoded"
            || is_json_media(&kind))
}

/// What goes on to the origin in place of what came: a key wrapped for the gateway, wrapped
/// for the origin. It is kept for the life of the request, so a retry sends the same bytes.
#[derive(Clone)]
pub struct Rewrapped {
    headers: Vec<(String, Vec<u8>)>,
    query: Option<String>,
    body: Option<Bytes>,
}

impl Rewrapped {
    fn new(forward: &Forward) -> Option<Box<Self>> {
        (!forward.is_unchanged()).then(|| {
            Box::new(Self {
                headers: forward.headers.clone(),
                query: forward.query.clone(),
                body: forward.body.as_deref().map(Bytes::copy_from_slice),
            })
        })
    }

    /// The body that takes the place of the one that came.
    pub(super) fn body(&self) -> Option<&Bytes> {
        self.body.as_ref()
    }

    /// Puts the changes on the request that is about to go out. A header keeps the case it came
    /// in, and of several of one name only the first, the one that was read, is changed.
    pub(super) fn apply(&self, upstream: &mut RequestHeader) -> Result<()> {
        for (name, value) in &self.headers {
            let case = upstream
                .case_header_iter()
                .find(|(case, _)| case.as_slice().eq_ignore_ascii_case(name.as_bytes()))
                .map_or_else(
                    || Bytes::copy_from_slice(name.as_bytes()),
                    |(case, _)| Bytes::copy_from_slice(case.as_slice()),
                );
            let mut values: Vec<http::HeaderValue> = upstream
                .headers
                .get_all(name.as_str())
                .iter()
                .cloned()
                .collect();
            let Some(first) = values.first_mut() else {
                continue;
            };
            *first = http::HeaderValue::from_bytes(value)
                .or_err(InternalError, "a wrapped key is not a header value")?;
            upstream.remove_header(name.as_str());
            for value in values {
                upstream.append_header(case.clone(), value)?;
            }
        }
        if let Some(query) = &self.query {
            let path = upstream.uri.path();
            let path_and_query = if query.is_empty() {
                path.to_owned()
            } else {
                format!("{path}?{query}")
            };
            let misfit = "a wrapped key does not fit the address";
            let mut parts = upstream.uri.clone().into_parts();
            parts.path_and_query = Some(path_and_query.parse().or_err(InternalError, misfit)?);
            upstream.set_uri(http::Uri::from_parts(parts).or_err(InternalError, misfit)?);
        }
        if let Some(body) = &self.body {
            upstream.remove_header("Transfer-Encoding");
            upstream.insert_header("Content-Length", body.len().to_string())?;
        }
        Ok(())
    }
}

/// The headers of a message, one entry per occurrence, as the engine reads them.
pub(super) fn headers(headers: &http::HeaderMap) -> Vec<(String, Vec<u8>)> {
    headers
        .iter()
        .map(|(name, value)| (name.as_str().to_owned(), value.as_bytes().to_vec()))
        .collect()
}

fn borrowed(headers: &[(String, Vec<u8>)]) -> Vec<(&str, &[u8])> {
    headers
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_slice()))
        .collect()
}

/// A request owned for the thread that opens it.
pub(super) struct Sent {
    path: String,
    query: String,
    headers: Vec<(String, Vec<u8>)>,
    body: Bytes,
    /// The body is only the start of one larger than the gateway reads.
    over_limit: bool,
}

impl Sent {
    pub(super) fn new(header: &RequestHeader, body: Bytes, over_limit: bool) -> Self {
        Self {
            path: header.uri.path().to_owned(),
            query: header.uri.query().unwrap_or("").to_owned(),
            headers: headers(&header.headers),
            body,
            over_limit,
        }
    }

    /// Finds the recipe for the request and opens it, or, where none is for it, opens what is
    /// wrapped with the gateway's keys; `None` when there is neither. A body over the limit is
    /// never opened in part, though the keys beside it are still wrapped again.
    pub(super) fn open(&self, opener: Arc<Opener>) -> Option<Matched> {
        let headers = borrowed(&self.headers);
        let request = Request {
            path: &self.path,
            query: &self.query,
            headers: &headers,
            body: &self.body,
        };
        if let Some(engine) = opener.engine()
            && let Some(chosen) = if self.over_limit {
                engine.recipe_for_start(&request)
            } else {
                engine.recipe_for(&request)
            }
        {
            let recipe = engine.recipe_name(&chosen).unwrap_or_default().to_owned();
            if self.over_limit {
                let (forward, places) = engine.forward_unread(&chosen, &opener.keys());
                return Some(Matched::TooLarge {
                    recipe,
                    rewrapped: Rewrapped::new(&forward),
                    unlisted: TraceTakeover::unlisted_names(&places),
                });
            }
            let result = Box::new(engine.open_request(chosen, &opener.keys()));
            return Some(Matched::Opened(Box::new(Sealed {
                opener,
                found: Found::Recipe {
                    name: recipe,
                    opened: result,
                },
            })));
        }
        let unread = Request {
            body: if self.over_limit { &[] } else { &self.body },
            ..request
        };
        let (forward, unlisted) = open_unlisted(&unread, &opener.keys());
        Some(Matched::Opened(Box::new(Sealed {
            opener,
            found: Found::Unlisted {
                forward,
                unlisted: Box::new(unlisted?),
            },
        })))
    }
}

/// What there is to judge once a recipe has had its turn.
pub(super) struct Prepared {
    /// The route, read from what the recipe opened.
    pub resolved: Resolved,
    pub sealed: Option<Box<Sealed>>,
    /// The place among the judgements taken to open the request.
    pub permit: Option<OwnedSemaphorePermit>,
}

impl Prepared {
    pub(super) fn into_parts(
        self,
    ) -> (Resolved, Option<Box<Sealed>>, Option<OwnedSemaphorePermit>) {
        (self.resolved, self.sealed, self.permit)
    }

    /// A request no recipe had a turn on.
    pub(super) fn plain(resolved: Resolved) -> Self {
        Self {
            resolved,
            sealed: None,
            permit: None,
        }
    }
}

/// What was opened in a request.
pub(super) enum Matched {
    /// A recipe is for the request, and its body is larger than the gateway reads: the recipe's
    /// name and the keys beside the body are all there is.
    TooLarge {
        recipe: String,
        rewrapped: Option<Box<Rewrapped>>,
        unlisted: Vec<String>,
    },
    Opened(Box<Sealed>),
}

impl Matched {
    /// What the row says when the request does not open.
    pub(super) fn failure(&self) -> Option<TraceTakeover> {
        match self {
            Self::TooLarge {
                recipe, unlisted, ..
            } => Some(TraceTakeover {
                recipe: recipe.clone(),
                request: "too_large".to_owned(),
                rewrapped: false,
                unlisted: unlisted.clone(),
            }),
            Self::Opened(sealed) => match &sealed.found {
                Found::Recipe { opened, .. } => {
                    matches!(opened.outcome, Opening::Failed(_)).then(|| sealed.trace())
                }
                Found::Unlisted { .. } => None,
            },
        }
    }

    /// What to forward instead of what came, when a key has to be wrapped again.
    pub(super) fn rewrapped(&self) -> Option<Box<Rewrapped>> {
        match self {
            Self::TooLarge { rewrapped, .. } => rewrapped.clone(),
            Self::Opened(sealed) => Rewrapped::new(match &sealed.found {
                Found::Recipe { opened, .. } => opened.forward(),
                Found::Unlisted { forward, .. } => forward,
            }),
        }
    }

    /// The row of a request that is not judged by what was opened: a bypassed path, or a
    /// takeover that is paused or gone. Only a key that was wrapped again is worth a row.
    pub(super) fn not_judged(&self) -> TraceTakeover {
        let mut trace = match self {
            Self::TooLarge {
                recipe, unlisted, ..
            } => TraceTakeover {
                recipe: recipe.clone(),
                unlisted: unlisted.clone(),
                ..TraceTakeover::default()
            },
            Self::Opened(sealed) => sealed.trace(),
        };
        if !trace.recipe.is_empty() {
            "not_judged".clone_into(&mut trace.request);
        }
        trace.rewrapped = true;
        trace
    }
}

/// The request as the recipe reads it, where it differs from what was sent.
pub(super) struct OpenedRequest {
    pub query: Option<String>,
    pub content_type: Option<String>,
    pub body: Bytes,
}

impl Sealed {
    fn recipe(&self) -> Option<&Opened> {
        match &self.found {
            Found::Recipe { opened, .. } => Some(opened),
            Found::Unlisted { .. } => None,
        }
    }

    fn unlisted(&self) -> Option<&Unlisted> {
        match &self.found {
            Found::Recipe { opened, .. } => opened.unlisted(),
            Found::Unlisted { unlisted, .. } => Some(unlisted),
        }
    }

    /// What the row says: the recipe, and `opened`, `none` or why it did not open, with the
    /// positions opened that no recipe reads.
    pub(super) fn trace(&self) -> TraceTakeover {
        let mut trace = TraceTakeover::default();
        if let Found::Recipe { name, opened } = &self.found {
            trace.recipe.clone_from(name);
            let request = match &opened.outcome {
                Opening::Opened(_) => "opened",
                Opening::Nothing => "none",
                Opening::Failed(reason) => reason.code(),
            };
            request.clone_into(&mut trace.request);
        }
        if let Some(unlisted) = self.unlisted() {
            trace.unlisted = TraceTakeover::unlisted_names(&unlisted.places);
        }
        trace
    }

    /// What to judge in place of what was sent, the recipe's view first and then what was
    /// opened beside it, which is read over that view.
    fn views(&self) -> impl Iterator<Item = &Judged> {
        let recipe = self.recipe().and_then(|opened| match &opened.outcome {
            Opening::Opened(judged) => Some(judged),
            Opening::Nothing | Opening::Failed(_) => None,
        });
        recipe
            .into_iter()
            .chain(self.unlisted().map(|unlisted| &unlisted.judged))
    }

    /// The query, media type and body to read the request by, when something was opened.
    pub(super) fn opened_request(
        &self,
        header: &RequestHeader,
        sent: &Bytes,
    ) -> Option<OpenedRequest> {
        let (mut query, mut content_type, mut body) = (None, None, None);
        for view in self.views() {
            query = view.query.clone().or(query);
            content_type = view.content_type.map(str::to_owned).or(content_type);
            body = view
                .body
                .as_deref()
                .map(|body| Bytes::copy_from_slice(body))
                .or(body);
        }
        if query.is_none() && content_type.is_none() && body.is_none() {
            return None;
        }
        Some(OpenedRequest {
            query: query.or_else(|| header.uri.query().map(str::to_owned)),
            content_type: content_type.or_else(|| {
                header
                    .headers
                    .get("content-type")
                    .and_then(|value| value.to_str().ok())
                    .map(str::to_owned)
            }),
            body: body.unwrap_or_else(|| sent.clone()),
        })
    }

    /// Puts what was opened in place of what was sent, for the judge alone.
    pub(super) fn apply(&self, facts: &mut OwnedFacts) {
        if let (Some(engine), Some(opened)) = (self.opener.engine(), self.recipe()) {
            facts
                .headers
                .retain(|(name, _)| !engine.opens_header(opened, name));
        }
        for view in self.views() {
            if let Some(body) = &view.body {
                facts.body = Bytes::copy_from_slice(body);
            }
            if let Some(content_type) = view.content_type {
                facts.content_type = Some(content_type.to_owned());
            }
            if let Some(query) = &view.query {
                facts.query = Some(query.clone());
            }
        }
        let headers = self.unlisted().map(|unlisted| unlisted.headers.as_slice());
        for (name, value) in headers.unwrap_or_default() {
            for header in &mut facts.headers {
                if header.0.eq_ignore_ascii_case(name) {
                    header.1 = value.to_string();
                }
            }
        }
    }

    /// The request inspector over the opened request. It reads the query and the headers from
    /// the request line, so one whose query or headers changed is one it cannot see whole.
    pub(super) fn inspect(
        &self,
        facts: &OwnedFacts,
        header: &RequestHeader,
        inspect: &Inspector,
    ) -> SafetyVerdict {
        let headers = self
            .unlisted()
            .is_some_and(|found| !found.headers.is_empty());
        if headers || self.views().any(|view| view.query.is_some()) {
            return SafetyVerdict::Unknown;
        }
        let mut header = header.clone();
        if let Some(content_type) = self.views().filter_map(|view| view.content_type).last()
            && header.insert_header("content-type", content_type).is_err()
        {
            return SafetyVerdict::Unknown;
        }
        inspect(&facts.request_id, &header, &facts.body)
    }

    /// Whether the recipe opens the response too.
    pub(super) fn opens_response(&self) -> bool {
        match (self.opener.engine(), self.recipe()) {
            (Some(engine), Some(opened)) => engine.opens_response(opened),
            _ => false,
        }
    }

    pub(super) fn answered(self: Box<Self>, headers: Vec<(String, Vec<u8>)>) -> SealedResponse {
        SealedResponse {
            request: self,
            headers,
        }
    }
}

impl SealedResponse {
    /// The content of the response `body`.
    pub fn open(&self, body: &[u8]) -> Answer {
        let headers = borrowed(&self.headers);
        let opener = &self.request.opener;
        let (Some(engine), Some(request)) = (opener.engine(), self.request.recipe()) else {
            return Answer::NotEncrypted;
        };
        engine.open_response(
            request,
            &Response {
                headers: &headers,
                body,
            },
            &opener.keys(),
        )
    }
}
