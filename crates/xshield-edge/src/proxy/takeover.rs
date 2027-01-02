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
use xshield_core::context::takeover::SiteTakeover;
use xshield_core::context::trace::{SafetyVerdict, TraceTakeover};
use xshield_judge::takeover::{
    Answer, Forward, Judged, Opened, Outcome as Opening, Request, Response,
};

use super::Inspector;
use crate::judging::OwnedFacts;
use crate::sites::{EdgeSite, Opener};

/// A request that matched a recipe, kept until its response has been opened with the same
/// engine: a configuration that changes in between does not change the one in hand.
pub struct Sealed {
    opener: Arc<Opener>,
    opened: Opened,
    recipe: String,
}

/// What of a response is opened, with the headers the recipe may read from it.
pub struct SealedResponse {
    request: Box<Sealed>,
    headers: Vec<(String, Vec<u8>)>,
}

/// Whether the site has stopped opening its traffic. Keys are still wrapped again: pages that
/// are open keep sending keys wrapped for the gateway.
pub(super) fn paused(site: &EdgeSite) -> bool {
    (site.spec().takeover()).is_some_and(SiteTakeover::paused)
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

    /// Finds the recipe for the request and opens it; `None` when no recipe is for it. A body
    /// over the limit is never opened in part, though the keys beside it are still wrapped again.
    pub(super) fn open(&self, opener: Arc<Opener>) -> Option<Matched> {
        let headers = borrowed(&self.headers);
        let engine = opener.engine();
        let request = Request {
            path: &self.path,
            query: &self.query,
            headers: &headers,
            body: &self.body,
        };
        let chosen = if self.over_limit {
            engine.recipe_for_start(&request)
        } else {
            engine.recipe_for(&request)
        }?;
        let recipe = engine.recipe_name(&chosen).unwrap_or_default().to_owned();
        if self.over_limit {
            let forward = engine.forward_unread(&chosen, &opener.keys());
            return Some(Matched::TooLarge(recipe, Rewrapped::new(&forward)));
        }
        let result = engine.open_request(chosen, &opener.keys());
        Some(Matched::Opened(Box::new(Sealed {
            opener,
            opened: result,
            recipe,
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

/// A request a recipe is for.
pub(super) enum Matched {
    /// The body is larger than the gateway reads, so the recipe's name and the keys beside the
    /// body are all there is.
    TooLarge(String, Option<Box<Rewrapped>>),
    Opened(Box<Sealed>),
}

impl Matched {
    /// What the row says when the request does not open.
    pub(super) fn failure(&self) -> Option<TraceTakeover> {
        match self {
            Self::TooLarge(recipe, _) => Some(TraceTakeover {
                recipe: recipe.clone(),
                request: "too_large".to_owned(),
                rewrapped: false,
            }),
            Self::Opened(sealed) => {
                matches!(sealed.opened.outcome, Opening::Failed(_)).then(|| sealed.trace())
            }
        }
    }

    /// What to forward instead of what came, when a key has to be wrapped again.
    pub(super) fn rewrapped(&self) -> Option<Box<Rewrapped>> {
        match self {
            Self::TooLarge(_, rewrapped) => rewrapped.clone(),
            Self::Opened(sealed) => Rewrapped::new(sealed.opened.forward()),
        }
    }

    /// The row of a request that is not judged by what the recipe reads: a bypassed path, or a
    /// takeover that is paused. Only a key that was wrapped again is worth a row.
    pub(super) fn not_judged(&self) -> TraceTakeover {
        let recipe = match self {
            Self::TooLarge(recipe, _) => recipe.clone(),
            Self::Opened(sealed) => sealed.recipe.clone(),
        };
        TraceTakeover {
            recipe,
            request: "not_judged".to_owned(),
            rewrapped: true,
        }
    }
}

/// The request as the recipe reads it, where it differs from what was sent.
pub(super) struct OpenedRequest {
    pub query: Option<String>,
    pub content_type: Option<String>,
    pub body: Bytes,
}

impl Sealed {
    /// What the row says: the recipe, and `opened`, `none` or why it did not open.
    pub(super) fn trace(&self) -> TraceTakeover {
        let request = match &self.opened.outcome {
            Opening::Opened(_) => "opened",
            Opening::Nothing => "none",
            Opening::Failed(reason) => reason.code(),
        };
        TraceTakeover {
            recipe: self.recipe.clone(),
            request: request.to_owned(),
            rewrapped: false,
        }
    }

    fn judged(&self) -> Option<&Judged> {
        match &self.opened.outcome {
            Opening::Opened(judged) => Some(judged),
            Opening::Nothing | Opening::Failed(_) => None,
        }
    }

    /// The query, media type and body to read the request by, when the recipe opened something.
    pub(super) fn opened_request(
        &self,
        header: &RequestHeader,
        sent: &Bytes,
    ) -> Option<OpenedRequest> {
        let judged = self.judged()?;
        let query = judged
            .query
            .clone()
            .or_else(|| header.uri.query().map(str::to_owned));
        let content_type = judged.content_type.map(str::to_owned).or_else(|| {
            header
                .headers
                .get("content-type")
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned)
        });
        let body = judged
            .body
            .as_ref()
            .map_or_else(|| sent.clone(), |body| Bytes::copy_from_slice(body));
        Some(OpenedRequest {
            query,
            content_type,
            body,
        })
    }

    /// Puts what the recipe opened in place of what was sent, for the judge alone.
    pub(super) fn apply(&self, facts: &mut OwnedFacts) {
        facts
            .headers
            .retain(|(name, _)| !self.opener.engine().opens_header(&self.opened, name));
        let Some(judged) = self.judged() else {
            return;
        };
        if let Some(body) = &judged.body {
            facts.body = Bytes::copy_from_slice(body);
        }
        if let Some(content_type) = judged.content_type {
            facts.content_type = Some(content_type.to_owned());
        }
        if let Some(query) = &judged.query {
            facts.query = Some(query.clone());
        }
    }

    /// The request inspector over the opened body. It reads the query from the request line,
    /// so a query the recipe changed is one it cannot see whole.
    pub(super) fn inspect(
        &self,
        facts: &OwnedFacts,
        header: &RequestHeader,
        inspect: &Inspector,
    ) -> SafetyVerdict {
        let Some(judged) = self.judged() else {
            return inspect(&facts.request_id, header, &facts.body);
        };
        if judged.query.is_some() {
            return SafetyVerdict::Unknown;
        }
        let mut header = header.clone();
        if let Some(content_type) = judged.content_type
            && header.insert_header("content-type", content_type).is_err()
        {
            return SafetyVerdict::Unknown;
        }
        inspect(&facts.request_id, &header, &facts.body)
    }

    /// Whether the recipe opens the response too.
    pub(super) fn opens_response(&self) -> bool {
        self.opener.engine().opens_response(&self.opened)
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
        opener.engine().open_response(
            &self.request.opened,
            &Response {
                headers: &headers,
                body,
            },
            &opener.keys(),
        )
    }
}
