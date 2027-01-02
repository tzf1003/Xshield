//! Opening the traffic of a site whose application encrypts it itself, by the site's recipes
//! (`xshield_core::context::takeover`), and handing it back to the origin in the form it knows.
//!
//! The gateway must read exactly what the origin reads. Whatever two readers could take two ways
//! does not open: a repeated name, a lax encoding, a second document after the first, a field next
//! to the ciphertext that the recipe neither reads nor lists.
//!
//! This module does not touch the proxy: it takes a request or response as bytes and says what is
//! to be judged and what is to be forwarded.

mod content;
mod crypto;
mod load;
mod message;
mod pair;
mod run;
mod solve;
mod unlisted;

use std::collections::BTreeMap;
use std::fmt;

use xshield_core::context::config::is_plain_path;
use xshield_core::context::takeover::{Content, Half, Location, Recipe, Takeover};
use zeroize::Zeroizing;

pub use crypto::{KeyError, PageKey, SwapKey};
pub use load::{LoadError, LoadReason};
pub use pair::{OriginKey, SwapPair};
pub use solve::{Draft, Start, Trial, solve};
pub use unlisted::Unlisted;

use crypto::Bytes;
use message::{Message, Names, Reading, Wanted};
use run::{Run, Saved};
use unlisted::Look;

/// Why a message did not open. The codes go to the log; the caller never shows them to a client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    /// Something the recipe reads is not there.
    Missing,
    /// A name is written twice.
    Duplicate,
    /// An encoding, a text or a number of parts is not what the recipe says.
    Encoding,
    /// A key is missing, has the wrong size or does not open.
    Key,
    /// The key was not wrapped for the gateway.
    NotGatewayKey,
    /// The ciphertext does not decrypt.
    Cipher,
    /// The signature does not match.
    Signature,
    /// The content is not one unambiguous JSON document.
    NotJson,
    /// The content is not text where text is needed.
    NotText,
    /// A field next to the ciphertext that the recipe neither reads nor lists.
    UnknownField,
    /// One name holds two values, or the content does not fit the message around it.
    Conflict,
    /// Too much to decrypt.
    TooLarge,
    /// The path can be read in more than one way, and more than one recipe has something to open.
    Ambiguous,
}

impl Reason {
    /// The stable code of the reason.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            Self::Missing => "missing",
            Self::Duplicate => "duplicate",
            Self::Encoding => "encoding",
            Self::Key => "key",
            Self::NotGatewayKey => "not_gateway_key",
            Self::Cipher => "cipher",
            Self::Signature => "signature",
            Self::NotJson => "not_json",
            Self::NotText => "not_text",
            Self::UnknownField => "unknown_field",
            Self::Conflict => "conflict",
            Self::TooLarge => "too_large",
            Self::Ambiguous => "ambiguous",
        }
    }
}

/// A request as the gateway received it.
#[derive(Clone, Copy)]
pub struct Request<'a> {
    /// The path, without the query.
    pub path: &'a str,
    /// The query string, without `?`.
    pub query: &'a str,
    /// The headers, one entry per occurrence.
    pub headers: &'a [(&'a str, &'a [u8])],
    /// The whole body.
    pub body: &'a [u8],
}

/// The recipe chosen for a request, to open that request with. What was read to choose it is
/// kept.
pub struct Chosen<'a> {
    recipe: usize,
    request: Request<'a>,
    names: Option<Names>,
    /// Another recipe could be meant just as well.
    ambiguous: bool,
}

impl fmt::Debug for Chosen<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Chosen")
            .field("recipe", &self.recipe)
            .finish_non_exhaustive()
    }
}

/// A response as the origin sent it.
#[derive(Clone, Copy)]
pub struct Response<'a> {
    /// The headers, one entry per occurrence.
    pub headers: &'a [(&'a str, &'a [u8])],
    /// The whole body.
    pub body: &'a [u8],
}

/// The keys that change while the gateway runs, given with each call.
#[derive(Clone, Copy, Default)]
pub struct Keys<'a> {
    /// The pairs swapped into the site's pages.
    pub swap: &'a [SwapKey],
    /// The keys that page scripts made, which open responses.
    pub page: &'a [PageKey],
}

/// What to judge instead of what the message carried.
#[derive(Default)]
pub struct Judged {
    /// The body to judge; `None` keeps the message's body.
    pub body: Option<Zeroizing<Vec<u8>>>,
    /// The media type of `body` when it differs from the message's.
    pub content_type: Option<&'static str>,
    /// The query string to judge, without `?`; `None` keeps the message's.
    pub query: Option<String>,
}

impl fmt::Debug for Judged {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Judged")
            .field("body_bytes", &self.body.as_ref().map(|body| body.len()))
            .field("content_type", &self.content_type)
            .field("query_bytes", &self.query.as_ref().map(String::len))
            .finish()
    }
}

/// What came of opening a request.
#[derive(Debug)]
pub enum Outcome {
    /// Nothing was encrypted: the request is judged as it is.
    Nothing,
    /// The request opened.
    Opened(Judged),
    /// The request does not open.
    Failed(Reason),
}

/// What came of opening a response.
#[derive(Debug)]
pub enum Answer {
    /// The response is not encrypted.
    NotEncrypted,
    /// The content of the response.
    Opened(Zeroizing<Vec<u8>>),
    /// The response does not open.
    Failed(Reason),
}

/// What to change before forwarding. Everything not named here is forwarded as it came.
#[derive(Default)]
pub struct Forward {
    /// Headers to replace, by the name as received.
    pub headers: Vec<(String, Vec<u8>)>,
    /// The new query string, without `?`.
    pub query: Option<String>,
    /// The new body.
    pub body: Option<Vec<u8>>,
}

impl Forward {
    /// Whether the request goes on exactly as it came.
    #[must_use]
    pub fn is_unchanged(&self) -> bool {
        self.headers.is_empty() && self.query.is_none() && self.body.is_none()
    }
}

impl fmt::Debug for Forward {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Forward")
            .field("headers", &self.headers.len())
            .field("query", &self.query.is_some())
            .field("body_bytes", &self.body.as_ref().map(Vec::len))
            .finish()
    }
}

/// An opened request, kept until its response has been opened.
pub struct Opened {
    recipe: usize,
    /// What to judge.
    pub outcome: Outcome,
    forward: Forward,
    unlisted: Option<Unlisted>,
    saved: Saved,
}

impl Opened {
    /// What to forward. The same each time it is asked, so a retry sends the same bytes.
    #[must_use]
    pub fn forward(&self) -> &Forward {
        &self.forward
    }

    /// What was wrapped with a key of the gateway where the recipe did not say so.
    #[must_use]
    pub fn unlisted(&self) -> Option<&Unlisted> {
        self.unlisted.as_ref()
    }
}

impl fmt::Debug for Opened {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Opened")
            .field("recipe", &self.recipe)
            .field("outcome", &self.outcome)
            .field("forward", &self.forward)
            .finish_non_exhaustive()
    }
}

/// The recipes of one site with the keys they name, ready to run.
pub struct Engine {
    takeover: Takeover,
    secrets: BTreeMap<String, Zeroizing<String>>,
    rsa: BTreeMap<String, openssl::pkey::PKey<openssl::pkey::Private>>,
    sm2: BTreeMap<String, openssl::pkey::PKey<openssl::pkey::Private>>,
    /// The `let` values of each half that depend on secrets alone, computed once.
    fixed: Vec<[BTreeMap<String, Bytes>; 2]>,
    /// The names recipes are chosen by.
    wanted: Wanted,
}

impl fmt::Debug for Engine {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Engine")
            .field("recipes", &self.takeover.recipes().len())
            .finish_non_exhaustive()
    }
}

const REQUEST: usize = 0;
const RESPONSE: usize = 1;

/// What running the request half of a recipe made of a request.
struct Ran {
    outcome: Outcome,
    forward: Forward,
    lets: run::Lets,
    /// What was unwrapped with a key of the gateway.
    used: Vec<Bytes>,
    /// The gateway keys that opened a value.
    swapped: Vec<usize>,
}

impl Engine {
    fn recipe(&self, index: usize) -> Option<&Recipe> {
        self.takeover.recipes().get(index)
    }

    /// The name of a recipe chosen by [`Engine::recipe_for`].
    #[must_use]
    pub fn recipe_name(&self, chosen: &Chosen<'_>) -> Option<&str> {
        self.recipe(chosen.recipe)
            .map(|recipe| recipe.name.as_str())
    }

    /// Whether the recipe that opened `request` opens the header `name`: its value is
    /// ciphertext, so it is not judged.
    #[must_use]
    pub fn opens_header(&self, request: &Opened, name: &str) -> bool {
        let name = message::header_name(name);
        self.recipe(request.recipe).is_some_and(|recipe| {
            content::reads(recipe)
                .opened_headers()
                .any(|opened| message::header_name(opened) == name)
        })
    }

    /// Whether the recipe that opened `request` also opens its response.
    #[must_use]
    pub fn opens_response(&self, request: &Opened) -> bool {
        self.recipe(request.recipe)
            .is_some_and(|recipe| recipe.response.is_some())
    }

    /// Whether a recipe for `path` unwraps with the gateway's key, so that a request to it has
    /// to be forwarded with the origin's.
    #[must_use]
    pub fn path_swaps(&self, path: &str) -> bool {
        self.takeover.recipes().iter().any(|recipe| {
            recipe
                .when
                .paths
                .iter()
                .any(|pattern| content::path_matches(pattern, path))
                && recipe.request.iter().any(|half| {
                    half.items()
                        .iter()
                        .flat_map(|item| item.steps.iter())
                        .any(|step| step.is_swap())
                })
        })
    }

    /// What to forward of a request whose body was not read whole: the keys wrapped for the
    /// gateway in its headers and address are wrapped again for the origin, and its body goes on
    /// as it comes. With it, the positions opened that no recipe reads.
    #[must_use]
    pub fn forward_unread(&self, chosen: &Chosen<'_>, keys: &Keys<'_>) -> (Forward, Vec<String>) {
        let request = chosen.request;
        let original = message(request.query, request.headers, &[]);
        let Some((index, half)) = self
            .recipe(chosen.recipe)
            .and_then(|recipe| Some((chosen.recipe, recipe.request.as_ref()?)))
        else {
            let (forward, unlisted) = after_recipe(
                &original,
                Forward::default(),
                &Outcome::Nothing,
                false,
                (keys, &[]),
            );
            let places = unlisted.map(|unlisted| unlisted.places).unwrap_or_default();
            return (forward, places);
        };
        let fixed = &self.fixed[index][REQUEST];
        let mut run = Run::new(self, keys, &original, None, fixed);
        run.unwrap_rest(half);
        let mut forward = self.forward(half, &original, &mut run, false, fixed, keys);
        forward.body = None;
        let used: Vec<Bytes> = run.rewraps.iter().map(run::Rewrap::plain).collect();
        let (forward, unlisted) =
            after_recipe(&original, forward, &Outcome::Nothing, false, (keys, &used));
        let places = unlisted.map(|unlisted| unlisted.places).unwrap_or_default();
        (forward, places)
    }

    /// Whether any recipe opens responses.
    #[must_use]
    pub fn opens_responses(&self) -> bool {
        self.takeover
            .recipes()
            .iter()
            .any(|recipe| recipe.response.is_some())
    }

    fn secret(&self, name: &str) -> Result<Bytes, Reason> {
        self.secrets
            .get(name)
            .map(|text| Zeroizing::new(text.as_bytes().to_vec()))
            .ok_or(Reason::Key)
    }

    fn rsa_secret(
        &self,
        name: &str,
    ) -> Result<&openssl::pkey::PKey<openssl::pkey::Private>, Reason> {
        self.rsa.get(name).ok_or(Reason::Key)
    }

    fn sm2_secret(
        &self,
        name: &str,
    ) -> Result<&openssl::pkey::PKey<openssl::pkey::Private>, Reason> {
        self.sm2.get(name).ok_or(Reason::Key)
    }

    /// The first recipe whose path matches and whose positions the request seems to have.
    ///
    /// Choosing is lenient on purpose: a request that is broken or has one name twice must still
    /// reach its recipe, which refuses it, rather than pass for a plain request.
    #[must_use]
    pub fn recipe_for<'a>(&self, request: &Request<'a>) -> Option<Chosen<'a>> {
        self.choose(request, false)
    }

    /// [`Engine::recipe_for`] for a request whose body is only the start of a longer one. A field
    /// may be in the part that was not read, so every one counts as there. Such a request is never
    /// opened; the recipe only says that it is one for a recipe.
    #[must_use]
    pub fn recipe_for_start<'a>(&self, request: &Request<'a>) -> Option<Chosen<'a>> {
        self.choose(request, true)
    }

    fn choose<'a>(&self, request: &Request<'a>, cut: bool) -> Option<Chosen<'a>> {
        let message = message(request.query, request.headers, request.body);
        let reading = Reading::new(&message);
        let there = |location: &Location| {
            let beyond = match location {
                Location::Form(_) => cut,
                // No origin reads JSON from a body in parts, as a large upload is.
                Location::Json(_) => cut && !request.body.starts_with(b"--"),
                _ => false,
            };
            beyond || content::seems_to_have(&reading, &self.wanted, location)
        };
        let fits = |recipe: &Recipe| {
            recipe
                .when
                .paths
                .iter()
                .any(|path| content::path_matches(path, request.path))
                && recipe.when.has.iter().all(there)
        };
        let opens = |recipe: &Recipe| {
            recipe.request.as_ref().is_some_and(|half| {
                content::sealed_at(half).into_iter().any(there)
                    && !matches!(
                        content::bare(&reading, half, &content::reads(recipe)),
                        Ok(true)
                    )
            })
        };
        // A path with more than one spelling fits every recipe, so the first one may find nothing
        // in a request that another one opens.
        let fitting: Vec<(usize, &Recipe)> = (self.takeover.recipes().iter().enumerate())
            .filter(|(_, recipe)| fits(recipe))
            .collect();
        let mut opening = fitting.iter().filter(|(_, recipe)| opens(recipe));
        let &(index, recipe) = opening.next().or_else(|| fitting.first())?;
        // Nor does such a path tell which of two recipes the origin would have used.
        let ambiguous = !is_plain_path(request.path)
            && opening.any(|(_, other)| other.request != recipe.request);
        Some(Chosen {
            recipe: index,
            request: *request,
            names: reading.into_names(),
            ambiguous,
        })
    }

    /// Opens a request by the recipe [`Engine::recipe_for`] chose for it.
    #[must_use]
    pub fn open_request(&self, chosen: Chosen<'_>, keys: &Keys<'_>) -> Opened {
        let Chosen {
            recipe,
            request,
            names,
            ambiguous,
        } = chosen;
        let original = message(request.query, request.headers, request.body);
        let chosen = self.recipe(recipe);
        let Some((chosen, half)) = chosen.and_then(|r| Some((r, r.request.as_ref()?))) else {
            // A recipe with no request half leaves requests as they are.
            let outcome = if chosen.is_some() {
                Outcome::Nothing
            } else {
                Outcome::Failed(Reason::Missing)
            };
            // A recipe with no request half may still be for a request that wraps a value.
            let (forward, unlisted) =
                after_recipe(&original, Forward::default(), &outcome, false, (keys, &[]));
            return Opened {
                recipe,
                outcome,
                forward,
                unlisted,
                saved: Saved {
                    message: original,
                    lets: BTreeMap::new(),
                },
            };
        };
        let Ran {
            mut outcome,
            forward,
            lets,
            used,
            ..
        } = self.run_request(recipe, chosen, half, &original, names, keys);
        if ambiguous {
            outcome = Outcome::Failed(Reason::Ambiguous);
        }
        let data = matches!(half.content, Content::Data(_));
        let (forward, unlisted) = after_recipe(&original, forward, &outcome, data, (keys, &used));
        Opened {
            recipe,
            outcome,
            forward,
            unlisted,
            saved: Saved {
                message: original,
                lets,
            },
        }
    }

    fn run_request(
        &self,
        index: usize,
        recipe: &Recipe,
        half: &Half,
        original: &Message,
        names: Option<Names>,
        keys: &Keys<'_>,
    ) -> Ran {
        let mut run = Run::new(self, keys, original, None, &self.fixed[index][REQUEST]);
        run.reading = Reading::with_names(original, names);
        run.compute(half);
        let read = content::reads(recipe);
        let bare = content::bare(&run.reading, half, &read);
        let mut failed = bare.err();
        let bare = bare.unwrap_or(false);
        // A value of the message that a `let` reads may be absent from a bare request.
        let broken = half.lets.iter().find_map(|item| {
            run.lets
                .get(&item.name)
                .and_then(|value| value.as_ref().err().copied())
                .filter(|&reason| !(bare && reason == Reason::Missing))
        });
        failed = failed.or(broken);
        failed = failed.or(content::unique(&run.reading, &self.wanted, half, &read).err());
        // The signature is checked either way: only one that was right is made again.
        let signed = run.signature(half);
        if !bare {
            failed = failed.or(match signed {
                Ok(true) => None,
                Ok(false) => Some(Reason::Signature),
                Err(reason) => Some(reason),
            });
        }
        let mut judged = None;
        if !bare && failed.is_none() {
            match content::request(&mut run, half, &read) {
                Ok(found) => judged = Some(found),
                Err(reason) => failed = Some(reason),
            }
        }
        // A failed asymmetric step outweighs whatever the filler bytes caused after it.
        failed = run.poison.or(failed);
        if failed.is_some() {
            run.unwrap_rest(half);
        }
        let fixed = &self.fixed[index][REQUEST];
        let signed = matches!(signed, Ok(true));
        let forward = self.forward(half, original, &mut run, signed, fixed, keys);
        let outcome = match (failed, judged) {
            (Some(reason), _) => Outcome::Failed(reason),
            (None, Some(judged)) => Outcome::Opened(judged),
            (None, None) => Outcome::Nothing,
        };
        let swapped = run
            .rewraps
            .iter()
            .filter_map(run::Rewrap::opened_by)
            .collect();
        Ran {
            outcome,
            forward,
            used: run.rewraps.iter().map(run::Rewrap::plain).collect(),
            lets: run.lets,
            swapped,
        }
    }

    /// The original message with the unwrapped keys wrapped for the origin.
    fn forward(
        &self,
        half: &Half,
        original: &Message,
        run: &mut Run<'_>,
        was_signed: bool,
        fixed: &BTreeMap<String, Bytes>,
        keys: &Keys<'_>,
    ) -> Forward {
        if run.rewraps.is_empty() {
            return Forward::default();
        }
        let mut changed = original.clone();
        run::rewrap(&mut changed, keys, &run.rewraps);
        if was_signed && let Some(sign) = &half.sign {
            // `let`s that did not come from a swapped key are read again from the new message.
            let mut again = Run::new(self, keys, &changed, None, fixed);
            for item in &half.lets {
                if again.lets.contains_key(&item.name) {
                    continue;
                }
                let value = if item.pipeline.swap_at().is_some() {
                    run.lets.get(&item.name).cloned()
                } else {
                    Some(again.eval(&item.pipeline, false))
                };
                if let Some(value) = value {
                    again.lets.insert(item.name.clone(), value);
                }
            }
            let new = again.eval(&sign.is, false);
            let old = again.eval(&sign.at, false);
            drop(again);
            if let (Ok(new), Ok(old)) = (new, old)
                && new != old
                && let Some(location) = sign.at.location()
            {
                // Writing cannot fail on a value the message was just read from.
                let mut signed = changed.clone();
                if run::put(&mut signed, location, &sign.at.steps, new.to_vec()).is_ok() {
                    changed = signed;
                }
            }
        }
        differences(original, changed)
    }

    /// Opens the response of an opened request.
    ///
    /// `request` holds only the number of its recipe, so a request is opened, forwarded and
    /// answered with one `Engine`: when the configuration changes, the engine in hand is kept for
    /// the request in hand.
    #[must_use]
    pub fn open_response(
        &self,
        request: &Opened,
        response: &Response<'_>,
        keys: &Keys<'_>,
    ) -> Answer {
        let Some(half) = self
            .recipe(request.recipe)
            .and_then(|r| r.response.as_ref())
        else {
            return Answer::NotEncrypted;
        };
        let message = message("", response.headers, response.body);
        let mut run = Run::new(
            self,
            keys,
            &message,
            Some(&request.saved),
            &self.fixed[request.recipe][RESPONSE],
        );
        // A condition on a compressed body could not be told, and would read as not met.
        let encoded = !message.body.is_empty() && content::content_encoded(&run.reading);
        if let Some(condition) = &half.when
            && (!encoded || content::reads_headers_only(condition))
        {
            match content::holds(&run.reading, condition) {
                Ok(true) => {}
                Ok(false) => return Answer::NotEncrypted,
                Err(reason) => return Answer::Failed(reason),
            }
        }
        if encoded {
            return Answer::Failed(Reason::Encoding);
        }
        match content::plain_answer(&run.reading, half) {
            Ok(true) => return Answer::NotEncrypted,
            Ok(false) => {}
            Err(reason) => return Answer::Failed(reason),
        }
        run.compute(half);
        let result = (|| {
            if let Some(reason) = half.lets.iter().find_map(|item| {
                run.lets
                    .get(&item.name)
                    .and_then(|value| value.as_ref().err().copied())
            }) {
                return Err(reason);
            }
            if !run.signature(half)? {
                return Err(Reason::Signature);
            }
            content::response(&mut run, half)
        })();
        if let Some(reason) = run.poison {
            return Answer::Failed(reason);
        }
        match result {
            Ok(content) => Answer::Opened(content),
            Err(reason) => Answer::Failed(reason),
        }
    }
}

/// What to forward of a request on a site whose pages wrap with keys of the gateway, where no
/// recipe is for it: each value so wrapped is wrapped again for the origin. With it, what the
/// judge may read of them.
#[must_use]
pub fn open_unlisted(request: &Request<'_>, keys: &Keys<'_>) -> (Forward, Option<Unlisted>) {
    let original = message(request.query, request.headers, request.body);
    after_recipe(
        &original,
        Forward::default(),
        &Outcome::Nothing,
        false,
        (keys, &[]),
    )
}

/// Looks for values wrapped with a key of the gateway where the recipe did not: on what goes to
/// the origin, after the recipe's own changes, and on what the judge is given. The content a
/// recipe opened from `data` is not looked at again, as it goes on as it came.
fn after_recipe(
    original: &Message,
    forward: Forward,
    outcome: &Outcome,
    data: bool,
    (keys, used): (&Keys<'_>, &[Bytes]),
) -> (Forward, Option<Unlisted>) {
    if keys.swap.is_empty() {
        return (forward, None);
    }
    let mut look = Look::new(keys.swap, used);
    let sent = look.walk(&applied(original, forward), false);
    let places = sent.places;
    let (view, opened_body) = match outcome {
        // One that does not open is judged by nothing of it.
        Outcome::Failed(_) => (None, false),
        Outcome::Nothing => (Some(original.clone()), false),
        Outcome::Opened(judged) => {
            let mut view = original.clone();
            if let Some(body) = &judged.body {
                view.body = body.to_vec();
            }
            if let Some(query) = &judged.query {
                view.query.clone_from(query);
            }
            (Some(view), data)
        }
    };
    let mut unlisted = Unlisted {
        places,
        ..Unlisted::default()
    };
    if let Some(view) = view {
        let read = look.walk(&view, opened_body);
        unlisted.headers = read.headers;
        unlisted.judged = Judged {
            body: (read.judged.body != view.body).then(|| Zeroizing::new(read.judged.body)),
            content_type: read.content_type,
            query: (read.judged.query != view.query).then_some(read.judged.query),
        };
    }
    (
        differences(original, sent.forward),
        (!unlisted.places.is_empty()).then_some(unlisted),
    )
}

/// `original` with the changes of `forward`.
fn applied(original: &Message, forward: Forward) -> Message {
    let mut changed = original.clone();
    for (name, value) in forward.headers {
        let name = message::header_name(&name);
        if let Some(header) = changed
            .headers
            .iter_mut()
            .find(|(header, _)| message::header_name(header) == name)
        {
            header.1 = value;
        }
    }
    if let Some(query) = forward.query {
        changed.query = query;
    }
    if let Some(body) = forward.body {
        changed.body = body;
    }
    changed
}

/// What differs from `original` in `changed`.
fn differences(original: &Message, changed: Message) -> Forward {
    Forward {
        headers: changed
            .headers
            .iter()
            .zip(&original.headers)
            .filter(|(new, old)| new.1 != old.1)
            .map(|(new, _)| new.clone())
            .collect(),
        query: (changed.query != original.query).then_some(changed.query),
        body: (changed.body != original.body).then_some(changed.body),
    }
}

fn message(query: &str, headers: &[(&str, &[u8])], body: &[u8]) -> Message {
    Message {
        headers: headers
            .iter()
            .map(|(name, value)| ((*name).to_owned(), value.to_vec()))
            .collect(),
        query: query.to_owned(),
        body: body.to_vec(),
    }
}
