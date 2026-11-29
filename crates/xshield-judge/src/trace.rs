//! The judge's share of a decision trace (docs/07 sections 7.4.3 and 7.4.4):
//! request values as the session saw them, the links to the requests that
//! showed them, and the query string with secrets removed.

use std::borrow::Cow;

use xshield_core::context::trace::{TRACE_NAME_BYTES_MAX, TRACE_PATH_BYTES_MAX, VALUE_CHARS_MAX};
use xshield_core::context::{
    Attempt, ObjectFrom, PublicAccess, Reliability, Tier, TraceEntry, TraceRecent, TraceSource,
    TraceValue,
};

use crate::context::{EntryPass, Origin, Recent, request_text};
use crate::slots::origin_shown_slot;
use crate::state::{REDACTED, is_secret_name};
use crate::values::{RequestValue, percent_decode, value_kind};

/// Largest query string a row keeps, in bytes.
pub const QUERY_BYTES_MAX: usize = 2 * 1024;
/// Most sources shown per value.
const SOURCES_SHOWN: usize = 3;

/// Where a request value sits and what the object map says about it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Place {
    /// The position the value sits at (see [`crate::slots::request_slot`]).
    pub slot: String,
    /// The kind of object the map gives that position.
    pub object: Option<String>,
    /// The kind of object the map gives each origin's position, in the order of
    /// the ranked origins.
    pub origin_objects: Vec<Option<String>>,
    /// The tier the map gives each origin's position, with how sure it is, in the
    /// same order.
    pub origin_tiers: Vec<Option<(Tier, Reliability)>>,
    /// What the map says of the request position about public sources.
    pub public_access: Option<PublicAccess>,
    /// The attempt the tiers found for the value.
    pub attempt: Option<Attempt>,
    /// No declared position governs the value, and its request path cannot be templated (see
    /// [`TraceValue::unplaced`]).
    pub unplaced: bool,
}

/// One request value as the trace shows it. `ranked` is the session's origins
/// for the value in the order the state lists them (most useful last).
#[must_use]
pub fn value_entry(
    value: &RequestValue,
    seen: bool,
    verified: bool,
    ranked: &[&Origin],
    credential: Option<&str>,
    secret_words: &[String],
    place: Place,
) -> TraceValue {
    let key = value.key.as_deref();
    let (text, len, clipped) = shown(&value.at, key, &value.value, credential, secret_words);
    let public_access = place.public_access;
    let attempt = place.attempt;
    TraceValue {
        at_len: (value.at.len() > TRACE_NAME_BYTES_MAX).then_some(value.at.len()),
        at: cut(value.at.clone(), TRACE_NAME_BYTES_MAX),
        key: value.key.clone().map(|key| cut(key, TRACE_NAME_BYTES_MAX)),
        value: text,
        len,
        clipped,
        kind: value_kind(&value.at, key, &value.value).to_owned(),
        inert: value.inert,
        seen,
        verified,
        // The state shows the last origins first; the trace shows the same ones
        // in the same order.
        sources: ranked
            .iter()
            .enumerate()
            .rev()
            .take(SOURCES_SHOWN)
            .map(|(index, origin)| {
                let object = place.origin_objects.get(index).cloned().flatten();
                let tier = place.origin_tiers.get(index).copied().flatten();
                TraceSource {
                    field: origin.field.clone(),
                    request: scrubbed(origin.shown_request(), credential).into_owned(),
                    request_id: request_text(origin.request_id),
                    at_millis: nonzero(origin.at_ms),
                    slot: origin_shown_slot(origin).map(|slot| {
                        cut(
                            scrubbed(&slot, credential).into_owned(),
                            TRACE_NAME_BYTES_MAX,
                        )
                    }),
                    object_from: object.as_ref().map(|_| ObjectFrom::Map),
                    object,
                    tier: tier.map(|(tier, _)| tier),
                    reliability: tier.map(|(_, reliability)| reliability),
                }
            })
            .collect(),
        slot: Some(cut(
            scrubbed(&place.slot, credential).into_owned(),
            TRACE_NAME_BYTES_MAX,
        )),
        object_from: place.object.as_ref().map(|_| ObjectFrom::Map),
        object: place.object,
        public_access,
        attempt,
        unplaced: place.unplaced,
    }
}

/// The text a value is shown as: `<redacted>` for a secret (with its length),
/// clipped to [`VALUE_CHARS_MAX`] characters otherwise (with its length).
fn shown(
    at: &str,
    key: Option<&str>,
    value: &str,
    credential: Option<&str>,
    secret_words: &[String],
) -> (String, Option<usize>, bool) {
    let length = value.chars().count();
    let secret = key.is_some_and(|key| is_secret_name(key, secret_words))
        || is_secret_name(at, secret_words)
        || carries_credential(value, credential);
    if secret {
        (REDACTED.to_owned(), Some(length), false)
    } else if length > VALUE_CHARS_MAX {
        (
            value.chars().take(VALUE_CHARS_MAX).collect(),
            Some(length),
            true,
        )
    } else {
        (value.to_owned(), None, false)
    }
}

/// The query string with every secret pair redacted, pair by pair, and cut to
/// [`QUERY_BYTES_MAX`] bytes. A pair is secret when its name is one of the
/// secret words or it carries the session credential.
#[must_use]
pub fn redacted_query(query: &str, credential: Option<&str>, secret_words: &[String]) -> String {
    let carries_credential = |text: &str| carries(text, credential, true);
    let mut out = String::with_capacity(query.len().min(QUERY_BYTES_MAX));
    for (index, pair) in query.split('&').enumerate() {
        if index > 0 {
            out.push('&');
        }
        let name = pair.split_once('=').map_or(pair, |(name, _)| name);
        if carries_credential(pair) {
            out.push_str(REDACTED);
        } else if is_secret_name(name, secret_words) {
            out.push_str(name);
            out.push('=');
            out.push_str(REDACTED);
        } else {
            out.push_str(pair);
        }
    }
    cut(out, QUERY_BYTES_MAX)
}

/// A credential shorter than this is not searched for inside paths and whole documents: so short
/// a text is an ordinary word or number there (`files`, `7`), and redacting every such segment
/// would hide the request from the judge. Request values and query pairs are compared at any
/// length, as before.
pub const SCRUB_BYTES_MIN: usize = 8;

/// `text` with every occurrence of the session credential replaced: the last check on a text
/// that is about to leave the gateway, for the places that quote earlier requests.
#[must_use]
pub fn scrubbed<'a>(text: &'a str, credential: Option<&str>) -> Cow<'a, str> {
    match credential {
        Some(credential) if credential.len() >= SCRUB_BYTES_MIN && text.contains(credential) => {
            Cow::Owned(text.replace(credential, REDACTED))
        }
        _ => Cow::Borrowed(text),
    }
}

/// How many times a text is percent-decoded when it is searched for the credential: once for an
/// encoded value, and a few more for a value that was encoded again on its way (`%252B`).
const DECODE_ROUNDS_MAX: usize = 3;

/// Whether `text` carries the credential, as written or percent-encoded (`plus`: in a query,
/// where `+` is a space), once or encoded again a few times. Only a match counts: a text that is
/// still changing after [`DECODE_ROUNDS_MAX`] decodings is not taken to carry it, or an attacker
/// could hide a payload from Jev by appending a deep `%25...` nesting to it.
fn carries(text: &str, credential: Option<&str>, plus: bool) -> bool {
    let Some(credential) = credential.filter(|credential| !credential.is_empty()) else {
        return false;
    };
    let mut current = Cow::Borrowed(text);
    for _ in 0..=DECODE_ROUNDS_MAX {
        if current.contains(credential) {
            return true;
        }
        let decoded = percent_decode(&current, plus);
        if decoded == *current {
            return false;
        }
        current = Cow::Owned(decoded);
    }
    false
}

/// Whether a value holds the session credential, as written or percent-encoded (the way a
/// header such as `Referer` repeats a URL that carries it), whichever way `+` is read. Such a
/// value is shown as `<redacted>` whole, to Jev and in the log.
#[must_use]
pub fn carries_credential(text: &str, credential: Option<&str>) -> bool {
    carries(text, credential, false) || carries(text, credential, true)
}

/// The path with every segment that carries the session credential redacted. The path goes to
/// Jev and into the log, and the credential must reach neither.
#[must_use]
pub fn redacted_path<'a>(path: &'a str, credential: Option<&str>) -> Cow<'a, str> {
    let credential = credential.filter(|credential| credential.len() >= SCRUB_BYTES_MIN);
    if !carries(path, credential, false) {
        return Cow::Borrowed(path);
    }
    let segments: Vec<&str> = path
        .split('/')
        .map(|segment| {
            if carries(segment, credential, false) {
                REDACTED
            } else {
                segment
            }
        })
        .collect();
    // A credential with a `/` in it spans segments: no single segment carries it.
    if segments.iter().all(|segment| *segment != REDACTED) {
        return Cow::Borrowed(REDACTED);
    }
    Cow::Owned(segments.join("/"))
}

/// `text` cut to at most `max` bytes, at a character boundary.
pub(crate) fn cut(mut text: String, max: usize) -> String {
    if text.len() > max {
        let mut end = max;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
    }
    text
}

/// An entry the session passed, as the trace lists it. Its path is cut to
/// [`TRACE_PATH_BYTES_MAX`] bytes, since a request path has no length limit.
#[must_use]
pub fn entry_trace(pass: &EntryPass) -> TraceEntry {
    TraceEntry {
        path: cut(pass.path.clone(), TRACE_PATH_BYTES_MAX),
        at_millis: nonzero(pass.at_ms),
        request_id: request_text(pass.request_id),
    }
}

/// A recent request of the session, as the trace lists it. Its path is cut the
/// same way as an entry's.
#[must_use]
pub fn recent_trace(recent: &Recent) -> TraceRecent {
    TraceRecent {
        method: recent.method.clone(),
        path: cut(recent.path.clone(), TRACE_PATH_BYTES_MAX),
        status: recent.status,
        request_id: request_text(recent.request_id),
        at_millis: nonzero(recent.at_ms),
    }
}

/// `None` for the unknown value 0.
fn nonzero(value: u64) -> Option<u64> {
    (value != 0).then_some(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_pairs_are_redacted_and_the_rest_is_kept() {
        let words = ["ssn".to_owned()];
        let query = "q=a%20b&password=hunter2&ssn=123&next=/home?sid=SESS1&x";
        assert_eq!(
            redacted_query(query, Some("SESS1"), &words),
            "q=a%20b&password=<redacted>&ssn=<redacted>&<redacted>&x"
        );
    }

    #[test]
    fn a_credential_in_the_path_or_percent_encoded_in_the_query_is_redacted() {
        assert_eq!(redacted_path("/a/b", Some("SESSION-1")), "/a/b");
        assert_eq!(redacted_path("/a/b", None), "/a/b");
        assert_eq!(
            redacted_path("/reset/xSESSION-1y/done", Some("SESSION-1")),
            "/reset/<redacted>/done"
        );
        assert_eq!(
            redacted_path("/reset/abcd%2Befgh", Some("abcd+efgh")),
            "/reset/<redacted>"
        );
        // A credential with a slash in it spans segments, so the whole path goes.
        assert_eq!(
            redacted_path("/x/abcd/efgh/y", Some("abcd/efgh")),
            "<redacted>"
        );
        // A short credential is an ordinary path word: the path is left as it is.
        assert_eq!(redacted_path("/api/files/7", Some("files")), "/api/files/7");
        assert_eq!(
            scrubbed("id @ GET /t/SESSION-1/x", Some("SESSION-1")),
            "id @ GET /t/<redacted>/x"
        );
        assert_eq!(scrubbed("GET /api/files", Some("files")), "GET /api/files");
        assert_eq!(
            redacted_query("t=a%2Fb%3D&x=1", Some("a/b="), &[]),
            "<redacted>&x=1"
        );
    }

    #[test]
    fn long_queries_are_cut_on_a_character_boundary() {
        let query = format!("q={}", "é".repeat(QUERY_BYTES_MAX));
        let cut = redacted_query(&query, None, &[]);
        assert!(cut.len() <= QUERY_BYTES_MAX);
        assert!(cut.is_char_boundary(cut.len()));
    }

    #[test]
    fn a_long_key_or_location_is_cut_and_the_value_keeps_its_text() {
        let long = "k".repeat(40 * 1024);
        let value = RequestValue {
            at: format!("body.{long}"),
            value: "2".to_owned(),
            key: Some(long.clone()),
            inert: false,
        };
        let place = Place {
            slot: format!("POST /api/x {long}"),
            ..Place::default()
        };
        let at_bytes = value.at.len();
        let entry = value_entry(&value, true, false, &[], None, &[], place);
        assert!(entry.at.len() <= TRACE_NAME_BYTES_MAX);
        assert_eq!(entry.at_len, Some(at_bytes), "the original length is kept");
        assert!(
            entry
                .key
                .as_deref()
                .is_some_and(|key| key.len() <= TRACE_NAME_BYTES_MAX)
        );
        assert!(
            entry
                .slot
                .as_deref()
                .is_some_and(|slot| slot.len() <= TRACE_NAME_BYTES_MAX)
        );
        assert_eq!(entry.value, "2");
        assert!(entry.seen);
    }

    #[test]
    fn values_are_clipped_and_secrets_hidden_with_their_length() {
        let (text, len, clipped) = shown("query.q", Some("q"), &"a".repeat(300), None, &[]);
        assert_eq!(text.chars().count(), VALUE_CHARS_MAX);
        assert_eq!((len, clipped), (Some(300), true));
        let (text, len, clipped) = shown("body.token", Some("token"), "t0k", None, &[]);
        assert_eq!((text.as_str(), len, clipped), (REDACTED, Some(3), false));
    }

    #[test]
    fn session_paths_are_cut_and_short_ones_kept() {
        let long = format!("/{}", "a".repeat(5000));
        let pass = EntryPass {
            path: long.clone(),
            at_ms: 1,
            request_id: 2,
        };
        assert_eq!(entry_trace(&pass).path.len(), TRACE_PATH_BYTES_MAX);
        let recent = Recent {
            method: "GET".to_owned(),
            path: long,
            status: 200,
            request_id: 2,
            at_ms: 1,
        };
        assert_eq!(recent_trace(&recent).path.len(), TRACE_PATH_BYTES_MAX);
        let short = Recent {
            path: "/api/x".to_owned(),
            ..recent
        };
        assert_eq!(recent_trace(&short).path, "/api/x");
    }

    #[test]
    fn a_cut_session_path_stays_on_a_character_boundary() {
        let pass = EntryPass {
            path: "é".repeat(200),
            at_ms: 1,
            request_id: 2,
        };
        let cut = entry_trace(&pass).path;
        assert!(cut.len() <= TRACE_PATH_BYTES_MAX);
        assert!(cut.chars().all(|letter| letter == 'é'));
    }

    #[test]
    fn the_credential_is_found_as_written_or_percent_encoded_a_few_layers_deep() {
        let credential = Some("S3SS");
        assert!(carries("a=S3SS", credential, false));
        assert!(carries("a=%53%33%53%53", credential, false));
        assert!(carries("%2553%2533%2553%2553", credential, false));
        assert!(carries("%252553%252533%252553%252553", credential, false));
        assert!(carries("é%53%33%53%53", credential, true));
        // No credential, or none in the text: a plain miss.
        assert!(!carries("note=%27&x=1", credential, true));
        assert!(!carries("S3SS", None, false));
        assert!(!carries("S3SS", Some(""), false));
        // Malformed escapes and non-ASCII text decode to themselves.
        for text in ["100%", "%G1", "%2", "%%41", "é%é", "\u{1F600}%F0%9F"] {
            assert!(!carries(text, credential, false), "{text}");
        }
    }

    #[test]
    fn a_deep_nesting_without_the_credential_does_not_hide_a_payload() {
        // Still changing after the decode rounds, but no round shows the credential.
        let payload = "' OR 1=1--%2525252541";
        assert!(!carries_credential(payload, Some("S3SSION")));
        assert!(!carries(payload, Some("S3SSION"), true));
        // A credential nested deeper than the rounds reach is not seen, which is the price of
        // not letting any deep nesting pass for one.
        let mut deep = "S3SS".to_owned();
        for _ in 0..=DECODE_ROUNDS_MAX + 1 {
            deep = deep.replace('%', "%25").replace('S', "%53");
        }
        assert!(!carries(&deep, Some("S3SS"), false));
    }
}
