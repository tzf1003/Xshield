//! Request and response value extraction (docs/01 sections 1.2 and 1.3).
//!
//! A *value* is a scalar the origin could use to select an object: a path
//! segment, a query or form value, a JSON scalar. Extraction is lossy by
//! design: it only needs to be deterministic and bounded.

use std::borrow::Cow;
use std::collections::{BTreeSet, HashMap};

use crate::state::{REDACTED, is_secret_name};
use serde::de::{MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::Value;
use xshield_core::context::{SHAPE_FIELDS_MAX, SessionCredential, ShapeField};
use xshield_core::hex::hex_digit;
use xshield_core::kind::kind_words;

// The field and location rules are shared with the control plane's impact preview,
// so both read them from `xshield_core::kind`.
pub use xshield_core::kind::{is_id_like, path_segment};

/// Longest value kept; longer scalars are not object references.
pub const VALUE_MAX_CHARS: usize = 128;
/// Largest string kept as a login credential candidate, in bytes (docs/01 section 1.7). A longer
/// string is dropped.
pub const CREDENTIAL_MAX_BYTES: usize = 8 * 1024;
/// Most credential candidates taken from one response, in document order.
pub const CREDENTIAL_CANDIDATES_MAX: usize = 16;
/// Most values taken from one response. The learning reads the same bound (`xshield_core::context`).
pub use xshield_core::context::RESPONSE_VALUES_MAX;
/// Largest response body parsed for values (docs/01 section 1.2).
pub const RESPONSE_PARSE_MAX: usize = 1024 * 1024;
/// Deepest JSON container walked member by member. A container below it is one value: its JSON
/// text (docs/01 section 1.3).
const JSON_DEPTH_MAX: usize = 16;
/// A field name longer than this is judged as a name that carries syntax (docs/01 section 1.3).
const KEY_CHARS_MAX: usize = 64;
const FIELD_MAX: usize = 32;
/// Most distinct field names read under their own places for one multipart part. A part with more is
/// read under the names of its first and last headers instead (docs/01 section 1.3).
const PART_NAMES_MAX: usize = 4;

/// One scalar found in a request.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RequestValue {
    /// Location, for example `path[2]`, `query.doctor`, `body.patient.id`.
    pub at: String,
    /// The decoded value.
    pub value: String,
    /// The key it travels under, when it has one: a query, form or body name
    /// (`doctor`), or for a bare identifier nested in a named object that
    /// object's name (`patient.id`).
    pub key: Option<String>,
    /// Whether the value can never be an object reference or an injection
    /// payload on its own (a route word, a pagination number).
    pub inert: bool,
}

/// One scalar the origin returned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResponseValue {
    /// Field name it appeared under (`id`, `patient_id`, `link`).
    pub field: String,
    /// The value.
    pub value: String,
    /// Where it sits in the response: the JSON path with `[]` for array items
    /// (`[].doc_id`, `attachments[].doc_id`), `$` for a bare scalar, and the
    /// field name for HTML (`link`, `value`). Empty when the path is too long to
    /// keep; such a value is still judged, but no position is learned from it.
    pub at: String,
}

/// Request values plus whether they cover the whole request.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ExtractedRequest {
    /// Values in request order.
    pub values: Vec<RequestValue>,
    /// The body is not structured data and was judged as one text (docs/01 section 1.3), or a
    /// multipart part carries a file whose content is not extracted, or a part could not be read
    /// into its parts. The values then do not cover every byte the origin may echo.
    pub truncated: bool,
    /// The body, or a part of it, was read as one text, or as JSON under a type that is not JSON, and its
    /// bytes hold `_method` once percent-decoded: the request may name a method this reader did not read
    /// (docs/07 section 7.9.18).
    pub method_field_unread: bool,
    /// What the body may still add to `values`, in bytes, once the path and the query are read: a body
    /// is read more than once (every field name of a part, its decoded forms, JSON and form), and a
    /// reading that no longer fits is left out and flags the request `truncated`. `None` until the
    /// body is read, and for the values added after it (headers).
    budget: Option<usize>,
}

impl ExtractedRequest {
    /// Whether `bytes` more of values still fit the body's budget.
    fn affords(&self, bytes: usize) -> bool {
        self.budget.is_none_or(|left| bytes <= left)
    }
}

/// What a successful response teaches: its scalars with their positions, and
/// for JSON its structure.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ResponseFacts {
    /// Scalars in the order the JSON parser yields them (object keys sorted).
    pub values: Vec<ResponseValue>,
    /// Strings too long to be values but shaped like a credential: longer than
    /// [`VALUE_MAX_CHARS`], at most [`CREDENTIAL_MAX_BYTES`] bytes, only visible ASCII, and not
    /// a URL or a data URI. Taken in the order of `values`, at most
    /// [`CREDENTIAL_CANDIDATES_MAX`]. They only serve to bind a login (docs/01 section 1.7):
    /// they are never values of the session.
    pub credentials: Vec<ResponseValue>,
    /// Field paths and types, sorted by path, at most [`SHAPE_FIELDS_MAX`].
    /// `Some` only for a JSON document that parsed, where an empty document
    /// has an empty structure. `None` for HTML, for a body that was not read,
    /// and for JSON that did not parse, so a broken body is never reported as
    /// a structure.
    pub shape: Option<Vec<ShapeField>>,
}

/// The longest response position kept, in bytes.
const AT_MAX: usize = 128;

/// What a request value is for the access question: `header` for a request header or cookie, never
/// an object selector; `reference` where an
/// object reference would sit (an id-like path segment, or a field whose name
/// reads like an id, an owner or a file), `route` for a plain-word path
/// segment (a collection name such as `Addresss`, or occasionally a person's
/// name), `privilege` for a field whose name grants a role, permission or
/// privilege, `input` for everything else. A `name` in a request body is `input`
/// too: the name typed into a new record, not a pointer to an existing one.
#[must_use]
pub fn value_kind(at: &str, key: Option<&str>, value: &str) -> &'static str {
    if is_header_at(at) {
        return "header";
    }
    if at.starts_with("path[") {
        return if value.bytes().all(|byte| byte.is_ascii_alphabetic()) {
            "route"
        } else {
            "reference"
        };
    }
    if key.is_some_and(is_privilege_key) {
        return "privilege";
    }
    let reference = key.is_some_and(|key| {
        let lower = key.to_ascii_lowercase();
        is_id_like(key)
            || (is_identity_key(key) && !is_body_name(at, key))
            || [
                "file", "path", "doc", "record", "order", "share", "token", "basket", "item",
            ]
            .iter()
            .any(|word| lower.contains(word))
    });
    if reference { "reference" } else { "input" }
}

/// A `name` key in a request body (JSON or form) is free text: the name typed
/// into a new record (docs/01 section 1.5). A query or a path can use the same
/// key to look an object up by name (`?name=`), so it stays a reference there.
fn is_body_name(at: &str, key: &str) -> bool {
    (at.starts_with("body.") || at.starts_with("body[")) && key.eq_ignore_ascii_case("name")
}

fn is_identity_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    [
        "user", "name", "owner", "account", "email", "doctor", "patient", "member", "login", "uid",
    ]
    .iter()
    .any(|word| lower.contains(word))
}

const PRIVILEGE_WORDS: [&str; 12] = [
    "role",
    "roles",
    "admin",
    "administrator",
    "superuser",
    "staff",
    "permission",
    "permissions",
    "privilege",
    "privileges",
    "scope",
    "scopes",
];

/// Whether `key` names a role, permission or privilege flag (docs/01 section 1.3): any word from
/// [`kind_words`] is one of [`PRIVILEGE_WORDS`].
fn is_privilege_key(key: &str) -> bool {
    kind_words(key)
        .iter()
        .any(|word| PRIVILEGE_WORDS.contains(&word.as_str()))
}

fn is_paging_key(key: &str) -> bool {
    matches!(
        key.to_ascii_lowercase().replace(['_', '-'], "").as_str(),
        "page"
            | "pagesize"
            | "size"
            | "limit"
            | "offset"
            | "perpage"
            | "count"
            | "skip"
            | "take"
            | "index"
    )
}

fn is_word(value: &str) -> bool {
    let mut bytes = value.bytes();
    value.len() <= 40
        && bytes.next().is_some_and(|byte| byte.is_ascii_lowercase())
        && bytes.all(|byte| byte.is_ascii_lowercase() || byte == b'_' || byte == b'-')
}

/// A path segment made only of letters (`api`, `Addresss`, `BasketItems`).
/// Before another segment it is a route name; as the last segment it may be
/// an object name (`/users/Alice`), so only lowercase words are inert there.
fn is_route_word(value: &str) -> bool {
    value.len() <= 32
        && value
            .bytes()
            .next()
            .is_some_and(|byte| byte.is_ascii_alphabetic())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphabetic() || byte == b'_' || byte == b'-')
}

/// An ISO date or time (`2026-11-01`, `2026-11-01T10:20:30Z`) or a JavaScript
/// date string (`Sun Nov 01 2026`): digits, letters of a fixed shape and a few
/// separators, so neither an object name nor a payload.
fn is_date(value: &str) -> bool {
    let bytes = value.as_bytes();
    let iso = bytes.len() >= 10
        && bytes.len() <= 32
        && bytes[..4].iter().all(u8::is_ascii_digit)
        && bytes[4] == b'-'
        && bytes[5..7].iter().all(u8::is_ascii_digit)
        && bytes[7] == b'-'
        && bytes[8..10].iter().all(u8::is_ascii_digit)
        && bytes[10..]
            .iter()
            .all(|byte| byte.is_ascii_digit() || b" :.+-TZ".contains(byte));
    let words: Vec<&str> = value.split(' ').collect();
    let js = words.len() == 4
        && words[0].len() == 3
        && words[1].len() == 3
        && words[0]
            .bytes()
            .chain(words[1].bytes())
            .all(|b| b.is_ascii_alphabetic())
        && words[2].len() == 2
        && words[3].len() == 4
        && words[2]
            .bytes()
            .chain(words[3].bytes())
            .all(|b| b.is_ascii_digit());
    iso || js
}

fn inert_value(key: Option<&str>, value: &str) -> bool {
    match key {
        None => is_word(value),
        Some(key) => {
            if is_paging_key(key) {
                return value.len() <= 6 && value.bytes().all(|byte| byte.is_ascii_digit());
            }
            (is_word(value) || is_date(value))
                && !is_id_like(key)
                && !is_identity_key(key)
                && !is_privilege_key(key)
        }
    }
}

/// Percent-decodes `text`; `plus` also maps `+` to a space (query and forms).
#[must_use]
pub fn percent_decode(text: &str, plus: bool) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'%' if index + 2 < bytes.len() => {
                if let (Some(high), Some(low)) =
                    (hex_digit(bytes[index + 1]), hex_digit(bytes[index + 2]))
                {
                    out.push(high * 16 + low);
                    index += 3;
                } else {
                    out.push(b'%');
                    index += 1;
                }
            }
            b'+' if plus => {
                out.push(b' ');
                index += 1;
            }
            byte => {
                out.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Decodes the JSON `\uXXXX` escapes of `text`, so that the tokens of an escaped
/// value match the value the origin decodes from it. A malformed escape stays as
/// it is. The other JSON escapes (`\"`, `\\`, `\/`) only sit beside a token, where
/// the tokenizer already splits.
#[must_use]
pub fn json_unescape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(index) = rest.find("\\u") {
        out.push_str(&rest[..index]);
        let decoded = rest
            .get(index + 2..index + 6)
            .and_then(|digits| u32::from_str_radix(digits, 16).ok())
            .and_then(char::from_u32);
        if let Some(c) = decoded {
            out.push(c);
            rest = &rest[index + 6..];
        } else {
            out.push_str("\\u");
            rest = &rest[index + 2..];
        }
    }
    out.push_str(rest);
    out
}

fn push(out: &mut ExtractedRequest, at: &str, key: Option<&str>, value: String) {
    if value.is_empty() {
        return;
    }
    if let Some(left) = out.budget {
        // A position is stored whole, under a name that can repeat once per array
        // element; an ordinary name stays free (as it always did, before this
        // budget existed), and only the part of it past AT_MAX is charged, same
        // as the position itself. Checking this before cloning `at` and `key`
        // also keeps a long name that is already over budget from being copied
        // again for every remaining element.
        let named = at.len() + key.map_or(0, str::len);
        let weight = named.saturating_sub(AT_MAX) + value.len();
        if weight > left {
            // This reading of the body does not fit: the values no longer cover every byte.
            out.truncated = true;
            return;
        }
        out.budget = Some(left - weight);
    }
    let inert = inert_value(key, &value);
    out.values.push(RequestValue {
        at: at.to_owned(),
        value,
        key: key.map(str::to_owned),
        inert,
    });
}

/// [`push`] of a value that sits at `at` followed by `suffix` and has no key. The position is only
/// written once the value is known to fit: a long one would otherwise be copied again for every
/// name or file name under it, only to be left out.
fn push_suffixed(out: &mut ExtractedRequest, at: &str, suffix: &str, value: &str) {
    let weight = (at.len() + suffix.len()).saturating_sub(AT_MAX) + value.len();
    if !value.is_empty() && !out.affords(weight) {
        out.truncated = true;
        return;
    }
    push(out, &format!("{at}{suffix}"), None, value.to_owned());
}

/// The longest header or cookie name kept in a position, in characters. A longer name is cut, so a
/// payload cannot hide behind a name that is never read.
const HEADER_NAME_CHARS_MAX: usize = 64;

/// Headers that are never request values: they carry credentials, or validators and types that
/// the client takes from earlier responses (docs/01 section 1.3). `cookie` is read cookie by cookie.
const HEADERS_UNREAD: [&str; 6] = [
    "authorization",
    "proxy-authorization",
    "if-none-match",
    "if-match",
    "if-range",
    "content-type",
];

/// Whether a text holds a character that carries syntax in an injection: a quote, a bracket of a
/// template or a script, a shell or pipe character, a backslash, a control character other than a
/// tab, or two dots in a row.
fn has_special(text: &str) -> bool {
    text.contains("..")
        || text.chars().any(|c| {
            matches!(
                c,
                '\'' | '"' | '<' | '>' | '`' | '$' | '{' | '}' | '|' | '\\'
            ) || (c.is_control() && c != '\t')
        })
}

/// Whether a header or cookie value holds a special character, as sent or once percent-decoded.
fn is_special(value: &str) -> bool {
    has_special(value) || {
        let decoded = percent_decode(value, false);
        decoded != value && has_special(&decoded)
    }
}

/// The request headers whose values become request values (docs/01 section 1.3). `headers` are
/// the request's header names (lower case) and values; `credential` is where the site keeps the
/// session credential, whose header or cookie is never read.
///
/// Only a value with a special character (see [`is_special`]) is returned, at `header.<name>`, or
/// at `cookie.<name>` for each cookie of a `Cookie` header. A header or cookie whose name is a
/// secret word, an `authorization`, `sec-` or validator header, or the credential's own, is
/// skipped whatever it holds.
#[must_use]
pub fn extract_headers(
    headers: &[(String, String)],
    credential: &SessionCredential,
    secret_words: &[String],
) -> Vec<RequestValue> {
    let mut out = Vec::new();
    let mut add = |kind: &str, name: &str, value: &str| {
        // A header that repeats a URL (`Referer`) carries its secret query pairs along: they are
        // redacted before anything else looks at the value, so neither the state nor the trace
        // ever holds them. The other pairs stay, for Jev to judge.
        let value = redact_url_secrets(value.trim(), secret_words);
        // The marker's own `<` and `>` are not a reason to judge the value.
        if value.is_empty() || !is_special(&value.replace(REDACTED, "")) {
            return;
        }
        let name: String = name.chars().take(HEADER_NAME_CHARS_MAX).collect();
        out.push(RequestValue {
            at: format!("{kind}.{name}"),
            value: value.into_owned(),
            key: None,
            inert: false,
        });
    };
    for (name, value) in headers {
        let name = name.to_ascii_lowercase();
        if name == "cookie" {
            for pair in value.split(';') {
                let Some((cookie, text)) = pair.trim().split_once('=') else {
                    continue;
                };
                let cookie = cookie.trim();
                let credential_cookie = matches!(
                    credential,
                    SessionCredential::Cookie(own) if own == cookie
                );
                if !cookie.is_empty() && !credential_cookie && !is_secret_name(cookie, secret_words)
                {
                    add("cookie", cookie, text);
                }
            }
            continue;
        }
        let credential_header = matches!(
            credential,
            SessionCredential::Header(own) if own.eq_ignore_ascii_case(&name)
        );
        if credential_header
            || name.starts_with("sec-")
            || HEADERS_UNREAD.contains(&name.as_str())
            || is_secret_name(&name, secret_words)
        {
            continue;
        }
        add("header", &name, value);
    }
    out
}

/// `value` with the value of every secret pair in its query string or fragment replaced by
/// [`REDACTED`] (`Referer: https://app.test/login?password=hunter2&note=%27` keeps `note=%27`). A
/// pair is secret when its name, once percent-decoded, is a secret word (see [`is_secret_name`]).
/// A value with no `?` or `#` is returned as it is.
fn redact_url_secrets<'a>(value: &'a str, secret_words: &[String]) -> Cow<'a, str> {
    let Some(start) = value.find(['?', '#']) else {
        return Cow::Borrowed(value);
    };
    let (head, tail) = value.split_at(start);
    let mut out = String::with_capacity(value.len());
    out.push_str(head);
    let mut redacted = false;
    let mut pair_start = 0;
    let bytes = tail.as_bytes();
    // `tail` starts with `?` or `#`; each pair runs up to the next `?`, `#` or `&` (also `;`).
    for end in (1..=bytes.len())
        .filter(|&end| end == bytes.len() || matches!(bytes[end], b'?' | b'#' | b'&' | b';'))
    {
        let (delimiter, pair) = if pair_start == 0 {
            (&tail[..1], &tail[1..end])
        } else {
            (&tail[pair_start..=pair_start], &tail[pair_start + 1..end])
        };
        out.push_str(delimiter);
        match pair.split_once('=') {
            Some((name, _))
                if is_secret_name(name, secret_words)
                    || is_secret_name(&percent_decode(name, true), secret_words) =>
            {
                out.push_str(name);
                out.push('=');
                out.push_str(REDACTED);
                redacted = true;
            }
            _ => out.push_str(pair),
        }
        pair_start = end;
    }
    if redacted {
        Cow::Owned(out)
    } else {
        Cow::Borrowed(value)
    }
}

/// Whether a position is a request header or a cookie, as [`extract_headers`] names it.
#[must_use]
pub fn is_header_at(at: &str) -> bool {
    at.starts_with("header.") || at.starts_with("cookie.")
}

/// The media type of a `Content-Type` header value: the part before the parameters,
/// trimmed and in lower case.
#[must_use]
pub fn media_kind(content_type: &str) -> String {
    content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
}

/// Styles, scripts and pictures of a page. They return no business rows, so
/// leaving them unread hides none.
#[must_use]
pub fn page_resource(media: &str) -> bool {
    ["image/", "font/", "audio/", "video/"]
        .iter()
        .any(|family| media.starts_with(family))
        || matches!(
            media,
            "text/css"
                | "text/javascript"
                | "application/javascript"
                | "application/x-javascript"
                | "application/wasm"
        )
}

/// Whether a media type (parameters already removed, lower case) is a JSON document:
/// `application/json` or a structured-syntax suffix type such as `application/vnd.api+json`.
#[must_use]
pub fn is_json_media(kind: &str) -> bool {
    kind == "application/json" || (kind.starts_with("application/") && kind.ends_with("+json"))
}

/// Whether a response of another type may still carry the rows of a list: older
/// applications label JSON, JSONP and XML as they like, or not at all.
#[must_use]
pub fn is_data_media(kind: &str) -> bool {
    matches!(
        kind,
        "" | "text/plain" | "text/json" | "text/x-json" | "application/x-json"
    ) || is_script_media(kind)
        || kind == "text/xml"
        || kind == "application/xml"
        || kind != "application/xhtml+xml"
            && kind.starts_with("application/")
            && kind.ends_with("+xml")
}

/// Whether the parameter of a path is the session that Java servers put there
/// for a browser whose cookies they have not seen yet.
#[must_use]
pub fn is_path_session(parameter: &str) -> bool {
    parameter
        .strip_prefix("jsessionid=")
        .is_some_and(|id| !id.is_empty() && id.bytes().all(session_byte))
}

fn session_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"._!-".contains(&byte)
}

/// The same text with such sessions taken out of its addresses.
pub(crate) fn without_path_sessions(text: &str) -> std::borrow::Cow<'_, str> {
    const NAME: &str = ";jsessionid=";
    if !text.contains(NAME) {
        return text.into();
    }
    let mut parts = text.split(NAME);
    let mut out = parts.next().unwrap_or_default().to_owned();
    for part in parts {
        out.push_str(part.trim_start_matches(|c: char| u8::try_from(c).is_ok_and(session_byte)));
    }
    out.into()
}

/// Whether a media type is a script.
#[must_use]
pub fn is_script_media(kind: &str) -> bool {
    matches!(
        kind,
        "text/javascript" | "application/javascript" | "application/x-javascript"
    )
}

/// A row-level observation needs an unambiguous tree. Check duplicate keys,
/// field boundaries, nesting and size before a map can collapse any members.
/// The ordinary value stream keeps its separate, loss-tolerant semantics.
pub(crate) fn business_document(body: &[u8]) -> Option<Value> {
    if !xshield_core::context::authorization::Rule::valid_document(body) {
        return None;
    }
    serde_json::from_slice(body).ok()
}

/// The same for a tree whose members are only read by name.
pub(crate) fn readable_document(body: &[u8]) -> Option<Value> {
    if !xshield_core::context::authorization::Rule::readable_document(body) {
        return None;
    }
    serde_json::from_slice(body).ok()
}

/// The most the readings of one body may add to the request values, as a multiple of the body's size
/// (docs/01 section 1.3), and the least that bound ever is, so a small body read under many names is not
/// cut. Both are code defaults, not settings.
const READINGS_PER_BODY_MAX: usize = 4;
const READINGS_MIN_BYTES: usize = 2 * 1024 * 1024;

/// Extracts every value of one request. The credential is never passed in.
#[must_use]
pub fn extract_request(
    path: &str,
    query: Option<&str>,
    content_type: Option<&str>,
    body: &[u8],
) -> ExtractedRequest {
    extract_request_prefix(path, query, content_type, body, false)
}

/// Extracts every value of one request whose `body` is all of it (`partial` false), or only its first
/// bytes, the rest being forwarded unread (`partial` true; docs/01 section 1.4). A prefix always flags
/// the request `truncated`, and a multipart prefix drops its last part when no close delimiter ends it:
/// that part is cut at an arbitrary byte, so it is no field to judge.
#[must_use]
pub fn extract_request_prefix(
    path: &str,
    query: Option<&str>,
    content_type: Option<&str>,
    body: &[u8],
    partial: bool,
) -> ExtractedRequest {
    let mut out = ExtractedRequest::default();
    let segments: Vec<&str> = path.split('/').filter(|part| !part.is_empty()).collect();
    for (index, segment) in segments.iter().enumerate() {
        let value = percent_decode(segment, false);
        let route = index + 1 < segments.len() && is_route_word(&value);
        push(&mut out, &format!("path[{index}]"), None, value);
        if let Some(last) = out.values.last_mut().filter(|_| route) {
            last.inert = true;
        }
    }
    if let Some(query) = query {
        pairs(&mut out, "query", query);
    }
    if body.is_empty() {
        return out;
    }
    out.budget = Some(
        body.len()
            .saturating_mul(READINGS_PER_BODY_MAX)
            .max(READINGS_MIN_BYTES),
    );
    out.truncated |= partial;
    let kind = content_type.map(media_kind).unwrap_or_default();
    // A body whose text starts like a JSON object or array, and parses as one, is read as JSON whatever
    // its type. It is also read as its type says, so one body can be both (docs/01 section 1.3).
    let text = body.trim_ascii();
    let json = matches!(text.first(), Some(b'{' | b'[')) && walk_json(&mut out, text, "body", None);
    // JSON read under a type that is not JSON: the origin may read the same bytes as its own type
    // says, so they are checked for `_method` (docs/07 section 7.9.18).
    let json_only = json && !is_json_media(&kind);
    let lossy = String::from_utf8_lossy(body);
    if kind == "application/x-www-form-urlencoded" {
        // A form-typed body is read as its fields, every one of them.
        pairs(&mut out, "body", &lossy);
        out.method_field_unread = unread_method(&out, body, json_only);
        return out;
    }
    if kind.is_empty() {
        // With no type, each reading that makes sense is taken (docs/01 section 1.3). A body that
        // parses as JSON is read for the names that look like field names only, even when its text
        // has the shape of a form, so compact JSON is not cut into keys. A body of the strict shape
        // of a form is read as its fields, every one of them. Any other body is read for the names
        // that look like field names, and it is one text as well.
        let form = !json && form_shaped(body);
        if form {
            pairs(&mut out, "body", &lossy);
        } else {
            loose_pairs(&mut out, &lossy);
        }
        let text_read = !json && !form;
        if text_read {
            whole_body(&mut out, body);
        }
        out.method_field_unread = unread_method(&out, body, text_read || json_only);
        return out;
    }
    if json {
        out.method_field_unread = unread_method(&out, body, json_only);
        return out;
    }
    // The body is read as its media type says (docs/01 section 1.3). A body that does not read as
    // structured data is judged as one text.
    let mut unnamed_method = false;
    let read = match kind.as_str() {
        // Every multipart type with a boundary is read by its parts: form-data, mixed, related, ...
        kind if kind.starts_with("multipart/") => {
            content_type.and_then(boundary_of).is_some_and(|boundary| {
                let (parsed, unnamed) = multipart_body(&mut out, body, &boundary, partial);
                unnamed_method = unnamed;
                parsed
            })
        }
        kind if is_json_media(kind) => walk_json(&mut out, body, "body", None),
        _ => false,
    };
    // A body of a type this reader does not read as data (`text/plain`, ...) is one text.
    if !read {
        whole_body(&mut out, body);
    }
    // A multipart part without a field name is read as one text as well. The origin may read a `_method`
    // in that part's content bytes as a field, unless a named `_method` field was already read
    // (docs/07 section 7.9.18).
    out.method_field_unread =
        (!has_named_method(&out) && unnamed_method) || unread_method(&out, body, !read);
    out
}

/// Whether a body's bytes name `_method` once they are percent-decoded, one time: a field name may spell
/// any of its letters as `%XX`, and the origin decodes it. The decoding is not repeated, so `%255Fmethod`
/// does not name it (docs/07 section 7.9.18).
fn names_method_field(body: &[u8]) -> bool {
    percent_decode(&String::from_utf8_lossy(body), false).contains("_method")
}

/// Whether the reader already read a top-level `body._method` field from the request body.
fn has_named_method(out: &ExtractedRequest) -> bool {
    out.values.iter().any(|value| value.at == "body._method")
}

/// Whether a body read as text (or as JSON under a type that is not JSON) names `_method` in its bytes
/// and the reader did not read a `_method` as a named field: the origin may then read it as a field, which
/// the table judges by the method it names only when the reader read it (docs/07 section 7.9.18).
fn unread_method(out: &ExtractedRequest, body: &[u8], as_text: bool) -> bool {
    as_text && !has_named_method(out) && names_method_field(body)
}

/// A body read as one text: its bytes decoded leniently, as one value at `body` with no key. The
/// body is not structured data, so the request is flagged truncated (docs/01 section 1.3).
fn whole_body(out: &mut ExtractedRequest, body: &[u8]) {
    out.truncated = true;
    push(
        out,
        "body",
        None,
        String::from_utf8_lossy(body).into_owned(),
    );
}

/// Whether a body with no type has the shape of a form (docs/01 section 1.3): once its blanks at the
/// ends are trimmed it is not empty, it holds no whitespace, control character or `;`, and every
/// `&`-separated segment holds an `=`. A `;` may split fields at the origin too, so such a body is
/// kept as one text.
fn form_shaped(body: &[u8]) -> bool {
    let text = String::from_utf8_lossy(body.trim_ascii());
    !text.is_empty()
        && !text
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == ';')
        && text.split('&').all(|segment| segment.contains('='))
}

/// Walks `bytes` as a JSON document into values at `at`. Returns false, having read nothing, when
/// the bytes are not JSON.
fn walk_json(out: &mut ExtractedRequest, bytes: &[u8], at: &str, key: Option<&str>) -> bool {
    match serde_json::from_slice::<Json>(bytes) {
        Ok(json) => {
            let mut at = at.to_owned();
            walk_request(out, &json, &mut at, key, 0);
            true
        }
        Err(_) => false,
    }
}

/// The parameters of a header value after its first part, such as `form-data; name="a"`. Names are
/// lower case and quotes are taken off the values; a quoted value may hold `;` and a backslash
/// escapes the next character. The plain parameters that RFC 2231 restores come after the written
/// ones (docs/01 section 1.3).
pub(crate) fn parameters(value: &str) -> Vec<(String, String)> {
    let mut pieces = Vec::new();
    let mut piece = String::new();
    let mut quoted = false;
    let mut escaped = false;
    for c in value.chars() {
        if escaped {
            piece.push(c);
            escaped = false;
        } else if quoted && c == '\\' {
            escaped = true;
        } else if c == '"' {
            quoted = !quoted;
        } else if c == ';' && !quoted {
            pieces.push(std::mem::take(&mut piece));
        } else {
            piece.push(c);
        }
    }
    pieces.push(piece);
    let written: Vec<(String, String)> = pieces
        .iter()
        .skip(1)
        .filter_map(|piece| {
            let (name, value) = piece.split_once('=')?;
            Some((name.trim().to_ascii_lowercase(), value.trim().to_owned()))
        })
        .collect();
    let restored = restored(&written);
    written.into_iter().chain(restored).collect()
}

/// The boundary of a multipart body: the `boundary` parameter of its `Content-Type`.
fn boundary_of(content_type: &str) -> Option<String> {
    parameters(content_type)
        .into_iter()
        .find(|(name, _)| name == "boundary")
        .map(|(_, value)| value)
        .filter(|value| !value.is_empty())
}

/// The plain parameters RFC 2231 restores from the written ones (docs/01 section 1.3). `x*=` is
/// `x`, and the numbered pieces `x*0=`, `x*1*=`, ... join in order into `x`; the first missing
/// number ends them. A name written more than once is restored from its first value and from its
/// last, and each reading that differs is kept, since parsers differ on which one they take.
fn restored(written: &[(String, String)]) -> Vec<(String, String)> {
    let mut values: HashMap<&str, Vec<&str>> = HashMap::new();
    for (name, value) in written {
        values
            .entry(name.as_str())
            .or_default()
            .push(value.as_str());
    }
    let bases: BTreeSet<&str> = values
        .keys()
        .filter_map(|name| name.split_once('*').map(|(base, _)| base))
        .filter(|base| !base.is_empty())
        .collect();
    let mut restored = Vec::new();
    for base in bases {
        let first = restored_value(&values, base, false);
        let last = restored_value(&values, base, true);
        let readings = if first == last {
            vec![first]
        } else {
            vec![first, last]
        };
        restored.extend(
            readings
                .into_iter()
                .flatten()
                .map(|value| (base.to_owned(), value)),
        );
    }
    restored
}

/// The value RFC 2231 restores under `base`, from the first value written under each name, or from
/// the last one when `last`. `None` when no piece of `base` is written.
fn restored_value(values: &HashMap<&str, Vec<&str>>, base: &str, last: bool) -> Option<String> {
    // A single encoded value, `base*=charset'lang'percent-encoded`.
    if let Some(encoded) = picked(values, &format!("{base}*"), last) {
        return Some(rfc2231_text(encoded, true));
    }
    let mut restored = String::new();
    let mut pieces = 0_usize;
    for index in 0.. {
        if let Some(plain) = picked(values, &format!("{base}*{index}"), last) {
            restored.push_str(plain);
        } else if let Some(encoded) = picked(values, &format!("{base}*{index}*"), last) {
            restored.push_str(&rfc2231_text(encoded, index == 0));
        } else {
            break;
        }
        pieces += 1;
    }
    (pieces > 0).then_some(restored)
}

/// The value written under `name`: the first one, or the last one when `last`.
fn picked<'w>(values: &HashMap<&str, Vec<&'w str>>, name: &str, last: bool) -> Option<&'w str> {
    let found = values.get(name)?;
    let chosen = if last { found.last() } else { found.first() };
    chosen.copied()
}

/// One RFC 2231 piece, percent-decoded. The first piece of an encoded value begins with
/// `charset'lang'`, which is taken off; a piece without that prefix is taken as it is.
fn rfc2231_text(piece: &str, first: bool) -> String {
    let mut parts = piece.splitn(3, '\'');
    let text = match (parts.next(), parts.next(), parts.next()) {
        (Some(_), Some(_), Some(rest)) if first => rest,
        _ => piece,
    };
    percent_decode(text, false)
}

/// The first position at or after `from` where `needle` starts in `haystack`.
fn find(haystack: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if needle.is_empty() {
        return None;
    }
    haystack
        .get(from..)?
        .windows(needle.len())
        .position(|window| window == needle)
        .map(|offset| from + offset)
}

/// The parts of a multipart body, as the bytes between one delimiter line and the next, without the
/// line break that ends each part (docs/01 section 1.3). A delimiter line is `--boundary` at the
/// start of the body or of a line, followed only by blanks; the close delimiter `--boundary--` ends
/// the list. Text before the first delimiter line is no part, and neither is an empty block.
///
/// With `partial`, `body` is only the start of the message, so a last part that no close delimiter
/// ends is cut at an arbitrary byte and is left out.
fn multipart_parts<'b>(body: &'b [u8], boundary: &str, partial: bool) -> Vec<&'b [u8]> {
    let delimiter = format!("--{boundary}");
    let delimiter = delimiter.as_bytes();
    // Each delimiter line as (where it starts, where its content starts, whether it closes).
    let mut lines: Vec<(usize, usize, bool)> = Vec::new();
    let mut from = 0;
    while let Some(found) = find(body, delimiter, from) {
        from = found + 1;
        if found != 0 && body.get(found - 1) != Some(&b'\n') {
            continue;
        }
        let after = found + delimiter.len();
        let line_end = find(body, b"\n", after).unwrap_or(body.len());
        let rest = body.get(after..line_end).unwrap_or_default();
        let (close, blanks) = match rest.strip_prefix(b"--") {
            Some(tail) => (true, tail),
            None => (false, rest),
        };
        if !blanks.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        let content = (line_end + 1).min(body.len());
        lines.push((found, content, close));
        if close {
            break;
        }
    }
    let closed = lines.last().is_some_and(|line| line.2);
    let mut parts = Vec::new();
    for (index, &(_, content, close)) in lines.iter().enumerate() {
        if close {
            break;
        }
        if partial && !closed && index + 1 == lines.len() {
            break;
        }
        let end = lines.get(index + 1).map_or(body.len(), |next| next.0);
        let block = strip_line_break(body.get(content..end).unwrap_or_default());
        if !block.is_empty() {
            parts.push(block);
        }
    }
    parts
}

/// The part without the line break that ends it: `\r\n` or `\n`.
fn strip_line_break(block: &[u8]) -> &[u8] {
    block
        .strip_suffix(b"\r\n")
        .or_else(|| block.strip_suffix(b"\n"))
        .unwrap_or(block)
}

/// Splits a part at the blank line that ends its headers, `\r\n\r\n` or `\n\n`. A part whose first
/// line is already blank has no headers. `None` when no blank line ends the headers.
fn split_headers(block: &[u8]) -> Option<(&[u8], &[u8])> {
    if let Some(content) = block.strip_prefix(b"\r\n") {
        return Some((&b""[..], content));
    }
    if let Some(content) = block.strip_prefix(b"\n") {
        return Some((&b""[..], content));
    }
    for (index, byte) in block.iter().enumerate() {
        if *byte != b'\n' {
            continue;
        }
        if block.get(index + 1) == Some(&b'\n') {
            return Some((block.get(..index)?, block.get(index + 2..)?));
        }
        if block.get(index + 1..index + 3) == Some(&b"\r\n"[..]) {
            return Some((block.get(..index)?, block.get(index + 3..)?));
        }
    }
    None
}

/// The lines of a part's headers, with each line that starts with a space or a tab joined to the
/// line before it by one space (docs/01 section 1.3).
fn header_lines(head: &str) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    for line in head.split('\n') {
        let line = line.trim_end_matches('\r');
        match lines.last_mut() {
            Some(previous) if line.starts_with([' ', '\t']) => {
                previous.push(' ');
                previous.push_str(line.trim());
            }
            _ => lines.push(line.to_owned()),
        }
    }
    lines
}

/// Reads a multipart body part by part (docs/01 section 1.3). Returns `(read, unnamed_method)`: `read`
/// is false, having read nothing, when the body has no part, so that it is read as one text;
/// `unnamed_method` is true when at least one part read as an unnamed text holds `_method` in its raw
/// content bytes.
fn multipart_body(
    out: &mut ExtractedRequest,
    body: &[u8],
    boundary: &str,
    partial: bool,
) -> (bool, bool) {
    let parts = multipart_parts(body, boundary, partial);
    if parts.is_empty() {
        return (false, false);
    }
    let mut unnamed_method = false;
    for part in parts {
        unnamed_method |= multipart_part(out, part);
    }
    (true, unnamed_method)
}

/// Reads one part of a multipart body (docs/01 section 1.3). A file part, one with a non-empty file
/// name, gives its file name only, as `body.<name>#filename` with no key, and its content is not
/// read. Any other part is a text: its content is read under each of its field names, as a form
/// field does, or as the JSON it holds when its own type says JSON. A part whose transfer encoding
/// is base64 or quoted-printable is read decoded as well. A part with more than [`PART_NAMES_MAX`]
/// field names is read under the names of its first and last headers (see [`reduced_names`]), and
/// flagged. A part whose headers never end is one text at `body`. Returns true when the part was
/// read as an unnamed text and its raw content bytes name `_method`.
fn multipart_part(out: &mut ExtractedRequest, block: &[u8]) -> bool {
    let Some((head, content)) = split_headers(block) else {
        out.truncated = true;
        push(
            out,
            "body",
            None,
            String::from_utf8_lossy(block).into_owned(),
        );
        return names_method_field(block);
    };
    let head = String::from_utf8_lossy(head);
    let mut dispositions = Vec::new();
    let mut content_type = None;
    let mut decodings: Vec<String> = Vec::new();
    for line in header_lines(&head) {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim().to_ascii_lowercase();
        if name == "content-disposition" {
            dispositions.push(value.trim().to_owned());
        } else if name == "content-type" && content_type.is_none() {
            content_type = Some(value.trim().to_owned());
        } else if name == "content-transfer-encoding" {
            // Only base64 and quoted-printable change the content, so only they are read decoded.
            let encoding = value.trim().to_ascii_lowercase();
            if matches!(encoding.as_str(), "base64" | "quoted-printable")
                && !decodings.contains(&encoding)
            {
                decodings.push(encoding);
            }
        }
    }
    let params: Vec<(String, String)> = dispositions
        .iter()
        .flat_map(|disposition| parameters(disposition))
        .collect();
    // Each distinct non-empty name is a field name of its own, because parsers differ on which of
    // several names they take. A part with no name, or with an empty one, is also read at `body`.
    let mut names: Vec<&str> = Vec::new();
    for (param, value) in &params {
        if param == "name" && !value.is_empty() && !names.contains(&value.as_str()) {
            names.push(value);
            if names.len() > PART_NAMES_MAX {
                break;
            }
        }
    }
    let names: Vec<String> = if names.len() > PART_NAMES_MAX {
        // Too many names to read each under its own place: the names that a parser taking the first
        // or the last name reaches are read, and the part is flagged (docs/01 section 1.3).
        out.truncated = true;
        reduced_names(&dispositions)
    } else {
        names.into_iter().map(str::to_owned).collect()
    };
    let mut places: Vec<(String, Option<String>)> = Vec::new();
    for name in names {
        let at = format!("body.{name}");
        push_unusual_key(out, &at, &name);
        places.push((at, Some(name)));
    }
    let nameless = params
        .iter()
        .any(|(param, value)| param == "name" && value.is_empty());
    if places.is_empty() || nameless {
        places.push(("body".to_owned(), None));
    }
    // An empty file name is no file name, so such a part is a text and its content is judged.
    let file_names: BTreeSet<&str> = params
        .iter()
        .filter(|(param, _)| param == "filename")
        .map(|(_, value)| value.as_str())
        .filter(|file_name| !file_name.is_empty())
        .collect();
    if !file_names.is_empty() {
        // The content of a file is not extracted: the values do not cover it (docs/01 section 1.3).
        out.truncated = true;
        for (at, _) in &places {
            for file_name in &file_names {
                push_suffixed(out, at, "#filename", file_name);
            }
        }
        return false;
    }
    let is_json =
        content_type.is_some_and(|content_type| is_json_media(&media_kind(&content_type)));
    let as_text = read_text(out, content, is_json, &places);
    // Content that decodes to something else is read decoded too (docs/01 section 1.3).
    for decoding in &decodings {
        // A decoding is not made once its reading would not fit the budget: it is a copy of the part
        // the origin may not even read.
        if !out.affords(content.len()) {
            out.truncated = true;
            continue;
        }
        if let Some(decoded) = transfer_decoded(decoding, content) {
            read_text(out, &decoded, is_json, &places);
        }
    }
    let has_unnamed = places.iter().any(|(at, key)| at == "body" && key.is_none());
    as_text && has_unnamed && names_method_field(content)
}

/// The field names read from a part with more than [`PART_NAMES_MAX`] of them (docs/01 section 1.3):
/// from its first and from its last `Content-Disposition` header, the first `name` and the last three
/// `name`s that `parameters` gives, which are the ones a parser taking the first or the last name
/// reaches. Each name is given once, so there are at most eight.
fn reduced_names(dispositions: &[String]) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    for disposition in dispositions.first().into_iter().chain(dispositions.last()) {
        let own: Vec<String> = parameters(disposition)
            .into_iter()
            .filter(|(param, value)| param == "name" && !value.is_empty())
            .map(|(_, value)| value)
            .collect();
        let first = own.first().cloned();
        let last_three = own.iter().skip(own.len().saturating_sub(3)).cloned();
        for name in first.into_iter().chain(last_three) {
            if !names.contains(&name) {
                names.push(name);
            }
        }
    }
    names
}

/// Reads the content of a text part under each of its places (docs/01 section 1.3): as the JSON it
/// holds when its own type says JSON and it parses, else as one text, decoded leniently. Returns
/// true when the content was read as one text rather than parsed as JSON.
fn read_text(
    out: &mut ExtractedRequest,
    content: &[u8],
    is_json: bool,
    places: &[(String, Option<String>)],
) -> bool {
    if is_json
        && places
            .iter()
            .all(|(at, key)| walk_json(out, content, at, key.as_deref()))
    {
        return false;
    }
    for (at, key) in places {
        push(
            out,
            at,
            key.as_deref(),
            String::from_utf8_lossy(content).into_owned(),
        );
    }
    true
}

/// The content decoded by a transfer encoding that is base64 or quoted-printable, the encoding given
/// in lower case. `None` for any other encoding, and when the decoding adds no reading: it is empty,
/// or it is the content as it was sent.
fn transfer_decoded(encoding: &str, content: &[u8]) -> Option<Vec<u8>> {
    let decoded = match encoding {
        "base64" => base64_decoded(content),
        "quoted-printable" => quoted_printable_decoded(content),
        _ => return None,
    };
    (!decoded.is_empty() && decoded != content).then_some(decoded)
}

/// The bytes of a base64 text, read as Python reads it without checking (docs/01 section 1.3):
/// every character outside the standard alphabet is dropped, blanks included. A `=` ends the data
/// only when it completes a group, a group of three symbols taking one and a group of two taking
/// the second after its first; any other `=` is dropped and decoding goes on. Bits that do not make
/// a whole byte at the end are dropped. It never fails and never panics; what decodes to nothing
/// gives nothing.
fn base64_decoded(text: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len() / 4 * 3);
    // The bits not yet written out are the `spare` low bits of `bits`.
    let mut bits: u32 = 0;
    let mut spare: u32 = 0;
    // The symbols in the group being read (0 to 3), and the `=` signs since the last symbol.
    let mut group: u8 = 0;
    let mut padding: u8 = 0;
    for &byte in text {
        if byte == b'=' {
            if group == 3 || (group == 2 && padding == 1) {
                break;
            }
            padding = padding.saturating_add(1);
            continue;
        }
        let Some(value) = base64_value(byte) else {
            continue;
        };
        group = (group + 1) % 4;
        padding = 0;
        bits = (bits << 6) | u32::from(value);
        spare += 6;
        if spare >= 8 {
            spare -= 8;
            // `bits` holds at most `spare + 8` significant bits, so the shift leaves one byte.
            if let Ok(byte) = u8::try_from(bits >> spare) {
                out.push(byte);
            }
            bits &= (1 << spare) - 1;
        }
    }
    out
}

/// The value of one base64 symbol of the standard alphabet.
fn base64_value(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// The bytes of a quoted-printable text, read leniently (docs/01 section 1.3): `=` with two hex digits,
/// in either case, is the byte they name, and `=` at the end of a line, with blanks allowed before the
/// break, is a soft line break. Any other `=` stands for itself, so the decoding never fails.
fn quoted_printable_decoded(text: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    let mut rest = text;
    while let Some((&byte, tail)) = rest.split_first() {
        if byte != b'=' {
            out.push(byte);
            rest = tail;
        } else if let Some((decoded, after)) = quoted_pair(tail) {
            out.push(decoded);
            rest = after;
        } else if let Some(after) = soft_break(tail) {
            rest = after;
        } else {
            out.push(byte);
            rest = tail;
        }
    }
    out
}

/// The byte that the two hex digits at the start of `tail` name, and the text after them.
fn quoted_pair(tail: &[u8]) -> Option<(u8, &[u8])> {
    let [high, low, after @ ..] = tail else {
        return None;
    };
    Some(((hex_digit(*high)? << 4) | hex_digit(*low)?, after))
}

/// What follows a `=` that is not a hex pair, when it is a line break after any blanks (the blanks at
/// the end of a line are dropped before the line is read): the text after the break.
fn soft_break(tail: &[u8]) -> Option<&[u8]> {
    let blanks = tail
        .iter()
        .take_while(|&&byte| byte == b' ' || byte == b'\t')
        .count();
    match tail.get(blanks..)? {
        [b'\r', b'\n', after @ ..] | [b'\n', after @ ..] => Some(after),
        _ => None,
    }
}

/// A field *name* that carries syntax (`$ne`, `a'b`, `x;y`) is itself input:
/// `NoSQL` operators and key-based injections travel in names, not values. So is a name longer
/// than [`KEY_CHARS_MAX`] characters.
fn push_unusual_key(out: &mut ExtractedRequest, at: &str, name: &str) {
    let unusual = name.starts_with('$')
        || name.chars().count() > KEY_CHARS_MAX
        || name.chars().any(|c| {
            matches!(
                c,
                '$' | '\''
                    | '"'
                    | ';'
                    | '|'
                    | '&'
                    | '<'
                    | '>'
                    | '('
                    | ')'
                    | '{'
                    | '}'
                    | '`'
                    | '\\'
                    | '/'
                    | ' '
            )
        });
    if unusual {
        push_suffixed(out, at, "#name", name);
    }
}

fn pairs(out: &mut ExtractedRequest, prefix: &str, text: &str) {
    for pair in text.split('&').filter(|pair| !pair.is_empty()) {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        let key = percent_decode(key, true);
        let value = percent_decode(value, true);
        // An origin may take the blanks off the ends of a name, and then the field is also read under
        // the trimmed name. Its value is read as it is: the blanks at the ends of a value stay
        // (docs/01 section 1.3).
        let trimmed = key.trim().to_owned();
        let blanks = trimmed != key;
        push_unusual_key(out, &format!("{prefix}.{key}"), &key);
        if blanks {
            push(out, &format!("{prefix}.{key}"), Some(&key), value.clone());
            push(out, &format!("{prefix}.{trimmed}"), Some(&trimmed), value);
        } else {
            push(out, &format!("{prefix}.{key}"), Some(&key), value);
        }
    }
}

/// The fields of a body that is not a strict form, for the names that look like field names: a name
/// is kept when it holds only letters, digits and `_ - . [ ] % +` once its blanks at the ends are
/// trimmed. The trimmed name is the key and the place of the value (docs/01 section 1.3). Other
/// names are not fields, so the `=` in an XML attribute or in a JSON string makes no reference out
/// of them.
fn loose_pairs(out: &mut ExtractedRequest, text: &str) {
    for pair in text.split('&').filter(|pair| !pair.is_empty()) {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        let name = name.trim();
        let field_name = !name.is_empty()
            && name.chars().all(|c| {
                c.is_alphanumeric() || matches!(c, '_' | '-' | '.' | '[' | ']' | '%' | '+')
            });
        if !field_name {
            continue;
        }
        let key = percent_decode(name, true);
        push_unusual_key(out, &format!("body.{key}"), &key);
        push(
            out,
            &format!("body.{key}"),
            Some(&key),
            percent_decode(value, true),
        );
    }
}

/// The key a JSON member travels under. A bare identifier nested in a named
/// object takes the object's name (`doc.id`), as the response side names
/// `Doc.id`, so the object decides what the id is. The member's own name still
/// decides how the value is judged.
fn member_key(parent: Option<&str>, name: &str) -> String {
    match parent {
        // A name this long is already read as itself, never qualified by a
        // parent (docs/01 section 1.3's position cap); skipping `kind_words`
        // on it keeps a long name repeated under many siblings or array
        // elements from being rescanned for every one of them.
        Some(parent)
            if parent.len() <= AT_MAX
                && is_id_like(name)
                && kind_words(name).is_empty()
                && !is_wrapper_key(parent)
                && !kind_words(parent).is_empty() =>
        {
            format!("{parent}.{name}")
        }
        _ => name.to_owned(),
    }
}

/// A request body as a tree that keeps every member of an object. `serde_json::Value` keeps only
/// the last of several members with one name, but an origin may read the first one: each
/// occurrence of a repeated key is a value of its own (docs/01 section 1.3).
enum Json {
    Object(Vec<(String, Json)>),
    Array(Vec<Json>),
    Text(String),
    Number(serde_json::Number),
    Bool(bool),
    /// `null`, as its text: not a request value on its own, but part of a subtree's text.
    Null,
}

impl<'de> Deserialize<'de> for Json {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(JsonVisitor)
    }
}

struct JsonVisitor;

impl<'de> Visitor<'de> for JsonVisitor {
    type Value = Json;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("a JSON value")
    }

    fn visit_bool<E>(self, value: bool) -> Result<Json, E> {
        Ok(Json::Bool(value))
    }

    fn visit_i64<E>(self, number: i64) -> Result<Json, E> {
        Ok(Json::Number(number.into()))
    }

    fn visit_u64<E>(self, number: u64) -> Result<Json, E> {
        Ok(Json::Number(number.into()))
    }

    fn visit_f64<E>(self, number: f64) -> Result<Json, E> {
        Ok(serde_json::Number::from_f64(number).map_or(Json::Null, Json::Number))
    }

    fn visit_str<E>(self, text: &str) -> Result<Json, E> {
        Ok(Json::Text(text.to_owned()))
    }

    fn visit_unit<E>(self) -> Result<Json, E> {
        Ok(Json::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Json, A::Error> {
        let mut items = Vec::new();
        while let Some(item) = seq.next_element::<Json>()? {
            items.push(item);
        }
        Ok(Json::Array(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Json, A::Error> {
        let mut members = Vec::new();
        while let Some((name, value)) = map.next_entry::<String, Json>()? {
            members.push((name, value));
        }
        // Sorted by name, as the map of `serde_json::Value` iterates, so the values keep the order
        // they always had. A stable sort keeps members that repeat a name in document order.
        members.sort_by(|(a, _), (b, _)| a.cmp(b));
        Ok(Json::Object(members))
    }
}

fn walk_request(
    out: &mut ExtractedRequest,
    json: &Json,
    at: &mut String,
    key: Option<&str>,
    depth: usize,
) {
    match json {
        // A container below the depth limit is one value at this position: its JSON text
        // (docs/01 section 1.3). Scalars are values wherever they sit.
        Json::Object(_) | Json::Array(_) if depth > JSON_DEPTH_MAX => {
            push(out, at, key, json_text(json));
        }
        Json::Object(members) => {
            let base = at.len();
            for (name, inner) in members {
                at.push('.');
                at.push_str(name);
                push_unusual_key(out, at, name);
                let named = member_key(key, name);
                walk_request(out, inner, at, Some(&named), depth + 1);
                at.truncate(base);
            }
        }
        Json::Array(items) => {
            // The suffix is the same for every element: appended once here, not
            // once per element, so a long position is not re-copied per item.
            let base = at.len();
            at.push_str("[]");
            for inner in items {
                walk_request(out, inner, at, key, depth + 1);
            }
            at.truncate(base);
        }
        Json::Text(text) => push(out, at, key, text.clone()),
        Json::Number(number) => push(out, at, key, number.to_string()),
        Json::Bool(value) => push(
            out,
            at,
            key,
            if *value { "true" } else { "false" }.to_owned(),
        ),
        Json::Null => {}
    }
}

/// The JSON text of a parsed subtree, with its members in the order the walk reads them.
fn json_text(json: &Json) -> String {
    match json {
        Json::Object(members) => {
            let inner: Vec<String> = members
                .iter()
                .map(|(name, value)| format!("{}:{}", json_string(name), json_text(value)))
                .collect();
            format!("{{{}}}", inner.join(","))
        }
        Json::Array(items) => {
            let inner: Vec<String> = items.iter().map(json_text).collect();
            format!("[{}]", inner.join(","))
        }
        Json::Text(text) => json_string(text),
        Json::Number(number) => number.to_string(),
        Json::Bool(value) => if *value { "true" } else { "false" }.to_owned(),
        Json::Null => "null".to_owned(),
    }
}

fn json_string(text: &str) -> String {
    serde_json::to_string(text).unwrap_or_default()
}

/// Extracts the values of a successful response. Unparsed types yield none.
#[must_use]
pub fn extract_response(content_type: Option<&str>, body: &[u8]) -> Vec<ResponseValue> {
    extract_response_facts(content_type, body).values
}

/// Extracts the values and, for JSON, the structure of a successful response.
/// Unparsed types and oversized bodies yield nothing.
#[must_use]
pub fn extract_response_facts(content_type: Option<&str>, body: &[u8]) -> ResponseFacts {
    let mut facts = ResponseFacts::default();
    if body.len() > RESPONSE_PARSE_MAX {
        return facts;
    }
    let kind = content_type.map(media_kind).unwrap_or_default();
    match kind.as_str() {
        kind if is_json_media(kind) => {
            if let Ok(json) = serde_json::from_slice::<Value>(body) {
                let mut shape = BTreeSet::new();
                walk_response(&mut facts, &mut shape, &json, "", "value", "", 0);
                facts.shape = Some(
                    shape
                        .into_iter()
                        .map(|(path, kind)| ShapeField {
                            path,
                            kind: kind.to_owned(),
                        })
                        .collect(),
                );
            }
        }
        "text/html" | "application/xhtml+xml" => {
            html_values(&mut facts.values, &String::from_utf8_lossy(body));
        }
        _ => {}
    }
    facts
}

fn field_name(name: &str) -> String {
    name.chars().take(FIELD_MAX).collect()
}

/// The position a value keeps: `$` for a bare scalar, empty when the path is
/// too long to keep.
fn position(at: &str) -> String {
    if at.is_empty() {
        "$".to_owned()
    } else if at.len() <= AT_MAX {
        at.to_owned()
    } else {
        String::new()
    }
}

fn add_at(out: &mut Vec<ResponseValue>, field: &str, at: &str, value: String) {
    if !value.is_empty()
        && value.chars().count() <= VALUE_MAX_CHARS
        && out.len() < RESPONSE_VALUES_MAX
    {
        out.push(ResponseValue {
            field: field_name(field),
            value,
            at: position(at),
        });
    }
}

/// Keeps a JSON string: as a value when it is at most [`VALUE_MAX_CHARS`] characters long, as a
/// credential candidate when it is longer but shaped like a credential, and not at all otherwise.
fn add_text(facts: &mut ResponseFacts, field: &str, at: &str, text: &str) {
    if text.chars().count() <= VALUE_MAX_CHARS {
        add_at(&mut facts.values, field, at, text.to_owned());
    } else if text.len() <= CREDENTIAL_MAX_BYTES
        && credential_shaped(text)
        && facts.credentials.len() < CREDENTIAL_CANDIDATES_MAX
    {
        facts.credentials.push(ResponseValue {
            field: field_name(field),
            value: text.to_owned(),
            at: position(at),
        });
    }
}

/// Whether a long string is shaped like a credential (docs/01 section 1.7): every byte is visible
/// ASCII, which leaves out prose, HTML fragments and anything with a blank or a non-ASCII
/// character, and it does not start with `http://`, `https://` or `data:` in any case.
fn credential_shaped(text: &str) -> bool {
    text.bytes().all(|byte| byte.is_ascii_graphic())
        && !["http://", "https://", "data:"].iter().any(|scheme| {
            text.get(..scheme.len())
                .is_some_and(|head| head.eq_ignore_ascii_case(scheme))
        })
}

/// HTML values: the position is the field name itself.
fn add(out: &mut Vec<ResponseValue>, field: &str, value: String) {
    add_at(out, field, field, value);
}

/// Records one structure entry, keeping the [`SHAPE_FIELDS_MAX`] smallest paths
/// seen so far, since that is what the structure reports. Positions too long to
/// keep are left out, as they are for values. A path that sorts after all the
/// kept ones is dropped, so a field late in a long list still shows when it
/// sorts early.
fn note_shape(shape: &mut BTreeSet<(String, &'static str)>, at: &str, kind: &'static str) {
    if at.len() > AT_MAX {
        return;
    }
    let entry = (position(at), kind);
    if shape.contains(&entry) {
        return;
    }
    if shape.len() < SHAPE_FIELDS_MAX {
        shape.insert(entry);
    } else if shape.last().is_some_and(|last| entry < *last) {
        shape.pop_last();
        shape.insert(entry);
    }
}

/// Generic wrapper keys that say nothing about the kind of object inside.
fn is_wrapper_key(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "data"
            | "value"
            | "items"
            | "results"
            | "result"
            | "response"
            | "rows"
            | "list"
            | "records"
    )
}

/// `BasketItem.id` for an identifier nested in a named object, so the model
/// and the specificity check can tell a basket id from a product id.
fn qualified(parent: &str, field: &str) -> String {
    if is_id_like(field) && !parent.is_empty() && !is_wrapper_key(parent) {
        format!("{parent}.{field}")
    } else {
        field.to_owned()
    }
}

/// Walks a JSON response. `at` is the JSON path so far: empty at the root,
/// `attachments[]` inside an array, `attachments[].doc_id` at a field.
fn walk_response(
    facts: &mut ResponseFacts,
    shape: &mut BTreeSet<(String, &'static str)>,
    json: &Value,
    parent: &str,
    field: &str,
    at: &str,
    depth: usize,
) {
    if depth > JSON_DEPTH_MAX {
        return;
    }
    match json {
        Value::Object(map) => {
            for (name, inner) in map {
                let child = if at.is_empty() {
                    name.clone()
                } else {
                    format!("{at}.{name}")
                };
                walk_response(facts, shape, inner, field, name, &child, depth + 1);
            }
        }
        Value::Array(items) => {
            let item = format!("{at}[]");
            for inner in items {
                walk_response(facts, shape, inner, parent, field, &item, depth + 1);
            }
        }
        Value::String(text) => {
            note_shape(shape, at, "string");
            add_text(facts, &qualified(parent, field), at, text);
        }
        Value::Number(number) => {
            note_shape(shape, at, "number");
            add_at(
                &mut facts.values,
                &qualified(parent, field),
                at,
                number.to_string(),
            );
        }
        Value::Bool(_) => note_shape(shape, at, "boolean"),
        Value::Null => note_shape(shape, at, "null"),
    }
}

fn html_values(out: &mut Vec<ResponseValue>, html: &str) {
    for (attribute, field) in [
        ("href", "link"),
        ("src", "link"),
        ("action", "link"),
        ("value", "value"),
    ] {
        let mut rest = html;
        let needle = format!("{attribute}=");
        while let Some(found) = rest.find(&needle) {
            let after = &rest[found + needle.len()..];
            let Some(quote) = after.chars().next().filter(|c| *c == '"' || *c == '\'') else {
                rest = after;
                continue;
            };
            let inner = &after[1..];
            let Some(end) = inner.find(quote) else { break };
            let attribute_value = &inner[..end];
            if field == "link" {
                link_values(out, attribute_value);
            } else {
                add(out, "value", attribute_value.to_owned());
            }
            rest = &inner[end..];
        }
    }
}

fn link_values(out: &mut Vec<ResponseValue>, link: &str) {
    let without_origin = link.find("://").map_or(link, |at| {
        link[at + 3..]
            .find('/')
            .map_or("", |slash| &link[at + 3 + slash..])
    });
    let (path, query) = without_origin
        .split_once('?')
        .unwrap_or((without_origin, ""));
    for segment in path.split('/').filter(|part| !part.is_empty()) {
        add(out, "link", percent_decode(segment, false));
    }
    for pair in query.split('&').filter(|pair| !pair.is_empty()) {
        let (_, value) = pair.split_once('=').unwrap_or((pair, ""));
        add(out, "link", percent_decode(value, true));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn values(extracted: &ExtractedRequest) -> Vec<(&str, &str, bool)> {
        extracted
            .values
            .iter()
            .map(|value| (value.at.as_str(), value.value.as_str(), value.inert))
            .collect()
    }

    fn header_list(list: &[(&str, &str)]) -> Vec<(String, String)> {
        list.iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect()
    }

    fn header_values(extracted: &[RequestValue]) -> Vec<(&str, &str)> {
        extracted
            .iter()
            .map(|value| (value.at.as_str(), value.value.as_str()))
            .collect()
    }

    #[test]
    fn headers_with_a_special_character_become_values_at_their_names() {
        let headers = header_list(&[
            ("User-Agent", "Mozilla/5.0 (X11; Linux x86_64)"),
            ("X-Probe", "p'q"),
            ("Referer", "https://app.test/page?note=%27"),
            ("cookie", "theme=\"dark\"; plain=ok; lang=en%3Cb"),
        ]);
        let found = extract_headers(&headers, &SessionCredential::Cookie("SID".into()), &[]);
        assert_eq!(
            header_values(&found),
            [
                ("header.x-probe", "p'q"),
                ("header.referer", "https://app.test/page?note=%27"),
                ("cookie.theme", "\"dark\""),
                ("cookie.lang", "en%3Cb"),
            ]
        );
    }

    #[test]
    fn the_credential_cookie_and_secret_headers_are_never_read_even_when_special() {
        let headers = header_list(&[
            (
                "Cookie",
                "SID=al'ice; remember_me=re'm; csrf_token=t'k; theme=\"x\"",
            ),
            ("Authorization", "Bearer a'b"),
            ("X-Api-Token", "tok'en"),
            ("Sec-Fetch-Site", "a'b"),
            ("If-Match", "\"e'1\""),
            ("Content-Type", "text/x'y"),
        ]);
        let secret_words = vec!["remember".to_owned()];
        let found = extract_headers(
            &headers,
            &SessionCredential::Cookie("SID".into()),
            &secret_words,
        );
        assert_eq!(header_values(&found), [("cookie.theme", "\"x\"")]);
        // The site's own credential header is skipped by name, whatever case it is written in.
        let headers = header_list(&[("X-Auth", "al'ice"), ("X-Probe", "p'q")]);
        let found = extract_headers(&headers, &SessionCredential::Header("x-auth".into()), &[]);
        assert_eq!(header_values(&found), [("header.x-probe", "p'q")]);
    }

    #[test]
    fn secret_query_pairs_of_a_url_header_are_redacted_and_the_others_kept() {
        let headers = header_list(&[
            (
                "Referer",
                "https://app.test/login?password=hunter2&note=%27",
            ),
            (
                "X-Origin",
                "https://a.test/p?x=1&API_KEY=k'1#access_token=t&q=%27",
            ),
            ("X-Plain", "https://a.test/p?note=%27&secret"),
        ]);
        let words = vec!["api_key".to_owned()];
        let found = extract_headers(&headers, &SessionCredential::Cookie("SID".into()), &words);
        assert_eq!(
            header_values(&found),
            [
                (
                    "header.referer",
                    "https://app.test/login?password=<redacted>&note=%27"
                ),
                (
                    "header.x-origin",
                    "https://a.test/p?x=1&API_KEY=<redacted>#access_token=<redacted>&q=%27"
                ),
                ("header.x-plain", "https://a.test/p?note=%27&secret"),
            ]
        );
        // A value that is special only through its secret pair is no value at all.
        let headers = header_list(&[("Referer", "https://app.test/l?password=h'unter2&a=b")]);
        let found = extract_headers(&headers, &SessionCredential::Cookie("SID".into()), &[]);
        assert!(found.is_empty());
    }

    #[test]
    fn a_cookie_is_the_credential_cookie_only_in_the_same_case() {
        let headers = header_list(&[("Cookie", "SID=al'ice; sid=<script>")]);
        let found = extract_headers(&headers, &SessionCredential::Cookie("SID".into()), &[]);
        assert_eq!(header_values(&found), [("cookie.sid", "<script>")]);
        // A header name is not case sensitive.
        let headers = header_list(&[("X-AUTH", "al'ice")]);
        let found = extract_headers(&headers, &SessionCredential::Header("x-auth".into()), &[]);
        assert!(found.is_empty());
    }

    #[test]
    fn path_segments_split_and_route_words_are_inert() {
        let request = extract_request("/api/patients/8", None, None, b"");
        assert_eq!(
            values(&request),
            [
                ("path[0]", "api", true),
                ("path[1]", "patients", true),
                ("path[2]", "8", false)
            ]
        );
    }

    #[test]
    fn camel_case_route_names_are_inert_but_ids_are_not() {
        let request = extract_request("/api/BasketItems/9", None, None, b"");
        assert_eq!(
            values(&request),
            vec![
                ("path[0]", "api", true),
                ("path[1]", "BasketItems", true),
                ("path[2]", "9", false)
            ]
        );
        let request = extract_request("/rest/user/'%20OR%201=1", None, None, b"");
        assert!(request.values.iter().any(|value| !value.inert));
        // The last segment may be an object name, and hyphenated ids are ids.
        let request = extract_request("/rest/admin/application-configuration", None, None, b"");
        assert!(request.values.iter().all(|value| value.inert));
        let request = extract_request("/api/users/Alice", None, None, b"");
        assert!(!request.values[2].inert);
        let request = extract_request("/api/patients/patient-S-shared", None, None, b"");
        assert!(!request.values[2].inert);
    }

    #[test]
    fn dates_are_inert_unless_they_travel_under_an_id_key() {
        let request = extract_request(
            "/api/Products/1",
            Some("d=Sun%20Nov%2001%202026&since=2026-11-01T10%3A20%3A30Z&owner_id=2026-11-01"),
            None,
            b"",
        );
        let got = values(&request);
        assert!(got.contains(&("query.d", "Sun Nov 01 2026", true)));
        assert!(got.contains(&("query.since", "2026-11-01T10:20:30Z", true)));
        assert!(got.contains(&("query.owner_id", "2026-11-01", false)));
        let request = extract_request("/x", Some("d=Sun%20Nov%2001%202026%27%20OR%201"), None, b"");
        assert!(!request.values[1].inert);
    }

    #[test]
    fn query_values_are_decoded_and_paging_is_inert() {
        let request = extract_request("/x", Some("page=2&doctor=B&sort=asc&q=a%27+b"), None, b"");
        let got = values(&request);
        assert!(got.contains(&("query.page", "2", true)));
        assert!(got.contains(&("query.doctor", "B", false)));
        assert!(got.contains(&("query.sort", "asc", true)));
        assert!(got.contains(&("query.q", "a' b", false)));
    }

    #[test]
    fn identity_keys_keep_lowercase_words_judgeable() {
        let request = extract_request("/", Some("username=bob&owner_id=bob"), None, b"");
        assert_eq!(request.values.len(), 2);
        assert!(request.values.iter().all(|value| !value.inert));
    }

    #[test]
    fn a_name_in_a_body_is_input_but_a_name_in_a_query_still_selects() {
        let body = br#"{"name":"Chen Yu","patient":{"name":"Wang Fang"},"items":[{"name":"Li"}],"username":"bob","patient_id":"P-7"}"#;
        let request = extract_request(
            "/api/patients",
            Some("name=Zhang"),
            Some("application/json"),
            body,
        );
        let kind_of = |at: &str| {
            let value = request.values.iter().find(|value| value.at == at).unwrap();
            value_kind(&value.at, value.key.as_deref(), &value.value)
        };
        assert_eq!(kind_of("body.name"), "input");
        assert_eq!(kind_of("body.patient.name"), "input");
        assert_eq!(kind_of("body.items[].name"), "input");
        assert_eq!(kind_of("body.username"), "reference");
        assert_eq!(kind_of("body.patient_id"), "reference");
        assert_eq!(kind_of("query.name"), "reference");
        // A top-level array of records is body content too.
        let list = extract_request(
            "/api/patients",
            None,
            Some("application/json"),
            br#"[{"name":"Li"}]"#,
        );
        let name = list
            .values
            .iter()
            .find(|value| value.at == "body[].name")
            .unwrap();
        assert_eq!(
            value_kind(&name.at, name.key.as_deref(), &name.value),
            "input"
        );
    }

    #[test]
    fn json_bodies_yield_scalars_with_paths() {
        let body = br#"{"patient":{"id":7,"tags":["a","b"],"ok":true},"note":"x' OR 1=1"}"#;
        let request = extract_request("/", None, Some("application/json; charset=utf-8"), body);
        let got = values(&request);
        assert!(got.contains(&("body.patient.id", "7", false)));
        assert!(got.contains(&("body.patient.tags[]", "a", true)));
        assert!(got.contains(&("body.note", "x' OR 1=1", false)));
        assert!(!request.truncated);
    }

    #[test]
    fn every_value_of_a_repeated_json_key_is_a_request_value() {
        let body = br#"{"patient":"PT-1","patient":"PT-2","nested":{"id":3,"id":4}}"#;
        let request = extract_request("/", None, Some("application/json"), body);
        // Members come out sorted by name, as before; the repeats keep their document order.
        assert_eq!(
            values(&request),
            [
                ("body.nested.id", "3", false),
                ("body.nested.id", "4", false),
                ("body.patient", "PT-1", false),
                ("body.patient", "PT-2", false),
            ]
        );
        assert!(!request.truncated);
    }

    #[test]
    fn a_repeated_key_keeps_an_object_and_a_scalar_both() {
        let body = br#"{"doc":{"id":"A"},"doc":"B"}"#;
        let request = extract_request("/", None, Some("application/json"), body);
        let got = values(&request);
        assert_eq!(got.len(), 2);
        assert!(got.contains(&("body.doc.id", "A", false)));
        assert!(got.contains(&("body.doc", "B", false)));
    }

    #[test]
    fn a_bare_id_nested_in_a_named_object_travels_under_the_object_name() {
        let body = br#"{"doc":{"id":5,"no":"A1"},"data":{"id":6},"ids":[7],"id":8,"patient":{"ok":"active"}}"#;
        let request = extract_request("/api/records", None, Some("application/json"), body);
        let keys: Vec<(&str, Option<&str>)> = request
            .values
            .iter()
            .map(|value| (value.at.as_str(), value.key.as_deref()))
            .collect();
        assert!(keys.contains(&("body.doc.id", Some("doc.id"))));
        assert!(keys.contains(&("body.doc.no", Some("doc.no"))));
        // A wrapper object says nothing about its id, and `ids` is no identifier name.
        assert!(keys.contains(&("body.data.id", Some("id"))));
        assert!(keys.contains(&("body.ids[]", Some("ids"))));
        assert!(keys.contains(&("body.id", Some("id"))));
        // Only the key changes: a name that is no identifier is judged as before.
        let ok = request
            .values
            .iter()
            .find(|value| value.at == "body.patient.ok")
            .unwrap();
        assert_eq!(ok.key.as_deref(), Some("ok"));
        assert!(ok.inert);
    }

    #[test]
    fn unstructured_bodies_are_one_text_and_flagged() {
        let request = extract_request("/", None, Some("application/octet-stream"), b"abc");
        assert!(request.truncated);
        assert_eq!(request.values.last().unwrap().at, "body");
        // Whatever its size, the body is one value, not cut at 2048 bytes.
        let big = format!("{}END-MARK", "a".repeat(5_000));
        let request = extract_request("/", None, Some("application/octet-stream"), big.as_bytes());
        assert_eq!(request.values.len(), 1);
        assert_eq!(request.values[0].value, big);
        assert!(request.values[0].key.is_none());
        assert!(extract_request("/", None, Some("application/json"), b"{broken").truncated);
    }

    #[test]
    fn a_text_xml_body_is_one_value_holding_all_of_it() {
        let xml = format!("<x>{}END-MARK</x>", "a".repeat(5_000));
        let request = extract_request("/", None, Some("text/xml"), xml.as_bytes());
        assert!(request.truncated);
        assert_eq!(located(&request), [("body", xml.as_str())]);
        assert!(request.values[0].value.contains("END-MARK"));
    }

    #[test]
    fn a_json_body_that_does_not_parse_is_one_text() {
        let request = extract_request("/", None, Some("application/json"), b"{\"a\": ");
        assert!(request.truncated);
        assert_eq!(located(&request), [("body", "{\"a\": ")]);
    }

    /// The `(at, value)` pairs of a request, in order.
    fn located(extracted: &ExtractedRequest) -> Vec<(&str, &str)> {
        extracted
            .values
            .iter()
            .map(|value| (value.at.as_str(), value.value.as_str()))
            .collect()
    }

    #[test]
    fn text_plain_holding_a_json_object_is_read_as_json() {
        let request = extract_request("/", None, Some("text/plain"), br#"{"patient_id":8}"#);
        assert!(!request.truncated);
        assert!(values(&request).contains(&("body.patient_id", "8", false)));
        let bare = extract_request("/", None, None, b"  [{\"patient_id\":8}]  ");
        assert!(!bare.truncated);
        assert!(values(&bare).contains(&("body[].patient_id", "8", false)));
        // Text that merely starts with a brace and does not parse is one text.
        let broken = extract_request("/", None, Some("text/plain"), b"{ patient_id=8");
        assert!(broken.truncated);
        assert_eq!(located(&broken), [("body", "{ patient_id=8")]);
    }

    #[test]
    fn multipart_text_fields_keep_their_names_and_a_file_gives_only_its_name() {
        let body = "--b\r\nContent-Disposition: form-data; name=\"patient_id\"\r\n\r\n8\r\n\
            --b\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\nhello\r\n\
            --b\r\nContent-Disposition: form-data; name=\"avatar\"; filename=\"me.png\"\r\n\
            Content-Type: image/png\r\n\r\nSECRET-MARK\r\n--b--\r\n";
        let request = extract_request(
            "/",
            None,
            Some("multipart/form-data; boundary=b"),
            body.as_bytes(),
        );
        assert_eq!(
            located(&request),
            [
                ("body.patient_id", "8"),
                ("body.note", "hello"),
                ("body.avatar#filename", "me.png"),
            ]
        );
        assert_eq!(request.values[0].key.as_deref(), Some("patient_id"));
        assert_eq!(request.values[1].key.as_deref(), Some("note"));
        assert!(
            request
                .values
                .iter()
                .all(|value| value.key.as_deref() != Some("avatar"))
        );
        assert!(
            request
                .values
                .iter()
                .all(|value| !value.value.contains("SECRET-MARK"))
        );
        // The content of a file is not judged, so the request is not whole.
        assert!(request.truncated);
    }

    #[test]
    fn a_multipart_prefix_drops_the_part_it_cuts_and_is_truncated() {
        // Part c is cut in the middle: the body is only the start of the message.
        let cut = "--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\none\r\n\
            --b\r\nContent-Disposition: form-data; name=\"b\"\r\n\r\ntwo\r\n\
            --b\r\nContent-Disposition: form-data; name=\"c\"\r\n\r\nthree-and-then-some-mor";
        let content_type = Some("multipart/form-data; boundary=b");
        let request = extract_request_prefix("/", None, content_type, cut.as_bytes(), true);
        assert_eq!(located(&request), [("body.a", "one"), ("body.b", "two")]);
        assert!(request.truncated);
        // The same bytes as a whole body keep the last part: nothing says it was cut.
        let whole = extract_request("/", None, content_type, cut.as_bytes());
        assert_eq!(located(&whole).len(), 3);
        // A prefix that ends right after a delimiter line has no part to cut.
        let closed = "--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\none\r\n--b--\r\n";
        let request = extract_request_prefix("/", None, content_type, closed.as_bytes(), true);
        assert_eq!(located(&request), [("body.a", "one")]);
        assert!(request.truncated);
        // Without a boundary the prefix is one text, truncated.
        let bare = extract_request_prefix("/", None, Some("multipart/form-data"), b"abc", true);
        assert_eq!(located(&bare), [("body", "abc")]);
        assert!(bare.truncated);
    }

    #[test]
    fn a_prefix_of_any_body_is_flagged_truncated_and_a_whole_body_is_not() {
        for (kind, body) in [
            ("application/x-www-form-urlencoded", "a=1&b=2"),
            ("application/json", r#"{"a":1}"#),
            ("text/plain", "plain"),
        ] {
            let whole = extract_request("/", None, Some(kind), body.as_bytes());
            let prefix = extract_request_prefix("/", None, Some(kind), body.as_bytes(), true);
            assert!(!whole.truncated || kind == "text/plain", "{kind}");
            assert!(prefix.truncated, "{kind}");
            assert_eq!(whole.values.len(), prefix.values.len(), "{kind}");
        }
    }

    #[test]
    fn the_readings_of_one_body_are_capped_at_four_times_its_size() {
        // One part under eight names, base64 as well: the text is read under each name and decoded
        // under each. The cap stops that at 4x the body (2 MiB at least).
        let content = "QUJD".repeat(128 * 1024); // 512 KiB of base64
        let names = (1..=8).fold(String::new(), |names, n| {
            names + &format!("; name=\"f{n}\"")
        });
        let body = format!(
            "--b\r\nContent-Disposition: form-data{names}\r\n\
             Content-Transfer-Encoding: base64\r\n\r\n{content}\r\n--b--\r\n"
        );
        let request = extract_request(
            "/",
            None,
            Some("multipart/form-data; boundary=b"),
            body.as_bytes(),
        );
        let total: usize = request.values.iter().map(|value| value.value.len()).sum();
        let cap = (body.len() * READINGS_PER_BODY_MAX).max(READINGS_MIN_BYTES);
        assert!(total <= cap, "{total} > {cap}");
        assert!(total > cap / 2, "the cap cut far too much: {total}");
        assert!(request.truncated);
        // The same shape in a small body is read in full: the cap does not cut it.
        let small = "--b\r\nContent-Disposition: form-data; name=\"a\"; name=\"b\"\r\n\
            Content-Transfer-Encoding: base64\r\n\r\nQUJD\r\n--b--\r\n";
        let request = extract_request(
            "/",
            None,
            Some("multipart/form-data; boundary=b"),
            small.as_bytes(),
        );
        assert!(!request.truncated);
        assert!(request.values.len() >= 4);
    }

    #[test]
    fn a_long_name_repeated_over_many_short_values_is_capped_by_the_body_budget() {
        // A field name this long, reused as the position of every element of a
        // long array, must not let the position strings alone outgrow the
        // budget that bounds the values themselves.
        let name = "k".repeat(20_000);
        let body = format!("{{\"{name}\":[{}]}}", vec!["1"; 20_000].join(","));
        let request = extract_request("/", None, Some("application/json"), body.as_bytes());
        assert!(request.truncated);
        let stored: usize = request
            .values
            .iter()
            .map(|value| {
                value.at.len() + value.key.as_deref().map_or(0, str::len) + value.value.len()
            })
            .sum();
        let cap = (body.len() * READINGS_PER_BODY_MAX).max(READINGS_MIN_BYTES);
        assert!(stored <= cap, "{stored} > {cap}");
    }

    #[test]
    fn names_and_file_names_under_a_long_position_stay_within_the_body_budget() {
        let long = "k".repeat(100_000);
        let members = vec!["\"(\":1"; 100].join(",");
        let files = (0..100).fold(String::new(), |files, i| format!("{files}; filename=f{i}"));
        let part = format!(
            "--b\r\nContent-Disposition: form-data; name={long}{files}\r\n\r\nx\r\n--b--\r\n"
        );
        for (content_type, body) in [
            ("application/json", format!("{{\"{long}\":{{{members}}}}}")),
            ("multipart/form-data; boundary=b", part),
        ] {
            let request = extract_request("/", None, Some(content_type), body.as_bytes());
            assert!(request.truncated, "{content_type}");
            let stored: usize = request
                .values
                .iter()
                .map(|value| value.at.len().saturating_sub(AT_MAX) + value.value.len())
                .sum();
            assert!(stored <= READINGS_MIN_BYTES, "{content_type}: {stored}");
        }
    }

    #[test]
    fn ordinary_field_names_nested_deep_in_a_large_body_are_read_in_full() {
        // A survey submission: ordinary, short field names repeated many times
        // by nesting rather than by one long name. Charging every position and
        // key in full, with no free allowance, would make a body shaped like
        // this hit the budget long before an unstructured one of the same size
        // would, even though none of its names are themselves unusual.
        let mut questions = String::new();
        let mut len = 0;
        let mut i = 0;
        while len < 1_000_000 {
            if i > 0 {
                questions.push(',');
            }
            let question = format!(
                r#"{{"id":{i},"answers":[{{"id":1,"v":0}},{{"id":2,"v":1}},{{"id":3,"v":0}}]}}"#
            );
            len += question.len() + 1;
            questions.push_str(&question);
            i += 1;
        }
        let body = format!(
            r#"{{"data":{{"attributes":{{"sections":[{{"questions":[{questions}]}}]}}}}}}"#
        );
        let request = extract_request("/", None, Some("application/json"), body.as_bytes());
        assert!(
            !request.truncated,
            "an ordinary nested body must not be cut"
        );
    }

    #[test]
    fn multipart_variants_read_without_panicking() {
        // A quoted boundary, with line feeds only.
        let lf = "--bnd\nContent-Disposition: form-data; name=\"a\"\n\nvalA\n--bnd--\n";
        let quoted = extract_request(
            "/",
            None,
            Some("multipart/form-data; Boundary=\"bnd\""),
            lf.as_bytes(),
        );
        assert_eq!(located(&quoted), [("body.a", "valA")]);
        assert!(!quoted.truncated);
        // An RFC 5987 file name.
        let star = "--b\r\nContent-Disposition: form-data; name=\"f\"; filename*=UTF-8''na%20me.txt\r\n\r\nX\r\n--b--";
        let star = extract_request(
            "/",
            None,
            Some("multipart/form-data; boundary=b"),
            star.as_bytes(),
        );
        assert_eq!(located(&star), [("body.f#filename", "na me.txt")]);
        // A part with no name is a text at `body`, with no key.
        let nameless = "--b\r\nContent-Type: text/plain\r\n\r\nfree text\r\n--b--";
        let nameless = extract_request(
            "/",
            None,
            Some("multipart/form-data; boundary=b"),
            nameless.as_bytes(),
        );
        assert_eq!(located(&nameless), [("body", "free text")]);
        assert!(nameless.values[0].key.is_none());
        // A part that says JSON is read as JSON under its field name.
        let json = "--b\r\nContent-Disposition: form-data; name=\"doc\"\r\nContent-Type: application/json\r\n\r\n{\"id\":5}\r\n--b--";
        let json = extract_request(
            "/",
            None,
            Some("multipart/form-data; boundary=b"),
            json.as_bytes(),
        );
        assert!(values(&json).contains(&("body.doc.id", "5", false)));
        // Without a boundary, or with no part in it, the body is one text.
        let no_boundary = extract_request("/", None, Some("multipart/form-data"), b"--b\r\n\r\nx");
        assert!(no_boundary.truncated);
        assert_eq!(located(&no_boundary), [("body", "--b\r\n\r\nx")]);
        let no_part = extract_request(
            "/",
            None,
            Some("multipart/form-data; boundary=b"),
            b"just text",
        );
        assert!(no_part.truncated);
        assert_eq!(located(&no_part), [("body", "just text")]);
        // A part whose headers never end is one text too, and the request is not whole.
        let unended = extract_request(
            "/",
            None,
            Some("multipart/form-data; boundary=b"),
            b"--b\r\nContent-Disposition: form-data; name=\"x\"\r\n--b--",
        );
        assert!(unended.truncated);
        assert_eq!(unended.values.len(), 1);
    }

    #[test]
    fn every_multipart_type_with_a_boundary_is_read_by_its_parts() {
        let body = "--b\r\nContent-Disposition: form-data; name=\"patient_id\"\r\n\r\n8\r\n\
            --b\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\nhello\r\n--b--\r\n";
        for kind in ["multipart/mixed", "multipart/related"] {
            let content_type = format!("{kind}; boundary=b");
            let request = extract_request("/", None, Some(content_type.as_str()), body.as_bytes());
            assert_eq!(
                located(&request),
                [("body.patient_id", "8"), ("body.note", "hello")],
                "{kind}"
            );
            assert_eq!(
                request.values[0].key.as_deref(),
                Some("patient_id"),
                "{kind}"
            );
            assert!(!request.truncated, "{kind}");
            // The boundary and the part headers are in no value.
            assert!(
                request.values.iter().all(|value| {
                    !value.value.contains("--b") && !value.value.contains("Content-Disposition")
                }),
                "{kind}"
            );
        }
    }

    #[test]
    fn a_body_with_no_type_that_is_a_form_is_read_as_its_fields() {
        let request = extract_request("/", None, None, b"patient_id=8&note=routine");
        assert!(!request.truncated);
        assert_eq!(
            located(&request),
            [("body.patient_id", "8"), ("body.note", "routine")]
        );
        assert!(request.values.iter().any(
            |value| value.at == "body.patient_id" && value.key.as_deref() == Some("patient_id")
        ));
    }

    #[test]
    fn a_body_with_no_type_that_is_not_a_form_stays_one_text() {
        // Each body is one text at `body`, flagged. The names that look like field names are read
        // too, before the text (docs/01 section 1.3).
        let cases: [(&str, &[(&str, &str)]); 6] = [
            ("a sentence with spaces", &[]),
            ("a=1&b", &[("body.a", "1")]),
            ("a=1\nb=2", &[("body.a", "1\nb=2")]),
            ("a=1&&b=2", &[("body.a", "1"), ("body.b", "2")]),
            ("a=1&", &[("body.a", "1")]),
            // A `;` may split fields at the origin, so the field before it is read, and the text.
            ("note=x;patient_id=8", &[("body.note", "x;patient_id=8")]),
        ];
        for (text, fields) in cases {
            let request = extract_request("/", None, None, text.as_bytes());
            assert!(request.truncated, "{text:?}");
            let mut expected = fields.to_vec();
            expected.push(("body", text));
            assert_eq!(located(&request), expected, "{text:?}");
        }
        // Other types are not read as forms, whatever their shape.
        let plain = extract_request("/", None, Some("text/plain"), b"patient_id=8&note=routine");
        assert!(plain.truncated);
        assert_eq!(located(&plain), [("body", "patient_id=8&note=routine")]);
    }

    #[test]
    fn an_empty_file_name_leaves_a_text_part_a_text() {
        // `filename=""`, or a `filename*` that decodes to nothing, is no file name: the content is judged.
        for disposition in [
            "form-data; name=\"patient_id\"; filename=\"\"",
            "form-data; name=\"patient_id\"; filename*=UTF-8''",
        ] {
            let text = format!("--b\r\nContent-Disposition: {disposition}\r\n\r\n8\r\n--b--\r\n");
            let request = extract_request(
                "/",
                None,
                Some("multipart/form-data; boundary=b"),
                text.as_bytes(),
            );
            assert_eq!(
                located(&request),
                [("body.patient_id", "8")],
                "{disposition}"
            );
            assert_eq!(request.values[0].key.as_deref(), Some("patient_id"));
            assert!(!request.truncated, "{disposition}");
        }
        // A file name makes a file part: only the name is a value.
        let file = "--b\r\nContent-Disposition: form-data; name=\"avatar\"; filename=\"a.png\"\r\n\r\nSECRET-MARK\r\n--b--\r\n";
        let request = extract_request(
            "/",
            None,
            Some("multipart/form-data; boundary=b"),
            file.as_bytes(),
        );
        assert_eq!(located(&request), [("body.avatar#filename", "a.png")]);
        assert!(request.truncated);
    }

    #[test]
    fn a_part_with_several_field_names_is_judged_under_each() {
        let one_header = "--b\r\nContent-Disposition: form-data; name=\"note\"; name=\"patient_id\"\r\n\r\n8\r\n--b--\r\n";
        let two_headers = "--b\r\nContent-Disposition: form-data; name=\"note\"\r\nContent-Disposition: form-data; name=\"patient_id\"\r\n\r\n8\r\n--b--\r\n";
        for body in [one_header, two_headers] {
            let request = extract_request(
                "/",
                None,
                Some("multipart/form-data; boundary=b"),
                body.as_bytes(),
            );
            assert_eq!(
                located(&request),
                [("body.note", "8"), ("body.patient_id", "8")]
            );
            assert_eq!(request.values[0].key.as_deref(), Some("note"));
            assert_eq!(request.values[1].key.as_deref(), Some("patient_id"));
            assert!(!request.truncated);
        }
    }

    #[test]
    fn a_base64_or_quoted_printable_part_is_judged_decoded_too() {
        let read = |encoding: &str, content: &str| {
            let body = format!(
                "--b\r\nContent-Disposition: form-data; name=\"note\"\r\n\
                 Content-Transfer-Encoding: {encoding}\r\n\r\n{content}\r\n--b--\r\n"
            );
            let request = extract_request(
                "/",
                None,
                Some("multipart/form-data; boundary=b"),
                body.as_bytes(),
            );
            assert!(!request.truncated);
            request
        };
        // Base64 for `' OR 1=1--`: the text as sent and the decoded text, both under `note`, whatever
        // the case of the encoding's name.
        for encoding in ["base64", "BASE64"] {
            let request = read(encoding, "JyBPUiAxPTEtLQ==");
            assert_eq!(
                located(&request),
                [
                    ("body.note", "JyBPUiAxPTEtLQ=="),
                    ("body.note", "' OR 1=1--")
                ],
                "{encoding}"
            );
            assert!(
                request
                    .values
                    .iter()
                    .all(|value| value.key.as_deref() == Some("note"))
            );
        }
        // Quoted-printable for `' OR 1=1--`.
        let request = read("quoted-printable", "=27 OR 1=3D1--");
        assert_eq!(
            located(&request),
            [("body.note", "=27 OR 1=3D1--"), ("body.note", "' OR 1=1--")]
        );
        // A literal `=` stands for itself, so the escape before it still decodes.
        let request = read("quoted-printable", "=27 OR 1=1--");
        assert_eq!(
            located(&request),
            [("body.note", "=27 OR 1=1--"), ("body.note", "' OR 1=1--")]
        );
        // A `'` is outside the base64 alphabet and is dropped, as an origin drops it, so the
        // decoded text is read as well as the text as sent.
        let request = read("base64", "JyBPUi'AxPTEtLQ==");
        assert_eq!(
            located(&request),
            [
                ("body.note", "JyBPUi'AxPTEtLQ=="),
                ("body.note", "' OR 1=1--")
            ]
        );
        // Nothing decodes from `'''`, so the text as sent is the only reading.
        let request = read("base64", "'''");
        assert_eq!(located(&request), [("body.note", "'''")]);
        // Blanks are dropped in base64, so a line break in the middle does not stop the decoding.
        let request = read("Base64", "JyBPUi\r\nAxPTEtLQ==");
        assert_eq!(
            located(&request),
            [
                ("body.note", "JyBPUi\r\nAxPTEtLQ=="),
                ("body.note", "' OR 1=1--")
            ]
        );
        // A `=` after one symbol is dropped and the decoding goes on, so the second `=` in the
        // middle does not end the data.
        let request = read("base64", "J=yBPUiAxPTEtLQ==");
        assert_eq!(
            located(&request),
            [
                ("body.note", "J=yBPUiAxPTEtLQ=="),
                ("body.note", "' OR 1=1--")
            ]
        );
        // Two `=` after a group of two symbols end the data: `OA==eA` is `8`.
        let request = read("base64", "OA==eA");
        assert_eq!(
            located(&request),
            [("body.note", "OA==eA"), ("body.note", "8")]
        );
        // Unpadded base64 decodes as well.
        let request = read("base64", "JyBPUiAxPTEtLQ");
        assert_eq!(
            located(&request),
            [("body.note", "JyBPUiAxPTEtLQ"), ("body.note", "' OR 1=1--")]
        );
    }

    #[test]
    fn a_quoted_printable_soft_break_may_have_blanks_before_it() {
        // Blanks at the end of a line are dropped before the break, so `=` followed by blanks and a line
        // break is a soft break too. Blanks with no break after them keep their `=` literal.
        assert_eq!(
            super::quoted_printable_decoded(b"abc=  \r\ndef=\t\nghi= 41"),
            b"abcdefghi= 41".to_vec()
        );
        assert_eq!(
            super::quoted_printable_decoded(b"a=\r\nb=41"),
            b"abA".to_vec()
        );
    }

    #[test]
    fn a_json_body_is_json_whatever_its_type() {
        let form = extract_request(
            "/",
            None,
            Some("application/x-www-form-urlencoded"),
            br#"{"patient_id":8}"#,
        );
        assert!(!form.truncated);
        assert!(values(&form).contains(&("body.patient_id", "8", false)));
        // An ordinary form is read as its fields, as before.
        let fields = extract_request(
            "/",
            None,
            Some("application/x-www-form-urlencoded"),
            b"a=1&b=2",
        );
        assert_eq!(located(&fields), [("body.a", "1"), ("body.b", "2")]);
        // A multipart body with no part, and holding JSON, is read as JSON.
        let multipart = extract_request(
            "/",
            None,
            Some("multipart/form-data; boundary=b"),
            br#"{"patient_id":8}"#,
        );
        assert!(!multipart.truncated);
        assert!(values(&multipart).contains(&("body.patient_id", "8", false)));
    }

    #[test]
    fn a_body_that_is_both_json_and_a_form_is_read_both_ways() {
        let body = br#"{"a=":"&patient_id=8&b="}"#;
        // Typed as a form: the fields, and the JSON values as well, none of it truncated.
        let form = extract_request("/", None, Some("application/x-www-form-urlencoded"), body);
        assert!(!form.truncated);
        assert!(located(&form).contains(&("body.patient_id", "8")));
        assert!(form.values.iter().any(
            |value| value.at == "body.patient_id" && value.key.as_deref() == Some("patient_id")
        ));
        assert!(located(&form).contains(&("body.a=", "&patient_id=8&b=")));
        // With no type: the same two readings, none of it truncated.
        let typeless = extract_request("/", None, None, body);
        assert!(!typeless.truncated);
        assert!(located(&typeless).contains(&("body.patient_id", "8")));
        assert!(typeless.values.iter().any(
            |value| value.at == "body.patient_id" && value.key.as_deref() == Some("patient_id")
        ));
        assert!(located(&typeless).contains(&("body.a=", "&patient_id=8&b=")));
        // Typed as text: JSON only, so no field of the form is read.
        let text = extract_request("/", None, Some("text/plain"), body);
        assert!(!text.truncated);
        assert!(located(&text).contains(&("body.a=", "&patient_id=8&b=")));
        assert!(
            !located(&text)
                .iter()
                .any(|(at, _)| *at == "body.patient_id")
        );
    }

    #[test]
    fn typeless_bodies_take_every_reading_that_makes_sense() {
        // A blank in a value takes the body out of the strict form, but the field names are read,
        // and the whole text is one value as well.
        let spaced = extract_request("/", None, None, b"note=a b&patient_id=8");
        assert!(spaced.truncated);
        assert!(located(&spaced).contains(&("body.patient_id", "8")));
        assert!(spaced.values.iter().any(
            |value| value.at == "body.patient_id" && value.key.as_deref() == Some("patient_id")
        ));
        assert!(located(&spaced).contains(&("body", "note=a b&patient_id=8")));
        // JSON with a blank: its values, and the field names of the same text; not truncated.
        let json = extract_request("/", None, None, br#"{"a": "&patient_id=8&b="}"#);
        assert!(!json.truncated);
        assert!(located(&json).contains(&("body.patient_id", "8")));
        assert!(located(&json).contains(&("body.a", "&patient_id=8&b=")));
        // A blank before the name: the key is the name without its blanks.
        let blank = extract_request("/", None, None, b"x& patient_id=8");
        assert!(blank.truncated);
        assert!(blank.values.iter().any(
            |value| value.at == "body.patient_id" && value.key.as_deref() == Some("patient_id")
        ));
        // Markup with an `=` in an attribute: the text only, with no keyed value.
        let markup = extract_request("/", None, None, br#"<user id="5">t</user>"#);
        assert!(markup.truncated);
        assert_eq!(located(&markup), [("body", r#"<user id="5">t</user>"#)]);
        // A JSON object with no type is read for its values, and for the names that look like field
        // names only, even when its text has the shape of a form: `{"token":"abc` is no name, so the
        // JSON value is the only reading (17:20 UTC revision).
        let token = extract_request("/", None, None, br#"{"token":"abc=="}"#);
        assert!(!token.truncated);
        assert_eq!(located(&token), [("body.token", "abc==")]);
        // Compact JSON with two members: no key is cut out of the text between them.
        let compact = extract_request("/", None, None, br#"{"user":"bob","sig":"abc=="}"#);
        assert!(!compact.truncated);
        assert!(located(&compact).contains(&("body.user", "bob")));
        assert!(located(&compact).contains(&("body.sig", "abc==")));
        assert_eq!(located(&compact).len(), 2);
    }

    #[test]
    fn a_form_name_with_blanks_at_its_ends_is_also_read_trimmed() {
        // An origin may take the blanks off the ends of a name, and then the field is the trimmed one.
        // It is read under its trimmed name as well, with or without a type. Its value is read as it
        // is, so the blank at the end of the value stays.
        for content_type in [None, Some("application/x-www-form-urlencoded")] {
            let request = extract_request("/", None, content_type, b" patient_id=8 ");
            assert!(!request.truncated);
            let found = located(&request);
            assert!(found.contains(&("body. patient_id", "8 ")));
            assert!(found.contains(&("body.patient_id", "8 ")));
            assert!(!found.contains(&("body.patient_id", "8")));
            assert!(request.values.iter().any(|value| {
                value.at == "body.patient_id" && value.key.as_deref() == Some("patient_id")
            }));
        }
    }

    #[test]
    fn a_form_value_with_a_line_break_at_its_end_is_read_once_as_it_is() {
        // A name without blanks at its ends is read once, and its value is read as it is, line break
        // and all (docs/01 section 1.3).
        for content_type in [None, Some("application/x-www-form-urlencoded")] {
            let request = extract_request("/", None, content_type, b"note=hello%0D%0A");
            assert!(!request.truncated);
            assert_eq!(located(&request), [("body.note", "hello\r\n")]);
        }
    }

    #[test]
    fn an_rfc_2231_parameter_is_restored_to_its_plain_name() {
        let part = |disposition: &str| {
            format!("--b\r\nContent-Disposition: {disposition}\r\n\r\n8\r\n--b--\r\n")
        };
        let multipart = Some("multipart/form-data; boundary=b");
        // `name*=charset'lang'percent-encoded`, and numbered pieces, are the plain name.
        for disposition in [
            "form-data; name*=UTF-8''patient_id",
            "form-data; name*0=\"patient\"; name*1=\"_id\"",
            "form-data; name*0*=UTF-8''patient; name*1=\"_id\"",
            "form-data; name*0*=UTF-8''patient; name*1*=%5Fid",
        ] {
            let request = extract_request("/", None, multipart, part(disposition).as_bytes());
            assert_eq!(
                located(&request),
                [("body.patient_id", "8")],
                "{disposition}"
            );
            assert_eq!(
                request.values[0].key.as_deref(),
                Some("patient_id"),
                "{disposition}"
            );
            assert!(!request.truncated, "{disposition}");
        }
        // A written name and an encoded one name the part under each.
        let both = extract_request(
            "/",
            None,
            multipart,
            part("form-data; name=\"note\"; name*=UTF-8''patient_id").as_bytes(),
        );
        assert_eq!(
            located(&both),
            [("body.note", "8"), ("body.patient_id", "8")]
        );
        // A boundary given in pieces splits the body.
        let pieces = extract_request(
            "/",
            None,
            Some("multipart/form-data; boundary*0=a; boundary*1=b"),
            b"--ab\r\nContent-Disposition: form-data; name=\"patient_id\"\r\n\r\n8\r\n--ab--\r\n",
        );
        assert_eq!(located(&pieces), [("body.patient_id", "8")]);
        assert!(!pieces.truncated);
        // The file name of an encoded `filename*` is the file name; an empty one is no file name.
        let file = extract_request(
            "/",
            None,
            multipart,
            b"--b\r\nContent-Disposition: form-data; name=\"avatar\"; filename*=UTF-8''a.png\r\n\r\nSECRET-MARK\r\n--b--\r\n",
        );
        assert_eq!(located(&file), [("body.avatar#filename", "a.png")]);
        // Numbered pieces that are missing, repeated or huge do not panic, and the written values
        // stay.
        let odd = extract_request(
            "/",
            None,
            multipart,
            part("form-data; name*1=\"_id\"; name*99999999999999999999=\"x\"; name*0=\"a\"; name*0=\"b\"")
                .as_bytes(),
        );
        // A repeated first piece is restored from its first value and from its last: `a_id` and
        // `b_id`.
        assert!(!odd.truncated);
        assert_eq!(
            located(&odd),
            [("body.a_id", "8"), ("body.b_id", "8")],
            "the missing and huge pieces are no part of the name"
        );
    }

    #[test]
    fn a_folded_part_header_is_joined_before_it_is_read() {
        let multipart = Some("multipart/form-data; boundary=b");
        // A header line that starts with a blank continues the line before it, with one space.
        let folded =
            "--b\r\nContent-Disposition: form-data;\r\n name=\"patient_id\"\r\n\r\n8\r\n--b--\r\n";
        let request = extract_request("/", None, multipart, folded.as_bytes());
        assert_eq!(located(&request), [("body.patient_id", "8")]);
        assert_eq!(request.values[0].key.as_deref(), Some("patient_id"));
        assert!(!request.truncated);
        // A folded file name makes a file part, whose content is not read.
        let file = "--b\r\nContent-Disposition: form-data; name=\"avatar\";\r\n\tfilename=\"a.png\"\r\n\r\nSECRET-MARK\r\n--b--\r\n";
        let request = extract_request("/", None, multipart, file.as_bytes());
        assert_eq!(located(&request), [("body.avatar#filename", "a.png")]);
        // A folded transfer encoding is read: base64 for `' OR 1=1--`.
        let encoded = "--b\r\nContent-Disposition: form-data; name=\"note\"\r\nContent-Transfer-Encoding:\r\n base64\r\n\r\nJyBPUiAxPTEtLQ==\r\n--b--\r\n";
        let request = extract_request("/", None, multipart, encoded.as_bytes());
        assert_eq!(
            located(&request),
            [
                ("body.note", "JyBPUiAxPTEtLQ=="),
                ("body.note", "' OR 1=1--")
            ]
        );
    }

    #[test]
    fn a_part_with_many_field_names_reads_the_first_and_last_names_of_each_header() {
        // Five names in one header: the first name and the last three are read. Django takes the last
        // name, so `patient_id`, the fifth, is read; `n1` is in the middle and is not.
        let one_header = "--b\r\nContent-Disposition: form-data; name=\"n0\"; name=\"n1\"; name=\"n2\"; name=\"n3\"; name=\"patient_id\"\r\n\r\n8\r\n--b--\r\n";
        let request = extract_request(
            "/",
            None,
            Some("multipart/form-data; boundary=b"),
            one_header.as_bytes(),
        );
        assert!(request.truncated);
        assert_eq!(
            located(&request),
            [
                ("body.n0", "8"),
                ("body.n2", "8"),
                ("body.n3", "8"),
                ("body.patient_id", "8")
            ]
        );
        assert_eq!(request.values[3].key.as_deref(), Some("patient_id"));
        // Two headers, seven names: the first name and the last three of the first header, and of the
        // last one. Of the last header's names, `q` is in the middle and is not read.
        let two_headers = "--b\r\nContent-Disposition: form-data; name=\"x\"; name=\"y\"\r\nContent-Disposition: form-data; name=\"p\"; name=\"q\"; name=\"r\"; name=\"s\"; name=\"patient_id\"\r\n\r\n8\r\n--b--\r\n";
        let request = extract_request(
            "/",
            None,
            Some("multipart/form-data; boundary=b"),
            two_headers.as_bytes(),
        );
        assert!(request.truncated);
        assert_eq!(
            located(&request),
            [
                ("body.x", "8"),
                ("body.y", "8"),
                ("body.p", "8"),
                ("body.r", "8"),
                ("body.s", "8"),
                ("body.patient_id", "8")
            ]
        );
        assert_eq!(request.values[5].key.as_deref(), Some("patient_id"));
    }

    #[test]
    fn a_json_document_nested_past_the_depth_limit_keeps_its_deepest_value() {
        let mut body = String::from("\"MARKER-DEEP\"");
        for _ in 0..20 {
            body = format!("{{\"n\":{body}}}");
        }
        let request = extract_request("/", None, Some("application/json"), body.as_bytes());
        assert!(!request.truncated);
        assert!(
            request
                .values
                .iter()
                .any(|value| value.value.contains("MARKER-DEEP"))
        );
    }

    #[test]
    fn a_name_longer_than_sixty_four_characters_is_a_value() {
        let name = "k".repeat(100);
        let body = format!(r#"{{"{name}":"x"}}"#);
        let request = extract_request("/", None, Some("application/json"), body.as_bytes());
        assert!(
            request
                .values
                .iter()
                .any(|value| value.at.ends_with("#name") && value.value == name)
        );
    }

    #[test]
    fn every_query_value_is_extracted_however_many() {
        let query = (0..5_000)
            .map(|i| format!("k{i}=v{i}"))
            .collect::<Vec<_>>()
            .join("&");
        let request = extract_request("/", Some(&query), None, b"");
        assert_eq!(request.values.len(), 5_000);
        assert!(!request.truncated);
    }

    #[test]
    fn form_bodies_parse_like_queries() {
        let request = extract_request(
            "/",
            None,
            Some("application/x-www-form-urlencoded"),
            b"a=1&b=%3Cx%3E",
        );
        assert!(values(&request).contains(&("body.b", "<x>", false)));
    }

    #[test]
    fn a_body_read_as_one_text_that_names_a_method_field_is_flagged() {
        // A body read as one text (no type and not the shape of a form: a `;` may split its fields at
        // the origin too), a part without a field name, and a type the reader does not read as data: the
        // origin may read a `_method` in those bytes, so they are flagged.
        let semicolon: &[u8] = b"note=x;_method=DELETE";
        assert!(extract_request("/api/users/5", None, None, semicolon).method_field_unread);
        // A letter of the name spelled as `%XX` is decoded by the origin, so the name is `_method`. The
        // decoding is made once: a doubly encoded underscore is not.
        let spelled: &[u8] = b"note=x;%5Fm%65thod=DELETE";
        assert!(extract_request("/api/users/5", None, None, spelled).method_field_unread);
        let doubled: &[u8] = b"note=x;%255Fmethod=DELETE";
        assert!(!extract_request("/api/users/5", None, None, doubled).method_field_unread);
        let encoded: &[u8] = b"%5Fmethod=DELETE";
        assert!(
            extract_request("/api/users/5", None, Some("text/plain"), encoded).method_field_unread
        );
        let plain_text: &[u8] = b"a=1&_method=DELETE";
        assert!(
            extract_request("/api/users/5", None, Some("text/plain"), plain_text)
                .method_field_unread
        );
        let mixed: &[u8] = b"--b\r\nContent-Type: text/plain\r\n\r\n_method=DELETE\r\n--b--\r\n";
        assert!(
            extract_request(
                "/api/users/5",
                None,
                Some("multipart/mixed; boundary=b"),
                mixed
            )
            .method_field_unread
        );
        let unnamed: &[u8] =
            b"--b\r\nContent-Disposition: form-data\r\n\r\n_method=DELETE\r\n--b--\r\n";
        assert!(
            extract_request(
                "/api/users/5",
                None,
                Some("multipart/form-data; boundary=b"),
                unnamed
            )
            .method_field_unread
        );
        // Without `_method` in its bytes, the same text is not flagged.
        let plain: &[u8] = b"a=1;b=2";
        assert!(!extract_request("/api/users/5", None, None, plain).method_field_unread);
    }

    #[test]
    fn a_method_field_read_as_a_named_field_is_not_flagged() {
        // A `_method` the reader reads as a named field is judged by the method it names, not by the table:
        // an untyped body with a raw space, an empty segment or a trailing `&` is read by its fields, and so
        // are an escaped name and an RFC 2231 name in a multipart part.
        for body in [
            &b"note=hello world&_method=DELETE"[..],
            &b"a=1&&_method=DELETE"[..],
            &b"_method=DELETE&"[..],
            &b"note=hello world&%5Fm%65thod=DELETE"[..],
        ] {
            let read = extract_request("/api/users/5", None, None, body);
            assert!(
                !read.method_field_unread,
                "{:?}",
                String::from_utf8_lossy(body)
            );
            assert!(
                read.values
                    .iter()
                    .any(|value| value.at == "body._method" && value.value == "DELETE")
            );
        }
        let star: &[u8] =
            b"--b\r\nContent-Disposition: form-data; name*=utf-8''_method\r\n\r\nDELETE\r\n--b--\r\n";
        let read = extract_request(
            "/api/users/5",
            None,
            Some("multipart/form-data; boundary=b"),
            star,
        );
        assert!(!read.method_field_unread);
        assert!(
            read.values
                .iter()
                .any(|value| value.at == "body._method" && value.value == "DELETE")
        );
    }

    #[test]
    fn a_json_looking_body_of_a_type_that_is_not_json_names_a_method_field() {
        // A body that parses as JSON is read as JSON whatever its type, and the origin may read the same
        // bytes as a form. A form-typed or untyped body that names `_method` there is read as its field, so
        // it is judged by the method it names. A text type keeps only the JSON reading, so it is flagged.
        let form = extract_request(
            "/api/users/5",
            None,
            Some("application/x-www-form-urlencoded"),
            br#"{"a":"&_method=DELETE&b="}"#,
        );
        assert!(!form.method_field_unread);
        assert!(
            form.values
                .iter()
                .any(|value| value.at == "body._method" && value.value == "DELETE")
        );
        // A form-typed body that parses as JSON, whose form reading does not name `_method` (the `;` keeps it
        // inside a value), still holds `_method` in its bytes: it is flagged, and nothing is read as a field.
        let form_semicolon = extract_request(
            "/api/users/5",
            None,
            Some("application/x-www-form-urlencoded"),
            br#"{"a":"x;_method=DELETE"}"#,
        );
        assert!(form_semicolon.method_field_unread);
        assert!(
            !form_semicolon
                .values
                .iter()
                .any(|value| value.at == "body._method")
        );
        let untyped = extract_request(
            "/api/users/5",
            None,
            None,
            br#"{"a=":"&_method=DELETE&b="}"#,
        );
        assert!(!untyped.method_field_unread);
        assert!(
            untyped
                .values
                .iter()
                .any(|value| value.at == "body._method" && value.value == "DELETE")
        );
        let spaced = extract_request(
            "/api/users/5",
            None,
            None,
            br#"{"a": "x y&_method=DELETE&b="}"#,
        );
        assert!(!spaced.method_field_unread);
        assert!(
            spaced
                .values
                .iter()
                .any(|value| value.at == "body._method" && value.value == "DELETE")
        );
        let text = extract_request(
            "/api/users/5",
            None,
            Some("text/plain"),
            br#"{"a":"&_method=DELETE&b="}"#,
        );
        assert!(text.method_field_unread);
        // Under a JSON type the origin reads the same JSON, so nothing is flagged.
        let json = extract_request(
            "/",
            None,
            Some("application/json"),
            br#"{"note":"about _method"}"#,
        );
        assert!(!json.method_field_unread);
        // A nested `_method` key is not read by `override_methods` (which only reads top-level
        // `body._method`), so under a non-JSON type it must still trigger `method_field_unread`.
        let nested_text = extract_request(
            "/api/users/5",
            None,
            Some("text/plain"),
            br#"{"nested":{"_method":"1"},"a":"&_method=DELETE&b="}"#,
        );
        assert!(nested_text.method_field_unread);
        let nested_form = extract_request(
            "/api/users/5",
            None,
            Some("application/x-www-form-urlencoded"),
            br#"{"nested":{"_method":"1"},"a":"x;_method=DELETE"}"#,
        );
        assert!(nested_form.method_field_unread);
        let nested_json = extract_request(
            "/",
            None,
            Some("application/json"),
            br#"{"nested":{"_method":"1"}}"#,
        );
        assert!(!nested_json.method_field_unread);
    }

    #[test]
    fn a_method_field_read_from_a_body_read_as_fields_is_not_flagged() {
        // A body with no type that is the shape of a form is read as its fields: its `_method` is a value,
        // and a field the reader read is judged by the method it names, not by the function table's.
        let form = extract_request("/api/users/5", None, None, b"_method=PUT&a=1");
        assert!(!form.method_field_unread);
        assert!(
            form.values
                .iter()
                .any(|value| value.at == "body._method" && value.value == "PUT")
        );
        // A named part of a multipart type other than form-data is read by its parts, so it is not flagged.
        let mixed: &[u8] =
            b"--b\r\nContent-Disposition: form-data; name=\"_method\"\r\n\r\nPUT\r\n--b--\r\n";
        let read = extract_request(
            "/api/users/5",
            None,
            Some("multipart/mixed; boundary=b"),
            mixed,
        );
        assert!(!read.method_field_unread);
        assert!(
            read.values
                .iter()
                .any(|value| value.at == "body._method" && value.value == "PUT")
        );
    }

    #[test]
    fn a_named_method_field_with_an_unnamed_part_is_not_flagged() {
        // A named `_method=PUT` part paired with an unrelated unnamed plain-text part must not
        // trigger the unread fallback just because the raw body contains `name="_method"`.
        let mixed: &[u8] =
            b"--b\r\nContent-Disposition: form-data; name=\"_method\"\r\n\r\nPUT\r\n--b\r\nContent-Type: text/plain\r\n\r\nplain note\r\n--b--\r\n";
        let read = extract_request(
            "/api/users/5",
            None,
            Some("multipart/form-data; boundary=b"),
            mixed,
        );
        assert!(!read.method_field_unread);
        assert!(
            read.values
                .iter()
                .any(|value| value.at == "body._method" && value.value == "PUT")
        );
        // A named `note` part mentioning `_method` with an unrelated unnamed part is not flagged either.
        let note_and_unnamed: &[u8] =
            b"--b\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\nabout _method\r\n--b\r\nContent-Type: text/plain\r\n\r\nplain note\r\n--b--\r\n";
        let read_note = extract_request(
            "/api/users/5",
            None,
            Some("multipart/form-data; boundary=b"),
            note_and_unnamed,
        );
        assert!(!read_note.method_field_unread);
        // A multipart body with only an unnamed part whose content names `_method` is still flagged.
        let unnamed_only: &[u8] =
            b"--b\r\nContent-Disposition: form-data\r\n\r\n_method=DELETE\r\n--b--\r\n";
        assert!(
            extract_request(
                "/api/users/5",
                None,
                Some("multipart/form-data; boundary=b"),
                unnamed_only,
            )
            .method_field_unread
        );
    }

    #[test]
    fn id_like_fields() {
        for field in [
            "id",
            "patient_id",
            "patientId",
            "uuid",
            "orderNo",
            "code",
            "link",
        ] {
            assert!(is_id_like(field), "{field}");
        }
        for field in ["age", "name", "status"] {
            assert!(!is_id_like(field), "{field}");
        }
    }

    #[test]
    fn json_media_is_application_json_or_a_json_suffix_type() {
        for kind in [
            "application/json",
            "application/vnd.api+json",
            "application/problem+json",
        ] {
            assert!(is_json_media(kind), "{kind}");
        }
        for kind in [
            "text/html",
            "application/x-ndjson",
            "application/jsonp",
            "text/json",
            "",
        ] {
            assert!(!is_json_media(kind), "{kind}");
        }
        assert_eq!(
            media_kind(" Application/Vnd.API+JSON ; charset=utf-8"),
            "application/vnd.api+json"
        );
    }

    #[test]
    fn a_json_suffix_request_body_is_read_like_application_json() {
        let body = br#"{"patient":{"id":7,"tags":["a","b"],"ok":true},"note":"x' OR 1=1"}"#;
        let suffix = extract_request(
            "/",
            None,
            Some("application/vnd.api+json; charset=utf-8"),
            body,
        );
        assert!(!suffix.truncated);
        assert!(values(&suffix).contains(&("body.patient.id", "7", false)));
        assert_eq!(
            suffix,
            extract_request("/", None, Some("application/json"), body)
        );
    }

    #[test]
    fn a_json_suffix_response_body_is_read_like_application_json() {
        let body = br#"{"items":[{"id":7,"name":"A","age":8},{"id":9}],"total":2,"ok":true}"#;
        let suffix = extract_response_facts(Some("application/vnd.api+json; charset=utf-8"), body);
        assert!(
            suffix
                .values
                .iter()
                .any(|value| value.field == "id" && value.value == "7")
        );
        assert!(suffix.shape.is_some());
        assert_eq!(
            suffix,
            extract_response_facts(Some("application/json"), body)
        );
    }

    #[test]
    fn json_responses_yield_scalars_under_their_field() {
        let body = br#"{"items":[{"id":7,"name":"A","age":8},{"id":9}],"total":2,"ok":true}"#;
        let got = extract_response(Some("application/json"), body);
        let pairs: Vec<_> = got
            .iter()
            .map(|v| (v.field.as_str(), v.value.as_str()))
            .collect();
        assert!(pairs.contains(&("id", "7")));
        assert!(pairs.contains(&("age", "8")));
        assert!(pairs.contains(&("id", "9")));
        assert!(pairs.contains(&("total", "2")));
    }

    #[test]
    fn html_responses_yield_link_segments_and_form_values() {
        let body = br#"<a href="/patients/P-0042?tab=notes">x</a><form action='/p/9'><input name=a value="v1"></form>"#;
        let got = extract_response(Some("text/html"), body);
        let values: Vec<_> = got.iter().map(|v| v.value.as_str()).collect();
        for expected in ["patients", "P-0042", "notes", "9", "v1"] {
            assert!(values.contains(&expected), "{expected}");
        }
    }

    #[test]
    fn oversized_or_binary_responses_yield_nothing() {
        assert!(extract_response(Some("image/png"), b"\x89PNG").is_empty());
        assert!(
            extract_response(
                Some("application/json"),
                &vec![b' '; RESPONSE_PARSE_MAX + 1]
            )
            .is_empty()
        );
    }

    #[test]
    fn percent_decoding_is_lossy_and_total() {
        assert_eq!(percent_decode("a%2Fb%zz%", false), "a/b%zz%");
        assert_eq!(percent_decode("a+b", true), "a b");
        assert_eq!(percent_decode("a+b", false), "a+b");
    }

    #[test]
    fn json_unicode_escapes_decode_and_malformed_ones_stay() {
        assert_eq!(
            json_unescape(r#"{"id":"P-0000099"}"#),
            r#"{"id":"P-0000099"}"#
        );
        assert_eq!(json_unescape(r"\uZZZZ \u00"), r"\uZZZZ \u00");
        assert_eq!(json_unescape("plain text"), "plain text");
    }

    #[test]
    fn operator_and_syntax_bearing_field_names_are_values() {
        let body = br#"{"username":{"$ne":null},"password":{"$ne":null},"ok_name":"fine1x"}"#;
        let out = extract_request("/", None, Some("application/json"), body);
        let names: Vec<&str> = out
            .values
            .iter()
            .filter(|v| v.at.ends_with("#name"))
            .map(|v| v.value.as_str())
            .collect();
        assert_eq!(names, vec!["$ne", "$ne"]);
        let form = extract_request(
            "/",
            None,
            Some("application/x-www-form-urlencoded"),
            b"user%5B%24ne%5D=&plain=1",
        );
        assert!(
            form.values
                .iter()
                .any(|v| v.at.ends_with("#name") && v.value == "user[$ne]")
        );
        assert!(!form.values.iter().any(|v| v.at.ends_with("plain#name")));
    }

    #[test]
    fn response_values_keep_their_positions() {
        let body = br#"{"items":[{"id":5,"name":"a"}],"total":2,"meta":{"doc_id":7}}"#;
        let at: Vec<String> = extract_response(Some("application/json"), body)
            .into_iter()
            .map(|value| value.at)
            .collect();
        assert_eq!(at, ["items[].id", "items[].name", "meta.doc_id", "total"]);
        let root: Vec<String> = extract_response(Some("application/json"), br#"[{"doc_id":2}]"#)
            .into_iter()
            .map(|value| value.at)
            .collect();
        assert_eq!(root, ["[].doc_id"]);
        let bare = extract_response(Some("application/json"), br#""abc""#);
        assert_eq!(bare[0].at, "$");
        let html = extract_response(Some("text/html"), br#"<input value="7">"#);
        assert_eq!(html[0].at, "value");
    }

    #[test]
    fn a_position_too_long_to_keep_is_left_empty() {
        let long = "k".repeat(AT_MAX + 1);
        let body = format!(r#"{{"{long}":"abc"}}"#);
        let values = extract_response(Some("application/json"), body.as_bytes());
        assert_eq!(values.len(), 1);
        assert!(values[0].at.is_empty());
        assert!(
            extract_response_facts(Some("application/json"), body.as_bytes())
                .shape
                .is_some_and(|shape| shape.is_empty())
        );
    }

    #[test]
    fn response_shape_lists_each_path_with_its_types_and_no_values() {
        let body = br#"[{"id":1,"ok":true,"note":null,"name":"x"},{"id":2,"ok":false,"note":"n","name":"y"}]"#;
        let facts = extract_response_facts(Some("application/json"), body);
        let shape: Vec<(&str, &str)> = facts
            .shape
            .iter()
            .flatten()
            .map(|field| (field.path.as_str(), field.kind.as_str()))
            .collect();
        assert_eq!(
            shape,
            [
                ("[].id", "number"),
                ("[].name", "string"),
                ("[].note", "null"),
                ("[].note", "string"),
                ("[].ok", "boolean"),
            ]
        );
        assert!(
            extract_response_facts(Some("text/html"), b"<a href='/x/1'>")
                .shape
                .is_none()
        );
    }

    #[test]
    fn a_body_that_does_not_parse_has_no_structure() {
        let facts = extract_response_facts(Some("application/json"), b"{bad");
        assert!(facts.values.is_empty());
        assert_eq!(facts.shape, None);
        // An empty document is a structure with no fields, not a failure.
        assert_eq!(
            extract_response_facts(Some("application/json"), b"[]").shape,
            Some(Vec::new())
        );
    }

    #[test]
    fn a_long_list_keeps_the_first_paths_whatever_comes_after_them() {
        let mut items: Vec<String> = (0..5_000)
            .map(|index| format!(r#"{{"z{index:04}":1}}"#))
            .collect();
        items.push(r#"{"a":1}"#.to_owned());
        let body = format!("[{}]", items.join(","));
        let shape = extract_response_facts(Some("application/json"), body.as_bytes())
            .shape
            .expect("a parsed document has a structure");
        assert_eq!(shape.len(), SHAPE_FIELDS_MAX);
        // `[].a` sorts before all 5,000 of the `[].z...` paths that came first.
        assert_eq!(shape[0].path, "[].a");
        assert_eq!(shape[0].kind, "number");
        assert!(shape.windows(2).all(|pair| pair[0].path <= pair[1].path));
    }

    /// A string of `chars` visible ASCII characters that starts with `tag`, so each tag gives a
    /// different string.
    fn credential(tag: &str, chars: usize) -> String {
        format!("{tag}{}", "Q".repeat(chars.saturating_sub(tag.len())))
    }

    /// A JSON login body whose token is `token` and whose basket id is 6.
    fn login_json(token: &str) -> String {
        format!(r#"{{"authentication":{{"token":"{token}","bid":6}}}}"#)
    }

    #[test]
    fn a_long_token_is_a_credential_candidate_and_not_a_value() {
        let token = credential("tok-", 700);
        let facts = extract_response_facts(Some("application/json"), login_json(&token).as_bytes());
        let values: Vec<&str> = facts
            .values
            .iter()
            .map(|value| value.value.as_str())
            .collect();
        assert_eq!(values, ["6"], "only the basket id is a value");
        assert_eq!(facts.credentials.len(), 1);
        let candidate = &facts.credentials[0];
        assert_eq!(candidate.value, token);
        // It sits where a short token would: the field and the position a value there gets.
        let short = extract_response(
            Some("application/json"),
            login_json("short-token-000000000000").as_bytes(),
        );
        let same_place = short
            .iter()
            .find(|value| value.value == "short-token-000000000000")
            .expect("a short token is a value");
        assert_eq!(candidate.field, same_place.field);
        assert_eq!(candidate.at, same_place.at);
        // The structure is what it was: the token is still a string at its path.
        assert!(facts.shape.is_some_and(|shape| {
            shape
                .iter()
                .any(|field| field.path == "authentication.token" && field.kind == "string")
        }));
    }

    #[test]
    fn the_value_limit_decides_between_a_value_and_a_candidate() {
        let at_limit = credential("a", VALUE_MAX_CHARS);
        let past_limit = credential("b", VALUE_MAX_CHARS + 1);
        let body = serde_json::json!([at_limit, past_limit]).to_string();
        let facts = extract_response_facts(Some("application/json"), body.as_bytes());
        assert_eq!(facts.values.len(), 1);
        assert_eq!(facts.values[0].value, at_limit);
        assert_eq!(facts.credentials.len(), 1);
        assert_eq!(facts.credentials[0].value, past_limit);
    }

    #[test]
    fn a_long_text_or_a_url_is_no_candidate() {
        let spaced = "word ".repeat(40);
        let chinese = "中".repeat(200);
        let https = format!("https://example.test/{}", "x".repeat(200));
        let upper = format!("HTTP://example.test/{}", "x".repeat(200));
        let data = format!("data:text/plain;base64,{}", "A".repeat(200));
        let body = serde_json::json!([spaced, chinese, https, upper, data]).to_string();
        let facts = extract_response_facts(Some("application/json"), body.as_bytes());
        assert!(facts.credentials.is_empty());
        assert!(facts.values.is_empty());
    }

    #[test]
    fn a_scalar_past_the_credential_limit_is_dropped() {
        let largest = credential("c", CREDENTIAL_MAX_BYTES);
        let past = credential("d", CREDENTIAL_MAX_BYTES + 1);
        let body = serde_json::json!({ "largest": largest, "past": past }).to_string();
        let facts = extract_response_facts(Some("application/json"), body.as_bytes());
        assert_eq!(facts.credentials.len(), 1, "the largest one is kept");
        assert_eq!(facts.credentials[0].value, largest);
        assert!(facts.values.is_empty());
    }

    #[test]
    fn a_response_yields_at_most_sixteen_candidates() {
        let tokens: Vec<String> = (0..20)
            .map(|index| credential(&format!("t{index:02}-"), 200))
            .collect();
        let body = serde_json::to_string(&tokens).expect("the tokens serialise");
        let facts = extract_response_facts(Some("application/json"), body.as_bytes());
        assert_eq!(facts.credentials.len(), CREDENTIAL_CANDIDATES_MAX);
        assert!(
            facts
                .credentials
                .iter()
                .zip(&tokens)
                .all(|(kept, token)| kept.value == *token),
            "the first sixteen, in document order"
        );
    }

    #[test]
    fn html_yields_no_candidates() {
        let long = credential("h", 300);
        let html =
            format!(r#"<html><input value="{long}"><a href="/items?token={long}">x</a></html>"#);
        let facts = extract_response_facts(Some("text/html"), html.as_bytes());
        assert!(facts.credentials.is_empty());
        let values: Vec<&str> = facts
            .values
            .iter()
            .map(|value| value.value.as_str())
            .collect();
        assert_eq!(values, ["items"], "only the short path segment is a value");
    }

    #[test]
    fn json_booleans_and_privilege_keys_are_extracted_as_expected() {
        let body = br#"{"role":"admin","isAdmin":true,"deleted":null,"done":true}"#;
        let request = extract_request("/api/profile", None, Some("application/json"), body);
        let got = values(&request);
        assert!(got.contains(&("body.role", "admin", false)));
        assert!(got.contains(&("body.isAdmin", "true", false)));
        assert!(got.contains(&("body.done", "true", true)));
        assert!(
            !request
                .values
                .iter()
                .any(|value| value.at == "body.deleted")
        );
        let role = request
            .values
            .iter()
            .find(|value| value.at == "body.role")
            .unwrap();
        let is_admin = request
            .values
            .iter()
            .find(|value| value.at == "body.isAdmin")
            .unwrap();
        let done = request
            .values
            .iter()
            .find(|value| value.at == "body.done")
            .unwrap();
        assert_eq!(
            value_kind(&role.at, role.key.as_deref(), &role.value),
            "privilege"
        );
        assert_eq!(
            value_kind(&is_admin.at, is_admin.key.as_deref(), &is_admin.value),
            "privilege"
        );
        assert_eq!(
            value_kind(&done.at, done.key.as_deref(), &done.value),
            "input"
        );
        let false_request = extract_request(
            "/api/profile",
            None,
            Some("application/json"),
            br#"{"is_admin":false,"archived":false}"#,
        );
        let false_values = values(&false_request);
        assert!(false_values.contains(&("body.is_admin", "false", false)));
        assert!(false_values.contains(&("body.archived", "false", true)));
    }

    #[test]
    fn only_whole_privilege_words_mark_a_privilege_key() {
        for key in [
            "role",
            "roles",
            "admin",
            "userRole",
            "is_admin",
            "permission",
            "user_permissions",
            "scope",
            "administrator",
            "superuser",
            "staff",
            "privilege",
            "privileges",
            "scopes",
        ] {
            let body = format!(r#"{{"{key}":"admin"}}"#);
            let request = extract_request(
                "/api/profile",
                None,
                Some("application/json"),
                body.as_bytes(),
            );
            let expected_at = format!("body.{key}");
            let entry = request
                .values
                .iter()
                .find(|value| value.at == expected_at)
                .unwrap_or_else(|| panic!("missing value at {expected_at}"));
            assert!(!entry.inert, "{key} must not be inert");
            assert_eq!(
                value_kind(&entry.at, entry.key.as_deref(), &entry.value),
                "privilege",
                "{key}"
            );
        }
        for key in ["payroll", "controller", "stroller"] {
            let body = format!(r#"{{"{key}":"active"}}"#);
            let request = extract_request(
                "/api/profile",
                None,
                Some("application/json"),
                body.as_bytes(),
            );
            let expected_at = format!("body.{key}");
            let entry = request
                .values
                .iter()
                .find(|value| value.at == expected_at)
                .unwrap_or_else(|| panic!("missing value at {expected_at}"));
            assert!(entry.inert, "{key} must stay inert");
            assert_eq!(
                value_kind(&entry.at, entry.key.as_deref(), &entry.value),
                "input",
                "{key}"
            );
        }
    }

    #[test]
    fn the_session_of_a_java_server_is_no_part_of_an_address() {
        assert!(is_path_session("jsessionid=0A1B.node-1!7"));
        for other in ["jsessionid=", "jsessionid=a/b", "v=1", "jsessionid=a;v=1"] {
            assert!(!is_path_session(other), "{other}");
        }
        assert_eq!(
            without_path_sessions("<a href='/x.do;jsessionid=0A?id=1'>, <b c='/y;jsessionid=0B'>"),
            "<a href='/x.do?id=1'>, <b c='/y'>"
        );
    }
}
