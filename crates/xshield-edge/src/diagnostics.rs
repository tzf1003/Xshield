//! A rendered document opens a bounded correlation window. Visitor diagnostics
//! affect tracing only. Business observations are private input to the judge,
//! which must also match each source and object in the current login.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use bytes::Bytes;
use pingora::Result;
use pingora::http::{RequestHeader, ResponseHeader};
use pingora::prelude::Session;
use xshield_core::context::business::PageReport;
use xshield_core::context::route::Source;
use xshield_core::context::{DecisionRecord, SessionCredential, SiteSpec};
use xshield_judge::context::{SESSIONS_MAX, request_number};
use xshield_judge::values::{RESPONSE_PARSE_MAX, percent_decode};

use crate::sites::EdgeSite;
use crate::visitor::Origin;

const HEADER: &str = "x-xshield-action";
const PAGE_HEADER: &str = "x-xshield-page";
/// Carries the same report where a page or frame is loaded and no header can
/// be set: `<report>:<address it was written for>`.
const PAGE_COOKIE: &[u8] = b"_pgc";
const REPORT_BYTES: usize = 6144;
const REPORT_ITEMS: usize = 32;
pub const SCRIPT: &str = "/_xshield/visitor-v1.js";
// The visitor adapter wraps the page adapter so its original unsigned-header
// check still sees just the application's headers on a dual-mode document.
const SOURCE: &[u8] = concat!(
    include_str!("business-v1.js"),
    "\n",
    include_str!("visitor-v1.js")
)
.as_bytes();
const LIFETIME: Duration = Duration::from_mins(30);
const DOCUMENT_LIFETIME: Duration = Duration::from_hours(24);

pub fn enabled(site: &SiteSpec) -> bool {
    site.business_ai().is_some() || visitor_enabled(site)
}

fn visitor_enabled(site: &SiteSpec) -> bool {
    site.visitor_actions()
        .is_some_and(|actions| actions.diagnostics)
}

// Sites predating the reserved transport may already use this header. The
// config validator rejects such collisions when visitor actions are enabled.
fn legacy_header(site: &SiteSpec, header: &str) -> bool {
    site.business_ai().is_none()
        && (header != HEADER || site.visitor_actions().is_none())
        && (matches!(site.session(), SessionCredential::Header(name) if name.eq_ignore_ascii_case(header))
            || site.routes().iter().any(|route| {
                route
                    .name_from()
                    .iter()
                    .flatten()
                    .any(|s| matches!(s, Source::Header(name) if name.eq_ignore_ascii_case(header)))
            }))
}

pub async fn serve(session: &mut Session, id: &str) -> Result<()> {
    let mut response = ResponseHeader::build(200, None)?;
    response.insert_header("Content-Type", "text/javascript; charset=utf-8")?;
    response.insert_header("Content-Length", SOURCE.len().to_string())?;
    response.insert_header("Cache-Control", "private, no-store")?;
    response.insert_header("Cross-Origin-Resource-Policy", "same-origin")?;
    response.insert_header("X-Content-Type-Options", "nosniff")?;
    response.insert_header("X-Xshield-Request-Id", id)?;
    session
        .write_response_header(Box::new(response), false)
        .await?;
    session
        .write_response_body(Some(Bytes::from_static(SOURCE)), true)
        .await
}

#[derive(Debug, PartialEq)]
pub enum Report {
    Missing,
    Invalid,
    Event {
        page: String,
        rule: usize,
        sequence: u32,
        parent: Option<String>,
        ambiguous: bool,
    },
}

impl Report {
    pub fn take(request: &mut RequestHeader, site: Option<&SiteSpec>) -> Self {
        if !request.headers.contains_key(HEADER) || site.is_some_and(|s| legacy_header(s, HEADER)) {
            return Self::Missing;
        }
        let repeated = request.headers.get_all(HEADER).iter().nth(1).is_some();
        let Some(value) = request.remove_header(HEADER) else {
            return Self::Missing;
        };
        if repeated || value.as_bytes().len() > 256 {
            return Self::Invalid;
        }
        value
            .to_str()
            .ok()
            .and_then(Self::parse)
            .unwrap_or(Self::Invalid)
    }

    // v1;req_<32 lowercase hex>;1;<event>;<positive u32>
    fn parse(value: &str) -> Option<Self> {
        let mut parts = value.split(';');
        let version = parts.next()?;
        let page = parts.next()?;
        let hex = page.strip_prefix("req_")?;
        if hex.len() != 32
            || !hex
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            return None;
        }
        let slot = parts.next()?;
        let rule = slot.parse::<usize>().ok()?;
        if slot != rule.to_string() || !matches!((version, rule), ("v1", 1) | ("v2" | "v3", 1..=32))
        {
            return None;
        }
        let event = parts.next()?;
        let number = parts.next()?;
        let parent = if version == "v3" {
            let id = parts.next()?;
            if event != "follow"
                || !id.strip_prefix("req_").is_some_and(|suffix| {
                    suffix.len() == 32
                        && suffix
                            .bytes()
                            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
                })
            {
                return None;
            }
            Some(id.to_owned())
        } else {
            None
        };
        if (parent.is_none() && !matches!(event, "click" | "enter" | "submit" | "ambiguous"))
            || number.starts_with('0')
            || !number.bytes().all(|b| b.is_ascii_digit())
            || parts.next().is_some()
        {
            return None;
        }
        Some(Self::Event {
            parent,
            page: page.to_owned(),
            rule,
            sequence: number.parse().ok()?,
            ambiguous: event == "ambiguous",
        })
    }
}

fn canonical_id(id: &str) -> bool {
    request_number(id) != 0
        && id.strip_prefix("req_").is_some_and(|hex| {
            hex.bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        })
}

// Keep the standalone abbreviation private. In a sentence, distinguish
// the transfer verb from a field name without suppressing any other word.
fn sensitive_pass(text: &str, letters: &str) -> bool {
    if !letters.contains("pass") {
        return false;
    }
    let lower = text.to_ascii_lowercase();
    let parts: Vec<_> = lower.split(' ').collect();
    let verbs = parts
        .windows(5)
        .filter(|w| {
            w[0] == "pass"
                && matches!(w[1], "the" | "this" | "a" | "an")
                && !w[2].is_empty()
                && w[2].bytes().all(|b| b.is_ascii_alphabetic())
                && w[3] == "to"
        })
        .count();
    verbs != letters.matches("pass").count()
}

// Match the hook's restricted captions even when a client builds its own header.
fn page_phrase(text: &str, limit: usize, site_words: &[String]) -> bool {
    let letter = |c: char| c.is_ascii_alphabetic() || ('\u{3400}'..='\u{9fff}').contains(&c);
    if text.trim() != text
        || text.chars().count() > limit
        || !text.chars().any(letter)
        || !text
            .chars()
            .all(|c| letter(c) || " ,.-:;!?()，。、：；！？（）《》·".contains(c))
        || text
            .split(|c: char| !c.is_ascii_alphabetic())
            .any(|word| word.len() > 24)
    {
        return false;
    }
    let words = text
        .chars()
        .filter(|&c| letter(c))
        .collect::<String>()
        .to_ascii_lowercase();
    !xshield_judge::state::is_secret_name(text, site_words)
        && !xshield_judge::state::is_secret_name(&words, site_words)
        && !sensitive_pass(text, &words)
        && ![
            "cookie",
            "session",
            "auth",
            "csrf",
            "apikey",
            "email",
            "phone",
            "account",
            "userid",
            "tenantid",
            "ownerid",
            "answer",
            "private",
            "confidential",
            "密码",
            "口令",
            "密钥",
            "令牌",
            "凭证",
            "验证码",
            "手机号",
            "电话",
            "邮箱",
            "身份证",
            "银行卡",
            "账号",
            "账户",
        ]
        .iter()
        .any(|word| words.contains(word))
}

/// Removes the page script's cookie from the request, leaving the others as
/// they were sent.
fn take_page_cookie(request: &mut RequestHeader) -> Vec<String> {
    let ours = |pair: &[u8]| {
        let name = pair.split(|b| *b == b'=').next().unwrap_or_default();
        name.trim_ascii() == PAGE_COOKIE
    };
    let sent: Vec<_> = request.headers.get_all("cookie").iter().cloned().collect();
    let mut found = Vec::new();
    let mut kept = Vec::with_capacity(sent.len());
    let mut changed = false;
    for value in sent {
        let (mine, others): (Vec<_>, Vec<_>) = value
            .as_bytes()
            .split(|b| *b == b';')
            .partition(|p| ours(p));
        if mine.is_empty() {
            kept.push(value);
            continue;
        }
        changed = true;
        found.extend(mine.into_iter().filter_map(|pair| {
            let (_, report) = std::str::from_utf8(pair).ok()?.split_once('=')?;
            Some(report.trim().to_owned())
        }));
        let rest = others.join(&b';');
        if let Ok(rest) = http::HeaderValue::from_bytes(rest.trim_ascii_start())
            && !rest.is_empty()
        {
            kept.push(rest);
        }
    }
    if changed {
        request.remove_header("cookie");
        for value in kept {
            // Both parts were a header of this request a moment ago.
            let _ = request.append_header("Cookie", value);
        }
    }
    found
}

/// The report in a page cookie, when it was written for this very address.
fn written_for<'a>(cookie: &'a str, request: &RequestHeader) -> Option<&'a str> {
    let (report, to) = cookie.split_once(':')?;
    let here = request.uri.path_and_query()?.as_str();
    (percent_decode(to, false) == here).then_some(report)
}

fn parse_page(encoded: &str, site_words: &[String]) -> Option<PageReport> {
    if encoded.len() > REPORT_BYTES
        || !encoded
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"%-_.!~*'()".contains(&b))
    {
        return None;
    }
    let decoded = percent_decode(encoded, false);
    if !decoded.trim_start().starts_with('{') {
        return None;
    }
    let report: PageReport = serde_json::from_str(&decoded).ok()?;
    if report.v != 1
        || report.seq == 0
        || !canonical_id(&report.page)
        || report.items.len() > REPORT_ITEMS
    {
        return None;
    }
    let named = |action: &str| {
        matches!(
            action,
            "view" | "edit" | "delete" | "approve" | "export" | "create"
        )
    };
    if report.button.as_ref().is_some_and(|button| {
        !(named(&button.action) || button.action == "unknown")
            || button.greyed.len() > 6
            || !button.greyed.iter().all(|action| named(action))
            || !matches!(
                button.state.as_str(),
                "enabled" | "disabled" | "hidden" | "unknown"
            )
    }) {
        return None;
    }
    // One click made the request, on a record's control or on one that names none.
    let clicks = report.items.iter().filter(|item| item.clicked).count();
    if clicks + usize::from(report.button.is_some()) > 1 {
        return None;
    }
    let mut controls = BTreeSet::new();
    for item in &report.items {
        if !canonical_id(&item.source)
            || !(1..=64).contains(&item.object.len())
            || !item
                .object
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            || !matches!(
                item.state.as_str(),
                "enabled" | "disabled" | "hidden" | "unknown"
            )
            || !controls.insert((&item.object, &item.action))
        {
            return None;
        }
        match (item.action.as_str(), &item.selection) {
            ("view" | "edit" | "delete" | "approve" | "export" | "create", None) => {}
            ("unknown", None) if item.clicked => {}
            ("option", Some(choice))
                if item.source != report.page
                    && choice.op.strip_prefix("op_").is_some_and(|op| {
                        op.len() == 16
                            && op
                                .bytes()
                                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
                    })
                    && page_phrase(&choice.label, 32, site_words)
                    && page_phrase(&choice.panel, 48, site_words)
                    && page_phrase(&choice.hint, 96, site_words) => {}
            _ => return None,
        }
    }
    Some(report)
}

struct Page<T> {
    site: String,
    version: i64,
    authority: String,
    binding: T,
    created: Instant,
    highest: u32,
    seen: u64,
}

impl<T> Page<T> {
    fn check(&mut self, at: Instant, sequence: u32, lifetime: Duration) -> &'static str {
        if at < self.created || at.duration_since(self.created) >= lifetime {
            return "late";
        }
        if sequence <= self.highest {
            let bit = 1_u64.checked_shl(self.highest - sequence).unwrap_or(0);
            if self.seen & bit != 0 {
                return "duplicate";
            }
            self.seen |= bit;
            return if bit == 0 { "late" } else { "overtaken" };
        }
        self.seen = self.seen.checked_shl(sequence - self.highest).unwrap_or(0) | 1;
        self.highest = sequence;
        "matched"
    }
}

/// Request ids are time-ordered `UUIDv7`. Evict oldest pages under pressure.
/// Reports cannot create entries or extend their lifetime.
#[derive(Default)]
pub struct Reports {
    visitors: Mutex<BTreeMap<String, Page<String>>>,
    documents: Mutex<BTreeMap<String, Page<()>>>,
    /// Sites seen redirecting a reported request to another host.
    redirecting: Mutex<BTreeSet<String>>,
}

impl Reports {
    // A SPA shell may precede login. Keep the page transport independent from
    // both the visitor cookie and the judge's session-specific evidence.
    pub fn register_business(&self, record: &DecisionRecord, authority: &str, spec: &SiteSpec) {
        let Some(version) = record.site_version else {
            return;
        };
        if spec.business_ai().is_none()
            || record.site.as_deref() != Some(spec.name())
            || authority.is_empty()
            || !canonical_id(&record.request_id)
        {
            return;
        }
        let mut pages = self
            .documents
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if pages.len() >= SESSIONS_MAX {
            pages.pop_first();
        }
        pages.insert(
            record.request_id.clone(),
            Page {
                site: spec.policy_scope().to_owned(),
                version,
                authority: authority.to_owned(),
                binding: (),
                created: Instant::now(),
                highest: 0,
                seen: 0,
            },
        );
    }

    /// Stop adding reports to XHR on a site that sends them elsewhere.
    pub fn redirects_away(&self, site: &str) {
        let mut sites = self
            .redirecting
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if sites.insert(site.to_owned()) {
            eprintln!(
                "xshield-edge: site {site} redirected a reported request to another host; pages stop reporting on XHR unless their policy keeps connections on the site"
            );
        }
    }

    pub fn may_report_xhr(&self, site: &str) -> bool {
        !self
            .redirecting
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(site)
    }

    pub fn take_page(
        &self,
        request: &mut RequestHeader,
        site: Option<&EdgeSite>,
        tls: bool,
        request_id: &str,
        at: Instant,
    ) -> (Option<PageReport>, &'static str) {
        let business = site.is_some_and(|s| s.spec().business_ai().is_some());
        let cookie = if business {
            take_page_cookie(request)
        } else {
            Vec::new()
        };
        let header = request.headers.contains_key(PAGE_HEADER)
            && !site.is_some_and(|s| legacy_header(s.spec(), PAGE_HEADER));
        let (repeated, value) = if header {
            let repeated = request.headers.get_all(PAGE_HEADER).iter().nth(1).is_some();
            let value = request.remove_header(PAGE_HEADER);
            (
                repeated,
                value.and_then(|v| Some(v.to_str().ok()?.to_owned())),
            )
        } else {
            // Until it expires the cookie also travels with other requests.
            let mut here = cookie
                .iter()
                .filter_map(|value| written_for(value, request));
            let value = here.next().map(str::to_owned);
            if value.is_none() {
                return (None, "missing");
            }
            (here.next().is_some(), value)
        };
        let Some(site) = site.filter(|_| business) else {
            return (None, "missing");
        };
        let Some(mut report) = value
            .filter(|_| !repeated)
            .and_then(|v| parse_page(&v, site.spec().advanced().secret_fields()))
        else {
            return (None, "invalid");
        };
        let Some(authority) = Origin::page_request(request, tls, !header) else {
            return (None, "mismatch");
        };
        let mut pages = self
            .documents
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let Some(page) = pages.get_mut(&report.page) else {
            return (None, "mismatch");
        };
        if page.site != site.spec().policy_scope()
            || page.version != site.version()
            || page.authority != authority
            || !canonical_id(request_id)
        {
            return (None, "mismatch");
        }
        // A control of a response from before this page says nothing, and the
        // judge knows which responses showed this login what. A report that
        // names only older ones is not this page's.
        let opened = request_number(&report.page);
        let named = report.items.len();
        report.items.retain(|item| {
            let seen = request_number(&item.source) >= opened;
            if !seen {
                report.tamper = report.tamper.or(item.tamper);
            }
            seen
        });
        let foreign = named > 0 && report.items.is_empty() && report.button.is_none();
        let status = page.check(at, report.seq, DOCUMENT_LIFETIME);
        if !matches!(status, "matched" | "overtaken" | "late") {
            return (None, status);
        }
        if foreign {
            return (None, "mismatch");
        }
        if status == "late" {
            return (None, status);
        }
        (Some(report), "valid")
    }

    pub fn register(&self, record: &DecisionRecord, authority: &str) {
        let (Some(site), Some(version), Some(visitor)) =
            (&record.site, record.site_version, &record.trace.visitor)
        else {
            return;
        };
        let mut pages = self.visitors.lock().unwrap_or_else(PoisonError::into_inner);
        if pages.len() >= SESSIONS_MAX {
            pages.pop_first();
        }
        pages.insert(
            record.request_id.clone(),
            Page {
                site: site.clone(),
                version,
                authority: authority.to_owned(),
                binding: visitor.clone(),
                created: Instant::now(),
                highest: 0,
                seen: 0,
            },
        );
    }

    pub fn attach(
        &self,
        record: &mut DecisionRecord,
        authority: &str,
        report: &Report,
        at: Instant,
        spec: &SiteSpec,
    ) {
        if !visitor_enabled(spec) {
            return;
        }
        let Some(action) = record.trace.action.as_mut() else {
            return;
        };
        let result = match report {
            Report::Missing => "missing",
            Report::Invalid => "invalid",
            Report::Event {
                page,
                rule,
                sequence,
                ambiguous,
                parent,
            } => {
                let mut pages = self.visitors.lock().unwrap_or_else(PoisonError::into_inner);
                match pages.get_mut(page) {
                    Some(p)
                        if record.site.as_ref() == Some(&p.site)
                            && record.site_version == Some(p.version)
                            && p.authority == authority
                            && record.trace.visitor.as_ref() == Some(&p.binding)
                            && spec
                                .visitor_actions()
                                .and_then(|actions| actions.rules.get(rule.saturating_sub(1)))
                                .is_some_and(|target| match parent {
                                    None => target.key == action.key,
                                    Some(id) => {
                                        target
                                            .continuation
                                            .as_ref()
                                            .is_some_and(|next| next.key == action.key)
                                            && action.flow.as_ref().is_some_and(|flow| {
                                                flow.reason == "matched"
                                                    && flow.root.as_ref() == Some(id)
                                            })
                                    }
                                })
                            && action.page_source.as_ref() == Some(page) =>
                    {
                        match p.check(at, *sequence, LIFETIME) {
                            "matched" if *ambiguous => "ambiguous",
                            "overtaken" => "late",
                            status => status,
                        }
                    }
                    _ => "mismatch",
                }
            }
        };
        action.report = Some(result.to_owned());
    }
}

/// A script may report on XHR where the policy keeps connections on the site.
fn xhr_attribute(allowed: &Allowed) -> &'static str {
    if allowed.xhr {
        " data-xhr=\"self\""
    } else {
        ""
    }
}

/// Only a known, bounded representation can be held for the digest check.
/// Headers go out before the body, so both the rewritten and original fallback
/// representations use fresh framing and private caching.
pub struct Rewrite {
    sha256: String,
    targets: String,
    allowed: Allowed,
    /// The response header names the encoding, so the page's own tag is moot.
    declared: bool,
    business: bool,
    local_context: bool,
    /// The `data-xhr` attribute that asks the script to report on XHR.
    xhr: &'static str,
    /// The `data-sealed` attribute naming the header that marks the responses the gateway opens.
    sealed: String,
    /// This request's own Host, so an absolute `<base href>` naming it is
    /// still the site's own.
    host: String,
}

/// The Host a browser sent, or the request line's own authority when a proxy
/// stripped it.
fn request_host(request: &RequestHeader) -> String {
    request
        .headers
        .get("host")
        .and_then(|value| value.to_str().ok())
        .or_else(|| request.uri.authority().map(http::uri::Authority::as_str))
        .unwrap_or_default()
        .to_owned()
}

fn transformable(headers: &http::HeaderMap) -> bool {
    !headers.keys().any(|name| {
        name.as_str().contains("signature")
            || matches!(
                name.as_str(),
                "digest"
                    | "integrity-policy"
                    | "integrity-policy-report-only"
                    | "content-digest"
                    | "repr-digest"
                    | "content-md5"
                    | "content-range"
                    | "range"
                    | "if-range"
                    | "trailer"
            )
    })
}

fn no_transform(headers: &http::HeaderMap) -> bool {
    headers.get_all("cache-control").iter().any(|v| {
        !v.to_str()
            .is_ok_and(|s| !s.to_ascii_lowercase().contains("no-transform"))
    })
}

/// What the origin's policies leave to the page script.
#[derive(Default)]
struct Allowed {
    /// An XHR cannot leave the site, so it may carry a report.
    xhr: bool,
    /// The origin accepts scripts by this nonce, not by address.
    nonce: Option<String>,
}

fn compatible_policy(headers: &http::HeaderMap, business: bool) -> Option<Allowed> {
    let mut allowed = Allowed::default();
    let policies = headers.get_all("content-security-policy");
    if business {
        for header in policies {
            for policy in header.to_str().ok()?.split(',') {
                business_policy(policy, &mut allowed)?;
            }
        }
        return Some(allowed);
    }
    for header in policies {
        for directive in header.to_str().ok()?.split(';').map(str::trim) {
            match directive {
                "" | "script-src 'self'" => {}
                "connect-src 'self'" => allowed.xhr = true,
                _ => return None,
            }
        }
    }
    Some(allowed)
}

/// Every policy of a page applies, so each one must let the script load.
fn business_policy(policy: &str, allowed: &mut Allowed) -> Option<()> {
    let mut directives: Vec<(String, Vec<&str>)> = Vec::new();
    for directive in policy.split(';') {
        let mut words = directive.split_ascii_whitespace();
        let Some(name) = words.next().map(str::to_ascii_lowercase) else {
            continue;
        };
        if matches!(
            name.as_str(),
            "sandbox" | "trusted-types" | "require-trusted-types-for" | "require-sri-for"
        ) {
            return None;
        }
        // A browser reads the first of two directives of one name.
        if !directives.iter().any(|(known, _)| *known == name) {
            directives.push((name, words.collect()));
        }
    }
    let list = |names: &[&str]| {
        names.iter().find_map(|name| {
            let (_, words) = directives.iter().find(|(known, _)| known == name)?;
            Some(words.as_slice())
        })
    };
    if let Some(words) = list(&["connect-src", "default-src"]) {
        allowed.xhr |= words.len() == 1 && words[0].eq_ignore_ascii_case("'self'");
    }
    let Some(words) = list(&["script-src-elem", "script-src", "default-src"]) else {
        return Some(());
    };
    let has = |word: &str| words.iter().any(|known| known.eq_ignore_ascii_case(word));
    if has("'self'") && !has("'strict-dynamic'") {
        return Some(());
    }
    let nonce = words.iter().find_map(|word| {
        let value = word.strip_prefix("'nonce-")?.strip_suffix('\'')?;
        (!value.is_empty()
            && value.len() <= 256
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"+/-_=".contains(&b)))
        .then_some(value)
    })?;
    if allowed.nonce.as_deref().is_some_and(|known| known != nonce) {
        return None;
    }
    allowed.nonce = Some(nonce.to_owned());
    Some(())
}

fn rewrite_policy(
    request: &RequestHeader,
    headers: &http::HeaderMap,
    business: bool,
) -> Option<Allowed> {
    if !matches!(
        request.version,
        http::Version::HTTP_11 | http::Version::HTTP_2
    ) || !transformable(&request.headers)
        || !transformable(headers)
        || no_transform(&request.headers)
        // The site's operator turned page observation on. The origin's
        // directive addresses caches it does not run, such as a CDN.
        || !business && (no_transform(headers) || headers.contains_key("transfer-encoding"))
        || headers
            .get_all("transfer-encoding")
            .iter()
            .any(|v| !v.as_bytes().eq_ignore_ascii_case(b"chunked"))
        || [
            "content-encoding",
            "content-disposition",
            "content-security-policy-report-only",
            "x-content-security-policy",
            "x-webkit-csp",
        ]
        .iter()
        .any(|h| headers.contains_key(*h))
    {
        return None;
    }
    compatible_policy(headers, business)
}

/// A base address inside the site: a root-relative path, or an absolute
/// address whose host is this site's own, as `MyEclipse`'s JSP scaffold writes
/// it. The script's own address is absolute.
fn own_base(tag: &str, host: &str) -> bool {
    tag.strip_prefix("<base href=")
        .and_then(|rest| {
            let quote = rest.chars().next().filter(|c| matches!(c, '"' | '\''))?;
            let (href, end) = rest.get(1..)?.split_once(quote)?;
            if !matches!(end.split_once('>')?.0.trim(), "" | "/") {
                return Some(false);
            }
            let path = href
                .strip_prefix("http://")
                .or_else(|| href.strip_prefix("https://"))
                .and_then(|rest| {
                    let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
                    authority
                        .eq_ignore_ascii_case(host)
                        .then(|| format!("/{path}"))
                });
            let path = path.as_deref().unwrap_or(href);
            Some(
                path.starts_with('/')
                    && !path.starts_with("//")
                    && !path.contains(['\\', '&', '<', '\n', '\r', '\t']),
            )
        })
        .unwrap_or(false)
}

/// A page's declared media is pure-ASCII-superset text that can be scanned
/// and spliced into without decoding it: UTF-8, or the legacy Chinese
/// encodings GBK and GB2312. A GBK or GB2312 trail byte can fall in the
/// ASCII range, but never on the handful of bytes (`<`, `>`, a quote) the
/// scan and splice actually key on, so both stay byte-safe without decoding.
fn html_media(mime: &str) -> bool {
    let mut parts = mime.split(';');
    parts
        .next()
        .is_some_and(|kind| kind.trim().eq_ignore_ascii_case("text/html"))
        && parts.all(|param| {
            let (key, value) = param.split_once('=').unwrap_or((param, ""));
            !key.trim().eq_ignore_ascii_case("charset")
                || [
                    "utf-8",
                    "\"utf-8\"",
                    "gbk",
                    "\"gbk\"",
                    "gb2312",
                    "\"gb2312\"",
                ]
                .iter()
                .any(|v| value.trim().eq_ignore_ascii_case(v))
        })
}

/// The page as its markup reads, one character for each byte. Structural
/// scanning only has to find ASCII markup bytes. A byte outside the ASCII range
/// is page content in every encoding this handles (a UTF-8 continuation byte,
/// or a GBK/GB2312 lead or trail byte), never one of ours, so blanking it out
/// keeps every offset lined up with `bytes` without decoding a body that may
/// not even be valid UTF-8.
fn markup(bytes: &[u8]) -> String {
    let mut lower: String = bytes
        .iter()
        .map(|&b| {
            if b.is_ascii() {
                (b as char).to_ascii_lowercase()
            } else {
                '#'
            }
        })
        .collect();
    // A byte order mark is not page content: it reads as blank, so that the
    // document still starts after it.
    if bytes.starts_with(b"\xef\xbb\xbf") {
        lower.replace_range(..3, "   ");
    }
    lower
}

/// Skip past any run of comments and XML declarations/processing
/// instructions: old JSP scaffolding and IE's conditional comments leave
/// these before and around the real markup. A comment ends at the first
/// literal `-->`, so one that opens another `<!--` inside its own text (as a
/// `<!--[if !IE]><!-->` conditional comment does, for every browser that
/// is not IE) closes early and exposes what follows as real markup.
fn skip_noise(mut rest: &str) -> Option<&str> {
    loop {
        rest = if let Some(after) = rest.strip_prefix("<!--") {
            after.split_once("-->")?.1
        } else if let Some(after) = rest.strip_prefix("<?") {
            after.split_once("?>")?.1
        } else {
            return Some(rest);
        }
        .trim_start();
    }
}

/// A blocking script at a document boundary observes a SPA's initial requests.
/// Do not search through arbitrary HTML for a tag that may be quoted or inert.
fn document_start(lower: &str) -> Option<usize> {
    let mut rest = skip_noise(lower.trim_start_matches('\u{feff}').trim_start())?;
    if let Some(after) = rest.strip_prefix("<!doctype html") {
        rest = if let Some(tail) = after.strip_prefix('>') {
            tail
        } else if after.starts_with(char::is_whitespace) {
            // A PUBLIC/SYSTEM identifier follows (XHTML 1.0, HTML 4.01), with
            // no '<' of its own and balanced quotes, like an ordinary tag.
            let (attrs, after) = after.split_once('>')?;
            (!attrs.contains('<') && attrs.matches('"').count() % 2 == 0).then_some(after)?
        } else {
            return None;
        };
        rest = skip_noise(rest.trim_start())?;
    }
    for tag in ["<html", "<head", "<body"] {
        let Some(attrs) = rest.strip_prefix(tag) else {
            continue;
        };
        if !attrs.starts_with('>') && !attrs.starts_with(char::is_whitespace) {
            return None;
        }
        let (attrs, after) = attrs.split_once('>')?;
        if attrs.contains('<')
            || attrs.matches('"').count() % 2 != 0
            || attrs.matches('\'').count() % 2 != 0
        {
            return None;
        }
        if tag != "<html" {
            return Some(lower.len() - after.len());
        }
        rest = skip_noise(after.trim_start())?;
    }
    // HTML permits implicit head and body tags.
    [
        "<meta ", "<title>", "<script", "<main", "<div", "<table", "<form", "<section", "<app-",
        "<link", "<style", "<center", "<input",
    ]
    .iter()
    .any(|tag| rest.starts_with(tag))
    .then_some(lower.len() - rest.len())
}

/// A page load of a window or of a frame inside the site. A service worker
/// that fetches the page on the browser's behalf leaves the destination empty,
/// but only a real navigation carries this mode.
fn navigation(headers: &http::HeaderMap) -> bool {
    let text = |name| headers.get(name).map(http::HeaderValue::as_bytes);
    let mode = text("sec-fetch-mode");
    let inside = text("sec-fetch-site") == Some(b"same-origin");
    // A browser sends no fetch metadata to a site it reaches over plain HTTP.
    // There, a script library's own name for its requests tells them apart.
    let background =
        || text("x-requested-with").is_some_and(|by| by.eq_ignore_ascii_case(b"XMLHttpRequest"));
    mode.map_or_else(|| !background(), |mode| mode == b"navigate")
        && match text("sec-fetch-dest") {
            None | Some(b"document") => true,
            Some(b"empty") => mode.is_some() && inside,
            Some(b"iframe" | b"frame") => inside,
            Some(_) => false,
        }
}

impl Rewrite {
    pub fn business(
        site: &SiteSpec,
        request: &RequestHeader,
        response: &ResponseHeader,
    ) -> Option<Self> {
        site.business_ai()?;
        let headers = &response.headers;
        // A page of unknown length is held up to the same limit, and passed on
        // unchanged beyond it.
        let framed = match headers.get("content-length") {
            None => true,
            Some(length) => {
                let length = length.to_str().ok()?.trim();
                headers.get_all("content-length").iter().count() == 1
                    && !headers.contains_key("transfer-encoding")
                    && length.bytes().all(|b| b.is_ascii_digit())
                    && (1..=RESPONSE_PARSE_MAX).contains(&length.parse().ok()?)
            }
        };
        let media = headers.get("content-type")?.to_str().ok()?;
        if !matches!(request.method, http::Method::GET | http::Method::POST)
            || response.status != http::StatusCode::OK
            || !navigation(&request.headers)
            || request.headers.contains_key("transfer-encoding")
            || (request.method == http::Method::GET
                && request
                    .headers
                    .get("content-length")
                    .is_some_and(|value| value != "0"))
            || !framed
            || headers.get_all("content-type").iter().count() != 1
            || !html_media(media)
        {
            return None;
        }
        let allowed = rewrite_policy(request, headers, true)?;
        Some(Self {
            sha256: String::new(),
            targets: String::new(),
            xhr: xhr_attribute(&allowed),
            sealed: String::new(),
            allowed,
            declared: media.to_ascii_lowercase().contains("charset"),
            business: true,
            local_context: false,
            host: request_host(request),
        })
    }

    pub fn is_business(&self) -> bool {
        self.business
    }

    /// Report page state on XHR too, unless the site is known to redirect
    /// such requests elsewhere.
    #[must_use]
    pub fn with_reported_xhr(mut self, enabled: bool) -> Self {
        if enabled && self.business && self.xhr.is_empty() {
            self.xhr = " data-xhr=\"report\"";
        }
        self
    }

    /// Tell the business script which response header marks what the gateway opens. It does
    /// nothing with it yet; `header` holds only letters, digits and `-`.
    #[must_use]
    pub fn with_sealed(mut self, header: &str) -> Self {
        if self.business {
            self.sealed = format!(r#" data-sealed="{header}""#);
        }
        self
    }

    /// Opt eligible business documents into closed-choice observations.
    #[must_use]
    pub fn with_local_context(mut self, enabled: bool) -> Self {
        self.local_context = self.business && enabled;
        self
    }

    pub fn candidate(
        site: &SiteSpec,
        request: &RequestHeader,
        response: &ResponseHeader,
    ) -> Option<Self> {
        let rules = &site.visitor_actions()?.rules;
        let rule = rules
            .iter()
            .find(|item| item.from.entry == request.uri.path())?;
        if !visitor_enabled(site) || site.action_conflict(rule) {
            return None;
        }
        let allowed = rewrite_policy(request, &response.headers, false)?;
        let targets = rules
            .iter()
            .enumerate()
            .filter(|(_, item)| item.from.entry == rule.from.entry && !site.action_conflict(item))
            .map(|(index, item)| {
                let mut base = format!("{}:{}:{}", index + 1, item.target(), item.route);
                if let Some(next) = &item.continuation {
                    base.push(':');
                    base.push_str(next.target());
                }
                base
            })
            .collect::<Vec<_>>()
            .join(",");
        Some(Self {
            sha256: rule.from.html_sha256.clone(),
            targets,
            xhr: xhr_attribute(&allowed),
            sealed: String::new(),
            allowed,
            declared: false,
            business: Self::business(site, request, response).is_some(),
            local_context: false,
            host: request_host(request),
        })
    }

    pub fn prepare(response: &mut ResponseHeader, version: http::Version) -> Result<()> {
        for name in [
            "content-length",
            "etag",
            "last-modified",
            "accept-ranges",
            "age",
            "expires",
            "surrogate-control",
            "cdn-cache-control",
        ] {
            response.remove_header(name);
        }
        if version == http::Version::HTTP_11 {
            // An HTTP/1.0 origin may have supplied a length. Browsers ignore
            // chunk framing on a 1.0 status line and wait for the socket to close.
            response.set_version(http::Version::HTTP_11);
            response.insert_header("Transfer-Encoding", "chunked")?;
        }
        response.insert_header("Cache-Control", "private, no-store")
    }

    fn matches_manifest(&self, bytes: &[u8]) -> bool {
        use pingora::tls::hash::{MessageDigest, hash};
        if self.targets.is_empty() {
            return false;
        }
        let Ok(digest) = hash(MessageDigest::sha256(), bytes) else {
            return false;
        };
        let (pairs, rest) = self.sha256.as_bytes().as_chunks::<2>();
        rest.is_empty()
            && pairs.len() == digest.len()
            && digest.iter().zip(pairs).all(|(&b, &pair)| {
                let hex = b"0123456789abcdef";
                pair == [hex[usize::from(b >> 4)], hex[usize::from(b & 15)]]
            })
    }

    pub fn render(&self, bytes: &[u8], id: &str) -> Option<Bytes> {
        let visitor = self.matches_manifest(bytes);
        if !canonical_id(id) || (!visitor && !self.business) {
            return None;
        }
        let lower = markup(bytes);
        // The script goes before any policy the page itself declares, and a
        // policy applies to what follows it.
        if !self.business && lower.contains("content-security-policy")
            || lower.contains('\0')
            || lower.split("<meta").skip(1).any(|part| {
                let tag = part.split('>').next().unwrap_or_default();
                (self.business && tag.contains("http-equiv") && tag.contains('&'))
                    || !self.declared
                        && tag.contains("charset")
                        && ![
                            "charset=\"utf-8\"",
                            "charset='utf-8'",
                            "charset=utf-8",
                            "charset=\"gbk\"",
                            "charset='gbk'",
                            "charset=gbk",
                            "charset=\"gb2312\"",
                            "charset='gb2312'",
                            "charset=gb2312",
                        ]
                        .iter()
                        .any(|item| tag.contains(item))
            })
            || lower.contains(SCRIPT)
            || lower.match_indices("<base").any(|(index, _)| {
                let tag = &lower[index..];
                // `<basefont>` of old pages is another element.
                if tag.starts_with("<basefont") {
                    return false;
                }
                if self.business {
                    return !own_base(tag, &self.host);
                }
                ![
                    "<base href=\"/\">",
                    "<base href='/'>",
                    "<base href=\"/\" />",
                ]
                .iter()
                .any(|known| tag.starts_with(known))
            })
        {
            return None;
        }
        // Legacy diagnostics keep their terminal boundary. A SPA needs the
        // adapter before any bootstrap fetch, including parser-blocking JS.
        let end = lower.trim_end();
        let end = end.strip_suffix("</html>").unwrap_or(end).trim_end();
        let at = if self.business {
            document_start(&lower)?
        } else if let Some(body) = end.strip_suffix("</body>") {
            body.len()
        } else if end.ends_with("</script>") {
            end.len()
        } else {
            return None;
        };
        let mode = if self.local_context {
            r#" data-business="1" data-context="1""#
        } else if self.business {
            r#" data-business="1""#
        } else {
            " defer"
        };
        let targets = if visitor { self.targets.as_str() } else { "" };
        let nonce = self
            .allowed
            .nonce
            .as_ref()
            .map_or_else(String::new, |nonce| format!(r#" nonce="{nonce}""#));
        let tag = format!(
            r#"<script src="{SCRIPT}"{nonce} data-page="{id}" data-targets="{targets}"{}{mode}{}></script>"#,
            self.xhr, self.sealed
        );
        // Keep encoding declarations in the browser's initial 1024 bytes.
        // Bound each scan even for malformed documents with no closing '>'.
        if self.business {
            for (index, _) in lower.match_indices("<meta") {
                let part = lower.as_bytes().get(index..)?;
                let close = part.iter().take(4096).position(|&b| b == b'>')?;
                let meta = lower.get(index + 5..index + close)?;
                if meta.contains('<')
                    || !self.declared
                        && meta.contains("charset")
                        && index + close + 1 + tag.len() > 1024
                {
                    return None;
                }
            }
        }
        let (before, after) = bytes.split_at(at);
        Some(Bytes::from([before, tag.as_bytes(), after].concat()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn app() -> EdgeSite {
        let spec = json!({"name":"orders", "hosts":["app.test"], "origin":"http://localhost:8080",
            "session":{"cookie":"sid"}, "entries":["GET /","POST /login"], "business_ai":{}});
        EdgeSite::new(SiteSpec::from_json(&spec.to_string()).unwrap(), 1, 1).unwrap()
    }

    fn id(n: u32) -> String {
        format!("req_{n:032x}")
    }

    fn document(n: u32) -> DecisionRecord {
        serde_json::from_value(json!({
            "request_id":id(n), "site":"orders", "site_version":1, "at_millis":1,
            "method":"GET", "path":"/", "decision_path":"jev_allow", "outcome":"allowed"
        }))
        .unwrap()
    }

    fn encoded(report: &serde_json::Value) -> String {
        use std::fmt::Write;
        let mut encoded = String::new();
        for b in report.to_string().bytes() {
            if b.is_ascii_alphanumeric() || b == b'_' {
                encoded.push(char::from(b));
            } else {
                write!(encoded, "%{b:02X}").unwrap();
            }
        }
        encoded
    }

    fn page_request(report: &serde_json::Value) -> RequestHeader {
        let mut request = RequestHeader::build("PATCH", b"/orders?page=2", None).unwrap();
        request.append_header("Host", "app.test").unwrap();
        request.append_header("Origin", "https://app.test").unwrap();
        request
            .append_header("Referer", "https://app.test/home?page=1")
            .unwrap();
        request
            .append_header("Sec-Fetch-Site", "same-origin")
            .unwrap();
        request.append_header(PAGE_HEADER, encoded(report)).unwrap();
        request
    }

    #[test]
    fn a_navigation_brings_its_report_in_a_cookie_the_origin_never_sees() {
        let site = app();
        let tabs = Reports::default();
        tabs.register_business(&document(1), "https://app.test:443", site.spec());
        let to = "/visit/print.do?id=101&name=%E5%BC%A0";
        let report = |seq: u32| {
            encoded(&json!({"v":1,"page":id(1),"seq":seq,"items":[],
                "button":{"action":"export","state":"enabled"}}))
        };
        let cookie = |seq, to: &str| {
            let to = to
                .replace('%', "%25")
                .replace('?', "%3F")
                .replace('&', "%26");
            format!("_pgc={}:{}", report(seq), to.replace('=', "%3D"))
        };
        let take = |path: &str, mode: &str, dest: &str, cookies: &[String]| {
            let mut request = RequestHeader::build("GET", path.as_bytes(), None).unwrap();
            for (name, value) in [
                ("Host", "app.test"),
                ("Sec-Fetch-Site", "same-origin"),
                ("Sec-Fetch-Mode", mode),
                ("Sec-Fetch-Dest", dest),
            ] {
                request.insert_header(name, value).unwrap();
            }
            for value in cookies {
                request.append_header("Cookie", value).unwrap();
            }
            let (found, status) =
                tabs.take_page(&mut request, Some(&site), true, &id(9), Instant::now());
            assert_eq!(found.is_some(), status == "valid");
            let left: Vec<_> = request.headers.get_all("cookie").iter().collect();
            assert!(!left.iter().any(|v| v.to_str().unwrap().contains("_pgc")));
            (
                status,
                left.into_iter()
                    .map(|v| v.to_str().unwrap().to_owned())
                    .collect::<Vec<_>>(),
            )
        };
        let mixed = format!("sid=a; {}; theme=dark", cookie(1, to));
        assert_eq!(
            take(to, "navigate", "document", std::slice::from_ref(&mixed)),
            ("valid", vec!["sid=a; theme=dark".to_owned()])
        );
        // Counted once, and only where it was written for.
        assert_eq!(take(to, "navigate", "document", &[mixed]).0, "duplicate");
        let next = [cookie(2, to)];
        assert_eq!(
            take("/visit/print.do?id=102", "navigate", "document", &next),
            ("missing", vec![])
        );
        assert_eq!(take(to, "cors", "empty", &next).0, "mismatch");
        assert_eq!(take(to, "navigate", "iframe", &next).0, "valid");
        let twice = [cookie(3, to), cookie(4, to)];
        assert_eq!(take(to, "navigate", "document", &twice).0, "invalid");
        assert_eq!(
            take(to, "navigate", "document", &["_pgc=x".to_owned()]).0,
            "missing"
        );
    }

    #[test]
    fn shell_can_precede_login_and_each_tab_owns_its_response_ids() {
        let site = app();
        let tabs = Reports::default();
        for n in [1, 2] {
            tabs.register_business(&document(n), "https://app.test:443", site.spec());
        }
        let take = |site: &EdgeSite, n, value: &serde_json::Value| {
            let mut request = page_request(value);
            let result = tabs.take_page(&mut request, Some(site), true, &id(n), Instant::now());
            assert!(!request.headers.contains_key(PAGE_HEADER));
            result
        };
        let first = json!({"v":1,"page":id(1),"seq":1,"prefetch":true,"items":[]});
        assert!(take(&site, 3, &first).0.unwrap().prefetch);
        let mut edit = json!({"v":1,"page":id(2),"seq":3,"prefetch":false,"items":[
            {"source":id(3),"object":"1001","action":"edit","state":"enabled"}
        ]});
        // The judge, not this layer, decides whether a response actually
        // showed this login something; a source no older than the page
        // itself is forwarded for that check.
        assert_eq!(take(&site, 4, &edit).1, "valid");
        edit["page"] = json!(id(1));
        // A policy reload may reuse the same DB version, but changes scope.
        assert_eq!(take(&app(), 5, &edit), (None, "mismatch"));
        let (accepted, status) = take(&site, 6, &edit);
        assert_eq!(status, "valid");
        let report = accepted.unwrap();
        assert_eq!(report.items[0].source, id(3));
        assert_eq!(report.items[0].object, "1001");
        assert_eq!(take(&site, 7, &edit), (None, "duplicate"));
        edit["seq"] = json!(2);
        // Requests that a page sends at once may arrive in another order.
        assert_eq!(take(&site, 8, &edit).1, "valid");
        assert_eq!(take(&site, 8, &edit), (None, "duplicate"));
        // That request's response can still be named.
        edit["seq"] = json!(4);
        edit["items"] = json!([
            {"source":id(8),"object":"1002","action":"edit","state":"enabled"}
        ]);
        let (accepted, status) = take(&site, 9, &edit);
        assert_eq!(status, "valid");
        let objects: Vec<_> = accepted
            .unwrap()
            .items
            .into_iter()
            .map(|i| i.object)
            .collect();
        assert_eq!(objects, ["1002"]);
        edit["page"] = json!(id(2));
        edit["items"][0]["source"] = json!(id(2));
        assert_eq!(take(&site, 9, &edit).1, "valid");
        let mut expired = page_request(&first);
        assert_eq!(
            tabs.take_page(
                &mut expired,
                Some(&site),
                true,
                &id(10),
                Instant::now() + DOCUMENT_LIFETIME
            ),
            (None, "late")
        );
    }

    #[test]
    fn a_reference_older_than_the_page_is_dropped_but_a_stale_list_answer_still_counts() {
        let site = app();
        let tabs = Reports::default();
        tabs.register_business(&document(50), "https://app.test:443", site.spec());
        let take = |n, value: &serde_json::Value| {
            let mut request = page_request(value);
            tabs.take_page(&mut request, Some(&site), true, &id(n), Instant::now())
        };
        // A source from before the page itself loaded says nothing: this
        // page cannot have read it.
        let older = json!({"v":1,"page":id(50),"seq":1,"prefetch":false,"items":[
            {"source":id(10),"object":"1001","action":"edit","state":"enabled"}
        ]});
        assert_eq!(take(51, &older), (None, "mismatch"));
        // The page keeps reading the same long list hundreds of times; there
        // is no window of recent requests to fall out of any more.
        let mut seq = 2;
        for _ in 0..200 {
            let refresh = json!({"v":1,"page":id(50),"seq":seq,"prefetch":true,"items":[]});
            assert_eq!(take(seq + 1000, &refresh).1, "valid");
            seq += 1;
        }
        // The row named from the list's very first page is still counted.
        let names_first_page = json!({"v":1,"page":id(50),"seq":seq,"prefetch":false,"items":[
            {"source":id(51),"object":"1001","action":"edit","state":"enabled"}
        ]});
        let (accepted, status) = take(seq + 1000, &names_first_page);
        assert_eq!(status, "valid");
        assert_eq!(accepted.unwrap().items[0].source, id(51));
    }

    #[test]
    fn invalid_reports_do_not_consume_sequence_or_forward_metadata() {
        let site = app();
        let pages = Reports::default();
        pages.register_business(&document(1), "https://app.test:443", site.spec());
        let control =
            json!({"source":id(1), "object":"4711", "action":"approve", "state":"disabled"});
        let valid = json!({"page":id(1),"v":1,"seq":1,"items":[control]});
        let check = |mut request: RequestHeader, expected| {
            let (report, status) =
                pages.take_page(&mut request, Some(&site), true, &id(2), Instant::now());
            assert_eq!(status, expected);
            assert_eq!(report.is_some(), status == "valid");
            assert!(!request.headers.contains_key(PAGE_HEADER));
        };
        for (name, value) in [
            ("Host", "app.test:8443"),
            ("Origin", "http://app.test"),
            ("Sec-Fetch-Site", "same-site"),
            ("Referer", "https://app.test:8443/"),
            ("Sec-Fetch-Mode", "navigate"),
            ("Sec-Fetch-Dest", "document"),
        ] {
            let mut request = page_request(&valid);
            request.insert_header(name, value).unwrap();
            check(request, "mismatch");
        }
        let mut missing = page_request(&valid);
        missing.remove_header(PAGE_HEADER);
        check(missing, "missing");
        let mut duplicate = page_request(&valid);
        duplicate
            .append_header(PAGE_HEADER, encoded(&valid))
            .unwrap();
        check(duplicate, "invalid");
        for (pointer, value) in [
            ("/v", json!(2)),
            ("/seq", json!(0)),
            ("/page", json!("unassigned")),
            ("/items/0/action", json!("save")),
            ("/items/0/state", json!("other")),
            ("/items/0/object", json!("free form text")),
            ("/items/0/source", json!(id(0))),
            ("/items", json!([control, control])),
            ("/items/0/object", json!("a".repeat(REPORT_BYTES))),
        ] {
            let mut bad = valid.clone();
            *bad.pointer_mut(pointer).unwrap() = value;
            check(page_request(&bad), "invalid");
        }
        let mut extra = valid.clone();
        extra["items"][0]["text"] = json!("unnecessary");
        check(page_request(&extra), "invalid");
        for button in [
            json!({"action":"save","state":"enabled"}),
            json!({"action":"edit","state":"open"}),
            json!({"action":"edit","state":"enabled","label":"保存"}),
        ] {
            let mut bad = valid.clone();
            bad["button"] = button;
            check(page_request(&bad), "invalid");
        }
        // Only the clicked control may leave its action unnamed, and one
        // click makes a request.
        let mut clicked = valid.clone();
        clicked["items"][0]["action"] = json!("unknown");
        check(page_request(&clicked), "invalid");
        clicked["items"][0]["clicked"] = json!(true);
        assert!(parse_page(&encoded(&clicked), &[]).is_some());
        let mut with_button = clicked.clone();
        with_button["button"] = json!({"action":"unknown","state":"enabled"});
        check(page_request(&with_button), "invalid");
        let mut twice = clicked.clone();
        let mut second = twice["items"][0].clone();
        second["object"] = json!("8102");
        twice["items"].as_array_mut().unwrap().push(second);
        check(page_request(&twice), "invalid");
        check(page_request(&valid), "valid");
    }

    #[test]
    fn greyed_actions_are_named_and_bounded() {
        let report = |greyed: serde_json::Value| {
            let mut button = json!({"action":"edit","state":"enabled"});
            if !greyed.is_null() {
                button["greyed"] = greyed;
            }
            parse_page(
                &encoded(&json!({"page":id(1),"v":1,"seq":1,"items":[],"button":button})),
                &[],
            )
        };
        assert!(report(serde_json::Value::Null).is_some());
        let all = ["view", "edit", "delete", "approve", "export", "create"];
        assert!(report(json!(all)).is_some());
        for greyed in [json!(["save"]), json!(["unknown"]), json!(vec!["edit"; 7])] {
            assert!(report(greyed.clone()).is_none(), "{greyed}");
        }
    }

    #[test]
    fn closed_option_requires_a_source_and_bounded_static_captions() {
        let choice = json!({"op":"op_0123456789abcdef","label":"确认","panel":"订单变更",
            "hint":"把选中的新日期保存到《原订单》，编号保持不变"});
        let item = json!({"source":id(2),"object":"8101","action":"option","state":"enabled",
            "selection":choice});
        let report = json!({"page":id(1),"v":1,"seq":2,"prefetch":false,"items":[item]});
        let parsed = parse_page(&encoded(&report), &[]).unwrap();
        assert_eq!(serde_json::to_value(&parsed).unwrap(), report);
        let selected = parsed.items[0].selection.as_ref().unwrap();
        let debug = format!("{parsed:?} {:?} {selected:?}", parsed.items[0]);
        for field in [
            &selected.op,
            &selected.label,
            &selected.panel,
            &selected.hint,
        ] {
            assert!(!debug.contains(field));
        }
        assert!(parse_page(&encoded(&report), &["订单".into()]).is_none());
        for (field, value) in [
            ("/source", json!(id(1))),
            ("/action", json!("edit")),
            ("/selection", json!(null)),
            ("/selection/op", json!("op_0123456789abcdeF")),
            ("/selection/op", json!("op_0123456789abcde")),
            ("/selection/panel", json!("订单变更 8101")),
            ("/selection/label", json!("")),
            ("/selection/hint", json!("更改登录密码")),
            ("/selection/hint", json!("Access Token")),
            ("/selection/hint", json!("查看<订单>")),
            ("/selection/hint", json!("Change\norder")),
            ("/selection/hint", json!("改".repeat(97))),
        ] {
            let mut bad = report.clone();
            *bad["items"][0].pointer_mut(field).unwrap() = value;
            assert!(parse_page(&encoded(&bad), &[]).is_none(), "{field}");
        }
        let mut extra = report.clone();
        extra["items"][0]["selection"]["right"] = json!("yes");
        assert!(parse_page(&encoded(&extra), &[]).is_none());
        let mut regular = report;
        regular["items"][0]["action"] = json!("edit");
        regular["items"][0]
            .as_object_mut()
            .unwrap()
            .remove("selection");
        let parsed = parse_page(&encoded(&regular), &[]).unwrap();
        assert_eq!(serde_json::to_value(parsed).unwrap(), regular);
    }

    #[test]
    fn opt_in_injects_before_initial_script_and_keeps_http_framing() {
        let site = app();
        let request = RequestHeader::build("GET", b"/home?page=1", None).unwrap();
        let html = br#"<!doctype html><html lang="en"><head><meta charset="utf-8"><script src="/app.js"></script></head><body></body></html>"#;
        for version in [http::Version::HTTP_11, http::Version::HTTP_2] {
            let mut response = ResponseHeader::build(200, None).unwrap();
            response.insert_header("Content-Type", "text/html").unwrap();
            response
                .insert_header("Content-Length", html.len().to_string())
                .unwrap();
            response
                .insert_header(
                    "Content-Security-Policy",
                    "default-src 'self'; frame-ancestors 'none'",
                )
                .unwrap();
            response.insert_header("ETag", "old").unwrap();
            let rewrite = Rewrite::business(site.spec(), &request, &response).unwrap();
            assert!(rewrite.is_business());
            assert!(Rewrite::candidate(site.spec(), &request, &response).is_none());
            Rewrite::prepare(&mut response, version).unwrap();
            assert!(!response.headers.contains_key("etag"));
            assert!(!response.headers.contains_key("content-length"));
            assert_eq!(
                response.headers.contains_key("transfer-encoding"),
                version == http::Version::HTTP_11
            );
            assert_eq!(response.headers["cache-control"], "private, no-store");
            assert_eq!(
                response.headers["content-security-policy"],
                "default-src 'self'; frame-ancestors 'none'"
            );
            let output = rewrite.render(html, &id(1)).unwrap();
            let output = std::str::from_utf8(&output).unwrap();
            assert!(output.contains(r#"data-business="1""#));
            assert!(!output.contains("data-context"));
            assert!(output.contains(r#"data-xhr="self""#));
            assert!(output.find(SCRIPT).unwrap() < output.find("/app.js").unwrap());
            assert!(rewrite.render(output.as_bytes(), &id(2)).is_none());
            // A policy that leaves XHR unrestricted: reports go on it until the
            // site is seen redirecting such a request to another host.
            response.remove_header("Content-Security-Policy");
            for (reported, expected) in [(true, true), (false, false)] {
                let output = Rewrite::business(site.spec(), &request, &response)
                    .unwrap()
                    .with_reported_xhr(reported)
                    .render(html, &id(1))
                    .unwrap();
                let output = std::str::from_utf8(&output).unwrap();
                assert_eq!(
                    output.contains(r#"data-xhr="report""#),
                    expected,
                    "{output}"
                );
                assert!(!output.contains(r#"data-xhr="self""#));
            }
            let enabled = rewrite.with_local_context(true);
            let opted_in = enabled.render(html, &id(1)).unwrap();
            assert!(
                std::str::from_utf8(&opted_in)
                    .unwrap()
                    .contains(r#"data-business="1" data-context="1""#)
            );
            assert_eq!(
                enabled
                    .with_local_context(false)
                    .render(html, &id(1))
                    .unwrap(),
                output.as_bytes()
            );
        }
    }

    #[test]
    fn skip_unsafe_business_documents() {
        let site = app();
        let mut request = RequestHeader::build("GET", b"/", None).unwrap();
        request.append_header("Host", "app.test").unwrap();
        let mut response = ResponseHeader::build(200, None).unwrap();
        response.insert_header("Content-Type", "text/html").unwrap();
        for coding in [None, Some("chunked")] {
            let mut open = response.clone();
            open.insert_header("Cache-Control", "private, no-transform")
                .unwrap();
            if let Some(coding) = coding {
                open.insert_header("Transfer-Encoding", coding).unwrap();
            }
            assert!(Rewrite::business(site.spec(), &request, &open).is_some());
            open.insert_header("Transfer-Encoding", "gzip, chunked")
                .unwrap();
            assert!(Rewrite::business(site.spec(), &request, &open).is_none());
        }
        let mut stored = request.clone();
        stored
            .insert_header("Cache-Control", "no-transform")
            .unwrap();
        response.insert_header("Content-Length", "128").unwrap();
        assert!(Rewrite::business(site.spec(), &stored, &response).is_none());
        for (key, value) in [
            ("Content-Security-Policy", "script-src 'none'"),
            (
                "Content-Security-Policy",
                "script-src 'self' 'strict-dynamic'",
            ),
            ("Content-Security-Policy-Report-Only", "default-src 'self'"),
            ("Content-Disposition", "attachment"),
            ("Signature", "test"),
            ("Content-Digest", "test"),
            ("Integrity-Policy", "blocked-destinations=(script)"),
            ("Transfer-Encoding", "chunked"),
            ("Content-Encoding", "gzip"),
            ("Content-Type", "text/html;charset=shift_jis"),
            ("Content-Length", "1048577"),
            ("Content-Range", "bytes 0-127/512"),
        ] {
            let mut bad = response.clone();
            bad.insert_header(key, value).unwrap();
            assert!(
                Rewrite::business(site.spec(), &request, &bad).is_none(),
                "{key}"
            );
        }
        let rewrite = Rewrite::business(site.spec(), &request, &response).unwrap();
        for html in [
            "<head><meta charset='shift_jis'></head>",
            "<body><base href='//other.test/'></body>",
            "<body><base href='https://other.test/'></body>",
            "<body><base href='http://other.test/his/'></body>",
            "<script src='/_xshield/visitor-v1.js'></script>",
            "<html><head title='a>b'>",
        ] {
            assert!(rewrite.render(html.as_bytes(), &id(1)).is_none());
        }
        for html in [
            "<html><head><base href=\"/admin/\" /></head></html>",
            "<html><head><base href=\"http://app.test/admin/\"></head></html>",
            "<html><head><meta charset='gbk'></head></html>",
            "<html><head><meta http-equiv=Content-Security-Policy content=\"script-src 'self'\">",
        ] {
            let page = rewrite.render(html.as_bytes(), &id(1)).unwrap();
            assert!(page.starts_with(b"<html><head><script src="));
        }
        let late = format!("<html><head>{}<meta charset='gbk'>", " ".repeat(1100));
        assert!(rewrite.render(late.as_bytes(), &id(1)).is_none());
        response
            .insert_header("Content-Type", "text/html; Language=UTF-8;charset=UTF-8")
            .unwrap();
        let declared = Rewrite::business(site.spec(), &request, &response).unwrap();
        assert!(declared.render(late.as_bytes(), &id(1)).is_some());
        request.append_header("Sec-Fetch-Dest", "iframe").unwrap();
        assert!(Rewrite::business(site.spec(), &request, &response).is_none());
    }

    /// Old doctypes (XHTML 1.0, HTML 4.01), comments and an XML declaration
    /// around them, and pages that never open `<html>`/`<head>` at all, as
    /// ASP.NET, old JSP scaffolding and hand-written admin pages write them.
    #[test]
    fn business_pages_of_older_doctypes_still_get_the_script() {
        let site = app();
        let mut request = RequestHeader::build("GET", b"/list", None).unwrap();
        request.append_header("Host", "app.test").unwrap();
        let mut response = ResponseHeader::build(200, None).unwrap();
        response.insert_header("Content-Type", "text/html").unwrap();
        let rewrite = Rewrite::business(site.spec(), &request, &response).unwrap();
        let head = r#"<head><meta charset="utf-8"><title>t</title></head>"#;
        let body = "<body><table><tr><td>101</td></tr></table></body></html>";
        for html in [
            format!("<!DOCTYPE html>\n<html>{head}{body}"),
            // A byte order mark, as .NET and many Windows editors write it.
            format!("\u{feff}<!DOCTYPE html>\n<html>{head}{body}"),
            format!("<html>{head}{body}"),
            format!(
                "<!DOCTYPE html PUBLIC \"-//W3C//DTD XHTML 1.0 Transitional//EN\" \"http://www.w3.org/TR/xhtml1/DTD/xhtml1-transitional.dtd\">\r\n\r\n<html xmlns=\"http://www.w3.org/1999/xhtml\">{head}{body}"
            ),
            format!(
                "<!DOCTYPE html PUBLIC \"-//W3C//DTD HTML 4.01 Transitional//EN\" \"http://www.w3.org/TR/html4/loose.dtd\">\n<html>{head}{body}"
            ),
            format!(
                "<!DOCTYPE HTML PUBLIC \"-//W3C//DTD HTML 4.0 Transitional//EN\">\n<html>{head}{body}"
            ),
            format!("\r\n\r\n\r\n\r\n<!DOCTYPE html>\n<html>{head}{body}"),
            format!("<!-- a note -->\n<!DOCTYPE html>\n<html>{head}{body}"),
            format!("<!DOCTYPE html>\n<!-- a note -->\n<html>{head}{body}"),
            format!(
                "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<!DOCTYPE html PUBLIC \"-//W3C//DTD XHTML 1.0 Strict//EN\" \"http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd\">\n<html>{head}{body}"
            ),
            format!(
                "<!DOCTYPE html>\n<!--[if IE 8]><html class=\"ie8\"><![endif]-->\n<!--[if !IE]><!--><html><!--<![endif]-->\n{head}{body}"
            ),
            "<link rel=\"stylesheet\" href=\"/a.css\"><table><tr><td>101</td></tr></table>"
                .to_owned(),
            "<style>td{color:red}</style><table><tr><td>101</td></tr></table>".to_owned(),
            "<center><font size=2>old</font></center><table><tr><td>101</td></tr></table>"
                .to_owned(),
            format!("<html><head><basefont size=\"2\"></head>{body}"),
            "<input type=\"hidden\" id=\"pid\" value=\"101\"><button>go</button>".to_owned(),
        ] {
            assert!(rewrite.render(html.as_bytes(), &id(1)).is_some(), "{html}");
        }
        // Malformed or ambiguous starts still refuse, same as before.
        for html in [
            "<!DOCTYPE html PUBLIC \"-//W3C//DTD HTML 4.0//EN\"\n<html>",
            "<!-- unterminated",
        ] {
            assert!(rewrite.render(html.as_bytes(), &id(1)).is_none(), "{html}");
        }
    }

    /// GBK and GB2312 can place an ASCII-range byte as a trail byte, but
    /// never on `<`, `>` or a quote, so a page in either encoding can still
    /// be scanned and spliced into without transcoding it. Stand-ins for a
    /// double-byte name (every byte here is `\xBx`/`\xCx`, a real GBK lead
    /// byte range) exercise that without needing a GBK encoder.
    #[test]
    fn business_pages_in_gbk_or_gb2312_still_get_the_script() {
        let site = app();
        let mut request = RequestHeader::build("GET", b"/list", None).unwrap();
        request.append_header("Host", "app.test").unwrap();
        let name: &[u8] = &[0xD5, 0xC5, 0xC8, 0xFD]; // 张三 in real GBK bytes
        let mut gbk = b"<!DOCTYPE html>\n<html><head><meta http-equiv=\"Content-Type\" \
                        content=\"text/html; charset=gb2312\"><title>t</title></head>\
                        <body><table><tr><td>101</td><td>"
            .to_vec();
        gbk.extend_from_slice(name);
        gbk.extend_from_slice(b"</td></tr></table></body></html>");
        // charset said by the header: no body sniff needed.
        let mut response = ResponseHeader::build(200, None).unwrap();
        response
            .insert_header("Content-Type", "text/html; charset=GBK")
            .unwrap();
        let rewrite = Rewrite::business(site.spec(), &request, &response).unwrap();
        let out = rewrite.render(&gbk, &id(1)).unwrap();
        assert!(out.starts_with(b"<!DOCTYPE html>\n<html><head><script src="));
        assert!(out.ends_with(b"</table></body></html>"));
        assert!(out.windows(name.len()).any(|w| w == name));
        // charset said only by the page's own meta tag.
        let mut silent = ResponseHeader::build(200, None).unwrap();
        silent.insert_header("Content-Type", "text/html").unwrap();
        let sniffed = Rewrite::business(site.spec(), &request, &silent).unwrap();
        assert!(sniffed.render(&gbk, &id(1)).is_some());
    }

    /// A `WebForms` postback or a JSP conditional-query page answers its own
    /// POST with the next full page, not a redirect.
    #[test]
    fn a_post_that_answers_with_the_next_page_still_gets_the_script() {
        let site = app();
        let mut request = RequestHeader::build("POST", b"/list", None).unwrap();
        request.append_header("Host", "app.test").unwrap();
        request.append_header("Content-Length", "3").unwrap();
        let mut response = ResponseHeader::build(200, None).unwrap();
        response.insert_header("Content-Type", "text/html").unwrap();
        assert!(Rewrite::business(site.spec(), &request, &response).is_some());
        // Over plain HTTP there is no fetch metadata: a fragment that a script
        // asks for must not get a second copy of the page script.
        let mut fragment = request.clone();
        fragment
            .insert_header("X-Requested-With", "XMLHttpRequest")
            .unwrap();
        assert!(Rewrite::business(site.spec(), &fragment, &response).is_none());
        // An Android web view names its application there on navigations too.
        fragment
            .insert_header("X-Requested-With", "com.example.his")
            .unwrap();
        assert!(Rewrite::business(site.spec(), &fragment, &response).is_some());
        let mut get = RequestHeader::build("GET", b"/list", None).unwrap();
        get.append_header("Host", "app.test").unwrap();
        get.append_header("Content-Length", "3").unwrap();
        assert!(Rewrite::business(site.spec(), &get, &response).is_none());
    }

    #[test]
    fn business_pages_keep_the_origins_script_policy() {
        let site = app();
        let request = RequestHeader::build("GET", b"/", None).unwrap();
        for (policy, expected) in [
            ("frame-src 'self'", Some((false, None))),
            (
                "default-src 'none'; connect-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.test; img-src * data:",
                Some((true, None)),
            ),
            ("script-src 'self' 'nonce-aZ09+/=='", Some((false, None))),
            (
                "script-src http: https: 'nonce-aZ09' 'strict-dynamic'; object-src 'none'",
                Some((false, Some("aZ09"))),
            ),
            ("connect-src 'self' https://api.test", Some((false, None))),
            ("SCRIPT-SRC 'none'; script-src 'self'", None),
            ("script-src https://cdn.test", None),
            ("script-src 'self'; script-src-elem 'none'", None),
            ("script-src 'nonce-a\"b'", None),
            (
                "script-src 'self', script-src 'nonce-one'",
                Some((false, Some("one"))),
            ),
            ("script-src 'nonce-one', script-src 'nonce-two'", None),
            ("sandbox allow-scripts", None),
            ("require-trusted-types-for 'script'", None),
        ] {
            let mut response = ResponseHeader::build(200, None).unwrap();
            response.insert_header("Content-Type", "text/html").unwrap();
            response
                .insert_header("Content-Security-Policy", policy)
                .unwrap();
            let rewrite = Rewrite::business(site.spec(), &request, &response);
            let found = rewrite
                .as_ref()
                .map(|r| (r.allowed.xhr, r.allowed.nonce.as_deref()));
            assert_eq!(found, expected, "{policy}");
            if let Some((_, Some(nonce))) = expected {
                let page = rewrite.unwrap().render(b"<html><head>", &id(1)).unwrap();
                let nonce = format!("visitor-v1.js\" nonce=\"{nonce}\"");
                assert!(std::str::from_utf8(&page).unwrap().contains(&nonce));
            }
        }
    }

    #[test]
    fn page_loads_of_frames_and_service_workers_are_navigations() {
        for (dest, mode, site, expected) in [
            ("document", "navigate", "none", true),
            ("iframe", "navigate", "same-origin", true),
            ("iframe", "navigate", "cross-site", false),
            ("empty", "navigate", "same-origin", true),
            ("empty", "cors", "same-origin", false),
            ("object", "navigate", "same-origin", false),
        ] {
            let mut request = RequestHeader::build("GET", b"/", None).unwrap();
            request.insert_header("Sec-Fetch-Dest", dest).unwrap();
            request.insert_header("Sec-Fetch-Mode", mode).unwrap();
            request.insert_header("Sec-Fetch-Site", site).unwrap();
            assert_eq!(
                navigation(&request.headers),
                expected,
                "{dest} {mode} {site}"
            );
        }
    }

    #[test]
    fn only_legacy_business_headers_survive_extraction() {
        let mut request = RequestHeader::build("GET", b"/gateway", None).unwrap();
        request.append_header("X-Xshield-Action", "read").unwrap();
        let mut site = json!({"name":"legacy","hosts":["app.test"],"origin":"http://localhost:8080",
            "session":{"header":"X-Xshield-Action"},"entries":["/"]});
        for choice in ["credential", "route", "disabled"] {
            if choice == "route" {
                site["session"] = json!({"cookie":"sid"});
                site["routes"] =
                    json!([{"path":"/gateway", "name_from":[["header.X-Xshield-Action"]]}]);
            } else if choice == "disabled" {
                site["routes"] = json!([]);
            }
            let spec = SiteSpec::from_json(&site.to_string()).unwrap();
            let report = Report::take(&mut request, Some(&spec));
            if choice == "disabled" {
                assert_eq!(report, Report::Invalid);
                assert!(!request.headers.contains_key(HEADER));
            } else {
                assert_eq!(report, Report::Missing);
                assert_eq!(request.headers[HEADER], "read");
            }
        }
    }

    #[test]
    fn report_syntax_and_duplicate_lines_are_checked_before_routing() {
        let mut request = RequestHeader::build("GET", b"/", None).unwrap();
        let page = format!("req_{:032x}", 23);
        let line = format!("v1;{page};1;enter;1");
        for bad in [
            line.replace(";1;", ";2;"),
            line.replace("enter", "message"),
            format!("{line};extra"),
            format!("{line}0000000000"),
            "x".repeat(257),
        ] {
            request.append_header(HEADER, bad).unwrap();
            assert_eq!(Report::take(&mut request, None), Report::Invalid);
            assert!(request.headers.is_empty());
        }
        request.append_header(HEADER, &line).unwrap();
        request.append_header(HEADER, &line).unwrap();
        assert_eq!(Report::take(&mut request, None), Report::Invalid);
        assert!(request.headers.is_empty());
        request.append_header(HEADER, &line).unwrap();
        assert_eq!(
            Report::take(&mut request, None),
            Report::Event {
                page,
                rule: 1,
                sequence: 1,
                parent: None,
                ambiguous: false
            }
        );
    }

    #[test]
    fn page_clock_and_sequence_are_independent() {
        let now = Instant::now();
        let mut page = Page {
            site: "lab".into(),
            version: 1,
            authority: "https://app.test:443".into(),
            binding: "guest",
            created: now,
            highest: 0,
            seen: 0,
        };
        assert_eq!(page.check(now, 1, LIFETIME), "matched");
        assert_eq!(page.check(now, 3, LIFETIME), "matched");
        assert_eq!(page.check(now, 1, LIFETIME), "duplicate");
        assert_eq!(page.check(now, 2, LIFETIME), "overtaken");
        assert_eq!(page.check(now, 2, LIFETIME), "duplicate");
        assert_eq!(page.check(now, u32::MAX, LIFETIME), "matched");
        assert_eq!(page.check(now + LIFETIME, u32::MAX, LIFETIME), "late");
    }
}
