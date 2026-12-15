//! Optional browser diagnostics. Only an emitted page creates a correlation
//! record. The report lives here until the judge has finished its work.

use std::collections::BTreeMap;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use bytes::Bytes;
use pingora::Result;
use pingora::http::{RequestHeader, ResponseHeader};
use pingora::prelude::Session;
use xshield_core::context::route::Source;
use xshield_core::context::{DecisionRecord, SessionCredential, SiteSpec};
use xshield_judge::context::SESSIONS_MAX;

const HEADER: &str = "x-xshield-action";
pub const SCRIPT: &str = "/_xshield/visitor-v1.js";
const SOURCE: &[u8] = include_bytes!("visitor-v1.js");
const LIFETIME: Duration = Duration::from_mins(30);

pub fn enabled(site: &SiteSpec) -> bool {
    site.visitor_actions().is_some_and(|a| a.diagnostics)
}

// Sites predating the reserved transport may already use this header. The
// config validator rejects such collisions when visitor actions are enabled.
fn legacy_header(site: &SiteSpec) -> bool {
    site.visitor_actions().is_none()
        && (matches!(site.session(), SessionCredential::Header(name) if name.eq_ignore_ascii_case(HEADER))
            || site.routes().iter().any(|route| {
                route
                    .name_from()
                    .iter()
                    .flatten()
                    .any(|s| matches!(s, Source::Header(name) if name.eq_ignore_ascii_case(HEADER)))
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
        if !request.headers.contains_key(HEADER) || site.is_some_and(legacy_header) {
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

struct Page {
    site: String,
    version: i64,
    authority: String,
    visitor: String,
    created: Instant,
    highest: u32,
    seen: u64,
}

impl Page {
    fn check(&mut self, at: Instant, sequence: u32, ambiguous: bool) -> &'static str {
        if at < self.created || at.duration_since(self.created) >= LIFETIME {
            return "late";
        }
        if sequence <= self.highest {
            let bit = 1_u64.checked_shl(self.highest - sequence).unwrap_or(0);
            if self.seen & bit != 0 {
                return "duplicate";
            }
            self.seen |= bit;
            return "late";
        }
        self.seen = self.seen.checked_shl(sequence - self.highest).unwrap_or(0) | 1;
        self.highest = sequence;
        if ambiguous { "ambiguous" } else { "matched" }
    }
}

/// Request ids are time-ordered `UUIDv7`. Evict oldest pages under pressure.
/// Reports cannot create entries or extend their lifetime.
#[derive(Default)]
pub struct Reports(Mutex<BTreeMap<String, Page>>);

impl Reports {
    pub fn register(&self, record: &DecisionRecord, authority: &str) {
        let (Some(site), Some(version), Some(visitor)) =
            (&record.site, record.site_version, &record.trace.visitor)
        else {
            return;
        };
        let mut pages = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if pages.len() >= SESSIONS_MAX {
            pages.pop_first();
        }
        pages.insert(
            record.request_id.clone(),
            Page {
                site: site.clone(),
                version,
                authority: authority.to_owned(),
                visitor: visitor.clone(),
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
        if !enabled(spec) {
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
                let mut pages = self.0.lock().unwrap_or_else(PoisonError::into_inner);
                match pages.get_mut(page) {
                    Some(p)
                        if record.site.as_ref() == Some(&p.site)
                            && record.site_version == Some(p.version)
                            && p.authority == authority
                            && record.trace.visitor.as_ref() == Some(&p.visitor)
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
                        p.check(at, *sequence, *ambiguous)
                    }
                    _ => "mismatch",
                }
            }
        };
        action.report = Some(result.to_owned());
    }
}

/// Only a known, bounded representation can be held for the digest check.
/// Headers go out before the body, so both the rewritten and original fallback
/// representations use fresh framing and private caching.
pub struct Rewrite {
    sha256: String,
    targets: String,
    xhr: bool,
}

fn transformable(headers: &http::HeaderMap) -> bool {
    !headers.keys().any(|name| {
        name.as_str().contains("signature")
            || matches!(
                name.as_str(),
                "digest"
                    | "content-digest"
                    | "repr-digest"
                    | "content-md5"
                    | "content-range"
                    | "range"
                    | "if-range"
                    | "trailer"
            )
    }) && headers.get_all("cache-control").iter().all(|v| {
        v.to_str()
            .is_ok_and(|s| !s.to_ascii_lowercase().contains("no-transform"))
    })
}

fn compatible_policy(headers: &http::HeaderMap) -> Option<bool> {
    let mut xhr = false;
    for header in headers.get_all("content-security-policy") {
        for directive in header.to_str().ok()?.split(';').map(str::trim) {
            match directive {
                "" | "script-src 'self'" | "default-src 'self'" => (),
                "connect-src 'self'" => xhr = true,
                _ => return None,
            }
        }
    }
    Some(xhr)
}

impl Rewrite {
    pub fn candidate(
        site: &SiteSpec,
        request: &RequestHeader,
        response: &ResponseHeader,
    ) -> Option<Self> {
        let rules = &site.visitor_actions()?.rules;
        let rule = rules
            .iter()
            .find(|item| item.from.entry == request.uri.path())?;
        let headers = &response.headers;
        if !enabled(site)
            || request.uri.path() != rule.from.entry
            || site.action_conflict(rule)
            || !matches!(
                request.version,
                http::Version::HTTP_11 | http::Version::HTTP_2
            )
            || !transformable(&request.headers)
            || !transformable(headers)
            || [
                "transfer-encoding",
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
        let xhr = compatible_policy(headers)?;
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
            xhr,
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

    pub fn render(&self, bytes: &[u8], id: &str) -> Option<Bytes> {
        use pingora::tls::hash::{MessageDigest, hash};
        let html = std::str::from_utf8(bytes).ok()?;
        let digest = hash(MessageDigest::sha256(), bytes).ok()?;
        let (pairs, rest) = self.sha256.as_bytes().as_chunks::<2>();
        if !rest.is_empty()
            || pairs.len() != digest.len()
            || !digest.iter().zip(pairs).all(|(&b, &pair)| {
                let hex = b"0123456789abcdef";
                pair == [hex[usize::from(b >> 4)], hex[usize::from(b & 15)]]
            })
        {
            return None;
        }
        let lower = html.to_ascii_lowercase();
        if lower.contains("content-security-policy")
            || lower.contains('\0')
            || lower.split("<meta").skip(1).any(|part| {
                let tag = part.split('>').next().unwrap_or_default();
                tag.contains("charset")
                    && !["charset=\"utf-8\"", "charset='utf-8'", "charset=utf-8"]
                        .iter()
                        .any(|item| tag.contains(item))
            })
            || lower.contains(SCRIPT)
            || lower.match_indices("<base").any(|(index, _)| {
                ![
                    "<base href=\"/\">",
                    "<base href='/'>",
                    "<base href=\"/\" />",
                ]
                .iter()
                .any(|tag| lower[index..].starts_with(tag))
            })
        {
            return None;
        }
        // Restrict insertion to a terminal boundary of the confirmed document.
        // A closing tag in an inline script may also appear earlier in the page.
        let end = lower.trim_end();
        let end = end.strip_suffix("</html>").unwrap_or(end).trim_end();
        let at = if let Some(body) = end.strip_suffix("</body>") {
            body.len()
        } else if end.ends_with("</script>") {
            end.len()
        } else {
            return None;
        };
        let xhr = if self.xhr { " data-xhr=\"self\"" } else { "" };
        let tag = format!(
            r#"<script src="{SCRIPT}" data-page="{id}" data-targets="{}"{xhr} defer></script>"#,
            self.targets
        );
        let (before, after) = html.split_at(at);
        Some(Bytes::from([before, &tag, after].concat()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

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
            visitor: "guest".into(),
            created: now,
            highest: 0,
            seen: 0,
        };
        assert_eq!(page.check(now, 1, false), "matched");
        assert_eq!(page.check(now, 3, true), "ambiguous");
        assert_eq!(page.check(now, 1, false), "duplicate");
        assert_eq!(page.check(now, 2, false), "late");
        assert_eq!(page.check(now, u32::MAX, false), "matched");
        assert_eq!(page.check(now + LIFETIME, u32::MAX, false), "late");
    }
}
