//! Browser transport for the edge's opaque visitor handle. Never forward the
//! reserved cookie to the application or expose it to routing and judgement.

use pingora::Result;
use pingora::http::{RequestHeader, ResponseHeader};
use pingora::prelude::Session;
use xshield_core::context::SessionCredential;
use xshield_core::context::config::is_plain_path;
use xshield_judge::engine::{PageFetch, Visitor};

#[derive(Default, Clone, Copy)]
pub struct Visit {
    pub visitor: Option<Visitor>,
    pub collect: bool,
    pub flow: bool,
}

/// Origin of the browser request. Keep the full authority separate from the
/// bounded host label in the log. The edge terminates TLS itself.
#[derive(Clone, Default)]
pub struct Origin {
    pub authority: String,
    pub eligible: bool,
    fetch: PageFetch,
}

impl Origin {
    pub fn bind(&self, visitor: Visitor) -> Visitor {
        visitor.with_request_origin(&self.authority, self.eligible, self.fetch)
    }

    /// Fetch and XHR may use query strings and methods outside the visitor
    /// protocol. Require a browser origin signal and check every other one
    /// supplied against the actual downstream scheme, host and port.
    /// `navigation` tells a page or frame being loaded from a script's request.
    pub fn page_request(header: &RequestHeader, tls: bool, navigation: bool) -> Option<String> {
        let (modes, dests): (&[&str], &[&str]) = if navigation {
            (&["navigate"], &["document", "iframe", "frame"])
        } else {
            (&["same-origin", "cors"], &["empty"])
        };
        let headers = &header.headers;
        let scheme = if tls { "https" } else { "http" };
        let host = match headers.get("host") {
            Some(value) => value.to_str().ok()?,
            None => header.uri.authority()?.as_str(),
        };
        let expected = authority(host, tls)?;
        if [
            "host",
            "origin",
            "referer",
            "sec-fetch-site",
            "sec-fetch-mode",
            "sec-fetch-dest",
        ]
        .iter()
        .any(|key| headers.get_all(*key).iter().nth(1).is_some())
            || header.uri.scheme_str().is_some_and(|s| s != scheme)
            || header
                .uri
                .authority()
                .is_some_and(|a| authority(a.as_str(), tls).as_ref() != Some(&expected))
            || !["origin", "referer", "sec-fetch-site"]
                .iter()
                .any(|key| headers.contains_key(*key))
            || headers
                .get("sec-fetch-site")
                .is_some_and(|v| v != "same-origin")
            || headers
                .get("sec-fetch-mode")
                .is_some_and(|v| !modes.iter().any(|mode| v == mode))
            || headers
                .get("sec-fetch-dest")
                .is_some_and(|v| !dests.iter().any(|dest| v == dest))
            || ["origin", "referer"].iter().any(|key| {
                headers.get(*key).is_some_and(|value| {
                    !value
                        .to_str()
                        .is_ok_and(|text| same_origin(text, *key == "origin", tls, &expected))
                })
            })
        {
            return None;
        }
        Some(format!("{scheme}://{expected}"))
    }

    pub fn read(header: &RequestHeader, host: &str, tls: bool, action: bool) -> Self {
        let scheme = if tls { "https" } else { "http" };
        let Some(authority) = authority(host, tls) else {
            return Self::default();
        };
        let path = header.uri.path();
        let headers = &header.headers;
        // Check duplicates before taking the reserved cookie. The diagnostic
        // header has already been removed and cannot change eligibility.
        let regular = is_plain_path(path)
            && !path.contains('%')
            && header.uri.scheme_str().is_none_or(|s| s == scheme)
            && header
                .uri
                .authority()
                .is_none_or(|a| a.as_str().eq_ignore_ascii_case(host))
            && headers.keys().count() == headers.len()
            && headers.values().all(|v| v.to_str().is_ok())
            && headers.get("content-length").is_none_or(|v| {
                !v.is_empty()
                    && v.as_bytes().iter().all(u8::is_ascii_digit)
                    && !headers.contains_key("transfer-encoding")
            })
            && headers.get("transfer-encoding").is_none_or(|v| {
                header.method == http::Method::POST && v.as_bytes().eq_ignore_ascii_case(b"chunked")
            })
            && !crate::proxy::METHOD_OVERRIDE_HEADERS
                .iter()
                .any(|h| headers.contains_key(*h))
            && ![
                "x-original-url",
                "x-rewrite-url",
                "content-encoding",
                "range",
                "trailer",
            ]
            .iter()
            .any(|h| headers.contains_key(*h))
            && headers.get("sec-fetch-site").is_none_or(|v| {
                v == "same-origin" || (header.method == http::Method::GET && v == "none")
            })
            && ["origin", "referer"].iter().all(|key| {
                headers.get(*key).is_none_or(|value| {
                    value
                        .to_str()
                        .is_ok_and(|text| same_origin(text, *key == "origin", tls, &authority))
                })
            })
            && match header.method {
                http::Method::GET => true,
                http::Method::POST => {
                    action
                        && headers
                            .get("content-type")
                            .and_then(|v| v.to_str().ok())
                            .is_some_and(|mime| utf8_media(mime, "application/json"))
                }
                _ => false,
            };
        // Keep ordinary visitor operations query-free. Only a checked style
        // read can use the second signal, and it is never a static exception.
        let eligible =
            regular && header.raw_path() == path.as_bytes() && header.uri.query().is_none();
        let fetch = if regular {
            page_fetch(header, eligible)
        } else {
            PageFetch::Other
        };
        Self {
            authority: format!("{scheme}://{authority}"),
            eligible,
            fetch,
        }
    }
}

fn page_fetch(header: &RequestHeader, eligible: bool) -> PageFetch {
    let headers = &header.headers;
    let path = header.uri.path();
    let foreground = header.method == http::Method::GET
        && ![
            "purpose",
            "x-purpose",
            "sec-purpose",
            "authorization",
            "transfer-encoding",
        ]
        .iter()
        .any(|k| headers.contains_key(*k))
        && headers.get("content-length").is_none_or(|s| s == "0");
    if foreground
        && eligible
        && headers
            .get("sec-fetch-dest")
            .is_some_and(|v| v == "document")
        && headers
            .get("sec-fetch-mode")
            .is_some_and(|v| v == "navigate")
    {
        PageFetch::Document
    } else if foreground
        && path
            .rsplit_once('.')
            .is_some_and(|(_, ext)| ext.eq_ignore_ascii_case("css"))
        && header.uri.query().is_some()
        && header
            .uri
            .path_and_query()
            .is_some_and(|uri| uri.as_str().as_bytes() == header.raw_path())
        && headers
            .get("sec-fetch-site")
            .is_some_and(|v| v == "same-origin")
        && headers.get("sec-fetch-dest").is_some_and(|v| v == "style")
        && headers
            .get("sec-fetch-mode")
            .is_some_and(|v| v == "no-cors")
        && headers.contains_key("referer")
    {
        PageFetch::Stylesheet
    } else {
        PageFetch::Other
    }
}

/// Whether a redirect leads the browser to another host or port. An XHR follows
/// it by itself and repeats its added headers there. The scheme is not compared:
/// a gateway behind a TLS terminator sees plain HTTP for an HTTPS page.
pub fn leaves_host(location: &str, host: &str) -> bool {
    // A browser reads a backslash in such an address as a slash.
    let location = location.replace('\\', "/");
    let Some((scheme, rest)) = location.split_once("//") else {
        return false;
    };
    if !["", "http:", "https:"]
        .iter()
        .any(|known| scheme.eq_ignore_ascii_case(known))
    {
        return false;
    }
    let target = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let target = target.rsplit_once('@').map_or(target, |(_, host)| host);
    let split = |value: &str| {
        value.parse::<http::uri::Authority>().ok().map(|parsed| {
            let port = parsed.port_u16().filter(|port| !matches!(port, 80 | 443));
            (parsed.host().to_ascii_lowercase(), port)
        })
    };
    split(target) != split(host)
}

fn authority(host: &str, tls: bool) -> Option<String> {
    let parsed = host.parse::<http::uri::Authority>().ok()?;
    let name = parsed.host();
    if name.is_empty() || host.contains('@') {
        return None;
    }
    let port = if name == host {
        if tls { 443 } else { 80 }
    } else {
        parsed.port_u16()?
    };
    Some(format!("{}:{port}", name.to_ascii_lowercase()))
}

fn same_origin(text: &str, origin_header: bool, tls: bool, expected: &str) -> bool {
    let prefix = if tls { "https://" } else { "http://" };
    let Some(rest) = text.strip_prefix(prefix) else {
        return false;
    };
    let host = if origin_header {
        rest
    } else {
        rest.split_once('/').map_or(rest, |(h, _)| h)
    };
    authority(host, tls).as_deref() == Some(expected)
}

/// A single media type with at most one UTF-8 charset declaration.
pub fn utf8_media(mime: &str, expected: &str) -> bool {
    let mut parts = mime.split(';');
    parts
        .next()
        .is_some_and(|kind| kind.trim().eq_ignore_ascii_case(expected))
        && parts.all(|param| {
            let (key, value) = param.split_once('=').unwrap_or((param, ""));
            !key.trim().eq_ignore_ascii_case("charset")
                || ["utf-8", "\"utf-8\""]
                    .iter()
                    .any(|v| value.trim().eq_ignore_ascii_case(v))
        })
}

const SECURE: &str = "__Host-xshield-visitor";
const PLAIN: &str = "xshield-visitor";

fn name(tls: bool) -> &'static str {
    if tls { SECURE } else { PLAIN }
}

pub fn enabled(credential: &SessionCredential) -> bool {
    !matches!(credential, SessionCredential::Cookie(key) if matches!(key.as_str(), SECURE | PLAIN))
}

pub fn from_request(
    session: &mut Session,
    credential: &SessionCredential,
) -> Result<Option<String>> {
    if !enabled(credential) {
        return Ok(None);
    }
    let tls = session.digest().is_some_and(|d| d.ssl_digest.is_some());
    take(session.req_header_mut(), tls)
}

/// Preserve application cookie bytes, including values which aren't UTF-8.
/// Only a single, well-formed browser cookie can select a visitor.
fn take(header: &mut RequestHeader, tls: bool) -> Result<Option<String>> {
    let mut value = None;
    let mut count = 0;
    let mut changed = false;
    let mut kept = Vec::new();
    for line in header.headers.get_all("cookie") {
        let mut fields = Vec::new();
        for field in line.as_bytes().split(|b| *b == b';') {
            let trimmed = field.trim_ascii();
            let mut pair = trimmed.splitn(2, |b| *b == b'=');
            let key = pair.next().unwrap_or_default().trim_ascii();
            if key == SECURE.as_bytes() || key == PLAIN.as_bytes() {
                changed = true;
                if key == name(tls).as_bytes() {
                    count += 1;
                    value = pair
                        .next()
                        .and_then(|bytes| std::str::from_utf8(bytes).ok())
                        .filter(|s| {
                            s.strip_prefix("xsv1_").is_some_and(|v| {
                                v.len() == 32 && v.bytes().all(|c| c.is_ascii_hexdigit())
                            })
                        })
                        .map(str::to_owned);
                }
            } else {
                fields.push(field);
            }
        }
        if !fields.is_empty() {
            kept.push(fields.join(&b';'));
        }
    }
    if changed {
        header.remove_header("Cookie");
        for line in kept {
            header.append_header("Cookie", line.trim_ascii())?;
        }
    }
    Ok(value.filter(|_| count == 1))
}

fn cache_says(response: &ResponseHeader, word: &str) -> bool {
    response.headers.get_all("cache-control").iter().any(|v| {
        v.to_str()
            .is_ok_and(|s| s.to_ascii_lowercase().contains(word))
    })
}

pub fn private_cache(response: &mut ResponseHeader) -> Result<()> {
    let cache = if cache_says(response, "no-transform") {
        "private, no-store, no-transform"
    } else {
        "private, no-store"
    };
    response.insert_header("Cache-Control", cache)
}

/// Keep the browser's copy, but let every page load ask the gateway first.
pub fn revalidated_cache(response: &mut ResponseHeader) -> Result<()> {
    if cache_says(response, "no-store") {
        return Ok(());
    }
    let cache = if cache_says(response, "no-transform") {
        "private, no-cache, no-transform"
    } else {
        "private, no-cache"
    };
    response.remove_header("Expires");
    response.insert_header("Cache-Control", cache)
}

pub fn set(response: &mut ResponseHeader, tls: bool, token: Option<&str>) -> Result<()> {
    let secure = if tls { "; Secure" } else { "" };
    let age = if token.is_some() {
        xshield_judge::engine::VISITOR_SECONDS
    } else {
        0
    };
    response.append_header(
        "Set-Cookie",
        format!(
            "{}={}; Path=/; Max-Age={age}; HttpOnly; SameSite=Lax{secure}",
            name(tls),
            token.unwrap_or_default()
        ),
    )?;
    private_cache(response)
}

#[cfg(test)]
mod tests {
    use super::{Origin, RequestHeader, ResponseHeader, leaves_host, set, take};

    #[test]
    fn document_and_chat_share_the_full_origin_only_for_unambiguous_requests() {
        let page = RequestHeader::build("GET", b"/", None).unwrap();
        let page = Origin::read(&page, "APP.test", true, false);
        assert!(page.eligible);
        assert_eq!(page.authority, "https://app.test:443");
        let mut chat = RequestHeader::build("POST", b"/rest/chat", None).unwrap();
        let origin =
            |r: &RequestHeader| Origin::read(r, "app.test:443", true, r.uri.path() == "/rest/chat");
        assert!(!origin(&chat).eligible);
        chat.append_header("Content-Type", "application/json; charset=UTF-8")
            .unwrap();
        chat.append_header("Origin", "https://app.test").unwrap();
        chat.append_header("Sec-Fetch-Site", "same-origin").unwrap();
        chat.append_header("Referer", "https://app.test/chat")
            .unwrap();
        assert_eq!(origin(&chat).authority, page.authority);
        assert!(origin(&chat).eligible);
        assert!(!Origin::read(&chat, "app.test:443", false, true).eligible);
        assert!(!Origin::read(&chat, "app.test:8443", true, true).eligible);
        for (header, value) in [
            ("Content-Type", "text/plain"),
            ("Content-Type", "application/json, text/plain"),
            ("Origin", "null"),
            ("Origin", "https://app.test/"),
            ("Referer", "https://other.test/"),
            ("Sec-Fetch-Site", "same-site"),
            ("Content-Encoding", "gzip"),
            ("X-HTTP-Method-Override", "GET"),
            ("X-Original-URL", "/"),
            ("Range", "bytes=1-2"),
        ] {
            let mut bad = chat.clone();
            bad.insert_header(header, value).unwrap();
            assert!(!origin(&bad).eligible, "{header}");
        }
        for key in ["Origin", "Content-Type", "Cookie", "Host", "X-App"] {
            let mut bad = chat.clone();
            bad.append_header(key, "a").unwrap();
            bad.append_header(key, "b").unwrap();
            assert!(!origin(&bad).eligible, "{key}");
        }
        for path in [
            "/rest/chat?",
            "/rest/chat/",
            "/rest/%63hat",
            "https://app.test/rest/chat",
        ] {
            chat.set_raw_path(path.as_bytes()).unwrap();
            assert!(!origin(&chat).eligible, "{path}");
        }
    }

    #[test]
    fn public_style_fetch_distinguishes_a_navigation_from_its_resources() {
        use super::PageFetch;
        let resolve = |request: &RequestHeader| Origin::read(request, "app.test", true, false);
        let mut page = RequestHeader::build("GET", b"/login", None).unwrap();
        page.append_header("sec-fetch-mode", "navigate").unwrap();
        page.append_header("sec-fetch-dest", "document").unwrap();
        assert!(resolve(&page).eligible && resolve(&page).fetch == PageFetch::Document);
        let mut file = RequestHeader::build("GET", b"/assets/site.css?release7", None).unwrap();
        for (name, value) in [
            ("sec-fetch-site", "same-origin"),
            ("sec-fetch-mode", "no-cors"),
            ("sec-fetch-dest", "style"),
            ("referer", "https://app.test/login"),
        ] {
            file.append_header(name, value).unwrap();
        }
        assert!(!resolve(&file).eligible && resolve(&file).fetch == PageFetch::Stylesheet);
        for name in ["purpose", "sec-purpose", "x-purpose"] {
            for req in [&page, &file] {
                let mut background = req.clone();
                background.append_header(name, "prefetch").unwrap();
                assert!(resolve(&background).fetch == PageFetch::Other);
            }
        }
        for (name, value) in [
            ("sec-fetch-dest", "image"),
            ("sec-fetch-mode", "cors"),
            ("referer", "https://docs.test/"),
            ("content-length", "1"),
        ] {
            let mut other = file.clone();
            other.insert_header(name, value).unwrap();
            assert!(resolve(&other).fetch == PageFetch::Other);
        }
    }

    #[test]
    fn tls_uses_a_secure_host_cookie_and_ambiguous_visitors_are_ignored() {
        let mut response = ResponseHeader::build(200, None).unwrap();
        let synthetic = format!("xsv1_{:032x}", 1);
        set(&mut response, true, Some(&synthetic)).unwrap();
        let line = response.headers["set-cookie"].to_str().unwrap();
        assert!(line.starts_with("__Host-xshield-visitor="));
        assert!(line.contains("; Secure"));
        assert!(!line.contains("Domain="));
        let mut request = RequestHeader::build("GET", b"/", None).unwrap();
        let pair = line.split_once(';').unwrap().0;
        request.append_header("Cookie", pair).unwrap();
        request
            .append_header("Cookie", format!("theme=dark; {pair}"))
            .unwrap();
        assert!(take(&mut request, true).unwrap().is_none());
        assert_eq!(request.headers["cookie"], "theme=dark");
        request.append_header("Cookie", pair).unwrap();
        assert_eq!(take(&mut request, true).unwrap(), Some(synthetic));
    }

    #[test]
    fn only_a_redirect_to_another_host_leaves_the_site() {
        for (location, leaves) in [
            ("/login", false),
            ("next?from=//other.test", false),
            ("https://app.test/login", false),
            ("http://APP.test:80/login", false),
            ("//app.test:443/", false),
            ("https://sso.test/login", true),
            ("//app.test:8443/", true),
            ("https://app.test@sso.test/", true),
            ("ftp://sso.test/", false),
            ("/\\sso.test/a", true),
            ("https:\\\\sso.test/login", true),
            ("/a\\b", false),
        ] {
            assert_eq!(leaves_host(location, "app.test"), leaves, "{location}");
        }
    }
}
