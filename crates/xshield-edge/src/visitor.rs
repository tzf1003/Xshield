//! Browser transport for the edge's opaque visitor handle. Never forward the
//! reserved cookie to the application or expose it to routing and judgement.

use pingora::Result;
use pingora::http::{RequestHeader, ResponseHeader};
use pingora::prelude::Session;
use xshield_core::context::SessionCredential;

#[derive(Default, Clone, Copy)]
pub struct Visit {
    pub visitor: Option<xshield_judge::engine::Visitor>,
    pub collect: bool,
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
    response.insert_header("Cache-Control", "private, no-store")
}

#[cfg(test)]
mod tests {
    use super::{RequestHeader, ResponseHeader, set, take};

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
}
