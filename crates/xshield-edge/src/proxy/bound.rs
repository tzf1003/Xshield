//! NTLM and Negotiate sign a connection in, not a request. The origin answers
//! whatever comes next on that connection as the person who signed in on it,
//! so it must never carry the requests of another client.
use std::collections::HashSet;
use std::hash::{Hash, Hasher};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};

use super::{ResponseHeader, Session};

static NEXT: AtomicU64 = AtomicU64::new(1);

/// The sites whose origin asked for such a sign-in.
#[derive(Default)]
pub(super) struct Bound {
    sites: Mutex<HashSet<String>>,
}

fn signs_connection_in(value: &http::HeaderValue) -> bool {
    let scheme = value.as_bytes().split(u8::is_ascii_whitespace).next();
    scheme.is_some_and(|scheme| {
        scheme.eq_ignore_ascii_case(b"ntlm") || scheme.eq_ignore_ascii_case(b"negotiate")
    })
}

impl Bound {
    /// Remember that this origin signs connections in. Only its own answer
    /// tells: a client that sends such a header proves nothing about the site.
    pub(super) fn learn(&self, site: &str, response: &ResponseHeader) {
        let mut asked = response.headers.get_all("www-authenticate").iter();
        if asked.any(|value| {
            let mut listed = value.as_bytes().split(|b| *b == b',');
            listed.any(|one| {
                http::HeaderValue::from_bytes(one.trim_ascii())
                    .is_ok_and(|one| signs_connection_in(&one))
            })
        }) {
            let mut sites = self.sites.lock().unwrap_or_else(PoisonError::into_inner);
            if !sites.contains(site) {
                sites.insert(site.to_owned());
            }
        }
    }

    /// Which connections to the origin this request may use. 0 are those that
    /// all clients share.
    pub(super) fn group(&self, site: &str, session: &Session) -> u64 {
        let request = session.req_header();
        let signs_in = (request.headers.get_all("authorization").iter()).any(signs_connection_in);
        let known = || {
            let sites = self.sites.lock().unwrap_or_else(PoisonError::into_inner);
            sites.contains(site)
        };
        if signs_in || known() {
            client(session)
        } else {
            0
        }
    }
}

/// The connection of the client. A later one from the same port differs in the
/// time at which it was made.
fn client(session: &Session) -> u64 {
    let digest = session.digest();
    let address = digest
        .and_then(|digest| digest.socket_digest.as_ref())
        .and_then(|socket| socket.peer_addr());
    let since = digest
        .and_then(|digest| digest.timing_digest.first())
        .and_then(Option::as_ref)
        .map(|timing| timing.established_ts);
    if let (Some(address), Some(since)) = (address, since) {
        let mut key = std::collections::hash_map::DefaultHasher::new();
        (address, since).hash(&mut key);
        return key.finish() | 1;
    }
    // Without them no two requests may share one.
    NEXT.fetch_add(1, Ordering::Relaxed) << 1
}
