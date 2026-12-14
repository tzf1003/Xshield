//! Exact local resource references from a public document and its bundles.
//! Keep only path digests. No wildcard, cross-origin or URL normalization guesses.

use std::collections::HashSet;

use xshield_core::context::config::is_plain_path;

use crate::context::{ContextKey, Digest16};
use crate::values::media_kind;

pub(crate) const MAX: usize = 256;

fn local_path(base: &str, raw: &str) -> Option<String> {
    if raw.len() > 256
        || !raw
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"/_-.".contains(&c))
    {
        return None;
    }
    let path = if raw.starts_with('/') {
        raw.to_owned()
    } else {
        let dir = base.rsplit_once('/')?.0;
        let name = raw.strip_prefix("./").unwrap_or(raw);
        format!("{dir}/{name}")
    };
    let suffix = path.rsplit_once('.')?.1;
    (path.len() <= 256
        && is_plain_path(&path)
        && matches!(
            suffix,
            "js" | "mjs"
                | "css"
                | "woff"
                | "woff2"
                | "ttf"
                | "ico"
                | "png"
                | "jpg"
                | "webp"
                | "svg"
                | "gif"
        ))
    .then_some(path)
}

/// Read quoted attributes only on resource-bearing elements. In particular, a
/// link in ordinary page text or a navigation anchor is not a dependency.
fn html<'a>(body: &'a str, mut add: impl FnMut(&'a str)) {
    let mut rest = body;
    while let Some((_, open)) = rest.split_once('<') {
        if let Some(comment) = open.strip_prefix("!--") {
            let Some((_, tail)) = comment.split_once("-->") else {
                break;
            };
            rest = tail;
            continue;
        }
        let Some((tag, tail)) = open.split_once('>') else {
            break;
        };
        rest = tail;
        let mut fields = tag.split_ascii_whitespace();
        let attr = match fields.next() {
            Some("script") => {
                rest = rest.split_once("</script>").map_or("", |(_, tail)| tail);
                "src="
            }
            Some("img" | "source") => "src=",
            Some("link") => "href=",
            _ => continue,
        };
        for field in fields {
            if let Some(value) = field.strip_prefix(attr) {
                let value = value.trim_end_matches('/');
                if let Some(q @ ('\'' | '"')) = value.chars().next()
                    && let Some(name) = value[1..].strip_suffix(q)
                {
                    add(name);
                }
                break;
            }
        }
    }
}

/// Read literal module specifiers, skipping comments and escaped quotes.
fn imports<'a>(mut rest: &'a str, mut add: impl FnMut(&'a str)) {
    // Bundled code may put lazy imports inside nested template expressions.
    // Accept only complete calls whose sole argument is a local JS literal.
    for call in rest.split("import(").skip(1) {
        let arg = call.trim_start();
        if let Some(q @ ('\'' | '"' | '`')) = arg.chars().next()
            && let Some((name, tail)) = arg[1..].split_once(q)
            && tail.trim_start().starts_with(')')
            && name.starts_with(['.', '/'])
            && matches!(name.rsplit_once('.'), Some((_, "js" | "mjs")))
        {
            add(name);
        }
    }
    while let Some(i) = rest.find(['\'', '"', '`', '/']) {
        let (before, token) = rest.split_at(i);
        rest = &token[1..];
        let quote = token.as_bytes()[0];
        if quote == b'/' {
            if token.starts_with("//") {
                rest = rest.split_once('\n').map_or("", |(_, s)| s);
            } else if let Some(comment) = token.strip_prefix("/*") {
                rest = comment.split_once("*/").map_or("", |(_, s)| s);
            }
            continue;
        }
        let mut escaped = false;
        let Some(end) = rest.bytes().position(|c| {
            let done = !escaped && c == quote;
            escaped = !escaped && c == b'\\';
            done
        }) else {
            break;
        };
        let value = &rest[..end];
        rest = &rest[end + 1..];
        let prefix = before.trim_end();
        if (prefix.ends_with("from") || prefix.ends_with("import")) && value.starts_with(['.', '/'])
        {
            add(value);
        }
    }
}

fn urls<'a>(body: &'a str, mut add: impl FnMut(&'a str)) {
    for url in body.split("url(").skip(1) {
        if let Some((value, _)) = url.split_once(')') {
            add(value.trim().trim_matches(['\'', '"']));
        }
    }
}

pub(crate) fn references(
    key: &ContextKey,
    path: &str,
    mime: &str,
    body: &[u8],
    bundle: bool,
) -> HashSet<Digest16> {
    let mut paths = HashSet::new();
    let Ok(body) = std::str::from_utf8(body) else {
        return paths;
    };
    // An icon stylesheet may name hundreds of images. Reserve most of
    // the visitor budget for scripts, regardless of response ordering.
    let kind = media_kind(mime);
    let limit = if kind == "text/css" { MAX / 4 } else { MAX };
    let add = |name: &str| {
        if paths.len() < limit
            && let Some(full) = local_path(path, name)
        {
            paths.insert(key.mac("visitor-asset", full.as_bytes()));
        }
    };
    match (bundle, kind.as_str()) {
        (false, "text/html") => html(body, add),
        (true, "application/javascript" | "text/javascript")
            if matches!(path.rsplit_once('.'), Some((_, "js" | "mjs"))) =>
        {
            imports(body, add);
        }
        (true, "text/css") if matches!(path.rsplit_once('.'), Some((_, "css"))) => {
            urls(body, add);
        }
        _ => (),
    }
    paths
}
