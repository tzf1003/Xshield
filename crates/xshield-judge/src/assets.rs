//! Exact local resource references from a public document and its bundles.
//! Keep only path digests. No wildcard, cross-origin or URL normalization guesses.

use std::collections::HashSet;

use xshield_core::context::config::is_plain_path;

use crate::context::{ContextKey, Digest16};
use crate::values::media_kind;

pub(crate) const MAX: usize = 256;
const HASHES: usize = 4096;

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
    (path.len() <= 256 && is_file(&path)).then_some(path)
}

/// Whether a path plainly names a script, style, font or picture.
fn is_file(path: &str) -> bool {
    let suffix = path.rsplit_once('.').map_or("", |(_, suffix)| suffix);
    is_plain_path(path)
        && matches!(
            suffix,
            "js" | "mjs"
                | "css"
                | "woff"
                | "woff2"
                | "ttf"
                | "otf"
                | "eot"
                | "ico"
                | "png"
                | "jpg"
                | "jpeg"
                | "webp"
                | "avif"
                | "svg"
                | "gif"
        )
}

/// Whether a file name plainly is that of a stored document, which can be a
/// record of its own: `/uploads/smith.pdf`.
pub(crate) fn is_document(name: &str) -> bool {
    const SUFFIXES: [&str; 18] = [
        "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "csv", "txt", "rtf", "odt", "ods",
        "wps", "ofd", "dcm", "zip", "rar", "7z",
    ];
    name.len() <= 256
        && name.rsplit_once('.').is_some_and(|(stem, suffix)| {
            !stem.is_empty()
                && SUFFIXES
                    .iter()
                    .any(|known| known.eq_ignore_ascii_case(suffix))
        })
}

/// The bounds of a content hash that a bundler puts into a file name.
fn is_hash(text: &str) -> bool {
    (8..=32).contains(&text.len())
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn hash_key(key: &ContextKey, folder: &str, hash: &str) -> Digest16 {
    key.mac("visitor-asset.hash", format!("{folder}\0{hash}").as_bytes())
}

/// A script may build the names of its parts from a table of content hashes,
/// as in `"js/" + name[id] + "." + {7: "6ba4ca5d"}[id] + ".js"`.
pub(crate) fn hashes(key: &ContextKey, path: &str, body: &[u8]) -> HashSet<Digest16> {
    let mut found = HashSet::new();
    let Some(body) = std::str::from_utf8(body)
        .ok()
        .filter(|_| matches!(path.rsplit_once('.'), Some((_, "js" | "mjs"))))
    else {
        return found;
    };
    let folder = path.rsplit_once('/').map_or("", |(folder, _)| folder);
    // Styles lie beside the folder of the scripts.
    let root = folder.rsplit_once('/').map_or("", |(root, _)| root);
    for entry in body.split(':').skip(1) {
        if let Some(quote @ ('"' | '\'')) = entry.chars().next()
            && let Some((hash, _)) = entry[1..].split_once(quote)
            && is_hash(hash)
            && found.len() < HASHES
        {
            found.insert(hash_key(key, root, hash));
        }
    }
    found
}

/// How a table of content hashes would name this script or style.
pub(crate) fn hashed(key: &ContextKey, path: &str) -> Vec<Digest16> {
    let Some((mut folder, name)) = path.rsplit_once('/').filter(|_| names_files(path)) else {
        return Vec::new();
    };
    let hashes: Vec<_> = name
        .split(['.', '-', '_'])
        .filter(|word| is_hash(word))
        .collect();
    let mut found = Vec::new();
    // A script in the folder itself, in one beside it, or in the root.
    for _ in 0..2 {
        for hash in &hashes {
            found.push(hash_key(key, folder, hash));
        }
        let Some((parent, _)) = folder.rsplit_once('/') else {
            break;
        };
        folder = parent;
    }
    found
}

/// Whether the content of a file can name further files.
pub(crate) fn names_files(path: &str) -> bool {
    matches!(path.rsplit_once('.'), Some((_, "js" | "mjs" | "css")))
}

/// A file with the exact query that a page put on it, usually its version.
pub(crate) fn resolve(document: &str, url: &str) -> Option<(String, Option<String>)> {
    let url = url.trim().split('#').next()?;
    let (path, query) = url
        .split_once('?')
        .map_or((url, None), |(path, query)| (path, Some(query)));
    Some((
        local_path(document, path)?,
        query.map(|query| query.replace("&amp;", "&")),
    ))
}

/// The key of a file address as a page names it or a browser requests it.
pub(crate) fn address(key: &ContextKey, path: &str, query: Option<&str>) -> Option<Digest16> {
    let plain = |query: &str| {
        query.len() <= 128
            && query
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"=&._-~".contains(&c))
    };
    if path.len() > 256 || !is_file(path) || !query.is_none_or(plain) {
        return None;
    }
    let full = query.map_or_else(|| path.to_owned(), |query| format!("{path}?{query}"));
    Some(key.mac("visitor-asset", full.as_bytes()))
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
fn imports<'a>(mut rest: &'a str, folder: &str, mut add: impl FnMut(&'a str)) {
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
        } else if let Some((dir, name)) = value.rsplit_once('/')
            && matches!(name.rsplit_once('.'), Some((_, "js" | "mjs" | "css")))
            && (dir == "."
                || folder
                    .strip_suffix(dir)
                    .is_some_and(|parent| !dir.is_empty() && parent.ends_with('/')))
        {
            // A bundler lists the parts of a page relative to the site root.
            add(name);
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
            let folder = path.rsplit_once('/').map_or("", |(folder, _)| folder);
            imports(body, folder, add);
        }
        (true, "text/css") if matches!(path.rsplit_once('.'), Some((_, "css"))) => {
            urls(body, add);
        }
        _ => (),
    }
    paths
}

#[cfg(test)]
mod tests {
    use super::{address, references};
    use crate::context::ContextKey;

    #[test]
    fn a_table_of_hashes_names_files_beside_its_script_only() {
        let key = ContextKey::new(vec![3; 32]);
        let script = br#"o.u=e=>"js/"+{7:"dropzone"}[e]+"."+{7:"6ba4ca5d",8:"101"}[e]+".js""#;
        let found = super::hashes(&key, "/assets/js/index.js", script);
        for (path, named) in [
            ("/assets/js/dropzone.6ba4ca5d.js", true),
            ("/assets/css/dropzone.6ba4ca5d.css", true),
            ("/assets/js/dropzone.6ba4ca5e.js", false),
            ("/patients/6ba4ca5d.css", false),
            ("/assets/js/101.js", false),
            ("/assets/js/6ba4ca5d.png", false),
        ] {
            let names = super::hashed(&key, path);
            let seen = names.iter().any(|name| found.contains(name));
            assert_eq!(seen, named, "{path}");
        }
    }

    #[test]
    fn a_bundle_names_its_late_parts_and_a_query_must_be_plain() {
        let key = ContextKey::new(vec![3; 32]);
        let file = |path: &str| address(&key, path, None).unwrap();
        let script =
            br#"const f=["assets/User-1.js","assets/User-1.css","./Bed-2.css","other/x.js",
            "User-3.js"];v(()=>import("./User-1.js"),m([0,1]))"#;
        let found = references(
            &key,
            "/app/assets/index.js",
            "text/javascript",
            script,
            true,
        );
        for part in ["User-1.js", "User-1.css", "Bed-2.css"] {
            assert!(
                found.contains(&file(&format!("/app/assets/{part}"))),
                "{part}"
            );
        }
        assert_eq!(found.len(), 3);

        assert!(address(&key, "/a.css", Some("v=1.2")).is_some());
        for (path, query) in [
            ("/patients/9", None),
            ("/a/../9.css", None),
            ("/a;id=9.css", None),
            ("/a.css", Some("v=<x>")),
        ] {
            assert!(address(&key, path, query).is_none(), "{path}");
        }
    }
}
