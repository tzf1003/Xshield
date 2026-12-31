//! Reads the structure inside one request value: fields the extractor did not
//! visit on their own, and the operations of a GraphQL document.
use std::collections::HashSet;

use serde_json::Value;

use super::super::business_secret;
use crate::values::percent_decode;

/// Strings may hold further documents. Deeper ones count as unread.
const NESTING_MAX: usize = 4;

/// Subscripts read after a name. A longer run is taken for an assignment, so
/// that the scan stays linear in the text.
const SUBSCRIPTS_MAX: usize = 8;

/// Whether the text carries a secret field that name checks on the value's own
/// location cannot see. Free text has no complete grammar, so a secret name
/// followed by an assignment is enough: hiding too much is reported as
/// incomplete, sending a password is not recoverable.
pub(super) fn holds_secret(text: &str, words: &[String]) -> bool {
    nested(text, words, 0)
}

fn nested(text: &str, words: &[String], depth: usize) -> bool {
    // The parsed form drops repeated names, so the text is read as well.
    if labelled(text, words) {
        return true;
    }
    let mut plain = text.to_owned();
    for _ in 0..NESTING_MAX {
        let next = decoded(&plain);
        if next == plain {
            break;
        }
        if labelled(&next, words) {
            return true;
        }
        plain = next;
    }
    text.trim_start().starts_with(['{', '[', '"'])
        && serde_json::from_str::<Value>(text)
            .is_ok_and(|value| depth >= NESTING_MAX || member(&value, words, depth))
}

/// Undoes one layer of the escapes that can spell a field name.
fn decoded(text: &str) -> String {
    let text = if text.contains('%') {
        percent_decode(text, false)
    } else {
        text.to_owned()
    };
    let text = text
        .replace("&quot;", "\"")
        .replace("&#34;", "\"")
        .replace("&amp;", "&");
    let mut parts = text.split("\\u");
    let mut out = parts.next().unwrap_or_default().to_owned();
    for part in parts {
        let escaped = part
            .get(..4)
            .and_then(|hex| u32::from_str_radix(hex, 16).ok())
            .and_then(char::from_u32);
        if let (Some(c), Some(rest)) = (escaped, part.get(4..)) {
            out.push(c);
            out.push_str(rest);
        } else {
            out.push_str("\\u");
            out.push_str(part);
        }
    }
    out
}

fn member(value: &Value, words: &[String], depth: usize) -> bool {
    match value {
        Value::Object(map) => map
            .iter()
            .any(|(name, item)| business_secret(name, words) || member(item, words, depth)),
        Value::Array(items) => items.iter().any(|item| member(item, words, depth)),
        Value::String(text) => nested(text, words, depth + 1),
        _ => false,
    }
}

fn name_char(c: char) -> bool {
    c.is_alphanumeric() || matches!(c, '_' | '-' | '.')
}

/// A secret name that is given a value, in any notation that writes the name
/// first: `"password": x`, `user[password]=x`, `password="x"`, `--password x`,
/// `<password>x`. The text is as long as a body may be, so each name looks only
/// at what follows it directly.
fn labelled(text: &str, words: &[String]) -> bool {
    let graphql = ["query", "mutation", "subscription", "fragment"]
        .iter()
        .any(|word| text.trim_start().starts_with(word));
    let mut rest = text;
    let mut before = None;
    let mut opened = HashSet::new();
    while let Some(start) = rest.find(name_char) {
        if let Some(c) = rest.get(..start).and_then(|s| s.chars().next_back()) {
            before = Some(c);
        }
        let tail = rest.get(start..).unwrap_or_default();
        let end = tail.find(|c| !name_char(c)).unwrap_or(tail.len());
        let (name, after) = tail.split_at(end);
        if business_secret(name.trim_start_matches('-'), words) {
            let tag = matches!(before, Some('<' | ':'));
            if name.starts_with('-')
                || (after.starts_with('>') && (tag || opened.contains(name)))
                || assigned(after, before == Some('$'), graphql)
            {
                return true;
            }
            // `<password type="t">x</password>` is known by its closing name.
            if tag && after.starts_with(char::is_whitespace) {
                opened.insert(name);
            }
        }
        before = name.chars().next_back();
        rest = after;
    }
    false
}

fn assigned(after: &str, variable: bool, graphql: bool) -> bool {
    let mut after = after;
    for skipped in 0.. {
        after = after.trim_start_matches(|c: char| {
            c.is_whitespace() || matches!(c, '\\' | '"' | '\'' | ']' | '+')
        });
        // `password[]=x`, `password[current]=x`. An opening bracket ends the
        // search, or a run of them would be read again for every name.
        let Some(inner) = after.strip_prefix('[') else {
            break;
        };
        let Some(end) = inner.find(['[', ']']) else {
            return false;
        };
        if skipped == SUBSCRIPTS_MAX {
            return true;
        }
        after = inner.get(end..).unwrap_or_default();
    }
    let Some(value) = after.strip_prefix(['=', ':', '\u{ff1a}', '\u{ff1d}']) else {
        return false;
    };
    if !graphql {
        return true;
    }
    let value = value.trim_start();
    if variable {
        // `$password: String!` holds no value, a default does.
        return value
            .trim_start_matches(|c: char| name_char(c) || "[]!".contains(c) || c.is_whitespace())
            .starts_with('=');
    }
    !value.starts_with('$')
}

/// The type of the operation called `name`, when the document defines it once.
pub(super) fn operation_type(document: &str, name: &str) -> Option<&'static str> {
    let mut found = None;
    let mut kind = None;
    let mut depth = 0_usize;
    let mut rest = document;
    while let Some(c) = rest.chars().next() {
        let mut step = c.len_utf8();
        match c {
            '#' => step = rest.find(['\n', '\r']).unwrap_or(rest.len()),
            '"' => step = string(rest)?,
            '{' | '(' | '[' => {
                depth += 1;
                kind = None;
            }
            '}' | ')' | ']' => depth = depth.checked_sub(1)?,
            '@' | '$' => kind = None,
            _ if c.is_ascii_alphanumeric() || c == '_' => {
                step = rest
                    .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                    .unwrap_or(rest.len());
                let word = rest.get(..step)?;
                if depth == 0 {
                    if kind.is_some() && word == name && found.replace(kind?).is_some() {
                        return None;
                    }
                    kind = match (kind, word) {
                        (None, "query") => Some("query"),
                        (None, "mutation") => Some("mutation"),
                        (None, "subscription") => Some("subscription"),
                        _ => None,
                    };
                }
            }
            _ => {}
        }
        rest = rest.get(step..)?;
    }
    found.filter(|_| depth == 0)
}

/// The length of the string literal at the start of `text`.
fn string(text: &str) -> Option<usize> {
    if let Some(block) = text.strip_prefix("\"\"\"") {
        let mut from = 0;
        loop {
            let end = from + block.get(from..)?.find("\"\"\"")?;
            if !block.get(..end)?.ends_with('\\') {
                return Some(end + 6);
            }
            from = end + 3;
        }
    }
    let mut escaped = false;
    for (index, c) in text.char_indices().skip(1) {
        match c {
            _ if escaped => escaped = false,
            '\\' => escaped = true,
            '"' => return Some(index + 1),
            _ => {}
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_field_inside_a_value_is_a_secret_wherever_its_name_is_written() {
        for text in [
            r#"{"a":[{"b":{"password":"x"}}]}"#,
            r#"{"pass\u0077ord":"x"}"#,
            r#"{"a":"{\"password\":\"x\"}"}"#,
            r#"{"password":"x""#,
            r#"{"a":{"password":"x"},"a":1}"#,
            r#"{"a":{"pass\u0077ord":"x"},"a":1}"#,
            r#"prefix {\"password\": \"x\"}"#,
            r#"mutation { login(name: "a", password: "x") { id } }"#,
            r#"mutation L($password: String = "x") { login(password: $password) { id } }"#,
            "password=x&next=1",
            "/login?next=1&password=x",
            "/login?user[password]=x",
            "user%5Bpassword%5D=x",
            "/login?password[]=x",
            "/login?user[password][]=x",
            "password[0]=x",
            "password[current]=x",
            "password%5B%5D=x",
            "password[a][b][c][d][e][f][g][h][i][j]=x",
            "password+=+x",
            "next=%2Flogin%3Fpassword%3Dx",
            "next=%252Flogin%253Fpassword%253Dx",
            "<login><password>x</password></login>",
            r#"<password type="text">x</password>"#,
            r#"<login user="a" password="x"/>"#,
            "&quot;password&quot;: &quot;x&quot;",
            "A=1\nPASSWORD=x",
            "host=db user=a password=x",
            "Server=db; Password=x",
            "password: x\nuser: a",
            "curl --password=x",
            "curl --password x",
            "'password' => 'x'",
            "{password: 'x'}",
            "{password: $x}",
        ] {
            assert!(holds_secret(text, &[]), "{text}");
        }
        for text in [
            "mutation L($password: String!) { login(password: $password) { id } }",
            "I forgot my password again",
            "a <pin the note>",
            "<input type=password name=q>",
            "see password [1] and [2]",
            r#"{"title":"Q3 plan","note":"100% \\user"}"#,
            "admin' AND 1=1",
            "",
        ] {
            assert!(!holds_secret(text, &[]), "{text}");
        }
        assert!(holds_secret(r#"{"badge":"x"}"#, &["badge".into()]));
    }

    #[test]
    fn a_body_sized_text_is_read_in_one_pass() {
        // Work that grew with the square of the length took 13 s in release.
        let started = std::time::Instant::now();
        for part in [
            "<pin ", "pin[", "[pin]", "pin ", "pin\"", "$pin ", "<pin a>",
        ] {
            let text = part.repeat(1024 * 1024 / part.len());
            holds_secret(&text, &[]);
        }
        let taken = started.elapsed();
        assert!(taken.as_secs() < 30, "{taken:?}");
    }

    #[test]
    fn the_selected_graphql_operation_decides_the_type() {
        let two = r#"query R { a(q: "mutation Up {") } # mutation Up
            fragment F on T { id } mutation Up($x: ID = "}") @d { b }"#;
        assert_eq!(operation_type(two, "Up"), Some("mutation"));
        assert_eq!(operation_type(two, "R"), Some("query"));
        assert_eq!(operation_type(two, "F"), None);
        assert_eq!(operation_type("{ a }", "Up"), None);
        assert_eq!(
            operation_type("query Up { a } mutation Up { b }", "Up"),
            None
        );
        assert_eq!(operation_type("mutation Up { b", "Up"), None);
        assert_eq!(
            operation_type(r#"mutation Up { b(t: """a \""" } """) }"#, "Up"),
            Some("mutation")
        );
    }
}
