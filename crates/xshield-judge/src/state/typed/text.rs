//! Reads the structure inside one request value: fields the extractor did not
//! visit on their own, and the operations of a GraphQL document.
use serde_json::Value;

use super::super::business_secret;

/// Strings may hold further documents. Deeper ones count as unread.
const NESTING_MAX: usize = 4;

/// Whether the text carries a secret field that name checks on the value's own
/// location cannot see, or an aggregate whose fields cannot be read.
pub(super) fn holds_secret(text: &str, words: &[String]) -> bool {
    nested(text, words, 0)
}

fn nested(text: &str, words: &[String], depth: usize) -> bool {
    let start = text.trim_start();
    let aggregate = start.starts_with(['{', '[', '"']);
    if aggregate && let Ok(value) = serde_json::from_str::<Value>(text) {
        // A string that reads as a bare JSON string is one more layer.
        return depth >= NESTING_MAX || member(&value, words, depth);
    }
    // An unreadable JSON document can spell a name with escapes.
    (aggregate && text.contains("\\u")) || labelled(text, words)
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

/// A name followed by its value: `"password": x`, `login(password: "x")`,
/// `?password=x` or `<password>x`. A plain sentence or a SQL comparison is not one.
fn labelled(text: &str, words: &[String]) -> bool {
    // Braces make bare names fields: GraphQL, or JSON with unquoted names.
    let braces = text.contains('{');
    let mut rest = text;
    let mut before = None;
    while let Some(start) = rest.find(name_char) {
        if let Some(c) = rest.get(..start).and_then(|s| s.chars().next_back()) {
            before = Some(c);
        }
        let tail = rest.get(start..).unwrap_or_default();
        let end = tail.find(|c| !name_char(c)).unwrap_or(tail.len());
        let (name, after) = tail.split_at(end);
        if business_secret(name, words) && assigned(before, after, braces) {
            return true;
        }
        before = name.chars().next_back();
        rest = after;
    }
    false
}

fn assigned(before: Option<char>, after: &str, braces: bool) -> bool {
    let quoted = matches!(before, Some('"' | '\''));
    let next = after
        .trim_start_matches(['\\', '"', '\''])
        .trim_start()
        .chars()
        .next();
    match before {
        // A GraphQL variable: `$password: String!` holds no value, a default does.
        Some('$') => after
            .trim_start()
            .strip_prefix(':')
            .map(|kind| kind.trim_start_matches(|c: char| name_char(c) || "[]! \t\r\n".contains(c)))
            .is_some_and(|rest| rest.starts_with('=')),
        Some('<' | ':') if after.starts_with(['>', ' ']) => true,
        None | Some('?' | '&' | ';' | '#') if next == Some('=') => true,
        _ if quoted => next == Some(':'),
        _ if braces && next == Some(':') => !after
            .trim_start()
            .trim_start_matches(':')
            .trim_start()
            .starts_with('$'),
        _ => false,
    }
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
            r#"prefix {\"password\": \"x\"}"#,
            r#"mutation { login(name: "a", password: "x") { id } }"#,
            r#"mutation L($password: String = "x") { login(password: $password) { id } }"#,
            "password=x&next=1",
            "/login?next=1&password=x",
            "<login><password>x</password></login>",
            "{password: 'x'}",
        ] {
            assert!(holds_secret(text, &[]), "{text}");
        }
        for text in [
            "mutation L($password: String!) { login(password: $password) { id } }",
            "' OR password='a' --",
            "Please reset my password: it is late",
            r#"{"title":"Q3 plan"}"#,
            "admin' AND 1=1",
            "",
        ] {
            assert!(!holds_secret(text, &[]), "{text}");
        }
        assert!(holds_secret(r#"{"badge":"x"}"#, &["badge".into()]));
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
