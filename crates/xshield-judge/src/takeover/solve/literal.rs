//! The texts that a recipe holds in quotes. No recipe holds a secret: an IV that shares bytes
//! with one is a secret itself, and a recipe that would still show one is not written.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value};
use xshield_core::hex::decode_hex;
use zeroize::Zeroizing;

use super::super::crypto::base64_decode;
use super::eval::Secrets;

/// So many bytes in common are not there by chance.
const PIECE: usize = 8;

/// The bytes that a text can stand for: itself, and what it is the hex or the base64 of.
fn forms(text: &str) -> Vec<Zeroizing<Vec<u8>>> {
    let mut out = vec![Zeroizing::new(text.as_bytes().to_vec())];
    if !text.is_empty()
        && let Some(bytes) = decode_hex(text)
    {
        // Hex is the same in small and in capital letters.
        out.push(Zeroizing::new(text.to_ascii_lowercase().into_bytes()));
        out.push(Zeroizing::new(bytes));
    }
    if let Ok(bytes) = base64_decode(text.as_bytes()) {
        out.push(Zeroizing::new(bytes));
    }
    out
}

fn contains(all: &[u8], part: &[u8]) -> bool {
    !part.is_empty() && all.windows(part.len()).any(|window| window == part)
}

/// Whether some piece of one is in the other.
fn shares(a: &[Zeroizing<Vec<u8>>], b: &[Zeroizing<Vec<u8>>]) -> bool {
    a.iter()
        .any(|a| a.windows(PIECE).any(|p| b.iter().any(|b| contains(b, p))))
}

/// A text in quotes, `'…'` or `hex'…'`.
struct Quoted<'a> {
    /// Where the word it is in begins, as written: `iv=`, `iv=hex` or nothing.
    start: usize,
    end: usize,
    text: &'a str,
    hex: bool,
    iv: bool,
}

fn quoted(value: &str) -> Vec<Quoted<'_>> {
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(open) = value[from..].find('\'').map(|at| from + at) {
        let Some(close) = value[open + 1..].find('\'').map(|at| open + 1 + at) else {
            break;
        };
        from = close + 1;
        let before = &value[..open];
        let hex = before.ends_with("hex");
        let before = before.strip_suffix("hex").unwrap_or(before);
        let iv = before.ends_with(" iv=");
        let start = if iv { before.len() - "iv=".len() } else { open };
        out.push(Quoted {
            start,
            end: close + 1,
            text: &value[open + 1..close],
            hex,
            iv,
        });
    }
    out
}

/// The fixed texts of a value that is a template, `= …`.
fn fixed(value: &str) -> Vec<&str> {
    let Some(body) = value.strip_prefix("= ") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let (mut start, mut inside, mut quote) = (0, false, false);
    for (at, c) in body.char_indices() {
        match c {
            '\'' => quote = !quote,
            '{' if !inside && !quote => {
                out.push(&body[start..at]);
                inside = true;
            }
            '}' if inside && !quote => {
                inside = false;
                start = at + 1;
            }
            _ if !inside && body[at..].starts_with(" | ") => {
                out.push(&body[start..at]);
                return out;
            }
            _ => {}
        }
    }
    out.push(&body[start..]);
    out
}

/// All strings of a half.
fn strings<'a>(value: &'a Value, out: &mut Vec<&'a str>) {
    match value {
        Value::String(text) => out.push(text),
        Value::Array(items) => items.iter().for_each(|item| strings(item, out)),
        Value::Object(members) => members.values().for_each(|member| strings(member, out)),
        _ => {}
    }
}

/// The secrets that `names` are, as `(name, text)`.
fn held<'a>(
    secrets: &'a Secrets,
    names: &'a BTreeSet<String>,
) -> impl Iterator<Item = (&'a String, &'a Zeroizing<String>)> {
    secrets
        .texts
        .iter()
        .filter(|(name, _)| names.contains(*name))
}

/// Whether an IV written as this text shows something of a secret in `names`.
fn shows_iv(iv: &Quoted<'_>, secrets: &Secrets, names: &BTreeSet<String>) -> bool {
    let mine = forms(iv.text);
    held(secrets, names).any(|(_, secret)| {
        shares(&mine, &forms(secret))
            || (secret.len() < PIECE && mine.iter().any(|m| contains(m, secret.as_bytes())))
    })
}

/// A name for a `let` that is free in this half, or that says the same already.
fn let_name(lets: &Map<String, Value>, says: &str) -> String {
    let mut number = 1;
    loop {
        let name = if number == 1 {
            "iv".to_owned()
        } else {
            format!("iv{number}")
        };
        if lets
            .get(&name)
            .is_none_or(|value| value.as_str() == Some(says))
        {
            return name;
        }
        number += 1;
    }
}

/// Writes one value of a half with the IVs that show a secret taken out of it. The `let`s that it
/// needs for that go to `lets`.
fn hide(
    value: &str,
    secrets: &mut Secrets,
    names: &BTreeSet<String>,
    lets: &mut Map<String, Value>,
) -> Option<String> {
    let mut out = String::new();
    let mut done = 0;
    for found in quoted(value) {
        if !found.iv || !shows_iv(&found, secrets, names) {
            continue;
        }
        let word = if found.hex {
            // A secret that is these bytes already is named as it is.
            let bytes = decode_hex(found.text)
                .map(Zeroizing::new)
                .unwrap_or_default();
            let known = secrets
                .texts
                .iter()
                .find(|(_, text)| text.as_bytes() == bytes.as_slice())
                .map(|(name, _)| name.clone());
            if let Some(name) = known {
                format!("iv=secret:{name}")
            } else {
                let says = format!("= {{secret:{}}} | hex", secrets.name(found.text));
                let name = let_name(lets, &says);
                lets.insert(name.clone(), Value::String(says));
                format!("iv={name}")
            }
        } else {
            format!("iv=secret:{}", secrets.name(found.text))
        };
        out.push_str(&value[done..found.start]);
        out.push_str(&word);
        done = found.end;
    }
    (done > 0).then(|| out + &value[done..])
}

/// One pass over a half. `true` when something was rewritten.
fn hide_half(half: &mut Value, secrets: &mut Secrets, names: &BTreeSet<String>) -> bool {
    let Some(members) = half.as_object_mut() else {
        return false;
    };
    let mut lets: Map<String, Value> = members
        .get("let")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let mut changed: BTreeMap<(String, Option<String>), String> = BTreeMap::new();
    for (part, value) in members.iter() {
        match value {
            Value::String(text) => {
                if let Some(text) = hide(text, secrets, names, &mut lets) {
                    changed.insert((part.clone(), None), text);
                }
            }
            Value::Object(inner) => {
                for (name, value) in inner {
                    if let Some(text) = value.as_str()
                        && let Some(text) = hide(text, secrets, names, &mut lets)
                    {
                        changed.insert((part.clone(), Some(name.clone())), text);
                    }
                }
            }
            _ => {}
        }
    }
    if changed.is_empty() {
        return false;
    }
    if !lets.is_empty() {
        // The `let`s that were there are rewritten below, as every other value.
        let all = members
            .entry("let")
            .or_insert_with(|| Value::Object(Map::new()));
        if let Some(all) = all.as_object_mut() {
            for (name, value) in lets {
                all.entry(name).or_insert(value);
            }
        }
    }
    for ((part, name), text) in changed {
        let place = members.get_mut(&part);
        let place = match name {
            Some(name) => place.and_then(|value| value.get_mut(&name)),
            None => place,
        };
        if let Some(place) = place {
            *place = Value::String(text);
        }
    }
    true
}

/// Rewrites every IV of `recipes` that is written as a text and shares bytes with a secret of
/// `known` or one that `recipes` name, so that it names a secret too.
pub(super) fn hide_ivs(
    recipes: &mut [Value],
    secrets: &mut Secrets,
    known: &BTreeSet<String>,
    references: impl Fn(&[Value]) -> Vec<String>,
) {
    loop {
        // An IV that became a secret is one that the next may share bytes with.
        let mut names = known.clone();
        names.extend(references(recipes));
        let mut changed = false;
        for recipe in recipes.iter_mut() {
            for part in ["request", "response"] {
                if let Some(half) = recipe.get_mut(part) {
                    changed |= hide_half(half, secrets, &names);
                }
            }
        }
        if !changed {
            return;
        }
    }
}

/// Whether a text that the recipe holds, in quotes or fixed in a template, shares bytes with a
/// secret of `names`.
pub(super) fn shows(recipe: &Value, secrets: &Secrets, names: &BTreeSet<String>) -> bool {
    let mut values = Vec::new();
    for part in ["request", "response"] {
        if let Some(half) = recipe.get(part) {
            strings(half, &mut values);
        }
    }
    let written: Vec<&str> = values
        .iter()
        .flat_map(|value| {
            quoted(value)
                .into_iter()
                .map(|found| found.text)
                .chain(fixed(value))
        })
        .filter(|text| text.len() >= PIECE)
        .collect();
    held(secrets, names)
        .filter(|(_, secret)| secret.len() >= PIECE)
        .any(|(_, secret)| {
            let secret = forms(secret);
            written.iter().any(|text| shares(&forms(text), &secret))
        })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use serde_json::{Value, json};
    use zeroize::Zeroizing;

    use super::shows;
    use crate::takeover::solve::eval::Secrets;

    fn held(text: &str) -> (Secrets, BTreeSet<String>) {
        let mut secrets = Secrets::default();
        secrets
            .texts
            .insert("s".to_owned(), Zeroizing::new(text.to_owned()));
        (secrets, BTreeSet::from(["s".to_owned()]))
    }

    fn recipe(data: &str) -> Value {
        json!({ "when": { "path": ["/*"] }, "request": { "data": data } })
    }

    #[test]
    fn a_secret_in_a_fixed_text_or_in_quotes_shows() {
        let (secrets, names) = held("Zq1-salt-of-the-site");
        for data in [
            "= {json:data}&Zq1-salt-of | md5",
            "= salt-of-the{json:data} | md5",
            "json:data | drop 'of-the-site'",
            "json:data | aes-ecb secret:s iv=hex'5a71312d73616c742d6f66'",
        ] {
            assert!(shows(&recipe(data), &secrets, &names), "{data}");
        }
        for data in [
            "= id={json:id}&name={json:name}&key={secret:s} | md5",
            "json:data | drop 'Bearer ' | aes-ecb secret:s",
            "json:data | part 0/2 '.'",
        ] {
            assert!(!shows(&recipe(data), &secrets, &names), "{data}");
        }
    }
}
