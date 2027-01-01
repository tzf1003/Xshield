//! Bodies that the application encrypted itself. Neither the operation nor
//! the object is readable, so such a request must not pass for a known one.
use crate::values::RequestValue;

/// Whether the body holds ciphertext and nothing else that says what it does.
pub(crate) fn sealed_body(values: &[RequestValue]) -> bool {
    let mut found = false;
    for value in values {
        let Some(at) = value.at.strip_prefix("body") else {
            continue;
        };
        if at.ends_with("#name") {
            continue;
        }
        let name = at.rsplit(['.', ']']).next().unwrap_or_default();
        let name: String = name
            .chars()
            .filter(char::is_ascii_alphanumeric)
            .map(|c| c.to_ascii_lowercase())
            .collect();
        let text = value.value.as_str();
        if ciphertext(&name, text) {
            found = true;
        } else if !(envelope(&name)
            || matches!(text, "" | "true" | "false" | "null")
            || text.bytes().all(|b| b.is_ascii_digit() || b == b'.'))
        {
            return false;
        }
    }
    found
}

fn ciphertext(name: &str, text: &str) -> bool {
    let carrier = matches!(
        name,
        "" | "data"
            | "body"
            | "payload"
            | "content"
            | "params"
            | "request"
            | "cipher"
            | "ciphertext"
            | "encrypt"
            | "encrypted"
            | "encryptdata"
            | "encrypteddata"
            | "encdata"
    );
    let any = |test: fn(&u8) -> bool| text.as_bytes().iter().any(test);
    if text.bytes().all(|b| b.is_ascii_hexdigit()) {
        // Shorter ones are identifiers and digests.
        return text.len().is_multiple_of(32) && text.len() >= if carrier { 32 } else { 256 };
    }
    let plain = text.trim_end_matches('=');
    text.len() - plain.len() <= 2
        && plain
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+/-_.".contains(&b))
        && any(u8::is_ascii_uppercase)
        && any(u8::is_ascii_lowercase)
        && any(|b| b.is_ascii_digit() || b"+/=".contains(b))
        && text.len() >= if carrier { 16 } else { 64 }
}

/// Fields that accompany ciphertext without explaining it.
fn envelope(name: &str) -> bool {
    matches!(
        name,
        "sign"
            | "signature"
            | "signtype"
            | "timestamp"
            | "nonce"
            | "noncestr"
            | "iv"
            | "key"
            | "aeskey"
            | "encryptkey"
            | "encryptedkey"
            | "tag"
            | "alg"
            | "appid"
            | "version"
            | "requestid"
    )
}
