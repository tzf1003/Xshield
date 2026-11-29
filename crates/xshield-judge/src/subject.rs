//! Who a reissued credential belongs to, when it is a JSON Web Token (docs/01 section 1.2).
//!
//! Only the claims `sub` and `iss` are read, from the payload segment, to tell a token for another
//! subject from a refreshed one. The signature and `exp` are not checked: this decides whether two
//! credentials are one session, never whether a credential is genuine. Nothing read here is kept.

/// Longest token read; a longer credential is not treated as a token.
const TOKEN_BYTES_MAX: usize = 8 * 1024;

/// The claims of a token that name its subject.
#[derive(Debug, PartialEq, Eq)]
struct Claims {
    sub: String,
    iss: Option<String>,
}

/// Whether `old` and `new` are tokens for different subjects: both are tokens with a `sub`, and the
/// `sub` differs, or it is the same and both name an `iss` and the `iss` differs. `false` when either
/// is not a token or has no `sub`.
#[must_use]
pub fn differs(old: &str, new: &str) -> bool {
    let (Some(old), Some(new)) = (claims(old), claims(new)) else {
        return false;
    };
    if old.sub != new.sub {
        return true;
    }
    matches!((&old.iss, &new.iss), (Some(a), Some(b)) if a != b)
}

fn claims(token: &str) -> Option<Claims> {
    if token.len() > TOKEN_BYTES_MAX {
        return None;
    }
    let mut parts = token.split('.');
    let (header, payload, signature) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some()
        || [header, payload, signature]
            .iter()
            .any(|part| part.is_empty())
    {
        return None;
    }
    if !token
        .bytes()
        .all(|byte| byte == b'.' || byte == b'-' || byte == b'_' || byte.is_ascii_alphanumeric())
    {
        return None;
    }
    let bytes = decode_base64url(payload)?;
    let serde_json::Value::Object(object) =
        serde_json::from_slice::<serde_json::Value>(&bytes).ok()?
    else {
        return None;
    };
    let sub = match object.get("sub")? {
        serde_json::Value::String(text) => text.clone(),
        serde_json::Value::Number(number) => number.to_string(),
        _ => return None,
    };
    let iss = match object.get("iss") {
        Some(serde_json::Value::String(text)) => Some(text.clone()),
        _ => None,
    };
    Some(Claims { sub, iss })
}

/// Decodes unpadded base64url; `None` for any other character or a length no encoding has.
fn decode_base64url(text: &str) -> Option<Vec<u8>> {
    if text.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    let mut bits: u32 = 0;
    let mut count = 0_u32;
    for byte in text.bytes() {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        };
        bits = (bits << 6) | u32::from(value);
        count += 6;
        if count >= 8 {
            count -= 8;
            out.push(u8::try_from((bits >> count) & 0xFF).ok()?);
        }
    }
    Some(out)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn encode(bytes: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let mut word = 0_u32;
            for (index, byte) in chunk.iter().enumerate() {
                word |= u32::from(*byte) << (16 - 8 * index);
            }
            for index in 0..=chunk.len() {
                out.push(char::from(
                    TABLE[((word >> (18 - 6 * index)) & 63) as usize],
                ));
            }
        }
        out
    }

    /// A token built at test time, so no token literal sits in the source.
    pub(crate) fn token(payload: &str) -> String {
        format!(
            "{}.{}.{}",
            encode(br#"{"alg":"none"}"#),
            encode(payload.as_bytes()),
            "c2ln"
        )
    }

    #[test]
    fn the_same_subject_is_one_session() {
        let a = token(r#"{"sub":"u1","iss":"idp","iat":1}"#);
        let b = token(r#"{"sub":"u1","iss":"idp","iat":2}"#);
        assert!(!differs(&a, &b));
    }

    #[test]
    fn another_subject_differs() {
        assert!(differs(
            &token(r#"{"sub":"u1"}"#),
            &token(r#"{"sub":"u2"}"#)
        ));
    }

    #[test]
    fn a_number_subject_compares_as_text() {
        assert!(!differs(&token(r#"{"sub":7}"#), &token(r#"{"sub":"7"}"#)));
        assert!(differs(&token(r#"{"sub":7}"#), &token(r#"{"sub":8}"#)));
    }

    #[test]
    fn the_same_subject_from_another_issuer_differs_only_when_both_name_one() {
        let a = token(r#"{"sub":"u1","iss":"a"}"#);
        let b = token(r#"{"sub":"u1","iss":"b"}"#);
        let c = token(r#"{"sub":"u1"}"#);
        assert!(differs(&a, &b));
        assert!(!differs(&a, &c));
    }

    #[test]
    fn a_pair_where_one_is_not_a_token_never_differs() {
        let a = token(r#"{"sub":"u1"}"#);
        assert!(!differs(&a, "opaque-session-value-1234"));
        assert!(!differs("opaque-session-value-1234", &a));
    }

    #[test]
    fn a_malformed_token_is_not_read() {
        let good = token(r#"{"sub":"u1"}"#);
        let other = token(r#"{"sub":"u2"}"#);
        // Two segments, four segments, an empty segment, a character outside the alphabet.
        let two = other
            .rsplit_once('.')
            .map(|(head, _)| head.to_owned())
            .unwrap_or_default();
        assert!(!differs(&good, &two));
        assert!(!differs(&good, &format!("{other}.x")));
        assert!(!differs(&good, &other.replace(".c2ln", ".")));
        assert!(!differs(&good, &other.replace(".c2ln", ".c2+n")));
        // A payload that is not a JSON object, or has no sub, or a sub of another type.
        assert!(!differs(&good, &token("[1]")));
        assert!(!differs(&good, &token("{}")));
        assert!(!differs(&good, &token(r#"{"sub":true}"#)));
        assert!(!differs(&good, &token(r#"{"sub":{"a":1}}"#)));
    }

    #[test]
    fn a_token_over_the_limit_is_not_read() {
        let good = token(r#"{"sub":"u1"}"#);
        let big = token(&format!(
            r#"{{"sub":"u2","pad":"{}"}}"#,
            "x".repeat(TOKEN_BYTES_MAX)
        ));
        assert!(big.len() > TOKEN_BYTES_MAX);
        assert!(!differs(&good, &big));
    }

    #[test]
    fn base64url_decodes_unpadded_text_and_refuses_the_rest() {
        assert_eq!(decode_base64url("TWFu"), Some(b"Man".to_vec()));
        assert_eq!(decode_base64url("TWE"), Some(b"Ma".to_vec()));
        assert_eq!(decode_base64url("TQ"), Some(b"M".to_vec()));
        assert_eq!(decode_base64url("T"), None);
        assert_eq!(decode_base64url("TW+u"), None);
        assert_eq!(decode_base64url("TQ=="), None);
    }
}
