//! A closed login form describes the entry request only. The normal
//! operation, model, issuance and response learning checks still apply.
use super::{
    ExtractedRequest, Privacy, RequestEvidence, RequestFacts, RequestValue, carries_credential,
    kind, leaf, operation,
};

/// Whether the administrator registered exactly this address, and its path says
/// that it opens or renews a login: `/auth/login`, `/sso/callback`.
pub(super) fn opens(
    entry: &str,
    path: &str,
    req: &RequestFacts<'_>,
    values: &ExtractedRequest,
) -> bool {
    let (_, registered) = entry.split_once(' ').unwrap_or(("", entry));
    registered == path
        && req.method_overrides.is_empty()
        // That form has a closed description of its own.
        && !values.values.iter().any(|value| value.at == "body.form_id")
        && path.split('/').any(|part| {
            let part = part.to_ascii_lowercase().replace(['-', '_'], "");
            matches!(
                part.as_str(),
                "login"
                    | "logon"
                    | "signin"
                    | "register"
                    | "signup"
                    | "sso"
                    | "cas"
                    | "saml"
                    | "oauth"
                    | "oauth2"
                    | "oidc"
                    | "token"
                    | "refresh"
                    | "refreshtoken"
            )
        })
}

/// Whether an entry is where a person signs in, with or without a password: a
/// code sent by text message, or the way back from single sign-on. Renewing a
/// token is not.
pub(crate) fn signs_in(method: &str, path: &str) -> bool {
    path.split('/').any(|part| {
        let part = part.to_ascii_lowercase().replace(['-', '_'], "");
        match part.as_str() {
            "login" | "logon" | "signin" => method == "POST",
            "acs" | "callback" | "cas" | "saml" => true,
            _ => false,
        }
    })
}

impl RequestEvidence<'_> {
    pub(super) fn login_controls(
        &self,
        req: &RequestFacts<'_>,
        values: &ExtractedRequest,
        guard: &Privacy<'_>,
    ) -> bool {
        !self.input.incomplete
            && !self.prefetch
            && self.report.is_none()
            && self.input.hook == "missing"
            && matches(req, values, guard)
    }

    pub(super) fn read_login_field(&mut self, value: &RequestValue, complete: bool) -> bool {
        match value.at.as_str() {
            "body.name" => return complete,
            "body.pass" => {
                self.input.incomplete |= !complete;
                return true;
            }
            "body.form_id" | "body.form_build_id" if complete => {
                // Preserve keyed echo filtering and any matching object in the current session.
                self.hint(&value.value, kind(self.key, leaf(&value.at)));
            }
            "body.form_id" | "body.form_build_id" | "body.op" => {
                // An incomplete submission still goes through ordinary object and verb checks.
                self.input.incomplete |= !complete;
            }
            _ => return false,
        }
        complete
    }
}

fn matches(req: &RequestFacts<'_>, values: &ExtractedRequest, guard: &Privacy<'_>) -> bool {
    if req.query.is_some()
        || !req.method_overrides.is_empty()
        || !guard.site.strict_entries()
        || req
            .route
            .is_some_and(|r| r.entry_path() != Some(req.path) || r.api().is_some())
        || req
            .path
            .split('/')
            .any(|part| operation(part).is_some() || part.bytes().any(|b| b.is_ascii_digit()))
        || req.content_type.is_some_and(|ty| ty.contains(';'))
        || req
            .headers
            .iter()
            .filter(|(key, _)| key.eq_ignore_ascii_case("content-type"))
            .count()
            > 1
        || req.body.len() > 64 * 1024
    {
        return false;
    }
    let Ok(body) = std::str::from_utf8(req.body) else {
        return false;
    };
    // Check the wire alongside the decoded values. Empty pairs can disappear
    // during extraction and a decoded name alone cannot prove its spelling.
    let mut fields = ["name", "pass", "op", "form_id", "form_build_id"];
    let mut decoded = values.values.iter().filter(|v| v.at.starts_with("body."));
    for pair in body.split('&') {
        let (Some((name, raw)), Some(value)) = (pair.split_once('='), decoded.next()) else {
            return false;
        };
        let Some(slot) = fields.iter_mut().find(|field| **field == name) else {
            return false;
        };
        if name.is_empty()
            || value.at.strip_prefix("body.") != Some(name)
            || (name != "pass" && !guard.visible(&value.at))
            || carries_credential(&value.value, guard.credential)
        {
            return false;
        }
        *slot = "";
        let valid = match name {
            "name" | "pass" => valid_input(raw, &value.value),
            "op" => matches!(raw, "Log+in" | "Log%20in") && value.value == "Log in",
            "form_id" => raw == "user_login_form" && raw == value.value,
            "form_build_id" => raw == value.value && valid_build_id(raw),
            _ => false,
        };
        if !valid {
            return false;
        }
    }
    decoded.next().is_none() && fields.iter().all(|field| field.is_empty())
}

// For 32 bytes in unpadded base64url the final digit has two zero padding bits.
pub(in crate::business) fn valid_build_id(raw: &str) -> bool {
    let Some(id) = raw.strip_prefix("form-") else {
        return false;
    };
    id.len() == 43
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        && id.ends_with([
            'A', 'E', 'I', 'M', 'Q', 'U', 'Y', 'c', 'g', 'k', 'o', 's', 'w', '0', '4', '8',
        ])
}

fn valid_input(raw: &str, decoded: &str) -> bool {
    if decoded.trim().is_empty()
        || decoded.contains('\u{fffd}')
        || decoded.chars().any(char::is_control)
    {
        return false;
    }
    let mut bytes = raw.bytes();
    while let Some(b) = bytes.next() {
        if b == b'%' {
            if !bytes.next().is_some_and(|c| c.is_ascii_hexdigit())
                || !bytes.next().is_some_and(|c| c.is_ascii_hexdigit())
            {
                return false;
            }
        } else if !b.is_ascii_alphanumeric() && !b"*-._+".contains(&b) {
            return false;
        }
    }
    true
}
