//! Which last words of an address name a function, and which may be a code.

/// Whether a name such as `setDischarged` begins with a change.
pub(super) fn changes(word: &str) -> bool {
    let end = word
        .find(|c: char| c.is_ascii_uppercase() || matches!(c, '-' | '_'))
        .unwrap_or(word.len());
    end < word.len()
        && matches!(
            &word[..end],
            "set"
                | "mark"
                | "toggle"
                | "change"
                | "reset"
                | "enable"
                | "disable"
                | "cancel"
                | "assign"
                | "send"
                | "do"
                | "clear"
                | "clean"
                | "purge"
                | "flush"
                | "sync"
                | "rebuild"
                | "restart"
        )
}

/// Whether a word below a site, such as `clear`, `purge` or `logout_all`, runs
/// something. A link in a parameter needs no record to do harm.
pub(super) fn commands(word: &str) -> bool {
    use crate::business::{Action, operation};
    let first = word.split(['-', '_']).next().unwrap_or_default();
    changes(word)
        || changes(&format!("{}_", first.to_ascii_lowercase()))
        || matches!(
            first.to_ascii_lowercase().as_str(),
            "logout" | "shutdown" | "stop" | "drop" | "truncate" | "empty" | "wipe"
        )
        || matches!(operation(word), Some(Action::Delete | Action::Approve))
}

/// What the name of an interface says about a request that may only read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Reads {
    No,
    /// `getAndLock`
    AndMore,
    /// `info` and `page` may also take what they then store.
    Perhaps,
    Yes,
}

/// Whether a name such as `queryPage`, `getList` or `tree` says that it only
/// reads. Many applications ask by POST.
pub(super) fn reads(last: &str) -> Reads {
    const FIRST: &str = "get query find select load fetch list search count page show";
    const LAST: &str = "list tree treeselect statistics statistic stats query search";
    const NOUNS: &str = "page option options count info detail details dict all";
    // Any of these says that something else is done as well.
    const ACTS: &str = "add create new insert save update edit modify change set put delete del \
        remove drop clear clean purge cancel submit approve audit reject pass confirm send sync \
        import export download upload push publish enable disable start stop open close lock \
        unlock reset assign bind unbind move copy merge transfer discharge admit pay refund \
        charge sign finish complete handle process execute run do mark batch generate print \
        register revoke restore void toggle";
    let listed = |words: &str, word: &str| words.split_ascii_whitespace().any(|own| own == word);
    let (last, kind) = last.split_once('.').unwrap_or((last, ""));
    // `PatientList.aspx` is a page, and its buttons send it to itself.
    if ["aspx", "asp", "jsp", "php"].contains(&kind.to_ascii_lowercase().as_str()) {
        return Reads::No;
    }
    let mut words = vec![String::new()];
    let mut lower = false;
    for c in last.chars() {
        if c.is_ascii_uppercase() && lower || !c.is_ascii_alphanumeric() {
            words.push(String::new());
        }
        lower = c.is_ascii_lowercase();
        if let Some(word) = words.last_mut().filter(|_| c.is_ascii_alphanumeric()) {
            word.push(c.to_ascii_lowercase());
        }
    }
    words.retain(|word| !word.is_empty());
    let (Some(first), Some(end)) = (words.first(), words.last()) else {
        return Reads::No;
    };
    if words.iter().any(|word| listed(ACTS, word)) {
        // `getProcessList` names a process.
        let more = words.iter().any(|word| word == "and");
        if more { Reads::AndMore } else { Reads::No }
    } else if listed(LAST, end) || words.len() > 1 && listed(FIRST, first) {
        Reads::Yes
    } else if listed(NOUNS, end) || listed(FIRST, first) {
        Reads::Perhaps
    } else {
        Reads::No
    }
}

/// Whether a word such as `servlet` names a program, which other fields tell
/// what to do.
pub(super) fn program(word: &str) -> bool {
    matches!(
        word,
        "action"
            | "admin"
            | "ajax"
            | "ashx"
            | "asp"
            | "aspx"
            | "cgi"
            | "controller"
            | "dispatcher"
            | "gateway"
            | "handler"
            | "index"
            | "jsp"
            | "main"
            | "php"
            | "servlet"
    )
}

/// Whether a person would read `unread-count` or `getInfo` as words. A short
/// random code without a digit, such as `kRbQ` or `MTAx`, is none.
pub(super) fn readable(word: &str) -> bool {
    const SHORT: [&str; 8] = ["By", "Id", "In", "No", "Of", "On", "Or", "To"];
    word.split(['-', '_', '.'])
        .filter(|part| !part.is_empty())
        .all(|part| {
            let upper = part.bytes().filter(u8::is_ascii_uppercase).count();
            if upper == part.len() {
                return part.len() <= 4 || spoken(part);
            }
            let mut parts = Vec::new();
            let mut from = 0;
            for (at, _) in part.match_indices(|c: char| c.is_ascii_uppercase()) {
                parts.extend(part.get(from..at).filter(|p| !p.is_empty()));
                from = at;
            }
            parts.extend(part.get(from..));
            let first = parts.first().map_or(0, |p| p.len());
            (parts.len() == 1 || first >= 2)
                && parts
                    .iter()
                    .skip(1)
                    .all(|p| p.len() >= 3 || SHORT.contains(p))
                && parts.into_iter().all(spoken)
        })
}

/// No word has four consonants and no vowel, or goes on for ever.
fn spoken(part: &str) -> bool {
    let vowel = |c: char| "aeiouy".contains(c.to_ascii_lowercase());
    !part.is_ascii() || part.len() <= 20 && (part.len() <= 3 || part.contains(vowel))
}

/// Whether the last word of an address says that something new comes from it,
/// besides the words that `Action` knows.
pub(super) fn creates(last: &str) -> bool {
    let mut word = String::new();
    let mut lower = false;
    for c in last.chars().chain([' ']) {
        if !c.is_ascii_alphabetic() || c.is_ascii_uppercase() && lower {
            if matches!(
                word.as_str(),
                "import" | "register" | "signup" | "token" | "upload"
            ) {
                return true;
            }
            word.clear();
        }
        if c.is_ascii_alphabetic() {
            word.push(c.to_ascii_lowercase());
        }
        lower = c.is_ascii_lowercase();
    }
    false
}

/// Whether an address renews a login: `/api/auth/refresh`. `/contract/renew`
/// renews something else.
pub(super) fn renews(path: &str) -> bool {
    crate::engine::renews_token(path)
        && path.split('/').any(|part| {
            matches!(
                part.to_ascii_lowercase().as_str(),
                "auth" | "authentication" | "oauth" | "oauth2" | "oidc" | "session" | "sso"
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_without_a_digit_are_no_words() {
        for word in [
            "unread-count",
            "getInfo",
            "presets",
            "sso",
            "API",
            "side_menu",
            "myTodos",
            "note-c",
            "queryByPage",
        ] {
            assert!(readable(word), "{word}");
        }
        for word in ["kRbQ", "MTAx", "qzkwhfpt", "aBcDeF", "NzdfKxPq"] {
            assert!(!readable(word), "{word}");
        }
        assert!(changes("setDischarged") && changes("mark-read"));
        assert!(!changes("settings") && !changes("getState") && !changes("set"));
    }
}
