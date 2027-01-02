//! Reads that may do more than read. Older systems change data by GET, such
//! as `/patients/103/discharge` or `patient.do?act=void&id=103`, and no list of
//! words knows them all.
use super::request::{filters, routed};
use super::{Action, Digest16, id_field, identifier, kind, kind_words};
use crate::context::ContextKey;
use crate::engine::RequestFacts;
use crate::values::percent_decode;
use xshield_core::context::SiteSpec;

/// Words below a record, or in the name of a function, that show something.
const SHOWS: &str = "\
    activity all api app attachment avatar body by child children comment content \
    count data detail diff document file find for full history icon id image index \
    info io item json list load log me member meta metadata my note of options \
    overview page parent pdf photo picture preview print profile query raw record \
    report rest revision search select socket source stat statistic stats status \
    summary table thumbnail timeline tree version web with xml";
/// Parameters that only choose how something is shown.
const ARRANGES: &str = "\
    after before boolfilterlist cache callback columns cursor depth dir direction eio embed end \
    expand fields filter filters format from height include includes key keyword \
    keywords lang language limit locale maxsize nocache nonce offset order orderby page \
    pageno pagenum pagesize per perpage populate primaryfilter q quality query rand random \
    relations s search select since size skip sort sortby start t tab take term \
    textfilter theme time timestamp timezone to transport ts tz until v ver version view \
    width with";

/// What a link or a GET says besides the record it names.
#[derive(Debug, Clone, Default)]
pub(super) struct Beyond {
    /// Words that are harmless if the site has rows called so.
    /// `/patients/901/notes` reads, `/patients/901/discharge` may do anything.
    words: Vec<Digest16>,
    changes: bool,
    /// What says that it changes something, in the words of the address. A
    /// request that sent the same words made the page say so.
    tells: Vec<Digest16>,
    /// The page's own code asked for it, or the origin leads there in reply
    /// to a change that this login made.
    pub shown: bool,
    /// The address ends in a command such as `clear-old-records`.
    pub command: bool,
}

impl Beyond {
    /// `coded` tells that the last word names a record, as `/patients/kRbQ`.
    pub(super) fn read(
        key: &ContextKey,
        site: &SiteSpec,
        req: &RequestFacts<'_>,
        scripted: Option<bool>,
        coded: bool,
    ) -> Self {
        Self {
            shown: by_page(req, scripted),
            ..Self::address(
                key,
                site.below_home(req.path),
                req.query.unwrap_or_default(),
                coded,
            )
        }
    }

    pub(super) fn link(key: &ContextKey, site: &SiteSpec, method: &str, url: &str) -> Self {
        let url = url
            .split('#')
            .next()
            .unwrap_or_default()
            .replace("&amp;", "&");
        let (path, query) = url.split_once('?').unwrap_or((&url, ""));
        let mut found = Self::address(key, site.below_home(path), query, false);
        found.changes |= method != "GET";
        for whole in [path, &url] {
            found.tells.extend(tell(key, &percent_decode(whole, false)));
        }
        found
    }

    /// The same for a value that a form holds.
    pub(super) fn value(&mut self, key: &ContextKey, name: &str, value: &str) {
        if telling(name, value) {
            self.changes = true;
            self.tells.extend(tell(key, value));
        }
    }

    /// Whether a request that said these words made the page say them.
    pub(super) fn repeats(&self, said: impl Fn(&Digest16) -> bool) -> bool {
        self.tells.iter().any(said)
    }

    fn words(key: &ContextKey, path: &str, coded: bool) -> Self {
        let mut found = Self::default();
        // `/issues/1,2` names two.
        let numbered = |word: &str| {
            word.split(',').all(identifier) && word.bytes().any(|b| b.is_ascii_digit())
        };
        let parts: Vec<_> = (path.split('/'))
            .filter(|part| !part.is_empty())
            .map(|part| percent_decode(part, false))
            .collect();
        let record = |at: usize| {
            coded && at + 1 == parts.len()
                || (parts.get(at)).is_some_and(|part| numbered(part) && !version(part))
        };
        let plain = |at: usize| {
            parts.get(at).is_none_or(|word| {
                let word = word.to_ascii_lowercase();
                version(&word) || listed(SHOWS, &word)
            })
        };
        let plural = |word: &String| word.ends_with('s') && !word.ends_with("ss");
        // The word before a record, and what follows it. Without a record in
        // the path the last word says what is done to the one in the query.
        let from = match (0..parts.len()).find(|at| record(*at)) {
            // `/patients/103` and `/api/patient/103` say nothing else.
            Some(at) if at < 2 || plain(at - 2) || parts.get(at - 1).is_some_and(plural) => at,
            Some(at) => at - 1,
            None => parts.len().saturating_sub(1),
        };
        for (at, part) in parts.iter().enumerate() {
            let verb = Action::parse(&part.to_ascii_lowercase());
            found.changes |= verb.is_some_and(|verb| verb != Action::View);
            if at >= from && !record(at) {
                found.word(key, part.split('.').next().unwrap_or_default());
            }
        }
        found
    }

    fn address(key: &ContextKey, path: &str, query: &str, coded: bool) -> Self {
        let mut found = Self::words(key, path, coded);
        for own in routed::nested(query) {
            let mut inner = Self::words(key, &own.path, false);
            for (name, value) in own.parameters() {
                inner.value(key, name, value);
            }
            found.words.extend(inner.words);
            found.tells.extend(inner.tells);
            found.changes |= inner.changes;
        }
        for pair in query.split('&') {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            found.value(
                key,
                &percent_decode(name, true),
                &percent_decode(value, true),
            );
        }
        found
    }

    fn word(&mut self, key: &ContextKey, word: &str) {
        let words = kind_words(word);
        // `tf.aspx`
        self.changes |= words.is_empty() && !word.is_empty() && !listed(SHOWS, word);
        for word in words {
            let one = word.strip_suffix('s').unwrap_or(&word);
            let shows = listed(SHOWS, &word) || listed(SHOWS, one) || version(&word);
            if shows || Action::parse(&word) == Some(Action::View) {
                continue;
            }
            self.tells.extend(tell(key, &word));
            match kind(key, &word).filter(|_| Action::parse(&word).is_none()) {
                Some(kind) => self.words.push(kind),
                None => self.changes = true,
            }
        }
    }

    /// Whether it may change something, for a site with these kinds.
    pub(super) fn changes(&self, kinds: &super::Kinds) -> bool {
        self.changes || !self.words.iter().all(|word| kinds.contains(word))
    }

    /// Whether it says nothing that needs to be known.
    pub(super) fn plain(&self) -> bool {
        !self.changes && self.words.is_empty()
    }

    /// Keep the answer for a site with these kinds.
    pub(super) fn settle(&mut self, kinds: &super::Kinds) {
        self.changes = self.changes(kinds);
    }

    pub(super) fn doubtful(&self) -> bool {
        self.changes && !self.shown
    }
}

/// The key of a word, however it is written.
pub(super) fn tell(key: &ContextKey, text: &str) -> Option<Digest16> {
    (!text.is_empty()).then(|| key.mac("business.word", text.to_ascii_lowercase().as_bytes()))
}

/// Whether a parameter may choose what is done.
fn telling(name: &str, value: &str) -> bool {
    let plain = name
        .to_ascii_lowercase()
        .replace(['_', '-', '[', ']', '$'], "");
    let verb = Action::parse(&value.to_ascii_lowercase());
    !id_field(name) && !plain.is_empty() && !listed(ARRANGES, &plain) && !filters::narrows(name)
        || verb.is_some_and(|verb| verb != Action::View)
}

fn listed(words: &str, word: &str) -> bool {
    words.split(' ').any(|own| own == word)
}

fn version(word: &str) -> bool {
    super::fixed(word)
        || word
            .strip_prefix('v')
            .is_some_and(|rest| rest.starts_with(|c: char| c.is_ascii_digit()))
}

/// Whether the page asked for this, and nobody typed it. A picture carries no
/// report, and without TLS a browser does not say what it loads.
fn by_page(req: &RequestFacts<'_>, scripted: Option<bool>) -> bool {
    let header = |name: &str| {
        let mut found = req
            .headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(name));
        found.next().map(|(_, value)| value.as_str())
    };
    if header("sec-fetch-mode") == Some("navigate") {
        return false;
    }
    if let Some(scripted) = scripted {
        return !scripted;
    }
    match header("sec-fetch-dest") {
        Some(dest) => matches!(
            dest,
            "image" | "style" | "script" | "font" | "audio" | "video" | "track" | "manifest"
        ),
        None => header("accept").is_some_and(|accept| accept.starts_with("image/")),
    }
}
