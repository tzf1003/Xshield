//! The search through a trial, cheapest first: halves found on one message are tried on the
//! others, then single fields, then keys made from parts of a message, then signatures.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::rc::Rc;
use std::time::Instant;

use serde_json::{Map, Value, json};
use zeroize::Zeroizing;

use super::super::Answer;
use super::super::crypto::{PageKey, SwapKey, base64_decode};
use super::super::message::parse_json;
use super::super::run::Lets;
use super::cipher::IvHow;
use super::eval::{Bench, Recording, Secrets, Status, alone, places_read};
use super::keys::{Key, Mine, Search, Unwrapped, digests, secret_key};
use super::text::{
    Blob, decode_text, hidden, is_common, is_public_key, is_text, is_uuid, on_sm2_curve, places,
    strings,
};
use super::{Body, Draft, Start, Trial};

/// What the request half of an exchange computed, for its answer.
pub(super) struct Ran {
    pub half: Value,
    pub lets: Rc<Lets>,
}

pub(super) struct Exchange {
    pub n: u64,
    /// The path as a recipe can say it.
    pub path: String,
    pub login: String,
    pub put: String,
    pub request: Recording,
    pub answer: Recording,
    /// What the request and the answer hide.
    pub hides: [Vec<Blob>; 2],
    /// Whether most of a side is hidden, or something long is.
    sealed: [bool; 2],
    /// The halves, by their number among those found.
    pub half: [Option<usize>; 2],
    pub run: Option<Ran>,
    pub agrees: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum How {
    Ready,
    Derived,
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Mark {
    Path(bool, usize, bool, String),
    Place(bool, usize, bool, String, bool),
}

/// The halves of a recipe and the exchanges they open.
pub(super) struct Found {
    pub request: Option<Value>,
    pub response: Option<Value>,
    pub request_id: Option<usize>,
    pub response_id: Option<usize>,
    pub exchanges: BTreeSet<usize>,
}

/// `(key of the origin, path, place)`.
type Sighting = (String, String, String);

/// What opens one field of one path by itself.
struct FieldStep {
    path: String,
    head: String,
    pipe: String,
    lets: BTreeMap<String, String>,
    exchanges: Vec<usize>,
}

/// The first `FieldStep` of a path and a field stays; later ones only add their exchange.
fn add_step(
    steps: &mut Vec<FieldStep>,
    path: &str,
    head: &str,
    pipe: &str,
    lets: &BTreeMap<String, String>,
    exchange: usize,
) {
    match steps
        .iter_mut()
        .find(|step| step.path == path && step.head == head)
    {
        Some(step) => step.exchanges.push(exchange),
        None => steps.push(FieldStep {
            path: path.to_owned(),
            head: head.to_owned(),
            pipe: pipe.to_owned(),
            lets: lets.clone(),
            exchanges: vec![exchange],
        }),
    }
}

/// Values no known key opens: the field and the steps to its bytes, and where they were.
type Samples = Vec<((String, Vec<String>), Vec<(usize, Vec<u8>)>)>;

/// The same fields on several paths are one recipe.
fn recipes_of_fields(steps: Vec<FieldStep>) -> Vec<Found> {
    struct Path {
        of: String,
        fields: Map<String, Value>,
        lets: BTreeMap<String, String>,
        exchanges: BTreeSet<usize>,
    }
    let mut paths: Vec<Path> = Vec::new();
    for step in steps {
        let found = paths.iter().position(|seen| seen.of == step.path);
        let at = found.unwrap_or_else(|| {
            paths.push(Path {
                of: step.path,
                fields: Map::new(),
                lets: BTreeMap::new(),
                exchanges: BTreeSet::new(),
            });
            paths.len() - 1
        });
        if let Some(path) = paths.get_mut(at) {
            path.fields.insert(step.head, Value::String(step.pipe));
            path.lets.extend(step.lets);
            path.exchanges.extend(step.exchanges);
        }
    }
    let mut out: Vec<Found> = Vec::new();
    for Path {
        fields,
        lets,
        exchanges,
        ..
    } in paths
    {
        let mut request = json!({ "fields": fields });
        if !lets.is_empty() {
            request["let"] = json!(lets);
        }
        match out
            .iter_mut()
            .find(|o| o.request.as_ref() == Some(&request))
        {
            Some(same) => same.exchanges.extend(exchanges),
            None => out.push(Found {
                request: Some(request),
                response: None,
                request_id: None,
                response_id: None,
                exchanges,
            }),
        }
    }
    out
}

pub(super) struct Solver<'a> {
    pub trial: &'a Trial,
    pub start: &'a Start,
    pub bench: Bench,
    pub search: Search,
    pub list: Vec<Exchange>,
    pub deadline: Instant,
    /// The public keys of the origin, in the order of the gateway's pairs.
    pub origins: Vec<String>,
    /// The private keys of the page that could be read, with their place in the trial.
    pub pages: Vec<usize>,
    halves: [Vec<Value>; 2],
    failed: BTreeMap<Mark, u32>,
    /// Places where the page has to be loaded again and the value sent once more.
    pub again: BTreeMap<Sighting, BTreeSet<usize>>,
    /// Places where a key's stand-in opens values.
    pub helped: BTreeSet<Sighting>,
    /// Exchanges no search can open: the page had a key of the origin's.
    pub early: BTreeSet<usize>,
    stands: RefCell<HashMap<Vec<u8>, Option<BTreeSet<String>>>>,
    /// The recipes of the site that the engine takes.
    before: Vec<Value>,
}

fn body_bytes(body: &Body) -> Vec<u8> {
    match body {
        Body::Text(text) => text.as_bytes().to_vec(),
        Body::Bytes { base64 } => base64_decode(base64.as_bytes()).unwrap_or_default(),
    }
}

/// The names of the members of a document that are texts.
fn texts_of(body: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(node) = parse_json(body) {
        strings(&node, "", &mut out);
    }
    out.into_iter().map(|(_, text)| text).collect()
}

/// What a page (or any answer) holds between quotes: form tokens and the like.
fn quoted_texts(body: &[u8]) -> BTreeSet<String> {
    let text = String::from_utf8_lossy(body);
    ['"', '\'']
        .into_iter()
        .flat_map(|quote| {
            text.split(quote)
                .filter(|piece| (8..=512).contains(&piece.chars().count()) && !piece.contains('\n'))
                .map(str::to_owned)
        })
        .collect()
}

/// The path as a pattern can say it: one slash at a time, without `;x=1` and dot segments. What
/// cannot be said ends it with `*`.
pub(super) fn plain(path: &str) -> String {
    let replaced = path.replace('\\', "/");
    let mut bits: Vec<&str> = Vec::new();
    for bit in replaced.split('/').skip(1) {
        let bit = bit.split(';').next().unwrap_or("");
        if bit == ".." {
            bits.pop();
            continue;
        }
        let low = bit.to_ascii_lowercase();
        let unsayable = ["%2e", "%2f", "%5c", "%00"].iter().any(|m| low.contains(m))
            || bit
                .chars()
                .any(|c| "*?#".contains(c) || u32::from(c) < 32 || c == '\u{7f}');
        if unsayable {
            bits.push("*");
            return format!("/{}", bits.join("/"));
        }
        if !bit.is_empty() && bit != "." {
            bits.push(bit);
        }
    }
    let slash = if !bits.is_empty() && path.ends_with('/') {
        "/"
    } else {
        ""
    };
    format!("/{}{slash}", bits.join("/"))
}

/// A number or another id: different for every record.
fn is_id(segment: &str) -> bool {
    (!segment.is_empty() && segment.bytes().all(|b| b.is_ascii_digit()))
        || (segment.len() >= 16 && segment.bytes().all(|b| b.is_ascii_hexdigit()))
        || is_uuid(segment)
}

/// A path as a pattern. What follows an id is different for every record.
pub(super) fn exact(path: &str) -> String {
    let bits: Vec<&str> = path.split('/').collect();
    match bits.iter().position(|bit| is_id(bit)) {
        Some(at) => format!("{}/*", bits[..at].join("/")),
        None => path.to_owned(),
    }
}

/// Whether a value has the size of something wrapped with a public key of this kind.
pub(super) fn wraps(kind: &str, length: usize) -> bool {
    if kind == "sm2" {
        return (97..=200).contains(&length);
    }
    let size = kind
        .split_once('-')
        .and_then(|(_, bits)| bits.parse::<usize>().ok())
        .map_or(0, |bits| bits / 8);
    size > 0 && length > 0 && length.is_multiple_of(size)
}

/// The text of a `let` with its places of this message written as the request's, unless the answer
/// has such a header of its own.
fn likewise_key(key: &str, own: &HashSet<String>) -> String {
    let mut out = String::new();
    let mut rest = key;
    while let Some(open) = rest.find('{') {
        let Some(close) = rest[open..].find('}').map(|at| open + at) else {
            break;
        };
        let inside = &rest[open + 1..close];
        let (kind, name) = inside.split_once(':').unwrap_or(("", ""));
        let referred = matches!(kind, "header" | "json" | "query" | "form") && !name.is_empty();
        let keep = !referred
            || (kind == "header" && own.contains(name.split(' ').next().unwrap_or("")))
            || inside.contains(' ');
        out.push_str(&rest[..open]);
        if keep {
            out.push_str(&rest[open..=close]);
        } else {
            out.push_str("{request.");
            out.push_str(inside);
            out.push('}');
        }
        rest = &rest[close + 1..];
    }
    out.push_str(rest);
    out
}

fn lets_of(half: &Value) -> BTreeMap<String, String> {
    half["let"]
        .as_object()
        .into_iter()
        .flatten()
        .filter_map(|(name, pipe)| Some((name.clone(), pipe.as_str()?.to_owned())))
        .collect()
}

fn beside_of(half: &Value) -> Vec<String> {
    half["beside"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|item| item.as_str().map(str::to_owned))
        .collect()
}

/// The gateway's keys that stand in for the origin's, each with the origin's key it stands for.
fn swap_keys(trial: &Trial) -> (Vec<SwapKey>, Vec<String>) {
    let mut origins = Vec::new();
    let mut swap = Vec::new();
    for pair in &trial.swap {
        let text = pair.gateway.0.as_str();
        let key = if pair.kind == "sm2" {
            let gateway = xshield_core::hex::decode_hex(text).map(Zeroizing::new);
            let origin = xshield_core::hex::decode_hex(
                pair.origin
                    .strip_prefix("04")
                    .filter(|_| pair.origin.len() == 130)
                    .unwrap_or(&pair.origin),
            );
            gateway
                .zip(origin)
                .and_then(|(gateway, origin)| SwapKey::sm2(&gateway, &origin).ok())
        } else {
            let gateway = base64_decode(text.as_bytes()).ok().map(Zeroizing::new);
            let origin = base64_decode(pair.origin.as_bytes()).ok();
            gateway
                .zip(origin)
                .and_then(|(gateway, origin)| SwapKey::rsa(&gateway, &origin).ok())
        };
        if let Some(key) = key {
            swap.push(key);
            origins.push(pair.origin.clone());
        }
    }
    (swap, origins)
}

/// The private keys of the page that can be read, each with its place among those recorded.
fn page_keys(trial: &Trial) -> (Vec<PageKey>, Vec<usize>) {
    let mut pages = Vec::new();
    let mut page = Vec::new();
    for (index, entry) in trial.page.iter().enumerate() {
        let key = base64_decode(entry.key.0.as_bytes())
            .ok()
            .map(Zeroizing::new)
            .and_then(|der| PageKey::rsa(&der).ok());
        if let Some(key) = key {
            page.push(key);
            pages.push(index);
        }
    }
    (page, pages)
}

/// One exchange as the search sees it. `known` holds the texts sent so far, which this answer's
/// join.
fn read_exchange(entry: &super::Recorded, known: &mut HashSet<String>) -> Exchange {
    let request = Recording::new(
        &entry.request.path,
        &entry.request.query,
        &entry.request.headers,
        &body_bytes(&entry.request.body),
    );
    let answer = Recording::new(
        "",
        "",
        &entry.answer.headers,
        &body_bytes(&entry.answer.body),
    );
    let hides = [
        hidden(&request.message, known, &entry.login),
        hidden(&answer.message, known, ""),
    ];
    let sizes = [
        request.message.body.len() + request.message.query.len(),
        answer.message.body.len(),
    ];
    let sealed = [0, 1].map(|side| {
        let longest = hides[side]
            .iter()
            .map(|blob| blob.data.len())
            .max()
            .unwrap_or(0);
        let mut by_head: BTreeMap<&str, usize> = BTreeMap::new();
        for blob in &hides[side] {
            by_head.insert(&blob.place.head, blob.place.text.as_bytes().len());
        }
        let covered: usize = by_head.values().sum();
        longest > 32 || (sizes[side] > 0 && 2 * covered >= sizes[side])
    });
    let agrees = places(&request.message, false).iter().any(|place| {
        decode_text(&place.text).is_some_and(|(_, bytes)| {
            is_public_key(&bytes)
                || (matches!(bytes.len(), 64 | 65) && on_sm2_curve(&bytes[bytes.len() - 64..]))
        })
    });
    known.extend(texts_of(&answer.message.body));
    known.extend(quoted_texts(&answer.message.body));
    Exchange {
        n: entry.n,
        path: plain(&entry.request.path),
        login: entry.login.clone(),
        put: entry.put.clone(),
        request,
        answer,
        hides,
        sealed,
        half: [None, None],
        run: None,
        agrees,
    }
}

impl<'a> Solver<'a> {
    /// Reads the trial. `None` when the deadline passed while doing so.
    pub fn new(trial: &'a Trial, start: &'a Start, deadline: Instant) -> Option<Self> {
        let scripts: Vec<(bool, Vec<String>)> = trial
            .strings
            .iter()
            .map(|entry| (entry.hot, entry.texts.clone()))
            .collect();
        let search = Search::new(&scripts, &start.secrets, deadline);
        let mut secrets = Secrets::default();
        for (name, secret) in &start.secrets {
            secrets.texts.insert(name.clone(), secret.0.clone());
        }
        let (swap, origins) = swap_keys(trial);
        let (page, pages) = page_keys(trial);
        let mut known: HashSet<String> = trial
            .strings
            .iter()
            .flat_map(|entry| entry.texts.iter().cloned())
            .collect();
        let mut recorded: Vec<&super::Recorded> = trial.exchanges.iter().collect();
        recorded.sort_by_key(|exchange| exchange.n);
        let mut list = Vec::with_capacity(recorded.len());
        for entry in recorded {
            if Instant::now() > deadline {
                return None;
            }
            list.push(read_exchange(entry, &mut known));
        }
        let mut solver = Self {
            trial,
            start,
            bench: Bench::new(secrets, swap, page),
            search,
            list,
            deadline,
            origins,
            pages,
            halves: [Vec::new(), Vec::new()],
            failed: BTreeMap::new(),
            again: BTreeMap::new(),
            helped: BTreeSet::new(),
            early: BTreeSet::new(),
            stands: RefCell::default(),
            before: Vec::new(),
        };
        solver.before = solver.taken()?;
        solver.sightings();
        Some(solver)
    }

    pub fn half_by_id(&self, side: usize, id: usize) -> Option<&Value> {
        self.halves.get(side)?.get(id)
    }

    pub fn start_recipes(&self) -> Vec<Value> {
        self.before.clone()
    }

    /// The recipes of the site that the engine takes. One that it does not, such as one with a key
    /// that is no hex, is as if the site did not have it: left in the draft it would keep every
    /// other recipe from being loaded. `None` when the deadline passed.
    fn taken(&self) -> Option<Vec<Value>> {
        let mut taken = Vec::new();
        let written = self.start.takeover["recipes"].as_array();
        for recipe in written.into_iter().flatten() {
            if Instant::now() > self.deadline {
                return None;
            }
            taken.push(recipe.clone());
            // Together with those before it, so that names stay apart and they are not too many.
            if !self.bench.loads(&taken) {
                taken.pop();
            }
        }
        Some(taken)
    }

    /// The origin's keys whose stand-ins open a value; `None` for a value that no known key opens.
    pub fn origins_of(&self, data: &[u8]) -> Option<BTreeSet<String>> {
        if let Some(found) = self.stands.borrow().get(data) {
            return found.clone();
        }
        let found =
            self.search
                .unwrap(&self.bench, data, Mine::Swap)
                .map(|Unwrapped { pair, .. }| {
                    pair.and_then(|index| self.origins.get(index))
                        .into_iter()
                        .cloned()
                        .collect()
                });
        self.stands
            .borrow_mut()
            .insert(data.to_vec(), found.clone());
        found
    }

    /// A value may be wrapped with any key of its size that the page had been given, and while
    /// that was the origin's own, nothing opens it.
    fn sightings(&mut self) {
        let kept: BTreeSet<&str> = self.start.leave.iter().map(String::as_str).collect();
        let mut own: BTreeMap<Sighting, BTreeSet<usize>> = BTreeMap::new();
        let mut tried: BTreeSet<Sighting> = BTreeSet::new();
        let mut helped = BTreeSet::new();
        for (index, exchange) in self.list.iter().enumerate() {
            if self.search.late() {
                break;
            }
            // The newest of each.
            let had: BTreeMap<&str, &super::FoundKey> = self
                .trial
                .found
                .iter()
                .filter(|found| found.n < exchange.n && !kept.contains(found.key.as_str()))
                .map(|found| (found.key.as_str(), found))
                .collect();
            for blob in &exchange.hides[0] {
                if self.search.late() {
                    break;
                }
                let opens = self.origins_of(&blob.data);
                let here = (exact(&exchange.path), blob.place.head.clone());
                for key in opens.iter().flatten() {
                    helped.insert((key.clone(), here.0.clone(), here.1.clone()));
                }
                for (key, found) in &had {
                    if wraps(&found.kind, blob.data.len()) {
                        let at = ((*key).to_owned(), here.0.clone(), here.1.clone());
                        if found.swapped {
                            tried.insert(at);
                        } else if opens.is_none() {
                            own.entry(at).or_default().insert(index);
                        }
                    }
                }
            }
        }
        self.again = own
            .into_iter()
            .filter(|(at, _)| helped.contains(at) || !tried.contains(at))
            .collect();
        self.helped = helped;
        self.early = self.again.values().flatten().copied().collect();
    }

    /// Finds the halves and gives the draft.
    pub fn solve(mut self) -> Draft {
        let first = self.start_recipes();
        let done: BTreeSet<usize> = (0..self.list.len())
            .filter(|&index| {
                self.list.get(index).is_some_and(|x| {
                    !self.search.late()
                        && self
                            .bench
                            .decide(&first, index, &x.request, &x.answer)
                            .is_some_and(|d| d.status == Status::Opened)
                })
            })
            .collect();
        // The newest know most: keys are replaced by then, others handed out.
        let todo: Vec<usize> = (0..self.list.len())
            .rev()
            .filter(|index| !done.contains(index))
            .collect();
        // A key may come out of an answer that had to be opened first.
        for _ in 0..3 {
            let mut found = 0;
            for &index in &todo {
                for side in [0, 1] {
                    found += u32::from(self.look(index, side, How::Ready));
                }
            }
            if found == 0 {
                break;
            }
        }
        let wide: Vec<usize> = todo
            .iter()
            .copied()
            .filter(|index| !self.early.contains(index))
            .collect();
        let without: Vec<usize> = wide
            .iter()
            .copied()
            .filter(|&index| self.list.get(index).is_some_and(|x| x.half[0].is_none()))
            .collect();
        let fields = self.fields(&without);
        for &index in &wide {
            for side in [0, 1] {
                if (side == 1 || !fields.iter().any(|f| f.exchanges.contains(&index)))
                    && !self.look(index, side, How::Ready)
                {
                    self.look(index, side, How::Derived);
                }
            }
        }
        self.settle(&todo);
        for half in 0..self.halves[0].len() {
            self.sign(half);
        }
        let mut found = self.pair(&todo);
        found.extend(fields);
        self.draft(found)
    }

    /// One block opens with more than one mode, and a short text is not seen as hidden. So every
    /// half is tried on every message, and the one that opens most is taken.
    fn settle(&mut self, todo: &[usize]) {
        for side in [0, 1] {
            let mut fits: Vec<(usize, Vec<usize>)> = Vec::new();
            for id in 0..self.halves[side].len() {
                let mut half = self.halves[side][id].clone();
                let mine = todo
                    .iter()
                    .copied()
                    .filter(|&index| !self.search.late() && self.side_opens(side, &mut half, index))
                    .collect();
                self.halves[side][id] = half;
                fits.push((id, mine));
            }
            for &index in todo {
                if let Some(exchange) = self.list.get_mut(index) {
                    exchange.half[side] = None;
                }
            }
            fits.sort_by_key(|(_, mine)| std::cmp::Reverse(mine.len()));
            for (id, mine) in fits {
                for index in mine {
                    if self.list.get(index).is_some_and(|x| x.half[side].is_none()) {
                        self.take(index, side, id);
                    }
                }
            }
        }
    }

    /// Gives an exchange a half, and keeps what its request computed.
    fn take(&mut self, index: usize, side: usize, id: usize) {
        let half = self.halves[side].get(id).cloned();
        let Some(exchange) = self.list.get_mut(index) else {
            return;
        };
        exchange.half[side] = Some(id);
        if side == 0
            && let Some(half) = half
            && let Some(opening) = self.bench.request(&half, &exchange.request)
        {
            exchange.run = Some(Ran {
                half,
                lets: opening.lets,
            });
        }
    }

    /// Tries one message with the halves found so far, and then with new keys. True when it opens
    /// now and did not before.
    fn look(&mut self, index: usize, side: usize, how: How) -> bool {
        if self.search.late() {
            return false;
        }
        let Some(exchange) = self.list.get(index) else {
            return false;
        };
        if exchange.half[side].is_some() || exchange.hides[side].is_empty() {
            return false;
        }
        let mut found = None;
        for id in 0..self.halves[side].len() {
            if self.search.late() {
                return false;
            }
            let mut half = self.halves[side][id].clone();
            let opens = self.side_opens(side, &mut half, index);
            self.halves[side][id] = half;
            if opens {
                found = Some(id);
                break;
            }
        }
        let Some(exchange) = self.list.get(index) else {
            return false;
        };
        // Twice for a path and four times for a place is enough: what does not open there has no
        // key at hand.
        let ran = exchange.run.is_some();
        let derived = how == How::Derived;
        let marks: Vec<Mark> =
            std::iter::once(Mark::Path(derived, side, ran, exchange.path.clone()))
                .chain(exchange.hides[side].iter().map(|blob| {
                    Mark::Place(derived, side, ran, blob.place.pipe(), blob.data.len() > 32)
                }))
                .collect();
        if found.is_none() {
            if !exchange.sealed[side] {
                return false; // a token or a number next to readable things
            }
            let count = |mark: &Mark| self.failed.get(mark).copied().unwrap_or(0);
            if marks.first().is_none_or(|mark| count(mark) < 2)
                && marks.iter().skip(1).any(|mark| count(mark) < 4)
            {
                let mut accepted: Option<Value> = None;
                self.proposals(index, side, how, &mut |mut half| {
                    if self.side_opens(side, &mut half, index) {
                        accepted = Some(half);
                        true
                    } else {
                        false
                    }
                });
                match accepted {
                    Some(half) => {
                        self.halves[side].push(half);
                        found = Some(self.halves[side].len() - 1);
                    }
                    None => {
                        for mark in marks {
                            *self.failed.entry(mark).or_insert(0) += 1;
                        }
                    }
                }
            }
        }
        let Some(id) = found else {
            return false;
        };
        self.take(index, side, id);
        true
    }

    fn side_opens(&self, side: usize, half: &mut Value, index: usize) -> bool {
        if side == 0 {
            self.request_opens(half, index)
        } else {
            self.answer_opens(half, index)
        }
    }

    /// Whether the half opens this request. The plain fields it has beside the ciphertext are
    /// added to the list.
    pub fn request_opens(&self, half: &mut Value, index: usize) -> bool {
        let Some(exchange) = self.list.get(index) else {
            return false;
        };
        let Some(more) = self.bench.unlisted(half, &exchange.request) else {
            return false;
        };
        let mut tried = half.clone();
        if !more.is_empty() {
            let all: BTreeSet<String> = beside_of(half)
                .into_iter()
                .chain(more.iter().cloned())
                .collect();
            tried["beside"] = json!(all);
        }
        let Some(opening) = self.bench.request(&tried, &exchange.request) else {
            return false;
        };
        if opening.closed.is_some() || opening.nothing {
            return false;
        }
        if !more.is_empty() {
            *half = tried;
        }
        true
    }

    fn answer_opens(&self, half: &Value, index: usize) -> bool {
        let Some(exchange) = self.list.get(index) else {
            return false;
        };
        if exchange.run.is_none() && half.to_string().contains("request.") {
            return false;
        }
        let run = exchange.run.as_ref();
        matches!(
            self.bench.answer(
                run.map(|ran| &ran.half),
                half,
                &exchange.request,
                run.map(|ran| ran.lets.as_ref()),
                &exchange.answer,
                None,
            ),
            Some(Answer::Opened(_))
        )
    }

    fn proposals(&self, index: usize, side: usize, how: How, sink: &mut dyn FnMut(Value) -> bool) {
        let Some(exchange) = self.list.get(index) else {
            return;
        };
        let blobs = &exchange.hides[side];
        if how == How::Derived {
            // Of two values the one that has the length of a digest is more likely the signature.
            let mut long: Vec<&Blob> = blobs.iter().filter(|b| b.data.len() >= 16).collect();
            long.sort_by_key(|blob| {
                (
                    !digests(blob.data.len()).is_empty(),
                    std::cmp::Reverse(blob.data.len()),
                )
            });
            for blob in long.into_iter().take(2) {
                let parts = self.material(index, side);
                if self.search.derived(&self.bench, &parts, blob, blobs, sink) {
                    return;
                }
            }
            return;
        }
        let mut given: Vec<Key> = Vec::new();
        let mut ivs: Vec<(IvHow, Vec<u8>)> = Vec::new();
        if side == 1
            && let Some(run) = &exchange.run
        {
            for (name, value) in run.lets.iter() {
                let Ok(value) = value else {
                    continue;
                };
                if matches!(value.len(), 8 | 16 | 24 | 32) {
                    given.push(Key {
                        raw: value.clone(),
                        name: format!("request.{name}"),
                        lets: BTreeMap::new(),
                    });
                }
                if matches!(value.len(), 8 | 12 | 16) {
                    ivs.push((
                        IvHow::Spec(format!("request.{name}").into()),
                        value.to_vec(),
                    ));
                }
            }
            if self.likewise(index, sink) {
                return;
            }
        }
        let mine = if side == 0 { Mine::Swap } else { Mine::Page };
        self.search
            .halves(&self.bench, blobs, mine, &given, &ivs, &mut |found| {
                if side == 1 {
                    // The answer says itself when it is encrypted, by the header it carries.
                    let own = lets_of(&found)
                        .values()
                        .filter(|pipe| pipe.starts_with("header:"))
                        .find_map(|pipe| pipe.split(" | ").next().map(str::to_owned));
                    if let Some(own) = own {
                        let mut found = found;
                        found["when"] = json!({ "has": [own] });
                        return sink(found);
                    }
                }
                sink(found)
            });
    }

    /// A key derived for the request is mostly derived the same way for the answer, from its own
    /// headers where it has them.
    fn likewise(&self, index: usize, sink: &mut dyn FnMut(Value) -> bool) -> bool {
        let Some(exchange) = self.list.get(index) else {
            return false;
        };
        let Some(request) = exchange.half[0].and_then(|id| self.halves[0].get(id)) else {
            return false;
        };
        let lets = lets_of(request);
        let Some(key) = lets.get("key").filter(|key| key.starts_with("= ")) else {
            return false;
        };
        let own: HashSet<String> = exchange
            .answer
            .message
            .headers
            .iter()
            .map(|(name, _)| name.to_ascii_lowercase())
            .collect();
        let Some(last) = request["data"]
            .as_str()
            .and_then(|data| data.split(" | ").last())
        else {
            return false;
        };
        for blob in &exchange.hides[1] {
            let mut lets = lets.clone();
            lets.insert("key".to_owned(), likewise_key(key, &own));
            let half = super::keys::half(&lets, &format!("{} | {last}", blob.place.pipe()));
            if sink(half) {
                return true;
            }
        }
        false
    }

    /// What a derived key may be made of, as (how a recipe names it, text, what `let` it needs):
    /// the login, own headers and short plain fields. For an answer also those of its request.
    fn material(
        &self,
        index: usize,
        side: usize,
    ) -> Vec<(String, String, BTreeMap<String, String>)> {
        let mut out: Vec<(String, String, BTreeMap<String, String>)> = Vec::new();
        let Some(exchange) = self.list.get(index) else {
            return out;
        };
        let message = if side == 0 {
            &exchange.request.message
        } else {
            &exchange.answer.message
        };
        for (name, value) in &message.headers {
            let value = String::from_utf8_lossy(value);
            let name = name.to_ascii_lowercase();
            let scheme = ["bearer", "token", "basic"].iter().find_map(|word| {
                let head = value.get(..word.len())?;
                let rest = value.get(word.len()..)?;
                let spaces = rest.len() - rest.trim_start().len();
                (head.eq_ignore_ascii_case(word) && spaces > 0)
                    .then(|| value[..word.len() + spaces].to_owned())
            });
            match scheme {
                Some(scheme) if !scheme.contains('\'') => out.push((
                    "token".to_owned(),
                    value[scheme.len()..].to_owned(),
                    BTreeMap::from([(
                        "token".to_owned(),
                        format!("header:{name} | drop '{scheme}'"),
                    )]),
                )),
                _ => {
                    if name == "authorization" || !is_common(&name) {
                        out.push((
                            format!("header:{name}"),
                            value.into_owned(),
                            BTreeMap::new(),
                        ));
                    }
                }
            }
        }
        out.extend(places(message, true).into_iter().filter_map(|place| {
            let text = place.text.as_str()?;
            (!place.head.starts_with("header:") && text.chars().count() <= 32)
                .then(|| (place.head.clone(), text.to_owned(), BTreeMap::new()))
        }));
        if side == 1 {
            let lets = exchange.half[0]
                .and_then(|id| self.halves[0].get(id))
                .map(lets_of)
                .unwrap_or_default();
            out.retain(|part| part.2.is_empty());
            out.extend(
                self.material(index, 0)
                    .into_iter()
                    .filter(|(_, _, own)| {
                        own.iter().all(|(name, pipe)| lets.get(name) == Some(pipe))
                    })
                    .map(|(name, text, _)| (format!("request.{name}"), text, BTreeMap::new())),
            );
        }
        // A time is the most likely part.
        let is_time = |text: &str| {
            matches!(text.len(), 10 | 13)
                && text.starts_with('1')
                && text.bytes().all(|b| b.is_ascii_digit())
        };
        out.sort_by_key(|part| (!is_time(&part.1), std::cmp::Reverse(part.1.chars().count())));
        out.truncate(4);
        out
    }

    /// A digest next to the content that the half does not read. Its formula must hold for every
    /// recorded request.
    fn sign(&mut self, id: usize) {
        let mine: Vec<usize> = (0..self.list.len())
            .filter(|&index| self.list.get(index).is_some_and(|x| x.half[0] == Some(id)))
            .collect();
        let Some(half) = self.halves[0].get(id).cloned() else {
            return;
        };
        let [used, _] = places_read(&alone(Some(&half), None));
        let mut first: Vec<(usize, Blob)> = Vec::new();
        // A digest may look like a word in one message.
        for &index in &mine {
            let Some(exchange) = self.list.get(index) else {
                continue;
            };
            for blob in &exchange.hides[0] {
                if !used.contains(&blob.place.head)
                    && !digests(blob.data.len()).is_empty()
                    && !first
                        .iter()
                        .any(|(_, b)| b.place.pipe() == blob.place.pipe())
                {
                    first.push((index, blob.clone()));
                }
            }
        }
        for (index, blob) in first {
            let Some(exchange) = self.list.get(index) else {
                continue;
            };
            let Some(formula) =
                self.search
                    .signature(&self.bench, &exchange.request.message, &blob)
            else {
                continue;
            };
            let at = blob
                .place
                .pipe()
                .split(" | ")
                .filter(|step| !matches!(*step, "hex" | "base64" | "url"))
                .collect::<Vec<_>>()
                .join(" | ");
            let mut new = half.clone();
            new["sign"] = json!({ "at": at, "is": formula });
            if half.get("beside").is_some() {
                let beside: Vec<String> = beside_of(&half)
                    .into_iter()
                    .filter(|place| *place != at)
                    .collect();
                if beside.is_empty() {
                    if let Some(map) = new.as_object_mut() {
                        map.remove("beside");
                    }
                } else {
                    new["beside"] = json!(beside);
                }
            }
            // A formula that was not checked on every request is not taken.
            let holds = mine.iter().all(|&index| {
                !self.search.late()
                    && self.list.get(index).is_some_and(|x| {
                        self.bench
                            .request(&new, &x.request)
                            .is_some_and(|opening| opening.closed.is_none())
                    })
            });
            if holds {
                if let Some(slot) = self.halves[0].get_mut(id) {
                    *slot = new;
                }
                return;
            }
        }
    }

    /// Fields that are encrypted by themselves: wrapped for a key of the gateway's, or encrypted
    /// with a key out of the scripts.
    fn fields(&self, todo: &[usize]) -> Vec<Found> {
        let (mut steps, samples) = self.wrapped_fields(todo);
        let mut right: Vec<Key> = Vec::new();
        for half in self.halves.iter().flatten() {
            for key in proven_keys(&self.bench, half) {
                if !right.iter().any(|k| k.name == key.name) {
                    right.push(key);
                }
            }
        }
        for ((head, outer), found) in samples {
            let data: Vec<Vec<u8>> = found.iter().map(|(_, data)| data.clone()).collect();
            if let Some((step, lets)) = self.search.single(&self.bench, &data, &right) {
                let pipe = outer
                    .iter()
                    .map(String::as_str)
                    .chain([step.as_str()])
                    .collect::<Vec<_>>()
                    .join(" | ");
                for (index, _) in found {
                    let Some(exchange) = self.list.get(index) else {
                        continue;
                    };
                    add_step(&mut steps, &exchange.path, &head, &pipe, &lets, index);
                }
            }
        }
        recipes_of_fields(steps)
    }

    /// The fields of requests that a key of the gateway's opens by themselves, and those that no
    /// private key does.
    fn wrapped_fields(&self, todo: &[usize]) -> (Vec<FieldStep>, Samples) {
        let mut steps = Vec::new();
        let mut samples: Samples = Vec::new();
        for &index in todo {
            let Some(exchange) = self.list.get(index) else {
                continue;
            };
            for blob in &exchange.hides[0] {
                if self.search.late() {
                    break;
                }
                let kind = blob.place.head.split(':').next().unwrap_or("");
                if !matches!(kind, "json" | "form" | "query" | "header")
                    || blob
                        .place
                        .steps
                        .iter()
                        .any(|s| s.starts_with("part") || s.starts_with("field"))
                {
                    continue;
                }
                match self.search.unwrap(&self.bench, &blob.data, Mine::Swap) {
                    Some(Unwrapped { step, out, .. }) => {
                        if is_text(&out) {
                            let mut pipe = blob.place.steps.clone();
                            pipe.push(step);
                            add_step(
                                &mut steps,
                                &exchange.path,
                                &blob.place.head,
                                &pipe.join(" | "),
                                &BTreeMap::new(),
                                index,
                            );
                        }
                    }
                    None => {
                        if blob.data.len() <= 1024 {
                            let key = (blob.place.head.clone(), blob.place.steps.clone());
                            match samples.iter_mut().find(|(seen, _)| *seen == key) {
                                Some((_, found)) => found.push((index, blob.data.clone())),
                                None => samples.push((key, vec![(index, blob.data.clone())])),
                            }
                        }
                    }
                }
            }
        }
        (steps, samples)
    }

    /// Halves that belong together, each with the exchanges it opened. An answer to a request that
    /// hides nothing gets a recipe of its own, because that one may cover more requests.
    fn pair(&self, todo: &[usize]) -> Vec<Found> {
        let mut out: Vec<Found> = Vec::new();
        for &index in todo {
            let Some(exchange) = self.list.get(index) else {
                continue;
            };
            let [request_id, response_id] = exchange.half;
            if request_id.is_none() && response_id.is_none() {
                continue;
            }
            let found = out
                .iter()
                .position(|r| r.request_id == request_id && r.response_id == response_id);
            let at = found.unwrap_or_else(|| {
                out.push(Found {
                    request: request_id.and_then(|id| self.halves[0].get(id).cloned()),
                    response: response_id.and_then(|id| self.halves[1].get(id).cloned()),
                    request_id,
                    response_id,
                    exchanges: BTreeSet::new(),
                });
                out.len() - 1
            });
            if let Some(found) = out.get_mut(at) {
                found.exchanges.insert(index);
            }
        }
        // An answer that came in clear, as errors do, says nothing against its recipe.
        let mut at = 0;
        while at < out.len() {
            let clear = out.get(at).is_some_and(|r| {
                r.request_id.is_some()
                    && r.response_id.is_none()
                    && r.exchanges
                        .iter()
                        .all(|&i| self.list.get(i).is_some_and(|x| x.hides[1].is_empty()))
            });
            let full = clear
                .then(|| {
                    let request = out.get(at)?.request_id;
                    out.iter()
                        .position(|o| o.request_id == request && o.response_id.is_some())
                })
                .flatten();
            match full {
                Some(full) => {
                    let moved = out.remove(at);
                    let full = if full > at { full - 1 } else { full };
                    if let Some(found) = out.get_mut(full) {
                        found.exchanges.extend(moved.exchanges);
                    }
                }
                None => at += 1,
            }
        }
        self.parameters(&mut out);
        out
    }

    /// Every parameter of the address encrypted by itself: too short to prove a key, so those of
    /// the answers are tried.
    fn parameters(&self, recipes: &mut Vec<Found>) {
        let mut moved: Vec<(usize, Value, Option<Value>, Option<usize>)> = Vec::new();
        for found in recipes.iter_mut().filter(|r| r.request_id.is_none()) {
            let Some(step) = found
                .response
                .as_ref()
                .and_then(|half| half["data"].as_str())
                .and_then(|data| data.split(" | ").last())
                .map(str::to_owned)
            else {
                continue;
            };
            let cipher_secret = step.split_once(' ').is_some_and(|(cipher, rest)| {
                cipher
                    .chars()
                    .all(|c| c.is_alphanumeric() || c == '-' || c == '_')
                    && rest.starts_with("secret:")
            });
            let mut taken = Vec::new();
            for &index in &found.exchanges {
                if self.search.late() {
                    break;
                }
                let Some(exchange) = self.list.get(index) else {
                    continue;
                };
                if exchange.request.message.query.is_empty()
                    || !exchange.request.message.body.is_empty()
                    || !cipher_secret
                {
                    continue;
                }
                for outer in ["base64", "url | base64", "hex", "url | hex"] {
                    let half = json!({ "data": format!("query:* | {outer} | {step}") });
                    let Some(opening) = self.bench.request(&half, &exchange.request) else {
                        continue;
                    };
                    let readable = opening.closed.is_none()
                        && opening.query.as_deref().is_some_and(|query| {
                            query.split('&').all(|pair| {
                                let value = pair.split_once('=').map_or("", |(_, v)| v);
                                is_text(
                                    &super::super::message::percent_strict(value, true)
                                        .unwrap_or_else(|| vec![0]),
                                )
                            })
                        });
                    if readable {
                        taken.push(index);
                        moved.push((index, half, found.response.clone(), found.response_id));
                        break;
                    }
                }
            }
            for index in taken {
                found.exchanges.remove(&index);
            }
        }
        for (index, half, response, response_id) in moved {
            let same = recipes
                .iter()
                .position(|o| o.request.as_ref() == Some(&half) && o.response_id == response_id);
            let at = same.unwrap_or_else(|| {
                recipes.insert(
                    0,
                    Found {
                        request: Some(half),
                        response,
                        request_id: None,
                        response_id,
                        exchanges: BTreeSet::new(),
                    },
                );
                0
            });
            if let Some(found) = recipes.get_mut(at) {
                found.exchanges.insert(index);
            }
        }
        recipes.retain(|found| !found.exchanges.is_empty());
    }
}

/// The keys that an opened half already proved.
fn proven_keys(bench: &Bench, half: &Value) -> Vec<Key> {
    let Some(data) = half["data"].as_str() else {
        return Vec::new();
    };
    let words: Vec<&str> = data.split(' ').collect();
    words
        .windows(2)
        .filter(|pair| {
            pair.first().is_some_and(|word| {
                ["aes-", "sm4-", "des-", "des3-"]
                    .iter()
                    .any(|prefix| word.starts_with(prefix))
            })
        })
        .filter_map(|pair| secret_key(bench, pair.get(1)?.strip_prefix("secret:")?))
        .collect()
}
