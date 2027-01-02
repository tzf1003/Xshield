//! What a recipe reads, what of a message is judged, and what the judge reads it as.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use serde::de::IgnoredAny;
use xshield_core::context::config::{PathPattern, is_plain_path};
use xshield_core::context::takeover::{
    Condition, Content, Half, Location, Piece, Pipeline, Recipe, Segment, Source, Step, Value,
};
use zeroize::Zeroizing;

use super::crypto::Bytes;
use super::message::{
    Kind, Message, Node, Reading, Wanted, fold, looks_like_json, parse_json, percent_encode,
    percent_strict, range_in,
};
use super::run::{Run, split_parts};
use super::{Judged, Reason};

/// One piece of a larger text that a step takes out.
#[derive(Clone, PartialEq, Eq)]
enum Inner {
    Part(usize),
    Field(String),
}

/// A value that pieces are taken out of, and what becomes of the pieces.
struct Boxed {
    location: Location,
    /// The steps in front of the step that takes a piece.
    steps: Vec<Step>,
    /// The separator and number of parts, or `None` for the members of a JSON object.
    parts: Option<(String, usize)>,
    decrypted: Vec<Inner>,
    judged: Vec<Inner>,
}

/// How a pipeline uses what it reads.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Use {
    /// The ciphertext or signature itself: `data`, `fields`, `sign.at`.
    Taken,
    /// Read by a `let` or a signature: decrypted when a step decodes or decrypts it.
    Read,
    /// Listed in `beside`.
    Listed,
}

/// Whether a step shows that what it is given is not what an origin would use as it is.
fn decrypts(step: &Step) -> bool {
    matches!(
        step,
        Step::Base64
            | Step::Hex
            | Step::Cipher { .. }
            | Step::CryptoJs(_)
            | Step::Rsa { .. }
            | Step::Sm2 { .. }
    )
}

/// What becomes of the positions of one half. Every field next to a ciphertext is one or the
/// other: decrypted, or judged as it is.
#[derive(Default)]
pub(super) struct Reads {
    decrypted: BTreeSet<Location>,
    judged: BTreeSet<Location>,
    boxes: Vec<Boxed>,
}

impl Reads {
    fn add(&mut self, location: &Location, steps: &[Step], usage: Use) {
        let opens = |after: &[Step]| match usage {
            Use::Taken => true,
            Use::Read => after.iter().any(decrypts),
            Use::Listed => false,
        };
        let split = steps.iter().any(Step::is_inside);
        if opens(steps) {
            self.decrypted.insert(location.clone());
        } else if !split {
            self.judged.insert(location.clone());
        }
        for (index, step) in steps.iter().enumerate() {
            let (parts, inner) = match step {
                Step::Part {
                    index,
                    count,
                    separator,
                } => (Some((separator.clone(), *count)), Inner::Part(*index)),
                Step::Field(name) => (None, Inner::Field(name.clone())),
                _ => continue,
            };
            let prefix = &steps[..index];
            let found = self.boxes.iter().position(|boxed| {
                boxed.location == *location && boxed.steps == prefix && boxed.parts == parts
            });
            let found = found.unwrap_or_else(|| {
                self.boxes.push(Boxed {
                    location: location.clone(),
                    steps: prefix.to_vec(),
                    parts,
                    decrypted: Vec::new(),
                    judged: Vec::new(),
                });
                self.boxes.len() - 1
            });
            let boxed = &mut self.boxes[found];
            if opens(&steps[index + 1..]) {
                boxed.decrypted.push(inner);
            } else {
                boxed.judged.push(inner);
            }
        }
    }

    fn pipeline(&mut self, pipeline: &Pipeline, usage: Use) {
        match &pipeline.source {
            Source::At(location) => self.add(location, &pipeline.steps, usage),
            Source::Template(pieces) => {
                for piece in pieces {
                    match piece {
                        Piece::At(location) => self.add(location, &[], Use::Read),
                        Piece::Pipeline(inner) => self.pipeline(inner, Use::Read),
                        Piece::Text(_) | Piece::Value(_) => {}
                    }
                }
            }
        }
    }

    pub(super) fn half(&mut self, half: &Half) {
        for item in &half.lets {
            self.pipeline(&item.pipeline, Use::Read);
        }
        match &half.content {
            Content::Data(pipeline) => self.pipeline(pipeline, Use::Taken),
            Content::Fields(fields) => {
                for (location, steps) in fields {
                    self.add(location, steps, Use::Taken);
                }
            }
        }
        if let Some(sign) = &half.sign {
            self.pipeline(&sign.at, Use::Taken);
            self.pipeline(&sign.is, Use::Read);
        }
        for pipeline in &half.beside {
            self.pipeline(pipeline, Use::Listed);
        }
    }

    /// Whether a position is decrypted or holds pieces, so that it is not judged as it is.
    fn opened(&self, location: &Location) -> bool {
        self.decrypted.contains(location)
            || self.boxes.iter().any(|boxed| boxed.location == *location)
    }

    /// The names of the headers the recipe opens or takes apart.
    pub(super) fn opened_headers(&self) -> impl Iterator<Item = &str> {
        self.decrypted
            .iter()
            .chain(self.boxes.iter().map(|boxed| &boxed.location))
            .filter_map(|location| match location {
                Location::Header(name) => Some(name.as_str()),
                _ => None,
            })
    }

    /// Whether a field is one the recipe reads at all.
    fn covers(&self, location: &Location) -> bool {
        self.opened(location) || self.judged.contains(location)
    }

    /// Every position named: decrypted, judged, or taken apart.
    pub(super) fn positions(&self) -> impl Iterator<Item = &Location> {
        self.decrypted
            .iter()
            .chain(&self.judged)
            .chain(self.boxes.iter().map(|boxed| &boxed.location))
    }
}

/// The request positions of a recipe, including those the response half reads back.
pub(super) fn reads(recipe: &Recipe) -> Reads {
    let mut reads = Reads::default();
    if let Some(half) = &recipe.request {
        reads.half(half);
    }
    if let Some(half) = &recipe.response {
        for value in half.items().iter().flat_map(|item| &item.values) {
            if let Value::RequestAt(location) = value {
                reads.judged.insert(location.clone());
            }
        }
    }
    reads
}

/// The name a position gives its field: `a.b` for `json:a.b`.
fn name_of(path: &[Segment]) -> String {
    let mut out = String::new();
    for segment in path {
        match segment {
            Segment::Key(name) => {
                if !out.is_empty() {
                    out.push('.');
                }
                out.push_str(name);
            }
            Segment::Each => out.push_str("[]"),
        }
    }
    out
}

/// A field the recipe decrypts is written once in the whole request, where the recipe says it is.
/// An origin may read the same name from another place, without case or punctuation, and use
/// that one.
pub(super) fn unique(
    reading: &Reading<'_>,
    wanted: &Wanted,
    half: &Half,
    reads: &Reads,
) -> Result<(), Reason> {
    // For each name: how often the recipe's own positions write it.
    let mut expected: BTreeMap<String, usize> = BTreeMap::new();
    let mut expect = |name: &str, there: bool| {
        *expected.entry(fold(name)).or_insert(0) += usize::from(there);
    };
    for location in &reads.decrypted {
        match location {
            Location::Json(path) => {
                let there = looks_like_json(&reading.message.body)
                    && reading.json()?.at(path).is_some_and(|node| {
                        matches!(node.kind, Kind::Scalar) && !matches!(node.raw, "null" | "\"\"")
                    });
                expect(&name_of(path), there);
            }
            Location::Form(name) => expect(name, written_once(reading.form()?, name)),
            Location::Query(name) => expect(name, written_once(reading.query()?, name)),
            Location::Body | Location::EveryQuery | Location::Header(_) => {}
        }
    }
    if matches!(&half.content, Content::Data(pipeline)
        if pipeline.location() == Some(&Location::EveryQuery))
    {
        for pair in reading.query()? {
            if !reads.judged.contains(&Location::Query(pair.name.clone())) {
                let there = pair.value.as_ref().is_none_or(|value| !value.is_empty());
                expect(&pair.name, there);
            }
        }
    }
    if expected.is_empty() {
        return Ok(());
    }
    match reading.names(wanted).more_than(&expected) {
        None => Ok(()),
        Some(0) => Err(Reason::Missing),
        Some(_) => Err(Reason::Duplicate),
    }
}

fn written_once(pairs: &[super::message::Pair], name: &str) -> bool {
    pairs
        .iter()
        .any(|pair| pair.name == name && pair.value.as_ref().is_none_or(|value| !value.is_empty()))
}

/// Whether a field listed in `fields` is there with something in it.
fn field_present(reading: &Reading<'_>, location: &Location) -> Result<bool, Reason> {
    let named = |pairs: &[super::message::Pair], name: &str| {
        let mut found = pairs.iter().filter(|pair| pair.name == name);
        let first = found.next();
        match (first, found.next()) {
            (None, _) => Ok(false),
            (Some(pair), None) => Ok(pair.value.as_ref().is_none_or(|value| !value.is_empty())),
            _ => Err(Reason::Duplicate),
        }
    };
    match location {
        Location::Json(path) => {
            if !looks_like_json(&reading.message.body) {
                return Ok(false);
            }
            Ok(reading
                .json()?
                .at(path)
                .is_some_and(|node| !matches!(node.raw, "null" | "\"\"")))
        }
        Location::Form(name) => named(reading.form()?, name),
        Location::Query(name) => named(reading.query()?, name),
        _ => Ok(false),
    }
}

/// The positions that hold the ciphertext of a half.
pub(super) fn sealed_at(half: &Half) -> Vec<&Location> {
    match &half.content {
        Content::Data(pipeline) => pipeline.location().into_iter().collect(),
        Content::Fields(fields) => fields.iter().map(|(location, _)| location).collect(),
    }
}

/// Whether there is nothing encrypted to open.
///
/// A message whose positions in the body cannot be read is not bare: it does not open.
pub(super) fn bare(reading: &Reading<'_>, half: &Half, reads: &Reads) -> Result<bool, Reason> {
    if content_encoded(reading) && !reading.message.body.is_empty() {
        return Err(Reason::Encoding);
    }
    match &half.content {
        Content::Data(pipeline) => {
            if !reading.message.body.is_empty() {
                return Ok(false);
            }
            match pipeline.location() {
                Some(Location::EveryQuery) => Ok(reading
                    .query()?
                    .iter()
                    .all(|pair| reads.covers(&Location::Query(pair.name.clone())))),
                Some(location) => Ok(!reading.present(location)),
                None => Ok(true),
            }
        }
        Content::Fields(fields) => {
            let in_body =
                |location: &Location| matches!(location, Location::Json(_) | Location::Form(_));
            if fields.iter().any(|(location, _)| in_body(location)) && unreadable(reading) {
                return Err(Reason::NotJson);
            }
            let mut any = false;
            for (location, _) in fields {
                any |= field_present(reading, location)?;
            }
            Ok(!any)
        }
    }
}

/// Whether a response carries nothing to open. An application that fails often answers in the
/// clear: no body, a document where the recipe takes the whole body, no ciphertext at its place.
pub(super) fn plain_answer(reading: &Reading<'_>, half: &Half) -> Result<bool, Reason> {
    let body = &reading.message.body;
    if body.is_empty() {
        return Ok(true);
    }
    Ok(match &half.content {
        Content::Data(pipeline) => match pipeline.location() {
            // A recipe that takes a member of the body expects a document.
            Some(Location::Body) => {
                !matches!(pipeline.steps.first(), Some(Step::Field(_)))
                    && looks_like_json(body)
                    && serde_json::from_slice::<IgnoredAny>(body).is_ok()
            }
            Some(Location::Json(path)) => {
                !looks_like_json(body)
                    || reading.json().is_ok_and(|root| {
                        root.at(path).is_none_or(|node| {
                            matches!(node.raw, "null" | "\"\"")
                                || !matches!(node.kind, Kind::Scalar)
                        })
                    })
            }
            _ => false,
        },
        Content::Fields(fields) => {
            for (location, _) in fields {
                if field_present(reading, location)? {
                    return Ok(false);
                }
            }
            true
        }
    })
}

/// Whether a condition can be told without reading the body.
pub(super) fn reads_headers_only(condition: &Condition) -> bool {
    condition
        .has
        .iter()
        .chain(condition.equals.iter().map(|(location, _)| location))
        .all(|location| matches!(location, Location::Header(_)))
}

/// Whether a body says it is compressed or otherwise transformed.
pub(super) fn content_encoded(reading: &Reading<'_>) -> bool {
    reading.headers("content-encoding").any(|value| {
        String::from_utf8_lossy(value)
            .split(',')
            .any(|token| !matches!(token.trim().to_ascii_lowercase().as_str(), "" | "identity"))
    })
}

/// Whether the fields of a body cannot be told: it is encoded, it says or may be JSON and is not
/// text, or it starts like JSON and is not.
fn unreadable(reading: &Reading<'_>) -> bool {
    let body = &reading.message.body;
    if body.is_empty() {
        return false;
    }
    if content_encoded(reading) {
        return true;
    }
    let content_type = reading.content_type();
    if (content_type.is_empty() || content_type.contains("json"))
        && std::str::from_utf8(body).is_err()
    {
        return true;
    }
    looks_like_json(body)
        && serde_json::from_slice::<IgnoredAny>(body.strip_prefix(b"\xef\xbb\xbf").unwrap_or(body))
            .is_err()
}

/// The names and values of the parameters made from one request may be this long together.
const PARAMETERS_MAX: usize = 4 << 20;

/// The parameters made from what a request holds, one for each value, so that each is judged
/// under a name of its own.
#[derive(Default)]
struct Parameters {
    list: Vec<(String, String)>,
    size: usize,
}

impl Parameters {
    /// Adds one, counting as it goes: the names come from the message and repeat.
    fn add(&mut self, name: &str, value: &str) -> Result<(), Reason> {
        self.size = self.size.saturating_add(name.len() + value.len());
        if self.size > PARAMETERS_MAX {
            return Err(Reason::TooLarge);
        }
        self.list.push((name.to_owned(), value.to_owned()));
        Ok(())
    }

    /// Adds every value a document holds, named by where it is under `name`.
    fn document(&mut self, node: &Node<'_>, name: &mut String) -> Result<(), Reason> {
        let length = name.len();
        match &node.kind {
            Kind::Object(members) if !members.is_empty() => {
                for (member, node) in members {
                    if length > 0 {
                        name.push('.');
                    }
                    name.push_str(member);
                    self.document(node, name)?;
                    name.truncate(length);
                }
            }
            Kind::Array(items) if !items.is_empty() => {
                name.push_str("[]");
                for node in items {
                    self.document(node, name)?;
                }
                name.truncate(length);
            }
            _ => self.add(name, &value_of(node)?)?,
        }
        Ok(())
    }

    /// `name=value` pairs as a query string.
    fn encoded(&self) -> impl Iterator<Item = String> {
        self.list.iter().map(|(name, value)| parameter(name, value))
    }
}

fn parameter(name: &str, value: &str) -> String {
    format!(
        "{}={}",
        percent_encode(name.as_bytes()),
        percent_encode(value.as_bytes())
    )
}

/// A position as a recipe writes it, headers in small letters.
pub(super) fn written(location: &Location) -> String {
    match location {
        Location::Body => "body".to_owned(),
        Location::Json(path) => format!("json:{}", name_of(path)),
        Location::Form(name) => format!("form:{name}"),
        Location::Query(name) => format!("query:{name}"),
        Location::EveryQuery => "query:*".to_owned(),
        Location::Header(name) => format!("header:{}", name.to_ascii_lowercase()),
    }
}

/// A step that only changes how bytes are written, as a recipe writes it.
fn written_step(step: &Step) -> Option<String> {
    Some(match step {
        Step::Base64 => "base64".to_owned(),
        Step::Hex => "hex".to_owned(),
        Step::Url => "url".to_owned(),
        Step::Drop(prefix) => format!("drop '{prefix}'"),
        Step::Part {
            index,
            count,
            separator,
        } => format!("part {index}/{count} '{separator}'"),
        Step::Field(name) => format!("field {name}"),
        _ => return None,
    })
}

/// What of a request `request` would refuse as unknown: the fields next to the ciphertext that
/// the recipe neither reads nor lists, each as `beside` writes it, the highest place first that
/// holds nothing the recipe reads. For a recipe that is being written. `None` when the request
/// cannot be read for them.
pub(super) fn unlisted(run: &mut Run<'_>, half: &Half, reads: &Reads) -> Option<Vec<String>> {
    let mut out = Vec::new();
    if let Content::Data(pipeline) = &half.content {
        match pipeline.location() {
            Some(Location::Json(_)) if !run.reading.message.body.is_empty() => {
                let root = run.reading.json().ok()?;
                unlisted_members(root, &mut Vec::new(), reads, &mut out);
            }
            Some(Location::Form(_)) => out.extend(
                run.reading
                    .form()
                    .ok()?
                    .iter()
                    .map(|pair| Location::Form(pair.name.clone()))
                    .filter(|location| !reads.covers(location))
                    .map(|location| written(&location)),
            ),
            Some(Location::Query(_)) => out.extend(
                run.reading
                    .query()
                    .ok()?
                    .iter()
                    .map(|pair| Location::Query(pair.name.clone()))
                    .filter(|location| !reads.covers(location))
                    .map(|location| written(&location)),
            ),
            _ => {}
        }
    }
    for boxed in &reads.boxes {
        let pipeline = Pipeline {
            source: Source::At(boxed.location.clone()),
            steps: boxed.steps.clone(),
        };
        let whole = run.eval(&pipeline, false).ok()?;
        let mut start = written(&boxed.location);
        for step in &boxed.steps {
            start.push_str(" | ");
            start.push_str(&written_step(step)?);
        }
        let known = |inner: &Inner| boxed.decrypted.contains(inner) || boxed.judged.contains(inner);
        if let Some((separator, count)) = &boxed.parts {
            out.extend(
                (0..*count)
                    .filter(|&index| !known(&Inner::Part(index)))
                    .map(|index| format!("{start} | part {index}/{count} '{separator}'")),
            );
        } else {
            let node = parse_json(&whole).ok()?;
            let Kind::Object(members) = &node.kind else {
                return None;
            };
            out.extend(
                members
                    .iter()
                    .filter(|(name, _)| !known(&Inner::Field(name.clone())))
                    .map(|(name, _)| format!("{start} | field {name}")),
            );
        }
    }
    Some(out)
}

fn unlisted_members(node: &Node<'_>, at: &mut Vec<Segment>, reads: &Reads, out: &mut Vec<String>) {
    let Kind::Object(members) = &node.kind else {
        return;
    };
    for (name, member) in members {
        at.push(Segment::Key(name.clone()));
        let location = Location::Json(at.clone());
        if !reads.covers(&location) {
            let below = reads
                .positions()
                .any(|position| matches!(position, Location::Json(path) if path.starts_with(at)));
            if below && matches!(member.kind, Kind::Object(_)) {
                unlisted_members(member, at, reads, out);
            } else {
                out.push(written(&location));
            }
        }
        at.pop();
    }
}

/// A single value as a parameter: a string's text, a number or boolean as it is written, and
/// nothing for `null`, `{}` and `[]`.
fn value_of(node: &Node<'_>) -> Result<String, Reason> {
    if node.is_string() {
        node.text().ok_or(Reason::NotJson)
    } else if matches!(node.kind, Kind::Scalar) && node.raw != "null" {
        Ok(node.raw.to_owned())
    } else {
        Ok(String::new())
    }
}

fn text_of(bytes: &[u8]) -> Result<&str, Reason> {
    std::str::from_utf8(bytes).map_err(|_| Reason::NotText)
}

/// The pieces of split values that are not decrypted: each is judged, or the message does not
/// open.
fn pieces(run: &mut Run<'_>, reads: &Reads, out: &mut Parameters) -> Result<(), Reason> {
    for boxed in &reads.boxes {
        let pipeline = Pipeline {
            source: Source::At(boxed.location.clone()),
            steps: boxed.steps.clone(),
        };
        let whole = match run.eval(&pipeline, false) {
            Ok(whole) => whole,
            // A listed value that is not there holds nothing.
            Err(Reason::Missing) if boxed.decrypted.is_empty() => continue,
            Err(reason) => return Err(reason),
        };
        if let Some((separator, count)) = &boxed.parts {
            for (index, part) in split_parts(&whole, separator, *count)?
                .into_iter()
                .enumerate()
            {
                let inner = Inner::Part(index);
                if !boxed.decrypted.contains(&inner) {
                    if !boxed.judged.contains(&inner) {
                        return Err(Reason::UnknownField);
                    }
                    out.add(&format!("part{index}"), &part)?;
                }
            }
        } else {
            let node = parse_json(&whole)?;
            let Kind::Object(members) = &node.kind else {
                return Err(Reason::NotJson);
            };
            let named = |list: &[Inner]| -> HashSet<String> {
                list.iter()
                    .filter_map(|inner| match inner {
                        Inner::Field(name) => Some(name.clone()),
                        Inner::Part(_) => None,
                    })
                    .collect()
            };
            let (decrypted, judged) = (named(&boxed.decrypted), named(&boxed.judged));
            for (name, member) in members {
                if !decrypted.contains(name) {
                    if !judged.contains(name) {
                        return Err(Reason::UnknownField);
                    }
                    out.document(member, &mut name.clone())?;
                }
            }
        }
    }
    Ok(())
}

/// The fields of a document that stay as they are, each by its position. `at` is the position of
/// `node`, grown and shrunk on the way so that a long name is not copied for each field under it.
fn neighbours(
    node: &Node<'_>,
    at: &mut Location,
    reads: &Reads,
    listed: bool,
    out: &mut Parameters,
) -> Result<(), Reason> {
    if reads.opened(at) {
        return Ok(());
    }
    // A listed object or list stands for all that is in it.
    let listed = listed || reads.judged.contains(at);
    match &node.kind {
        Kind::Object(members) if !members.is_empty() => {
            for (name, node) in members {
                descend(at, Segment::Key(name.clone()));
                neighbours(node, at, reads, listed, out)?;
                ascend(at);
            }
        }
        Kind::Array(items) if !items.is_empty() => {
            descend(at, Segment::Each);
            for node in items {
                neighbours(node, at, reads, listed, out)?;
            }
            ascend(at);
        }
        _ if listed => {
            if let Location::Json(path) = at {
                out.add(&name_of(path), &value_of(node)?)?;
            }
        }
        _ => return Err(Reason::UnknownField),
    }
    Ok(())
}

fn descend(at: &mut Location, segment: Segment) {
    if let Location::Json(path) = at {
        path.push(segment);
    }
}

fn ascend(at: &mut Location) {
    if let Location::Json(path) = at {
        path.pop();
    }
}

fn form_neighbours(
    reading: &Reading<'_>,
    reads: &Reads,
    out: &mut Parameters,
) -> Result<(), Reason> {
    let mut seen = HashSet::new();
    for pair in reading.form()? {
        if !seen.insert(pair.name.as_str()) {
            return Err(Reason::Duplicate);
        }
        let location = Location::Form(pair.name.clone());
        if reads.opened(&location) {
            continue;
        }
        if !reads.judged.contains(&location) {
            return Err(Reason::UnknownField);
        }
        let value = pair.value.as_deref().ok_or(Reason::Encoding)?;
        out.add(&pair.name, text_of(value)?)?;
    }
    Ok(())
}

/// What a request half opens, as the judge is to read it.
pub(super) fn request(run: &mut Run<'_>, half: &Half, reads: &Reads) -> Result<Judged, Reason> {
    match &half.content {
        Content::Fields(fields) => {
            let changed = fields_opened(run, fields)?;
            let original = run.reading.message;
            Ok(Judged {
                body: (changed.body != original.body).then(|| Zeroizing::new(changed.body.clone())),
                content_type: None,
                query: (changed.query != original.query).then(|| changed.query.clone()),
            })
        }
        Content::Data(pipeline) => match pipeline.location() {
            Some(location @ (Location::Query(_) | Location::EveryQuery)) => {
                if !run.reading.message.body.is_empty() {
                    return Err(Reason::Conflict);
                }
                query_content(run, half, reads, pipeline, location)
            }
            Some(location) => {
                // The fields next to the ciphertext are judged as parameters: the content may
                // be a list, which they cannot be put into.
                let mut extra = Parameters::default();
                match location {
                    Location::Json(_) => {
                        let root = run.reading.json()?;
                        if !matches!(root.kind, Kind::Object(_)) {
                            return Err(Reason::UnknownField);
                        }
                        let mut at = Location::Json(Vec::new());
                        neighbours(root, &mut at, reads, false, &mut extra)?;
                    }
                    Location::Form(_) => form_neighbours(&run.reading, reads, &mut extra)?,
                    _ => {}
                }
                pieces(run, reads, &mut extra)?;
                let plain = run.data(half)?;
                parse_json(&plain)?;
                let query = (!extra.list.is_empty()).then(|| {
                    let original = &run.reading.message.query;
                    let mut all: Vec<String> = Vec::new();
                    if !original.is_empty() {
                        all.push(original.clone());
                    }
                    all.extend(extra.encoded());
                    all.join("&")
                });
                Ok(Judged {
                    body: Some(plain),
                    content_type: Some("application/json"),
                    query,
                })
            }
            None => Err(Reason::Missing),
        },
    }
}

/// The message with each ciphertext of `fields` replaced by its plain text.
fn fields_opened(run: &mut Run<'_>, fields: &[(Location, Vec<Step>)]) -> Result<Message, Reason> {
    // Where each plain text goes, found in the message as it came: writing them one at a time
    // would read it again for each.
    let mut body = Vec::new();
    let mut query = Vec::new();
    for (location, steps) in fields {
        if !field_present(&run.reading, location)? {
            continue;
        }
        let pipeline = Pipeline {
            source: Source::At(location.clone()),
            steps: steps.clone(),
        };
        let plain = run.eval(&pipeline, true)?;
        let text = text_of(&plain)?;
        match location {
            Location::Json(path) => {
                let node = run.reading.json()?.at(path).ok_or(Reason::Missing)?;
                let literal = serde_json::to_string(text).map_err(|_| Reason::NotText)?;
                body.push((
                    range_in(&run.reading.message.body, node.raw),
                    literal.into_bytes(),
                ));
            }
            Location::Form(name) => {
                let pair = super::message::only(run.reading.form()?, name)?;
                body.push((pair.at.clone(), percent_encode(&plain).into_bytes()));
            }
            Location::Query(name) => {
                let pair = super::message::only(run.reading.query()?, name)?;
                query.push((pair.at.clone(), percent_encode(&plain).into_bytes()));
            }
            _ => return Err(Reason::Missing),
        }
    }
    let original = run.reading.message;
    Ok(Message {
        headers: original.headers.clone(),
        query: String::from_utf8(spliced(original.query.as_bytes(), query)?)
            .map_err(|_| Reason::Encoding)?,
        body: spliced(&original.body, body)?,
    })
}

/// `text` with each range replaced.
pub(super) fn spliced(
    text: &[u8],
    mut changes: Vec<(std::ops::Range<usize>, Vec<u8>)>,
) -> Result<Vec<u8>, Reason> {
    changes.sort_by_key(|(at, _)| at.start);
    let mut out = Vec::with_capacity(text.len());
    let mut done = 0;
    for (at, value) in changes {
        out.extend_from_slice(text.get(done..at.start).ok_or(Reason::Conflict)?);
        out.extend_from_slice(&value);
        done = at.end;
    }
    out.extend_from_slice(text.get(done..).ok_or(Reason::Conflict)?);
    Ok(out)
}

/// Content that travels in the query string: the opened members become parameters.
fn query_content(
    run: &mut Run<'_>,
    half: &Half,
    reads: &Reads,
    pipeline: &Pipeline,
    location: &Location,
) -> Result<Judged, Reason> {
    let every = *location == Location::EveryQuery;
    let mut names = HashSet::new();
    // The parameters as judged, each as written.
    let mut judged: Vec<String> = Vec::new();
    // Every parameter, in the order written.
    let message = run.reading.message;
    let written = message.query.split('&').filter(|piece| !piece.is_empty());
    let pairs: Vec<(String, Option<Vec<u8>>, &str)> = run
        .reading
        .query()?
        .iter()
        .zip(written)
        .map(|(pair, raw)| (pair.name.clone(), pair.value.clone(), raw))
        .collect();
    for (name, value, raw) in pairs {
        if !names.insert(name.clone()) {
            return Err(Reason::Duplicate);
        }
        let position = Location::Query(name.clone());
        if reads.opened(&position) {
            continue;
        }
        if reads.judged.contains(&position) {
            judged.push(raw.to_owned());
        } else if every {
            let each = Pipeline {
                source: Source::At(position),
                steps: pipeline.steps.clone(),
            };
            let value = Zeroizing::new(value.ok_or(Reason::Encoding)?);
            let plain = run.apply(&each, value, true)?;
            judged.push(parameter(&name, text_of(&plain)?));
        } else {
            return Err(Reason::UnknownField);
        }
    }
    let mut made = Parameters::default();
    pieces(run, reads, &mut made)?;
    if !every {
        let plain = run.data(half)?;
        let node = parse_json(&plain)?;
        let Kind::Object(members) = &node.kind else {
            return Err(Reason::NotJson);
        };
        for (name, member) in members {
            made.document(member, &mut name.clone())?;
        }
    }
    judged.extend(made.encoded());
    Ok(Judged {
        body: None,
        content_type: None,
        query: Some(judged.join("&")),
    })
}

/// What a response half opens.
pub(super) fn response(run: &mut Run<'_>, half: &Half) -> Result<Bytes, Reason> {
    match &half.content {
        Content::Fields(fields) => Ok(Zeroizing::new(fields_opened(run, fields)?.body)),
        Content::Data(pipeline) => {
            let plain = run.data(half)?;
            let node = parse_json(&plain)?;
            let Some(Location::Json(path)) = pipeline.location() else {
                return Ok(plain);
            };
            let mut reads = Reads::default();
            reads.half(half);
            if let Some(condition) = &half.when {
                reads.judged.extend(condition.has.iter().cloned());
                reads.judged.extend(
                    condition
                        .equals
                        .iter()
                        .map(|(location, _)| location.clone()),
                );
            }
            // Alone in the body, the content is the body; otherwise it takes the place of its
            // ciphertext.
            let mut at = Location::Json(Vec::new());
            if !has_other_leaves(run.reading.json()?, &reads, &mut at) {
                return Ok(plain);
            }
            let message = run.reading.message;
            let target = run.reading.json()?.at(path).ok_or(Reason::Missing)?;
            let mut body = message.body.clone();
            body.splice(range_in(&message.body, target.raw), node.raw.bytes());
            Ok(Zeroizing::new(body))
        }
    }
}

/// Whether a document holds a leaf the recipe does not read.
fn has_other_leaves(node: &Node<'_>, reads: &Reads, at: &mut Location) -> bool {
    if reads.covers(at) {
        return false;
    }
    match &node.kind {
        Kind::Object(members) if !members.is_empty() => members.iter().any(|(name, node)| {
            descend(at, Segment::Key(name.clone()));
            let found = has_other_leaves(node, reads, at);
            ascend(at);
            found
        }),
        Kind::Array(items) if !items.is_empty() => {
            descend(at, Segment::Each);
            let found = items.iter().any(|node| has_other_leaves(node, reads, at));
            ascend(at);
            found
        }
        _ => true,
    }
}

/// Whether a response is encrypted, by what its condition names.
pub(super) fn holds(reading: &Reading<'_>, condition: &Condition) -> Result<bool, Reason> {
    let node = |path: &[Segment]| -> Result<Option<&str>, Reason> {
        if !looks_like_json(&reading.message.body) {
            return Ok(None);
        }
        Ok(reading.json()?.at(path).map(|node| node.raw))
    };
    for location in &condition.has {
        let there = match location {
            Location::Json(path) => node(path)?.is_some_and(|raw| !matches!(raw, "null" | "\"\"")),
            Location::Header(name) => reading.headers(name).any(|value| !value.is_empty()),
            _ => !reading.message.body.is_empty(),
        };
        if !there {
            return Ok(false);
        }
    }
    for (location, text) in &condition.equals {
        let equal = match location {
            Location::Json(path) => {
                looks_like_json(&reading.message.body)
                    && reading
                        .json()?
                        .at(path)
                        .and_then(Node::text)
                        .is_some_and(|value| value == *text)
            }
            Location::Header(name) => reading.headers(name).any(|value| value == text.as_bytes()),
            _ => false,
        };
        if !equal {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Whether a path is one of a recipe's. Lenient: a path with more than one spelling counts, and a
/// plain one is decoded once and compared without case.
pub(super) fn path_matches(pattern: &PathPattern, path: &str) -> bool {
    if !is_plain_path(path) {
        return true;
    }
    let folded = |text: &str| {
        percent_strict(text, false).map(|bytes| String::from_utf8_lossy(&bytes).to_lowercase())
    };
    let (Some(path), Some(stem)) = (folded(path), folded(pattern.stem())) else {
        return true;
    };
    if pattern.is_prefix() {
        path.starts_with(&stem)
    } else {
        path == stem
    }
}

/// Whether a request seems to have a position. Lenient: any name the judge reads counts, and so
/// does every position in a body that cannot be read.
pub(super) fn seems_to_have(reading: &Reading<'_>, wanted: &Wanted, location: &Location) -> bool {
    let message = reading.message;
    match location {
        Location::Body => !message.body.is_empty(),
        Location::Header(name) => reading.headers(name).next().is_some(),
        Location::EveryQuery => !message.query.is_empty(),
        Location::Json(_) | Location::Form(_) | Location::Query(_) => {
            let named = || {
                location
                    .first_name()
                    .is_some_and(|name| reading.names(wanted).has(name))
            };
            if matches!(location, Location::Query(_)) {
                named()
            } else {
                (content_encoded(reading) && !message.body.is_empty())
                    || named()
                    || reading.names(wanted).unread
            }
        }
    }
}
