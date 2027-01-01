//! What a recipe reads, which fields are left over, and the content that is judged.

use std::collections::BTreeSet;

use serde::de::IgnoredAny;
use xshield_core::context::config::{PathPattern, is_plain_path};
use xshield_core::context::takeover::{
    Condition, Content, Half, Location, Piece, Pipeline, Recipe, Segment, Source, Step, Value,
};
use zeroize::Zeroizing;

use super::crypto::Bytes;
use super::message::{
    Kind, Members, Message, Node, Reading, looks_like_json, parse_json, percent_encode,
    percent_strict, range_in, write,
};
use super::run::{Run, split_parts};
use super::{Judged, Reason};
use crate::values::percent_decode;

/// One piece of a larger text that a step takes out.
#[derive(Clone, PartialEq, Eq)]
enum Inner {
    Part(usize),
    Field(String),
}

/// A value that pieces are taken out of, and the pieces that are read or listed.
struct Boxed {
    location: Location,
    /// The steps in front of the step that takes a piece.
    steps: Vec<Step>,
    /// The separator and number of parts, or `None` for the members of a JSON object.
    parts: Option<(String, usize)>,
    used: Vec<(Inner, bool)>,
}

/// The positions of one half.
#[derive(Default)]
pub(super) struct Reads {
    /// Positions the recipe itself reads.
    read: BTreeSet<Location>,
    /// Positions listed in `beside` as whole fields.
    listed: BTreeSet<Location>,
    boxes: Vec<Boxed>,
}

impl Reads {
    fn add(&mut self, location: &Location, steps: &[Step], listed: bool) {
        if !listed {
            self.read.insert(location.clone());
        } else if !steps.iter().any(Step::is_inside) {
            self.listed.insert(location.clone());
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
            let found = self.boxes.iter_mut().find(|boxed| {
                boxed.location == *location && boxed.steps == prefix && boxed.parts == parts
            });
            match found {
                Some(boxed) => boxed.used.push((inner, listed)),
                None => self.boxes.push(Boxed {
                    location: location.clone(),
                    steps: prefix.to_vec(),
                    parts,
                    used: vec![(inner, listed)],
                }),
            }
        }
    }

    fn pipeline(&mut self, pipeline: &Pipeline, listed: bool) {
        match &pipeline.source {
            Source::At(location) => self.add(location, &pipeline.steps, listed),
            Source::Template(pieces) => {
                for piece in pieces {
                    match piece {
                        Piece::At(location) => self.add(location, &[], false),
                        Piece::Pipeline(inner) => self.pipeline(inner, false),
                        Piece::Text(_) | Piece::Value(_) => {}
                    }
                }
            }
        }
    }

    fn half(&mut self, half: &Half) {
        for item in &half.lets {
            self.pipeline(&item.pipeline, false);
        }
        match &half.content {
            Content::Data(pipeline) => self.pipeline(pipeline, false),
            Content::Fields(fields) => {
                for (location, steps) in fields {
                    self.add(location, steps, false);
                }
            }
        }
        if let Some(sign) = &half.sign {
            self.pipeline(&sign.at, false);
            self.pipeline(&sign.is, false);
        }
        for pipeline in &half.beside {
            self.pipeline(pipeline, true);
        }
    }

    /// Whether a field is the recipe's own or holds pieces it reads.
    fn covers(&self, location: &Location) -> bool {
        self.read.contains(location) || self.boxes.iter().any(|boxed| boxed.location == *location)
    }
}

/// The request positions of a recipe, including those the response half reads back.
pub(super) fn reads(recipe: &Recipe) -> Reads {
    let mut reads = Reads::default();
    if let Some(half) = &recipe.request {
        reads.half(half);
    }
    if let Some(half) = &recipe.response {
        let mut values = Vec::new();
        for item in &half.lets {
            request_positions(&item.pipeline, &mut values);
        }
        if let Content::Data(pipeline) = &half.content {
            request_positions(pipeline, &mut values);
        }
        if let Some(sign) = &half.sign {
            request_positions(&sign.is, &mut values);
        }
        reads.read.extend(values);
    }
    reads
}

/// The `request.` positions a response pipeline reads.
fn request_positions(pipeline: &Pipeline, out: &mut Vec<Location>) {
    let note = |value: &Value, out: &mut Vec<Location>| {
        if let Value::RequestAt(location) = value {
            out.push(location.clone());
        }
    };
    if let Source::Template(pieces) = &pipeline.source {
        for piece in pieces {
            match piece {
                Piece::Value(value) => note(value, out),
                Piece::Pipeline(inner) => request_positions(inner, out),
                Piece::Text(_) | Piece::At(_) => {}
            }
        }
    }
    for step in &pipeline.steps {
        match step {
            Step::Cipher { key, iv, .. } => {
                note(key, out);
                if let Some(xshield_core::context::takeover::Iv::Value(value)) = iv {
                    note(value, out);
                }
            }
            Step::CryptoJs(value) | Step::Hmac(_, value) => note(value, out),
            _ => {}
        }
    }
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

/// Whether there is nothing encrypted to open.
///
/// A message whose positions in the body cannot be read, or which spells a position another way,
/// is not bare: it does not open.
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
                Some(Location::EveryQuery) => Ok(reading.query()?.iter().all(|pair| {
                    let location = Location::Query(pair.name.clone());
                    reads.read.contains(&location) || reads.listed.contains(&location)
                })),
                Some(location) => {
                    Ok(!reading.present(location) && !seems_to_have(reading, location))
                }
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
                if field_present(reading, location)? {
                    any = true;
                } else if misspelled(reading, location)? {
                    return Err(Reason::Missing);
                }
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
            Some(Location::Json(path)) => reading.json().is_ok_and(|root| {
                root.at(path).is_none_or(|node| {
                    matches!(node.raw, "null" | "\"\"") || !matches!(node.kind, Kind::Scalar)
                })
            }),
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

/// Whether a field that is not where the recipe says is there under another spelling or in
/// another form of body, where an origin may still read it.
fn misspelled(reading: &Reading<'_>, location: &Location) -> Result<bool, Reason> {
    let body = &reading.message.body;
    let in_other_body = |name: &str| {
        let content_type = reading.content_type();
        content_type.contains("multipart/") && multipart_names(body, name)
    };
    Ok(match location {
        Location::Json(path) => {
            if looks_like_json(body) {
                let root = reading.json()?;
                root.at(path).is_none() && folded_at(root, path)
            } else {
                match path.as_slice() {
                    [Segment::Key(name)] => {
                        in_other_body(name)
                            || reading
                                .form()?
                                .iter()
                                .any(|pair| same_name(&pair.name, name))
                    }
                    _ => false,
                }
            }
        }
        Location::Form(name) => {
            let pairs = reading.form()?;
            !pairs.iter().any(|pair| pair.name == *name)
                && (pairs.iter().any(|pair| same_name(&pair.name, name))
                    || in_other_body(name)
                    || (looks_like_json(body)
                        && folded_at(reading.json()?, &[Segment::Key(name.clone())])))
        }
        Location::Query(name) => {
            let pairs = reading.query()?;
            !pairs.iter().any(|pair| pair.name == *name)
                && pairs.iter().any(|pair| same_name(&pair.name, name))
        }
        _ => false,
    })
}

fn same_name(left: &str, right: &str) -> bool {
    left.to_lowercase() == right.to_lowercase()
}

/// Whether a path is there when names are compared without case.
fn folded_at(node: &Node<'_>, path: &[Segment]) -> bool {
    let Some((first, rest)) = path.split_first() else {
        return true;
    };
    match (first, &node.kind) {
        (Segment::Key(name), Kind::Object(members)) => members
            .iter()
            .any(|(member, node)| same_name(member, name) && folded_at(node, rest)),
        (Segment::Each, Kind::Array(items)) => items.iter().any(|node| folded_at(node, rest)),
        _ => false,
    }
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

/// The pieces the recipe does not read itself: each is listed and judged, or the message does not
/// open.
fn pieces(run: &mut Run<'_>, reads: &Reads) -> Result<Vec<(String, String)>, Reason> {
    let mut out = Vec::new();
    for boxed in &reads.boxes {
        let pipeline = Pipeline {
            source: Source::At(boxed.location.clone()),
            steps: boxed.steps.clone(),
        };
        let whole = match run.eval(&pipeline, false, false) {
            Ok(whole) => whole,
            // A listed value that is not there holds nothing.
            Err(Reason::Missing) if boxed.used.iter().all(|(_, listed)| *listed) => continue,
            Err(reason) => return Err(reason),
        };
        // Whether the recipe reads this piece (`false`) or only lists it (`true`).
        let usage = |inner: &Inner| {
            let mut found = boxed.used.iter().filter(|(used, _)| used == inner);
            found
                .clone()
                .any(|(_, listed)| !listed)
                .then_some(false)
                .or_else(|| found.next().map(|(_, listed)| *listed))
        };
        if let Some((separator, count)) = &boxed.parts {
            for (index, part) in split_parts(&whole, separator, *count)?
                .into_iter()
                .enumerate()
            {
                match usage(&Inner::Part(index)) {
                    Some(false) => {}
                    Some(true) => out.push((format!("part {index}"), json_string(&part)?)),
                    None => return Err(Reason::UnknownField),
                }
            }
        } else {
            let node = parse_json(&whole)?;
            let Kind::Object(members) = &node.kind else {
                return Err(Reason::NotJson);
            };
            for (name, member) in members {
                match usage(&Inner::Field(name.clone())) {
                    Some(false) => {}
                    Some(true) => out.push((name.clone(), member.raw.to_owned())),
                    None => return Err(Reason::UnknownField),
                }
            }
        }
    }
    Ok(out)
}

fn json_string(text: &str) -> Result<String, Reason> {
    serde_json::to_string(text).map_err(|_| Reason::NotText)
}

fn text_of(bytes: &[u8]) -> Result<&str, Reason> {
    std::str::from_utf8(bytes).map_err(|_| Reason::NotText)
}

/// What a request half opens, as the judge is to read it.
pub(super) fn request(run: &mut Run<'_>, half: &Half, reads: &Reads) -> Result<Judged, Reason> {
    match &half.content {
        Content::Fields(fields) => {
            // A piece that is only listed would be lost in the replaced field.
            if !pieces(run, reads)?.is_empty() {
                return Err(Reason::UnknownField);
            }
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
                let extra = pieces(run, reads)?;
                let plain = run.data(half)?;
                let mut neighbours = match location {
                    Location::Json(_) => {
                        let node = run.reading.json()?;
                        json_neighbours(node, reads)?
                    }
                    Location::Form(_) => form_neighbours(&run.reading, reads)?,
                    _ => Vec::new(),
                };
                neighbours.extend(extra);
                let body = if neighbours.is_empty() {
                    parse_json(&plain)?;
                    plain
                } else {
                    merge(neighbours, &plain, location)?
                };
                Ok(Judged {
                    body: Some(body),
                    content_type: Some("application/json"),
                    query: None,
                })
            }
            None => Err(Reason::Missing),
        },
    }
}

/// The message with each ciphertext of `fields` replaced by its plain text.
fn fields_opened(run: &mut Run<'_>, fields: &[(Location, Vec<Step>)]) -> Result<Message, Reason> {
    let mut changed = run.reading.message.clone();
    for (location, steps) in fields {
        if !field_present(&run.reading, location)? {
            continue;
        }
        let pipeline = Pipeline {
            source: Source::At(location.clone()),
            steps: steps.clone(),
        };
        let plain = run.eval(&pipeline, false, true)?;
        text_of(&plain)?;
        write(&mut changed, location, &plain)?;
    }
    Ok(changed)
}

/// Every leaf of a JSON body is the recipe's own or listed; the listed ones are returned.
fn json_neighbours(root: &Node<'_>, reads: &Reads) -> Result<Vec<(String, String)>, Reason> {
    let Kind::Object(members) = &root.kind else {
        return Err(Reason::UnknownField);
    };
    let mut out = Vec::new();
    let mut path = Vec::new();
    for (name, node) in members {
        path.push(Segment::Key(name.clone()));
        if let Some(raw) = listed_part(node, &mut path, reads)? {
            out.push((name.clone(), raw));
        }
        path.pop();
    }
    Ok(out)
}

/// The listed part of a value, rebuilt from the text as written.
fn listed_part(
    node: &Node<'_>,
    path: &mut Vec<Segment>,
    reads: &Reads,
) -> Result<Option<String>, Reason> {
    match &node.kind {
        Kind::Object(members) if !members.is_empty() => {
            let location = Location::Json(path.clone());
            if reads.covers(&location) {
                return Ok(None);
            }
            let mut out = Vec::new();
            for (name, node) in members {
                path.push(Segment::Key(name.clone()));
                if let Some(raw) = listed_part(node, path, reads)? {
                    out.push(format!("{}:{raw}", json_string(name)?));
                }
                path.pop();
            }
            Ok((!out.is_empty()).then(|| format!("{{{}}}", out.join(","))))
        }
        Kind::Array(items) if !items.is_empty() => {
            if reads.covers(&Location::Json(path.clone())) {
                return Ok(None);
            }
            let mut out = Vec::new();
            path.push(Segment::Each);
            for node in items {
                if let Some(raw) = listed_part(node, path, reads)? {
                    out.push(raw);
                }
            }
            path.pop();
            Ok((!out.is_empty()).then(|| format!("[{}]", out.join(","))))
        }
        _ => {
            let location = Location::Json(path.clone());
            if reads.covers(&location) {
                Ok(None)
            } else if reads.listed.contains(&location) {
                Ok(Some(node.raw.to_owned()))
            } else {
                Err(Reason::UnknownField)
            }
        }
    }
}

fn form_neighbours(reading: &Reading<'_>, reads: &Reads) -> Result<Vec<(String, String)>, Reason> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for pair in reading.form()? {
        if !seen.insert(pair.name.as_str()) {
            return Err(Reason::Duplicate);
        }
        let location = Location::Form(pair.name.clone());
        if reads.covers(&location) {
            continue;
        }
        if !reads.listed.contains(&location) {
            return Err(Reason::UnknownField);
        }
        let value = pair.value.as_deref().ok_or(Reason::Encoding)?;
        out.push((pair.name.clone(), json_string(text_of(value)?)?));
    }
    Ok(out)
}

/// Adds a member, unless the name is there with another value.
fn add(members: &mut Vec<(String, String)>, name: String, raw: String) -> Result<(), Reason> {
    match members.iter().find(|(member, _)| *member == name) {
        None => {
            members.push((name, raw));
            Ok(())
        }
        Some((_, old)) if same_value(old, &raw) => Ok(()),
        Some(_) => Err(Reason::Conflict),
    }
}

/// Numbers are compared as written: reading them as numbers could call two of them equal.
fn same_value(left: &str, right: &str) -> bool {
    let string = |raw: &str| serde_json::from_str::<String>(raw).ok();
    left == right || string(left).zip(string(right)).is_some_and(|(a, b)| a == b)
}

/// One object of the plain neighbours and the opened content.
fn merge(
    neighbours: Vec<(String, String)>,
    plain: &[u8],
    location: &Location,
) -> Result<Bytes, Reason> {
    let node = parse_json(plain)?;
    let mut members = Vec::new();
    for (name, raw) in neighbours {
        add(&mut members, name, raw)?;
    }
    if let Kind::Object(opened) = &node.kind {
        for (name, value) in opened {
            add(&mut members, name.clone(), value.raw.to_owned())?;
        }
    } else {
        // Content that is not an object goes under the name its ciphertext had.
        let name = match location {
            Location::Json(path) => match path.last() {
                Some(Segment::Key(name)) => name.clone(),
                _ => return Err(Reason::Conflict),
            },
            Location::Form(name) => name.clone(),
            _ => return Err(Reason::Conflict),
        };
        add(&mut members, name, node.raw.to_owned())?;
    }
    let mut out = Vec::with_capacity(members.len());
    for (name, raw) in members {
        out.push(format!("{}:{raw}", json_string(&name)?));
    }
    Ok(Zeroizing::new(
        format!("{{{}}}", out.join(",")).into_bytes(),
    ))
}

/// Content that travels in the query string: the opened members become parameters.
fn query_content(
    run: &mut Run<'_>,
    half: &Half,
    reads: &Reads,
    pipeline: &Pipeline,
    location: &Location,
) -> Result<Judged, Reason> {
    let extra = pieces(run, reads)?;
    let mut names = BTreeSet::new();
    let mut listed: Vec<(String, String)> = Vec::new();
    let mut opened: Vec<(String, String)> = Vec::new();
    // Every parameter, in the order written.
    let pairs: Vec<(String, Option<Vec<u8>>)> = run
        .reading
        .query()?
        .iter()
        .map(|pair| (pair.name.clone(), pair.value.clone()))
        .collect();
    for (name, value) in &pairs {
        if !names.insert(name.as_str()) {
            return Err(Reason::Duplicate);
        }
        let position = Location::Query(name.clone());
        if reads.covers(&position) {
            continue;
        }
        if reads.listed.contains(&position) {
            let value = value.as_deref().ok_or(Reason::Encoding)?;
            listed.push((name.clone(), text_of(value)?.to_owned()));
        } else if *location == Location::EveryQuery {
            let each = Pipeline {
                source: Source::At(position),
                steps: pipeline.steps.clone(),
            };
            let plain = run.eval(&each, false, true)?;
            opened.push((name.clone(), text_of(&plain)?.to_owned()));
        } else {
            return Err(Reason::UnknownField);
        }
    }
    if *location != Location::EveryQuery {
        let plain = run.data(half)?;
        let node = parse_json(&plain)?;
        let Kind::Object(members) = &node.kind else {
            return Err(Reason::NotJson);
        };
        for (name, member) in members {
            let value = if member.is_string() {
                member.text().ok_or(Reason::NotJson)?
            } else {
                member.raw.to_owned()
            };
            opened.push((name.clone(), value));
        }
    }
    // The listed pieces are JSON text; the parameters are plain text.
    for (name, raw) in extra {
        let value = serde_json::from_str(&raw).unwrap_or(raw);
        listed.push((name, value));
    }
    let mut params: Vec<(String, String)> = Vec::new();
    for (name, value) in listed.into_iter().chain(opened) {
        match params.iter().find(|(other, _)| *other == name) {
            None => params.push((name, value)),
            Some((_, old)) if *old == value => {}
            Some(_) => return Err(Reason::Conflict),
        }
    }
    Ok(Judged {
        body: None,
        content_type: None,
        query: Some(
            params
                .iter()
                .map(|(name, value)| {
                    format!(
                        "{}={}",
                        percent_encode(name.as_bytes()),
                        percent_encode(value.as_bytes())
                    )
                })
                .collect::<Vec<_>>()
                .join("&"),
        ),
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
                reads.read.extend(condition.has.iter().cloned());
                reads.read.extend(
                    condition
                        .equals
                        .iter()
                        .map(|(location, _)| location.clone()),
                );
            }
            // Alone in the body, the content is the body; otherwise it takes the place of its
            // ciphertext.
            if json_neighbours(run.reading.json()?, &reads).is_ok_and(|left| left.is_empty())
                && !has_other_leaves(run.reading.json()?, &reads, &mut Vec::new())
            {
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
fn has_other_leaves(node: &Node<'_>, reads: &Reads, path: &mut Vec<Segment>) -> bool {
    if reads.covers(&Location::Json(path.clone())) {
        return false;
    }
    match &node.kind {
        Kind::Object(members) if !members.is_empty() => members.iter().any(|(name, node)| {
            path.push(Segment::Key(name.clone()));
            let found = has_other_leaves(node, reads, path);
            path.pop();
            found
        }),
        Kind::Array(items) if !items.is_empty() => {
            path.push(Segment::Each);
            let found = items.iter().any(|node| has_other_leaves(node, reads, path));
            path.pop();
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

/// Whether a request seems to have a position. Lenient: a broken or repeated field counts, and so
/// does any position in a body that cannot be read.
pub(super) fn seems_to_have(reading: &Reading<'_>, location: &Location) -> bool {
    let message = reading.message;
    match location {
        Location::Body => !message.body.is_empty(),
        Location::Header(name) => reading.headers(name).next().is_some(),
        Location::EveryQuery => !message.query.is_empty(),
        Location::Json(_) | Location::Form(_) | Location::Query(_) => {
            unreadable(reading)
                || location
                    .first_name()
                    .is_some_and(|name| has_field(reading, name))
        }
    }
}

/// Whether a field of this name, in any case, is in the JSON, form, multipart or query of a
/// request.
fn has_field(reading: &Reading<'_>, name: &str) -> bool {
    let body = &reading.message.body;
    let named = |text: &str| {
        text.split('&').any(|piece| {
            let key = piece.split_once('=').map_or(piece, |(key, _)| key);
            same_name(&percent_decode(key, true), name)
        })
    };
    if named(&reading.message.query) {
        return true;
    }
    if looks_like_json(body) {
        let text = body.strip_prefix(b"\xef\xbb\xbf").unwrap_or(body);
        return serde_json::from_slice::<Members<'_>>(text)
            .is_ok_and(|Members(found)| found.iter().any(|(key, _)| same_name(key, name)));
    }
    let content_type = reading.content_type();
    if content_type.contains("application/x-www-form-urlencoded") {
        return named(&String::from_utf8_lossy(body));
    }
    content_type.contains("multipart/") && multipart_names(body, name)
}

/// Whether a part of a multipart body says it has this name.
fn multipart_names(body: &[u8], name: &str) -> bool {
    let body = String::from_utf8_lossy(body).to_lowercase();
    let name = name.to_lowercase();
    body.match_indices("name=").any(|(index, _)| {
        let rest = &body[index + 5..];
        rest.strip_prefix('"')
            .and_then(|rest| rest.strip_prefix(&name))
            .is_some_and(|after| after.starts_with('"'))
            || rest.strip_prefix(&name).is_some_and(|after| {
                matches!(
                    after.bytes().next(),
                    None | Some(b';' | b'\r' | b'\n' | b' ')
                )
            })
    })
}
