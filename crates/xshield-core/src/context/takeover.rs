//! Recipes for sites whose application encrypts its own requests and responses.
//!
//! A recipe says how one family of requests is wrapped, so that the gateway can read the same content
//! the origin reads. This module only parses and validates them: the cryptography is in
//! `xshield-judge`'s `takeover` module. A pipeline is read left to right to open a message:
//! `header:encrypt-key | base64 | rsa-pkcs1 swap | base64`.
//!
//! Keys are never written in a recipe. They are `secret:` names, or `let` names built from them and
//! from the message: a recipe is shown in the management API and in its history.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::de::{MapAccess, Visitor};
use serde::ser::SerializeMap;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::value::RawValue;

use super::config::PathPattern;
use crate::hex::decode_hex;

const RECIPES_MAX: usize = 64;
const NAME_CHARS_MAX: usize = 64;
const PATHS_MAX: usize = 64;
const HAS_MAX: usize = 64;
const EQUALS_MAX: usize = 16;
const STEPS_MAX: usize = 16;
const LETS_MAX: usize = 16;
const FIELDS_MAX: usize = 32;
const BESIDE_MAX: usize = 64;
const PIPELINE_BYTES_MAX: usize = 1024;
const IDENTIFIER_MAX: usize = 64;
const PARTS_MAX: usize = 64;
const ROUNDS_MAX: u32 = 1_000_000;
const SECRETS_MAX: usize = 64;
const SECRET_ID_LEN: usize = 32;
const DERIVED_BYTES_MAX: usize = 64;
const SWAPS_MAX: usize = 16;
const PAGE_KEYS_MAX: usize = 4;
const PLACE_BYTES_MAX: usize = 512;
/// The base64 of the DER public key of an RSA key of 512 to 4096 bits, with room to spare.
const RSA_KEY_CHARS: std::ops::RangeInclusive<usize> = 100..=1_000;
const SM2_KEY_CHARS: usize = 128;

/// Why a recipe section was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TakeoverReason {
    /// Not the expected JSON shape: a positional array, `null`, an unknown or repeated member.
    Shape,
    /// A recipe or value name is empty, too long, malformed or used twice.
    Name,
    /// A list, a pipeline or a number is over its limit.
    Limit,
    /// A pipeline, position or step cannot be read.
    Syntax,
    /// A `let` or `request.` name that is not defined.
    Undefined,
    /// `let` values that refer to each other in a circle.
    Cycle,
    /// A key, password or salt written into the recipe.
    LiteralKey,
    /// A step or source in a place where it cannot work.
    Misplaced,
    /// A required part is absent, or two parts that exclude each other are both present.
    Parts,
    /// A stored secret listed under a name that no recipe uses.
    SecretUnused,
}

impl TakeoverReason {
    /// The stable code of the reason.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            Self::Shape => "shape",
            Self::Name => "name",
            Self::Limit => "limit",
            Self::Syntax => "syntax",
            Self::Undefined => "undefined",
            Self::Cycle => "cycle",
            Self::LiteralKey => "literal_key",
            Self::Misplaced => "misplaced",
            Self::Parts => "parts",
            Self::SecretUnused => "secret_unused",
        }
    }
}

/// An invalid recipe section. Names the item, never its content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TakeoverError {
    /// The item, such as `recipes[0].request.let.key`.
    pub at: String,
    /// Why it was rejected.
    pub reason: TakeoverReason,
}

impl fmt::Display for TakeoverError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "SITE_CONFIG_TAKEOVER_INVALID: {} {}",
            self.at,
            self.reason.code()
        )
    }
}

impl std::error::Error for TakeoverError {}

impl TakeoverError {
    /// The item as a field of the site configuration, such as
    /// `takeover.recipes[0].request.let.key`.
    #[must_use]
    pub fn field(&self) -> String {
        // `section` stands for the whole of it, and for the place of a member it should have.
        match self.at.strip_prefix("section") {
            Some(member) => format!("takeover{member}"),
            None => format!("takeover.{}", self.at),
        }
    }
}

/// A segment of a JSON position: a member name, or `[]` (only in `beside`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Segment {
    /// A member of an object.
    Key(String),
    /// Every item of an array.
    Each,
}

/// Where a value sits in a message.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Location {
    /// The whole body.
    Body,
    /// A JSON member, such as `json:a.b`.
    Json(Vec<Segment>),
    /// A field of an `application/x-www-form-urlencoded` body.
    Form(String),
    /// A query parameter.
    Query(String),
    /// Every query parameter, each encrypted on its own (`query:*`).
    EveryQuery,
    /// A request or response header.
    Header(String),
}

impl Location {
    /// The first name of a field position, as `has` compares it.
    #[must_use]
    pub fn first_name(&self) -> Option<&str> {
        match self {
            Self::Json(path) => match path.first() {
                Some(Segment::Key(name)) => Some(name),
                _ => None,
            },
            Self::Form(name) | Self::Query(name) => Some(name),
            Self::Body | Self::EveryQuery | Self::Header(_) => None,
        }
    }
}

/// A value that a step uses, such as a key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    /// A `let` of the same half.
    Let(String),
    /// A secret held by the gateway.
    Secret(String),
    /// A `let` of the request half, read from the response half.
    Request(String),
    /// A position of the request, read from the response half.
    RequestAt(Location),
}

/// One piece of a template.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Piece {
    /// Text copied as it is written.
    Text(String),
    /// A named value.
    Value(Value),
    /// A position in this message.
    At(Location),
    /// A pipeline that starts at a position.
    Pipeline(Box<Pipeline>),
}

/// Where a pipeline starts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    /// A position in the message.
    At(Location),
    /// `= text{value}text`.
    Template(Vec<Piece>),
}

/// A textual encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Encoding {
    /// Standard alphabet, padded.
    Base64,
    /// Lower case when written.
    Hex,
}

/// A block cipher and its key sizes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cipher {
    /// AES with a 16, 24 or 32 byte key.
    Aes,
    /// SM4 with a 16 byte key.
    Sm4,
    /// DES with an 8 byte key.
    Des,
    /// Triple DES with a 24 byte key.
    Des3,
}

/// A block cipher mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CipherMode {
    /// No IV.
    Ecb,
    /// Chained blocks.
    Cbc,
    /// 128 bit feedback.
    Cfb,
    /// Counter.
    Ctr,
    /// Authenticated, with a 16 byte tag after the ciphertext.
    Gcm,
}

/// The IV of a cipher step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Iv {
    /// A named value.
    Value(Value),
    /// The block in front of the ciphertext (12 bytes for GCM).
    Prefix,
    /// Text or hex written in the recipe.
    Literal(Vec<u8>),
}

/// RSA padding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RsaPadding {
    /// PKCS#1 v1.5.
    Pkcs1,
    /// OAEP with SHA-1.
    Oaep,
    /// OAEP with SHA-256.
    OaepSha256,
}

/// Which private key opens an RSA or SM2 step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrivateKey {
    /// The key whose public half the gateway put into the page (request only).
    Swap,
    /// The key the page script made (response only).
    Page,
    /// The origin's own private key.
    Secret(String),
}

/// Order of the parts of an SM2 ciphertext.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sm2Order {
    /// `x y C3 C2`.
    C1C3C2,
    /// `x y C2 C3`.
    C1C2C3,
}

/// A digest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Digest {
    /// MD5.
    Md5,
    /// SHA-1.
    Sha1,
    /// SHA-256.
    Sha256,
    /// SHA-512.
    Sha512,
    /// SM3.
    Sm3,
}

/// One step of a pipeline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// Decode or, backwards, encode Base64.
    Base64,
    /// Decode or, backwards, encode hex.
    Hex,
    /// Percent-decode once more.
    Url,
    /// Encode the bytes (`to base64`, `to hex`).
    To(Encoding),
    /// ASCII upper case.
    Upper,
    /// Bytes `start..end`.
    Slice(usize, usize),
    /// Remove a fixed beginning.
    Drop(String),
    /// Part `index` of exactly `count` parts split at `separator`.
    Part {
        /// Which part, from 0.
        index: usize,
        /// How many parts there must be.
        count: usize,
        /// The separator.
        separator: String,
    },
    /// A text member of a JSON object.
    Field(String),
    /// A block cipher.
    Cipher {
        /// The cipher.
        cipher: Cipher,
        /// Its mode.
        mode: CipherMode,
        /// The key.
        key: Value,
        /// The IV, absent for ECB.
        iv: Option<Iv>,
        /// Zero padding instead of PKCS#7.
        zero_pad: bool,
    },
    /// `OpenSSL`'s `Salted__` format with a passphrase.
    CryptoJs(Value),
    /// RSA, block by block.
    Rsa {
        /// The padding.
        padding: RsaPadding,
        /// The private key.
        key: PrivateKey,
    },
    /// SM2 decryption of a raw ciphertext.
    Sm2 {
        /// The private key.
        key: PrivateKey,
        /// The order of the parts.
        order: Sm2Order,
    },
    /// A digest written as lower case hex.
    Hash(Digest),
    /// A keyed digest written as lower case hex.
    Hmac(Digest, Value),
    /// A key derived from a password, once, at load.
    Pbkdf2 {
        /// The salt.
        salt: Value,
        /// The number of rounds.
        rounds: u32,
        /// The length of the result.
        length: usize,
        /// The digest.
        digest: Digest,
    },
}

impl Step {
    /// The named values the step uses: its key, IV or salt.
    #[must_use]
    pub fn values(&self) -> Vec<&Value> {
        match self {
            Self::Cipher { key, iv, .. } => {
                let mut values = vec![key];
                if let Some(Iv::Value(value)) = iv {
                    values.push(value);
                }
                values
            }
            Self::CryptoJs(value) | Self::Hmac(_, value) => vec![value],
            Self::Pbkdf2 { salt, .. } => vec![salt],
            _ => Vec::new(),
        }
    }

    /// Whether the step only changes how bytes are written, so that it can be done backwards.
    #[must_use]
    pub fn is_encoding(&self) -> bool {
        matches!(
            self,
            Self::Base64
                | Self::Hex
                | Self::Url
                | Self::Drop(_)
                | Self::Part { .. }
                | Self::Field(_)
        )
    }

    /// Whether this step takes a piece out of a larger text.
    #[must_use]
    pub fn is_inside(&self) -> bool {
        matches!(self, Self::Part { .. } | Self::Field(_))
    }

    /// Whether this step unwraps with the gateway's swapped-in key.
    #[must_use]
    pub fn is_swap(&self) -> bool {
        matches!(
            self,
            Self::Rsa {
                key: PrivateKey::Swap,
                ..
            } | Self::Sm2 {
                key: PrivateKey::Swap,
                ..
            }
        )
    }
}

/// A source and the steps that follow it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pipeline {
    /// Where it starts.
    pub source: Source,
    /// The steps, left to right.
    pub steps: Vec<Step>,
}

impl Pipeline {
    /// The index of the step that unwraps with the swapped-in key.
    #[must_use]
    pub fn swap_at(&self) -> Option<usize> {
        self.steps.iter().position(Step::is_swap)
    }

    /// Every named value the pipeline uses, templates and nested pipelines included.
    #[must_use]
    pub fn values(&self) -> Vec<&Value> {
        let mut item = Item::new(String::new());
        item.pipeline(self);
        item.values
    }

    /// The position a pipeline starts at, when it starts at one.
    #[must_use]
    pub fn location(&self) -> Option<&Location> {
        match &self.source {
            Source::At(location) => Some(location),
            Source::Template(_) => None,
        }
    }
}

/// A named value of a half.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Let {
    /// The name.
    pub name: String,
    /// How to compute it.
    pub pipeline: Pipeline,
    /// It depends only on secrets, so it is computed once at load.
    pub fixed: bool,
}

/// What a half opens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Content {
    /// One ciphertext that holds the whole business content.
    Data(Pipeline),
    /// Fields encrypted one by one, each left in place.
    Fields(Vec<(Location, Vec<Step>)>),
}

/// A signature over parts of the message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sign {
    /// Where the signature sits.
    pub at: Pipeline,
    /// How it is computed.
    pub is: Pipeline,
}

/// When a response is encrypted at all.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Condition {
    /// Positions that must be present and not empty.
    pub has: Vec<Location>,
    /// Positions that must hold this text.
    pub equals: Vec<(Location, String)>,
}

/// The request or response half of a recipe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Half {
    /// When the response half applies. Absent in the request half.
    pub when: Option<Condition>,
    /// Named values, each after the values it uses.
    pub lets: Vec<Let>,
    /// What is opened.
    pub content: Content,
    /// Plain fields allowed next to the ciphertext.
    pub beside: Vec<Pipeline>,
    /// The signature.
    pub sign: Option<Sign>,
}

/// One item of a half and all it is made of, templates and nested pipelines included.
#[derive(Debug)]
pub struct Item<'a> {
    /// The item as errors name it, such as `let.key` or `fields[1]`.
    pub at: String,
    /// Its steps.
    pub steps: Vec<&'a Step>,
    /// The named values its templates and steps use.
    pub values: Vec<&'a Value>,
}

impl<'a> Item<'a> {
    fn new(at: String) -> Self {
        Self {
            at,
            steps: Vec::new(),
            values: Vec::new(),
        }
    }

    fn steps(&mut self, steps: &'a [Step]) {
        for step in steps {
            self.values.extend(step.values());
            self.steps.push(step);
        }
    }

    fn pipeline(&mut self, pipeline: &'a Pipeline) {
        if let Source::Template(pieces) = &pipeline.source {
            for piece in pieces {
                match piece {
                    Piece::Value(value) => self.values.push(value),
                    Piece::Pipeline(inner) => self.pipeline(inner),
                    Piece::Text(_) | Piece::At(_) => {}
                }
            }
        }
        self.steps(&pipeline.steps);
    }
}

impl Half {
    /// Everything the half runs, item by item: `let`s, the content, `beside` and the signature.
    /// Whatever asks what a half uses asks this, so that no part of it is left out.
    #[must_use]
    pub fn items(&self) -> Vec<Item<'_>> {
        let mut items = Vec::new();
        let mut of = |at: String, pipeline| {
            let mut item = Item::new(at);
            item.pipeline(pipeline);
            items.push(item);
        };
        for item in &self.lets {
            of(format!("let.{}", item.name), &item.pipeline);
        }
        match &self.content {
            Content::Data(pipeline) => of("data".to_owned(), pipeline),
            Content::Fields(fields) => {
                for (index, (_, steps)) in fields.iter().enumerate() {
                    let mut item = Item::new(format!("fields[{index}]"));
                    item.steps(steps);
                    items.push(item);
                }
            }
        }
        let mut of = |at: String, pipeline| {
            let mut item = Item::new(at);
            item.pipeline(pipeline);
            items.push(item);
        };
        for (index, pipeline) in self.beside.iter().enumerate() {
            of(format!("beside[{index}]"), pipeline);
        }
        if let Some(sign) = &self.sign {
            of("sign.at".to_owned(), &sign.at);
            of("sign.is".to_owned(), &sign.is);
        }
        items
    }
}

/// Which requests a recipe is for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct When {
    /// One of these paths.
    pub paths: Vec<PathPattern>,
    /// All of these positions.
    pub has: Vec<Location>,
}

/// One family of requests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recipe {
    /// Unique within the site.
    pub name: String,
    /// Which requests it is for.
    pub when: When,
    /// How the request is opened.
    pub request: Option<Half>,
    /// How the response is opened.
    pub response: Option<Half>,
}

/// The validated recipes of a site. Serializes back to the form they were read from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Takeover {
    source: serde_json::Value,
    recipes: Vec<Recipe>,
}

impl Serialize for Takeover {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.source.serialize(serializer)
    }
}

impl Takeover {
    /// Parses and validates `{"recipes": [...]}`.
    ///
    /// # Errors
    /// [`TakeoverError`] names the first invalid item.
    pub fn from_json(text: &str) -> Result<Self, TakeoverError> {
        let raw: Box<RawValue> =
            serde_json::from_str(text).map_err(|_| error("section", TakeoverReason::Shape))?;
        let mut section = members(&raw, "section")?;
        let list = section.require("recipes")?;
        section.finish()?;
        Self::from_recipes(&list)
    }

    fn from_recipes(written: &RawValue) -> Result<Self, TakeoverError> {
        let list = array(written, "recipes")?;
        if !(1..=RECIPES_MAX).contains(&list.len()) {
            return Err(error("recipes", TakeoverReason::Limit));
        }
        let mut recipes = Vec::with_capacity(list.len());
        let mut names = BTreeSet::new();
        for (index, raw) in list.iter().enumerate() {
            let at = format!("recipes[{index}]");
            let recipe = recipe(raw, &at)?;
            if !names.insert(recipe.name.clone()) {
                return Err(error(&format!("{at}.name"), TakeoverReason::Name));
            }
            recipes.push(recipe);
        }
        let written: serde_json::Value = serde_json::from_str(written.get())
            .map_err(|_| error("section", TakeoverReason::Shape))?;
        let source = serde_json::json!({ "recipes": written });
        Ok(Self { source, recipes })
    }

    /// The recipes, in the order written.
    #[must_use]
    pub fn recipes(&self) -> &[Recipe] {
        &self.recipes
    }

    /// Every `secret:` name that a recipe uses.
    #[must_use]
    pub fn secret_names(&self) -> BTreeSet<&str> {
        let mut names = BTreeSet::new();
        for recipe in &self.recipes {
            for half in [&recipe.request, &recipe.response].into_iter().flatten() {
                for item in half.items() {
                    for value in item.values {
                        if let Value::Secret(name) = value {
                            names.insert(name.as_str());
                        }
                    }
                    for step in item.steps {
                        if let Step::Rsa {
                            key: PrivateKey::Secret(name),
                            ..
                        }
                        | Step::Sm2 {
                            key: PrivateKey::Secret(name),
                            ..
                        } = step
                        {
                            names.insert(name.as_str());
                        }
                    }
                }
            }
        }
        names
    }
}

/// Where a page keeps a key that the gateway reads or replaces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyPlace {
    /// Written in the page itself.
    Html,
    /// In the script served at this path.
    Script(String),
    /// In the answer of the API at this path.
    Answer {
        /// The path of the API.
        path: String,
        /// The dotted position of the key in the answer; the whole answer when `None`.
        at: Option<String>,
    },
}

impl KeyPlace {
    /// The text of `in`.
    #[must_use]
    pub fn written(&self) -> String {
        match self {
            Self::Html => "html".to_owned(),
            Self::Script(path) => format!("script:{path}"),
            Self::Answer { path, .. } => format!("answer:{path}"),
        }
    }
}

/// The public key of the origin that the gateway stands in for, as written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublicKey {
    /// The DER of an RSA public key in base64, on one line.
    Rsa(String),
    /// An SM2 public point: 128 lower case hex digits, without the leading `04`.
    Sm2(String),
}

impl PublicKey {
    /// The text of `key`.
    #[must_use]
    pub fn written(&self) -> &str {
        match self {
            Self::Rsa(text) | Self::Sm2(text) => text,
        }
    }
}

/// A public key of the origin that a page wraps with, which the gateway swaps for its own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwapEntry {
    /// Where the page keeps it.
    pub place: KeyPlace,
    /// The origin's public key.
    pub key: PublicKey,
}

/// A private key of the page's own, which opens its responses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PageEntry {
    /// Where the page keeps it.
    pub place: KeyPlace,
    /// The name of the secret that holds it.
    pub key: String,
}

/// The `takeover` section of a site: the recipes, and which stored secret each name stands for.
///
/// A secret is listed by the id under which the control plane stored it; its text is never part of
/// the configuration. A name that a recipe uses may still be missing here, because a secret that is
/// being typed in has no id yet: loading the recipes is what requires every one of them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiteTakeover {
    takeover: Takeover,
    secrets: BTreeMap<String, String>,
    swap: Vec<SwapEntry>,
    page: Vec<PageEntry>,
    paused: bool,
}

impl Serialize for SiteTakeover {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut section = serializer.serialize_map(None)?;
        section.serialize_entry("recipes", &self.takeover.source["recipes"])?;
        if !self.secrets.is_empty() {
            section.serialize_entry("secrets", &self.secrets)?;
        }
        if !self.swap.is_empty() {
            let swap: Vec<WrittenKey<'_>> = self
                .swap
                .iter()
                .map(|entry| WrittenKey::new(&entry.place, entry.key.written()))
                .collect();
            section.serialize_entry("swap", &swap)?;
        }
        if !self.page.is_empty() {
            let page: Vec<WrittenKey<'_>> = self
                .page
                .iter()
                .map(|entry| WrittenKey::new(&entry.place, &entry.key))
                .collect();
            section.serialize_entry("page", &page)?;
        }
        if self.paused {
            section.serialize_entry("paused", &true)?;
        }
        section.end()
    }
}

impl SiteTakeover {
    /// Parses and validates a section: `{"recipes": [...], "secrets": {"name": "id"},
    /// "swap": [...], "page": [...], "paused": false}`.
    ///
    /// # Errors
    /// [`TakeoverError`] names the first invalid item.
    pub fn from_json(text: &str) -> Result<Self, TakeoverError> {
        let raw: Box<RawValue> =
            serde_json::from_str(text).map_err(|_| error("section", TakeoverReason::Shape))?;
        let mut section = members(&raw, "section")?;
        let list = section.require("recipes")?;
        let listed = section.take("secrets");
        let swapped = section.take("swap");
        let paged = section.take("page");
        let paused = match section.take("paused") {
            Some(raw) => serde_json::from_str(raw.get())
                .map_err(|_| error("paused", TakeoverReason::Shape))?,
            None => false,
        };
        section.finish()?;
        let takeover = Takeover::from_recipes(&list)?;
        let mut secrets = BTreeMap::new();
        if let Some(listed) = listed {
            for (name, id) in members(&listed, "secrets")?.list {
                // A name that is not one could be a key pasted into the wrong place.
                if !identifier(&name) {
                    return Err(error("secrets", TakeoverReason::Name));
                }
                let id = string(&id, &format!("secrets.{name}"))?;
                secrets.insert(name, id);
            }
        }
        let swap = match swapped {
            Some(raw) => swap_entries(&raw)?,
            None => Vec::new(),
        };
        let page = match paged {
            Some(raw) => page_entries(&raw)?,
            None => Vec::new(),
        };
        let section = Self {
            takeover,
            secrets,
            swap,
            page,
            paused,
        };
        section.check_keys_are_configured()?;
        section.check_secrets()?;
        Ok(section)
    }

    /// The same section with these names standing for these stored secrets.
    ///
    /// # Errors
    /// The same as [`SiteTakeover::from_json`] for a secret entry.
    pub fn with_secrets(mut self, stored: BTreeMap<String, String>) -> Result<Self, TakeoverError> {
        if stored.keys().any(|name| !identifier(name)) {
            return Err(error("secrets", TakeoverReason::Name));
        }
        self.secrets.extend(stored);
        self.check_secrets()?;
        Ok(self)
    }

    fn check_secrets(&self) -> Result<(), TakeoverError> {
        if self.secrets.len() > SECRETS_MAX {
            return Err(error("secrets", TakeoverReason::Limit));
        }
        let used = self.secret_names();
        for (name, id) in &self.secrets {
            let at = format!("secrets.{name}");
            let is_id = id.len() == SECRET_ID_LEN
                && id
                    .bytes()
                    .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'));
            if !is_id {
                return Err(error(&at, TakeoverReason::Syntax));
            }
            if !used.contains(name.as_str()) {
                return Err(error(&at, TakeoverReason::SecretUnused));
            }
        }
        Ok(())
    }

    // A recipe that unwraps with a key of the gateway's or of the page needs one to be named.
    fn check_keys_are_configured(&self) -> Result<(), TakeoverError> {
        let uses = |wanted: &dyn Fn(&PrivateKey) -> bool| {
            self.takeover.recipes.iter().any(|recipe| {
                [&recipe.request, &recipe.response]
                    .into_iter()
                    .flatten()
                    .flat_map(Half::items)
                    .any(|item| {
                        item.steps.iter().any(|step| match step {
                            Step::Rsa { key, .. } | Step::Sm2 { key, .. } => wanted(key),
                            _ => false,
                        })
                    })
            })
        };
        if self.swap.is_empty() && uses(&|key| *key == PrivateKey::Swap) {
            return Err(error("swap", TakeoverReason::Parts));
        }
        if self.page.is_empty() && uses(&|key| *key == PrivateKey::Page) {
            return Err(error("page", TakeoverReason::Parts));
        }
        Ok(())
    }

    /// The recipes.
    #[must_use]
    pub fn takeover(&self) -> &Takeover {
        &self.takeover
    }

    /// The public keys of the origin that the pages wrap with.
    #[must_use]
    pub fn swap(&self) -> &[SwapEntry] {
        &self.swap
    }

    /// The private keys of the pages' own.
    #[must_use]
    pub fn page(&self) -> &[PageEntry] {
        &self.page
    }

    /// Every secret name in use: by a recipe, or as a page's private key.
    #[must_use]
    pub fn secret_names(&self) -> BTreeSet<&str> {
        let mut names = self.takeover.secret_names();
        names.extend(self.page.iter().map(|entry| entry.key.as_str()));
        names
    }

    /// Whether opening is switched off. The section still keeps the site away from external
    /// models.
    #[must_use]
    pub fn paused(&self) -> bool {
        self.paused
    }

    /// The id of the stored secret behind each name.
    #[must_use]
    pub fn secrets(&self) -> &BTreeMap<String, String> {
        &self.secrets
    }
}

#[derive(Serialize)]
struct WrittenKey<'a> {
    #[serde(rename = "in")]
    place: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    at: Option<&'a str>,
    key: &'a str,
}

impl<'a> WrittenKey<'a> {
    fn new(place: &'a KeyPlace, key: &'a str) -> Self {
        let at = match place {
            KeyPlace::Answer { at, .. } => at.as_deref(),
            KeyPlace::Html | KeyPlace::Script(_) => None,
        };
        Self {
            place: place.written(),
            at,
            key,
        }
    }
}

fn swap_entries(written: &RawValue) -> Result<Vec<SwapEntry>, TakeoverError> {
    let list = array(written, "swap")?;
    if list.len() > SWAPS_MAX {
        return Err(error("swap", TakeoverReason::Limit));
    }
    list.iter()
        .enumerate()
        .map(|(index, raw)| {
            let at = format!("swap[{index}]");
            let (place, key) = keyed(raw, &at)?;
            let key = public_key(&key)
                .ok_or_else(|| error(&format!("{at}.key"), TakeoverReason::Syntax))?;
            Ok(SwapEntry { place, key })
        })
        .collect()
}

fn page_entries(written: &RawValue) -> Result<Vec<PageEntry>, TakeoverError> {
    let list = array(written, "page")?;
    if list.len() > PAGE_KEYS_MAX {
        return Err(error("page", TakeoverReason::Limit));
    }
    list.iter()
        .enumerate()
        .map(|(index, raw)| {
            let at = format!("page[{index}]");
            let (place, key) = keyed(raw, &at)?;
            if !identifier(&key) {
                return Err(error(&format!("{at}.key"), TakeoverReason::Name));
            }
            Ok(PageEntry { place, key })
        })
        .collect()
}

/// The place and key of one `swap` or `page` entry.
fn keyed(raw: &RawValue, at: &str) -> Result<(KeyPlace, String), TakeoverError> {
    let mut entry = members(raw, at)?;
    let written = string(&entry.require("in")?, &format!("{at}.in"))?;
    let position = match entry.take("at") {
        Some(raw) => Some(string(&raw, &format!("{at}.at"))?),
        None => None,
    };
    let key = string(&entry.require("key")?, &format!("{at}.key"))?;
    entry.finish()?;
    let place = key_place(&written, position)
        .ok_or_else(|| error(&format!("{at}.in"), TakeoverReason::Syntax))?;
    Ok((place, key))
}

/// `html`, `script:<path>` or `answer:<path>`; only an answer has a position inside it.
fn key_place(written: &str, position: Option<String>) -> Option<KeyPlace> {
    let path = |text: &str| {
        (text.len() <= PLACE_BYTES_MAX
            && text.starts_with('/')
            && !text
                .chars()
                .any(|c| c.is_whitespace() || c.is_control() || c == '?' || c == '#'))
        .then(|| text.to_owned())
    };
    let dotted =
        |text: &str| text.len() <= PLACE_BYTES_MAX && text.split('.').all(|part| !part.is_empty());
    match written.split_once(':') {
        None if written == "html" && position.is_none() => Some(KeyPlace::Html),
        Some(("script", rest)) if position.is_none() => path(rest).map(KeyPlace::Script),
        Some(("answer", rest)) if position.as_deref().is_none_or(dotted) => {
            path(rest).map(|path| KeyPlace::Answer { path, at: position })
        }
        _ => None,
    }
}

/// An SM2 point in hex, with or without the leading `04` that pages write, or else the base64 of
/// an RSA key, as PEM or on one line. Whether it is a key at all, and of a size that is accepted,
/// is for whoever uses it to tell.
fn public_key(written: &str) -> Option<PublicKey> {
    let text = written.trim();
    let point = text
        .strip_prefix("04")
        .filter(|point| point.len() == SM2_KEY_CHARS)
        .unwrap_or(text);
    if point.len() == SM2_KEY_CHARS && point.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Some(PublicKey::Sm2(point.to_ascii_lowercase()));
    }
    let compact: String = text
        .lines()
        .filter(|line| !line.trim_start().starts_with("-----"))
        .flat_map(str::chars)
        .filter(|c| !c.is_whitespace())
        .collect();
    let base64 = compact
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'='));
    (base64 && RSA_KEY_CHARS.contains(&compact.len())).then_some(PublicKey::Rsa(compact))
}

fn error(at: &str, reason: TakeoverReason) -> TakeoverError {
    TakeoverError {
        at: at.to_owned(),
        reason,
    }
}

/// The members of one JSON object, which may not repeat a name.
struct Members {
    at: String,
    list: Vec<(String, Box<RawValue>)>,
}

impl Members {
    fn take(&mut self, name: &str) -> Option<Box<RawValue>> {
        let index = self.list.iter().position(|(member, _)| member == name)?;
        Some(self.list.remove(index).1)
    }

    fn require(&mut self, name: &str) -> Result<Box<RawValue>, TakeoverError> {
        self.take(name)
            .ok_or_else(|| error(&format!("{}.{name}", self.at), TakeoverReason::Parts))
    }

    fn finish(self) -> Result<(), TakeoverError> {
        if self.list.is_empty() {
            Ok(())
        } else {
            Err(error(&self.at, TakeoverReason::Shape))
        }
    }
}

struct Ordered(Vec<(String, Box<RawValue>)>);

impl<'de> Deserialize<'de> for Ordered {
    fn deserialize<D: Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        struct Reader;
        impl<'de> Visitor<'de> for Reader {
            type Value = Ordered;
            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("an object with named members")
            }
            fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Ordered, M::Error> {
                let mut list: Vec<(String, Box<RawValue>)> = Vec::new();
                let mut seen = BTreeSet::new();
                while let Some((name, raw)) = map.next_entry::<String, Box<RawValue>>()? {
                    if !seen.insert(name.clone()) {
                        return Err(serde::de::Error::custom("repeated member"));
                    }
                    list.push((name, raw));
                }
                Ok(Ordered(list))
            }
        }
        decoder.deserialize_map(Reader)
    }
}

fn members(raw: &RawValue, at: &str) -> Result<Members, TakeoverError> {
    let Ordered(list) =
        serde_json::from_str(raw.get()).map_err(|_| error(at, TakeoverReason::Shape))?;
    Ok(Members {
        at: at.to_owned(),
        list,
    })
}

fn array(raw: &RawValue, at: &str) -> Result<Vec<Box<RawValue>>, TakeoverError> {
    serde_json::from_str(raw.get()).map_err(|_| error(at, TakeoverReason::Shape))
}

fn string(raw: &RawValue, at: &str) -> Result<String, TakeoverError> {
    serde_json::from_str(raw.get()).map_err(|_| error(at, TakeoverReason::Shape))
}

fn strings(raw: &RawValue, at: &str, max: usize) -> Result<Vec<String>, TakeoverError> {
    let list = array(raw, at)?;
    if list.len() > max {
        return Err(error(at, TakeoverReason::Limit));
    }
    list.iter()
        .enumerate()
        .map(|(index, raw)| string(raw, &format!("{at}[{index}]")))
        .collect()
}

fn recipe(raw: &RawValue, at: &str) -> Result<Recipe, TakeoverError> {
    let mut object = members(raw, at)?;
    let name = string(&object.require("name")?, &format!("{at}.name"))?;
    if name.is_empty()
        || name.chars().count() > NAME_CHARS_MAX
        || name.chars().any(char::is_control)
    {
        return Err(error(&format!("{at}.name"), TakeoverReason::Name));
    }
    let when = when(&object.require("when")?, &format!("{at}.when"))?;
    let request = object.take("request");
    let response = object.take("response");
    object.finish()?;
    if request.is_none() && response.is_none() {
        return Err(error(&format!("{at}.request"), TakeoverReason::Parts));
    }
    let request = request
        .map(|raw| half(&raw, &format!("{at}.request"), Side::Request, None))
        .transpose()?;
    let response = response
        .map(|raw| {
            half(
                &raw,
                &format!("{at}.response"),
                Side::Response,
                request.as_ref(),
            )
        })
        .transpose()?;
    Ok(Recipe {
        name,
        when,
        request,
        response,
    })
}

fn when(raw: &RawValue, at: &str) -> Result<When, TakeoverError> {
    let mut object = members(raw, at)?;
    let paths = strings(&object.require("path")?, &format!("{at}.path"), PATHS_MAX)?;
    let has = object.take("has");
    object.finish()?;
    if paths.is_empty() {
        return Err(error(&format!("{at}.path"), TakeoverReason::Parts));
    }
    let paths = paths
        .iter()
        .enumerate()
        .map(|(index, text)| {
            PathPattern::parse(text)
                .ok_or_else(|| error(&format!("{at}.path[{index}]"), TakeoverReason::Syntax))
        })
        .collect::<Result<_, _>>()?;
    let has = match has {
        Some(raw) => positions(&raw, &format!("{at}.has"), Side::Request)?,
        None => Vec::new(),
    };
    Ok(When { paths, has })
}

/// The positions of a `has` list.
fn positions(raw: &RawValue, at: &str, side: Side) -> Result<Vec<Location>, TakeoverError> {
    strings(raw, at, HAS_MAX)?
        .iter()
        .enumerate()
        .map(|(index, text)| {
            let at = format!("{at}[{index}]");
            let found = location(text, false).ok_or_else(|| error(&at, TakeoverReason::Syntax))?;
            if found == Location::EveryQuery || !side.has(&found) {
                return Err(error(&at, TakeoverReason::Misplaced));
            }
            Ok(found)
        })
        .collect()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Side {
    Request,
    Response,
}

impl Side {
    /// A response has no query and no form.
    fn has(self, location: &Location) -> bool {
        self == Self::Request
            || matches!(
                location,
                Location::Body | Location::Json(_) | Location::Header(_)
            )
    }
}

fn half(
    raw: &RawValue,
    at: &str,
    side: Side,
    request: Option<&Half>,
) -> Result<Half, TakeoverError> {
    let mut object = members(raw, at)?;
    let when = object.take("when");
    let lets = object.take("let");
    let data = object.take("data");
    let fields = object.take("fields");
    let beside = object.take("beside");
    let sign = object.take("sign");
    object.finish()?;
    // Only a response says when it is encrypted, and only a request lists its neighbours.
    if side == Side::Request && when.is_some() {
        return Err(error(&format!("{at}.when"), TakeoverReason::Misplaced));
    }
    if side == Side::Response && beside.is_some() {
        return Err(error(&format!("{at}.beside"), TakeoverReason::Misplaced));
    }
    let when = when
        .map(|raw| condition(&raw, &format!("{at}.when")))
        .transpose()?;
    let lets = read_lets(lets.as_deref(), &format!("{at}.let"), side)?;
    let content = match (data, fields) {
        (Some(data), None) => {
            let place = format!("{at}.data");
            let pipeline = pipeline(&string(&data, &place)?, &place)?;
            check_data(&pipeline, &place, side)?;
            Content::Data(pipeline)
        }
        (None, Some(fields)) => {
            Content::Fields(read_fields(&fields, &format!("{at}.fields"), side)?)
        }
        _ => return Err(error(&format!("{at}.data"), TakeoverReason::Parts)),
    };
    let beside = match beside {
        Some(raw) => read_beside(&raw, &format!("{at}.beside"), side)?,
        None => Vec::new(),
    };
    let sign = sign
        .map(|raw| read_sign(&raw, &format!("{at}.sign"), side))
        .transpose()?;
    let mut half = Half {
        when,
        lets,
        content,
        beside,
        sign,
    };
    check_names(&half, at, request)?;
    order_lets(&mut half, at)?;
    check_derived(&half, at)?;
    Ok(half)
}

fn condition(raw: &RawValue, at: &str) -> Result<Condition, TakeoverError> {
    let mut object = members(raw, at)?;
    let has = object.take("has");
    let equals = object.take("equals");
    object.finish()?;
    let has = match has {
        Some(raw) => positions(&raw, &format!("{at}.has"), Side::Response)?,
        None => Vec::new(),
    };
    let equals = match equals {
        Some(raw) => {
            let at = format!("{at}.equals");
            let entries = members(&raw, &at)?.list;
            if entries.len() > EQUALS_MAX {
                return Err(error(&at, TakeoverReason::Limit));
            }
            entries
                .iter()
                .enumerate()
                .map(|(index, (key, value))| {
                    let at = format!("{at}[{index}]");
                    let found =
                        location(key, false).ok_or_else(|| error(&at, TakeoverReason::Syntax))?;
                    if !matches!(found, Location::Json(_) | Location::Header(_)) {
                        return Err(error(&at, TakeoverReason::Misplaced));
                    }
                    Ok((found, string(value, &at)?))
                })
                .collect::<Result<_, _>>()?
        }
        None => Vec::new(),
    };
    Ok(Condition { has, equals })
}

fn read_lets(raw: Option<&RawValue>, at: &str, side: Side) -> Result<Vec<Let>, TakeoverError> {
    let Some(raw) = raw else {
        return Ok(Vec::new());
    };
    let entries = members(raw, at)?.list;
    if entries.len() > LETS_MAX {
        return Err(error(at, TakeoverReason::Limit));
    }
    entries
        .iter()
        .enumerate()
        .map(|(index, (name, value))| {
            if !identifier(name) || name == "body" {
                return Err(error(&format!("{at}[{index}]"), TakeoverReason::Name));
            }
            let at = format!("{at}.{name}");
            let pipeline = pipeline(&string(value, &at)?, &at)?;
            check_pipeline(&pipeline, &at, side, Use::Let)?;
            Ok(Let {
                name: name.clone(),
                pipeline,
                fixed: false,
            })
        })
        .collect()
}

fn read_fields(
    raw: &RawValue,
    at: &str,
    side: Side,
) -> Result<Vec<(Location, Vec<Step>)>, TakeoverError> {
    let entries = members(raw, at)?.list;
    if entries.is_empty() {
        return Err(error(at, TakeoverReason::Parts));
    }
    if entries.len() > FIELDS_MAX {
        return Err(error(at, TakeoverReason::Limit));
    }
    entries
        .iter()
        .enumerate()
        .map(|(index, (key, value))| {
            let at = format!("{at}[{index}]");
            let found = location(key, false).ok_or_else(|| error(&at, TakeoverReason::Syntax))?;
            if !matches!(
                found,
                Location::Json(_) | Location::Form(_) | Location::Query(_)
            ) || !side.has(&found)
            {
                return Err(error(&at, TakeoverReason::Misplaced));
            }
            let text = string(value, &at)?;
            if text.len() > PIPELINE_BYTES_MAX {
                return Err(error(&at, TakeoverReason::Limit));
            }
            let steps = steps(&split(&text, " | "), &at)?;
            // A field is replaced by its plain text, which would lose the rest of a larger text.
            if steps.iter().any(Step::is_inside) {
                return Err(error(&at, TakeoverReason::Misplaced));
            }
            let pipeline = Pipeline {
                source: Source::At(found.clone()),
                steps,
            };
            check_pipeline(&pipeline, &at, side, Use::Open)?;
            Ok((found, pipeline.steps))
        })
        .collect()
}

fn read_beside(raw: &RawValue, at: &str, side: Side) -> Result<Vec<Pipeline>, TakeoverError> {
    strings(raw, at, BESIDE_MAX)?
        .iter()
        .enumerate()
        .map(|(index, text)| {
            let at = format!("{at}[{index}]");
            let pipeline = pipeline_with(text, &at, true)?;
            // A longer entry names a part or a member inside a value. The body and a header
            // are not fields themselves, so they can only be named that way.
            let named = match pipeline.location() {
                Some(Location::Json(_) | Location::Form(_) | Location::Query(_)) => {
                    pipeline.steps.last().is_none_or(Step::is_inside)
                }
                Some(Location::Body | Location::Header(_)) => {
                    pipeline.steps.last().is_some_and(Step::is_inside)
                }
                Some(Location::EveryQuery) | None => false,
            };
            if !named || !pipeline.steps.iter().all(Step::is_encoding) {
                return Err(error(&at, TakeoverReason::Misplaced));
            }
            check_pipeline(&pipeline, &at, side, Use::Read)?;
            Ok(pipeline)
        })
        .collect()
}

fn read_sign(raw: &RawValue, at: &str, side: Side) -> Result<Sign, TakeoverError> {
    let mut object = members(raw, at)?;
    let position = object.require("at")?;
    let is = object.require("is")?;
    object.finish()?;
    let place = format!("{at}.at");
    let position = pipeline(&string(&position, &place)?, &place)?;
    if position.location().is_none() || !position.steps.iter().all(Step::is_encoding) {
        return Err(error(&place, TakeoverReason::Misplaced));
    }
    check_pipeline(&position, &place, side, Use::Read)?;
    let place = format!("{at}.is");
    let is = pipeline(&string(&is, &place)?, &place)?;
    check_pipeline(&is, &place, side, Use::Sign)?;
    Ok(Sign { at: position, is })
}

fn check_data(pipeline: &Pipeline, at: &str, side: Side) -> Result<(), TakeoverError> {
    let usable = matches!(
        pipeline.location(),
        Some(
            Location::Body
                | Location::Json(_)
                | Location::Form(_)
                | Location::Query(_)
                | Location::EveryQuery
        )
    );
    if !usable {
        return Err(error(at, TakeoverReason::Misplaced));
    }
    check_pipeline(pipeline, at, side, Use::Open)
}

/// What a pipeline is for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Use {
    /// A named value.
    Let,
    /// The signature's value.
    Sign,
    /// A ciphertext, which is opened.
    Open,
    /// A position that is only read.
    Read,
}

fn check_pipeline(
    pipeline: &Pipeline,
    at: &str,
    side: Side,
    purpose: Use,
) -> Result<(), TakeoverError> {
    let misplaced = || error(at, TakeoverReason::Misplaced);
    match &pipeline.source {
        Source::At(location) => {
            if !side.has(location) || (*location == Location::EveryQuery && purpose != Use::Open) {
                return Err(misplaced());
            }
        }
        Source::Template(pieces) => {
            if !matches!(purpose, Use::Let | Use::Sign) {
                return Err(misplaced());
            }
            for piece in pieces {
                match piece {
                    Piece::Text(_) => {}
                    Piece::At(location) => {
                        if !side.has(location) || *location == Location::EveryQuery {
                            return Err(misplaced());
                        }
                    }
                    Piece::Value(value) => check_side(value, side).ok_or_else(misplaced)?,
                    Piece::Pipeline(inner) => {
                        check_pipeline(inner, at, side, purpose)?;
                        if inner.swap_at().is_some() {
                            return Err(misplaced());
                        }
                    }
                }
            }
        }
    }
    let mut swaps = 0;
    for (index, step) in pipeline.steps.iter().enumerate() {
        for value in step.values() {
            check_side(value, side).ok_or_else(misplaced)?;
        }
        // The engine must know where the other pieces are to have them judged.
        if matches!(pipeline.source, Source::Template(_))
            && matches!(step, Step::Part { .. } | Step::Field(_))
        {
            return Err(misplaced());
        }
        match step {
            Step::To(_) | Step::Upper | Step::Slice(..) => {
                if !matches!(purpose, Use::Let | Use::Sign) {
                    return Err(misplaced());
                }
            }
            Step::Hash(_) | Step::Hmac(..) => {
                if matches!(purpose, Use::Open | Use::Read) {
                    return Err(misplaced());
                }
            }
            Step::Pbkdf2 { .. } => {
                if purpose != Use::Let {
                    return Err(misplaced());
                }
            }
            Step::Rsa { key, .. } | Step::Sm2 { key, .. } => {
                if matches!(purpose, Use::Read | Use::Sign) {
                    return Err(misplaced());
                }
                match key {
                    PrivateKey::Swap => {
                        swaps += 1;
                        // Only the gateway's own key is wrapped again, so the steps in front of it
                        // must be ones that can be done backwards.
                        if side != Side::Request
                            || pipeline.location().is_none()
                            || !pipeline.steps[..index].iter().all(Step::is_encoding)
                        {
                            return Err(misplaced());
                        }
                    }
                    PrivateKey::Page => {
                        if side != Side::Response {
                            return Err(misplaced());
                        }
                    }
                    PrivateKey::Secret(_) => {}
                }
            }
            _ => {}
        }
    }
    if swaps > 1 {
        return Err(misplaced());
    }
    Ok(())
}

fn check_side(value: &Value, side: Side) -> Option<()> {
    (side == Side::Response || !matches!(value, Value::Request(_) | Value::RequestAt(_)))
        .then_some(())
}

/// Every name a half uses is defined; the error says which item uses the one that is not.
fn check_names(half: &Half, at: &str, request: Option<&Half>) -> Result<(), TakeoverError> {
    let defined = |half: &Half, name: &str| half.lets.iter().any(|item| item.name == name);
    let known = |value: &Value| match value {
        Value::Let(name) => defined(half, name),
        Value::Request(name) => request.is_some_and(|request| defined(request, name)),
        Value::RequestAt(_) => request.is_some(),
        Value::Secret(_) => true,
    };
    for item in half.items() {
        if !item.values.iter().all(|value| known(value)) {
            let at = format!("{at}.{}", item.at);
            return Err(error(&at, TakeoverReason::Undefined));
        }
    }
    Ok(())
}

/// Puts every `let` after the ones it uses, and marks those that depend on secrets alone.
/// The order written is not kept: a stored JSON object may come back with its members moved.
fn order_lets(half: &mut Half, at: &str) -> Result<(), TakeoverError> {
    let mut pending: BTreeMap<String, Let> = std::mem::take(&mut half.lets)
        .into_iter()
        .map(|item| (item.name.clone(), item))
        .collect();
    let mut ordered: Vec<Let> = Vec::with_capacity(pending.len());
    let mut fixed = BTreeSet::new();
    while !pending.is_empty() {
        let ready = pending
            .values()
            .find(|item| {
                item.pipeline.values().iter().all(|value| match value {
                    Value::Let(name) => !pending.contains_key(name),
                    _ => true,
                })
            })
            .map(|item| item.name.clone());
        let Some(mut item) = ready.and_then(|name| pending.remove(&name)) else {
            return Err(error(&format!("{at}.let"), TakeoverReason::Cycle));
        };
        item.fixed = secrets_only(&item.pipeline, &fixed);
        if item.fixed {
            fixed.insert(item.name.clone());
        }
        ordered.push(item);
    }
    half.lets = ordered;
    Ok(())
}

fn secrets_only(pipeline: &Pipeline, fixed: &BTreeSet<String>) -> bool {
    let known = |value: &Value| match value {
        Value::Secret(_) => true,
        Value::Let(name) => fixed.contains(name),
        Value::Request(_) | Value::RequestAt(_) => false,
    };
    let source = match &pipeline.source {
        Source::At(_) => false,
        Source::Template(pieces) => pieces.iter().all(|piece| match piece {
            Piece::Text(_) => true,
            Piece::Value(value) => known(value),
            Piece::At(_) | Piece::Pipeline(_) => false,
        }),
    };
    source
        && pipeline
            .steps
            .iter()
            .all(|step| step.values().into_iter().all(&known))
}

/// A slow derivation is done once at load, so it cannot depend on the message.
fn check_derived(half: &Half, at: &str) -> Result<(), TakeoverError> {
    for item in &half.lets {
        let slow = item
            .pipeline
            .steps
            .iter()
            .any(|step| matches!(step, Step::Pbkdf2 { .. }));
        if slow && !item.fixed {
            return Err(error(
                &format!("{at}.let.{}", item.name),
                TakeoverReason::Misplaced,
            ));
        }
    }
    Ok(())
}

fn identifier(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= IDENTIFIER_MAX
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
}

/// Splits at `separator` outside quotes.
fn split<'a>(text: &'a str, separator: &str) -> Vec<&'a str> {
    let mut parts = Vec::new();
    let (mut quoted, mut start, mut skip) = (false, 0, 0);
    for (index, c) in text.char_indices() {
        if index < skip {
            continue;
        }
        if c == '\'' {
            quoted = !quoted;
        } else if !quoted && text[index..].starts_with(separator) {
            parts.push(&text[start..index]);
            start = index + separator.len();
            skip = start;
        }
    }
    parts.push(&text[start..]);
    parts
}

fn pipeline(text: &str, at: &str) -> Result<Pipeline, TakeoverError> {
    pipeline_with(text, at, false)
}

/// `each` allows `[]` in JSON positions, which only `beside` uses.
fn pipeline_with(text: &str, at: &str, each: bool) -> Result<Pipeline, TakeoverError> {
    if text.len() > PIPELINE_BYTES_MAX {
        return Err(error(at, TakeoverReason::Limit));
    }
    let syntax = || error(at, TakeoverReason::Syntax);
    let (source, rest) = if let Some(body) = text.strip_prefix("= ") {
        let (pieces, rest) = template(body, at)?;
        if !pieces.iter().any(|piece| !matches!(piece, Piece::Text(_))) {
            // A template of text alone would be a key written into the recipe.
            return Err(error(at, TakeoverReason::LiteralKey));
        }
        (Source::Template(pieces), rest)
    } else {
        let (head, rest) = match split(text, " | ").first() {
            Some(head) => (*head, text[head.len()..].strip_prefix(" | ")),
            None => return Err(syntax()),
        };
        (
            Source::At(location(head.trim(), each).ok_or_else(syntax)?),
            rest,
        )
    };
    let steps = match rest {
        Some(rest) => steps(&split(rest, " | "), at)?,
        None => Vec::new(),
    };
    Ok(Pipeline { source, steps })
}

/// The pieces of a template, and the steps after the first ` | ` outside braces.
fn template<'a>(body: &'a str, at: &str) -> Result<(Vec<Piece>, Option<&'a str>), TakeoverError> {
    let syntax = || error(at, TakeoverReason::Syntax);
    let mut pieces = Vec::new();
    let mut literal = String::new();
    let mut index = 0;
    let mut rest = None;
    while let Some(c) = body[index..].chars().next() {
        if body[index..].starts_with(" | ") {
            rest = Some(&body[index + 3..]);
            break;
        }
        if c == '{' {
            let mut quoted = false;
            let end = body[index + 1..]
                .char_indices()
                .find(|&(_, c)| {
                    if c == '\'' {
                        quoted = !quoted;
                    }
                    !quoted && (c == '}' || c == '{')
                })
                .filter(|&(_, c)| c == '}')
                .map(|(offset, _)| index + 1 + offset)
                .ok_or_else(syntax)?;
            if !literal.is_empty() {
                pieces.push(Piece::Text(std::mem::take(&mut literal)));
            }
            pieces.push(piece(&body[index + 1..end], at)?);
            index = end + 1;
            continue;
        }
        if c == '}' {
            return Err(syntax());
        }
        literal.push(c);
        index += c.len_utf8();
    }
    if !literal.is_empty() {
        pieces.push(Piece::Text(literal));
    }
    Ok((pieces, rest))
}

fn piece(inner: &str, at: &str) -> Result<Piece, TakeoverError> {
    let syntax = || error(at, TakeoverReason::Syntax);
    if split(inner, " | ").len() > 1 {
        if inner.starts_with('=') {
            return Err(syntax());
        }
        return Ok(Piece::Pipeline(Box::new(pipeline(inner, at)?)));
    }
    if let Some(found) = location(inner, false) {
        return Ok(Piece::At(found));
    }
    value(inner).map(Piece::Value).ok_or_else(syntax)
}

fn location(text: &str, each: bool) -> Option<Location> {
    if text == "body" {
        return Some(Location::Body);
    }
    let (kind, name) = text.split_once(':')?;
    let plain = |name: &str| {
        !name.is_empty()
            && !name
                .chars()
                .any(|c| c.is_whitespace() || c.is_control() || "{}|'".contains(c))
    };
    if !plain(name) {
        return None;
    }
    match kind {
        "json" => {
            let mut path = Vec::new();
            for mut part in name.split('.') {
                let mut items = 0;
                while let Some(shorter) = part.strip_suffix("[]").filter(|_| each) {
                    part = shorter;
                    items += 1;
                }
                if part.is_empty() || part.contains(['[', ']']) {
                    return None;
                }
                path.push(Segment::Key(part.to_owned()));
                path.extend(std::iter::repeat_n(Segment::Each, items));
            }
            Some(Location::Json(path))
        }
        "form" => Some(Location::Form(name.to_owned())),
        "query" if name == "*" => Some(Location::EveryQuery),
        "query" => Some(Location::Query(name.to_owned())),
        "header"
            if name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte)) =>
        {
            Some(Location::Header(name.to_ascii_lowercase()))
        }
        _ => None,
    }
}

/// A named value. Text in quotes is a literal, which no key may be.
fn value(text: &str) -> Option<Value> {
    if let Some(name) = text.strip_prefix("secret:") {
        return identifier(name).then(|| Value::Secret(name.to_owned()));
    }
    if let Some(name) = text.strip_prefix("request.") {
        if let Some(found) = location(name, false) {
            return (found != Location::EveryQuery).then_some(Value::RequestAt(found));
        }
        return identifier(name).then(|| Value::Request(name.to_owned()));
    }
    (identifier(text) && text != "body").then(|| Value::Let(text.to_owned()))
}

fn quoted(text: &str) -> Option<&str> {
    text.strip_prefix('\'')?.strip_suffix('\'')
}

fn steps(texts: &[&str], at: &str) -> Result<Vec<Step>, TakeoverError> {
    if texts.len() > STEPS_MAX {
        return Err(error(at, TakeoverReason::Limit));
    }
    texts.iter().map(|text| step(text, at)).collect()
}

fn digest(name: &str) -> Option<Digest> {
    Some(match name {
        "md5" => Digest::Md5,
        "sha1" => Digest::Sha1,
        "sha256" => Digest::Sha256,
        "sha512" => Digest::Sha512,
        "sm3" => Digest::Sm3,
        _ => return None,
    })
}

fn block_cipher(name: &str) -> Option<(Cipher, CipherMode)> {
    use Cipher::{Aes, Des, Des3, Sm4};
    use CipherMode::{Cbc, Cfb, Ctr, Ecb, Gcm};
    Some(match name {
        "aes-ecb" => (Aes, Ecb),
        "aes-cbc" => (Aes, Cbc),
        "aes-cfb" => (Aes, Cfb),
        "aes-ctr" => (Aes, Ctr),
        "aes-gcm" => (Aes, Gcm),
        "sm4-ecb" => (Sm4, Ecb),
        "sm4-cbc" => (Sm4, Cbc),
        "des-ecb" => (Des, Ecb),
        "des-cbc" => (Des, Cbc),
        "des3-ecb" => (Des3, Ecb),
        "des3-cbc" => (Des3, Cbc),
        _ => return None,
    })
}

fn step(text: &str, at: &str) -> Result<Step, TakeoverError> {
    let syntax = || error(at, TakeoverReason::Syntax);
    let words: Vec<&str> = split(text.trim(), " ")
        .into_iter()
        .filter(|word| !word.is_empty())
        .collect();
    let (&name, args) = words.split_first().ok_or_else(syntax)?;
    // A key in quotes is the mistake worth naming.
    let key = |text: &str| {
        if quoted(text).is_some() || text.starts_with("hex'") {
            return Err(error(at, TakeoverReason::LiteralKey));
        }
        value(text).ok_or_else(syntax)
    };
    if let Some((cipher, mode)) = block_cipher(name) {
        return cipher_step(cipher, mode, args, at, key);
    }
    let number = |text: &str| text.parse::<usize>().map_err(|_| syntax());
    Ok(match (name, args) {
        ("base64", []) => Step::Base64,
        ("hex", []) => Step::Hex,
        ("url", []) => Step::Url,
        ("upper", []) => Step::Upper,
        ("to", ["base64"]) => Step::To(Encoding::Base64),
        ("to", ["hex"]) => Step::To(Encoding::Hex),
        ("slice", [start, end]) => {
            let (start, end) = (number(start)?, number(end)?);
            if start > end {
                return Err(syntax());
            }
            Step::Slice(start, end)
        }
        ("drop", [prefix]) => Step::Drop(
            quoted(prefix)
                .filter(|prefix| !prefix.is_empty())
                .ok_or_else(syntax)?
                .to_owned(),
        ),
        ("part", [place, separator]) => {
            let (index, count) = place.split_once('/').ok_or_else(syntax)?;
            let (index, count) = (number(index)?, number(count)?);
            let separator = quoted(separator)
                .filter(|separator| !separator.is_empty())
                .ok_or_else(syntax)?;
            if index >= count || count > PARTS_MAX {
                return Err(syntax());
            }
            Step::Part {
                index,
                count,
                separator: separator.to_owned(),
            }
        }
        ("field", [member]) if identifier(member) => Step::Field((*member).to_owned()),
        ("cryptojs", [passphrase]) => Step::CryptoJs(key(passphrase)?),
        ("rsa-pkcs1" | "rsa-oaep" | "rsa-oaep-sha256", [private]) => Step::Rsa {
            padding: match name {
                "rsa-pkcs1" => RsaPadding::Pkcs1,
                "rsa-oaep" => RsaPadding::Oaep,
                _ => RsaPadding::OaepSha256,
            },
            key: private_key(private, at)?,
        },
        ("sm2", [private, order @ ..]) if order.len() <= 1 => {
            let key = private_key(private, at)?;
            if key == PrivateKey::Page {
                return Err(error(at, TakeoverReason::Misplaced));
            }
            Step::Sm2 {
                key,
                order: match order.first() {
                    None | Some(&"c1c3c2") => Sm2Order::C1C3C2,
                    Some(&"c1c2c3") => Sm2Order::C1C2C3,
                    Some(_) => return Err(syntax()),
                },
            }
        }
        ("pbkdf2", [salt, rounds, length, hash]) => {
            let rounds = u32::try_from(number(rounds)?).map_err(|_| syntax())?;
            let length = number(length)?;
            if !(1..=ROUNDS_MAX).contains(&rounds) || !(1..=DERIVED_BYTES_MAX).contains(&length) {
                return Err(error(at, TakeoverReason::Limit));
            }
            Step::Pbkdf2 {
                salt: key(salt)?,
                rounds,
                length,
                digest: digest(hash).ok_or_else(syntax)?,
            }
        }
        (name, []) => Step::Hash(digest(name).ok_or_else(syntax)?),
        (name, [secret]) => {
            let digest = name
                .strip_prefix("hmac-")
                .and_then(digest)
                .ok_or_else(syntax)?;
            Step::Hmac(digest, key(secret)?)
        }
        _ => return Err(syntax()),
    })
}

fn private_key(text: &str, at: &str) -> Result<PrivateKey, TakeoverError> {
    Ok(match text {
        "swap" => PrivateKey::Swap,
        "page" => PrivateKey::Page,
        _ => match value(text) {
            Some(Value::Secret(name)) => PrivateKey::Secret(name),
            _ if quoted(text).is_some() || text.starts_with("hex'") => {
                return Err(error(at, TakeoverReason::LiteralKey));
            }
            _ => return Err(error(at, TakeoverReason::Syntax)),
        },
    })
}

fn cipher_step(
    cipher: Cipher,
    mode: CipherMode,
    args: &[&str],
    at: &str,
    key: impl Fn(&str) -> Result<Value, TakeoverError>,
) -> Result<Step, TakeoverError> {
    let syntax = || error(at, TakeoverReason::Syntax);
    let (&first, options) = args.split_first().ok_or_else(syntax)?;
    let (mut iv, mut zero_pad) = (None, false);
    for option in options {
        if let Some(text) = option.strip_prefix("iv=") {
            if iv.is_some() {
                return Err(syntax());
            }
            iv = Some(if text == "prefix" {
                Iv::Prefix
            } else if let Some(hex) = text.strip_prefix("hex").and_then(quoted) {
                Iv::Literal(decode_hex(hex).ok_or_else(syntax)?)
            } else if let Some(literal) = quoted(text) {
                Iv::Literal(literal.as_bytes().to_vec())
            } else {
                Iv::Value(value(text).ok_or_else(syntax)?)
            });
        } else if *option == "pad=zero" && matches!(mode, CipherMode::Ecb | CipherMode::Cbc) {
            zero_pad = true;
        } else {
            return Err(syntax());
        }
    }
    // ECB takes no IV, every other mode needs one.
    if iv.is_some() == (mode == CipherMode::Ecb) {
        return Err(syntax());
    }
    let block = if matches!(cipher, Cipher::Aes | Cipher::Sm4) {
        16
    } else {
        8
    };
    // GCM takes an IV of any length; every other mode one block.
    if let Some(Iv::Literal(literal)) = &iv
        && mode != CipherMode::Gcm
        && literal.len() != block
    {
        return Err(syntax());
    }
    Ok(Step::Cipher {
        cipher,
        mode,
        key: key(first)?,
        iv,
        zero_pad,
    })
}

#[cfg(test)]
mod tests;
