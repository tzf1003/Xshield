//! Writing takeover recipes from what one trial recorded (#440).
//!
//! [`solve`] looks at the exchanges of a trial, the texts of the application's scripts and the
//! keys that were seen, and proposes recipes. It is told nothing about which application it looks
//! at. A recipe is only proposed when this engine opens every recorded message it is meant for,
//! and only proven keys are used: what opens must be worth 40 bits of evidence.
//!
//! Nothing here logs, and the inputs hold secrets: no type prints its contents.

mod cipher;
mod draft;
mod eval;
mod flow;
mod keys;
mod literal;
mod text;

use std::collections::BTreeMap;
use std::fmt;
use std::time::{Duration, Instant};

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Value, json};
use zeroize::Zeroizing;

/// A key or password, never printed and cleared when dropped.
#[derive(Clone, Default)]
struct Secret(Zeroizing<String>);

impl fmt::Debug for Secret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Secret")
    }
}

impl Serialize for Secret {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for Secret {
    fn deserialize<D: Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        String::deserialize(decoder).map(|text| Self(Zeroizing::new(text)))
    }
}

/// A body as text, or in base64 when it is none.
#[derive(Serialize, Deserialize)]
#[serde(untagged)]
enum Body {
    Text(String),
    Bytes { base64: String },
}

impl Default for Body {
    fn default() -> Self {
        Self::Text(String::new())
    }
}

#[derive(Serialize, Deserialize)]
struct WireRequest {
    #[serde(default)]
    method: String,
    path: String,
    #[serde(default)]
    query: String,
    #[serde(default)]
    headers: Vec<(String, String)>,
    #[serde(default)]
    body: Body,
}

#[derive(Serialize, Deserialize)]
struct WireAnswer {
    #[serde(default)]
    status: u16,
    #[serde(default)]
    headers: Vec<(String, String)>,
    #[serde(default)]
    body: Body,
}

#[derive(Serialize, Deserialize)]
struct Recorded {
    n: u64,
    request: WireRequest,
    #[serde(default)]
    login: String,
    /// How the gateway of the trial put keys back: `""`, `"loose"`, or `"recipe"`.
    #[serde(default)]
    put: String,
    answer: WireAnswer,
}

#[derive(Serialize, Deserialize)]
struct ScriptStrings {
    /// The script mentions encryption.
    #[serde(default)]
    hot: bool,
    texts: Vec<String>,
}

#[derive(Serialize, Deserialize)]
struct FoundKey {
    n: u64,
    kind: String,
    key: String,
    #[serde(rename = "in")]
    within: String,
    #[serde(default)]
    at: Option<String>,
    #[serde(default)]
    swapped: bool,
}

#[derive(Serialize, Deserialize)]
struct SwapEntry {
    kind: String,
    gateway: Secret,
    origin: String,
}

#[derive(Serialize, Deserialize)]
struct PageEntry {
    #[serde(rename = "in")]
    within: String,
    key: Secret,
}

/// What one trial recorded.
#[derive(Serialize, Deserialize)]
pub struct Trial {
    exchanges: Vec<Recorded>,
    #[serde(default)]
    strings: Vec<ScriptStrings>,
    #[serde(default)]
    found: Vec<FoundKey>,
    #[serde(default)]
    swap: Vec<SwapEntry>,
    #[serde(default)]
    page: Vec<PageEntry>,
}

impl fmt::Debug for Trial {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Trial")
            .field("exchanges", &self.exchanges.len())
            .finish_non_exhaustive()
    }
}

/// The recipes and secrets a site has already.
#[derive(Serialize, Deserialize)]
pub struct Start {
    #[serde(default = "no_recipes")]
    takeover: Value,
    #[serde(default)]
    secrets: BTreeMap<String, Secret>,
    /// Origin keys that are never replaced.
    #[serde(default)]
    leave: Vec<String>,
}

fn no_recipes() -> Value {
    json!({ "recipes": [] })
}

impl Default for Start {
    fn default() -> Self {
        Self {
            takeover: no_recipes(),
            secrets: BTreeMap::new(),
            leave: Vec::new(),
        }
    }
}

impl fmt::Debug for Start {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Start")
    }
}

/// Where a public key of the origin is replaced.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct Replace {
    #[serde(rename = "in")]
    within: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    at: Option<String>,
    key: String,
}

#[derive(Serialize)]
struct PageUsed {
    #[serde(rename = "in")]
    within: String,
    key: Secret,
}

/// The proposal of [`solve`].
#[derive(Serialize)]
pub struct Draft {
    /// `{"recipes": [...]}`, as `takeover` of a site; empty when nothing was found.
    takeover: Value,
    /// The public keys of the origin to replace, and where.
    swap: Vec<Replace>,
    /// The private keys written in the scripts that open something.
    page: Vec<PageUsed>,
    /// The secrets the recipes name.
    secrets: BTreeMap<String, Secret>,
    /// Keys that must not be replaced.
    leave: Vec<String>,
    /// Keys handed out in answers that should be replaced.
    wanted: Vec<String>,
    /// Per exchange: `plain`, `opened`, `again`, `reload` or `unopened`, and the recipe.
    exchanges: BTreeMap<String, (String, Option<String>)>,
    /// What stays unexplained: exchange, place and `content`, `signature` or `note`.
    left: Vec<(u64, String, String)>,
    /// Paths that look like a key agreement.
    agreement: Vec<String>,
    /// How many keys were tried.
    tries: u64,
    /// The deadline passed: this is what was found until then.
    late: bool,
}

impl fmt::Debug for Draft {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Draft")
            .field("exchanges", &self.exchanges.len())
            .field("late", &self.late)
            .finish_non_exhaustive()
    }
}

impl Draft {
    fn nothing(late: bool) -> Self {
        Self {
            takeover: no_recipes(),
            swap: Vec::new(),
            page: Vec::new(),
            secrets: BTreeMap::new(),
            leave: Vec::new(),
            wanted: Vec::new(),
            exchanges: BTreeMap::new(),
            left: Vec::new(),
            agreement: Vec::new(),
            tries: 0,
            late,
        }
    }
}

/// How long after the deadline the recipes found are still checked, and half of how long after it
/// the draft is still written out.
const GRACE: Duration = Duration::from_millis(150);

/// Proposes recipes for what a trial recorded, starting from what the site has. Returns what it
/// found by `deadline`, and soon after it. When time ran out the draft says `late`, and it says
/// nothing of the exchanges it did not get to.
#[must_use]
pub fn solve(trial: &Trial, start: &Start, deadline: Instant) -> Draft {
    if Instant::now() >= deadline {
        return Draft::nothing(true);
    }
    match flow::Solver::new(trial, start, deadline) {
        Some(solver) => solver.solve(),
        None => Draft::nothing(Instant::now() >= deadline),
    }
}
