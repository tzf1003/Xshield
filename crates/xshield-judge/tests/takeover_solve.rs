//! The recipes that `takeover::solve` writes, checked on what one trial recorded and then on
//! messages it has not seen. The trials in `data/solve` are made up; their keys are made for the
//! test and guard nothing.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use openssl::base64::{decode_block, encode_block};
use openssl::hash::{MessageDigest, hash};
use openssl::symm::{Cipher, encrypt, encrypt_aead};
use serde_json::{Value, json};
use xshield_core::context::takeover::Takeover;
use xshield_judge::takeover::{
    Answer, Engine, Keys, Outcome, PageKey, Request, Response, Start, SwapKey, Trial, solve,
};
use zeroize::Zeroizing;

const GROUPS: [&str; 6] = ["recorded", "made-up", "handed", "start", "plain", "closed"];

fn files(group: &str) -> Vec<PathBuf> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/data/solve")
        .join(group);
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| entry.path())
        .collect();
    files.sort();
    files
}

fn strings(value: &Value) -> BTreeSet<String> {
    value
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|item| item.as_str().map(str::to_owned))
        .collect()
}

fn hex(text: &str) -> Vec<u8> {
    (0..text.len() / 2)
        .filter_map(|i| u8::from_str_radix(text.get(2 * i..2 * i + 2)?, 16).ok())
        .collect()
}

fn body(value: &Value) -> Vec<u8> {
    match value {
        Value::String(text) => text.as_bytes().to_vec(),
        _ => decode_block(value["base64"].as_str().unwrap_or("")).unwrap_or_default(),
    }
}

fn headers(value: &Value) -> Vec<(String, Vec<u8>)> {
    value
        .as_array()
        .into_iter()
        .flatten()
        .map(|pair| {
            (
                pair[0].as_str().unwrap_or("").to_owned(),
                pair[1].as_str().unwrap_or("").as_bytes().to_vec(),
            )
        })
        .collect()
}

/// The gateway's keys, or with `own` those of the origin in their place.
fn swap_keys(trial: &Value, used: &BTreeSet<String>, own: Option<&Value>) -> Vec<SwapKey> {
    trial["swap"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|pair| {
            let origin = pair["origin"].as_str()?;
            if !used.contains(origin) {
                return None;
            }
            let private = match own {
                Some(own) => own[origin].as_str()?,
                None => pair["gateway"].as_str()?,
            };
            if pair["kind"] == "sm2" {
                let origin = origin
                    .strip_prefix("04")
                    .filter(|_| origin.len() == 130)
                    .unwrap_or(origin);
                SwapKey::sm2(&hex(private), &hex(origin)).ok()
            } else {
                SwapKey::rsa(&decode_block(private).ok()?, &decode_block(origin).ok()?).ok()
            }
        })
        .collect()
}

struct Loaded {
    engine: Engine,
    swap: Vec<SwapKey>,
    page: Vec<PageKey>,
}

impl Loaded {
    fn keys(&self) -> Keys<'_> {
        Keys {
            swap: &self.swap,
            page: &self.page,
        }
    }
}

fn load(draft: &Value, swap: Vec<SwapKey>) -> Result<Loaded, String> {
    let takeover = Takeover::from_json(&draft["takeover"].to_string())
        .map_err(|error| format!("invalid recipes: {error}"))?;
    let secrets = draft["secrets"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(name, text)| {
            (
                name.clone(),
                Zeroizing::new(text.as_str().unwrap_or("").to_owned()),
            )
        })
        .collect();
    let engine = Engine::load(takeover, secrets).map_err(|error| format!("load: {error}"))?;
    let page = draft["page"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|entry| PageKey::rsa(&decode_block(entry["key"].as_str()?).ok()?).ok())
        .collect();
    Ok(Loaded { engine, swap, page })
}

struct Sent {
    path: String,
    query: String,
    headers: Vec<(String, Vec<u8>)>,
    body: Vec<u8>,
}

impl Sent {
    fn new(request: &Value) -> Self {
        Self {
            path: request["path"].as_str().unwrap_or("").to_owned(),
            query: request["query"].as_str().unwrap_or("").to_owned(),
            headers: headers(&request["headers"]),
            body: body(&request["body"]),
        }
    }

    /// Opens by the recipe chosen, with that recipe's name; `None` when no recipe is for it.
    fn open<'a>(
        &'a self,
        loaded: &Loaded,
        borrowed: &'a [(&'a str, &'a [u8])],
    ) -> Option<(xshield_judge::takeover::Opened, String)> {
        let request = Request {
            path: &self.path,
            query: &self.query,
            headers: borrowed,
            body: &self.body,
        };
        let chosen = loaded.engine.recipe_for(&request)?;
        let name = loaded.engine.recipe_name(&chosen).unwrap_or("").to_owned();
        Some((loaded.engine.open_request(chosen, &loaded.keys()), name))
    }

    fn borrowed(&self) -> Vec<(&str, &[u8])> {
        self.headers
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_slice()))
            .collect()
    }
}

fn pairs(query: &str) -> Vec<(String, String)> {
    let decode = |text: &str| {
        let bytes = text.replace('+', " ").into_bytes();
        let mut out = Vec::new();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%'
                && let Some(value) = bytes
                    .get(i + 1..i + 3)
                    .and_then(|h| std::str::from_utf8(h).ok())
                    .and_then(|h| u8::from_str_radix(h, 16).ok())
            {
                out.push(value);
                i += 3;
                continue;
            }
            out.push(bytes[i]);
            i += 1;
        }
        String::from_utf8_lossy(&out).into_owned()
    };
    query
        .split('&')
        .filter(|piece| !piece.is_empty())
        .map(|piece| {
            let (name, value) = piece.split_once('=').unwrap_or((piece, ""));
            (decode(name), decode(value))
        })
        .collect()
}

/// A request with nothing to open: `null` says that no recipe opens it, `"nothing"` that there
/// is nothing to open, whether or not a recipe is for it.
fn nothing(opens: &Value) -> bool {
    opens.is_null() || opens == "nothing"
}

/// Whether the outcome of a request says `opens`.
fn says(outcome: &Outcome, opens: &Value, sent: &Sent) -> Result<(), String> {
    match outcome {
        Outcome::Failed(reason) => Err(format!("failed: {}", reason.code())),
        Outcome::Nothing => {
            if nothing(opens) {
                Ok(())
            } else {
                Err("found nothing to open".to_owned())
            }
        }
        Outcome::Opened(judged) => {
            if let Some(query) = opens.get("query") {
                let want: Vec<(String, String)> = query
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|p| {
                        (
                            p[0].as_str().unwrap_or("").to_owned(),
                            p[1].as_str().unwrap_or("").to_owned(),
                        )
                    })
                    .collect();
                let got = pairs(judged.query.as_deref().unwrap_or(&sent.query));
                if want.iter().all(|pair| got.contains(pair)) {
                    Ok(())
                } else {
                    Err("the parameters say something else".to_owned())
                }
            } else if let Some(form) = opens.get("form") {
                let got = judged.body.as_ref().map(|b| String::from_utf8_lossy(b));
                if got.as_deref().map(pairs) == form.as_str().map(pairs) {
                    Ok(())
                } else {
                    Err("the form says something else".to_owned())
                }
            } else {
                let got: Value = judged
                    .body
                    .as_ref()
                    .and_then(|b| serde_json::from_slice(b).ok())
                    .unwrap_or(Value::Null);
                if got == *opens {
                    Ok(())
                } else {
                    Err("the body says something else".to_owned())
                }
            }
        }
    }
}

fn forwarded(opened: &xshield_judge::takeover::Opened, sent: &Sent) -> Sent {
    let forward = opened.forward();
    let mut headers = sent.headers.clone();
    for (name, value) in &forward.headers {
        for header in &mut headers {
            if header.0 == *name {
                header.1.clone_from(value);
            }
        }
    }
    Sent {
        path: sent.path.clone(),
        query: forward.query.clone().unwrap_or_else(|| sent.query.clone()),
        headers,
        body: forward.body.clone().unwrap_or_else(|| sent.body.clone()),
    }
}

/// Whether the recipe of this name opens requests.
fn opens_requests(draft: &Value, name: &str) -> bool {
    draft["takeover"]["recipes"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|recipe| recipe["name"] == name && recipe.get("request").is_some())
}

/// Uses the draft on a message it has not seen.
fn later(draft: &Value, loaded: &Loaded, origin: &Loaded, entry: &Value) -> Result<(), String> {
    let sent = Sent::new(&entry["request"]);
    let opens = &entry["opens"];
    let borrowed = sent.borrowed();
    let Some((opened, name)) = sent.open(loaded, &borrowed) else {
        return if nothing(opens) && entry["answerOpens"].is_null() {
            Ok(())
        } else {
            Err(format!("request {}: no recipe", sent.path))
        };
    };
    if opens.is_null() && opens_requests(draft, &name) {
        return Err(format!("request {}: a recipe opens it", sent.path));
    }
    says(&opened.outcome, opens, &sent).map_err(|e| format!("request {}: {e}", sent.path))?;
    if !nothing(opens) {
        let again = forwarded(&opened, &sent);
        let borrowed = again.borrowed();
        let (second, _) = again
            .open(origin, &borrowed)
            .ok_or("the origin has no recipe")?;
        says(&second.outcome, opens, &again)
            .map_err(|e| format!("forwarded {}: {e}", sent.path))?;
    }
    let answer = &entry["answer"];
    let answered = headers(&answer["headers"]);
    let borrowed: Vec<(&str, &[u8])> = answered
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_slice()))
        .collect();
    let bytes = body(&answer["body"]);
    let response = Response {
        headers: &borrowed,
        body: &bytes,
    };
    let want = &entry["answerOpens"];
    match loaded
        .engine
        .open_response(&opened, &response, &loaded.keys())
    {
        Answer::NotEncrypted if want.is_null() => Ok(()),
        Answer::NotEncrypted => Err(format!("answer {}: not read", sent.path)),
        Answer::Failed(reason) => Err(format!("answer {}: {}", sent.path, reason.code())),
        Answer::Opened(_) if want.is_null() => Err(format!(
            "answer {}: read, but it was not encrypted",
            sent.path
        )),
        Answer::Opened(content) => {
            let got: Value = serde_json::from_slice(&content).unwrap_or(Value::Null);
            let within = got
                .as_object()
                .is_some_and(|map| map.values().any(|v| v == want));
            if got == *want || within {
                Ok(())
            } else {
                Err(format!("answer {}: says something else", sent.path))
            }
        }
    }
}

fn check_expect(expect: &Value, draft: &Value, start: &Value) -> Vec<String> {
    let mut bad = Vec::new();
    for (n, want) in expect["exchanges"].as_object().into_iter().flatten() {
        let got = draft["exchanges"][n][0].as_str().unwrap_or("-");
        if Some(got) != want.as_str() {
            bad.push(format!("exchange {n}: {got}, not {want}"));
        }
    }
    for name in ["wanted", "leave", "agreement"] {
        if expect.get(name).is_some() && strings(&draft[name]) != strings(&expect[name]) {
            bad.push(format!(
                "{name} differs: {} not {}",
                draft[name], expect[name]
            ));
        }
    }
    let recipes = draft["takeover"]["recipes"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    if let Some(count) = expect["recipes"].as_u64()
        && recipes.len() as u64 != count
    {
        bad.push(format!("{} recipes, not {count}", recipes.len()));
    }
    for name in expect["kept"].as_array().into_iter().flatten() {
        let before = start["takeover"]["recipes"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|r| r["name"] == *name);
        if !recipes.iter().any(|r| Some(r) == before) {
            bad.push(format!("{name} is not kept"));
        }
    }
    let text = draft["takeover"].to_string();
    for used in expect["uses"].as_array().into_iter().flatten() {
        if !used.as_str().is_some_and(|used| text.contains(used)) {
            bad.push(format!("recipes do not use {used}"));
        }
    }
    let mut names = BTreeSet::new();
    if !recipes
        .iter()
        .all(|r| names.insert(r["name"].as_str().unwrap_or("").to_owned()))
    {
        bad.push("names repeat".to_owned());
    }
    bad
}

fn run(trial: &Value, start: &Value) -> (Value, Duration) {
    let recorded: Trial = serde_json::from_value(trial.clone()).expect("a trial");
    let start: Start = match start {
        Value::Null => Start::default(),
        start => serde_json::from_value(start.clone()).expect("a start"),
    };
    let began = Instant::now();
    let draft = solve(&recorded, &start, began + Duration::from_secs(120));
    (
        serde_json::to_value(draft).expect("a draft"),
        began.elapsed(),
    )
}

/// What is wrong with the draft for one file.
fn check(file: &Path) -> Vec<String> {
    let vector: Value =
        serde_json::from_slice(&std::fs::read(file).expect("a readable file")).expect("JSON");
    let trial = &vector["trial"];
    let start = &vector["start"];
    let mut bad = Vec::new();
    for stage in vector["stages"].as_array().into_iter().flatten() {
        let until = stage["until"].as_u64().unwrap_or(0);
        let mut part = trial.clone();
        for list in ["exchanges", "found"] {
            if let Some(entries) = part[list].as_array_mut() {
                entries.retain(|e| e["n"].as_u64().is_some_and(|n| n <= until));
            }
        }
        let (draft, _) = run(&part, start);
        bad.extend(
            check_expect(&stage["expect"], &draft, start)
                .into_iter()
                .map(|e| format!("stage {until}: {e}")),
        );
    }
    let (draft, took) = run(trial, start);
    bad.extend(check_expect(&vector["expect"], &draft, start));
    if draft["late"] != json!(false) {
        bad.push("late".to_owned());
    }
    let used: BTreeSet<String> = draft["swap"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|e| e["key"].as_str().map(str::to_owned))
        .collect();
    let recipes = draft["takeover"]["recipes"].as_array().map_or(0, Vec::len);
    let unseen = vector["later"].as_array().cloned().unwrap_or_default();
    if recipes > 0 {
        let pair = load(&draft, swap_keys(trial, &used, None)).and_then(|mine| {
            let origin = load(&draft, swap_keys(trial, &used, vector.get("originPrivate")))?;
            Ok((mine, origin))
        });
        match pair {
            Err(error) => bad.push(error),
            Ok((mine, origin)) => {
                // Without the private keys of the origin, the gateway's stand in for the check.
                let origin = if vector.get("originPrivate").is_some() {
                    origin
                } else {
                    mine
                };
                let mine = load(&draft, swap_keys(trial, &used, None)).expect("loaded before");
                for entry in &unseen {
                    bad.extend(later(&draft, &mine, &origin, entry).err());
                }
            }
        }
    }
    if !bad.is_empty() {
        bad.push(format!(
            "({took:.1?}) recipes {} left {} tries {}",
            draft["takeover"]["recipes"], draft["left"], draft["tries"]
        ));
    }
    bad
}

#[test]
fn drafts_are_what_the_trials_call_for() {
    let mut failed = Vec::new();
    let mut total = 0;
    for group in GROUPS {
        for file in files(group) {
            total += 1;
            let began = Instant::now();
            let bad = check(&file);
            let name = format!(
                "{group}/{}",
                file.file_name().and_then(|n| n.to_str()).unwrap_or("?")
            );
            println!(
                "{name}: {:.1?} {}",
                began.elapsed(),
                if bad.is_empty() { "ok" } else { "BAD" }
            );
            for line in &bad {
                println!("    {}", line.chars().take(600).collect::<String>());
            }
            if !bad.is_empty() {
                failed.push(name);
            }
        }
    }
    assert!(total > 0, "no trials");
    assert!(failed.is_empty(), "{} of {total}: {failed:?}", failed.len());
}

fn read(file: &Path) -> Value {
    serde_json::from_slice(&std::fs::read(file).expect("a readable file")).expect("JSON")
}

fn first(group: &str) -> Value {
    read(files(group).first().expect("a trial"))
}

#[test]
fn a_past_deadline_returns_at_once_and_says_late() {
    let trial: Trial = serde_json::from_value(first("recorded")["trial"].clone()).expect("a trial");
    let began = Instant::now();
    let draft = solve(&trial, &Start::default(), began);
    assert!(began.elapsed() < Duration::from_millis(100));
    let draft = serde_json::to_value(draft).expect("a draft");
    assert_eq!(draft["late"], json!(true));
}

/// Traffic of 500 exchanges that hides nothing but looks as if it did: the search has more to try
/// than it has time for, and stops.
#[test]
fn the_largest_traffic_is_back_soon_after_the_deadline() {
    let mut trial = first("plain")["trial"].clone();
    let once = trial["exchanges"].as_array().expect("exchanges").clone();
    let many: Vec<Value> = (0..500_u64)
        .zip(once.iter().cycle())
        .map(|(n, exchange)| {
            let mut exchange = exchange.clone();
            exchange["n"] = json!(n);
            exchange
        })
        .collect();
    trial["exchanges"] = Value::Array(many);
    let trial: Trial = serde_json::from_value(trial).expect("a trial");
    let began = Instant::now();
    let draft = solve(&trial, &Start::default(), began + Duration::from_secs(3));
    let took = began.elapsed();
    // Room for a busy machine: a search that does not stop takes far longer.
    assert!(took < Duration::from_secs(5), "{took:?}");
    let draft = serde_json::to_value(draft).expect("a draft");
    assert_eq!(draft["takeover"]["recipes"], json!([]));
}

#[test]
fn the_same_trial_gives_the_same_draft_byte_for_byte() {
    for group in GROUPS {
        let vector = first(group);
        let (one, _) = run(&vector["trial"], &vector["start"]);
        let (other, _) = run(&vector["trial"], &vector["start"]);
        assert_eq!(one.to_string(), other.to_string(), "{group}");
    }
}

/// A recipe that the engine does not take, as one typed by hand and not saved yet may be, is as if
/// the site had none: the draft is the same, and what it opens stays open.
#[test]
fn a_recipe_of_the_site_that_does_not_load_is_left_out() {
    let trial = read(&files("made-up")[0])["trial"].clone();
    let start = json!({
        "takeover": { "recipes": [{
            "name": "old",
            "when": { "path": ["/*"] },
            "request": { "let": { "k": "= {secret:old} | hex" }, "data": "body | base64 | aes-ecb k" },
        }] },
        "secrets": { "old": "not hex at all" },
    });
    let refused = load(&start, Vec::new())
        .err()
        .expect("a key that is no hex");
    assert!(refused.starts_with("load:"), "{refused}");
    let (with, _) = run(&trial, &start);
    let (without, _) = run(&trial, &Value::Null);
    assert_eq!(with, without);
    let verdicts: Vec<&str> = with["exchanges"]
        .as_object()
        .into_iter()
        .flatten()
        .filter_map(|(_, verdict)| verdict[0].as_str())
        .collect();
    assert!(verdicts.contains(&"opened"), "{verdicts:?}");
    assert!(!verdicts.contains(&"unopened"), "{verdicts:?}");
}

#[test]
fn nothing_prints_what_it_holds() {
    let vector = first("start");
    let trial: Trial = serde_json::from_value(vector["trial"].clone()).expect("a trial");
    let start: Start = serde_json::from_value(vector["start"].clone()).expect("a start");
    let draft = solve(&trial, &start, Instant::now() + Duration::from_secs(120));
    let shown = format!("{trial:?} {start:?} {draft:?}");
    let draft = serde_json::to_value(draft).expect("a draft");
    let mut hidden: Vec<&str> = vec!["MII", "Bearer", "header:"];
    for held in [&vector["start"]["secrets"], &draft["secrets"]] {
        hidden.extend(
            held.as_object()
                .into_iter()
                .flatten()
                .filter_map(|(_, text)| text.as_str()),
        );
    }
    assert!(hidden.len() > 3, "no secrets to look for");
    for text in hidden {
        assert!(!shown.contains(text), "printed");
    }
}

/// A small generator with a fixed seed: the same damage every run.
struct Random(u64);

impl Random {
    fn below(&mut self, limit: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        usize::try_from(self.0 % u64::try_from(limit.max(1)).unwrap_or(1)).unwrap_or(0)
    }
}

/// Damages one value somewhere: cuts a text short or changes a character of it, or takes a field
/// or an item out.
fn damage(value: &mut Value, random: &mut Random) {
    match value {
        Value::Object(members) if !members.is_empty() => {
            let name = members
                .keys()
                .nth(random.below(members.len()))
                .cloned()
                .unwrap_or_default();
            if random.below(20) == 0 {
                members.remove(&name);
            } else if let Some(member) = members.get_mut(&name) {
                damage(member, random);
            }
        }
        Value::Array(items) if !items.is_empty() => {
            let at = random.below(items.len());
            if random.below(20) == 0 {
                items.remove(at);
            } else if let Some(item) = items.get_mut(at) {
                damage(item, random);
            }
        }
        Value::String(text) if !text.is_empty() => {
            let mut characters: Vec<char> = text.chars().collect();
            let at = random.below(characters.len());
            if random.below(3) == 0 {
                characters.truncate(at);
            } else {
                let others = [
                    'A', '0', '=', '%', '{', '}', '"', '\'', '|', ' ', '.', '\u{e9}',
                ];
                characters[at] = others[random.below(others.len())];
            }
            *text = characters.into_iter().collect();
        }
        Value::Number(_) => *value = json!(random.below(1000)),
        Value::Bool(flag) => *flag = !*flag,
        _ => *value = Value::Null,
    }
}

/// Runs `times` damaged trials: none may panic, and the recipes of every draft load.
fn damaged(times: usize) {
    let vectors: Vec<Value> = GROUPS
        .iter()
        .flat_map(|group| files(group))
        .map(|file| read(&file))
        .collect();
    let mut random = Random(0x9e37_79b9_7f4a_7c15);
    let mut solved = 0;
    for time in 0..times {
        let vector = &vectors[time % vectors.len()];
        let (mut trial, mut start) = (vector["trial"].clone(), vector["start"].clone());
        for _ in 0..=random.below(4) {
            if !start.is_null() && random.below(4) == 0 {
                damage(&mut start, &mut random);
            } else {
                damage(&mut trial, &mut random);
            }
        }
        let Ok(trial) = serde_json::from_value::<Trial>(trial) else {
            continue;
        };
        let start = serde_json::from_value::<Start>(start).unwrap_or_default();
        // Most stop in the middle of the search; some run on.
        let limit = if time % 50 == 0 { 500 } else { 5 };
        let draft = solve(
            &trial,
            &start,
            Instant::now() + Duration::from_millis(limit),
        );
        let draft = serde_json::to_value(draft).expect("a draft");
        if draft["takeover"]["recipes"] != json!([]) {
            load(&draft, Vec::new()).unwrap_or_else(|error| panic!("trial {time}: {error}"));
        }
        solved += 1;
    }
    assert!(solved > times / 2, "{solved} of {times} were still trials");
}

#[test]
fn damaged_trials_do_not_stop_it() {
    damaged(300);
}

#[test]
#[ignore = "the full run of 10,000: cargo test --release ... -- --ignored"]
fn ten_thousand_damaged_trials_do_not_stop_it() {
    damaged(10_000);
}

const KEY: &str = "Qx8zL2mN5pR7tY3w";
const OTHER: &str = "aB4dE6fG8hJ1kM9n";
const HEX_KEY: &str = "3f9a1c7be25d48069b1e7ac45d20f863";
const LONG_KEY: &str = "Qx8zL2mN5pR7tY3wZc6Vb1Nm0As3Df5G";
const GCM_IV: &str = "Qx8zL2mN5pR7";

/// The key and the IV with which one side of a made-up application encrypts.
type Pair<'a> = (&'a [u8], &'a [u8]);

fn sealed((key, iv): Pair<'_>, gcm: bool, text: &str) -> String {
    let out = if gcm {
        let mut tag = [0; 16];
        let cipher = Cipher::aes_128_gcm();
        let mut out =
            encrypt_aead(cipher, key, Some(iv), &[], text.as_bytes(), &mut tag).expect("encrypted");
        out.extend_from_slice(&tag);
        out
    } else {
        let cipher = if key.len() == 32 {
            Cipher::aes_256_cbc()
        } else {
            Cipher::aes_128_cbc()
        };
        encrypt(cipher, key, Some(iv), text.as_bytes()).expect("encrypted")
    };
    encode_block(&out)
}

/// A trial of an application whose scripts hold `texts`.
fn made(request: Pair<'_>, answer: Pair<'_>, gcm: bool, texts: &[&str]) -> Value {
    let paths = [
        "/api/login",
        "/api/user/list",
        "/api/user/detail",
        "/api/order/list",
    ];
    let json_type = json!([["content-type", "application/json"]]);
    let exchanges: Vec<Value> = (0..8)
        .map(|n| {
            let sent = json!({ "userId": 100 + n, "page": 1, "remark": "hello world" }).to_string();
            let back = json!({ "code": 200, "msg": "ok", "data": { "id": 7 + n, "list": [1, 2] } })
                .to_string();
            json!({
                "n": n + 1,
                "request": {
                    "method": "POST", "path": paths[n % 4], "query": "", "headers": json_type,
                    "body": json!({ "data": sealed(request, gcm, &sent) }).to_string(),
                },
                "login": "",
                "put": "",
                "answer": {
                    "status": 200, "headers": json_type,
                    "body": json!({ "data": sealed(answer, gcm, &back) }).to_string(),
                },
            })
        })
        .collect();
    let mut all = vec!["encrypt", "decrypt", "AES", "utf8"];
    all.extend_from_slice(texts);
    json!({
        "exchanges": exchanges,
        "strings": [{ "hot": true, "texts": all }],
        "found": [], "swap": [], "page": [],
    })
}

/// Every exchange is opened, and no piece of a key is in what is written, as text or as hex.
fn opens_and_hides(name: &str, trial: &Value, start: &Value, keys: &[&str]) {
    let (draft, _) = run(trial, start);
    let verdicts: Vec<&str> = draft["exchanges"]
        .as_object()
        .into_iter()
        .flatten()
        .filter_map(|(_, verdict)| verdict[0].as_str())
        .collect();
    assert_eq!(verdicts, ["opened"; 8], "{name}");
    let written = draft["takeover"].to_string().to_ascii_lowercase();
    for key in keys {
        let text = key.to_ascii_lowercase();
        let hex = key
            .bytes()
            .map(|byte| format!("{byte:02x}"))
            .collect::<Vec<_>>()
            .concat();
        for (form, step) in [(text, 1), (hex, 2)] {
            for at in (0..=form.len() - 8 * step).step_by(step) {
                let piece = &form[at..at + 8 * step];
                assert!(!written.contains(piece), "{name}: {piece} in {written}");
            }
        }
    }
    let mut held = draft["takeover"].clone();
    for recipe in held["recipes"].as_array_mut().into_iter().flatten() {
        recipe["name"] = json!("r");
    }
    let mut secrets = start["secrets"].as_object().cloned().unwrap_or_default();
    secrets.extend(draft["secrets"].as_object().cloned().unwrap_or_default());
    let texts = secrets
        .iter()
        .filter_map(|(name, text)| Some((name.clone(), Zeroizing::new(text.as_str()?.to_owned()))))
        .collect();
    let parsed = Takeover::from_json(&held.to_string()).expect("recipes that parse");
    assert!(Engine::load(parsed, texts).is_ok(), "{name}");
}

#[test]
fn an_iv_that_is_a_key_is_not_written() {
    let (key, other) = (KEY.as_bytes(), OTHER.as_bytes());
    let bytes = hex(HEX_KEY);
    let long = LONG_KEY.as_bytes();
    let gcm = GCM_IV.as_bytes();
    let cases = [
        (
            "the answer swaps key and IV",
            made((key, other), (other, key), false, &[KEY, OTHER]),
            vec![KEY, OTHER],
        ),
        (
            "the IV is what the key is the hex of",
            made(
                (HEX_KEY.as_bytes(), &bytes),
                (HEX_KEY.as_bytes(), &bytes),
                false,
                &[HEX_KEY],
            ),
            vec![HEX_KEY],
        ),
        (
            "the IV of the request is the key of the answer",
            made((key, key), (other, key), false, &[KEY, OTHER]),
            vec![KEY, OTHER],
        ),
        (
            "the IV is the head of the key, and a text of its own",
            made((long, key), (long, key), false, &[LONG_KEY, KEY]),
            vec![LONG_KEY],
        ),
        (
            "the IV of GCM is the head of the key",
            made((key, gcm), (key, gcm), true, &[KEY, GCM_IV]),
            vec![KEY],
        ),
    ];
    for (name, trial, keys) in cases {
        opens_and_hides(name, &trial, &Value::Null, &keys);
    }
    // A secret that the site has already is named, not copied.
    let start = json!({ "takeover": { "recipes": [] }, "secrets": { "mine": KEY } });
    let trial = made((other, key), (other, key), false, &[OTHER, KEY]);
    opens_and_hides(
        "the IV is a secret of the site",
        &trial,
        &start,
        &[KEY, OTHER],
    );
    let (draft, _) = run(&trial, &start);
    assert!(draft["takeover"].to_string().contains("iv=secret:mine"));
}

#[test]
fn an_iv_that_shows_nothing_stays_a_text() {
    let (key, other) = (KEY.as_bytes(), OTHER.as_bytes());
    let trial = made((key, other), (key, other), false, &[KEY, OTHER]);
    let (draft, _) = run(&trial, &Value::Null);
    let written = draft["takeover"].to_string();
    assert!(written.contains(&format!("iv='{OTHER}'")), "{written}");
}

/// The fixed text of a signature names the fields it signs. A salt may spell one of them; the
/// recipe is written all the same, and the salt stays a secret.
#[test]
fn a_salt_that_spells_a_field_name_does_not_keep_a_recipe_out() {
    const SALT: &str = "username2024";
    let (key, other) = (KEY.as_bytes(), OTHER.as_bytes());
    let mut trial = made((key, other), (key, other), false, &[KEY, OTHER, SALT]);
    for (n, exchange) in trial["exchanges"]
        .as_array_mut()
        .into_iter()
        .flatten()
        .enumerate()
    {
        let sent = exchange["request"]["body"].as_str().unwrap_or("");
        let mut body: Value = serde_json::from_str(sent).expect("a body");
        let name = format!("user-{n}");
        let signed = format!(
            "data={}&username={name}&key={SALT}",
            body["data"].as_str().unwrap_or("")
        );
        let digest = hash(MessageDigest::md5(), signed.as_bytes()).expect("a digest");
        body["username"] = json!(name);
        body["sign"] = json!(
            digest
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<Vec<_>>()
                .concat()
        );
        exchange["request"]["body"] = json!(body.to_string());
    }
    opens_and_hides("a salt that spells a field", &trial, &Value::Null, &[KEY]);
    let (draft, _) = run(&trial, &Value::Null);
    let written = draft["takeover"].to_string();
    assert!(
        written.contains("&username={json:username}&key={secret:"),
        "{written}"
    );
}
