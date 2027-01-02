//! Recipes from the halves found: their conditions from wide to narrow, and the rest of the
//! draft.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::time::Instant;

use serde_json::{Map, Value, json};
use zeroize::Zeroizing;

use super::super::Answer;
use super::eval::{Decided, Status, alone, places_read};
use super::flow::{Exchange, Found, Solver, exact, wraps};
use super::keys::digests;
use super::literal::{hide_ivs, shows};
use super::text::{hidden, is_common};
use super::{Draft, GRACE, PageUsed, Replace, Secret};
use crate::takeover::Reason;

const RECIPES_MAX: usize = 64;

/// What a message hides and a recipe does not read, by place.
type Rest = BTreeMap<String, usize>;

/// Per exchange the verdict and the recipe, and what stays unexplained.
type Statuses = (
    BTreeMap<String, (String, Option<String>)>,
    Vec<(u64, String, String)>,
);

fn half<'a>(recipe: &'a Value, part: &str) -> Option<&'a Value> {
    recipe.get(part).filter(|half| !half.is_null())
}

/// What a message hides and the recipe does not read.
fn rest(exchange: &Exchange, recipe: Option<&Value>) -> Rest {
    let every = recipe.is_some_and(|recipe| recipe.to_string().contains("query:*"));
    let used = recipe.map(places_read).unwrap_or_default();
    let mut out = Rest::new();
    for ((side, part), used) in ["request", "response"].into_iter().enumerate().zip(used) {
        for blob in &exchange.hides[side] {
            let head = &blob.place.head;
            if !(used.contains(head) || (every && head.starts_with("query:"))) {
                let entry = out.entry(format!("{part} {head}")).or_insert(0);
                *entry = (*entry).max(blob.data.len());
            }
        }
    }
    out
}

/// The directory all paths share, as a pattern.
fn folder(paths: &[String]) -> String {
    let directories: Vec<String> = paths
        .iter()
        .map(|path| format!("{}/", path.rsplit_once('/').map_or("", |(head, _)| head)))
        .collect();
    let mut common = directories.first().cloned().unwrap_or_default();
    for other in &directories {
        let shared: usize = common
            .chars()
            .zip(other.chars())
            .take_while(|(a, b)| a == b)
            .map(|(a, _)| a.len_utf8())
            .sum();
        common.truncate(shared);
    }
    format!(
        "{}/*",
        common
            .rsplit_once('/')
            .map_or(common.as_str(), |(head, _)| head)
    )
}

fn sorted(items: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut out: Vec<String> = items
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    out.sort();
    out
}

impl Solver<'_> {
    fn exchange(&self, index: usize) -> Option<&Exchange> {
        self.list.get(index)
    }

    fn choose(&self, recipes: &[Value], index: usize) -> Option<usize> {
        self.bench.choose(recipes, &self.exchange(index)?.request)
    }

    fn decide(&self, recipes: &[Value], index: usize) -> Option<Decided> {
        let exchange = self.exchange(index)?;
        self.bench
            .decide(recipes, index, &exchange.request, &exchange.answer)
    }

    /// A header of the application's own that the encrypted requests have and no other request
    /// has. One that the half reads comes first.
    fn marker(&self, half: &Value, mine: &[usize], others: &[usize]) -> Option<String> {
        let names = |index: usize| -> BTreeSet<String> {
            self.exchange(index)
                .into_iter()
                .flat_map(|x| x.request.message.headers.iter())
                .map(|(name, _)| name.to_ascii_lowercase())
                .collect()
        };
        let mut own: Option<BTreeSet<String>> = None;
        for &index in mine {
            let mut these = names(index);
            these.retain(|name| !is_common(name) && name != "authorization");
            own = Some(match own {
                Some(all) => &all & &these,
                None => these,
            });
        }
        let mut own = own.unwrap_or_default();
        for &index in others {
            for name in names(index) {
                own.remove(&name);
            }
        }
        for &index in mine {
            if let Some(x) = self.exchange(index)
                && !x.login.is_empty()
            {
                for (name, value) in &x.request.message.headers {
                    if String::from_utf8_lossy(value).contains(&x.login) {
                        own.remove(&name.to_ascii_lowercase());
                    }
                }
            }
        }
        let [read, _] = places_read(&alone(Some(half), None));
        let read: Vec<String> = read
            .into_iter()
            .filter_map(|place| place.strip_prefix("header:").map(str::to_owned))
            .collect();
        if others.is_empty() {
            // With nothing to compare, only a header that is read says what the request is.
            own.retain(|name| read.contains(name));
        }
        read.iter()
            .chain(own.iter())
            .find(|name| own.contains(*name))
            .map(|name| format!("header:{name}"))
    }

    /// Conditions from wide to narrow. The widest that does no harm to anything recorded is
    /// taken.
    fn conditions(&self, found: &Found) -> Vec<Value> {
        let mine: Vec<usize> = found.exchanges.iter().copied().collect();
        let others: Vec<usize> = (0..self.list.len())
            .filter(|index| !found.exchanges.contains(index))
            .collect();
        let paths = sorted(
            mine.iter()
                .filter_map(|&i| self.exchange(i))
                .map(|x| x.path.clone()),
        );
        let mut out = Vec::new();
        let request = found.request.as_ref();
        if let Some(request) = request
            && let Some(mark) = self.marker(request, &mine, &others)
        {
            out.push(json!({ "path": ["/*"], "has": [mark] }));
        }
        if request.is_none()
            && found
                .response
                .as_ref()
                .is_some_and(|half| half.get("when").is_some())
        {
            out.push(json!({ "path": ["/*"] })); // the answer itself says when it is encrypted
        }
        let head = request.and_then(|request| {
            if let Some(data) = request["data"].as_str() {
                return data.split(" | ").next().map(str::to_owned);
            }
            let fields = request["fields"].as_object()?;
            (fields.len() == 1)
                .then(|| fields.keys().next().cloned())
                .flatten()
        });
        let condition = |paths: Vec<String>| {
            let mut when = json!({ "path": paths });
            if let Some(head) = head
                .as_ref()
                .filter(|h| !matches!(h.as_str(), "body" | "query:*"))
            {
                when["has"] = json!([head]);
            }
            when
        };
        let wide = folder(&paths);
        let enough = if wide == "/*" { 3 } else { 2 };
        let fields = request.is_some_and(|request| request.get("fields").is_some());
        if paths.len() >= enough && !fields {
            out.push(condition(vec![wide]));
        }
        let few = [
            sorted(paths.iter().map(|p| exact(p))),
            paths.clone(),
            sorted(paths.iter().map(|p| folder(std::slice::from_ref(p)))),
        ];
        out.extend(few.into_iter().filter(|p| p.len() <= 64).map(condition));
        out
    }

    /// A request this condition takes must open with it, as far as anything opens it, or have
    /// been taken by one before it.
    fn harmless(&self, new: &Value, before: &[Value], found: &Found, index: usize) -> bool {
        let single = std::slice::from_ref(new);
        if found.exchanges.contains(&index)
            || self.choose(before, index).is_some()
            || self.choose(single, index).is_none()
        {
            return true;
        }
        let Some(decided) = self.decide(single, index) else {
            return false;
        };
        if matches!(
            decided.status,
            Status::Closed(Reason::NotGatewayKey) | Status::Unread(Reason::NotGatewayKey)
        ) && self.early.contains(&index)
        {
            return true;
        }
        let Some(exchange) = self.exchange(index) else {
            return false;
        };
        let halves = |side: usize| exchange.half[side];
        let mut own = json!({});
        if let Some(value) = self.half_value(0, halves(0)) {
            own["request"] = value;
        }
        if let Some(value) = self.half_value(1, halves(1)) {
            own["response"] = value;
        }
        let allowed = rest(exchange, Some(&own));
        matches!(decided.status, Status::Opened | Status::Plain)
            && rest(exchange, Some(new))
                .keys()
                .all(|place| allowed.contains_key(place))
    }

    /// Takes recipes from the halves found, checked against everything recorded.
    pub fn draft(self, found: Vec<Found>) -> Draft {
        let start = self.start_recipes();
        let kind = |r: &Found| match &r.request {
            None => 2,
            Some(request) if request.get("fields").is_some() => 1,
            Some(_) => 0,
        };
        let mut found = found;
        found.sort_by_key(|r| (kind(r), std::cmp::Reverse(r.exchanges.len())));
        let mut recipes: Vec<Value> = Vec::new();
        let last = self.deadline + GRACE;
        for r in &found {
            if recipes.len() >= RECIPES_MAX || Instant::now() > last {
                break;
            }
            // Found in messages that another recipe takes already, such as those sent before a
            // key was replaced.
            if r.exchanges
                .iter()
                .all(|&i| self.choose(&recipes, i).is_some())
            {
                continue;
            }
            for when in self.conditions(r) {
                if Instant::now() > last {
                    break;
                }
                let mut new = json!({ "name": "new", "when": when });
                if let Some(request) = &r.request {
                    new["request"] = request.clone();
                }
                if let Some(response) = &r.response {
                    new["response"] = response.clone();
                }
                // A recipe that was not checked against everything is not taken.
                if (0..self.list.len())
                    .all(|i| Instant::now() <= last && self.harmless(&new, &recipes, r, i))
                {
                    recipes.push(new);
                    break;
                }
            }
        }
        let used: BTreeSet<usize> = (0..self.list.len())
            .filter_map(|i| self.choose(&recipes, i))
            .collect();
        let recipes: Vec<Value> = recipes
            .into_iter()
            .enumerate()
            .filter(|(index, _)| used.contains(index))
            .map(|(_, recipe)| recipe)
            .collect();
        let (recipes, ivs, withheld) = self.no_secret_written(recipes);
        let kept: Vec<Value> = start
            .iter()
            .enumerate()
            .filter(|(index, _)| !self.replaced(*index, &start, &recipes))
            .map(|(_, recipe)| recipe.clone())
            .collect();
        let mut recipes = recipes;
        name(&mut recipes, &kept);
        // Those that the site has already are not the ones to lose when there are too many.
        recipes.truncate(RECIPES_MAX.saturating_sub(kept.len()));
        recipes.extend(kept);
        self.finish(recipes, &ivs, &withheld)
    }

    /// The new recipes with no secret in them: IVs that would show one are secrets, and a recipe
    /// that still shows one is dropped. With them, the names of the secrets that only IVs are,
    /// and the exchanges that a dropped recipe was for.
    fn no_secret_written(
        &self,
        mut recipes: Vec<Value>,
    ) -> (Vec<Value>, BTreeSet<String>, BTreeSet<usize>) {
        let known: BTreeSet<String> = self.start.secrets.keys().cloned().collect();
        let named = |recipes: &[Value]| secret_references(&Value::from(recipes).to_string());
        let before: BTreeSet<String> = named(&recipes).into_iter().chain(known.clone()).collect();
        let mut secrets = self.bench.secrets.borrow_mut();
        hide_ivs(&mut recipes, &mut secrets, &known, named);
        let mut all = known;
        all.extend(named(&recipes));
        let shown: BTreeSet<usize> = (0..recipes.len())
            .filter(|&i| recipes.get(i).is_some_and(|r| shows(r, &secrets, &all)))
            .collect();
        drop(secrets);
        let ivs = all.difference(&before).cloned().collect();
        let withheld = if shown.is_empty() {
            BTreeSet::new()
        } else {
            (0..self.list.len())
                .filter(|&i| self.choose(&recipes, i).is_some_and(|r| shown.contains(&r)))
                .collect()
        };
        let recipes = recipes
            .into_iter()
            .enumerate()
            .filter(|(index, _)| !shown.contains(index))
            .map(|(_, recipe)| recipe)
            .collect();
        (recipes, ivs, withheld)
    }

    /// A recipe from before is dropped when it failed in this trial and the new ones open all it
    /// was chosen for.
    fn replaced(&self, index: usize, start: &[Value], recipes: &[Value]) -> bool {
        if self.overdue() {
            return false;
        }
        let mine: Vec<usize> = (0..self.list.len())
            .filter(|&i| self.choose(start, i) == Some(index))
            .collect();
        let bad = mine.iter().any(|&i| {
            self.decide(start, i)
                .is_some_and(|d| matches!(d.status, Status::Closed(_) | Status::Unread(_)))
        });
        bad && mine.iter().all(|&i| {
            self.decide(recipes, i)
                .is_some_and(|d| matches!(d.status, Status::Opened | Status::Plain))
        })
    }

    /// So long after the deadline the draft is written with what is known.
    fn overdue(&self) -> bool {
        Instant::now() > self.deadline + 2 * GRACE
    }

    fn half_value(&self, side: usize, id: Option<usize>) -> Option<Value> {
        id.and_then(|id| self.half_by_id(side, id).cloned())
    }

    /// The origin's keys for which values inside an opened content are wrapped. The gateway puts
    /// nothing back there.
    fn inside(&self, body: &[u8]) -> BTreeSet<String> {
        let content = super::eval::Recording::new(
            "",
            "",
            &[("content-type".to_owned(), "application/json".to_owned())],
            body,
        );
        hidden(&content.message, &HashSet::new(), "")
            .iter()
            .flat_map(|blob| self.origins_of(&blob.data).unwrap_or_default())
            .collect()
    }

    /// The origin's keys that recipes need replaced; those to leave alone; those of answers that
    /// should be replaced.
    fn public_keys(
        &self,
        recipes: &[Value],
    ) -> (BTreeSet<String>, BTreeSet<String>, BTreeSet<String>) {
        let mut used = BTreeSet::new();
        let mut leave = BTreeSet::new();
        for index in 0..self.list.len() {
            if self.overdue() {
                // Every key that opened a value in the search, so that none a recipe needs is
                // missing.
                used.extend(self.helped.iter().map(|(key, _, _)| key.clone()));
                break;
            }
            let Some(request) = self
                .choose(recipes, index)
                .and_then(|r| recipes.get(r))
                .and_then(|r| half(r, "request"))
            else {
                continue;
            };
            let Some(opening) = self
                .exchange(index)
                .and_then(|x| self.bench.request(request, &x.request))
            else {
                continue;
            };
            used.extend(
                opening
                    .swapped
                    .iter()
                    .filter_map(|&i| self.origins.get(i).cloned()),
            );
            if let Some(body) = &opening.body
                && opening.closed.is_none()
            {
                leave.extend(self.inside(body));
            }
        }
        // A key of an answer is replaced when it opens something, and while a value that stays
        // closed has not been sent again.
        let mut wanted = BTreeSet::new();
        let empty = BTreeSet::new();
        let pending = self
            .again
            .iter()
            .chain(self.helped.iter().map(|at| (at, &empty)));
        for ((key, _, head), exchanges) in pending {
            let unexplained = exchanges.is_empty()
                || exchanges.iter().any(|&i| !self.explained(recipes, i, head));
            if unexplained
                && self
                    .trial
                    .found
                    .iter()
                    .any(|f| &f.key == key && f.within.starts_with("answer:"))
            {
                wanted.insert(key.clone());
            }
        }
        let used: BTreeSet<String> = used;
        let only_leave: BTreeSet<String> = leave.difference(&used).cloned().collect();
        let wanted = wanted.difference(&only_leave).cloned().collect();
        (used, only_leave, wanted)
    }

    /// A recipe opens this message and reads the value at this place.
    fn explained(&self, recipes: &[Value], index: usize, head: &str) -> bool {
        let Some(decided) = self.decide(recipes, index) else {
            return false;
        };
        decided.status == Status::Opened
            && self.exchange(index).is_some_and(|x| {
                !rest(x, recipes.get(decided.recipe)).contains_key(&format!("request {head}"))
            })
    }

    /// Of the private keys in the scripts those that open something.
    fn page_used(&self, recipes: &[Value]) -> Vec<usize> {
        let mut out = Vec::new();
        for (slot, &entry) in self.pages.iter().enumerate() {
            let keys = crate::takeover::Keys {
                swap: &[],
                page: self.bench.page.get(slot..=slot).unwrap_or(&[]),
            };
            let opens = (0..self.list.len()).any(|index| {
                if self.overdue() {
                    return false;
                }
                let Some(recipe) = self.choose(recipes, index).and_then(|r| recipes.get(r)) else {
                    return false;
                };
                let Some(response) = half(recipe, "response") else {
                    return false;
                };
                let Some(x) = self.exchange(index) else {
                    return false;
                };
                if !response.to_string().contains(" page") {
                    return false;
                }
                let request = half(recipe, "request");
                let opening = request.and_then(|half| self.bench.request(half, &x.request));
                matches!(
                    self.bench.answer(
                        request,
                        response,
                        &x.request,
                        opening.as_ref().map(|o| o.lets.as_ref()),
                        &x.answer,
                        Some(&keys),
                    ),
                    Some(Answer::Opened(_))
                )
            });
            if opens {
                out.push(entry);
            }
        }
        out
    }

    /// Per exchange: plain, opened, again (do it once more), reload (do it once more after
    /// loading the page again), unopened. And what stays unexplained: content, a digest next to
    /// a key that is put back, or only a note.
    fn statuses(
        &self,
        recipes: &[Value],
        leave: &BTreeSet<String>,
        wanted: &BTreeSet<String>,
        withheld: &BTreeSet<usize>,
    ) -> Statuses {
        let mut out = BTreeMap::new();
        let mut left = Vec::new();
        let sizes: Vec<&str> = self
            .trial
            .found
            .iter()
            .filter(|f| f.swapped || wanted.contains(&f.key))
            .map(|f| f.kind.as_str())
            .collect();
        let fits = |length: usize| sizes.iter().any(|kind| wraps(kind, length));
        for index in 0..self.list.len() {
            if self.overdue() {
                break;
            }
            let Some(x) = self.exchange(index) else {
                continue;
            };
            let decided = self.decide(recipes, index);
            let recipe = decided.and_then(|d| recipes.get(d.recipe));
            let request = recipe.and_then(|r| half(r, "request"));
            let opening = request.and_then(|half| self.bench.request(half, &x.request));
            let unread = rest(x, recipe);
            let big: Vec<(&String, usize)> = unread
                .iter()
                .filter(|&(_, &length)| length > 32)
                .map(|(place, &length)| (place, length))
                .collect();
            let closed = decided.is_some_and(|d| matches!(d.status, Status::Closed(_)));
            let failed =
                decided.is_some_and(|d| matches!(d.status, Status::Closed(_) | Status::Unread(_)));
            let swapped = opening.as_ref().is_some_and(|o| !o.swapped.is_empty());
            let opened = decided.is_some_and(|d| d.status == Status::Opened);
            let said = if withheld.contains(&index) && !opened {
                "unopened" // its recipe is not written
            } else if (!big.is_empty() || closed) && self.early.contains(&index) {
                "reload"
            } else if failed {
                "unopened"
            } else if !big.is_empty() {
                if big
                    .iter()
                    .all(|(place, length)| place.starts_with("request ") && fits(*length))
                {
                    "again"
                } else {
                    "unopened"
                }
            } else if swapped
                && (x.put.is_empty()
                    || (x.put == "loose" && request.is_some_and(|r| r.get("sign").is_some())))
            {
                "again" // the origin got a key it cannot read, or a signature that is not right
            } else if opening.as_ref().is_some_and(|o| {
                o.body
                    .as_ref()
                    .is_some_and(|body| !leave.is_disjoint(&self.inside(body)))
            }) {
                "reload"
            } else {
                match decided.map(|d| d.status) {
                    Some(Status::Opened) => "opened",
                    _ => "plain",
                }
            };
            let name = recipe.and_then(|r| r["name"].as_str().map(str::to_owned));
            out.insert(x.n.to_string(), (said.to_owned(), name));
            for (place, &length) in &unread {
                let digest =
                    swapped && !digests(length).is_empty() && place.starts_with("request ");
                let class = if length > 32 {
                    "content"
                } else if digest {
                    "signature"
                } else {
                    "note"
                };
                left.push((x.n, place.clone(), class.to_owned()));
            }
        }
        (out, left)
    }

    /// The whole draft from the recipes.
    fn finish(
        mut self,
        recipes: Vec<Value>,
        ivs: &BTreeSet<String>,
        withheld: &BTreeSet<usize>,
    ) -> Draft {
        let (used, leave, wanted) = self.public_keys(&recipes);
        let (exchanges, left) = self.statuses(&recipes, &leave, &wanted, withheld);
        let pages = self.page_used(&recipes);
        let (recipes, secrets) = self.names(recipes, ivs);
        let mut swap: Vec<Replace> = Vec::new();
        for found in &self.trial.found {
            let entry = Replace {
                within: found.within.clone(),
                at: found.at.clone().filter(|at| !at.is_empty()),
                key: found.key.clone(),
            };
            if used.contains(&found.key) && !swap.contains(&entry) {
                swap.push(entry);
            }
        }
        let page = pages
            .into_iter()
            .filter_map(|index| self.trial.page.get(index))
            .map(|entry| PageUsed {
                within: entry.within.clone(),
                key: entry.key.clone(),
            })
            .collect();
        let agreement = sorted(
            self.list
                .iter()
                .filter(|x| x.agrees)
                .map(|x| x.path.clone()),
        );
        let mut takeover = Map::new();
        takeover.insert("recipes".to_owned(), Value::Array(recipes));
        Draft {
            takeover: Value::Object(takeover),
            swap,
            page,
            secrets,
            leave: leave.into_iter().collect(),
            wanted: wanted.into_iter().collect(),
            exchanges,
            left,
            agreement,
            tries: self.search.tries.get(),
            late: self.search.late(),
        }
    }

    /// The secrets get names that say what they are. Only what is used is kept.
    fn names(
        &mut self,
        recipes: Vec<Value>,
        ivs: &BTreeSet<String>,
    ) -> (Vec<Value>, BTreeMap<String, Secret>) {
        let text = Value::Array(recipes.clone()).to_string();
        let texts = self.bench.secrets.borrow().texts.clone();
        let mut taken: BTreeSet<String> = self.start.secrets.keys().cloned().collect();
        let mut renamed: BTreeMap<String, String> = BTreeMap::new();
        let mut order: Vec<String> = Vec::new();
        for name in secret_references(&text) {
            if !order.contains(&name) {
                order.push(name);
            }
        }
        for name in order {
            if self.start.secrets.contains_key(&name) {
                renamed.insert(name.clone(), name);
                continue;
            }
            let role = if ivs.contains(&name) {
                "iv"
            } else {
                role(&text, &name)
            };
            let mut number = 1;
            let new = loop {
                let candidate = format!("{role}{number}");
                if !taken.contains(&candidate) && !texts.contains_key(&candidate) {
                    break candidate;
                }
                number += 1;
            };
            taken.insert(new.clone());
            renamed.insert(name, new);
        }
        let text = rename(&text, &renamed);
        let secrets = renamed
            .iter()
            .filter_map(|(old, new)| {
                let text = texts.get(old)?;
                Some((new.clone(), Secret(Zeroizing::new(text.to_string()))))
            })
            .collect();
        self.bench.forget();
        let recipes = match serde_json::from_str::<Value>(&text) {
            Ok(Value::Array(renamed)) => renamed,
            _ => recipes,
        };
        (recipes, secrets)
    }
}

/// Names of new recipes: from the path, or from the header, with numbers when taken.
fn name(recipes: &mut [Value], kept: &[Value]) {
    let mut seen: BTreeSet<String> = kept
        .iter()
        .filter_map(|r| r["name"].as_str().map(str::to_owned))
        .collect();
    for recipe in recipes {
        let path = recipe["when"]["path"][0]
            .as_str()
            .unwrap_or("/*")
            .to_owned();
        let base = if path == "/*" {
            recipe["when"]["has"][0]
                .as_str()
                .or_else(|| recipe["response"]["when"]["has"][0].as_str())
                .unwrap_or("/*")
                .to_owned()
        } else {
            path
        };
        let base: String = base.chars().take(60).collect();
        let mut name = base.clone();
        let mut number = 2;
        while seen.contains(&name) {
            name = format!("{base} {number}");
            number += 1;
        }
        seen.insert(name.clone());
        recipe["name"] = Value::String(name);
    }
}

fn name_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '-'
}

/// The names after `secret:`, in the order written.
fn secret_references(text: &str) -> Vec<String> {
    text.match_indices("secret:")
        .map(|(at, found)| {
            text[at + found.len()..]
                .chars()
                .take_while(|&c| name_char(c))
                .collect::<String>()
        })
        .filter(|name| !name.is_empty())
        .collect()
}

/// Whether the reference at `at` is the whole name.
fn ends(text: &str, at: usize) -> bool {
    text[at..]
        .chars()
        .next()
        .is_none_or(|c| !(c.is_ascii_alphanumeric() || c == '_'))
}

fn role(text: &str, name: &str) -> &'static str {
    let mut key = false;
    let reference = format!("secret:{name}");
    for (at, _) in text.match_indices(&reference) {
        if !ends(text, at + reference.len()) {
            continue;
        }
        let before = &text[..at];
        if before.ends_with("cryptojs ") {
            return "pass";
        }
        let word = before
            .strip_suffix(' ')
            .and_then(|b| b.rsplit([' ', '"']).next());
        let cipher = word.is_some_and(|word| {
            ["aes-", "sm4-", "des-", "des3-"]
                .iter()
                .any(|prefix| word.starts_with(prefix))
        });
        let derived = before.ends_with("= {") && text[at + reference.len()..].starts_with("} |");
        key |= cipher || derived;
    }
    if key { "key" } else { "salt" }
}

/// Replaces each whole name after `secret:`.
fn rename(text: &str, names: &BTreeMap<String, String>) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find("secret:") {
        let start = at + "secret:".len();
        out.push_str(&rest[..start]);
        let name: String = rest[start..]
            .chars()
            .take_while(|&c| name_char(c))
            .collect();
        out.push_str(names.get(&name).map_or(name.as_str(), String::as_str));
        rest = &rest[start + name.len()..];
    }
    out.push_str(rest);
    out
}
