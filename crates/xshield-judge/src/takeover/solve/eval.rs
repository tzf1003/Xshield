//! Runs halves and recipes on the engine itself: a proposal is only what the gateway would do.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::rc::Rc;

use serde_json::{Value, json};
use xshield_core::context::takeover::Takeover;
use zeroize::Zeroizing;

use super::super::content;
use super::super::message::Message;
use super::super::run::{Lets, Run, Saved};
use super::super::{
    Answer, Engine, Forward, Keys, Opened, Outcome, PageKey, REQUEST, Reason, Request, Response,
    SwapKey, message,
};

/// A request or an answer as it was recorded.
pub(super) struct Recording {
    pub path: String,
    pub message: Message,
}

impl Recording {
    pub fn new(path: &str, query: &str, headers: &[(String, String)], body: &[u8]) -> Self {
        let headers: Vec<(&str, &[u8])> = headers
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_bytes()))
            .collect();
        Self {
            path: path.to_owned(),
            message: message(query, &headers, body),
        }
    }

    fn headers(&self) -> Vec<(&str, &[u8])> {
        self.message
            .headers
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_slice()))
            .collect()
    }
}

/// What opening a request with one half gave.
pub(super) struct Opening {
    pub closed: Option<Reason>,
    /// Nothing was encrypted.
    pub nothing: bool,
    /// The gateway keys that opened a value.
    pub swapped: Vec<usize>,
    /// The content, when the half opens one whole ciphertext into a body.
    pub body: Option<Zeroizing<Vec<u8>>>,
    /// The parameters as judged, when they come from the query.
    pub query: Option<String>,
    pub lets: Rc<Lets>,
}

/// How the exchange came out under a list of recipes, as the gateway decides it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Status {
    Plain,
    Opened,
    /// The request does not open.
    Closed(Reason),
    /// The answer does not open.
    Unread(Reason),
}

#[derive(Clone, Copy)]
pub(super) struct Decided {
    pub recipe: usize,
    pub status: Status,
}

/// The secrets a recipe may name: those of the site, and the texts of the scripts as they are used.
#[derive(Default)]
pub(super) struct Secrets {
    pub texts: BTreeMap<String, Zeroizing<String>>,
}

impl Secrets {
    /// The name a recipe uses for a text of the scripts. Recipes never hold the text.
    pub fn name(&mut self, text: &str) -> String {
        let known = self.texts.iter().find(|(_, known)| known.as_str() == text);
        if let Some((name, _)) = known {
            return name.clone();
        }
        let mut number = self.texts.len();
        let name = loop {
            let name = format!("s{number}");
            if !self.texts.contains_key(&name) {
                break name;
            }
            number += 1;
        };
        self.texts
            .insert(name.clone(), Zeroizing::new(text.to_owned()));
        name
    }
}

/// Engines of the recipe lists tried, and what came of each exchange.
const ENGINES_MAX: usize = 4096;

pub(super) struct Bench {
    pub secrets: RefCell<Secrets>,
    pub swap: Vec<SwapKey>,
    pub page: Vec<PageKey>,
    engines: RefCell<HashMap<String, Option<Rc<Engine>>>>,
    decided: RefCell<HashMap<(String, usize), Option<Decided>>>,
}

/// A list of recipes with names of their own: the names do not matter to the engine, and they
/// must differ.
fn listed(recipes: &[Value]) -> String {
    let recipes: Vec<Value> = recipes
        .iter()
        .enumerate()
        .map(|(index, recipe)| {
            let mut recipe = recipe.clone();
            // One that is no object stays as it is, and the parser refuses the list.
            if let Some(members) = recipe.as_object_mut() {
                members.insert("name".to_owned(), Value::String(format!("r{index}")));
            }
            recipe
        })
        .collect();
    json!({ "recipes": recipes }).to_string()
}

/// One recipe that every request is for.
pub(super) fn alone(request: Option<&Value>, response: Option<&Value>) -> Value {
    let mut recipe = json!({ "name": "r", "when": { "path": ["/*"] } });
    if let Some(half) = request {
        recipe["request"] = half.clone();
    }
    if let Some(half) = response {
        recipe["response"] = half.clone();
    }
    recipe
}

/// The positions the request and the response half of a recipe read, `beside` apart, as recipes
/// write them.
pub(super) fn places_read(recipe: &Value) -> [BTreeSet<String>; 2] {
    let mut plain = recipe.clone();
    for part in ["request", "response"] {
        if let Some(half) = plain.get_mut(part).and_then(Value::as_object_mut) {
            half.remove("beside");
        }
    }
    let Ok(parsed) = Takeover::from_json(&listed(&[plain])) else {
        return Default::default();
    };
    let Some(recipe) = parsed.recipes().first() else {
        return Default::default();
    };
    [&recipe.request, &recipe.response].map(|half| {
        let mut reads = content::Reads::default();
        if let Some(half) = half {
            reads.half(half);
        }
        reads.positions().map(content::written).collect()
    })
}

impl Bench {
    pub fn new(secrets: Secrets, swap: Vec<SwapKey>, page: Vec<PageKey>) -> Self {
        Self {
            secrets: RefCell::new(secrets),
            swap,
            page,
            engines: RefCell::default(),
            decided: RefCell::default(),
        }
    }

    pub fn keys(&self) -> Keys<'_> {
        Keys {
            swap: &self.swap,
            page: &self.page,
        }
    }

    /// Forgets engines and results, as when the secrets are renamed.
    pub fn forget(&self) {
        self.engines.borrow_mut().clear();
        self.decided.borrow_mut().clear();
    }

    /// The engine of a list of recipes, or `None` when the format or a key does not allow it.
    fn engine(&self, text: &str) -> Option<Rc<Engine>> {
        if let Some(engine) = self.engines.borrow().get(text) {
            return engine.clone();
        }
        let engine = Takeover::from_json(text).ok().and_then(|takeover| {
            let secrets = self.secrets.borrow().texts.clone();
            Engine::load(takeover, secrets).ok().map(Rc::new)
        });
        let mut engines = self.engines.borrow_mut();
        if engines.len() >= ENGINES_MAX {
            engines.clear();
        }
        engines.insert(text.to_owned(), engine.clone());
        engine
    }

    /// Whether the engine takes these recipes as they are, names and all.
    pub fn loads(&self, recipes: &[Value]) -> bool {
        self.engine(&json!({ "recipes": recipes }).to_string())
            .is_some()
    }

    /// Opens a request by one half. `None` when the half is not one the engine takes.
    pub fn request(&self, half: &Value, recorded: &Recording) -> Option<Opening> {
        let engine = self.engine(&listed(&[alone(Some(half), None)]))?;
        let recipe = engine.recipe(0)?;
        let half = recipe.request.as_ref()?;
        let ran = engine.run_request(0, recipe, half, &recorded.message, None, &self.keys());
        let (closed, nothing, body, query) = match ran.outcome {
            Outcome::Nothing => (None, true, None, None),
            Outcome::Opened(judged) => (None, false, judged.body, judged.query),
            Outcome::Failed(reason) => (Some(reason), false, None, None),
        };
        Some(Opening {
            closed,
            nothing,
            swapped: ran.swapped,
            body,
            query,
            lets: Rc::new(ran.lets),
        })
    }

    /// What of a request the engine would refuse as unknown next to what `half` reads, each as
    /// `beside` writes it.
    pub fn unlisted(&self, half: &Value, recorded: &Recording) -> Option<Vec<String>> {
        let engine = self.engine(&listed(&[alone(Some(half), None)]))?;
        let recipe = engine.recipe(0)?;
        let half = recipe.request.as_ref()?;
        let keys = self.keys();
        let mut run = Run::new(
            &engine,
            &keys,
            &recorded.message,
            None,
            &engine.fixed[0][REQUEST],
        );
        run.compute(half);
        content::unlisted(&mut run, half, &content::reads(recipe))
    }

    /// Whether `response` opens the answer, with what the request half computed. `keys` are those
    /// of the gateway unless others are given.
    pub fn answer(
        &self,
        request: Option<&Value>,
        response: &Value,
        asked: &Recording,
        lets: Option<&Lets>,
        answer: &Recording,
        keys: Option<&Keys<'_>>,
    ) -> Option<Answer> {
        let engine = self.engine(&listed(&[alone(request, Some(response))]))?;
        let opened = Opened {
            recipe: 0,
            outcome: Outcome::Nothing,
            forward: Forward::default(),
            unlisted: None,
            saved: Saved {
                message: asked.message.clone(),
                lets: lets.cloned().unwrap_or_default(),
            },
        };
        let headers = answer.headers();
        let response = Response {
            headers: &headers,
            body: &answer.message.body,
        };
        let own = self.keys();
        Some(engine.open_response(&opened, &response, keys.unwrap_or(&own)))
    }

    /// Which recipe of the list a request is for.
    pub fn choose(&self, recipes: &[Value], recorded: &Recording) -> Option<usize> {
        if recipes.is_empty() {
            return None;
        }
        let engine = self.engine(&listed(recipes))?;
        let headers = recorded.headers();
        engine
            .recipe_for(&Request {
                path: &recorded.path,
                query: &recorded.message.query,
                headers: &headers,
                body: &recorded.message.body,
            })
            .map(|chosen| chosen.recipe)
    }

    /// What the gateway makes of exchange `index` with these recipes.
    pub fn decide(
        &self,
        recipes: &[Value],
        index: usize,
        asked: &Recording,
        answer: &Recording,
    ) -> Option<Decided> {
        if recipes.is_empty() {
            return None;
        }
        let text = listed(recipes);
        if let Some(found) = self.decided.borrow().get(&(text.clone(), index)) {
            return *found;
        }
        let found = self.decide_now(&text, asked, answer);
        let mut decided = self.decided.borrow_mut();
        if decided.len() >= ENGINES_MAX * 16 {
            decided.clear();
        }
        decided.insert((text, index), found);
        found
    }

    fn decide_now(&self, text: &str, asked: &Recording, answer: &Recording) -> Option<Decided> {
        let engine = self.engine(text)?;
        let headers = asked.headers();
        let request = Request {
            path: &asked.path,
            query: &asked.message.query,
            headers: &headers,
            body: &asked.message.body,
        };
        let chosen = engine.recipe_for(&request)?;
        let recipe = chosen.recipe;
        let closed = |reason| {
            Some(Decided {
                recipe,
                status: Status::Closed(reason),
            })
        };
        if chosen.ambiguous {
            return closed(Reason::Ambiguous);
        }
        let opened = engine.open_request(chosen, &self.keys());
        let mut status = match &opened.outcome {
            Outcome::Nothing => Status::Plain,
            Outcome::Opened(_) => Status::Opened,
            Outcome::Failed(reason) => return closed(*reason),
        };
        if engine.opens_response(&opened) {
            let headers = answer.headers();
            let response = Response {
                headers: &headers,
                body: &answer.message.body,
            };
            match engine.open_response(&opened, &response, &self.keys()) {
                Answer::NotEncrypted => {}
                Answer::Opened(_) => status = Status::Opened,
                Answer::Failed(reason) => status = Status::Unread(reason),
            }
        }
        Some(Decided { recipe, status })
    }
}
