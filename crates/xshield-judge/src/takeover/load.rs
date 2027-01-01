//! Loading recipes with their secrets: every key a recipe names must be there and fit its use.

use std::collections::BTreeMap;
use std::fmt;

use xshield_core::context::takeover::{
    Cipher, CipherMode, Content, Half, Iv, Location, Piece, Pipeline, PrivateKey, Source, Step,
    Takeover, Value,
};
use xshield_core::hex::decode_hex;
use zeroize::Zeroizing;

use super::crypto::{self, Bytes, block_size, key_sizes};
use super::message::Message;
use super::message::Wanted;
use super::run::Run;
use super::{Engine, Keys, REQUEST, RESPONSE};

/// Why a recipe cannot be loaded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoadReason {
    /// No secret of that name was given.
    MissingSecret,
    /// The secret is not a key of the size or form the recipe needs.
    InvalidKey,
}

/// A key that is missing or does not fit. Names the secret or value, never its text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadError {
    /// The recipe, from 0.
    pub recipe: usize,
    /// The secret or `let` name.
    pub name: String,
    /// What is wrong.
    pub reason: LoadReason,
}

impl fmt::Display for LoadError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let reason = match self.reason {
            LoadReason::MissingSecret => "MISSING_SECRET",
            LoadReason::InvalidKey => "INVALID_KEY",
        };
        write!(
            formatter,
            "TAKEOVER_LOAD_INVALID: recipes[{}] {} {reason}",
            self.recipe, self.name
        )
    }
}

impl std::error::Error for LoadError {}

/// Every step of a pipeline, templates and nested pipelines included.
fn walk<'a>(pipeline: &'a Pipeline, steps: &mut Vec<&'a Step>, values: &mut Vec<&'a Value>) {
    if let Source::Template(pieces) = &pipeline.source {
        for piece in pieces {
            match piece {
                Piece::Value(value) => values.push(value),
                Piece::Pipeline(inner) => walk(inner, steps, values),
                Piece::Text(_) | Piece::At(_) => {}
            }
        }
    }
    steps.extend(&pipeline.steps);
}

fn half_steps(half: &Half) -> (Vec<&Step>, Vec<&Value>) {
    let mut steps = Vec::new();
    let mut values = Vec::new();
    for item in &half.lets {
        walk(&item.pipeline, &mut steps, &mut values);
    }
    match &half.content {
        Content::Data(pipeline) => walk(pipeline, &mut steps, &mut values),
        Content::Fields(fields) => {
            for (_, field) in fields {
                steps.extend(field);
            }
        }
    }
    if let Some(sign) = &half.sign {
        walk(&sign.at, &mut steps, &mut values);
        walk(&sign.is, &mut steps, &mut values);
    }
    for pipeline in &half.beside {
        walk(pipeline, &mut steps, &mut values);
    }
    (steps, values)
}

/// The values a step uses as a key or IV.
fn step_values(step: &Step) -> Vec<&Value> {
    match step {
        Step::Cipher { key, iv, .. } => {
            let mut values = vec![key];
            if let Some(Iv::Value(value)) = iv {
                values.push(value);
            }
            values
        }
        Step::CryptoJs(value) | Step::Hmac(_, value) => vec![value],
        Step::Pbkdf2 { salt, .. } => vec![salt],
        _ => Vec::new(),
    }
}

impl Engine {
    /// Compiles the recipes with the secrets they name.
    ///
    /// # Errors
    /// [`LoadError`] for the first secret that is missing or is not a usable key.
    pub fn load(
        takeover: Takeover,
        secrets: BTreeMap<String, Zeroizing<String>>,
    ) -> Result<Self, LoadError> {
        let mut engine = Self {
            takeover,
            secrets,
            rsa: BTreeMap::new(),
            sm2: BTreeMap::new(),
            fixed: Vec::new(),
            wanted: Wanted::default(),
        };
        let recipes = engine.takeover.recipes().to_vec();
        for (index, recipe) in recipes.iter().enumerate() {
            for name in recipe.when.has.iter().filter_map(Location::first_name) {
                engine.wanted.add(name);
            }
            let mut fixed = [BTreeMap::new(), BTreeMap::new()];
            for (side, half) in [(REQUEST, &recipe.request), (RESPONSE, &recipe.response)] {
                let Some(half) = half else {
                    continue;
                };
                engine.load_keys(index, half)?;
                fixed[side] = engine.fixed_values(index, half)?;
                engine.check_keys(index, half, &fixed[side])?;
            }
            engine.fixed.push(fixed);
        }
        Ok(engine)
    }

    /// Reads the private keys of a half and checks that every secret named is there.
    fn load_keys(&mut self, recipe: usize, half: &Half) -> Result<(), LoadError> {
        let failed = |name: &str, reason| LoadError {
            recipe,
            name: name.to_owned(),
            reason,
        };
        let (steps, mut values) = half_steps(half);
        for step in &steps {
            values.extend(step_values(step));
        }
        for value in values {
            if let Value::Secret(name) = value
                && !self.secrets.contains_key(name)
            {
                return Err(failed(name, LoadReason::MissingSecret));
            }
        }
        for step in steps {
            let (name, sm2) = match step {
                Step::Rsa {
                    key: PrivateKey::Secret(name),
                    ..
                } => (name, false),
                Step::Sm2 {
                    key: PrivateKey::Secret(name),
                    ..
                } => (name, true),
                _ => continue,
            };
            let text = self
                .secrets
                .get(name)
                .ok_or_else(|| failed(name, LoadReason::MissingSecret))?;
            if sm2 {
                let key = decode_hex(text.trim())
                    .map(Zeroizing::new)
                    .and_then(|bytes| crypto::sm2_private(&bytes).ok())
                    .ok_or_else(|| failed(name, LoadReason::InvalidKey))?;
                self.sm2.insert(name.clone(), key);
            } else {
                let key =
                    crypto::rsa_private(text).map_err(|_| failed(name, LoadReason::InvalidKey))?;
                self.rsa.insert(name.clone(), key);
            }
        }
        Ok(())
    }

    /// The `let` values that depend on secrets alone.
    fn fixed_values(
        &self,
        recipe: usize,
        half: &Half,
    ) -> Result<BTreeMap<String, Bytes>, LoadError> {
        let keys = Keys::default();
        let message = Message::default();
        let none = BTreeMap::new();
        let mut run = Run::new(self, &keys, &message, None, &none);
        let mut out = BTreeMap::new();
        for item in half.lets.iter().filter(|item| item.fixed) {
            let value = run.eval(&item.pipeline, false).map_err(|_| LoadError {
                recipe,
                name: item.name.clone(),
                reason: LoadReason::InvalidKey,
            })?;
            run.lets.insert(item.name.clone(), Ok(value.clone()));
            out.insert(item.name.clone(), value);
        }
        Ok(out)
    }

    /// A key or IV that is known at load must have a size its cipher takes.
    fn check_keys(
        &self,
        recipe: usize,
        half: &Half,
        fixed: &BTreeMap<String, Bytes>,
    ) -> Result<(), LoadError> {
        let (steps, _) = half_steps(half);
        let known = |value: &Value| match value {
            Value::Secret(name) => Some((name.clone(), self.secrets.get(name)?.len())),
            Value::Let(name) => Some((name.clone(), fixed.get(name)?.len())),
            Value::Request(_) | Value::RequestAt(_) => None,
        };
        for step in steps {
            let Step::Cipher {
                cipher,
                mode,
                key,
                iv,
                ..
            } = step
            else {
                continue;
            };
            let bad = |name: String| LoadError {
                recipe,
                name,
                reason: LoadReason::InvalidKey,
            };
            if let Some((name, length)) = known(key)
                && !key_sizes(*cipher).contains(&length)
            {
                return Err(bad(name));
            }
            let size = if *cipher == Cipher::Des {
                8
            } else {
                block_size(*cipher)
            };
            if let Some(Iv::Value(value)) = iv
                && *mode != CipherMode::Gcm
                && let Some((name, length)) = known(value)
                && length != size
            {
                return Err(bad(name));
            }
        }
        Ok(())
    }
}
