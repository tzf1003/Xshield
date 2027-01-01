//! Running the pipelines of one half over one message: opening it, and wrapping the swapped keys
//! back for the origin.

use std::collections::BTreeMap;

use xshield_core::context::takeover::{
    CipherMode, Content, Half, Iv, Location, Piece, Pipeline, PrivateKey, RsaPadding, Sm2Order,
    Source, Step, Value,
};
use xshield_core::hex::decode_hex;
use zeroize::Zeroizing;

use super::crypto::{
    self, Bytes, RSA_BLOCKS_MAX, RSA_LET_BLOCKS_MAX, Swapped, base64_decode, base64_encode,
    block_size, decrypt, digest_hex, dummy, hex_encode, hmac_hex, rsa_blocks, rsa_decrypt,
    sm2_decrypt,
};
use super::message::{Message, Reading, parse_json, percent_encode, percent_strict, write};
use super::{Engine, Keys, Reason};

/// The values a half has computed, by name; a failure is kept so that it is reported where used.
pub(super) type Lets = BTreeMap<String, Result<Bytes, Reason>>;

/// What the response half may read of the request.
pub(super) struct Saved {
    pub message: Message,
    pub lets: Lets,
}

/// How a swapped key was wrapped.
#[derive(Clone, Copy)]
enum Wrap {
    Rsa(RsaPadding),
    Sm2(Sm2Order),
}

/// A key that was unwrapped with the gateway's key and is to be wrapped for the origin.
pub(super) struct Rewrap {
    location: Location,
    /// The encoding steps in front of the swap.
    steps: Vec<Step>,
    plain: Bytes,
    /// The index of the gateway key that opened it.
    key: usize,
    wrap: Wrap,
}

pub(super) struct Run<'r> {
    pub engine: &'r Engine,
    pub keys: &'r Keys<'r>,
    pub reading: Reading<'r>,
    pub request: Option<&'r Saved>,
    pub lets: Lets,
    /// Set when an asymmetric step failed: the steps after it still run on filler bytes, so that
    /// the time taken does not say which step was wrong.
    pub poison: Option<Reason>,
    pub rewraps: Vec<Rewrap>,
    /// Whether the plain values read must be of the simple character set (request side).
    pub strict_text: bool,
    rsa_blocks: usize,
    /// The blocks spent while computing `let`s, which need only a key or two.
    let_blocks: usize,
    computing: bool,
}

/// A plain value the recipe reads itself (timestamps, nonces, signatures) cannot carry anything.
fn simple(data: &[u8]) -> bool {
    data.iter()
        .all(|byte| byte.is_ascii_alphanumeric() || b"_+/=.:% -".contains(byte))
}

impl<'r> Run<'r> {
    pub fn new(
        engine: &'r Engine,
        keys: &'r Keys<'r>,
        message: &'r Message,
        request: Option<&'r Saved>,
        fixed: &BTreeMap<String, Bytes>,
    ) -> Self {
        Self {
            engine,
            keys,
            reading: Reading::new(message),
            request,
            lets: fixed
                .iter()
                .map(|(name, value)| (name.clone(), Ok(value.clone())))
                .collect(),
            poison: None,
            rewraps: Vec::new(),
            strict_text: request.is_none(),
            rsa_blocks: 0,
            let_blocks: 0,
            computing: false,
        }
    }

    /// Computes every `let` of a half that is not already known.
    pub fn compute(&mut self, half: &Half) {
        for item in &half.lets {
            if !self.lets.contains_key(&item.name) {
                self.computing = true;
                let value = self.eval(&item.pipeline, true, true);
                self.computing = false;
                self.lets.insert(item.name.clone(), value);
            }
        }
    }

    pub fn value(&mut self, value: &Value) -> Result<Bytes, Reason> {
        match value {
            Value::Let(name) => self.lets.get(name).cloned().unwrap_or(Err(Reason::Missing)),
            Value::Secret(name) => self.engine.secret(name),
            Value::Request(name) => self
                .request
                .and_then(|saved| saved.lets.get(name).cloned())
                .unwrap_or(Err(Reason::Missing)),
            Value::RequestAt(location) => {
                let saved = self.request.ok_or(Reason::Missing)?;
                Reading::new(&saved.message)
                    .read(location)
                    .map(Zeroizing::new)
            }
        }
    }

    /// Runs a pipeline forwards. `plain` marks a value the recipe reads for itself rather than one
    /// that is judged; `record` notes a swapped key to wrap back.
    pub fn eval(
        &mut self,
        pipeline: &Pipeline,
        plain: bool,
        record: bool,
    ) -> Result<Bytes, Reason> {
        let mut value = match &pipeline.source {
            Source::At(location) => self.read(location, plain)?,
            Source::Template(pieces) => {
                let mut out = Zeroizing::new(Vec::new());
                for piece in pieces {
                    match piece {
                        Piece::Text(text) => out.extend_from_slice(text.as_bytes()),
                        Piece::Value(value) => {
                            let value = self.value(value)?;
                            out.extend_from_slice(&value);
                        }
                        Piece::At(location) => {
                            let value = self.read(location, true)?;
                            out.extend_from_slice(&value);
                        }
                        Piece::Pipeline(inner) => {
                            let value = self.eval(inner, true, false)?;
                            out.extend_from_slice(&value);
                        }
                    }
                }
                out
            }
        };
        for (index, step) in pipeline.steps.iter().enumerate() {
            let result = self.step(pipeline, index, &value, record);
            value = match result {
                Ok(next) => next,
                Err(_) if self.poison.is_some() => dummy(),
                Err(reason) => return Err(reason),
            };
            if plain && self.strict_text && step.is_inside() && !simple(&value) {
                return Err(Reason::Encoding);
            }
        }
        Ok(value)
    }

    fn read(&self, location: &Location, plain: bool) -> Result<Bytes, Reason> {
        let value = Zeroizing::new(self.reading.read(location)?);
        let field = !matches!(location, Location::Body | Location::EveryQuery);
        if plain && self.strict_text && field && !simple(&value) {
            return Err(Reason::Encoding);
        }
        Ok(value)
    }

    fn step(
        &mut self,
        pipeline: &Pipeline,
        index: usize,
        value: &[u8],
        record: bool,
    ) -> Result<Bytes, Reason> {
        let step = &pipeline.steps[index];
        let wrap = |bytes: Vec<u8>| Ok(Zeroizing::new(bytes));
        match step {
            Step::Base64 => wrap(base64_decode(value)?),
            Step::Hex => wrap(
                std::str::from_utf8(value)
                    .ok()
                    .and_then(decode_hex)
                    .ok_or(Reason::Encoding)?,
            ),
            Step::Url => {
                let text = std::str::from_utf8(value).map_err(|_| Reason::Encoding)?;
                if text.contains('+') {
                    return Err(Reason::Encoding);
                }
                wrap(percent_strict(text, false).ok_or(Reason::Encoding)?)
            }
            Step::To(encoding) => {
                use xshield_core::context::takeover::Encoding;
                wrap(match encoding {
                    Encoding::Base64 => base64_encode(value).into_bytes(),
                    Encoding::Hex => hex_encode(value).into_bytes(),
                })
            }
            Step::Upper => wrap(value.to_ascii_uppercase()),
            Step::Slice(start, end) => {
                wrap(value.get(*start..*end).ok_or(Reason::Encoding)?.to_vec())
            }
            Step::Drop(prefix) => wrap(
                value
                    .strip_prefix(prefix.as_bytes())
                    .ok_or(Reason::Encoding)?
                    .to_vec(),
            ),
            Step::Part {
                index,
                count,
                separator,
            } => wrap(
                split_parts(value, separator, *count)?
                    .swap_remove(*index)
                    .into_bytes(),
            ),
            Step::Field(name) => wrap(field(value, name)?),
            Step::Cipher { .. } => self.cipher(step, value),
            Step::CryptoJs(passphrase) => {
                let passphrase = self.value(passphrase)?;
                crypto::cryptojs(&passphrase, value)
            }
            Step::Rsa { .. } | Step::Sm2 { .. } => self.asymmetric(pipeline, index, value, record),
            Step::Hash(digest) => wrap(digest_hex(*digest, value)?),
            Step::Hmac(digest, key) => {
                let key = self.value(key)?;
                wrap(hmac_hex(*digest, &key, value)?)
            }
            Step::Pbkdf2 {
                salt,
                rounds,
                length,
                digest,
            } => {
                let salt = self.value(salt)?;
                crypto::pbkdf2(value, &salt, *rounds, *length, *digest)
            }
        }
    }

    /// A block cipher step.
    fn cipher(&mut self, step: &Step, value: &[u8]) -> Result<Bytes, Reason> {
        let Step::Cipher {
            cipher,
            mode,
            key,
            iv,
            zero_pad,
        } = step
        else {
            return Err(Reason::Cipher);
        };
        let key = self.value(key)?;
        let mut data = value;
        let iv = match iv {
            None => None,
            Some(Iv::Literal(literal)) => Some(Zeroizing::new(literal.clone())),
            Some(Iv::Value(value)) => Some(self.value(value)?),
            Some(Iv::Prefix) => {
                let length = if *mode == CipherMode::Gcm {
                    12
                } else {
                    block_size(*cipher)
                };
                let (head, rest) = value.split_at_checked(length).ok_or(Reason::Cipher)?;
                data = rest;
                Some(Zeroizing::new(head.to_vec()))
            }
        };
        decrypt(
            &crypto::BlockCipher {
                cipher: *cipher,
                mode: *mode,
                key: &key,
                iv: iv.as_ref().map(|iv| iv.as_slice()),
                zero_pad: *zero_pad,
            },
            data,
        )
    }

    /// An RSA or SM2 step. A key that does not fit leaves filler and the reason behind.
    fn asymmetric(
        &mut self,
        pipeline: &Pipeline,
        index: usize,
        value: &[u8],
        record: bool,
    ) -> Result<Bytes, Reason> {
        let step = &pipeline.steps[index];
        let (plain, used) = self.open_asymmetric(step, value)?;
        let Some(plain) = plain else {
            self.poison.get_or_insert(if step.is_swap() {
                Reason::NotGatewayKey
            } else {
                Reason::Key
            });
            return Ok(dummy());
        };
        let wrap = match step {
            Step::Rsa { padding, .. } => Wrap::Rsa(*padding),
            Step::Sm2 { order, .. } => Wrap::Sm2(*order),
            _ => return Err(Reason::Key),
        };
        if record
            && step.is_swap()
            && let Some(location) = pipeline.location()
        {
            self.rewraps.push(Rewrap {
                location: location.clone(),
                steps: pipeline.steps[..index].to_vec(),
                plain: plain.clone(),
                key: used,
                wrap,
            });
        }
        Ok(plain)
    }

    /// Opens an RSA or SM2 step. `Ok((None, _))` when the key does not fit the ciphertext.
    fn open_asymmetric(
        &mut self,
        step: &Step,
        data: &[u8],
    ) -> Result<(Option<Bytes>, usize), Reason> {
        match step {
            Step::Rsa { padding, key } => {
                let candidates: Vec<(usize, &openssl::pkey::PKey<openssl::pkey::Private>)> =
                    match key {
                        PrivateKey::Swap => self
                            .keys
                            .swap
                            .iter()
                            .enumerate()
                            .filter_map(|(index, pair)| match &pair.0 {
                                Swapped::Rsa { gateway, .. } => Some((index, gateway)),
                                Swapped::Sm2 { .. } => None,
                            })
                            .collect(),
                        PrivateKey::Page => self
                            .keys
                            .page
                            .iter()
                            .enumerate()
                            .map(|(index, key)| (index, &key.0))
                            .collect(),
                        PrivateKey::Secret(name) => vec![(0, self.engine.rsa_secret(name)?)],
                    };
                let mut plain = None;
                let mut used = 0;
                let mut opened = 0;
                let mut blocks = 0;
                for (index, private) in candidates {
                    let count = match rsa_blocks(private, data) {
                        Ok(count) => count,
                        Err(Reason::TooLarge) => return Err(Reason::TooLarge),
                        Err(_) => continue,
                    };
                    blocks = blocks.max(count);
                    if self.rsa_blocks + count > RSA_BLOCKS_MAX
                        || (self.computing && self.let_blocks + count > RSA_LET_BLOCKS_MAX)
                    {
                        return Err(Reason::TooLarge);
                    }
                    if let Some(out) = rsa_decrypt(private, data, *padding) {
                        opened += 1;
                        used = index;
                        plain = Some(out);
                    }
                }
                self.rsa_blocks += blocks;
                if self.computing {
                    self.let_blocks += blocks;
                }
                Ok(((opened == 1).then_some(plain).flatten(), used))
            }
            Step::Sm2 { key, order } => {
                let mut plain = None;
                let mut used = 0;
                let mut opened = 0;
                match key {
                    PrivateKey::Swap => {
                        for (index, pair) in self.keys.swap.iter().enumerate() {
                            if let Swapped::Sm2 { gateway, .. } = &pair.0
                                && let Some(out) = sm2_decrypt(gateway, data, *order)
                            {
                                opened += 1;
                                used = index;
                                plain = Some(out);
                            }
                        }
                    }
                    PrivateKey::Secret(name) => {
                        plain = sm2_decrypt(self.engine.sm2_secret(name)?, data, *order);
                        opened = usize::from(plain.is_some());
                    }
                    PrivateKey::Page => {}
                }
                Ok(((opened == 1).then_some(plain).flatten(), used))
            }
            _ => Err(Reason::Key),
        }
    }

    /// Whether the signature at `at` is the one `is` computes.
    pub fn signature(&mut self, half: &Half) -> Result<bool, Reason> {
        let Some(sign) = &half.sign else {
            return Ok(true);
        };
        let at = self.eval(&sign.at, true, false)?;
        let is = self.eval(&sign.is, true, false)?;
        Ok(xshield_core::constant_time::eq(&at, &is))
    }

    /// Opens the ciphertext of a `data` half.
    pub fn data(&mut self, half: &Half) -> Result<Bytes, Reason> {
        match &half.content {
            Content::Data(pipeline) => self.eval(pipeline, false, true),
            Content::Fields(_) => Err(Reason::Missing),
        }
    }
}

/// The parts of a text that must split into exactly `count`.
pub(super) fn split_parts(
    data: &[u8],
    separator: &str,
    count: usize,
) -> Result<Vec<String>, Reason> {
    let text = std::str::from_utf8(data).map_err(|_| Reason::NotText)?;
    let parts: Vec<String> = text.split(separator).map(str::to_owned).collect();
    if parts.len() == count {
        Ok(parts)
    } else {
        Err(Reason::Encoding)
    }
}

/// The text member `name` of a JSON object.
fn field(data: &[u8], name: &str) -> Result<Vec<u8>, Reason> {
    let node = parse_json(data)?;
    let member = node.member(name).ok_or(Reason::Missing)?;
    if !member.is_string() {
        return Err(Reason::Missing);
    }
    member.text().map(String::into_bytes).ok_or(Reason::NotJson)
}

/// Reads the source of `pipeline` and runs its encoding steps, up to `upto`, without keys.
fn decode(
    message: &Message,
    location: &Location,
    steps: &[Step],
    upto: usize,
) -> Result<Vec<u8>, Reason> {
    let mut value = Reading::new(message).read(location)?;
    for step in &steps[..upto] {
        value = match step {
            Step::Base64 => base64_decode(&value)?,
            Step::Hex => std::str::from_utf8(&value)
                .ok()
                .and_then(decode_hex)
                .ok_or(Reason::Encoding)?,
            Step::Url => std::str::from_utf8(&value)
                .ok()
                .and_then(|text| percent_strict(text, false))
                .ok_or(Reason::Encoding)?,
            Step::Drop(prefix) => value
                .strip_prefix(prefix.as_bytes())
                .ok_or(Reason::Encoding)?
                .to_vec(),
            Step::Part {
                index,
                count,
                separator,
            } => split_parts(&value, separator, *count)?
                .swap_remove(*index)
                .into_bytes(),
            Step::Field(name) => field(&value, name)?,
            _ => return Err(Reason::Encoding),
        };
    }
    Ok(value)
}

/// Writes `value` into `message` at `location`, doing the encoding `steps` backwards.
pub(super) fn put(
    message: &mut Message,
    location: &Location,
    steps: &[Step],
    value: Vec<u8>,
) -> Result<(), Reason> {
    let mut value = value;
    for index in (0..steps.len()).rev() {
        value = match &steps[index] {
            Step::Base64 => base64_encode(&value).into_bytes(),
            Step::Hex => hex_encode(&value).into_bytes(),
            Step::Url => percent_encode(&value).into_bytes(),
            Step::Drop(prefix) => [prefix.as_bytes(), &value].concat(),
            Step::Part {
                index: part,
                count,
                separator,
            } => {
                let whole = decode(message, location, steps, index)?;
                let mut parts = split_parts(&whole, separator, *count)?;
                parts[*part] = String::from_utf8(value).map_err(|_| Reason::NotText)?;
                parts.join(separator).into_bytes()
            }
            Step::Field(name) => {
                let whole = decode(message, location, steps, index)?;
                let text = std::str::from_utf8(&value).map_err(|_| Reason::NotText)?;
                let literal = serde_json::to_string(text).map_err(|_| Reason::NotText)?;
                let node = parse_json(&whole)?;
                let at =
                    super::message::range_in(&whole, node.member(name).ok_or(Reason::Missing)?.raw);
                let mut out = whole.clone();
                out.splice(at, literal.into_bytes());
                out
            }
            _ => return Err(Reason::Encoding),
        };
    }
    write(message, location, &value)
}

/// Wraps the unwrapped keys for the origin, in the places they came from.
pub(super) fn rewrap(
    message: &mut Message,
    keys: &Keys<'_>,
    rewraps: &[Rewrap],
) -> Result<(), Reason> {
    for item in rewraps {
        let pair = keys.swap.get(item.key).ok_or(Reason::Key)?;
        let sealed = match (&pair.0, item.wrap) {
            (Swapped::Rsa { origin, .. }, Wrap::Rsa(padding)) => {
                crypto::rsa_encrypt(origin, &item.plain, padding)?
            }
            (Swapped::Sm2 { origin, .. }, Wrap::Sm2(order)) => {
                crypto::sm2_encrypt(origin, &item.plain, order)?
            }
            _ => return Err(Reason::Key),
        };
        put(message, &item.location, &item.steps, sealed)?;
    }
    Ok(())
}
