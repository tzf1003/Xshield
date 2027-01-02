//! One key against one ciphertext: which cipher, mode and IV open it to something that proves the
//! key.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

use openssl::cipher::CipherRef;
use openssl::cipher_ctx::CipherCtx;
use xshield_core::context::takeover::{Cipher, CipherMode};
use xshield_core::hex::decode_hex;
use zeroize::Zeroizing;

use super::super::crypto::{self, BlockCipher, Bytes, block_size, evp, hex_encode, key_sizes};
use super::text::{is_text, proven};

pub(super) const ALGORITHMS: [Cipher; 4] = [Cipher::Aes, Cipher::Sm4, Cipher::Des3, Cipher::Des];

pub(super) fn cipher_name(cipher: Cipher) -> &'static str {
    match cipher {
        Cipher::Aes => "aes",
        Cipher::Sm4 => "sm4",
        Cipher::Des3 => "des3",
        Cipher::Des => "des",
    }
}

/// The IV a step names.
#[derive(Clone)]
pub(super) enum IvHow {
    /// None: ECB.
    None,
    /// Written in the step as it is.
    Spec(Cow<'static, str>),
    /// Another value of the message, by its pipeline, which the recipe names `iv`.
    Near(String),
}

/// The IV is the key itself.
pub(super) const KEY_IV: IvHow = IvHow::Spec(Cow::Borrowed("key"));
/// The IV is the first block of the key.
pub(super) const FRONT_IV: IvHow = IvHow::Spec(Cow::Borrowed("front"));
/// The IV stands in front of the ciphertext.
pub(super) const PREFIX_IV: IvHow = IvHow::Spec(Cow::Borrowed("prefix"));
const ZERO_8: IvHow = IvHow::Spec(Cow::Borrowed("hex'0000000000000000'"));
const ZERO_16: IvHow = IvHow::Spec(Cow::Borrowed("hex'00000000000000000000000000000000'"));

/// The IV of zeros for a block of 8 or 16 bytes.
pub(super) fn zero_iv(block: usize) -> (&'static IvHow, &'static [u8]) {
    if block == 8 {
        (&ZERO_8, &[0; 8])
    } else {
        (&ZERO_16, &[0; 16])
    }
}

/// An IV that could have been used, and how a step names it.
pub(super) type Candidate<'a> = (&'a IvHow, &'a [u8]);

/// A way `data` opens: the step, the IV, and whether the padding is zeros.
pub(super) struct Opening {
    pub step: String,
    pub iv: IvHow,
    pub zero_pad: bool,
}

fn quoted(text: &str) -> String {
    if !text.is_empty()
        && !text
            .chars()
            .any(|c| c.is_whitespace() || "'|{}".contains(c))
    {
        format!("'{text}'")
    } else {
        format!("hex'{}'", hex_encode(text.as_bytes()))
    }
}

/// Texts of the scripts that could be an IV.
#[derive(Default)]
pub(super) struct Constants {
    /// For each block size: how a step names the IV, and its bytes.
    pub by_size: BTreeMap<usize, Vec<(IvHow, Vec<u8>)>>,
    /// The same bytes one after the other, so that one key is tried with all of them at once.
    blobs: BTreeMap<usize, Vec<u8>>,
    gcm: Vec<(IvHow, Vec<u8>)>,
}

fn named(how: String) -> IvHow {
    IvHow::Spec(Cow::Owned(how))
}

impl Constants {
    pub fn new(texts: &[String], hot: &BTreeSet<String>) -> Self {
        let hex = |text: &str, size: usize| {
            (text.len() == 2 * size && text.bytes().all(|b| b.is_ascii_hexdigit()))
                .then(|| decode_hex(text))
                .flatten()
                .map(|bytes| (named(format!("hex'{}'", text.to_ascii_lowercase())), bytes))
        };
        let by_size: BTreeMap<usize, Vec<(IvHow, Vec<u8>)>> = [8_usize, 16]
            .into_iter()
            .map(|size| {
                let written = texts
                    .iter()
                    .filter(|text| text.len() == size)
                    .map(|text| (named(quoted(text)), text.as_bytes().to_vec()));
                let hexed = texts.iter().filter_map(|text| hex(text, size));
                (size, written.chain(hexed).collect())
            })
            .collect();
        let blobs = by_size
            .iter()
            .map(|(&size, list)| {
                let blob = list.iter().flat_map(|(_, iv)| iv.iter().copied()).collect();
                (size, blob)
            })
            .collect();
        let gcm = texts
            .iter()
            .filter(|text| hot.contains(*text) && text.len() == 12)
            .take(100)
            .map(|text| (named(quoted(text)), text.as_bytes().to_vec()))
            .chain(
                texts
                    .iter()
                    .filter(|text| hot.contains(*text))
                    .filter_map(|text| hex(text, 12))
                    .take(100),
            )
            .collect();
        Self {
            by_size,
            blobs,
            gcm,
        }
    }

    fn list(&self, size: usize) -> &[(IvHow, Vec<u8>)] {
        self.by_size.get(&size).map_or(&[], Vec::as_slice)
    }
}

/// ECB without padding in both directions, kept so that a new key is all a try costs.
pub(super) struct Ecb {
    cipher: Cipher,
    key_size: usize,
    decrypt: CipherCtx,
    encrypt: CipherCtx,
}

/// The contexts made so far, one pair for each cipher and key size.
#[derive(Default)]
pub(super) struct Contexts(Vec<Ecb>);

impl Contexts {
    /// The pair for `cipher` with `key` set in it.
    pub fn keyed(&mut self, cipher: Cipher, key: &[u8]) -> Option<Keyed<'_>> {
        if !key_sizes(cipher).contains(&key.len()) {
            return None;
        }
        let tripled;
        let full = if cipher == Cipher::Des {
            tripled = Zeroizing::new(key.repeat(3));
            &tripled[..]
        } else {
            key
        };
        let found = self
            .0
            .iter()
            .position(|ecb| ecb.cipher == cipher && ecb.key_size == full.len());
        let index = if let Some(index) = found {
            index
        } else {
            let kind = cipher_ref(cipher, full.len())?;
            let mut decrypt = CipherCtx::new().ok()?;
            let mut encrypt = CipherCtx::new().ok()?;
            decrypt.decrypt_init(Some(kind), None, None).ok()?;
            encrypt.encrypt_init(Some(kind), None, None).ok()?;
            self.0.push(Ecb {
                cipher,
                key_size: full.len(),
                decrypt,
                encrypt,
            });
            self.0.len() - 1
        };
        let ecb = self.0.get_mut(index)?;
        ecb.decrypt.decrypt_init(None, Some(full), None).ok()?;
        ecb.encrypt.encrypt_init(None, Some(full), None).ok()?;
        ecb.decrypt.set_padding(false);
        ecb.encrypt.set_padding(false);
        Some(Keyed {
            ecb,
            block: block_size(cipher),
        })
    }
}

fn cipher_ref(cipher: Cipher, key: usize) -> Option<&'static CipherRef> {
    openssl::cipher::Cipher::from_nid(evp(cipher, CipherMode::Ecb, key)?.nid())
}

/// One key in the contexts.
pub(super) struct Keyed<'a> {
    ecb: &'a mut Ecb,
    block: usize,
}

impl Keyed<'_> {
    fn run(context: &mut CipherCtx, block: usize, data: &[u8]) -> Vec<u8> {
        let whole = data
            .get(..data.len() - data.len() % block)
            .unwrap_or_default();
        let mut out = vec![0; whole.len() + block];
        let written = context
            .cipher_update(whole, Some(&mut out))
            .unwrap_or_default();
        out.truncate(written);
        out
    }

    /// Whole blocks of `data`.
    fn decrypt(&mut self, data: &[u8]) -> Vec<u8> {
        Self::run(&mut self.ecb.decrypt, self.block, data)
    }

    /// Whole blocks of `data`.
    fn encrypt(&mut self, data: &[u8]) -> Vec<u8> {
        Self::run(&mut self.ecb.encrypt, self.block, data)
    }
}

fn xor(a: &[u8], b: &[u8]) -> Vec<u8> {
    a.iter().zip(b).map(|(x, y)| x ^ y).collect()
}

fn is_text_byte(byte: u8) -> bool {
    matches!(byte, 9 | 10 | 13) || (byte >= 32 && byte != 127)
}

/// Text, or text and its padding when it is the final block.
fn readable(bytes: &[u8], last: bool) -> bool {
    let mut bytes = bytes.to_vec();
    if last {
        while bytes.last() == Some(&0) {
            bytes.pop();
        }
        if bytes.is_empty() {
            bytes.push(0);
        }
        let pad = usize::from(bytes.last().copied().unwrap_or(0));
        if (1..=bytes.len()).contains(&pad)
            && bytes[bytes.len() - pad..]
                .iter()
                .all(|&b| usize::from(b) == pad)
        {
            bytes.truncate(bytes.len() - pad);
            if bytes.is_empty() {
                bytes.push(b' ');
            }
        }
    }
    !bytes.is_empty() && bytes.iter().all(|&b| is_text_byte(b))
}

fn begins(bytes: &[u8], last: bool) -> bool {
    matches!(bytes.first(), Some(b'{' | b'[' | b'"')) && readable(bytes, last)
}

fn block_decrypt(
    cipher: Cipher,
    mode: CipherMode,
    key: &[u8],
    iv: Option<&[u8]>,
    data: &[u8],
    zero_pad: bool,
) -> Option<Bytes> {
    crypto::decrypt(
        &BlockCipher {
            cipher,
            mode,
            key,
            iv,
            zero_pad,
        },
        data,
    )
    .ok()
}

/// Whether the whole text is proven, with which padding.
fn full(
    cipher: Cipher,
    mode: CipherMode,
    key: &[u8],
    iv: Option<&[u8]>,
    data: &[u8],
) -> Option<bool> {
    let pads: &[bool] = if matches!(mode, CipherMode::Ecb | CipherMode::Cbc) {
        &[false, true]
    } else {
        &[false]
    };
    pads.iter().copied().find(|&zero_pad| {
        block_decrypt(cipher, mode, key, iv, data, zero_pad)
            .is_some_and(|text| proven(&text, data.len().saturating_sub(text.len())))
    })
}

fn opening(cipher: Cipher, mode: &str, iv: IvHow, zero_pad: bool) -> Opening {
    Opening {
        step: format!("{}-{mode}", cipher_name(cipher)),
        iv,
        zero_pad,
    }
}

/// The first way in which `data` opens under `key` to JSON that proves the key. The first block
/// decides in most cases. `late` is asked where a try costs as much as the whole content.
pub(super) fn opens(
    contexts: &mut Contexts,
    cipher: Cipher,
    key: &[u8],
    data: &[u8],
    ivs: &[Candidate<'_>],
    constants: &Constants,
    late: &dyn Fn() -> bool,
) -> Option<Opening> {
    if data.is_empty() {
        return None;
    }
    let n = block_size(cipher);
    let mut keyed = contexts.keyed(cipher, key)?;
    if data.len() >= n && data.len().is_multiple_of(n) {
        let d = keyed.decrypt(data.get(..5 * n).unwrap_or(data));
        let first = d.get(..n)?;
        let one = data.len() == n;
        if begins(first, one)
            && let Some(zero) = full(cipher, CipherMode::Ecb, key, None, data)
        {
            return Some(opening(cipher, "ecb", IvHow::None, zero));
        }
        // From the second block on CBC opens without the IV, so those blocks prove the key by
        // themselves.
        let likely =
            one || (data.len() >= 2 * n && readable(&xor(d.get(n..)?, data), data.len() <= 5 * n));
        if likely {
            let wanted = d.first().copied().unwrap_or(0);
            let constant = b"{[\""
                .iter()
                .filter(|_| data.len() > n)
                .flat_map(|want| {
                    constants
                        .list(n)
                        .iter()
                        .filter(move |(_, iv)| iv.first() == Some(&(wanted ^ want)))
                })
                .map(|(how, iv)| (how, iv.as_slice()));
            for (how, iv) in ivs.iter().copied().chain(constant) {
                if iv.len() == n
                    && begins(&xor(first, iv), one)
                    && let Some(zero) = full(cipher, CipherMode::Cbc, key, Some(iv), data)
                {
                    return Some(opening(cipher, "cbc", how.clone(), zero));
                }
            }
        }
        if data.len() >= 2 * n
            && begins(&xor(d.get(n..2 * n)?, data.get(..n)?), data.len() == 2 * n)
            && let Some((head, body)) = data.split_at_checked(n)
            && let Some(zero) = full(cipher, CipherMode::Cbc, key, Some(head), body)
        {
            return Some(opening(cipher, "cbc", PREFIX_IV, zero));
        }
    }
    if data.len() >= 8
        && let Some(found) = stream(&mut keyed, cipher, key, data, ivs, constants)
    {
        return Some(found);
    }
    if cipher == Cipher::Aes && data.len() >= 18 {
        return gcm(&mut keyed, key, data, ivs, constants, late);
    }
    None
}

/// CFB and CTR: the first block of the key stream is the IV encrypted.
fn stream(
    keyed: &mut Keyed<'_>,
    cipher: Cipher,
    key: &[u8],
    data: &[u8],
    ivs: &[Candidate<'_>],
    constants: &Constants,
) -> Option<Opening> {
    let n = block_size(cipher);
    let first = data.first().copied()?;
    let mut fitting: Vec<Candidate<'_>> = Vec::new();
    if let Some(blob) = constants.blobs.get(&n).filter(|blob| !blob.is_empty()) {
        let heads = keyed.encrypt(blob);
        for want in b"{[\"" {
            fitting.extend(
                heads
                    .chunks(n)
                    .zip(constants.list(n))
                    .filter(|(block, _)| block.first() == Some(&(first ^ want)))
                    .map(|(_, (how, iv))| (how, iv.as_slice())),
            );
        }
    }
    let modes: &[(CipherMode, &str)] = if n == 8 {
        &[(CipherMode::Cfb, "cfb")]
    } else {
        &[(CipherMode::Cfb, "cfb"), (CipherMode::Ctr, "ctr")]
    };
    let candidates = ivs.iter().copied().chain(fitting).map(Some).chain([None]);
    for candidate in candidates {
        let (how, head, body) = if let Some((how, iv)) = candidate {
            (how, iv, data)
        } else {
            let (head, body) = data.split_at_checked(n)?;
            (&PREFIX_IV, head, body)
        };
        if head.len() != n || body.is_empty() {
            continue;
        }
        let stream = keyed.encrypt(head);
        if !begins(&xor(&stream, body.get(..n).unwrap_or(body)), false) {
            continue;
        }
        for &(mode, name) in modes {
            if full(cipher, mode, key, Some(head), body).is_some() {
                return Some(opening(cipher, name, how.clone(), false));
            }
        }
    }
    None
}

/// AES-GCM with an IV of 12 bytes: its first block is the IV with the counter 2 encrypted, which
/// is looked at before the whole content is.
fn gcm(
    keyed: &mut Keyed<'_>,
    key: &[u8],
    data: &[u8],
    ivs: &[Candidate<'_>],
    constants: &Constants,
    late: &dyn Fn() -> bool,
) -> Option<Opening> {
    let given = ivs.iter().copied().filter(|(_, iv)| iv.len() == 12);
    let constant = constants.gcm.iter().map(|(how, iv)| (how, iv.as_slice()));
    let candidates = given.chain(constant).map(Some).chain([None]);
    for candidate in candidates {
        let (how, head, body) = if let Some((how, iv)) = candidate {
            (how, iv, data)
        } else {
            let (head, body) = data.split_at_checked(12)?;
            (&PREFIX_IV, head, body)
        };
        let Some(content) = body
            .len()
            .checked_sub(16)
            .and_then(|length| body.get(..length))
        else {
            continue;
        };
        let mut counter = [0; 16];
        counter.get_mut(..12)?.copy_from_slice(head);
        counter[15] = 2;
        let start = xor(
            &keyed.encrypt(&counter),
            content.get(..16).unwrap_or(content),
        );
        // What `proven` asks of a start.
        if !matches!(start.first(), Some(b'{' | b'[' | b'"' | b' ' | b'\n'))
            || !start
                .iter()
                .all(|&b| b >= 32 || matches!(b, b'\t' | b'\r' | b'\n'))
        {
            continue;
        }
        if late() {
            return None;
        }
        if block_decrypt(Cipher::Aes, CipherMode::Gcm, key, Some(head), body, false)
            .is_some_and(|text| proven(&text, 16))
        {
            return Some(opening(Cipher::Aes, "gcm", how.clone(), false));
        }
    }
    None
}

/// Every way in which all of `samples` come out as text, with the bits that speak for each. What
/// the same block or the same key stream gives a second time is no new evidence.
pub(super) fn texts_out<'a>(
    contexts: &mut Contexts,
    cipher: Cipher,
    key: &[u8],
    samples: &[Vec<u8>],
    ivs: &[Candidate<'a>],
) -> Vec<(&'static str, &'a IvHow, f64)> {
    let n = block_size(cipher);
    let Some(one) = samples.first() else {
        return Vec::new();
    };
    let Some(mut keyed) = contexts.keyed(cipher, key) else {
        return Vec::new();
    };
    let whole = one.len() % n == 0;
    let tail = whole
        && one.len() >= 2 * n
        && one
            .get(one.len() - 2 * n..)
            .and_then(|end| end.split_at_checked(n))
            .is_some_and(|(before, last)| {
                let pad = xor(&keyed.decrypt(last), before)
                    .last()
                    .copied()
                    .unwrap_or(0);
                (1..=n).contains(&usize::from(pad))
            });
    let mut judge = |mode: &str, prefix: bool, iv: &[u8]| -> f64 {
        let mut seen: BTreeMap<&[u8], f64> = BTreeMap::new();
        for sample in samples {
            let (before, data) = if prefix {
                sample.split_at_checked(n).unwrap_or((sample, &[]))
            } else {
                (iv, sample.as_slice())
            };
            if data.is_empty() || (mode != "cfb" && data.len() % n != 0) {
                return 0.0;
            }
            // What stands before each block, as CBC and CFB use it.
            let feedback = std::iter::once(before).chain(data.chunks(n));
            let (text, pad) = if mode == "cfb" {
                let mut text = Vec::with_capacity(data.len());
                for (block, previous) in data.chunks(n).zip(feedback) {
                    text.extend(xor(block, &keyed.encrypt(previous)));
                }
                (text, 0)
            } else {
                let mut text = keyed.decrypt(data);
                if mode == "cbc" {
                    let chained: Vec<u8> = before.iter().chain(data).copied().collect();
                    text = xor(&text, &chained);
                }
                let pad = usize::from(text.last().copied().unwrap_or(0));
                let length = text.len().checked_sub(pad);
                if !(1..=n).contains(&pad)
                    || !length
                        .and_then(|length| text.get(length..))
                        .is_some_and(|end| end.iter().all(|&b| usize::from(b) == pad))
                {
                    return 0.0;
                }
                text.truncate(text.len() - pad);
                (text, pad)
            };
            if text.is_empty() || !is_text(&text) {
                return 0.0;
            }
            let count = data.len().div_ceil(n);
            let feedback = std::iter::once(before).chain(data.chunks(n));
            for (index, (block, previous)) in data.chunks(n).zip(feedback).enumerate() {
                let unit = if mode == "cfb" { previous } else { block };
                let length = f64::from(u32::try_from(block.len()).unwrap_or(16));
                let pad_bits = if index + 1 == count {
                    6.6 * f64::from(u32::try_from(pad).unwrap_or(0))
                } else {
                    0.0
                };
                let value = 1.4 * length + pad_bits;
                let entry = seen.entry(unit).or_insert(0.0);
                *entry = entry.max(value);
            }
        }
        seen.values().sum()
    };
    let mut ways: Vec<(&'static str, &'a IvHow, &[u8])> = vec![("ecb", &IvHow::None, &[])];
    if tail || (whole && one.len() == n) {
        ways.extend(ivs.iter().map(|&(how, iv)| ("cbc", how, iv)));
    }
    ways.extend(ivs.iter().map(|&(how, iv)| ("cfb", how, iv)));
    ways.into_iter()
        .filter_map(|(mode, how, iv)| {
            let prefix = matches!(how, IvHow::Spec(spec) if spec == "prefix");
            let total = judge(mode, prefix, iv);
            (total > 0.0).then_some((mode, how, total))
        })
        .collect()
}
