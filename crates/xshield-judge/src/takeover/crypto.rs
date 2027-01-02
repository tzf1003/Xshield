//! Strict decoders, ciphers, digests and the asymmetric keys of the takeover engine.

use std::fmt;

use openssl::bn::{BigNum, BigNumContext};
use openssl::ec::{EcGroup, EcKey, EcPoint};
use openssl::encrypt::{Decrypter, Encrypter};
use openssl::error::ErrorStack;
use openssl::hash::{MessageDigest, hash};
use openssl::nid::Nid;
use openssl::pkey::{Id, PKey, Private, Public};
use openssl::pkey_ctx::PkeyCtx;
use openssl::rsa::Padding;
use openssl::sign::Signer;
use openssl::symm::{Cipher as Evp, Crypter, Mode};
use xshield_core::context::takeover::{Cipher, CipherMode, Digest, RsaPadding, Sm2Order};
use zeroize::Zeroizing;

use super::Reason;

/// Blocks of RSA that one message may hold.
pub(super) const RSA_BLOCKS_MAX: usize = 128;
/// Of which `let`s may spend this many: they hold keys, and decrypting takes time.
pub(super) const RSA_LET_BLOCKS_MAX: usize = 8;

/// A secret value or a recovered plaintext, cleared when dropped.
pub(super) type Bytes = Zeroizing<Vec<u8>>;

/// A key that cannot be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyError;

impl fmt::Display for KeyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("TAKEOVER_KEY_INVALID")
    }
}

impl std::error::Error for KeyError {}

impl From<ErrorStack> for KeyError {
    fn from(_: ErrorStack) -> Self {
        Self
    }
}

pub(super) enum Swapped {
    Rsa {
        gateway: PKey<Private>,
        origin: PKey<Public>,
    },
    Sm2 {
        gateway: PKey<Private>,
        origin: PKey<Public>,
    },
}

/// One pair the gateway swapped into the page: its own private key and the origin's public key
/// it stands in for.
pub struct SwapKey(pub(super) Swapped);

impl fmt::Debug for SwapKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SwapKey")
    }
}

impl SwapKey {
    /// An RSA pair: the gateway's private key (PKCS#8 or PKCS#1 DER) and the origin's public
    /// key (SPKI DER).
    ///
    /// # Errors
    /// [`KeyError`] when either is not such a key.
    pub fn rsa(gateway: &[u8], origin: &[u8]) -> Result<Self, KeyError> {
        let gateway = PKey::private_key_from_der(gateway)?;
        let origin = PKey::public_key_from_der(origin)?;
        if gateway.id() != Id::RSA || origin.id() != Id::RSA {
            return Err(KeyError);
        }
        Ok(Self(Swapped::Rsa { gateway, origin }))
    }

    /// An SM2 pair: the gateway's 32 byte private key and the origin's 64 byte public point.
    ///
    /// # Errors
    /// [`KeyError`] when either is not on the curve.
    pub fn sm2(gateway: &[u8], origin: &[u8]) -> Result<Self, KeyError> {
        let group = EcGroup::from_curve_name(Nid::SM2)?;
        let mut context = BigNumContext::new()?;
        let origin = {
            if origin.len() != 64 {
                return Err(KeyError);
            }
            let mut encoded = vec![4];
            encoded.extend_from_slice(origin);
            let point = EcPoint::from_bytes(&group, &encoded, &mut context)?;
            PKey::from_ec_key(EcKey::from_public_key(&group, &point)?)?
        };
        Ok(Self(Swapped::Sm2 {
            gateway: sm2_private(gateway)?,
            origin,
        }))
    }
}

/// A private key a page script made for itself, which opens responses.
pub struct PageKey(pub(super) PKey<Private>);

impl fmt::Debug for PageKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("PageKey")
    }
}

impl PageKey {
    /// An RSA private key from PEM, or from the base64 of its DER, as a secret holds it.
    ///
    /// # Errors
    /// [`KeyError`] when it is not one.
    pub fn from_text(private: &str) -> Result<Self, KeyError> {
        rsa_private(private).map(Self)
    }

    /// An RSA private key in PKCS#8 or PKCS#1 DER.
    ///
    /// # Errors
    /// [`KeyError`] when it is not one.
    pub fn rsa(private: &[u8]) -> Result<Self, KeyError> {
        let key = PKey::private_key_from_der(private)?;
        if key.id() != Id::RSA {
            return Err(KeyError);
        }
        Ok(Self(key))
    }
}

/// An SM2 private key from its 32 bytes.
pub(super) fn sm2_private(bytes: &[u8]) -> Result<PKey<Private>, KeyError> {
    if bytes.len() != 32 {
        return Err(KeyError);
    }
    let group = EcGroup::from_curve_name(Nid::SM2)?;
    let mut context = BigNumContext::new()?;
    let scalar = BigNum::from_slice(bytes)?;
    let mut point = EcPoint::new(&group)?;
    point.mul_generator2(&group, &scalar, &mut context)?;
    let key = EcKey::from_private_components(&group, &scalar, &point)?;
    key.check_key()?;
    Ok(PKey::from_ec_key(key)?)
}

/// An RSA private key from PEM, or from the base64 of its DER (PKCS#8 or PKCS#1).
pub(super) fn rsa_private(text: &str) -> Result<PKey<Private>, KeyError> {
    let text = text.trim();
    let key = if text.starts_with("-----BEGIN") {
        PKey::private_key_from_pem(text.as_bytes())?
    } else {
        let compact: String = text.chars().filter(|c| !c.is_ascii_whitespace()).collect();
        let der = Zeroizing::new(base64_decode(compact.as_bytes()).map_err(|_| KeyError)?);
        PKey::private_key_from_der(&der)?
    };
    if key.id() != Id::RSA {
        return Err(KeyError);
    }
    Ok(key)
}

/// Standard alphabet, padded, no white space, and no stray bits in the last character: exactly
/// what encoding the result gives back.
pub(super) fn base64_decode(text: &[u8]) -> Result<Vec<u8>, Reason> {
    if text.is_empty() {
        return Ok(Vec::new());
    }
    let text = std::str::from_utf8(text).map_err(|_| Reason::Encoding)?;
    let decoded = openssl::base64::decode_block(text).map_err(|_| Reason::Encoding)?;
    if openssl::base64::encode_block(&decoded) != text {
        return Err(Reason::Encoding);
    }
    Ok(decoded)
}

pub(super) fn base64_encode(data: &[u8]) -> String {
    openssl::base64::encode_block(data)
}

pub(super) fn hex_encode(data: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    data.iter()
        .flat_map(|byte| {
            [
                DIGITS[usize::from(byte >> 4)] as char,
                DIGITS[usize::from(byte & 15)] as char,
            ]
        })
        .collect()
}

pub(super) fn message_digest(digest: Digest) -> Result<MessageDigest, Reason> {
    Ok(match digest {
        Digest::Md5 => MessageDigest::md5(),
        Digest::Sha1 => MessageDigest::sha1(),
        Digest::Sha256 => MessageDigest::sha256(),
        Digest::Sha512 => MessageDigest::sha512(),
        Digest::Sm3 => MessageDigest::from_nid(Nid::SM3).ok_or(Reason::Cipher)?,
    })
}

/// The lower case hex digest of `data`.
pub(super) fn digest_hex(digest: Digest, data: &[u8]) -> Result<Vec<u8>, Reason> {
    let out = hash(message_digest(digest)?, data).map_err(|_| Reason::Cipher)?;
    Ok(hex_encode(&out).into_bytes())
}

/// The lower case hex HMAC of `data`.
pub(super) fn hmac_hex(digest: Digest, key: &[u8], data: &[u8]) -> Result<Vec<u8>, Reason> {
    let run = || -> Result<Vec<u8>, ErrorStack> {
        let key = PKey::hmac(key)?;
        let mut signer = Signer::new(
            message_digest(digest).unwrap_or_else(|_| MessageDigest::sha256()),
            &key,
        )?;
        signer.update(data)?;
        signer.sign_to_vec()
    };
    message_digest(digest)?;
    let out = run().map_err(|_| Reason::Key)?;
    Ok(hex_encode(&out).into_bytes())
}

pub(super) fn pbkdf2(
    password: &[u8],
    salt: &[u8],
    rounds: u32,
    length: usize,
    digest: Digest,
) -> Result<Bytes, Reason> {
    let mut out = Zeroizing::new(vec![0; length]);
    let rounds = usize::try_from(rounds).map_err(|_| Reason::Key)?;
    openssl::pkcs5::pbkdf2_hmac(password, salt, rounds, message_digest(digest)?, &mut out)
        .map_err(|_| Reason::Key)?;
    Ok(out)
}

/// The key sizes of a cipher, in bytes.
pub(super) fn key_sizes(cipher: Cipher) -> &'static [usize] {
    match cipher {
        Cipher::Aes => &[16, 24, 32],
        Cipher::Sm4 => &[16],
        Cipher::Des => &[8],
        Cipher::Des3 => &[24],
    }
}

pub(super) fn block_size(cipher: Cipher) -> usize {
    match cipher {
        Cipher::Aes | Cipher::Sm4 => 16,
        Cipher::Des | Cipher::Des3 => 8,
    }
}

pub(super) fn evp(cipher: Cipher, mode: CipherMode, key: usize) -> Option<Evp> {
    use CipherMode::{Cbc, Cfb, Ctr, Ecb, Gcm};
    Some(match (cipher, mode, key) {
        (Cipher::Aes, Ecb, 16) => Evp::aes_128_ecb(),
        (Cipher::Aes, Ecb, 24) => Evp::aes_192_ecb(),
        (Cipher::Aes, Ecb, 32) => Evp::aes_256_ecb(),
        (Cipher::Aes, Cbc, 16) => Evp::aes_128_cbc(),
        (Cipher::Aes, Cbc, 24) => Evp::aes_192_cbc(),
        (Cipher::Aes, Cbc, 32) => Evp::aes_256_cbc(),
        (Cipher::Aes, Cfb, 16) => Evp::aes_128_cfb128(),
        (Cipher::Aes, Cfb, 24) => Evp::aes_192_cfb128(),
        (Cipher::Aes, Cfb, 32) => Evp::aes_256_cfb128(),
        (Cipher::Aes, Ctr, 16) => Evp::aes_128_ctr(),
        (Cipher::Aes, Ctr, 24) => Evp::aes_192_ctr(),
        (Cipher::Aes, Ctr, 32) => Evp::aes_256_ctr(),
        (Cipher::Aes, Gcm, 16) => Evp::aes_128_gcm(),
        (Cipher::Aes, Gcm, 24) => Evp::aes_192_gcm(),
        (Cipher::Aes, Gcm, 32) => Evp::aes_256_gcm(),
        // SM4 has no constant in the crate.
        (Cipher::Sm4, Ecb, 16) => Evp::from_nid(Nid::from_raw(1133))?,
        (Cipher::Sm4, Cbc, 16) => Evp::from_nid(Nid::from_raw(1134))?,
        // Single DES is triple DES with one key three times, which the default provider has.
        (Cipher::Des | Cipher::Des3, Ecb, 24) => Evp::des_ede3(),
        (Cipher::Des | Cipher::Des3, Cbc, 24) => Evp::des_ede3_cbc(),
        _ => return None,
    })
}

/// What a cipher step needs besides the data.
pub(super) struct BlockCipher<'a> {
    pub cipher: Cipher,
    pub mode: CipherMode,
    pub key: &'a [u8],
    pub iv: Option<&'a [u8]>,
    pub zero_pad: bool,
}

/// Decrypts `data`. GCM keeps its 16 byte tag at the end.
pub(super) fn decrypt(step: &BlockCipher<'_>, data: &[u8]) -> Result<Bytes, Reason> {
    if !key_sizes(step.cipher).contains(&step.key.len()) {
        return Err(Reason::Key);
    }
    let tripled;
    let key = if step.cipher == Cipher::Des {
        tripled = Zeroizing::new(step.key.repeat(3));
        &tripled[..]
    } else {
        step.key
    };
    let evp = evp(step.cipher, step.mode, key.len()).ok_or(Reason::Cipher)?;
    let size = block_size(step.cipher);
    if matches!(
        step.mode,
        CipherMode::Cbc | CipherMode::Cfb | CipherMode::Ctr
    ) && step.iv.is_none_or(|iv| iv.len() != size)
    {
        return Err(Reason::Key);
    }
    if step.mode == CipherMode::Gcm {
        let iv = step.iv.filter(|iv| !iv.is_empty()).ok_or(Reason::Key)?;
        let split = data.len().checked_sub(16).ok_or(Reason::Cipher)?;
        let (body, tag) = data.split_at(split);
        return openssl::symm::decrypt_aead(evp, key, Some(iv), &[], body, tag)
            .map(Zeroizing::new)
            .map_err(|_| Reason::Cipher);
    }
    let padded = matches!(step.mode, CipherMode::Ecb | CipherMode::Cbc);
    if padded && (data.is_empty() || !data.len().is_multiple_of(size)) {
        return Err(Reason::Cipher);
    }
    let run = || -> Result<Bytes, ErrorStack> {
        let iv = (step.mode != CipherMode::Ecb).then_some(step.iv).flatten();
        let mut crypter = Crypter::new(evp, Mode::Decrypt, key, iv)?;
        crypter.pad(padded && !step.zero_pad);
        let mut out = Zeroizing::new(vec![0; data.len() + size]);
        let mut length = crypter.update(data, &mut out)?;
        length += crypter.finalize(&mut out[length..])?;
        out.truncate(length);
        Ok(out)
    };
    let mut out = run().map_err(|_| Reason::Cipher)?;
    if padded && step.zero_pad {
        // At most one block less one byte of zeros is padding.
        let zeros = out
            .iter()
            .rev()
            .take(size - 1)
            .take_while(|&&b| b == 0)
            .count();
        let keep = out.len() - zeros;
        out.truncate(keep);
    }
    Ok(out)
}

/// `CryptoJS` with a passphrase: `Salted__`, 8 bytes of salt, AES-256-CBC with the key and IV of
/// `EVP_BytesToKey` with MD5.
pub(super) fn cryptojs(passphrase: &[u8], data: &[u8]) -> Result<Bytes, Reason> {
    let (salt, body) = data
        .strip_prefix(b"Salted__")
        .and_then(|rest| rest.split_at_checked(8))
        .ok_or(Reason::Encoding)?;
    let mut material: Bytes = Zeroizing::new(Vec::with_capacity(64));
    let mut last: Bytes = Zeroizing::new(Vec::new());
    while material.len() < 48 {
        let mut input = Zeroizing::new(last.to_vec());
        input.extend_from_slice(passphrase);
        input.extend_from_slice(salt);
        let digest = hash(MessageDigest::md5(), &input).map_err(|_| Reason::Cipher)?;
        last = Zeroizing::new(digest.to_vec());
        material.extend_from_slice(&last);
    }
    decrypt(
        &BlockCipher {
            cipher: Cipher::Aes,
            mode: CipherMode::Cbc,
            key: &material[..32],
            iv: Some(&material[32..48]),
            zero_pad: false,
        },
        body,
    )
}

/// A failed RSA or SM2 step gives these bytes, so that the steps after it run as they would.
pub(super) fn dummy() -> Bytes {
    Zeroizing::new(vec![b'A'; 32])
}

/// One RSA block as the key gives it, with no padding checked: OpenSSL 3.2 and later answer a
/// wrong key with random bytes where it checks PKCS#1 v1.5 itself.
pub(super) fn rsa_raw(key: &PKey<Private>, block: &[u8]) -> Option<Bytes> {
    let mut decrypter = Decrypter::new(key).ok()?;
    decrypter.set_rsa_padding(Padding::NONE).ok()?;
    let mut out = Zeroizing::new(vec![0; decrypter.decrypt_len(block).ok()?]);
    let length = decrypter.decrypt(block, &mut out).ok()?;
    (length == block.len() && length >= 11).then(|| {
        out.truncate(length);
        out
    })
}

/// The message of a raw block padded by PKCS#1 v1.5: 00 02, at least eight non-zero bytes, 00,
/// then the message.
fn pkcs1_unpad(block: &[u8]) -> Option<&[u8]> {
    let head_wrong = block.first()? | (block.get(1)? ^ 2);
    let mut end = 0_usize;
    for (index, byte) in block.get(2..)?.iter().enumerate() {
        if *byte == 0 && end == 0 {
            end = index + 2;
        }
    }
    (head_wrong == 0 && end >= 10)
        .then(|| block.get(end + 1..))
        .flatten()
}

/// The message of a raw block padded by OAEP with an empty label (RFC 8017, section 7.1.2).
fn oaep_unpad(block: &[u8], digest: MessageDigest) -> Option<Bytes> {
    let size = digest.size();
    if block.len() < 2 * size + 2 {
        return None;
    }
    let (head, rest) = block.split_first()?;
    let (seed, data) = rest.split_at(size);
    let seed = unmask(seed, data, digest)?;
    let data = unmask(data, &seed, digest)?;
    let label = hash(digest, b"").ok()?;
    let (found, message) = data.split_at(size);
    let start = message.iter().position(|&byte| byte != 0)?;
    (*head == 0 && found == &*label && message.get(start) == Some(&1))
        .then(|| Zeroizing::new(message[start + 1..].to_vec()))
}

/// `data` with the MGF1 mask of `seed` taken off.
fn unmask(data: &[u8], seed: &[u8], digest: MessageDigest) -> Option<Bytes> {
    let mut out = Zeroizing::new(data.to_vec());
    let mut counter = 0_u32;
    for chunk in out.chunks_mut(digest.size()) {
        let input = Zeroizing::new([seed, &counter.to_be_bytes()].concat());
        let mask = hash(digest, &input).ok()?;
        for (byte, mask) in chunk.iter_mut().zip(mask.iter()) {
            *byte ^= mask;
        }
        counter = counter.checked_add(1)?;
    }
    Some(out)
}

/// The message of a raw block under one padding.
pub(super) fn rsa_unpad(block: &[u8], padding: RsaPadding) -> Option<Bytes> {
    match padding {
        RsaPadding::Pkcs1 => pkcs1_unpad(block).map(|found| Zeroizing::new(found.to_vec())),
        RsaPadding::Oaep => oaep_unpad(block, MessageDigest::sha1()),
        RsaPadding::OaepSha256 => oaep_unpad(block, MessageDigest::sha256()),
    }
}

fn oaep_block(key: &PKey<Private>, block: &[u8], padding: RsaPadding) -> Option<Bytes> {
    let digest = match padding {
        RsaPadding::OaepSha256 => MessageDigest::sha256(),
        _ => MessageDigest::sha1(),
    };
    let mut decrypter = Decrypter::new(key).ok()?;
    decrypter.set_rsa_padding(Padding::PKCS1_OAEP).ok()?;
    decrypter.set_rsa_oaep_md(digest).ok()?;
    decrypter.set_rsa_mgf1_md(digest).ok()?;
    let mut out = Zeroizing::new(vec![0; decrypter.decrypt_len(block).ok()?]);
    let length = decrypter.decrypt(block, &mut out).ok()?;
    out.truncate(length);
    Some(out)
}

/// The number of blocks of a key that `data` is made of.
pub(super) fn rsa_blocks(key: &PKey<Private>, data: &[u8]) -> Result<usize, Reason> {
    let size = key.size();
    if data.is_empty() || size == 0 || !data.len().is_multiple_of(size) {
        return Err(Reason::Encoding);
    }
    let blocks = data.len() / size;
    if blocks > RSA_BLOCKS_MAX {
        return Err(Reason::TooLarge);
    }
    Ok(blocks)
}

/// Decrypts each block and joins the results; `None` when any block has a bad padding.
pub(super) fn rsa_decrypt(key: &PKey<Private>, data: &[u8], padding: RsaPadding) -> Option<Bytes> {
    let mut out = Zeroizing::new(Vec::with_capacity(data.len()));
    let mut good = true;
    for block in data.chunks(key.size()) {
        let plain = match padding {
            RsaPadding::Pkcs1 => rsa_raw(key, block).and_then(|raw| rsa_unpad(&raw, padding)),
            RsaPadding::Oaep | RsaPadding::OaepSha256 => oaep_block(key, block, padding),
        };
        match plain {
            Some(plain) => out.extend_from_slice(&plain),
            None => good = false,
        }
    }
    good.then_some(out)
}

/// Encrypts with the origin's public key, block by block.
pub(super) fn rsa_encrypt(
    key: &PKey<Public>,
    data: &[u8],
    padding: RsaPadding,
) -> Result<Vec<u8>, Reason> {
    let run = || -> Result<Vec<u8>, ErrorStack> {
        let overhead = match padding {
            RsaPadding::Pkcs1 => 11,
            RsaPadding::Oaep => 42,
            RsaPadding::OaepSha256 => 66,
        };
        let room = key.size().saturating_sub(overhead).max(1);
        let mut out = Vec::new();
        let chunks: Vec<&[u8]> = if data.is_empty() {
            vec![data]
        } else {
            data.chunks(room).collect()
        };
        for chunk in chunks {
            let mut encrypter = Encrypter::new(key)?;
            match padding {
                RsaPadding::Pkcs1 => encrypter.set_rsa_padding(Padding::PKCS1)?,
                RsaPadding::Oaep | RsaPadding::OaepSha256 => {
                    let digest = if padding == RsaPadding::OaepSha256 {
                        MessageDigest::sha256()
                    } else {
                        MessageDigest::sha1()
                    };
                    encrypter.set_rsa_padding(Padding::PKCS1_OAEP)?;
                    encrypter.set_rsa_oaep_md(digest)?;
                    encrypter.set_rsa_mgf1_md(digest)?;
                }
            }
            let mut block = vec![0; encrypter.encrypt_len(chunk)?];
            let length = encrypter.encrypt(chunk, &mut block)?;
            block.truncate(length);
            out.extend_from_slice(&block);
        }
        Ok(out)
    };
    run().map_err(|_| Reason::Key)
}

/// A DER tag with its length.
fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let length = value.len().to_be_bytes();
    let skip = length.iter().take_while(|&&byte| byte == 0).count();
    if value.len() < 128 {
        out.push(value.len().to_le_bytes()[0]);
    } else {
        out.push(0x80 | u8::try_from(length.len() - skip).unwrap_or(0));
        out.extend_from_slice(&length[skip..]);
    }
    out.extend_from_slice(value);
    out
}

fn der_integer(value: &[u8]) -> Vec<u8> {
    let start = value
        .iter()
        .position(|&byte| byte != 0)
        .unwrap_or(value.len() - 1);
    let mut trimmed = value[start..].to_vec();
    if trimmed[0] > 127 {
        trimmed.insert(0, 0);
    }
    tlv(2, &trimmed)
}

/// `OpenSSL` wants `SEQUENCE { x, y, C3, C2 }`; pages send `x y C3 C2` or `x y C2 C3`.
fn sm2_to_der(raw: &[u8], order: Sm2Order) -> Option<Vec<u8>> {
    if raw.len() <= 96 {
        return None;
    }
    let (point, rest) = raw.split_at(64);
    let (digest, body) = match order {
        Sm2Order::C1C3C2 => rest.split_at(32),
        Sm2Order::C1C2C3 => {
            let (body, digest) = rest.split_at(rest.len() - 32);
            (digest, body)
        }
    };
    let sequence = [
        der_integer(&point[..32]),
        der_integer(&point[32..]),
        tlv(4, digest),
        tlv(4, body),
    ]
    .concat();
    Some(tlv(0x30, &sequence))
}

/// One DER element: its tag, its contents and what follows.
fn read_tlv(data: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = data.split_first()?;
    let (&first, mut rest) = rest.split_first()?;
    let length = if first < 128 {
        usize::from(first)
    } else {
        let count = usize::from(first & 0x7f);
        let (bytes, after) = rest.split_at_checked(count)?;
        rest = after;
        bytes.iter().try_fold(0_usize, |sum, &byte| {
            sum.checked_mul(256)?.checked_add(byte.into())
        })?
    };
    let (value, rest) = rest.split_at_checked(length)?;
    Some((tag, value, rest))
}

fn fixed32(value: &[u8]) -> Option<[u8; 32]> {
    let start = value.iter().take_while(|&&byte| byte == 0).count();
    let value = &value[start..];
    let mut out = [0; 32];
    out.get_mut(32_usize.checked_sub(value.len())?..)?
        .copy_from_slice(value);
    Some(out)
}

fn sm2_from_der(der: &[u8], order: Sm2Order) -> Option<Vec<u8>> {
    let (0x30, sequence, []) = read_tlv(der)? else {
        return None;
    };
    let (2, x, rest) = read_tlv(sequence)? else {
        return None;
    };
    let (2, y, rest) = read_tlv(rest)? else {
        return None;
    };
    let (4, digest, rest) = read_tlv(rest)? else {
        return None;
    };
    let (4, body, []) = read_tlv(rest)? else {
        return None;
    };
    let mut out = [fixed32(x)?, fixed32(y)?].concat();
    match order {
        Sm2Order::C1C3C2 => {
            out.extend_from_slice(digest);
            out.extend_from_slice(body);
        }
        Sm2Order::C1C2C3 => {
            out.extend_from_slice(body);
            out.extend_from_slice(digest);
        }
    }
    Some(out)
}

/// Whether 64 bytes are a point of the SM2 curve, as every SM2 ciphertext starts.
pub(super) fn sm2_point(bytes: &[u8]) -> bool {
    let check = || -> Result<(), ErrorStack> {
        let group = EcGroup::from_curve_name(Nid::SM2)?;
        let mut context = BigNumContext::new()?;
        let mut encoded = vec![4];
        encoded.extend_from_slice(bytes);
        EcPoint::from_bytes(&group, &encoded, &mut context).map(|_| ())
    };
    bytes.len() == 64 && check().is_ok()
}

/// Decrypts a raw SM2 ciphertext that may start with the byte 04 some libraries write before it.
/// The second value says whether it did.
pub(super) fn sm2_open(key: &PKey<Private>, raw: &[u8], order: Sm2Order) -> Option<(Bytes, bool)> {
    if let Some(plain) = sm2_decrypt(key, raw, order) {
        return Some((plain, false));
    }
    let rest = raw.strip_prefix(&[4])?;
    sm2_decrypt(key, rest, order).map(|plain| (plain, true))
}

/// Decrypts a raw SM2 ciphertext. `OpenSSL` checks the point and C3.
pub(super) fn sm2_decrypt(key: &PKey<Private>, raw: &[u8], order: Sm2Order) -> Option<Bytes> {
    let der = sm2_to_der(raw, order)?;
    let mut context = PkeyCtx::new(key).ok()?;
    context.decrypt_init().ok()?;
    let mut out = Vec::new();
    context.decrypt_to_vec(&der, &mut out).ok()?;
    Some(Zeroizing::new(out))
}

pub(super) fn sm2_encrypt(
    key: &PKey<Public>,
    data: &[u8],
    order: Sm2Order,
) -> Result<Vec<u8>, Reason> {
    let run = || -> Result<Vec<u8>, ErrorStack> {
        let mut context = PkeyCtx::new(key)?;
        context.encrypt_init()?;
        let mut out = Vec::new();
        context.encrypt_to_vec(data, &mut out)?;
        Ok(out)
    };
    let der = run().map_err(|_| Reason::Key)?;
    sm2_from_der(&der, order).ok_or(Reason::Key)
}
