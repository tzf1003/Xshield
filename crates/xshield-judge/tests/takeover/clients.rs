//! The front end of each test protocol, written again with OpenSSL, so that a test can put its own
//! content inside the ciphertext and see what the engine makes of it.

use std::fmt::Write as _;

use openssl::ec::{EcGroup, EcKey};
use openssl::hash::{MessageDigest, hash};
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::pkey_ctx::PkeyCtx;
use openssl::rsa::{Padding, Rsa};
use openssl::sign::Signer;
use openssl::symm::{Cipher, Crypter, Mode};
use serde_json::{Value, json};

use super::{Sent, Vector, base64, hex, text};

/// The key every client wraps or derives with, and the IV.
const SESSION: &[u8; 16] = b"0123456789abcdef";
const IV: &[u8; 16] = b"fedcba9876543210";

pub(crate) fn b64(data: &[u8]) -> String {
    openssl::base64::encode_block(data)
}

pub(crate) fn hex_of(data: &[u8]) -> String {
    data.iter().fold(String::new(), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    })
}

pub(crate) fn url(text: &str) -> String {
    text.bytes()
        .map(|byte| {
            if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
                (byte as char).to_string()
            } else {
                format!("%{byte:02X}")
            }
        })
        .collect()
}

fn aes(mode: &str, key: &[u8]) -> Cipher {
    match (mode, key.len()) {
        ("ecb", 16) => Cipher::aes_128_ecb(),
        ("ecb", 32) => Cipher::aes_256_ecb(),
        ("cbc", 16) => Cipher::aes_128_cbc(),
        ("cbc", 32) => Cipher::aes_256_cbc(),
        ("cfb", 16) => Cipher::aes_128_cfb128(),
        ("cfb", 32) => Cipher::aes_256_cfb128(),
        other => panic!("no such cipher {other:?}"),
    }
}

pub(crate) fn encrypt(cipher: Cipher, key: &[u8], iv: Option<&[u8]>, data: &[u8]) -> Vec<u8> {
    openssl::symm::encrypt(cipher, key, iv, data).expect("encrypt")
}

fn sm4(nid: i32) -> Cipher {
    Cipher::from_nid(Nid::from_raw(nid)).expect("SM4")
}

/// DES-CBC with zero padding; `extra` blocks of zeros are added to what the page would send.
pub(crate) fn des_zero(key: &[u8], data: &[u8], extra: usize) -> Vec<u8> {
    let mut padded = data.to_vec();
    padded.resize(padded.len().div_ceil(8) * 8 + extra * 8, 0);
    let triple = [key, key, key].concat();
    let cipher = Cipher::des_ede3_cbc();
    let mut crypter = Crypter::new(cipher, Mode::Encrypt, &triple, Some(key)).expect("cipher");
    crypter.pad(false);
    let mut out = vec![0; padded.len() + 8];
    let mut written = crypter.update(&padded, &mut out).expect("encrypt");
    written += crypter.finalize(&mut out[written..]).expect("finalize");
    out.truncate(written);
    out
}

pub(crate) fn hmac(key: &[u8], data: &[u8]) -> Vec<u8> {
    let key = PKey::hmac(key).expect("key");
    let mut signer = Signer::new(MessageDigest::sha256(), &key).expect("signer");
    signer.sign_oneshot_to_vec(data).expect("sign")
}

fn digest(digest: MessageDigest, data: &[u8]) -> String {
    hex_of(&hash(digest, data).expect("hash"))
}

/// The gateway's RSA key of a swapping protocol.
fn gateway(vector: &Vector) -> Rsa<Private> {
    let der = base64(&vector.data["keys"]["swap"][0]["gateway"]);
    PKey::private_key_from_der(&der)
        .expect("key")
        .rsa()
        .expect("rsa")
}

/// What the page does with the public key it was given: PKCS#1 v1.5, block by block.
pub(crate) fn rsa_seal(key: &Rsa<Private>, data: &[u8]) -> Vec<u8> {
    let size = key.size() as usize;
    let mut out = Vec::new();
    for chunk in data.chunks(size - 11) {
        let mut block = vec![0; size];
        key.public_encrypt(chunk, &mut block, Padding::PKCS1)
            .expect("encrypt");
        out.extend(block);
    }
    out
}

fn oaep_sha256(key: &Rsa<Private>, data: &[u8]) -> Vec<u8> {
    let public = PKey::from_rsa(key.clone()).expect("key");
    let mut context = PkeyCtx::new(&public).expect("context");
    context.encrypt_init().expect("init");
    context
        .set_rsa_padding(Padding::PKCS1_OAEP)
        .expect("padding");
    context
        .set_rsa_oaep_md(openssl::md::Md::sha256())
        .expect("md");
    context
        .set_rsa_mgf1_md(openssl::md::Md::sha256())
        .expect("mgf1");
    let mut out = Vec::new();
    context.encrypt_to_vec(data, &mut out).expect("encrypt");
    out
}

/// SM2 to the gateway's key, as `04 ‖ x ‖ y ‖ C3 ‖ C2`, which is what `sm-crypto` pages send.
fn sm2_seal(gateway: &[u8], data: &[u8]) -> Vec<u8> {
    let group = EcGroup::from_curve_name(Nid::SM2).expect("group");
    let scalar = openssl::bn::BigNum::from_slice(gateway).expect("scalar");
    let mut context = openssl::bn::BigNumContext::new().expect("context");
    let mut point = openssl::ec::EcPoint::new(&group).expect("point");
    point
        .mul_generator2(&group, &scalar, &mut context)
        .expect("public");
    let key = PKey::from_ec_key(EcKey::from_public_key(&group, &point).expect("key")).expect("key");
    let mut context = PkeyCtx::new(&key).expect("context");
    context.encrypt_init().expect("init");
    let mut der = Vec::new();
    context.encrypt_to_vec(data, &mut der).expect("encrypt");

    // SEQUENCE { INTEGER x, INTEGER y, OCTET STRING C3, OCTET STRING C2 }
    let read = |input: &[u8]| -> (Vec<u8>, usize) {
        let (length, head) = match input[1] {
            length if length < 0x80 => (usize::from(length), 2),
            0x81 => (usize::from(input[2]), 3),
            _ => (usize::from(input[2]) << 8 | usize::from(input[3]), 4),
        };
        (input[head..head + length].to_vec(), head + length)
    };
    let (mut body, _) = read(&der);
    let mut out = vec![4];
    for index in 0..4 {
        let (value, used) = read(&body);
        if index < 2 {
            let digits: Vec<u8> = value
                .iter()
                .copied()
                .skip_while(|&byte| byte == 0)
                .collect();
            out.resize(out.len() + 32 - digits.len(), 0);
            out.extend(digits);
        } else {
            out.extend(value);
        }
        body.drain(..used);
    }
    out
}

/// The first exchange of a protocol that has something encrypted and sends a body if it can.
fn exchange(vector: &Vector) -> &Value {
    let all = vector.data["exchanges"].as_array().expect("exchanges");
    let name = match vector.name.as_str() {
        "a4" | "d1" | "d2" => "reset",
        _ => "list",
    };
    all.iter()
        .find(|exchange| exchange["name"] == name)
        .expect("the exchange")
}

fn secret<'a>(vector: &'a Vector, name: &str) -> &'a [u8] {
    text(&vector.data["keys"]["secrets"][name]).as_bytes()
}

/// The request of `vector`'s page with `plain` as its content.
///
/// For `d1` and `d2` the content is the value of each encrypted field.
pub(crate) fn seal(vector: &Vector, plain: &str) -> Sent {
    let mut sent = Sent::from(&exchange(vector)["request"]);
    let data = plain.as_bytes();
    match vector.name.as_str() {
        "a1" | "a2" | "a3" | "a4" | "a5" | "a6" | "d2" => fixed_keys(vector, &mut sent, data),
        "c1" | "f1" | "f3" => derived_keys(vector, &mut sent, data),
        _ => wrapped_keys(vector, &mut sent, data),
    }
    sent
}

fn member(name: &str, value: &str) -> Vec<u8> {
    json!({ name: value }).to_string().into_bytes()
}

/// The protocols with a key written into the page.
fn fixed_keys(vector: &Vector, sent: &mut Sent, data: &[u8]) {
    match vector.name.as_str() {
        "a1" => {
            let key = secret(vector, "a1req");
            sent.body = b64(&encrypt(aes("ecb", key), key, None, data)).into();
        }
        "a2" => {
            let key = secret(vector, "a2");
            sent.body = member(
                "encryptData",
                &b64(&encrypt(aes("ecb", key), key, None, data)),
            );
        }
        "a3" => {
            let sealed = encrypt(sm4(1133), secret(vector, "a3"), None, data);
            sent.body = member("encryptData", &b64(hex_of(&sealed).as_bytes()));
        }
        "a4" => {
            let key = secret(vector, "a4");
            let sealed = encrypt(aes("cfb", key), key, Some(key), data);
            sent.body = member("encryption", &b64(&sealed));
        }
        "a5" => {
            let key = hex(&vector.data["keys"]["secrets"]["a5"]);
            sent.body = member("encryption", &hex_of(&encrypt(sm4(1133), &key, None, data)));
        }
        "a6" => {
            let salt = b"saltsalt";
            let derived = openssl::pkcs5::bytes_to_key(
                Cipher::aes_256_cbc(),
                MessageDigest::md5(),
                secret(vector, "a6"),
                Some(salt),
                1,
            )
            .expect("derive");
            let sealed = encrypt(
                Cipher::aes_256_cbc(),
                &derived.key,
                derived.iv.as_deref(),
                data,
            );
            sent.body = member("p", &b64(&[b"Salted__", &salt[..], &sealed].concat()));
        }
        "d2" => {
            let key = secret(vector, "a2");
            let sealed = b64(&encrypt(aes("ecb", key), key, None, data));
            sent.set_member("password", &sealed);
            sent.set_member("phone", &sealed);
        }
        other => panic!("no client for {other}"),
    }
}

/// The protocols that wrap a key of their own with the key they were given.
fn wrapped_keys(vector: &Vector, sent: &mut Sent, data: &[u8]) {
    match vector.name.as_str() {
        "b1" => {
            // The header holds the base64 of the key, sealed.
            let key = gateway(vector);
            sent.set_header(
                "encrypt-key",
                &b64(&rsa_seal(&key, b64(SESSION).as_bytes())),
            );
            sent.body = b64(&encrypt(aes("ecb", SESSION), SESSION, None, data)).into();
        }
        "b2" => {
            sent.body = b64(&rsa_seal(&gateway(vector), data)).into();
        }
        "b3" => {
            let private = hex(&vector.data["keys"]["swap"][0]["gateway"]);
            let key = hex_of(&sm2_seal(&private, hex_of(SESSION).as_bytes()));
            let iv = hex_of(IV);
            let sealed = hex_of(&encrypt(sm4(1134), SESSION, Some(IV), data));
            let ts = "1798772229000";
            let mut salted = format!("{key}{sealed}{iv}{ts}").into_bytes();
            salted.extend(secret(vector, "b3salt"));
            let sm3 = MessageDigest::from_nid(Nid::SM3).expect("SM3");
            let sign = digest(sm3, &salted);
            sent.body = json!({"key": key, "iv": iv, "data": sealed, "ts": ts, "sign": sign})
                .to_string()
                .into();
        }
        "b4" => {
            let k = b64(&oaep_sha256(&gateway(vector), SESSION));
            let iv = &IV[..12];
            let mut tag = [0; 16];
            let mut sealed = openssl::symm::encrypt_aead(
                Cipher::aes_128_gcm(),
                SESSION,
                Some(iv),
                &[],
                data,
                &mut tag,
            )
            .expect("encrypt");
            sealed.extend(tag);
            let (d, ts) = (b64(&sealed), "1798772229000");
            let mut salted = format!("{ts}{k}{d}").into_bytes();
            salted.extend(secret(vector, "b4salt"));
            let sign = digest(MessageDigest::sha256(), &salted);
            sent.body = json!({"d": d, "iv": b64(iv), "ts": ts, "k": k, "sign": sign})
                .to_string()
                .into();
        }
        "d1" => {
            let sealed = b64(&rsa_seal(&gateway(vector), data));
            sent.set_member("password", &sealed);
        }
        "f2" => {
            let k = b64(&rsa_seal(&gateway(vector), SESSION));
            let d = b64(&encrypt(aes("cbc", SESSION), SESSION, Some(SESSION), data));
            sent.query = format!("k={}&d={}&_t=1798772230018", url(&k), url(&d));
        }
        "f4" => {
            let key = b64(&rsa_seal(&gateway(vector), SESSION));
            let sealed = b64(&encrypt(aes("cbc", SESSION), SESSION, Some(IV), data));
            sent.body = format!("{key}.{}.{sealed}", hex_of(IV)).into();
        }
        other => panic!("no client for {other}"),
    }
}

/// The protocols that derive a key.
fn derived_keys(vector: &Vector, sent: &mut Sent, data: &[u8]) {
    match vector.name.as_str() {
        "c1" => {
            let mut joined = [sent.header("x-token"), sent.header("x-ts")].concat();
            joined.extend(secret(vector, "c1salt"));
            let derived = digest(MessageDigest::md5(), &joined);
            let key = &derived.as_bytes()[8..24];
            sent.body = b64(&encrypt(aes("cbc", key), key, Some(key), data)).into();
        }
        "f1" => sent.body = f1_body(vector, &des_zero(secret(vector, "f1key"), data, 0)),
        "f3" => sent.body = f3_body(vector, data, ToString::to_string),
        other => panic!("no client for {other}"),
    }
}

/// The signed form of `f1` around a ciphertext.
pub(crate) fn f1_body(vector: &Vector, sealed: &[u8]) -> Vec<u8> {
    let (data, ts) = (b64(sealed), "1798772229000");
    let mac = hmac(secret(vector, "f1salt"), format!("{ts}|{data}").as_bytes());
    let sign = b64(&mac);
    format!("data={}&ts={ts}&sign={}", url(&data), url(&sign)).into()
}

/// The envelope of `f3`, whose JSON text `edit` may change before it is encoded.
pub(crate) fn f3_body(
    vector: &Vector,
    data: &[u8],
    edit: impl FnOnce(&Value) -> String,
) -> Vec<u8> {
    let mut key = [0; 32];
    openssl::pkcs5::pbkdf2_hmac(
        secret(vector, "f3pass"),
        secret(vector, "f3salt"),
        1000,
        MessageDigest::sha256(),
        &mut key,
    )
    .expect("derive");
    let iv = b64(IV);
    let value = b64(&encrypt(Cipher::aes_256_cbc(), &key, Some(IV), data));
    let mac = hex_of(&hmac(&key, format!("{iv}{value}").as_bytes()));
    let payload = edit(&json!({"iv": iv, "value": value, "mac": mac}));
    json!({"payload": b64(payload.as_bytes())})
        .to_string()
        .into()
}
