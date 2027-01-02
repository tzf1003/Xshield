//! The key pairs of the gateway's own: one stands in for each public key of the origin that a page
//! wraps with. A pair is made when the site is saved, stored sealed, and loaded with the site.

use std::fmt::{self, Write as _};

use openssl::ec::{EcGroup, EcKey, PointConversionForm};
use openssl::nid::Nid;
use openssl::pkey::{Id, PKey};
use openssl::rsa::Rsa;
use openssl::sha::sha256;
use serde::{Deserialize, Serialize};
use xshield_core::context::takeover::PublicKey;
use xshield_core::hex::decode_hex;
use zeroize::{Zeroize as _, Zeroizing};

use super::crypto::{KeyError, SwapKey, base64_decode, base64_encode, rsa_private, sm2_private};

const RSA_BITS: std::ops::RangeInclusive<u32> = 512..=4096;
/// The gateway's own key is never shorter than this, whatever the origin's.
const GATEWAY_BITS_MIN: u32 = 1024;

/// A public key of the origin that has been checked: an RSA key as SPKI DER, or an SM2 point.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OriginKey {
    /// The DER of the public key, and its size.
    Rsa {
        /// `SubjectPublicKeyInfo`.
        der: Vec<u8>,
        /// The size of the modulus.
        bits: u32,
    },
    /// The 64 bytes of the point, without the leading `04`.
    Sm2(Vec<u8>),
}

impl OriginKey {
    /// The key a `swap` entry names.
    ///
    /// # Errors
    /// [`KeyError`] when it is not a public key, or is an RSA key outside 512 to 4096 bits.
    pub fn parse(written: &PublicKey) -> Result<Self, KeyError> {
        match written {
            PublicKey::Rsa(text) => {
                let der = base64_decode(text.as_bytes()).map_err(|_| KeyError)?;
                let key = PKey::public_key_from_der(&der)?;
                // The same bytes every time, whatever form they were read from.
                if key.id() != Id::RSA || !RSA_BITS.contains(&key.bits()) {
                    return Err(KeyError);
                }
                Ok(Self::Rsa {
                    der: key.public_key_to_der()?,
                    bits: key.bits(),
                })
            }
            PublicKey::Sm2(text) => {
                let point = decode_hex(text).ok_or(KeyError)?;
                // Refuses a point that is not on the curve.
                SwapKey::sm2(&[1; 32], &point)?;
                Ok(Self::Sm2(point))
            }
        }
    }

    fn bytes(&self) -> &[u8] {
        match self {
            Self::Rsa { der, .. } => der,
            Self::Sm2(point) => point,
        }
    }

    /// The first 16 hex digits of the SHA-256 of the key.
    #[must_use]
    pub fn fingerprint(&self) -> String {
        fingerprint(self.bytes())
    }
}

fn fingerprint(bytes: &[u8]) -> String {
    hex(&sha256(bytes)[..8])
}

fn hex(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        // Writing to a string cannot fail.
        let _ = write!(text, "{byte:02x}");
    }
    text
}

/// One pair as it is stored: the origin's public key and the gateway's private key.
pub struct SwapPair {
    origin: OriginKey,
    /// RSA: PKCS#8 or PKCS#1 DER. SM2: 32 bytes.
    gateway: Zeroizing<Vec<u8>>,
    /// The gateway's public key: SPKI DER, or the 64 bytes of the point.
    public: Vec<u8>,
    /// Where the origin's key was seen, as `swap` wrote it.
    place: String,
}

impl fmt::Debug for SwapPair {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SwapPair")
            .field("id", &self.id())
            .field("origin", &self.origin.fingerprint())
            .finish_non_exhaustive()
    }
}

#[derive(Serialize, Deserialize)]
struct Stored {
    kind: String,
    origin: String,
    gateway: String,
    place: String,
}

impl SwapPair {
    /// A new pair for `origin`. RSA takes tenths of a second, or seconds at 4096 bits.
    ///
    /// # Errors
    /// [`KeyError`] when a key cannot be made.
    pub fn generate(origin: OriginKey, place: String) -> Result<Self, KeyError> {
        let (gateway, public) = match &origin {
            OriginKey::Rsa { bits, .. } => {
                let key = PKey::from_rsa(Rsa::generate((*bits).max(GATEWAY_BITS_MIN))?)?;
                (
                    Zeroizing::new(key.private_key_to_der()?),
                    key.public_key_to_der()?,
                )
            }
            OriginKey::Sm2(_) => {
                let group = EcGroup::from_curve_name(Nid::SM2)?;
                let key = EcKey::generate(&group)?;
                let private = Zeroizing::new(key.private_key().to_vec_padded(32)?);
                (private, sm2_point(&key)?)
            }
        };
        Ok(Self {
            origin,
            gateway,
            public,
            place,
        })
    }

    /// A pair from the text of the gateway's private key: the base64 of its DER or PEM for RSA,
    /// 64 hex digits for SM2. Only the sites file of development and tests keeps keys so.
    ///
    /// # Errors
    /// [`KeyError`] when it is not such a key.
    pub fn from_text(origin: OriginKey, private: &str, place: String) -> Result<Self, KeyError> {
        let (gateway, public) = match &origin {
            OriginKey::Rsa { .. } => {
                let key = rsa_private(private)?;
                (
                    Zeroizing::new(key.private_key_to_der()?),
                    key.public_key_to_der()?,
                )
            }
            OriginKey::Sm2(_) => {
                let bytes = Zeroizing::new(decode_hex(private.trim()).ok_or(KeyError)?);
                let public = sm2_point(&sm2_private(&bytes)?.ec_key()?)?;
                (bytes, public)
            }
        };
        Ok(Self {
            origin,
            gateway,
            public,
            place,
        })
    }

    /// The fingerprint of the gateway's public key.
    #[must_use]
    pub fn id(&self) -> String {
        fingerprint(&self.public)
    }

    /// The origin's key this pair stands in for.
    #[must_use]
    pub fn origin(&self) -> &OriginKey {
        &self.origin
    }

    /// The gateway's public key: SPKI DER for RSA, the 64 bytes of the point for SM2.
    #[must_use]
    pub fn public(&self) -> &[u8] {
        &self.public
    }

    /// The key the engine opens with and wraps back with.
    ///
    /// # Errors
    /// [`KeyError`] when either half is not a key.
    pub fn key(&self) -> Result<SwapKey, KeyError> {
        match &self.origin {
            OriginKey::Rsa { der, .. } => SwapKey::rsa(&self.gateway, der),
            OriginKey::Sm2(point) => SwapKey::sm2(&self.gateway, point),
        }
    }

    /// The text that is sealed and stored.
    ///
    /// # Errors
    /// [`KeyError`] when it cannot be written.
    pub fn encode(&self) -> Result<Zeroizing<String>, KeyError> {
        let (kind, origin) = match &self.origin {
            OriginKey::Rsa { der, .. } => ("rsa", base64_encode(der)),
            OriginKey::Sm2(point) => ("sm2", hex(point)),
        };
        let mut stored = Stored {
            kind: kind.to_owned(),
            origin,
            gateway: base64_encode(&self.gateway),
            place: self.place.clone(),
        };
        // Sized ahead, so that no part of the private key is left behind by a grown buffer.
        let size = stored.origin.len() + stored.gateway.len() + 6 * stored.place.len() + 64;
        let mut text = Zeroizing::new(Vec::with_capacity(size));
        let written = serde_json::to_writer(&mut *text, &stored);
        stored.gateway.zeroize();
        written.map_err(|_| KeyError)?;
        String::from_utf8(std::mem::take(&mut *text))
            .map(Zeroizing::new)
            .map_err(|_| KeyError)
    }

    /// Reads what [`SwapPair::encode`] wrote.
    ///
    /// # Errors
    /// [`KeyError`] when it is not that.
    pub fn decode(text: &str) -> Result<Self, KeyError> {
        let stored: Stored = serde_json::from_str(text).map_err(|_| KeyError)?;
        let gateway = Zeroizing::new(stored.gateway);
        let gateway = Zeroizing::new(base64_decode(gateway.as_bytes()).map_err(|_| KeyError)?);
        let written = match stored.kind.as_str() {
            "rsa" => PublicKey::Rsa(stored.origin),
            "sm2" => PublicKey::Sm2(stored.origin),
            _ => return Err(KeyError),
        };
        let origin = OriginKey::parse(&written)?;
        let public = match &origin {
            OriginKey::Rsa { .. } => PKey::private_key_from_der(&gateway)?.public_key_to_der()?,
            OriginKey::Sm2(_) => sm2_point(&sm2_private(&gateway)?.ec_key()?)?,
        };
        Ok(Self {
            origin,
            gateway,
            public,
            place: stored.place,
        })
    }
}

/// The 64 bytes of the public point of an SM2 key.
fn sm2_point<T: openssl::pkey::HasPublic>(key: &EcKey<T>) -> Result<Vec<u8>, KeyError> {
    let group = EcGroup::from_curve_name(Nid::SM2)?;
    let mut context = openssl::bn::BigNumContext::new()?;
    let bytes =
        key.public_key()
            .to_bytes(&group, PointConversionForm::UNCOMPRESSED, &mut context)?;
    bytes.get(1..).map(<[u8]>::to_vec).ok_or(KeyError)
}

#[cfg(test)]
mod tests {
    use openssl::ec::{EcGroup, EcKey};
    use openssl::nid::Nid;
    use openssl::pkey::PKey;
    use openssl::rsa::Rsa;

    use super::*;

    fn rsa_origin(bits: u32) -> PublicKey {
        let key = PKey::from_rsa(Rsa::generate(bits).unwrap()).unwrap();
        PublicKey::Rsa(base64_encode(&key.public_key_to_der().unwrap()))
    }

    fn sm2_origin() -> PublicKey {
        let group = EcGroup::from_curve_name(Nid::SM2).unwrap();
        let point = sm2_point(&EcKey::generate(&group).unwrap()).unwrap();
        PublicKey::Sm2(hex(&point))
    }

    #[test]
    fn a_pair_keeps_its_id_through_storage_and_is_never_weaker_than_1024_bits() {
        // 512 bits are still in use by origins; the gateway's own key is longer.
        for (written, gateway_bits) in [(rsa_origin(512), Some(1024)), (sm2_origin(), None)] {
            let origin = OriginKey::parse(&written).expect("a key");
            let pair = SwapPair::generate(origin.clone(), "html".to_owned()).expect("a pair");
            let stored = pair.encode().expect("text");
            let read = SwapPair::decode(&stored).expect("read back");
            assert_eq!(read.id(), pair.id());
            assert_eq!(read.origin(), &origin);
            assert_eq!(read.id().len(), 16);
            assert_ne!(read.id(), origin.fingerprint());
            read.key().expect("usable");
            if let Some(bits) = gateway_bits {
                let public = PKey::public_key_from_der(read.public()).expect("public");
                assert_eq!(public.bits(), bits);
            }
        }
    }

    #[test]
    fn what_is_not_a_public_key_of_an_accepted_size_is_refused() {
        for written in [
            PublicKey::Rsa("M".repeat(124)),
            PublicKey::Sm2("11".repeat(64)),
            // An elliptic key where an RSA key belongs.
            PublicKey::Rsa({
                let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
                let key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
                base64_encode(&key.public_key_to_der().unwrap())
            }),
        ] {
            assert!(OriginKey::parse(&written).is_err(), "{written:?}");
        }
        assert!(SwapPair::decode("{}").is_err());
    }
}
