//! The secrets of a site's takeover recipes (docs/07 section 7.8.1).
//!
//! A secret is stored sealed, under a random id that the site configuration names. The seal is
//! bound to the site and the id, so a row moved to another site or id does not open. Rows are
//! written once, in the transaction that writes the configuration naming them, and are kept: any
//! earlier version may be restored.

use std::collections::BTreeMap;

use ring::rand::{SecureRandom, SystemRandom};
use sqlx::{PgPool, Postgres, Row, Transaction};
use zeroize::Zeroizing;

use crate::key_seal::{KeySealer, SealError};

/// One secret, sealed and ready to store.
pub struct SealedSecret {
    id: String,
    sealed: Vec<u8>,
}

impl SealedSecret {
    /// The id the configuration names it by.
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    /// The nonce, ciphertext and tag that are stored.
    #[must_use]
    pub fn sealed(&self) -> &[u8] {
        &self.sealed
    }
}

/// A new id: 16 random bytes in lower case hex.
///
/// # Errors
/// [`SealError::Random`] when the system random source fails.
pub fn new_id() -> Result<String, SealError> {
    let mut bytes = [0_u8; 16];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| SealError::Random)?;
    Ok(format!("{:032x}", u128::from_be_bytes(bytes)))
}

// What the seal is bound to. Neither a site name nor an id holds a slash.
fn bound_to(site: &str, id: &str) -> String {
    format!("site_secrets.sealed/{site}/{id}")
}

/// Seals the text of the secret `id` of `site`.
///
/// # Errors
/// [`SealError`] when the primitives fail.
pub fn seal(
    keys: &KeySealer,
    site: &str,
    id: String,
    text: &str,
) -> Result<SealedSecret, SealError> {
    let sealed = keys.seal(&bound_to(site, &id), text.as_bytes())?;
    Ok(SealedSecret { id, sealed })
}

/// Opens what [`load`] returned for the secret `id` of `site`.
///
/// # Errors
/// [`SealError`] when it does not authenticate: another context secret, or a damaged or moved row.
pub fn open(
    keys: &KeySealer,
    site: &str,
    id: &str,
    sealed: &[u8],
) -> Result<Zeroizing<String>, SealError> {
    keys.open(&bound_to(site, id), sealed)
}

/// Stores new secrets of `site` in the transaction that writes its configuration.
///
/// # Errors
/// A database error.
pub(crate) async fn insert(
    transaction: &mut Transaction<'_, Postgres>,
    site: &str,
    secrets: &[SealedSecret],
) -> Result<(), sqlx::Error> {
    for secret in secrets {
        sqlx::query("INSERT INTO site_secrets (id, site, sealed) VALUES ($1, $2, $3)")
            .bind(&secret.id)
            .bind(site)
            .bind(&secret.sealed)
            .execute(&mut **transaction)
            .await?;
    }
    Ok(())
}

/// The sealed values of those `ids` that belong to `site`, by id. An id of another site, or one
/// that was never stored, is left out.
///
/// # Errors
/// A database error.
pub async fn load(
    pool: &PgPool,
    site: &str,
    ids: &[String],
) -> Result<BTreeMap<String, Vec<u8>>, sqlx::Error> {
    sqlx::query("SELECT id, sealed FROM site_secrets WHERE site = $1 AND id = ANY($2)")
        .bind(site)
        .bind(ids)
        .fetch_all(pool)
        .await?
        .iter()
        .map(|row| Ok((row.try_get("id")?, row.try_get("sealed")?)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_sealed_secret_opens_only_under_its_own_site_and_id() {
        let sealer = KeySealer::from_context_secret(&[7; 32]).expect("a 32-byte secret");
        let (id, other) = (new_id().expect("id"), new_id().expect("id"));
        assert_eq!(id.len(), 32);
        assert_ne!(id, other);
        let stored = seal(&sealer, "emr", id.clone(), "zebra-quartz").expect("seal");
        assert_eq!(stored.id(), id);
        let opened = open(&sealer, "emr", &id, stored.sealed()).expect("open");
        assert_eq!(opened.as_str(), "zebra-quartz");
        // A row whose site or id was changed in the database does not open.
        for (site, id) in [("crm", id.as_str()), ("emr", other.as_str())] {
            assert_eq!(
                open(&sealer, site, id, stored.sealed()).err(),
                Some(SealError::Open)
            );
        }
    }
}
