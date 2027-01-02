//! The gateway's key pairs of a site (docs/07 section 7.8.1).
//!
//! A row is the sealed pair and the fingerprints of its two public keys. The seal is bound to the
//! site and the id, so a row moved to another site or id does not open. Rows are written in the
//! transaction that writes the configuration naming the origin's key, and are removed only with
//! the site.

use sqlx::{PgPool, Postgres, Row, Transaction};
use zeroize::Zeroizing;

use crate::key_seal::{KeySealer, SealError};

/// One pair, sealed and ready to store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwapRow {
    /// The fingerprint of the gateway's public key.
    pub id: String,
    /// The fingerprint of the origin's public key.
    pub origin: String,
    /// The sealed pair.
    pub sealed: Vec<u8>,
}

// What the seal is bound to. Neither a site name nor an id holds a slash.
fn bound_to(site: &str, id: &str) -> String {
    format!("site_swap_keys.sealed/{site}/{id}")
}

/// Seals the text of one pair of `site`.
///
/// # Errors
/// [`SealError`] when the primitives fail.
pub fn seal(
    keys: &KeySealer,
    site: &str,
    id: String,
    origin: String,
    text: &str,
) -> Result<SwapRow, SealError> {
    let sealed = keys.seal(&bound_to(site, &id), text.as_bytes())?;
    Ok(SwapRow { id, origin, sealed })
}

/// Opens a row of `site`.
///
/// # Errors
/// [`SealError`] when it does not authenticate: another context secret, or a damaged or moved row.
pub fn open(keys: &KeySealer, site: &str, row: &SwapRow) -> Result<Zeroizing<String>, SealError> {
    keys.open(&bound_to(site, &row.id), &row.sealed)
}

/// Stores new pairs of `site` in the transaction that writes its configuration.
///
/// # Errors
/// A database error.
pub(crate) async fn insert(
    transaction: &mut Transaction<'_, Postgres>,
    site: &str,
    rows: &[SwapRow],
) -> Result<(), sqlx::Error> {
    for row in rows {
        sqlx::query(
            "INSERT INTO site_swap_keys (site, id, origin, sealed) VALUES ($1, $2, $3, $4)",
        )
        .bind(site)
        .bind(&row.id)
        .bind(&row.origin)
        .bind(&row.sealed)
        .execute(&mut **transaction)
        .await?;
    }
    Ok(())
}

/// Removes every pair of a site that is being deleted.
///
/// # Errors
/// A database error.
pub(crate) async fn delete(
    transaction: &mut Transaction<'_, Postgres>,
    site: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM site_swap_keys WHERE site = $1")
        .bind(site)
        .execute(&mut **transaction)
        .await?;
    Ok(())
}

/// Every pair of `site`, the oldest first.
///
/// # Errors
/// A database error.
pub async fn load(pool: &PgPool, site: &str) -> Result<Vec<SwapRow>, sqlx::Error> {
    sqlx::query(
        "SELECT id, origin, sealed FROM site_swap_keys WHERE site = $1 ORDER BY made_at, id",
    )
    .bind(site)
    .fetch_all(pool)
    .await?
    .iter()
    .map(|row| {
        Ok(SwapRow {
            id: row.try_get("id")?,
            origin: row.try_get("origin")?,
            sealed: row.try_get("sealed")?,
        })
    })
    .collect()
}
