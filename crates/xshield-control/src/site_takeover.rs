//! Saving a site's takeover section (docs/07 sections 7.8.1 and 7.9.12).
//!
//! The text of a secret comes in beside the configuration, in `takeover_secrets`. It gets a new id,
//! which is what the configuration holds, and is stored sealed. For each public key of the origin
//! that `swap` names, the gateway gets a key pair of its own, made here and stored with the
//! configuration. No configuration is saved, or restored, whose recipes the gateway could not
//! load.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use axum::http::StatusCode;
use serde::de::{Deserialize, Deserializer, MapAccess, Visitor};
use serde_json::value::RawValue;
use xshield_core::context::SiteSpec;
use xshield_core::context::takeover::SiteTakeover;
use xshield_judge::takeover::{Engine, LoadError, LoadReason, OriginKey, PageKey, SwapPair};
use xshield_postgres::{
    key_seal::KeySealer, site_secret_store, site_spec_store::NewKeys, site_swap_store,
};
use zeroize::Zeroizing;

use crate::{
    ControlState,
    error::{ApiError, ApiResult},
};

/// The longest text of one secret, in bytes.
const SECRET_BYTES_MAX: usize = 16 * 1024;

/// The secrets typed into a write, by name. Their text never enters an error, a log or `Debug`.
#[derive(Default)]
pub(crate) struct Typed(Vec<(String, Zeroizing<String>)>);

impl<'de> Deserialize<'de> for Typed {
    fn deserialize<D: Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        struct Reader;
        impl<'de> Visitor<'de> for Reader {
            type Value = Typed;
            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("an object of named texts")
            }
            fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Typed, M::Error> {
                let mut typed: Vec<(String, Zeroizing<String>)> = Vec::new();
                while let Some(name) = map.next_key::<String>()? {
                    let text = Zeroizing::new(map.next_value::<String>()?);
                    if typed.iter().any(|(seen, _)| *seen == name) {
                        return Err(serde::de::Error::custom("repeated name"));
                    }
                    typed.push((name, text));
                }
                Ok(Typed(typed))
            }
        }
        decoder.deserialize_map(Reader)
    }
}

impl Typed {
    /// Reads `takeover_secrets`, absent when the write brings no new secret.
    pub(crate) fn read(written: Option<&RawValue>) -> ApiResult<Self> {
        written.map_or_else(
            || Ok(Self::default()),
            |written| {
                serde_json::from_str(written.get())
                    .map_err(|_| refused("takeover_secrets", "shape"))
            },
        )
    }
}

/// A configuration that may be written, with the new keys to write in the same transaction.
pub(crate) struct Ready {
    pub(crate) spec: SiteSpec,
    pub(crate) keys: NewKeys,
}

fn refused(field: impl Into<String>, reason: &'static str) -> ApiError {
    ApiError::new(StatusCode::BAD_REQUEST, "SITE_CONFIG_TAKEOVER_INVALID")
        .in_field(field)
        .in_reason(reason)
}

fn secret_field(name: &str) -> String {
    format!("takeover.secrets.{name}")
}

/// Whether the configuration is going to be written, which is when key pairs are made.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Purpose {
    Write,
    Check,
}

/// Gives the typed secrets their ids, seals them, checks that the recipes load, and, for a write,
/// makes a key pair for each origin key that has none.
///
/// # Errors
/// `SITE_CONFIG_TAKEOVER_INVALID` naming the item, `SITE_SECRET_UNAVAILABLE` (503) when the site
/// has secrets or keys to swap and no context secret is set, or `INTERNAL`.
pub(crate) async fn ready(
    state: &ControlState,
    spec: SiteSpec,
    typed: Typed,
    purpose: Purpose,
) -> ApiResult<Ready> {
    let mut new = BTreeMap::new();
    for (name, _) in &typed.0 {
        let id = site_secret_store::new_id()
            .map_err(|_| ApiError::internal("site secret id", "no random bytes"))?;
        new.insert(name.clone(), id);
    }
    let spec = if new.is_empty() {
        spec
    } else {
        spec.with_takeover_secrets(new.clone())?
    };
    let Some(section) = spec.takeover() else {
        return Ok(Ready {
            spec,
            keys: NewKeys::default(),
        });
    };
    let site = spec.name();
    let mut texts = BTreeMap::new();
    let mut keys = NewKeys::default();
    if !section.secrets().is_empty() {
        let sealer = sealer(state)?;
        let kept: Vec<(&String, &String)> = section
            .secrets()
            .iter()
            .filter(|(name, _)| !new.contains_key(*name))
            .collect();
        let ids: Vec<String> = kept.iter().map(|(_, id)| (*id).clone()).collect();
        let stored = site_secret_store::load(&state.pool, site, &ids).await?;
        for (name, id) in kept {
            let row = stored
                .get(id)
                .ok_or_else(|| refused(secret_field(name), "secret_unknown"))?;
            let text = site_secret_store::open(sealer, site, id, row)
                .map_err(|_| refused(secret_field(name), "secret_unreadable"))?;
            texts.insert(name.clone(), text);
        }
        for (name, text) in typed.0 {
            let text = Zeroizing::new(text.trim().to_owned());
            if text.is_empty() || text.len() > SECRET_BYTES_MAX || text.contains('\0') {
                return Err(refused(secret_field(&name), "secret_invalid"));
            }
            // The id is there: it was made for this name above.
            if let Some(id) = new.get(&name) {
                keys.secrets.push(
                    site_secret_store::seal(sealer, site, id.clone(), &text).map_err(|error| {
                        ApiError::internal("site secret seal", format!("{error:?}"))
                    })?,
                );
            }
            texts.insert(name, text);
        }
    }
    check_page_keys(section, &texts)?;
    load(section, texts).await?;
    let origins = origin_keys(section)?;
    if purpose == Purpose::Write && !origins.is_empty() {
        keys.swap = missing_pairs(state, site, origins).await?;
    }
    Ok(Ready { spec, keys })
}

fn sealer(state: &ControlState) -> ApiResult<&KeySealer> {
    state
        .key_sealer
        .as_ref()
        .ok_or_else(|| ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "SITE_SECRET_UNAVAILABLE"))
}

// The private key of a page is a secret like any other, and has to be an RSA key.
fn check_page_keys(
    section: &SiteTakeover,
    texts: &BTreeMap<String, Zeroizing<String>>,
) -> ApiResult<()> {
    for entry in section.page() {
        let field = || secret_field(&entry.key);
        let text = texts
            .get(&entry.key)
            .ok_or_else(|| refused(field(), "secret_missing"))?;
        PageKey::from_text(text).map_err(|_| refused(field(), "secret_invalid"))?;
    }
    Ok(())
}

// Each key that `swap` names, with the place it was written for.
fn origin_keys(section: &SiteTakeover) -> ApiResult<Vec<(OriginKey, String)>> {
    section
        .swap()
        .iter()
        .enumerate()
        .map(|(index, entry)| {
            let key = OriginKey::parse(&entry.key)
                .map_err(|_| refused(format!("takeover.swap[{index}].key"), "key_invalid"))?;
            Ok((key, entry.place.written()))
        })
        .collect()
}

// A pair is kept for as long as its origin key is named, and longer: open pages hold the
// gateway's public key. One that no longer opens, under another context secret, is made anew.
async fn missing_pairs(
    state: &ControlState,
    site: &str,
    origins: Vec<(OriginKey, String)>,
) -> ApiResult<Vec<site_swap_store::SwapRow>> {
    let sealer = sealer(state)?;
    let mut have: BTreeSet<String> = site_swap_store::load(&state.pool, site)
        .await?
        .into_iter()
        .filter(|row| {
            site_swap_store::open(sealer, site, row)
                .is_ok_and(|text| SwapPair::decode(&text).is_ok())
        })
        .map(|row| row.origin)
        .collect();
    let mut rows = Vec::new();
    for (origin, place) in origins {
        let fingerprint = origin.fingerprint();
        if !have.insert(fingerprint.clone()) {
            continue;
        }
        // Making an RSA key takes long enough to hold up the other requests.
        let pair = tokio::task::spawn_blocking(move || SwapPair::generate(origin, place))
            .await
            .map_err(|error| ApiError::internal("swap key task", error))?
            .map_err(|error| ApiError::internal("swap key", error))?;
        let text = pair
            .encode()
            .map_err(|error| ApiError::internal("swap key", error))?;
        rows.push(
            site_swap_store::seal(sealer, site, pair.id(), fingerprint, &text)
                .map_err(|error| ApiError::internal("swap key seal", format!("{error:?}")))?,
        );
    }
    Ok(rows)
}

/// Refuses an earlier configuration that could not be loaded today, and makes the pairs that
/// restoring it needs.
///
/// # Errors
/// The same as [`ready`].
pub(crate) async fn restore(state: &ControlState, spec: SiteSpec) -> ApiResult<NewKeys> {
    let ready = ready(state, spec, Typed::default(), Purpose::Write).await?;
    Ok(ready.keys)
}

// Loading derives every key that depends on secrets alone, which can take a while.
async fn load(section: &SiteTakeover, texts: BTreeMap<String, Zeroizing<String>>) -> ApiResult<()> {
    let takeover = section.takeover().clone();
    let loaded = tokio::task::spawn_blocking(move || Engine::load(takeover, texts).map(drop))
        .await
        .map_err(|error| ApiError::internal("takeover load", error))?;
    loaded.map_err(|error| load_refused(section, &error))
}

// The name is a secret's, listed or missing from the list, or else a `let` of that recipe.
fn load_refused(section: &SiteTakeover, error: &LoadError) -> ApiError {
    let LoadError {
        recipe,
        name,
        reason,
    } = error;
    let reason = match reason {
        LoadReason::MissingSecret => "secret_missing",
        LoadReason::InvalidKey => "secret_invalid",
    };
    let takeover = section.takeover();
    if section.secrets().contains_key(name) || section.secret_names().contains(name.as_str()) {
        return refused(secret_field(name), reason);
    }
    let half = takeover.recipes().get(*recipe).and_then(|found| {
        [("request", &found.request), ("response", &found.response)]
            .into_iter()
            .find(|(_, half)| {
                half.as_ref()
                    .is_some_and(|half| half.lets.iter().any(|item| item.name == *name))
            })
            .map(|(side, _)| side)
    });
    match half {
        Some(side) => refused(
            format!("takeover.recipes[{recipe}].{side}.let.{name}"),
            reason,
        ),
        None => refused(format!("takeover.recipes[{recipe}]"), reason),
    }
}
