//! Saving a site's takeover section (docs/07 sections 7.8.1 and 7.9.12).
//!
//! The text of a secret comes in beside the configuration, in `takeover_secrets`. It gets a new id,
//! which is what the configuration holds, and is stored sealed. No configuration is saved, or
//! restored, whose recipes the gateway could not load with the secrets it names.

use std::collections::BTreeMap;
use std::fmt;

use axum::http::StatusCode;
use serde::de::{Deserialize, Deserializer, MapAccess, Visitor};
use serde_json::value::RawValue;
use xshield_core::context::SiteSpec;
use xshield_core::context::takeover::{Half, PrivateKey, SiteTakeover, Step};
use xshield_judge::takeover::{Engine, LoadError, LoadReason};
use xshield_postgres::site_secret_store::{self, SealedSecret};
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

/// A configuration that may be written, with the new secrets to write in the same transaction.
pub(crate) struct Ready {
    pub(crate) spec: SiteSpec,
    pub(crate) secrets: Vec<SealedSecret>,
}

fn refused(field: impl Into<String>, reason: &'static str) -> ApiError {
    ApiError::new(StatusCode::BAD_REQUEST, "SITE_CONFIG_TAKEOVER_INVALID")
        .in_field(field)
        .in_reason(reason)
}

fn secret_field(name: &str) -> String {
    format!("takeover.secrets.{name}")
}

/// Gives the typed secrets their ids, seals them, and checks that the recipes load.
///
/// # Errors
/// `SITE_CONFIG_TAKEOVER_INVALID` naming the item, `SITE_SECRET_UNAVAILABLE` (503) when the site
/// has secrets and no context secret is set, or `INTERNAL`.
pub(crate) async fn ready(state: &ControlState, spec: SiteSpec, typed: Typed) -> ApiResult<Ready> {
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
            secrets: Vec::new(),
        });
    };
    refuse_unsupported(section)?;
    let site = spec.name();
    let mut texts = BTreeMap::new();
    let mut secrets = Vec::new();
    if !section.secrets().is_empty() {
        let sealer = state.key_sealer.as_ref().ok_or_else(|| {
            ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "SITE_SECRET_UNAVAILABLE")
        })?;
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
                secrets.push(
                    site_secret_store::seal(sealer, site, id.clone(), &text).map_err(|error| {
                        ApiError::internal("site secret seal", format!("{error:?}"))
                    })?,
                );
            }
            texts.insert(name, text);
        }
    }
    load(section, texts).await?;
    Ok(Ready { spec, secrets })
}

/// Refuses an earlier configuration that could not be loaded today.
///
/// # Errors
/// The same as [`ready`].
pub(crate) async fn check(state: &ControlState, spec: SiteSpec) -> ApiResult<()> {
    ready(state, spec, Typed::default()).await.map(drop)
}

// The gateway has no key pair of its own yet, so a recipe that needs one would open nothing.
fn refuse_unsupported(section: &SiteTakeover) -> ApiResult<()> {
    for (index, recipe) in section.takeover().recipes().iter().enumerate() {
        for (side, half) in [("request", &recipe.request), ("response", &recipe.response)] {
            let needs_gateway_key = half.iter().flat_map(Half::items).any(|item| {
                item.steps.iter().any(|step| {
                    matches!(
                        step,
                        Step::Rsa {
                            key: PrivateKey::Swap | PrivateKey::Page,
                            ..
                        } | Step::Sm2 {
                            key: PrivateKey::Swap | PrivateKey::Page,
                            ..
                        }
                    )
                })
            });
            if needs_gateway_key {
                return Err(refused(
                    format!("takeover.recipes[{index}].{side}"),
                    "not_supported",
                ));
            }
        }
    }
    Ok(())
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
    if section.secrets().contains_key(name) || takeover.secret_names().contains(name.as_str()) {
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
