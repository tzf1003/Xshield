//! v4 site configuration and decision log types (docs/03).
//!
//! The judging logic lives in the `xshield-judge` crate.

mod actions;
pub mod advanced;
pub mod agent;
pub mod authorization;
pub mod business;
pub mod config;
pub mod learning;
pub mod log;
pub mod objects;
pub mod position;
pub mod risk;
pub mod route;
pub mod takeover;
pub mod trace;

pub use actions::{
    ActionField, ActionFrom, ActionJson, ActionMessage, ActionMode, ActionRule, ActionScript,
    Continuation, Selection, VisitorActions,
};
pub use advanced::Advanced;
pub use config::{
    ConfigError, Mode, OnBodyOverLimit, OnJevUnavailable, PathPattern, SessionCredential, SiteSpec,
};
pub use log::{Conclusion, ContextKind, DecisionPath, DecisionRecord, JevRecord, Outcome};
pub use objects::{
    ADMIN_ROLE, IdentityRole, LearningSettings, ObjectClass, ObjectMap, ObjectSlot, ObjectsIssue,
    ObjectsPlace, ObjectsReason, OverBudgetBodies, Reliability, SlotSource, Tier, role_label,
    tier_proves, tier_proves_at,
};
pub use route::{Api, Body, RequestView, Resolved, Route, UnknownReason, header_names};
pub use trace::{
    Attempt, Continued, EXPOSURE_ATTRIBUTES_MAX, EXPOSURE_USERS_MAX, ExposedAttribute, Exposure,
    ExposureBasis, ExposureKind, FINGERPRINT_SLOTS_MAX, FINGERPRINTS_PER_SLOT_MAX, FieldCount,
    Fresh, LoginUnbound, ObjectFrom, ObservationSummary, Observed, PublicAccess,
    RESPONSE_VALUES_MAX, SHAPE_FIELDS_MAX, ShapeField, Skip, Timing, Trace, TraceEntry,
    TraceIdentity, TraceRecent, TraceSession, TraceSource, TraceTakeover, TraceValue,
};
