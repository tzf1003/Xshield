//! Data crossing the page observer, session evidence and model boundaries.
//! Only the second pair of types may be serialized into the model request.

use serde::{Deserialize, Serialize};

/// A page observation attached to a same-origin business request. Untrusted.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PageReport {
    /// Page protocol version.
    pub v: u8,
    /// Request identifier assigned to the containing document by the edge.
    pub page: String,
    /// Per-document monotonic counter.
    pub seq: u32,
    /// This request fetches data in the background, ahead of its display.
    #[serde(default)]
    pub prefetch: bool,
    /// Bounded observations, each attributed to a specific response.
    #[serde(default)]
    pub items: Vec<PageItem>,
    /// A change the page did not make, on a control tied to no object.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tamper: Option<Tamper>,
    /// The request was started from outside the page's scripts.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub scripted: bool,
    /// The control just clicked, when it names no object: saving a profile,
    /// changing a password, exporting a table or opening an empty form.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub button: Option<PageButton>,
}

/// A clicked control tied to no object. Untrusted, and carries no page text.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PageButton {
    /// Canonical action of the control.
    pub action: String,
    /// Availability when it was clicked.
    pub state: String,
    /// The control was made usable by something other than the page's code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tamper: Option<Tamper>,
    /// Since the page loaded, only its own code and the person have changed
    /// what the control acts on: the picked records, their numbers, the
    /// control itself and the address.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub untouched: bool,
    /// What the rows that it works on have a control of their own for that
    /// cannot be used.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub greyed: Vec<String>,
}

/// An individual control. The object value is transient and must not be logged.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PageItem {
    /// Source response request identifier.
    pub source: String,
    /// Candidate identifier, matched against an object the origin returned.
    pub object: String,
    /// Action observed on this object; `unknown` only for a clicked control.
    pub action: String,
    /// Availability at observation time.
    pub state: String,
    /// Current closed choice on an opted-in page, bound to this response and object.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selection: Option<PageSelection>,
    /// This control was made usable by something other than the page's code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tamper: Option<Tamper>,
    /// The request was made by clicking this control.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub clicked: bool,
}

/// What the page script reported about the rest of this login.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionTamper {
    /// The script has not reported, so the absence of tampering is unknown.
    #[default]
    Unobserved,
    /// It reported and saw nothing elsewhere.
    None,
    /// Something else was changed from outside the page's code.
    Other,
}

impl SessionTamper {
    // Only a finding is part of the version 1 wire and the decision record.
    pub(super) fn unremarkable(&self) -> bool {
        *self != Self::Other
    }
}

/// Which code sent the request, as the page script saw it. It comes from the
/// browser and is no proof on its own.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SentBy {
    /// The request carried no page report.
    #[default]
    Unobserved,
    /// The page's own scripts.
    Page,
    /// Code outside the page's scripts, as in the console.
    Script,
}

impl SentBy {
    // Only `script` is worth a place in the decision record.
    pub(super) fn unremarkable(&self) -> bool {
        *self != Self::Script
    }
}

/// A change made from outside the page's own code, as the browser script saw
/// it. It comes from the browser, so its absence proves nothing, and it never
/// grants or by itself refuses anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Tamper {
    /// The document or its styles were edited, as in developer tools.
    DomEdit,
    /// Code outside the page's scripts changed the control.
    Script,
}

/// Untrusted page text and the opaque option reference for a single request.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PageSelection {
    /// Opaque option identifier returned by the origin.
    pub op: String,
    /// Submit button caption.
    pub label: String,
    /// Legend of the enclosing fieldset.
    pub panel: String,
    /// Text of the selected option.
    pub hint: String,
}

impl std::fmt::Debug for PageSelection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PageSelection").finish_non_exhaustive()
    }
}

// Debug assertions on parsed transport types must not print raw observations.
impl std::fmt::Debug for PageItem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PageItem").finish_non_exhaustive()
    }
}

impl std::fmt::Debug for PageReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PageReport")
            .field("v", &self.v)
            .field("seq", &self.seq)
            .field("items", &self.items.len())
            .finish_non_exhaustive()
    }
}

/// Requested destination of a single, origin-bound form selection.
/// This says nothing about the submitter's duties or the result of the edit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SelectedState {
    /// Draft state.
    Draft,
    /// Awaiting review.
    Review,
    /// Published state.
    Published,
}

impl SelectedState {
    /// Canonical wire spelling, independent of the control's value or caption.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Draft => "draft",
            Self::Review => "review",
            Self::Published => "published",
        }
    }

    /// Identify the state slot of a native edit, including indexed form
    /// fields. A name alone cannot establish an offered or selected state.
    #[must_use]
    pub fn is_field(name: &str) -> bool {
        matches!(
            name,
            "state" | "status" | "stage" | "workflow_state" | "moderation_state"
        ) || name.split_once("[0][").is_some_and(|(parent, leaf)| {
            !parent.is_empty()
                && !parent.contains(['[', ']'])
                && matches!(leaf, "state]" | "status]" | "stage]")
        })
    }
}

/// What the gateway could not read of a request or of its session.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Reading {
    /// Something in the request was not read. `incomplete` also covers an
    /// action or an object that is not clear.
    pub unread: bool,
    /// A response of this session was not read in full, so an absent object
    /// may have been shown.
    pub gap: bool,
    /// The application encrypted the body itself.
    pub sealed: bool,
}

/// Minimal request-specific context passed to the decision model.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BusinessInput {
    /// Model context protocol version, independent of the JS transport.
    pub version: u8,
    /// Operation candidate for this request.
    pub action: String,
    /// Canonical structural name, only after matching the exact operation
    /// advertised by the origin on every selected record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub declared_operation: Option<String>,
    /// This submission's closed choice, matched to the issuing form by the gateway.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected_state: Option<SelectedState>,
    /// Field names only, never submitted form contents.
    pub fields: Vec<String>,
    /// The relevant object observations from the same session.
    pub targets: Vec<TargetEvidence>,
    /// Observer correlation status, including absent and rejected reports.
    pub hook: String,
    /// True when the request cannot be covered in its entirety.
    pub incomplete: bool,
    /// The request, on a record or without one, came from a control that could
    /// be used when it was clicked, although its action has no name here.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub clicked: bool,
    /// What could not be read. Not part of the version 1 wire.
    #[serde(skip)]
    pub reading: Reading,
    /// Tampering in this login that none of this request's targets account for.
    #[serde(default, skip_serializing_if = "SessionTamper::unremarkable")]
    pub session_tamper: SessionTamper,
    /// Which code sent this request.
    #[serde(default, skip_serializing_if = "SentBy::unremarkable")]
    pub sent_by: SentBy,
    /// The clicked control of a request that operates no object, when its
    /// action is the request's. Not part of the version 1 wire.
    #[serde(skip)]
    pub button: Option<PageButton>,
}

impl Default for BusinessInput {
    fn default() -> Self {
        Self {
            version: 1,
            action: "unknown".into(),
            declared_operation: None,
            selected_state: None,
            fields: Vec::new(),
            targets: Vec::new(),
            hook: "missing".into(),
            incomplete: false,
            clicked: false,
            reading: Reading::default(),
            session_tamper: SessionTamper::Unobserved,
            sent_by: SentBy::Unobserved,
            button: None,
        }
    }
}

/// How this session's origin responses relate to a requested object.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Shown {
    /// Returned as the kind of object the request selects.
    SameKind,
    /// The value was returned, only as another kind of object.
    OtherKind,
    /// Never returned in this session.
    #[default]
    Never,
    /// Several returned objects match.
    Ambiguous,
    /// Returned, but the evidence is past its lifetime.
    Expired,
    /// Only fetched in the background and not yet displayed.
    Prefetched,
}

/// What the origin declared, before page observations are taken into account.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Grant {
    /// The operation is offered.
    Allow,
    /// The operation is refused.
    Deny,
    /// An earlier permission was withdrawn.
    Revoked,
    /// The origin said nothing about the operation.
    #[default]
    Undeclared,
}

/// The submitted fields against the fields the origin declared writable.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldsGrant {
    /// Every submitted field is writable.
    Inside,
    /// At least one submitted field is not.
    Outside,
    /// The origin listed no writable fields.
    #[default]
    Undeclared,
}

/// Who observed the control state in `page`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PageFrom {
    /// Reported by the browser script. A signed-in user can forge it.
    Browser,
    /// Read by the gateway from the origin's own page.
    Gateway,
    /// There is no observation.
    #[default]
    None,
}

/// What the request does to an object.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Part {
    /// The operation applies to it, or the gateway cannot tell.
    #[default]
    Operated,
    /// The request only names it, as an appointment names its doctor.
    Mentioned,
}

impl BusinessInput {
    /// Name one object for all of a large batch that have the same evidence.
    /// Each was looked up before, and one that differs keeps its own entry.
    pub fn condense(&mut self, most: usize) {
        if self.targets.len() <= most {
            return;
        }
        let mut kept: Vec<TargetEvidence> = Vec::new();
        for target in std::mem::take(&mut self.targets) {
            if let Some(first) = kept.iter_mut().find(|first| first.alike(&target)) {
                let TargetDetail { link, at, .. } = target.detail;
                first.detail.alike.push((link, at));
            } else {
                kept.push(target);
            }
        }
        self.targets = kept;
    }
}

impl TargetEvidence {
    /// Whether nothing but the number and its place tells the two apart.
    fn alike(&self, other: &Self) -> bool {
        let same = |detail: &TargetDetail| {
            (
                detail.part,
                detail.shown,
                detail.grant,
                detail.fields,
                detail.page_from,
            )
        };
        self.source == other.source
            && self.origin == other.origin
            && self.page == other.page
            && self.conflict == other.conflict
            && self.tamper == other.tamper
            && same(&self.detail) == same(&other.detail)
    }
}

/// Unmerged evidence behind one [`TargetEvidence`], for the typed model input.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct TargetDetail {
    /// Keyed digest of the request value, only to find it again.
    pub link: [u8; 16],
    /// Where the request selects the object.
    pub at: Option<String>,
    /// Whether the operation applies to the object.
    pub part: Part,
    /// Whether and how the origin showed the object.
    pub shown: Shown,
    /// Operation permission declared by the origin.
    pub grant: Grant,
    /// Field permission declared by the origin.
    pub fields: FieldsGrant,
    /// Source of the control state.
    pub page_from: PageFrom,
    /// Digest and place of further objects of a large batch about which
    /// everything else here is the same.
    pub alike: Vec<([u8; 16], Option<String>)>,
}

/// Separate origin and page evidence about a single object and operation.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TargetEvidence {
    /// Opaque, scoped object reference.
    pub object: String,
    /// Identifier of the response that supplied the object, when available.
    pub source: Option<String>,
    /// Explicit operation availability, unknown, or no usable source.
    pub origin: String,
    /// Observed control state, or missing.
    pub page: String,
    /// Whether the two sources give conflicting information.
    pub conflict: bool,
    /// How this object's control for this operation was changed from outside
    /// the page's code, if the script saw it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tamper: Option<Tamper>,
    /// Kept inside the gateway. Not part of the version 1 wire or the trace.
    #[serde(skip)]
    pub detail: TargetDetail,
}
