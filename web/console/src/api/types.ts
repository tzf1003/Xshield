// Wire types of the control-plane API (docs/07 section 7.9) and of the decision record it serves
// (7.4, 7.5). Every field is snake_case JSON exactly as the server sends it; times named
// `*_millis` are Unix milliseconds, the rest RFC 3339 UTC strings (7.9.1).
//
// The sample responses in tests/fixtures/*.json are typed by these definitions (tests/contract),
// and the Rust side round-trips the same files, so a change here is a change to the contract.

// ------------------------------------------------------------------ vocabulary of the records

/** `req_` plus 32 lowercase hex digits (UUIDv7); the first 12 digits are the millisecond clock. */
export type RequestId = string;

export type DecisionPath =
  | "bypass"
  | "fast_allow"
  | "cached_allow"
  | "jev_allow"
  | "jev_deny"
  | "jev_unavailable"
  | "no_session"
  | "visitor_rejected"
  | "authorization_denied"
  | "body_not_inspectable"
  | "unknown_site";

export type Outcome = "allowed" | "blocked" | "would_block" | "unjudged";

/** Where the context came from: a session credential, or the client address (entry requests). */
export type ContextKind = "session" | "address";

export type SiteMode = "observe" | "enforce";
export type OnJevUnavailable = "deny" | "allow";
/** What to do with a request body over the 1 MiB read limit: judge its prefix (allow) or answer 413 (reject). */
export type OnBodyOverLimit = "allow" | "reject";

export type JevAccess = "ALLOW" | "DENY" | "UNKNOWN";
export type JevAttack = "BENIGN" | "ATTACK" | "UNKNOWN";
export type JevConclusion = "allow" | "deny" | "unknown";
export type JevRoute = "gateway" | "direct" | "custom";

export type JevFailure =
  | "JEV_NOT_CONFIGURED"
  | "JEV_EXTERNAL_REFUSED"
  | "JEV_TIMEOUT"
  | "JEV_RATE_LIMITED"
  | "JEV_TRANSPORT"
  | "JEV_HTTP_ERROR"
  | "JEV_RESPONSE_TOO_LARGE"
  | "JEV_RESPONSE_INVALID"
  | "JEV_UNKNOWN"
  | "JEV_STATE_TOO_LARGE"
  | "JEV_CALL_LIMIT";

export type ValueKind = "reference" | "route" | "privilege" | "input" | "header";

export type RefusedReason =
  | "unauthenticated"
  | "forbidden"
  | "rate_limited"
  | "judging_unavailable"
  | "body_not_inspectable"
  | "unknown_site";

export type UpstreamError =
  | "connect_refused"
  | "connect_timeout"
  | "read_timeout"
  | "tls"
  | "other";

export type ResponseSkip =
  | "status"
  | "content_type"
  | "compressed"
  | "too_large"
  | "sealed"
  | "head"
  | "not_forwarded"
  | "would_block";

// ------------------------------------------------------------------ request list (7.9.3)

/** The two answers a call produced, reduced to what the list needs. Null when the call failed. */
export interface JevSummary {
  access: JevAccess | null;
  attack: JevAttack | null;
  /** The smaller of the two top probabilities (0 to 1). */
  confidence: number | null;
  /** Round trip of the call, in milliseconds. */
  ms: number | null;
  failure: JevFailure | null;
}

// The interface name of a request (docs/console-design-objects-routes.md 4.1, 7; header-routes-design.md 2).
/** Read by a route rule: the segments joined with `/`, and where each one came from. */
export interface ApiName {
  /** e.g. `bus.buriedPointService/saveBuriedPointList`. */
  name: string;
  /** One entry per segment, e.g. `header.X-Service-Id`, `path`. */
  from: string[];
}

/** A route rule covered the path, but the name could not be read. Treated as an unknown interface. */
export interface ApiUnknown {
  /** Why the name could not be read; mapped to words in vocab. */
  unknown: UnknownApiReason;
  /** The source that went wrong, e.g. `header.X-Service-Method`; absent for `route_subpath`. */
  source?: string;
}

/** Reason codes agreed with the interface-name backend (8 codes; body encryption counts as `body_not_json`). */
export type UnknownApiReason =
  | "missing"
  | "repeated"
  | "conflict"
  | "invalid_name"
  | "body_unsupported"
  | "body_not_json"
  | "body_too_large"
  | "route_subpath";

export type ApiInfo = ApiName | ApiUnknown;

export interface RequestRow {
  /** Row number inside the log (cursor and live-mode ordering). */
  id: number;
  request_id: RequestId;
  at_millis: number;
  site: string | null;
  site_version: number | null;
  method: string;
  host: string;
  path: string;
  /** The path the rules judge: `path` plus the interface name, or `path` itself without a rule. */
  logical_path: string;
  /** Interface name from the site's route rules; null when no rule covers the path. */
  api: ApiInfo | null;
  /** Header names of the request, lowercase, no values, at most 64. */
  request_headers?: string[];
  /** Redacted query string, at most 2 KiB. */
  query: string | null;
  status: number | null;
  decision_path: DecisionPath;
  authorization_reason?: string | null;
  business_ai_mode?: TraceBusinessAi["mode"];
  business_ai_status?: TraceBusinessAi["status"];
  outcome: Outcome;
  /** 16-hex session label, or an empty string when there is no context. */
  session: string;
  context: ContextKind | null;
  client: string;
  total_ms: number | null;
  jev: JevSummary | null;
}

export interface RequestListResponse {
  rows: RequestRow[];
  next_cursor: string | null;
}

/**
 * `GET /api/requests/counts` (docs/07 7.9.3): the same filters as the list, counted in one pass for
 * the quick filter chips. Every count is over judged rows except `bypass` and `unknown_site`.
 * `scanned` is served only when `complete` is false: the scan stopped at the 2-million-row limit.
 */
export interface RequestCounts {
  judged: number;
  attention: number;
  blocked: number;
  would_block: number;
  unjudged: number;
  jev: number;
  no_session: number;
  bypass: number;
  unknown_site: number;
  complete: boolean;
  scanned?: number;
}

// ------------------------------------------------------------------ the trace (7.4.3)

export interface TraceSource {
  /** Field the origin showed the value under, e.g. `quantity`. */
  field: string;
  /** `METHOD /path` of the response that showed it. */
  request: string;
  /** Null for values learned before the gateway restarted. */
  request_id: RequestId | null;
  at_millis: number | null;
  /** Position key of the origin on the response side, e.g. `GET /api/appointments [].doc_id`. */
  slot?: string;
  /** Class of the origin value from the object map, e.g. `doctor`; absent when no confirmed entry applies. */
  object?: string;
  /** `map` when `object` comes from a confirmed object-map entry; absent when name inference was used. */
  object_from?: "map";
  /** The tier the map gives the response position (7.9.16); absent when the map gives none. */
  tier?: ObjectTier;
  /** How sure the map is of `tier`; absent when `tier` is. */
  reliability?: ObjectReliability;
}

export interface TraceValue {
  /** Location: `path[2]`, `query.q`, `body.items[].id`. Cut to 256 bytes; see `at_len`. */
  at: string;
  /** The original length in bytes of `at`, kept when the location was cut. */
  at_len?: number | null;
  /** The key the value travels under, when it has one. */
  key: string | null;
  /** Value text; `<redacted>` for secrets (the original length is in `len`). */
  value: string;
  kind: ValueKind;
  inert: boolean;
  seen: boolean;
  verified: boolean;
  sources: TraceSource[];
  /** Original length, kept for redacted and clipped values. */
  len?: number;
  /** The value was cut to 256 characters. */
  clipped?: boolean;
  /** Position key on the request side, e.g. `GET /doctor/{id} path[1]`. */
  slot?: string;
  /** Class of the value from the object map, e.g. `doctor`; absent when name inference was used. */
  object?: string;
  /** `map` when `object` comes from a confirmed object-map entry; absent otherwise. */
  object_from?: "map";
  /**
   * What the request position says of public sources (7.4.7): `accepts` false marks a position that takes no value
   * from a public response, with how sure the map is. Absent when the map gives no such entry.
   */
  public_access?: { accepts: boolean; reliability: ObjectReliability };
  /** `over_privilege` when the value is an attempt to act on an object the session has no right to (7.4.7). */
  attempt?: "over_privilege";
  /** Composite value (a split value, e.g. `body.who#2` in `body.who`): the parts, each checked on its own. Later PR. */
  parts?: TraceValue[];
  /** How this value was split into parts, e.g. `按 # 拆成 3 段`. Later PR. */
  format?: string;
}

export interface EntryPass {
  path: string;
  at_millis: number | null;
  request_id: RequestId | null;
}

export interface RecentAccess {
  method: string;
  path: string;
  status: number | null;
  request_id: RequestId | null;
  at_millis: number | null;
}

/** Why the credential that set a session up took no login response's values (docs/01 section 1.7). */
export type LoginUnbound = "login_ambiguous" | "login_expired" | "login_unmatched";

export interface TraceSession {
  age_seconds: number;
  known_values: number;
  /**
   * Who the session was when the decision was made, as the site's identity positions said (7.9.15). Each is a label
   * of a keyed hash (16 hex digits) or, for `role`, the role's label. Absent when the site declares none.
   */
  identity?: { user?: string; org?: string; role?: string };
  /**
   * Up to 16, written for Jev records only (aligned with `state.session.entries_passed`). Absent on a
   * record that made no Jev call, such as a fast or cached allow (trace.rs `TraceSession`).
   */
  entries_passed?: EntryPass[];
  /**
   * Up to 10, written for Jev records only (aligned with the tail of `state.recent`). Absent on a record
   * that made no Jev call.
   */
  recent?: RecentAccess[];
  /**
   * The login request whose response's values the session took when its credential started it (JSON credential
   * sites, docs/01 section 1.7). Absent otherwise.
   */
  login_request_id?: RequestId;
  /** Registered POST that created this runtime context. Local audit only. */
  context_start_ref?: RequestId;
  /**
   * Why the credential that set the session up took no login response's values (docs/01 section 1.7). Absent when
   * it took them, or when no credential set the session up.
   */
  login_unbound?: LoginUnbound;
  /**
   * The request is the first to arrive under a credential the origin reissued to this session while answering one of
   * its requests (docs/01 section 1.2). Absent otherwise.
   */
  continued?: "issued";
}

export interface TraceTiming {
  total_ms: number | null;
  queue_us?: number;
  inspection_us?: number;
  buffered_bytes?: number;
  judge_ms: number | null;
  origin_ms: number | null;
}

export interface TraceResponse {
  content_type: string | null;
  bytes: number;
  observed: "json" | "html" | "skipped";
  skip: ResponseSkip | null;
  values: number;
  new_values: number;
  /** The 12 most frequent field names with their counts; never the values themselves. */
  fields: Array<{ field: string; count: number }>;
  /** Label of the session this response created (a login); null when it created none, including a reissue that continued one. */
  issued_session: string | null;
  /** The response made the session pass an entry for the first time. */
  entry_passed: boolean;
  /**
   * The request would be refused in enforce mode but was forwarded in observe mode. Its response is not
   * read and teaches nothing (observed "skipped", docs/07 7.4.6). Records written before that change
   * were read and did teach the session.
   */
  after_would_block: boolean;
  /**
   * Response structure (field paths and types, never values). Present only when the route's
   * structure is first seen or changes; the object map learns from it (object-map design 3).
   */
  shape?: ResponseShapeField[];
  /**
   * A suspected attribute-level over-exposure (W6, 7.9.17): the response showed a user-class object
   * the session does not own, next to sensitive attributes. Positions and kinds only, never values.
   * Absent when the response showed none, and always absent on a site without identity positions.
   */
  exposure?: ResponseExposure | null;
  /**
   * A JSON login response held until its credential starts a session: how many of its scalars were held (docs/01
   * section 1.7). Absent otherwise.
   */
  pending_values?: number;
  /**
   * The response ended the context the request's credential belonged to and the session started over, with why
   * (docs/01 section 1.2). Absent otherwise.
   */
  fresh?: "identity" | "subject" | "login" | "logout" | "shared";
}

export interface ResponseShapeField {
  /** e.g. `[].doc_id`. */
  path: string;
  type: "string" | "number" | "boolean" | "null";
}

export interface ResponseExposure {
  /** Positions of the user-class objects the session does not own (at most four). */
  users: string[];
  /** The sensitive attributes shown, by position (at most eight). */
  attributes: Array<{
    slot: string;
    kind: "phone" | "email" | "id_card";
    by: "name" | "format";
  }>;
  /** Whether either list was cut at its limit. */
  truncated?: boolean;
}

/**
 * Everything the gateway wrote about why a request got its outcome. Stub records (bypass, 413,
 * unknown site) carry only a few of these fields, and records imported from the old format are
 * `{ v: 0 }`.
 */
export interface Trace {
  v: number;
  visitor?: string;
  asset_source?: RequestId;
  unrecognized_credential?: boolean;
  action?: TraceAction;
  authorization?: TraceAuthorization;
  business_ai?: TraceBusinessAi;
  entry?: string | null;
  bypass?: string | null;
  refused?: RefusedReason | null;
  values_truncated?: boolean;
  /** The request body was longer than the 1 MiB the gateway reads: only its first 1 MiB was judged. */
  body_over_limit?: boolean;
  /** The bytes of the body the gateway saw (the whole body when it was read whole); written only with `body_over_limit`. */
  body_bytes?: number;
  values?: TraceValue[];
  session?: TraceSession | null;
  cache_source?: RequestId | null;
  timing?: TraceTiming;
  response?: TraceResponse;
  upstream_error?: UpstreamError | null;
  function?: TraceFunction;
  /** What this refused request added to the attacker scores (docs/01 section 1.9). Record only. */
  risk?: TraceRisk;
  /** The trace was cut to its 16 KiB limit. */
  trimmed?: boolean;
  /** The takeover recipe the request matched, and what came of opening it. */
  takeover?: TraceTakeover;
}

export interface TraceTakeover {
  /** The recipe's name; absent when no recipe was for the request. */
  recipe?: string;
  /** `opened`, `none` (nothing to open), `not_judged` (keys only), or the code of why it did not open. */
  request?: string;
  /** A key wrapped for the gateway was wrapped again for the origin when forwarding. */
  rewrapped?: boolean;
  /** The positions opened that no recipe says, names only, at most eight. */
  unlisted?: string[];
}

export interface TraceRisk {
  kinds: Array<"unseen_object" | "prohibited" | "public_only" | "attack">;
  /** 0 when everything in the request had been counted before. */
  points: number;
  /** The higher of the session score and the address score. */
  score: number;
  /** A ban would have followed; absent when not. */
  would_ban?: boolean;
  excluded?: boolean;
}

export interface TraceBusinessAi {
  version: 1;
  mode: "sync" | "async" | "static";
  action: string;
  /** Present when code outside the page sent the request, as the page script saw it. */
  sent_by?: "script";
  /** Present when this login changed something none of the targets account for. */
  session_tamper?: "other";
  targets: Array<{
    object: string;
    source: RequestId | null;
    origin: "allow" | "deny" | "unknown" | "absent" | "prefetch" | "expired" | "revoked";
    page: "enabled" | "disabled" | "hidden" | "unknown" | "missing";
    conflict: boolean;
    tamper?: "dom_edit" | "script";
  }>;
  targets_omitted: number;
  hook: string;
  /** Native positions in origin order. Neither field is a permission. */
  form_choice?: {
    source: RequestId;
    options: number;
    selected: number;
    submission?: {
      previewed: boolean;
      hint?: "take_ownership" | "release_ownership" | "transfer" | "resolve_item" | "retain_state";
      detail?: { options: number; selected: number };
    };
  };
  form_pair?: {
    view_source: RequestId;
    detail_source: RequestId;
    source: RequestId;
    options: number;
    current: number;
    selected: [number, number];
  };
  partial: boolean;
  status: "queued" | "started" | "completed" | "failed" | "dropped" | "skipped";
  attempts: number;
  batches: number;
  /** Distinct dispatched batches. Zero and legacy counts are omitted. */
  started_batches?: number;
  /** Distinct batches with parsed replies, including UNKNOWN. */
  finished_batches?: number;
  model?: JevConclusion;
  failure?: string;
  reason_source: "gateway" | "reported" | "inferred";
  reason?: string;
  references_supported: boolean;
  references_complete: boolean;
  policy: string;
  queue_ms?: number;
  model_ms?: number;
}

export interface TraceAuthorization {
  rule?: string;
  action?: string;
  reason: string;
  high_risk: boolean;
  response?: string;
  flow?: string;
  source?: string;
}

export interface TraceAction {
  key: string;
  mode: VisitorActions["mode"];
  reason:
    | "visitor_missing"
    | "unrecognized_credential"
    | "page_missing"
    | "script_missing"
    | "page_expired"
    | "release_changed"
    | "policy_conflict"
    | "shape_mismatch"
    | "flow_missing"
    | "action_matched"
    | "incomplete";
  page_source?: RequestId;
  flow?: {
    stage: "create" | "successor";
    mode: VisitorActions["mode"];
    reason: string;
    root?: RequestId;
    list?: RequestId;
    fields: string[];
  };
  script_sources?: RequestId[];
  report?: "matched" | "missing" | "invalid" | "duplicate" | "late" | "mismatch" | "ambiguous";
}

/** The function a request reaches, when the site's function table decides it (trace.function, 7.4.3). */
export interface TraceFunction {
  /** Transport method, a space, and the route template, with session credentials redacted. */
  key: string;
  /** The administrator entry the request reached: a key of the site's function table. */
  entry?: string;
  tier?: "admin";
  attempt?: "over_privilege";
  /** False when the table does not list the function and the site asks about unknown functions. */
  known?: boolean;
}

// ------------------------------------------------------------------ Jev exchange (7.5.1)

export type AccessProbabilities = Partial<Record<JevAccess, number>>;
export type AttackProbabilities = Partial<Record<JevAttack, number>>;

export interface JevRecord {
  /** The exact `state` text sent to Jev (redacted, at most 8 KiB). Null when no call was made. */
  state: string | null;
  /** Instruction version, `jq_` plus 16 hex digits; the text is at `/api/jev/prompts/{id}`. */
  prompt: string;
  model: string;
  route: JevRoute;
  /** Timeout this call actually used (site setting or deployment default). */
  timeout_ms: number;
  /** Trim level 0 to 4 (7.5.3); with several batches, the level of the batch shown. */
  trim: number;
  /** How many calls the state was cut into; present only when there were several (7.5.1). */
  batches?: number;
  /** The batch this record shows, from 1; present only together with `batches`. */
  batch?: number;
  /** Values and pieces not sent because the batches allowed no more (docs/02 2.4); present only when some. */
  left_out?: number;
  request_bytes: number | null;
  http_status: number | null;
  /** Raw provider response, at most 8 KiB; null on timeout and connection failure. */
  response: string | null;
  usage: Record<string, unknown> | null;
  access: AccessProbabilities | null;
  attack: AttackProbabilities | null;
  conclusion: JevConclusion | null;
  millis: number | null;
  failure: JevFailure | null;
}

/** The Jev request document as parsed from `JevRecord.state` (docs/02 2.2). */
export interface JevStateValue {
  at: string;
  kind?: ValueKind;
  /** Class from the object map (`object`); a value shown only as another class is judged against it (object-map design 2). */
  object?: string;
  value: string;
  seen_as: string[];
  verified?: boolean;
  /** `k/n` when this is piece k of n of a value the judge cut into pieces (docs/02 2.2). Pieces carry no `seen_as`. */
  part?: string;
}

export interface JevState {
  entry: { matched: boolean };
  session: { age_seconds: number; entries_passed: string[] };
  recent: Array<{ method: string; path: string; status: number | null }>;
  request: {
    method: string;
    path: string;
    values: JevStateValue[];
    truncated?: boolean;
  };
}

export interface PromptQuestion {
  type: "choice";
  instructions: string;
  /** Option name to its meaning. */
  criteria: Record<string, string>;
}

/** `GET /api/jev/prompts/{id}` */
export interface JevPrompt {
  id: string;
  first_seen: string;
  questions: { access: PromptQuestion; attack: PromptQuestion };
  /** Calls inside the retention window that used this version, when the server counts them. */
  calls?: number;
}

// ------------------------------------------------------------------ request detail (7.9.4)

export interface SourceSummary {
  method: string;
  path: string;
  status: number | null;
  decision_path: DecisionPath;
  at_millis: number;
}

export interface RequestDetail {
  summary: RequestRow;
  /** Gateway instance that handled the request. */
  edge: string;
  trace: Trace;
  jev: JevRecord | null;
  /** Previous and next request of the same session. */
  neighbors: { prev: RequestId | null; next: RequestId | null };
  /** Summaries of every request id the trace links to; ids past retention are missing. */
  sources: Record<RequestId, SourceSummary>;
}

// ------------------------------------------------------------------ batch lookup (7.9.5)

export interface LookupRow {
  request_id: RequestId;
  found: boolean;
  summary?: RequestRow;
}

export interface LookupResponse {
  rows: LookupRow[];
}

// ------------------------------------------------------------------ statistics

export interface BusinessAiStats {
  requests: number;
  static_requests: number;
  attempted: number;
  unsent: number;
  completed: number;
  pre_decision_completed: number;
  conclusive: number;
  pre_decision: number;
  late: number;
  unknown: number;
  partial: number;
  failed: number;
  dropped: number;
  queued: number;
  started: number;
  allowed: number;
  blocked: number;
  would_block: number;
  unjudged: number;
}

export interface StatsSummary {
  business_ai?: BusinessAiStats;
  since_millis: number;
  until_millis: number;
  /** Decided requests, without bypass and unknown-site stubs. */
  judged: number;
  blocked: number;
  would_block: number;
  unjudged: number;
  jev_calls: number;
  jev_timeouts: number;
  jev_p95_ms: number | null;
  /** The same figures for the equally long window before this one, when available. */
  previous: {
    judged: number;
    blocked: number;
    would_block: number;
    unjudged: number;
    jev_calls: number;
    jev_p95_ms: number | null;
  } | null;
  /** Twelve evenly spaced points per figure for the mini trend. */
  spark: {
    judged: number[];
    blocked: number[];
    would_block: number[];
    unjudged: number[];
    jev_calls: number[];
    jev_p95_ms: number[];
  };
  complete: boolean;
  /** Rows the scan read. Served only when `complete` is false (docs/07 section 7.9.1). */
  scanned?: number;
}

export interface TimeseriesBucket {
  at_millis: number;
  /** Request count by decision path inside the bucket. */
  counts: Partial<Record<DecisionPath, number>>;
}

export interface Timeseries {
  bucket_ms: number;
  since_millis: number;
  until_millis: number;
  buckets: TimeseriesBucket[];
  complete: boolean;
  /** Rows the scan read. Served only when `complete` is false (docs/07 section 7.9.1). */
  scanned?: number;
}

// ------------------------------------------------------------------ sessions (7.9.6)

export interface SessionRow {
  label: string;
  context: ContextKind;
  site: string | null;
  first_at_millis: number;
  last_at_millis: number;
  requests: number;
  jev_calls: number;
  blocked: number;
  would_block: number;
  /** Request that created the session (a login), when it is inside the retention window. */
  issued_by: RequestId | null;
}

export interface SessionListResponse {
  rows: SessionRow[];
}

export interface TimelineRow extends RequestRow {
  /** New values the response taught the session (`trace.response.new_values`); null when the response was not read. */
  learned: number | null;
  entry_passed: boolean;
  issued_session: string | null;
  after_would_block: boolean;
}

export interface SessionTimeline {
  summary: SessionRow;
  rows: TimelineRow[];
  next_cursor: string | null;
}

// ------------------------------------------------------------------ Jev status and statistics (7.9.7)

export type JevHealth = "ok" | "idle" | "degraded" | "down";

export interface JevStatus {
  health: JevHealth;
  window_minutes: number;
  calls: number;
  ok: number;
  failures: Partial<Record<JevFailure, number>>;
  p50_ms: number | null;
  p95_ms: number | null;
  last_ok_at: string | null;
  last_failure: { at: string; failure: JevFailure; site: string | null } | null;
  config: JevConfig | null;
}

export interface JevConfig {
  route: JevRoute;
  endpoint_host: string;
  model: string;
  default_timeout_ms: number;
  prompt: string;
  /** Where the instance's Jev configuration comes from (design agent-model-ui 2.1). Absent before models existed. */
  config_source?: ModelSource;
  /** The console version the instance runs; null when it runs the environment's configuration. */
  config_version?: number | null;
  /** A stable error code when the instance refused the console version it was sent. */
  config_error?: string | null;
}

export interface JevStats {
  since_millis: number;
  until_millis: number;
  calls: number;
  by_conclusion: Partial<Record<JevConclusion, number>>;
  by_failure: Partial<Record<JevFailure, number>>;
  p50_ms: number | null;
  p95_ms: number | null;
  /** Calls per 100 ms bucket, up to and including the timeout bucket. */
  latency_histogram: { bucket_ms: number; counts: number[]; timeout_ms: number };
  /** Calls per 0.1 confidence bucket (ten entries). */
  confidence_histogram: { counts: number[] };
  /**
   * Calls per hour for the stacked bars of the Jev page (docs/06 6.4.6). `allow` and `deny` count
   * the calls Jev answered ALLOW or DENY. `unavailable` is every other call: a timeout, an error,
   * an exhausted call limit, or an UNKNOWN answer, so allow + deny + unavailable equals the calls.
   * Added for the console v4 page; the gateway side fills it from the same window.
   */
  hourly: Array<{ at_millis: number; allow: number; deny: number; unavailable: number }>;
  complete: boolean;
}

// ------------------------------------------------------------------ site configuration

export interface SessionCredential {
  cookie?: string;
  header?: string;
}

/** Per-site overrides of the judging parameters (docs/07 7.6.1). Every field is optional. */
export interface Advanced {
  jev_timeout_ms?: number;
  session_calls_per_minute?: number;
  address_calls_per_minute?: number;
  allow_cache_minutes?: number;
  secret_fields?: string[];
  synonyms?: Array<[string, string]>;
  /** Field kinds declared by hand: the kind of object a field or parameter holds (field-kinds design 3). */
  field_kinds?: FieldKindDeclaration[];
}

/** Route rule (接口名规则, header-routes-design 2): the interface name sits outside the URL path. */
export interface RouteRule {
  /** Exact path, or a prefix ending in `*` (the same syntax as entries and bypass); never ends with `/`. */
  path: string;
  /** One group per segment of the name, joined with `/`. Every location in a group must agree (or the name is unknown). */
  name_from: string[][];
}

/** Object map settings (object-map design 1, 3.5; the console's settings sheet). Shape to be confirmed by the backend. */
export interface LearningSettings {
  /** Off: only hand-declared and confirmed slots apply. */
  auto_learn: boolean;
  /** Tightening changes apply on their own; off sends them to the proposal queue too. */
  auto_tighten: boolean;
  /** Ask the agent about slots the rules cannot decide, with a daily cap. */
  agent: { enabled: boolean; daily_limit: number };
  /** A slot must reach `uses` requests from `sessions` sessions before it is learned. */
  thresholds: { uses: number; sessions: number };
  /** Confirmed slots that turn abnormal are paused automatically. */
  auto_pause: boolean;
  /**
   * What happens to a request over the Jev batch budget on a route learned as usually small (docs/02 2.4): `observe`
   * (the default) forwards it and logs it; `refuse` answers 403. The gateway writes the key only when it refuses.
   */
  over_budget_bodies?: OverBudgetBodies;
}

export type OverBudgetBodies = "observe" | "refuse";

/** Hand declaration of a field's class (field-kinds design 3; the object map's manual entry). */
export interface FieldKindDeclaration {
  /** Field or parameter name; case and `_`, `-` are ignored when matching. */
  field: string;
  /** Class id, e.g. `doctor`. */
  kind: string;
  /** Path patterns the declaration is limited to; omitted means the whole site. */
  in?: string[];
}

/** A class of the object map (`objects.classes`): its id and the name the console shows. */
export interface ObjectClassEntry {
  id: string;
  name: string;
  description?: string;
}

/**
 * A confirmed position (`objects.slots`): the class the judge uses for it. The learning task sets `paused` when it
 * pauses the position: the judge stops using the class, and a save keeps the flag. A confirmation writes a plain entry
 * without it, which restores the position (console design 4.3, 6 C1).
 */
export interface ObjectSlotEntry {
  key: string;
  class: string;
  source: ObjectSource;
  paused?: boolean;
  /** Response position: the identity the response states about the session (docs/07 7.9.15). */
  identity?: ObjectIdentity;
  /** Response position: whose objects it shows (docs/07 7.9.16). */
  tier?: ObjectTier;
  /** Request position: whether normal traffic sends public sources to it. `false` rarely does. */
  accepts_public?: boolean;
  /** How sure the learning is of `tier` or `accepts_public`. Absent counts as `low`. */
  reliability?: ObjectReliability;
}

/**
 * A function of the function table (`objects.functions`): an interface the administrator confirmed. `tier` is `admin`
 * only: a function with no tier is open to every session. The gateway checks the key's spelling; the console checks its shape.
 */
export interface ObjectFunctionEntry {
  /** `METHOD /route-template`, one space between, e.g. `POST /api/admin/export`. */
  key: string;
  source: ObjectSource;
  /** Only `admin`: the function is for administrator sessions. */
  tier?: "admin";
  /** How sure the rules are of the tier. Needs a tier. */
  reliability?: ObjectReliability;
}

/** The state of the function list (docs/07 7.9.20): read in full, over the key limit, or with learning off. */
export type FunctionsStatus = "ok" | "over_limit" | "learning_off";

/** A function of the table with its evidence over the window (`functions`, docs/07 7.9.20). */
export interface FunctionRow {
  key: string;
  source: ObjectSource;
  tier?: "admin";
  reliability?: ObjectReliability;
  ordinary_units: number;
  admin_units: number;
  refused_units: number;
  last_seen: string | null;
  on_entry: boolean;
}

/** A function the learning saw that the table does not name (`candidates`, docs/07 7.9.20). */
export interface FunctionCandidate {
  key: string;
  ordinary_units: number;
  admin_units: number;
  refused_units: number;
  last_seen: string | null;
  requests_24h: number;
  /** Units reach the threshold. The console selects by default the candidates that are suggested and not sensitive. */
  suggested: boolean;
  /** The template holds a word of an operations path (`admin`, `metrics`, `export`, ...). */
  sensitive: boolean;
  on_entry: boolean;
}

/** An administrator proposal the rules make (`proposals`, docs/07 7.9.19). `refused_units` is null without evidence. */
export interface FunctionProposal {
  key: string;
  tier: "admin";
  reliability: ObjectReliability;
  admin_units: number;
  refused_units: number | null;
  last_seen: string | null;
  in_table: boolean;
}

/** The traffic of the last day that neither the table nor the candidates name (`unlearned`, docs/07 7.9.20). */
export interface UnlearnedTraffic {
  requests: number;
  unkeyed_requests: number;
  /** False when the counts are lower bounds. */
  complete: boolean;
  top: Array<{ key: string; requests: number; sample: string }>;
}

/** `GET /api/sites/{name}/objects/functions` (docs/07 7.9.20). */
export interface SiteFunctions {
  status: FunctionsStatus;
  window_days: number;
  threshold_units: number;
  /** Whether the site declares a user identity: its units are users, otherwise sessions. */
  identified: boolean;
  ordinary_units: number;
  admin_units: number;
  functions: FunctionRow[];
  candidates: FunctionCandidate[];
  proposals: FunctionProposal[];
  unlearned: UnlearnedTraffic;
}

/** The body of `POST …/objects/functions/changes`: one batch, each list left out when it holds nothing (docs/07 7.9.20). */
export interface FunctionChanges {
  add?: string[];
  admin?: Array<{ key: string; reliability: ObjectReliability }>;
  open?: string[];
  remove?: string[];
}

/** The identity a response position states about the session (`identity`, docs/07 7.9.15). */
export type ObjectIdentity = "user" | "org" | "role";

/** Whose objects a response position shows (`tier`, docs/07 7.9.16). */
export type ObjectTier = "self" | "org" | "admin" | "public";

/** How sure the learning is of a judgement (`reliability`, docs/07 7.9.16). */
export type ObjectReliability = "high" | "medium" | "low";

/**
 * The object map section (object-map design 1). The learning settings, the classes and the confirmed positions are
 * written by the console: a save writes what the draft holds (console design 4.3).
 */
export interface ObjectsSpec {
  learning?: LearningSettings;
  classes?: ObjectClassEntry[];
  slots?: ObjectSlotEntry[];
  /** The function table: the interfaces the administrator confirmed, each with its source and optional admin tier. */
  functions?: ObjectFunctionEntry[];
  /** Send the functions the table does not list to the judge (docs/07 7.9.18). Needs a table that is not empty. */
  ask_unknown_functions?: boolean;
  /** Routes whose request bodies are usually small (docs/02 2.4). The learning task writes them; the console keeps them. */
  small_bodies?: string[];
}

export interface VisitorActions {
  mode: "preview" | "active";
  diagnostics?: boolean;
  rules: [VisitorRule, ...VisitorRule[]];
}

export interface VisitorRule {
  key: string;
  continuation?: {
    key: string;
    mode: VisitorActions["mode"];
    fields: Array<{ path: string; kind: "string" | "number" | "boolean" }>;
    created: string;
    into: string;
    selection?: { list: string; items: string; chosen: string; into: string };
  };
  route?: string;
  from: {
    entry: string;
    html_sha256: string;
    scripts: Array<{ path: string; sha256: string }>;
  };
  json:
    | { messages: [{ role: Array<"user" | "assistant">; content: "string" }] }
    | { fields: Array<{ path: string; kind: "string" | "number" | "boolean" }> };
}

export interface AuthorizationRule {
  key: string;
  action: "read" | "create" | "update" | "delete" | "export" | "approve" | "grant";
  role?: string;
  tenant?: string;
  object?: string;
  sources?: string[];
  write_fields?: string[];
  deny_response_fields?: string[];
  flow?: {
    name: string;
    from?: string[];
    to?: string;
    bind?: string;
    capture?: string;
    ttl_seconds: number;
  };
}

/** Only presence opts a site in. The gateway fills omitted policy fields. */
export interface BusinessAi {
  evidence_ttl_minutes?: number;
  on_unknown?: OnJevUnavailable;
}

/** One recipe of the takeover section. The console keeps it as it is; only its name is read. */
export interface TakeoverRecipe {
  name: string;
  [member: string]: unknown;
}

/** Recipes for traffic the application encrypts itself, and the stored secrets they name (docs/03 3.2). */
export interface TakeoverSpec {
  recipes: TakeoverRecipe[];
  /** Name in a recipe → id of the stored secret. The text of a secret never reaches the console. */
  secrets?: Record<string, string>;
  /** Where the origin's public keys are, which the gateway stands in for. */
  swap?: Array<{ in: string; key: string; at?: string }>;
  /** The private keys of page scripts, by secret name. */
  page?: Array<{ in: string; key: string }>;
  /** Nothing is opened while true; the site's content still stays away from hosted models. */
  paused?: boolean;
}

export interface SiteSpec {
  takeover?: TakeoverSpec;
  business_ai?: BusinessAi;
  visitor_actions?: VisitorActions;
  authorization?: { rules: AuthorizationRule[] };
  name: string;
  hosts: string[];
  origin: string;
  session: SessionCredential;
  entries: string[];
  bypass?: string[];
  mode?: SiteMode;
  on_jev_unavailable?: OnJevUnavailable;
  /** Absent means allow. */
  on_body_over_limit?: OnBodyOverLimit;
  advanced?: Advanced;
  /** Route rules, in order; the first matching rule names the request (header-routes-design 2). */
  routes?: RouteRule[];
  /** Object map settings (object-map design 1). Hand-declared field kinds are in `advanced.field_kinds`. */
  objects?: ObjectsSpec;
}

export interface EdgeLoad {
  edge: string;
  /** Version the instance has loaded, null while it has none. */
  version: number | null;
  /** Error code when the instance rejected the site (e.g. SITE_CONFIG_ORIGIN_INVALID). */
  error: string | null;
  loaded_at_millis: number | null;
}

export interface SiteSummary {
  name: string;
  hosts: string[];
  origin: string;
  mode: SiteMode;
  version: number;
  updated_at: string;
  /** When the site was created or last switched to observe mode; null in enforce mode. */
  observing_since_millis: number | null;
  /** Lowest version loaded by the online gateways, null when none has loaded the site. */
  loaded_version: number | null;
  edges: EdgeLoad[];
  /** How far the online gateways have loaded `version` (docs/07 7.9.13). */
  rollout: Rollout;
  requests_24h: number;
  blocked_24h: number;
  would_block_24h: number;
  jev_calls_24h: number;
  /** Requests forwarded without a judgement in the last 24 hours (docs/07 7.9.13). */
  unjudged_24h: number;
  /** Jev calls that timed out in the last 24 hours. */
  jev_timeouts_24h: number;
  /** Jev calls refused by the per-session call limit in the last 24 hours. */
  call_limits_24h: number;
  suggestions: number;
}

export interface SiteListResponse {
  sites: SiteSummary[];
}

export interface SiteDetail extends SiteSummary {
  spec: SiteSpec;
  created_at: string;
}

/** `auto_tighten`, `auto_pause` and `auto_body` are written by the learning task and can be undone (docs 5). */
export type ChangeKind =
  | "create"
  | "update"
  | "rollback"
  | "delete"
  | "import"
  | "auto_tighten"
  | "auto_pause"
  | "auto_body";

export interface SiteVersion {
  version: number;
  change: ChangeKind;
  rollback_of: number | null;
  note: string | null;
  changed_at: string;
  /** Full configuration after the change; null for a delete. */
  spec: SiteSpec | null;
}

export interface SiteVersionsResponse {
  versions: SiteVersion[];
}

export interface SiteWriteBody {
  spec: SiteSpec;
  /** Required on update; the server answers 409 VERSION_CONFLICT when it is stale. */
  expected_version?: number;
  note?: string;
  /** The automatic change this save undoes or re-confirms (console design 6 A3). */
  object_event?: string;
}

export interface SiteRollbackBody {
  to_version: number;
  expected_version: number;
  note?: string;
}

export type ValidateResult =
  | { valid: true }
  | { valid: false; error: string; field?: string; reason?: string };

// ------------------------------------------------------------------ impact preview (7.9.10)

export type ImpactKind =
  | "no_session_to_entry"
  | "entry_to_no_session"
  | "judged_to_bypass"
  | "bypass_to_judged"
  | "would_block_to_blocked"
  | "blocked_to_would_block"
  | "jev_timeout"
  | "call_limit"
  | "cache"
  | "secret_fields"
  | "api_split"
  | "entry_unreachable"
  | "new_fast_allow"
  | "back_to_jev"
  | "cache_by_api";

export interface ImpactChange {
  kind: ImpactKind;
  count: number;
  /** Requests among `count` that were "would block" (judged_to_bypass, bypass_to_judged). */
  would_block?: number;
  /** Method, path and count of the biggest contributors. */
  top?: Array<[string, string, number]>;
  sample?: RequestId;
  detail?: Record<string, unknown>;
}

export type ImpactWarning =
  | "BUSINESS_AI_CHANGED"
  | "SESSION_CHANGED"
  | "HOSTS_CHANGED"
  | "SYNONYMS_CHANGED"
  | "CACHE_RAISED"
  | "INTERFACE_UNVERIFIED";

export interface ImpactPreview {
  window_hours: number;
  rows: number;
  groups: number;
  complete: boolean;
  changes: ImpactChange[];
  /** 24 h hits of every entry and bypass rule of the draft. */
  patterns: { entries: Record<string, number>; bypass: Record<string, number> };
  warnings: ImpactWarning[];
}

// ------------------------------------------------------------------ insights (7.9.11)

export type SuggestionKind =
  | "entry_candidate"
  | "bypass_candidate"
  | "upload_candidate"
  | "raise_jev_timeout"
  | "raise_call_limit"
  | "secret_field_candidate"
  | "hot_would_block"
  | "object_proposals"
  | "route_rule_candidate";

/** A change to the configuration that applying a suggestion makes. */
export interface SuggestionAction {
  /** `exact` or `prefix` options of the same suggestion. */
  label?: "exact" | "prefix";
  add_entry?: string;
  add_bypass?: string;
  add_secret_field?: string;
  /** Route rule to add (`route_rule_candidate`, docs 5). */
  add_route?: RouteRule;
  set_advanced?: Advanced;
  /** Requests of the window this rule would match. */
  matches?: number;
}

export interface Suggestion {
  id: string;
  kind: SuggestionKind;
  method: string | null;
  path: string | null;
  count: number;
  /** Example request. */
  sample: RequestId | null;
  /** One or more alternatives; empty for `hot_would_block`. */
  actions: SuggestionAction[];
  reason: string;
  /**
   * Figures the card of `object_proposals` and `route_rule_candidate` can show (the console falls back to the
   * count alone when they are absent). Same shape as `ImpactChange.detail`.
   */
  detail?: Record<string, unknown>;
}

export interface Readiness {
  observing_since_millis: number | null;
  /** "Would block" requests of the window by decision path. */
  would_block: Partial<Record<DecisionPath, number>>;
  open_suggestions: number;
  jev_health: JevHealth;
  jev_p95_ms: number | null;
  jev_timeout_ratio: number | null;
  /** Requests whose values were attempts to act on another user's object (7.4.7). */
  attempts: number;
  /** The function table's part, when the table guards something (docs/07 7.9.11); null otherwise. */
  functions: ReadinessFunctions | null;
  on_jev_unavailable: OnJevUnavailable;
}

/** The function table in the readiness check (docs/07 7.9.11). `unknown` is null when the site does not ask. */
export interface ReadinessFunctions {
  /** Requests by a session that is no administrator for an administrator's function. */
  attempts: number;
  /** Requests for a function the table does not list. */
  unknown: number | null;
}

export interface Insights {
  window_hours: number;
  suggestions: Suggestion[];
  readiness: Readiness | null;
  complete: boolean;
}

export interface Evidence {
  window_hours: number;
  jev: {
    calls: number;
    p50_ms: number | null;
    p95_ms: number | null;
    p99_ms: number | null;
    timeouts: number;
    timeout_ms_used: number;
  };
  call_limit: {
    session_peak: number;
    address_peak: number;
    session_hits: number;
    address_hits: number;
  };
  cache: { cached_allows: number };
  /** Jev latency, calls per 100 ms bucket. */
  histogram: number[];
  histogram_bucket_ms: number;
}

// ------------------------------------------------------------------ system (7.9.8)

export interface EdgeStatus {
  edge: string;
  online: boolean;
  started_at: string;
  seen_at: string;
  build: string;
  listen: string;
  tls: boolean;
  sessions: number;
  queue: number;
  written: number;
  dropped: number;
  /** Bypass rows dropped under queue pressure (docs/07 7.7.4). */
  dropped_bypass: number;
  write_errors: number;
  /** Loss history: merged minutes with lost records, the newest 50 (docs/07 7.7.4). */
  gaps: LogGap[];
  /** Per site: the version it loaded, or the error code that made it refuse the site. */
  sites: Record<string, { version?: number; error?: string; loaded_at_millis?: number }>;
  jev: JevConfig;
}

export interface Partition {
  name: string;
  rows: number;
  bytes: number;
}

/** One loss window of a gateway: consecutive minutes with lost records, merged (docs/07 7.7.4). */
export interface LogGap {
  from_ms: number;
  to_ms: number;
  dropped: number;
  dropped_bypass: number;
  write_errors: number;
}

export interface FixedParams {
  seen_max: number;
  sources_max: number;
  recent_max: number;
  idle_hours: number;
  sessions_max: number;
  long_value_chars: number;
  state_bytes_max: number;
  request_body_max: number;
  response_parse_max: number;
}

export interface SystemInfo {
  control_build: string;
  postgres: string;
  edges: EdgeStatus[];
  storage: {
    retention_days: number;
    earliest_millis: number | null;
    partitions: Partition[];
  };
  params: {
    site_overridable: Required<
      Pick<
        Advanced,
        | "jev_timeout_ms"
        | "session_calls_per_minute"
        | "address_calls_per_minute"
        | "allow_cache_minutes"
      >
    > & {
      secret_fields: string[];
      synonyms: Array<[string, string]>;
    };
    fixed: FixedParams;
  };
}

// ------------------------------------------------------------------ models (系统 · 模型; design agent-model-ui 2, 5.1)

/** Which configuration is in use: the console's saved version, or the environment the gateways read. */
export type ModelSource = "console" | "env";
/** The learning agent's provider: the Vercel AI Gateway (OpenAI-compatible) or any OpenAI-compatible address. */
export type AgentProvider = "gateway" | "custom";
/** A failure code of a call or a test: a JEV_* code, or `dns`, `tls`, `answer_invalid` (design 7). */
export type ModelFailure = string;
export type ModelKind = "jev" | "agent";

/** The key is write-only: the API says whether one is set, its last four characters and when it changed. */
export interface ModelKey {
  set: boolean;
  last4: string | null;
  updated_at: string | null;
  /** The learning agent uses Jev's key. Always false for the Jev group. */
  shared_with_jev: boolean;
}

/** One online gateway and the Jev configuration it loaded. Only online gateways are listed. */
export interface ModelLoad {
  edge: string;
  online: boolean;
  /** `console` or `env`; null while the gateway has nothing loaded. */
  source: ModelSource | null;
  /** The console version the gateway runs; null for the environment or when nothing is loaded. */
  version: number | null;
  /** A stable error code when the gateway refused the version it was sent (e.g. the key cannot be read). */
  error: string | null;
}

/** The Jev values a form sends. A preset route takes its address and model from the route. */
export interface JevModelValues {
  route: JevRoute;
  endpoint: string | null;
  model: string | null;
  timeout_ms: number;
}

/** The learning agent's values a form sends. */
export interface AgentModelValues {
  provider: AgentProvider;
  endpoint: string;
  model: string | null;
  timeout_ms: number;
  share_key_with_jev: boolean;
}

export type ModelValues = JevModelValues | AgentModelValues;

/** The Jev group. Fields that need a gateway or a saved version are null while nothing provides them. */
export interface JevModelsState {
  /** A key is in place: saved in the console, or in the environment of an online gateway. */
  configured: boolean;
  /** `console` while the console holds a configuration, `env` while the gateways read the environment, null when neither. */
  source: ModelSource | null;
  /** The console's version counter: 0 before the first save. It keeps its number when the environment takes over. */
  version: number;
  /** When the last version was saved. */
  updated_at: string | null;
  /** The saved route, or the one an online gateway reports from its environment. */
  route: JevRoute | null;
  /** The saved address; null for a preset route, or while the gateways read their environment. */
  endpoint: string | null;
  /** The host an online gateway reports, given while the gateways read their environment. */
  endpoint_host: string | null;
  model: string | null;
  timeout_ms: number | null;
  key: ModelKey;
  /** The environment variable the gateways read the key from, by name only. */
  key_env: string | null;
  /** Whether an online gateway's environment holds a usable configuration. */
  env_available: boolean;
  /** Environment variables that the console configuration overrides (names only, never values). */
  env_overridden: string[];
  loaded: ModelLoad[];
  impact: {
    /** Every site: all of them judge through Jev. */
    sites: number;
    /** Sites in enforce mode whose requests are refused when Jev fails. */
    fail_closed: string[];
  };
  /** The Jev calls of the health window. */
  usage: { window_minutes: number; calls: number; failed: number; p95_ms: number | null };
}

/** The learning agent's group. */
export interface AgentModelsState extends AgentModelValues {
  configured: boolean;
  /** `console` once something has been saved; null before that. */
  source: "console" | null;
  /** The console's version counter: 0 before the first save. */
  version: number;
  updated_at: string | null;
  key: ModelKey;
  /** The failure of each of the latest five calls, newest first; null for an answer. Empty before any call. */
  recent_failures: (ModelFailure | null)[];
  /** The learning agent's calls today, counted in UTC. */
  usage: AgentUsage;
  /** The sites with the agent on, and the sites that asked it today, by name. */
  sites: AgentSiteUsage[];
}

/** The learning agent's calls on one day. */
export interface AgentUsage {
  window: "today";
  calls: number;
  /** Calls that gave an accepted answer. */
  ok: number;
  failed: number;
  /** The failure most of the failed calls ended with. */
  top_failure: ModelFailure | null;
  /** The sites that have the agent on. */
  enabled_sites: number;
}

/** One site's learning agent use: today's questions against its daily limit. */
export interface AgentSiteUsage {
  site: string;
  enabled: boolean;
  used: number;
  limit: number;
  failed: number;
  /** When the site's latest question was asked, on any day. */
  last_call_at: string | null;
  /** The days in a row before today on which the site used its whole limit, at most a week: 7 may be longer. */
  full_days: number;
}

/** `GET /api/system/models`. */
export interface ModelsState {
  jev: JevModelsState;
  agent: AgentModelsState;
}

/** A save's answer: the group and the version it now has. The page reads the group again for the rest. */
export interface SavedModel {
  group: ModelKind;
  version: number;
}

/** A save: the form's values, the key only when it is replaced, and the version the form was read at. */
export type ModelWrite<V extends ModelValues> = V & {
  /** Omitted or null keeps the saved key; a string replaces it. */
  key?: string | null;
  /** The version the page was read at: 0 before the first save. */
  expected_version: number;
  /** Empty means no note. */
  note: string;
  /** Whether this exact configuration tested successfully before it was saved. Recorded, not enforced. */
  tested: boolean;
};

/** A test: the form's values; without a key, the saved one is used. */
export type ModelTestBody = Partial<ModelValues> & { key?: string | null };

/** The outcome of a test call. The server keeps no time for it; the page records when the answer arrived. */
export interface ModelTestResult {
  ok: boolean;
  latency_ms: number;
  /** The HTTP status the model service answered with; null when it did not answer. */
  status: number | null;
  failure: ModelFailure | null;
  /** The start of the error body the model service returned: at most 300 characters, untrusted text. */
  detail: string | null;
  answer_valid: boolean | null;
  /** A short reason made by the server when the answer did not parse. It is not model output. */
  answer_reason: string | null;
}

/** One changed field of a saved version. Values are the strings the history keeps; a key shows its last four. */
export interface ModelChange {
  field: string;
  old: string;
  new: string;
}

/** A saved version's settings as the history stores them: the JSON of the core's config, without the key. */
export type ModelWireConfig = Record<string, string | number | boolean | null>;

/** One saved version as the API sends it, newest first. */
export interface ModelVersionWire {
  version: number;
  at: string | null;
  /** `save`, or `revert_to_env` for the Jev group given back to the environment. */
  change: "save" | "revert_to_env";
  /** The settings of that version, without the key, as JSON: a timeout is a number, a share flag a boolean. */
  config: ModelWireConfig;
  changes: ModelChange[];
  /** Null when the note is empty. */
  note: string | null;
  tested: boolean;
  /** `replaced`, `cleared`, or null when the key was kept. The page reads the key change from `changes`. */
  key_change?: string | null;
  /** The last four characters of a key this version set; null when it set none. */
  key_last4?: string | null;
}

// ------------------------------------------------------------------ import (7.9.9)

export interface ImportResult {
  imported: number;
  skipped: number;
  errors: number;
  /** Line numbers of the first 20 rows that could not be read. */
  error_lines: number[];
  /** Rows dated outside the stored window (docs/07 7.9.9): not stored and not counted as errors. */
  out_of_range?: number;
}

// ------------------------------------------------------------------ errors and session

export interface SessionState {
  authenticated: boolean;
}

// ------------------------------------------------------------------ Status and rollout (7.9.13)

export type GatewayLight = "ok" | "warn" | "down";

/** One line of the gateway problem list. `kind` says what is wrong; the other fields say where. */
export type GatewayProblem =
  | { kind: "site_load_failed"; edge: string; site: string; error: string }
  | {
      kind: "version_behind";
      edge: string;
      site: string;
      expected: number;
      loaded: number;
      saved_at_millis: number;
    }
  | {
      kind: "log_gap";
      edge: string;
      from_ms: number;
      to_ms: number;
      dropped: number;
      dropped_bypass: number;
      write_errors: number;
    }
  | { kind: "queue_pressure"; edge: string; queue: number; capacity: number }
  | { kind: "partition_missing"; days_ahead: number }
  | { kind: "heartbeat_late"; edge: string }
  | {
      kind: "jev_config_not_loaded";
      edge: string;
      /** The console version the gateway should run. */
      wanted: number;
      /** The version it runs; null when it runs none from the console. */
      loaded: number | null;
      error: string | null;
      saved_at_millis: number;
    }
  | { kind: "edge_offline"; edge: string; last_seen_ms: number; loaded: Record<string, number> };

/** GET /api/status: the top bar lights and the overview's attention list (every 15 seconds). */
export interface StatusResponse {
  gateway: {
    light: GatewayLight;
    /** `total` counts every instance that sent a heartbeat in the last day; `online` those in the last 30 s. */
    edges: { online: number; total: number };
    problems: GatewayProblem[];
  };
  jev: Omit<JevStatus, "config">;
}

export interface EdgeRollout {
  edge: string;
  online: boolean;
  loaded_version: number | null;
  /** An error code (for example SITE_CONFIG_ORIGIN_INVALID), or null. */
  error: string | null;
}

/** How far the online gateways have loaded a site's current version (docs/07 7.9.13). */
export interface Rollout {
  version: number;
  edges_online: number;
  edges_loaded: number;
  edges: EdgeRollout[];
}

// ------------------------------------------------------------------ 对象表（接口）
// The objects endpoints (console design 6). Times follow the file's rule: RFC 3339 UTC strings, and `*_millis` for
// Unix milliseconds. The shapes follow console design 6; a field the backend has not shipped yet is still typed here,
// and the backend's batches say which endpoint starts to fill it.

/** Learning state of a position (object-map design 1). */
export type ObjectState =
  | "pending"
  | "proposed"
  | "confirmed"
  | "ambiguous"
  | "suspended"
  | "retired";

/** Where a class or a position's class came from: a hand declaration, a rule, or the agent. */
export type ObjectSource = "admin" | "rule" | "agent";

/** The side of a request a position sits on. */
export type ObjectSide = "request" | "response";

/** Query of `GET /api/sites/{name}/objects`; the server filters the slots and counts the whole map. */
export type ObjectsFilter = {
  state?: ObjectState;
  class?: string;
  q?: string;
  source?: ObjectSource;
  agent?: ObjectAgentFilter;
};

/** The agent's filters of the position table, offered with the agent on (console design 3.5). */
export type ObjectAgentFilter = "waiting" | "failed";

export interface ObjectCounts {
  classes: number;
  pending: number;
  proposed: number;
  confirmed: number;
  ambiguous: number;
  suspended: number;
}

export interface ObjectClass {
  /** Stable id, e.g. `doctor`; a rename changes the name only. */
  id: string;
  name: string;
  description: string;
  origin: ObjectSource;
  /** Sibling fields the class is usually seen with, e.g. `name`, `title`. */
  fields: string[];
  slot_count: number;
  uses_24h: number;
  /** Route templates the class is used in, e.g. `/doctor/{id}`. */
  routes: string[];
  /** Positions of the class that are paused; the class list marks them with ▲ (console design 3.2). Read as 0 when absent. */
  suspended_count?: number;
}

/** The name rule that named a class from a position: the same words the judge uses (console design 6 B). */
export type NameReasonCode = "field_name" | "parent_name" | "endpoint_name" | "route_word";

/** The evidence of an automatic change or a pause (console design 6 C2). Only the fields its code names are set. */
export type ObjectReasonCode = "evidence_drift" | "origin_4xx_rise" | "jev_deny_rise" | "split";

export interface ObjectReason {
  code: ObjectReasonCode;
  /** The days of evidence the reason counts over. Each field the gateway does not send is absent, not null. */
  days?: number | null;
  /** Before and after the change: shares from 0 to 1 for evidence drift, counts for the others. */
  before?: number | null;
  after?: number | null;
  /** The status counted by origin_4xx_rise: 403 or 404. */
  status?: number | null;
  total?: number | null;
  hits?: number | null;
  /** The position the evidence moved to, and the one it was before (evidence drift). */
  key?: string | null;
  key_before?: string | null;
  /** The two classes a split took apart. */
  classes?: string[] | null;
}

/** One row of the position table. */
export interface ObjectSlotRow {
  id: string;
  side: ObjectSide;
  /** The position, e.g. `GET /api/appointments [].doc_id` or `GET /doctor/{id} path[1]`. */
  key: string;
  /** Class id, or null while the position has none. */
  class: string | null;
  state: ObjectState;
  source: ObjectSource;
  /** One line of evidence, e.g. `流向 87% · 23 会话 · 0 拒绝`. */
  basis: string;
  /** RFC 3339 UTC, or null when the position was never seen. */
  last_seen: string | null;
  /** The proposal was ignored: the position stays listed, and the learning task does not propose it again. */
  dismissed: boolean;
  /** Whether the saved configuration still has this position's entry, so the judge still uses it (console design 6 D). */
  in_effect: boolean;
  /** The learning agent's status of a learned request position, or null when it has none. */
  agent_status: ObjectAgentStatus | null;
  /** Only while the position is suspended (state `suspended`); null otherwise. */
  suspension: ObjectSuspension | null;
  /** A declared identity position: the identity it states (docs/07 7.9.15). Absent otherwise. */
  identity?: ObjectIdentity;
  /** A declared response position: whose objects it shows (docs/07 7.9.16). Absent otherwise. */
  tier?: ObjectTier;
  /** A declared request position: whether it takes public sources. Absent otherwise. */
  accepts_public?: boolean;
  /** How sure the learning is of the judgement the position carries. Absent when it carries none. */
  reliability?: ObjectReliability;
}

/** A request position whose acceptance the rules leave open (`public_shares`, docs/07 7.9.16, LQ-9): the share of its
 *  use that came from public sources, which the administrator decides by hand in the configuration. */
export interface ObjectPublicShare {
  /** The declared position's id. */
  id: string;
  key: string;
  /** The share of the judged votes, in thousandths, whose values came from public positions only. */
  public_per_mille: number;
  /** The share of the judged votes, in thousandths, with a value at a position still awaiting its kind. */
  pending_per_mille: number;
  /** The votes the share rests on. */
  votes: number;
  /** The distinct units among them. */
  sessions: number;
  /** RFC 3339 UTC of the last evidence, or null. */
  last_seen: string | null;
}

/** A proposal waiting for an administrator (`judgements`, docs/07 7.9.16): the judgement the rules give a declared position. */
export interface ObjectJudgementBase {
  /** The declared position's id, which the confirm and dismiss actions take. */
  id: string;
  key: string;
  /** How sure the rules are. Only `medium` and `high` are proposed. */
  reliability: ObjectReliability;
  /** RFC 3339 UTC of the last evidence, or null. */
  last_seen: string | null;
}

/** A request position's proposal: whether normal traffic sends public sources to it, and what the rules counted. */
export interface ObjectAcceptanceJudgement extends ObjectJudgementBase {
  accepts_public: boolean;
  /** Votes counted (one per session per day). */
  votes: number;
  sessions: number;
  /** The share of the votes sent from public positions, in thousandths. */
  public_per_mille: number;
}

/** A response position's proposal: whose objects it shows, and what the rules counted. */
export interface ObjectTierJudgement extends ObjectJudgementBase {
  tier: ObjectTier;
  /** The units (sessions, or users when the site declares identity) the judgement counts. */
  units: number;
  /** The distinct values among them. */
  seen_values: number;
  /** The share of values, in thousandths, that agree with the tier. */
  agreement_per_mille: number;
  /** Organisation evidence, for a site that declares an organisation identity: the organisations counted. */
  orgs?: number;
  /** The share, in thousandths, of pairs of units of one organisation whose values intersect. */
  intra_org_per_mille?: number;
  /** The share, in thousandths, of values that units of two organisations or more saw. */
  cross_org_per_mille?: number;
}

export type ObjectJudgement = ObjectAcceptanceJudgement | ObjectTierJudgement;

/** The body of a confirmation: the judgement the administrator saw, which must be the proposal's own. */
export type ObjectJudgementConfirmation =
  | { accepts_public: boolean; reliability: ObjectReliability }
  | { tier: ObjectTier; reliability: ObjectReliability };

/** Why a position is paused, and what the judge does with it now (console design 3.2, 6 D). */
export interface ObjectSuspension {
  /** RFC 3339 UTC: when it was paused. */
  at: string;
  /** Paused by the learning task (true) or by an administrator (false). */
  auto: boolean;
  version: number | null;
  event_id: string | null;
  reason: ObjectReason | null;
  /** The confirmed entry before the pause. Its judgement comes back with a restore; absent when it carried none. */
  previous: {
    class: string | null;
    source: ObjectSource;
    identity?: ObjectIdentity;
    tier?: ObjectTier;
    accepts_public?: boolean;
    reliability?: ObjectReliability;
    confirmed_at: string | null;
    confirmed_by: string | null;
  } | null;
  /** What name inference gives now. `kind` is null and `basis` `none` when no name is left. */
  fallback: { kind: string | null; basis: NameReasonCode | "none"; word: string | null };
  /** The classes the position's values belong to now, by share (0 to 1). */
  evidence_now: Array<{ class: string; share: number }>;
  acknowledged: boolean;
}

/** A position's entry in the configuration: a field declaration (`advanced.field_kinds`) or an object slot. */
export type ObjectConfigEntry = FieldKindDeclaration | ObjectSlotEntry;

export type ObjectEventKind = "auto_tighten" | "auto_pause" | "anomaly";

export type ObjectEventStatus = "open" | "acknowledged" | "undone" | "superseded";

/** One automatic change or anomaly of the learning task (console design 2.3, 6 C2). */
export interface ObjectEvent {
  id: string;
  kind: ObjectEventKind;
  /** RFC 3339 UTC: the learning pass that made it. */
  at: string;
  /** The version the change made; null for an anomaly, which changes nothing. */
  version: number | null;
  slot_id: string | null;
  key: string;
  side: ObjectSide;
  /** The class and the entry before the change; null when there was none. */
  before: { class: string | null; entry: ObjectConfigEntry | null } | null;
  /** The class and the entry after the change. A pause keeps its entry, which then carries `paused: true`. */
  after: { class: string | null; entry: ObjectConfigEntry | null } | null;
  reason: ObjectReason | null;
  impact: ImpactChange[];
  /** Sample request ids, at most three. */
  examples: RequestId[];
  status: ObjectEventStatus;
  handled: { by: string; at: string; version: number | null } | null;
  /** The note of the version the change made, as the history shows it. */
  note: string | null;
}

/** `GET /api/sites/{name}/objects/events`: the events of the window, newest first. */
export interface ObjectEventsResponse {
  events: ObjectEvent[];
}

/** Query of `GET /api/sites/{name}/objects/events`: open or all events, one kind, and the days they span. */
export type ObjectEventsFilter = {
  status?: "open" | "all";
  kind?: ObjectEventKind;
  days?: number;
};

/** What the gateway runs now, so the console says what is in effect; a false flag is a part it does not run yet. */
export interface ObjectFeatures {
  auto_tighten: boolean;
  auto_pause: boolean;
  path_confirm: boolean;
}

/** When the learning task last ran, and how often it tightened or paused in the last 7 days. */
/** `GET /api/sites/{name}/objects`: counts of the whole map, the classes, and the slots the filter matches. */
export interface ObjectsResponse {
  counts: ObjectCounts;
  /** False when no model is configured: the agent switch of the learning settings is then greyed out. */
  agent_configured: boolean;
  classes: ObjectClass[];
  /** Whether the site declares a user identity, so its units are users and not sessions (LQ-7). */
  identified: boolean;
  slots: ObjectSlotRow[];
  /** The judgements the rules propose for declared positions and no administrator has answered yet (docs/07 7.9.16). */
  judgements: ObjectJudgement[];
  /** The request positions whose acceptance the rules leave open, with the share they counted (docs/07 7.9.16, LQ-9). */
  public_shares: ObjectPublicShare[];
  /** The automatic changes of the last 30 days, newest first; the banner and the list show the open ones. */
  events: ObjectEvent[];
  features: ObjectFeatures;
  /** The learning task: the last run, the next one, and the agent's day and waiting positions (console design 5.2). */
  learning_run: ObjectLearningState;
  /** When a learning pass last ran, and the automatic changes of the last week (console design 2.1). */
  learning_status: ObjectLearningStatus;
  /** Whether the model's last call gave an answer: `ok`, `failing`, or `unknown`. */
  agent_health: ObjectAgentHealth;
}

export type ObjectAgentHealth = "ok" | "failing" | "unknown";

/** The learning task's automatic changes as the learning settings show them (console design 2.1). */
export interface ObjectLearningStatus {
  /** RFC 3339 UTC of the last pass, or null when no pass has run yet. */
  last_pass_at: string | null;
  /** Automatic tightenings of the last seven days, counted over the last 20 automatic versions. */
  auto_tighten_7d: number;
  /** Automatic pauses of the last seven days, counted over the same versions. */
  auto_pause_7d: number;
}

/** The learning task as the status bar shows it (console design 3.2). */
export interface ObjectLearningState {
  last: ObjectRun | null;
  /** RFC 3339 UTC: the next scheduled run, or null when automatic learning is off. */
  next_at: string | null;
  running: boolean;
  agent_today: { used: number; limit: number };
  /** Positions waiting for the agent. */
  agent_waiting: number;
  /** Positions whose latest call gave no usable answer. */
  agent_failed: number;
}

/** One learning run of a site (console design 3.3). */
export interface ObjectRun {
  id: number;
  /** RFC 3339 UTC. */
  at: string;
  trigger: "scheduled" | "manual";
  duration_ms: number | null;
  proposals: number;
  tightened: number;
  paused: number;
  agent: { asked: number; answered: number; failed: number; skipped: number };
  /** The run's failure, as the server words it; null for a run that finished. */
  error: string | null;
}

/** One question the agent was asked in a run: its answer, and the position it was about. */
export interface ObjectRunCall extends ObjectAgent {
  id: number;
  /** The position's key. */
  key: string;
  /** The console's id of the position, when the site keeps one. */
  position: string | null;
  votes: number;
  latency_ms: number;
}

/** `GET …/objects/runs/{id}`: the run and its calls. */
export interface ObjectRunDetail extends ObjectRun {
  calls: ObjectRunCall[];
}

/** `GET …/objects/runs`: the newest runs of a site. */
export interface ObjectRunsResponse {
  runs: ObjectRun[];
}

/** `GET …/objects/agent-sample`: the question for one waiting position, as the agent gets it. Never values. */
export type ObjectAgentInput = unknown;

/** Where a position's values travel: the other end of each flow, with its share and evidence. */
export interface ObjectFlow {
  /** The position at the other end, e.g. `GET /doctor/{id} path[1]`. */
  key: string;
  side: ObjectSide;
  /** Share of the position's uses that go this way, 0 to 1. */
  share: number;
  uses: number;
  sessions: number;
  jev_allow: number;
  jev_deny: number;
  /** Method and route template at the other end, for the link to the request list. */
  method: string;
  route: string;
}

/** A composite value split into parts (later PR; the section shows only when present). */
export interface ObjectFormat {
  /** e.g. `按 # 拆成 3 段（98% 的值符合）`. */
  summary: string;
  /** One line per part. */
  parts: string[];
  /** What happens to values that do not fit, e.g. `不符合格式的 2% 整体交给 Jev`. */
  rest: string | null;
}

/** The learning agent's status for a position (console design 5.2). */
export type ObjectAgentStatus = "queued" | "skipped_budget" | "answered" | "failed";

/** A class the agent proposed that does not exist yet. */
export interface ObjectNewClass {
  id: string;
  name: string;
  description: string;
}

/**
 * The learning agent's answer and state for a position. The reason and the new class's words are model output and
 * are rendered as text only.
 */
export interface ObjectAgent {
  status: ObjectAgentStatus;
  /** RFC 3339 UTC: when the agent was last asked, or null. */
  asked_at: string | null;
  /** The model's name, or null when no call was made. Never the key. */
  model: string | null;
  attempts: number;
  /** A class id, `new`, `ambiguous`, or null when there is no answer. */
  choice: string | null;
  new_class: ObjectNewClass | null;
  /** 0 to 1, or null when there is no answer. */
  confidence: number | null;
  /** The evidence the answer cites, e.g. `f1`, `endpoint_shape`. */
  cites: string[];
  reason: string | null;
  /** The class the rules gave, when they disagreed with the answer. */
  rule_choice: string | null;
  /** Why no answer was usable, e.g. `timeout`, `not_json`; null when there was an answer. */
  failure: string | null;
  /** The question as the agent was given it: positions, flows and candidates, no values. */
  input: unknown;
}

export interface ObjectHistoryEntry {
  /** RFC 3339 UTC. */
  at: string;
  /** e.g. `规则提议`, `证据更新`. */
  text: string;
}

/** `GET /api/sites/{name}/objects/slots/{id}`: the drawer of one position. Never contains values. */
export interface ObjectSlotDetail extends ObjectSlotRow {
  /** Flows of the values: request positions for a response position, response positions for a request one. */
  flows_in: ObjectFlow[];
  /** Sample request ids, at most three. */
  examples: RequestId[];
  /** Response structure: field paths and types only. */
  shape: ResponseShapeField[];
  /** Only when the position takes a composite value (later PR). */
  format?: ObjectFormat;
  /** Only when the class depends on a condition (later PR), e.g. `由 query.by 决定：id 为患者`. */
  condition?: string;
  /** The learning agent's answer and state, when it was asked about this position or is waiting for it. */
  agent: ObjectAgent | null;
  history: ObjectHistoryEntry[];
  /** Effects of confirming the proposal, in the impact preview's shape. */
  impact: ImpactChange[];
  /** False when the window held more decisions than it reads, so the counts may be low. */
  impact_complete: boolean;
  /** False when the action's impact is not estimated yet: a field position's. */
  impact_estimated: boolean;
}

/** A candidate of the cold start: one named position and the class the rules read from it (console design 6 B). */
export interface BootstrapCandidate {
  /** Stable within one response. */
  id: string;
  /** Position key, e.g. `GET /doctor/{id} path[1]`. */
  key: string;
  side: ObjectSide;
  /** Proposed class id, e.g. `doctor`. */
  kind: string;
  /** Proposed name in words, e.g. `医生`. Null while the map has no class for `kind` yet: the kind stands in for it. */
  name: string | null;
  reason: { code: NameReasonCode; word: string | null; field: string | null };
  /** Requests and sessions of the position in the window. */
  uses: number;
  sessions: number;
  /** Why the candidate needs a look, e.g. the name is an abbreviation; null when it is clear. */
  note: string | null;
  /** The kind the votes of the same batch give instead of `kind`, when more than a tenth of the comparable votes
   *  dispute it; null when they do not. */
  conflict: string | null;
}

/** `GET /api/sites/{name}/objects/bootstrap`: the candidates from the last `window_hours` of requests. */
export interface BootstrapResponse {
  window_hours: number;
  /** The decision records of the site in the window: tells "no traffic" from "no candidates". */
  records: number;
  candidates: BootstrapCandidate[];
}
