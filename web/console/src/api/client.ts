// Fetch wrapper for the control-plane API (docs/07 7.9). Errors carry the server's code and the
// field it names; codes are turned into text by lib/vocab.ts, never shown raw as data.

import type {
  BootstrapResponse,
  Evidence,
  ImpactPreview,
  ImportResult,
  Insights,
  JevPrompt,
  JevStats,
  JevStatus,
  JevModelsState,
  JevModelValues,
  AgentModelValues,
  SavedModel,
  LookupResponse,
  ModelKind,
  ModelsState,
  ModelTestBody,
  ModelTestResult,
  ModelVersionWire,
  ModelWrite,
  ObjectAgentInput,
  ObjectEventsFilter,
  ObjectEventsResponse,
  ObjectJudgementConfirmation,
  ObjectRunDetail,
  ObjectRunsResponse,
  FunctionChanges,
  ObjectsFilter,
  ObjectSlotDetail,
  ObjectsResponse,
  RequestCounts,
  RequestDetail,
  RequestListResponse,
  SessionListResponse,
  SessionState,
  SessionTimeline,
  SiteDetail,
  SiteFunctions,
  SiteListResponse,
  SiteRollbackBody,
  SiteSpec,
  SiteVersionsResponse,
  SiteWriteBody,
  StatsSummary,
  StatusResponse,
  SystemInfo,
  Timeseries,
  ValidateResult,
} from "./types.ts";
import { modelValuesFromWire } from "../lib/model-form.ts";

export class ApiError extends Error {
  readonly status: number;
  readonly code: string | undefined;
  readonly field: string | undefined;
  /** Why the field is refused, when the gateway names a reason (`function_tier_unsupported`). */
  readonly reason: string | undefined;
  readonly currentVersion: number | undefined;

  constructor(
    status: number,
    body: { error?: string; field?: string; reason?: string; current_version?: number },
  ) {
    super(body.error ?? `HTTP ${status}`);
    this.name = "ApiError";
    this.status = status;
    this.code = body.error;
    this.field = body.field;
    this.reason = body.reason;
    this.currentVersion = body.current_version;
  }
}

type Listener = () => void;
const unauthorizedListeners = new Set<Listener>();

/** Called on every 401 so the shell can ask for the password without leaving the page. */
export function onUnauthorized(listener: Listener): () => void {
  unauthorizedListeners.add(listener);
  return () => {
    unauthorizedListeners.delete(listener);
  };
}

/**
 * `answers` lists the statuses that are a normal reply to this call rather than a failure. Such a
 * reply is returned as its body, and it does not open the sign-in dialog.
 */
async function call<T>(
  method: string,
  path: string,
  body?: string,
  contentType?: string,
  answers: readonly number[] = [],
  signal?: AbortSignal,
): Promise<T> {
  const headers: Record<string, string> = {};
  if (contentType) headers["Content-Type"] = contentType;
  const response = await fetch(`/api${path}`, {
    method,
    headers,
    body,
    credentials: "same-origin",
    cache: "no-store",
    signal,
  });
  const answered = answers.includes(response.status);
  if (response.status === 401 && !answered) {
    for (const listener of unauthorizedListeners) listener();
  }
  if (!response.ok && !answered) {
    let parsed: { error?: string; field?: string; reason?: string; current_version?: number } = {};
    try {
      parsed = (await response.json()) as typeof parsed;
    } catch {
      parsed = { error: response.status >= 500 ? "INTERNAL" : `HTTP_${response.status}` };
    }
    throw new ApiError(response.status, parsed);
  }
  if (response.status === 204) return undefined as T;
  return (await response.json()) as T;
}

const get = <T>(path: string) => call<T>("GET", path);
const post = <T>(path: string, json?: unknown) =>
  call<T>("POST", path, json === undefined ? undefined : JSON.stringify(json), "application/json");
const put = <T>(path: string, json: unknown) =>
  call<T>("PUT", path, JSON.stringify(json), "application/json");
const del = <T>(path: string) => call<T>("DELETE", path);

const name = (site: string) => encodeURIComponent(site);

export const api = {
  // 401 with {"authenticated": false} is the answer for a visitor who is not signed in, not a failure:
  // the root guard reads it and sends the visitor to the sign-in page.
  session: () => call<SessionState>("GET", "/session", undefined, undefined, [401]),
  login: (password: string) => post<void>("/login", { password }),
  logout: () => post<void>("/logout"),

  requests: (query: string) => get<RequestListResponse>(`/requests${query}`),
  requestCounts: (query: string) => get<RequestCounts>(`/requests/counts${query}`),
  requestDetail: (id: string) => get<RequestDetail>(`/requests/${encodeURIComponent(id)}`),
  lookup: (ids: string[]) => post<LookupResponse>("/requests/lookup", { ids }),
  importLog: (text: string) => call<ImportResult>("POST", "/import", text, "application/x-ndjson"),

  summary: (query: string) => get<StatsSummary>(`/stats/summary${query}`),
  timeseries: (query: string) => get<Timeseries>(`/stats/timeseries${query}`),

  sessions: (query: string) => get<SessionListResponse>(`/sessions${query}`),
  sessionTimeline: (label: string, query: string) =>
    get<SessionTimeline>(`/sessions/${encodeURIComponent(label)}${query}`),

  jevStatus: () => get<JevStatus>("/jev/status"),
  jevStats: (query: string) => get<JevStats>(`/jev/stats${query}`),
  prompt: (id: string) => get<JevPrompt>(`/jev/prompts/${encodeURIComponent(id)}`),

  sites: () => get<SiteListResponse>("/sites"),
  site: (site: string) => get<SiteDetail>(`/sites/${name(site)}`),
  createSite: (spec: SiteSpec, note?: string) =>
    post<SiteDetail>("/sites", note ? { spec, note } : { spec }),
  updateSite: (site: string, body: SiteWriteBody) => put<SiteDetail>(`/sites/${name(site)}`, body),
  deleteSite: (site: string) => del<void>(`/sites/${name(site)}`),
  versions: (site: string) => get<SiteVersionsResponse>(`/sites/${name(site)}/versions`),
  rollback: (site: string, body: SiteRollbackBody) =>
    post<SiteDetail>(`/sites/${name(site)}/rollback`, body),
  validate: (spec: SiteSpec) => post<ValidateResult>("/sites/validate", { spec }),
  preview: (site: string, spec: SiteSpec) =>
    post<ImpactPreview>(`/sites/${name(site)}/preview`, { spec }),
  insights: (site: string, hours = 24) =>
    get<Insights>(`/sites/${name(site)}/insights?window_hours=${hours}`),
  evidence: (site: string) => get<Evidence>(`/sites/${name(site)}/evidence`),

  // The object map (console design section 7). Dismissing and marking ambiguous change learning state, not
  // the site's version.
  objects: (site: string, filter: ObjectsFilter) =>
    get<ObjectsResponse>(`/sites/${name(site)}/objects${qs({ ...filter })}`),
  objectSlot: (site: string, id: string) =>
    get<ObjectSlotDetail>(`/sites/${name(site)}/objects/slots/${encodeURIComponent(id)}`),
  dismissSlot: (site: string, id: string) =>
    post<void>(`/sites/${name(site)}/objects/slots/${encodeURIComponent(id)}/dismiss`),
  ambiguousSlot: (site: string, id: string) =>
    post<void>(`/sites/${name(site)}/objects/slots/${encodeURIComponent(id)}/ambiguous`),
  /** Confirms the judgement a declared position's proposal gives: one new version of the site (docs/07 7.9.16). */
  confirmJudgement: (site: string, id: string, body: ObjectJudgementConfirmation) =>
    post<void>(
      `/sites/${name(site)}/objects/slots/${encodeURIComponent(id)}/judgement/confirm`,
      body,
    ),
  /** Dismisses a proposal: the same judgement is not proposed again until the rules give another one (7.9.16). */
  dismissJudgement: (site: string, id: string) =>
    post<void>(`/sites/${name(site)}/objects/slots/${encodeURIComponent(id)}/judgement/dismiss`),
  /** Clears the body-size learning and its tallies; refused while learning is on (docs/02 2.4). One new version of the site. */
  clearBodyLearning: (site: string) =>
    post<void>(`/sites/${name(site)}/objects/body-learning/clear`),
  bootstrap: (site: string) => get<BootstrapResponse>(`/sites/${name(site)}/objects/bootstrap`),
  /** The function table: its functions, the candidates the learning saw, the proposals and the unlearned traffic (7.9.20). */
  functions: (site: string) => get<SiteFunctions>(`/sites/${name(site)}/objects/functions`),
  /** Applies one batch of changes to the table as one new version of the site. Only after an administrator confirms (7.9.20). */
  changeFunctions: (site: string, body: FunctionChanges) =>
    post<void>(`/sites/${name(site)}/objects/functions/changes`, body),
  /** Dismisses the administrator proposal of a function: the rules propose it again only with other evidence (7.9.20). */
  dismissFunctionProposal: (site: string, key: string) =>
    post<void>(`/sites/${name(site)}/objects/functions/proposals/dismiss`, { key }),
  /** The learning task's changes and anomalies (console design 6 C2). */
  objectEvents: (site: string, filter: ObjectEventsFilter) =>
    get<ObjectEventsResponse>(`/sites/${name(site)}/objects/events${qs({ ...filter })}`),
  /** Marks an event handled: known, kept paused or kept in effect. Learning state only, no version (C3). */
  ackEvent: (site: string, id: string) =>
    post<void>(`/sites/${name(site)}/objects/events/${encodeURIComponent(id)}/ack`),
  /** The learning runs of a site, newest first (console design 3.3). */
  learningRuns: (site: string) =>
    get<ObjectRunsResponse>(`/sites/${name(site)}/objects/runs?limit=48`),
  /** One run with its calls (console design 3.3). */
  learningRun: (site: string, id: number) =>
    get<ObjectRunDetail>(`/sites/${name(site)}/objects/runs/${id}`),
  /** Starts a learning run now: 202, or 409 or 429 with the reason (console design 3.2). */
  runObjects: (site: string) => post<void>(`/sites/${name(site)}/objects/run`),
  /** Asks the agent about one position again, at the next pass: 202, or 409 with the reason (console design 3.4). */
  askAgent: (site: string, id: string) =>
    post<void>(`/sites/${name(site)}/objects/slots/${encodeURIComponent(id)}/ask`),
  /** The question for one waiting position, as the agent gets it: positions and statistics, no values (3.1). */
  agentSample: (site: string) => get<ObjectAgentInput>(`/sites/${name(site)}/objects/agent-sample`),

  status: () => get<StatusResponse>("/status"),
  system: () => get<SystemInfo>("/system"),

  // The model configuration of the system page (design agent-model-ui 2, 5.1). Keys travel only in the
  // body of a save or a test; no call returns one.
  systemModels: () => get<ModelsState>("/system/models"),
  saveJevModel: (body: ModelWrite<JevModelValues>) => put<SavedModel>("/system/models/jev", body),
  saveAgentModel: (body: ModelWrite<AgentModelValues>) =>
    put<SavedModel>("/system/models/agent", body),
  testModel: (kind: ModelKind, body: ModelTestBody, signal?: AbortSignal) =>
    call<ModelTestResult>(
      "POST",
      `/system/models/${kind}/test`,
      JSON.stringify(body),
      "application/json",
      [],
      signal,
    ),
  deleteJevModel: (expectedVersion: number) =>
    call<JevModelsState>(
      "DELETE",
      `/system/models/jev${qs({ expected_version: expectedVersion })}`,
    ),
  // The text values of each version are read back into the form's types here, once.
  modelHistory: (kind: ModelKind) =>
    get<ModelVersionWire[]>(`/system/models/${kind}/history`).then((items) =>
      items.map((item) => ({ ...item, config: modelValuesFromWire(kind, item.config) })),
    ),
};

/** Builds a query string from defined values only. */
export function qs(params: Record<string, string | number | boolean | null | undefined>): string {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value === undefined || value === null || value === "" || value === false) continue;
    search.set(key, String(value));
  }
  const text = search.toString();
  return text.length > 0 ? `?${text}` : "";
}
