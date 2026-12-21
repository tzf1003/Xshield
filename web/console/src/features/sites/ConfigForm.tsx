// The configuration form, one group at a time (docs/06 6.4.9): basics, session credential, entries, bypass,
// mode and Jev-unavailable. The same fields serve the new-site page (all groups, editable mode) and the
// configuration tab of a site (one group, mode switched through its own dialog).

import { Segmented } from "antd";
import { type ReactNode, useState } from "react";
import { parseDocument } from "yaml";
import type { ImpactChange, ImpactPreview, SiteSpec, VisitorActions } from "../../api/types.ts";
import { businessDefaults, EVIDENCE_MINUTES_MAX } from "../../lib/business-ai.ts";
import { fmtInt } from "../../lib/format.ts";
import { methodEntries } from "../../lib/patterns.ts";
import { validHost, type FieldGroup, type FieldIssue } from "../../lib/site-validate.ts";
import { newVisitorActions, parseVisitorActions, SCRIPT_LIMIT } from "../../lib/visitor-actions.ts";
import { ROUTE_HELP, ROUTE_SOURCE_HELP } from "../../lib/vocab.ts";
import { PatternListEditor } from "./PatternListEditor.tsx";
import { EntryMigration } from "./EntryMigration.tsx";
import { AuthorizationEditor } from "./AuthorizationEditor.tsx";
import { PatternTester } from "./PatternTester.tsx";
import { RouteRuleTester } from "./RouteRuleTester.tsx";
import { RoutesEditor } from "./RoutesEditor.tsx";
import { TagInput } from "./TagInput.tsx";
import {
  LOGIN_PATHS,
  STATIC_PATHS,
  SESSION_NAMES,
  sessionKind,
  sessionName,
  withSession,
} from "./spec-model.ts";

export type FormGroup =
  | "basics"
  | "session"
  | "routes"
  | "entries"
  | "authorization"
  | "bypass"
  | "visitor_actions"
  | "mode";

export const FORM_GROUP_LABEL: Record<FormGroup, string> = {
  basics: "基本信息",
  session: "会话凭证",
  routes: "接口名规则",
  entries: "入口",
  authorization: "授权规则",
  bypass: "绕过",
  visitor_actions: "访客功能",
  mode: "模式与 Jev 不可用",
};

type Props = {
  group: FormGroup;
  mode: "create" | "edit";
  /** The site's name, for the records the rules read; null while the site is created. */
  site: string | null;
  spec: SiteSpec;
  /** The saved configuration (edit mode): the session warning compares against it. */
  saved: SiteSpec | null;
  onChange: (next: SiteSpec) => void;
  issues: FieldIssue[];
  warnings: FieldIssue[];
  hits: ImpactPreview["patterns"] | undefined;
  impact: ImpactChange[];
  /** Edit mode: opens the mode switch dialog. */
  onSwitchMode?: () => void;
  /** Edit mode: the observation start, in words. */
  observingText?: string | null;
};

/** The messages of a field, including the messages of its list items (`hosts[2]`). */
export function problemsOf(issues: FieldIssue[], group: FieldGroup, field: string): string[] {
  return issues
    .filter(
      (issue) =>
        issue.group === group && (issue.field === field || issue.field.startsWith(`${field}[`)),
    )
    .map((issue) => issue.message);
}

function Field({
  label,
  htmlFor,
  help,
  errors = [],
  warnings = [],
  children,
}: {
  label: string;
  htmlFor?: string;
  help?: ReactNode;
  errors?: string[];
  warnings?: string[];
  children: ReactNode;
}) {
  return (
    <div className="field">
      {htmlFor ? (
        <label className="field-label" htmlFor={htmlFor}>
          {label}
        </label>
      ) : (
        <div className="field-label">{label}</div>
      )}
      {children}
      {help ? <div className="field-help">{help}</div> : null}
      {errors.map((message) => (
        <div key={message} className="field-error" role="alert">
          {message}
        </div>
      ))}
      {warnings.map((message) => (
        <div key={message} className="field-warn">
          ▲ {message}
        </div>
      ))}
    </div>
  );
}

function BasicsGroup({
  spec,
  mode,
  onChange,
  issues,
}: Pick<Props, "spec" | "mode" | "onChange" | "issues">) {
  return (
    <div className="stack">
      <Field
        label="站点名"
        htmlFor={mode === "create" ? "site-field-name" : undefined}
        help={
          mode === "create"
            ? "小写字母、数字、-、_，最长 64 个字符。创建后不能改名，改名用“复制为新站点”。"
            : "站点名创建后只读（改名用“复制为新站点”）。"
        }
        errors={problemsOf(issues, "basics", "name")}
      >
        {mode === "create" ? (
          <input
            id="site-field-name"
            className="native-input mono"
            value={spec.name}
            placeholder="例如 shop"
            aria-invalid={problemsOf(issues, "basics", "name").length > 0 ? true : undefined}
            onChange={(event) => onChange({ ...spec, name: event.target.value })}
          />
        ) : (
          <span className="mono">{spec.name}</span>
        )}
      </Field>
      <Field
        label="Host"
        htmlFor="site-field-hosts"
        help="浏览器访问这个 Host 时流量经过网关。最多 16 个。Host 被其他站点占用时，保存会被拒绝。"
      >
        <TagInput
          id="site-field-hosts"
          label="Host"
          values={spec.hosts}
          max={16}
          placeholder="例如 shop.example.com，按 Enter 添加"
          check={(value) => (validHost(value) ? null : "Host 需要是有效的主机名")}
          onChange={(hosts) => onChange({ ...spec, hosts })}
          error={problemsOf(issues, "basics", "hosts")[0] ?? null}
        />
      </Field>
      <Field
        label="源站地址"
        htmlFor="site-field-origin"
        help="http://主机[:端口] 或 https://主机[:端口]，不带路径。"
        errors={problemsOf(issues, "basics", "origin")}
      >
        <input
          id="site-field-origin"
          className="native-input mono"
          value={spec.origin}
          placeholder="http://10.0.0.5:8080"
          aria-invalid={problemsOf(issues, "basics", "origin").length > 0 ? true : undefined}
          onChange={(event) => onChange({ ...spec, origin: event.target.value })}
        />
      </Field>
    </div>
  );
}

function SessionGroup({
  spec,
  saved,
  mode,
  onChange,
  issues,
}: Pick<Props, "spec" | "saved" | "mode" | "onChange" | "issues">) {
  const kind = sessionKind(spec);
  const name = sessionName(spec);
  const changed =
    mode === "edit" &&
    saved !== null &&
    (sessionKind(saved) !== kind || sessionName(saved) !== name);
  const errors = problemsOf(issues, "session", "session");
  return (
    <div className="stack">
      <Field
        label="凭证位置"
        help="登录后浏览器每次都带给源站的那个凭证：Cookie 写在 Cookie 头里，请求头则是单独的一个头。"
      >
        <Segmented
          value={kind}
          options={[
            { label: "Cookie", value: "cookie" },
            { label: "请求头", value: "header" },
          ]}
          onChange={(value) =>
            onChange(
              withSession(
                spec,
                value === "header" ? "header" : "cookie",
                spec.business_ai ? "" : name,
              ),
            )
          }
        />
      </Field>
      <Field
        label="名称"
        htmlFor="site-field-session"
        errors={errors}
        warnings={
          changed ? ["修改会话凭证后，现有会话的上下文全部作废，用户需要重新从入口进入"] : []
        }
      >
        <input
          id="site-field-session"
          className="native-input mono"
          value={name}
          placeholder={kind === "cookie" ? "例如 JSESSIONID" : "例如 Authorization"}
          aria-invalid={errors.length > 0 ? true : undefined}
          onChange={(event) => onChange(withSession(spec, kind, event.target.value))}
        />
        <div className="taglist" style={{ marginTop: 8 }}>
          {SESSION_NAMES.map((common) => (
            <button
              key={common}
              type="button"
              className="chip"
              aria-pressed={name === common}
              onClick={() =>
                onChange(
                  withSession(
                    spec,
                    spec.business_ai ? (common === "Authorization" ? "header" : "cookie") : kind,
                    common,
                  ),
                )
              }
            >
              {common}
            </button>
          ))}
        </div>
      </Field>
    </div>
  );
}

/** The four inputs for a new business site. Its own draft cannot inherit a copied policy. */
export function BusinessSetupForm({
  spec,
  onChange,
  issues,
  entryText,
  onEntryText,
}: Pick<Props, "spec" | "onChange" | "issues"> & {
  entryText: string;
  onEntryText: (value: string) => void;
}) {
  return (
    <div className="stack">
      <Field
        label="域名"
        htmlFor="site-field-hosts"
        help={
          spec.name ? (
            <>
              自动生成站点名 <span className="mono">{spec.name}</span>
            </>
          ) : (
            "填写用户访问的域名，系统会自动生成站点名。"
          )
        }
      >
        <input
          id="site-field-hosts"
          className="native-input mono"
          value={spec.hosts[0] ?? ""}
          placeholder="orders.example.test"
          onChange={(event) => onChange({ ...spec, hosts: [event.target.value.trim()] })}
        />
      </Field>
      <Field
        label="源站地址"
        htmlFor="site-field-origin"
        help="使用 HTTP 或 HTTPS 地址，可带端口。"
      >
        <input
          id="site-field-origin"
          className="native-input mono"
          value={spec.origin}
          placeholder="https://origin.example.test"
          onChange={(event) => onChange({ ...spec, origin: event.target.value.trim() })}
        />
      </Field>
      <SessionGroup mode="create" spec={spec} saved={null} issues={issues} onChange={onChange} />
      <Field
        label="基础入口"
        htmlFor="site-field-business-entries"
        help="每行一条，填写 HTTP 方法和路径。仅登记允许在建立会话前访问的入口。"
      >
        <textarea
          id="site-field-business-entries"
          className="native-input mono"
          rows={3}
          value={entryText}
          placeholder={"GET /\nPOST /login"}
          onChange={(event) => onEntryText(event.target.value)}
        />
        <div className="taglist">
          {["GET /", "POST /login"].map((entry) => (
            <button
              type="button"
              key={entry}
              className="chip"
              disabled={spec.entries.includes(entry)}
              onClick={() => onEntryText([entryText.trim(), entry].filter(Boolean).join("\n"))}
            >
              ＋ {entry}
            </button>
          ))}
        </div>
      </Field>
      <div className="notice soft">
        新站点从观察模式开始。Jev 逐次判定业务请求，按下方策略记录预期动作。默认有效期为 8
        小时，两项异常策略均默认拒绝。
      </div>
      <details>
        <summary>调整有效期和异常策略（可选）</summary>
        <BusinessSettings spec={spec} onChange={onChange} issues={issues} />
      </details>
    </div>
  );
}

function RoutesGroup({
  spec,
  saved,
  site,
  onChange,
  issues,
}: Pick<Props, "spec" | "saved" | "site" | "onChange" | "issues">) {
  const groupErrors = issues
    .filter((issue) => issue.group === "routes" && issue.field === "routes")
    .map((issue) => issue.message);
  return (
    <div className="stack">
      <Field label="接口名规则" help={`${ROUTE_HELP} ${ROUTE_SOURCE_HELP}`} errors={groupErrors}>
        <RoutesEditor
          site={site}
          routes={spec.routes ?? []}
          issues={issues}
          onChange={(routes) =>
            onChange({ ...spec, routes: routes.length > 0 ? routes : undefined })
          }
        />
      </Field>
      <RouteRuleTester
        routes={spec.routes ?? []}
        entries={spec.entries}
        bypass={spec.bypass ?? []}
        savedEntries={saved?.entries ?? []}
        savedBypass={saved?.bypass ?? []}
      />
    </div>
  );
}

function EntriesGroup({
  spec,
  saved,
  mode,
  site,
  hits,
  warnings,
  onChange,
  issues,
}: Pick<Props, "spec" | "saved" | "mode" | "site" | "hits" | "warnings" | "onChange" | "issues">) {
  return (
    <div className="stack">
      <Field
        label="入口"
        help={
          spec.business_ai
            ? "逐次判定需要为每个入口指定方法，如 GET /、POST /login、GET /share/{id}。"
            : "至少登记一个入口。全部用纯路径（末尾可用 *），或全部写明方法，如 GET /、POST /login、GET /share/{id}。{id} 只匹配一个非空段。"
        }
      >
        <PatternListEditor
          kind="entries"
          label="入口"
          rules={spec.entries}
          hits={hits?.entries}
          issues={issues}
          warnings={warnings}
          site={site}
          routes={spec.routes ?? []}
          presets={
            mode === "create"
              ? [
                  {
                    label: "常见登录路径",
                    rules:
                      spec.business_ai || methodEntries(spec.entries)
                        ? LOGIN_PATHS.map((path) => `POST ${path}`)
                        : LOGIN_PATHS,
                  },
                ]
              : []
          }
          onChange={(entries) => onChange({ ...spec, entries })}
        />
      </Field>
      <EntryMigration
        entries={spec.entries}
        bypass={spec.bypass ?? []}
        onChange={(entries) => onChange({ ...spec, entries })}
      />
      <PatternTester
        entries={spec.entries}
        bypass={spec.bypass ?? []}
        routes={spec.routes ?? []}
        savedEntries={saved?.entries ?? []}
        savedBypass={saved?.bypass ?? []}
      />
    </div>
  );
}

function BypassGroup({
  spec,
  saved,
  mode,
  site,
  hits,
  impact,
  warnings,
  onChange,
  issues,
}: Pick<
  Props,
  "spec" | "saved" | "mode" | "site" | "hits" | "impact" | "warnings" | "onChange" | "issues"
>) {
  const change = impact.find((item) => item.kind === "judged_to_bypass");
  const strict = !!spec.business_ai || methodEntries(spec.entries);
  const notice = change
    ? `这条绕过会让 ${fmtInt(change.count)} 个原本判定的请求不再判定${
        change.would_block !== undefined ? `，其中本应拦截 ${fmtInt(change.would_block)} 个` : ""
      }`
    : null;
  return (
    <div className="stack">
      <Field
        label="绕过"
        help={
          spec.business_ai
            ? "只登记已确认公开的静态文件。逐条填写精确路径，如 /assets/app.js。仅 GET 和 HEAD 可绕过。"
            : strict
              ? "只有 GET、HEAD 请求可绕过判定。每条写精确静态文件路径，如 /assets/app.js。"
              : "命中绕过的请求不判定，直接转发。只用于静态资源，或确实需要上传大文件的接口。"
        }
      >
        <PatternListEditor
          kind="bypass"
          staticOnly={strict}
          label="绕过"
          rules={spec.bypass ?? []}
          hits={hits?.bypass}
          issues={issues}
          warnings={warnings}
          site={site}
          routes={spec.routes ?? []}
          notice={notice}
          presets={
            mode === "create" && !strict ? [{ label: "常见静态资源", rules: STATIC_PATHS }] : []
          }
          onChange={(bypass) => onChange({ ...spec, bypass })}
        />
      </Field>
      <PatternTester
        entries={spec.entries}
        bypass={spec.bypass ?? []}
        routes={spec.routes ?? []}
        savedEntries={saved?.entries ?? []}
        savedBypass={saved?.bypass ?? []}
      />
    </div>
  );
}

function BusinessSettings({ spec, onChange, issues }: Pick<Props, "spec" | "onChange" | "issues">) {
  const policy = businessDefaults(spec.business_ai);
  const errors = problemsOf(issues, "mode", "business_ai");
  return (
    <div className="stack">
      <Field
        label="操作依据有效期（分钟）"
        htmlFor="site-field-ttl"
        errors={errors}
        help={`每个对象的每项操作独立计时，可设为 1–${EVIDENCE_MINUTES_MAX} 分钟。退出、换号或明确撤销后立即失效。`}
      >
        <input
          type="number"
          className="native-input tnum"
          id="site-field-ttl"
          min={1}
          max={EVIDENCE_MINUTES_MAX}
          value={policy.evidence_ttl_minutes || ""}
          aria-invalid={errors.length > 0}
          onChange={(event) =>
            onChange({
              ...spec,
              business_ai: { ...policy, evidence_ttl_minutes: Number(event.target.value) },
            })
          }
        />
      </Field>
      <Field
        label="Jev 无法判断时"
        htmlFor="site-field-unknown"
        help="仅用于模型明确答复 UNKNOWN 的请求。"
        warnings={
          policy.on_unknown === "allow" ? ["在拦截模式下，模型无法判断的请求可能按例外放行。"] : []
        }
      >
        <select
          id="site-field-unknown"
          className="native-input"
          value={policy.on_unknown}
          onChange={(event) =>
            onChange({
              ...spec,
              business_ai: {
                ...policy,
                on_unknown: event.target.value === "allow" ? "allow" : "deny",
              },
            })
          }
        >
          <option value="deny">拒绝（推荐）</option>
          <option value="allow">放行</option>
        </select>
      </Field>
      <Field
        label="Jev 服务故障时"
        htmlFor="site-field-fault"
        help="适用于超时、服务不可用或答复格式错误。明确拒绝、权限撤销与调用超限仍按原规则处理。"
        warnings={
          spec.on_jev_unavailable === "allow"
            ? ["在拦截模式下，服务故障期间的请求可能未经判定放行。"]
            : []
        }
      >
        <select
          id="site-field-fault"
          className="native-input"
          value={spec.on_jev_unavailable ?? "deny"}
          onChange={(event) =>
            onChange({
              ...spec,
              on_jev_unavailable: event.target.value === "allow" ? "allow" : "deny",
            })
          }
        >
          <option value="deny">拒绝（推荐）</option>
          <option value="allow">放行</option>
        </select>
      </Field>
    </div>
  );
}

function ModeGroup({
  spec,
  mode,
  issues,
  onChange,
  onSwitchMode,
  observingText,
}: Pick<Props, "spec" | "mode" | "issues" | "onChange" | "onSwitchMode" | "observingText">) {
  const current = spec.mode ?? "observe";
  return (
    <div className="stack">
      <Field
        label="模式"
        help={
          mode === "create"
            ? current === "enforce"
              ? "这份 YAML 指定了拦截模式。新站点没有观察期，入口和绕过设错会直接拦截正常请求；创建时不阻止，也可以改为观察模式。"
              : "表单创建的站点从观察模式开始：照常转发，只记录本应拦截的请求。拦截模式可以在粘贴的 YAML 里指定，或在站点创建后到站点页用“切换到拦截模式…”设置。"
            : "切换模式会生成新版本，并需要先看就绪检查。"
        }
      >
        {mode === "create" ? (
          current === "enforce" ? (
            <div className="row">
              <span>拦截模式（来自粘贴的 YAML）</span>
              <button
                type="button"
                className="linkbtn"
                onClick={() => onChange({ ...spec, mode: "observe" })}
              >
                改为观察模式
              </button>
            </div>
          ) : (
            <span>观察模式</span>
          )
        ) : (
          <div className="row">
            <span>
              {current === "enforce"
                ? "拦截模式"
                : `观察模式${observingText ? `（${observingText}）` : ""}`}
            </span>
            <button type="button" className="btn" onClick={onSwitchMode}>
              切换…
            </button>
          </div>
        )}
      </Field>
      <Field
        label="业务判定"
        help={
          spec.business_ai
            ? "已有授权规则继续生效。网关能确定违规时先做决定，再安排后台分析。其他业务请求逐次送 Jev 判定。策略版本变更后，用户需要从入口重新建立上下文。"
            : "启用前请在“入口”中确认每条路径的 HTTP 方法，并在“绕过”中仅保留已确认公开的静态文件。"
        }
      >
        <label className="row">
          <input
            type="checkbox"
            checked={!!spec.business_ai}
            onChange={(event) => {
              const next = { ...spec };
              if (event.target.checked) next.business_ai = businessDefaults();
              else delete next.business_ai;
              onChange(next);
            }}
          />
          使用 Jev 逐次判定业务请求
        </label>
      </Field>
      {spec.business_ai ? (
        <BusinessSettings spec={spec} onChange={onChange} issues={issues} />
      ) : (
        <Field
          label="Jev 不可用时"
          help={
            spec.on_jev_unavailable === "allow"
              ? undefined
              : "Jev 超时、出错或答不上来时，请求按拒绝处理（推荐）。调用次数达到上限的请求始终拒绝（429）。"
          }
          warnings={
            spec.on_jev_unavailable === "allow"
              ? [
                  "Jev 不可用时请求不经判定直接放行，记录标为“未经判定”。调用次数达到上限的请求仍然拒绝（429）。",
                ]
              : []
          }
        >
          <Segmented
            value={spec.on_jev_unavailable ?? "deny"}
            options={[
              { label: "拒绝（推荐）", value: "deny" },
              { label: "放行", value: "allow" },
            ]}
            onChange={(value) =>
              onChange({ ...spec, on_jev_unavailable: value === "allow" ? "allow" : "deny" })
            }
          />
        </Field>
      )}
      <Field
        label="请求体超过 1 MiB 时"
        help={
          spec.on_body_over_limit === "reject"
            ? "请求体超过 1 MiB 的请求直接回 413，不判定、不转发，观察模式也拒绝；命中绕过的路径不受影响。"
            : "只判定前 1 MiB，其余原样转发（默认）。1 MiB 之后的内容不被判定；不接受这个缺口时选“拒绝”。"
        }
        warnings={
          spec.on_body_over_limit === "reject"
            ? ["超过 1 MiB 的上传会被拒绝；确需上传大文件的路径请先加入绕过。"]
            : []
        }
      >
        <Segmented
          value={spec.on_body_over_limit ?? "allow"}
          options={[
            { label: "判定前 1 MiB 并放行", value: "allow" },
            { label: "拒绝（413）", value: "reject" },
          ]}
          onChange={(value) =>
            onChange({ ...spec, on_body_over_limit: value === "reject" ? "reject" : undefined })
          }
        />
      </Field>
    </div>
  );
}

function VisitorGroup({
  spec,
  onChange,
  issues,
  warnings,
}: Pick<Props, "spec" | "onChange" | "issues" | "warnings">) {
  const actions = spec.visitor_actions;
  const [selectedRule, selectRule] = useState(0);
  const [fieldKeys, setFieldKeys] = useState(() =>
    Array.from({ length: 32 }, (_, slot) => `visitor-field-${slot}`),
  );
  const [draft, setDraft] = useState("");
  const [problem, setProblem] = useState("");
  const update = (next?: VisitorActions) => onChange({ ...spec, visitor_actions: next });
  function newForm() {
    const from = actions?.rules[0].from ?? newVisitorActions().rules[0].from;
    const rule = { key: "POST ", from, json: { fields: [{ path: "", kind: "string" as const }] } };
    selectRule(actions?.rules.length ?? 0);
    if (actions) update({ ...actions, rules: [...actions.rules, rule] });
    else update({ mode: "preview", rules: [rule] });
  }
  function addCandidates() {
    try {
      const document = parseDocument(draft);
      if (document.errors.length || draft.length > 128000) throw Error();
      const value = document.toJS({ maxAliasCount: 0 });
      const parsed = parseVisitorActions(value?.visitor_actions ?? value);
      if (!parsed.ok || !parsed.value) {
        setProblem(parsed.ok ? "缺少候选" : parsed.message);
        return;
      }
      const next = parsed.value;
      for (const item of next.rules) {
        if (item.continuation) item.continuation.mode = "preview";
      }
      if (actions) {
        const candidate = next.rules[0];
        const position = actions.rules.findIndex((item) => item.key === candidate.key);
        const existing = actions.rules[position];
        if (
          next.rules.length === 1 &&
          candidate.continuation &&
          existing &&
          !existing.continuation
        ) {
          const same = (rule: typeof candidate) =>
            JSON.stringify([
              rule.route,
              rule.from.entry,
              rule.from.html_sha256,
              rule.from.scripts.map((script) => [script.path, script.sha256]),
              "fields" in rule.json
                ? rule.json.fields.map((field) => [field.path, field.kind]).sort()
                : null,
            ]);
          if (same(existing) !== same(candidate)) {
            setProblem("创建请求的页面版本或字段有变化，请先核对已有规则。");
            return;
          }
          const rules: VisitorActions["rules"] = [...actions.rules];
          rules[position] = { ...existing, continuation: candidate.continuation };
          update({ ...actions, rules });
          selectRule(position);
          setDraft("");
          setProblem("");
          return;
        }
        if (actions.mode === "active") {
          setProblem("请先切换到预览模式，再追加候选。");
          return;
        }
        const merged = parseVisitorActions({
          ...actions,
          rules: [...actions.rules, ...next.rules],
        });
        if (!merged.ok || !merged.value) {
          setProblem(merged.ok ? "缺少候选" : merged.message);
          return;
        }
        update(merged.value);
      } else update({ mode: "preview", rules: next.rules });
      selectRule(actions?.rules.length ?? 0);
      setDraft("");
      setProblem("");
    } catch {
      setProblem("请检查 JSON 或 YAML 格式，避免重复字段或引用。");
    }
  }
  const errors = (field: string) =>
    issues
      .filter((item) => item.group === "visitor_actions" && item.field === field)
      .map((item) => item.message);
  const title = (
    <Field
      label="访客功能"
      help="只添加对所有访客公开的操作。核对页面、脚本和请求结构后，再由 Jev 判定每次请求。"
      errors={errors("key")}
    >
      <div className="row between">
        <strong>{actions ? `${actions.rules.length} 条关系` : "尚未配置"}</strong>
        {actions ? (
          <button type="button" className="linkbtn" onClick={() => update()}>
            移除全部规则
          </button>
        ) : (
          <button type="button" className="btn" onClick={() => update(newVisitorActions())}>
            添加访客规则
          </button>
        )}
      </div>
      <button
        type="button"
        className="btn"
        onClick={newForm}
        disabled={actions?.mode === "active" || (actions?.rules.length ?? 0) >= 32}
      >
        添加 JSON 表单
      </button>
      <details>
        <summary>导入录制候选</summary>
        <p>粘贴录制器输出的 visitor_actions。导入后仅更新预览草稿，请逐条核对并保存。</p>
        <textarea
          className="native-input mono"
          rows={6}
          aria-label="录制候选"
          maxLength={128000}
          value={draft}
          onChange={(event) => setDraft(event.target.value)}
        />
        {problem && <p role="alert">{problem}</p>}
        <button type="button" className="btn" disabled={!draft.trim()} onClick={addCandidates}>
          加入预览
        </button>
      </details>
    </Field>
  );
  if (!actions) return title;
  const index = actions.rules[selectedRule] ? selectedRule : 0;
  const rule = actions.rules[index] ?? actions.rules[0];
  const { from } = rule;
  const next = rule.continuation;
  const message = "messages" in rule.json ? rule.json.messages[0] : undefined;
  const fields = "fields" in rule.json ? rule.json.fields : [];
  const editRule = (part: Partial<typeof rule>) => {
    const rules: VisitorActions["rules"] = [...actions.rules];
    rules[index] = { ...rule, ...part };
    update({ ...actions, rules });
  };
  const patch = (part: Partial<typeof from>) => {
    const rules: VisitorActions["rules"] = [...actions.rules];
    rules.forEach((item, position) => {
      if (position === index || (part.entry === undefined && item.from.entry === from.entry))
        rules[position] = { ...item, from: { ...from, ...part } };
    });
    update({ ...actions, rules });
  };
  const input = (field: string, label: string, value: string, change: (value: string) => void) => {
    const id = `visitor-${field}`;
    const messages = errors(field);
    return (
      <Field label={label} htmlFor={id} errors={messages}>
        <input
          id={id}
          className="native-input mono"
          value={value}
          spellCheck={false}
          aria-invalid={messages.length > 0}
          onChange={(event) => change(event.target.value)}
        />
      </Field>
    );
  };
  return (
    <div className="stack">
      {title}
      <fieldset className="stack-tight">
        <legend>页面与接口关系</legend>
        {actions.rules.map((item, position) => (
          <button
            type="button"
            key={item.key}
            className="btn mono"
            aria-pressed={index === position}
            onClick={() => selectRule(position)}
          >
            {index === position ? "✓ " : ""}
            {item.from.entry} {item.route} → {item.key}
            {item.continuation && ` → ${item.continuation.key}`}
          </button>
        ))}
      </fieldset>
      {actions.rules.length > 1 && (
        <button
          type="button"
          className="linkbtn"
          onClick={() => {
            const [first, ...rest] = actions.rules.filter((_, position) => position !== index);
            if (first) update({ ...actions, rules: [first, ...rest] });
            selectRule(0);
          }}
        >
          移除当前关系
        </button>
      )}
      <Field
        label="规则模式"
        help={
          actions.mode === "preview"
            ? "预览只记录是否具备送判条件，原判定、转发和 Jev 调用次数保持不变。"
            : `生效后按站点模式执行。${spec.mode === "enforce" ? "拦截模式会阻止被拒绝的操作。" : "观察模式下本应拦截的请求仍会转发。"}`
        }
      >
        <Segmented
          value={actions.mode}
          options={[
            { label: "预览", value: "preview" },
            { label: "生效", value: "active" },
          ]}
          onChange={(value) =>
            update({ ...actions, mode: value === "active" ? "active" : "preview" })
          }
        />
      </Field>
      <label className="row small">
        <input
          type="checkbox"
          checked={actions.diagnostics ?? false}
          onChange={(event) => update({ ...actions, diagnostics: event.target.checked })}
        />
        开启浏览器诊断（仅辅助追溯）
      </label>
      {warnings
        .filter((w) => w.group === "visitor_actions")
        .map((w) => (
          <div key={w.message} className="field-warn">
            ▲ {w.message}
          </div>
        ))}
      <div className="notice soft">
        请使用当前版本未压缩响应的
        SHA-256，列全页面引用的必需脚本。同一入口共享版本。保存或回滚后，访客需重新访问入口。
      </div>
      {!message &&
        input("target", "目标 POST 路径", rule.key.slice(5), (path) =>
          editRule({ key: `POST ${path}` }),
        )}
      {input("route", "诊断页面路由（可选）", rule.route ?? "", (route) =>
        editRule({ route: route || undefined }),
      )}
      {next && (
        <fieldset className="stack-tight">
          <legend>创建后的业务链路</legend>
          <div className="mono">
            {rule.key} · 201 · {next.created} → {next.key} · {next.into}
          </div>
          {next.selection && (
            <div className="mono">
              GET {next.selection.list} · {next.selection.items} → {next.selection.chosen} →{" "}
              {next.selection.into}
            </div>
          )}
          <div>
            后继必填字段 {next.fields.map((item) => `${item.path} (${item.kind})`).join("、")}
          </div>
          <Field
            label="后继请求模式"
            help="单独预览保留原入口判定。两层模式均生效时，匿名请求需在创建成功后 30 秒内使用一次，并单独送 Jev 判定。可在 YAML 中调整字段映射。"
          >
            <Segmented
              value={next.mode}
              options={[
                { label: "预览后继", value: "preview" },
                { label: "启用后继", value: "active" },
              ]}
              onChange={(value) =>
                editRule({
                  continuation: { ...next, mode: value === "active" ? "active" : "preview" },
                })
              }
            />
          </Field>
          <button
            type="button"
            className="linkbtn"
            onClick={() => editRule({ continuation: undefined })}
          >
            移除后继关系
          </button>
        </fieldset>
      )}
      {input("entry", "精确入口路径", from.entry, (entry) => patch({ entry }))}
      {input("html_sha256", "页面 SHA-256", from.html_sha256, (html_sha256) =>
        patch({ html_sha256 }),
      )}
      {from.scripts.map((script, i) => {
        const field = `scripts[${i}]`;
        const edit = (part: Partial<typeof script>) =>
          patch({
            scripts: from.scripts.map((item, index) => (i === index ? { ...item, ...part } : item)),
          });
        return (
          <div className="stack-tight" key={field}>
            {input(`${field}.path`, `脚本 ${i + 1} 路径`, script.path, (path) => edit({ path }))}
            {input(`${field}.sha256`, `脚本 ${i + 1} SHA-256`, script.sha256, (sha256) =>
              edit({ sha256 }),
            )}
            {from.scripts.length > 1 && (
              <div className="row">
                <button
                  type="button"
                  className="linkbtn"
                  onClick={() => patch({ scripts: from.scripts.filter((_, index) => index !== i) })}
                >
                  移除脚本 {i + 1}
                </button>
              </div>
            )}
          </div>
        );
      })}
      <Field label="必需脚本" errors={errors("scripts")}>
        <button
          type="button"
          className="btn"
          disabled={from.scripts.length >= SCRIPT_LIMIT}
          onClick={() => patch({ scripts: [...from.scripts, { path: "", sha256: "" }] })}
        >
          添加脚本
        </button>
      </Field>
      {message ? (
        <Field
          label="允许的消息角色"
          help="请求须为 application/json。messages 是非空数组，每项只含选定的 role 和字符串 content。历史消息不能证明身份或权限。"
        >
          <div className="row">
            {(["user", "assistant"] as const).map((name) => {
              const selected = message.role.includes(name);
              return (
                <label className="row small" key={name}>
                  <input
                    type="checkbox"
                    checked={selected}
                    disabled={selected && message.role.length === 1}
                    onChange={() => {
                      const role = selected
                        ? message.role.filter((r) => r !== name)
                        : [...message.role, name];
                      editRule({ json: { messages: [{ ...message, role }] } });
                    }}
                  />
                  {name}
                </label>
              );
            })}
          </div>
        </Field>
      ) : (
        <Field
          label="必填 JSON 字段"
          help="只接受列出的字段及类型。嵌套属性用点号分隔，每个字段都必须出现。"
        >
          {fields.map((item, position) => {
            const edit = (part: Partial<typeof item>) =>
              editRule({
                json: {
                  fields: fields.map((other, slot) =>
                    slot === position ? { ...other, ...part } : other,
                  ),
                },
              });
            return (
              <div key={fieldKeys[position]} className="row between">
                <input
                  aria-label={`字段 ${position + 1} 路径`}
                  className="native-input mono"
                  value={item.path}
                  onChange={(event) => edit({ path: event.target.value })}
                />
                <select
                  aria-label={`字段 ${position + 1} 类型`}
                  className="native-input"
                  value={item.kind}
                  onChange={(event) => {
                    const kind = event.target.value;
                    if (kind === "string" || kind === "number" || kind === "boolean")
                      edit({ kind });
                  }}
                >
                  <option value="string">字符串</option>
                  <option value="number">数字</option>
                  <option value="boolean">布尔值</option>
                </select>
                <button
                  type="button"
                  className="linkbtn"
                  disabled={fields.length === 1}
                  onClick={() => {
                    setFieldKeys((keys) => [
                      ...keys.slice(0, position),
                      ...keys.slice(position + 1),
                      ...keys.slice(position, position + 1),
                    ]);
                    editRule({ json: { fields: fields.filter((_, slot) => slot !== position) } });
                  }}
                >
                  移除字段 {position + 1}
                </button>
              </div>
            );
          })}
          <button
            type="button"
            className="btn"
            disabled={fields.length >= 32}
            onClick={() =>
              editRule({ json: { fields: [...fields, { path: "", kind: "string" }] } })
            }
          >
            添加字段
          </button>
        </Field>
      )}
    </div>
  );
}

/** One group of the configuration form. */
export function ConfigForm(props: Props) {
  switch (props.group) {
    case "basics":
      return <BasicsGroup {...props} />;
    case "session":
      return <SessionGroup {...props} />;
    case "routes":
      return <RoutesGroup {...props} />;
    case "entries":
      return <EntriesGroup {...props} />;
    case "authorization":
      return (
        <AuthorizationEditor spec={props.spec} issues={props.issues} onChange={props.onChange} />
      );
    case "bypass":
      return <BypassGroup {...props} />;
    case "visitor_actions":
      return <VisitorGroup {...props} />;
    case "mode":
      return <ModeGroup {...props} />;
  }
}
