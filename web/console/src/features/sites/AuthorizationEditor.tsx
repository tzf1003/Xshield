import { useState } from "react";
import type { AuthorizationRule, SiteSpec } from "../../api/types.ts";
import { AUTH_ACTIONS, isAction } from "../../lib/authorization.ts";
import { methodEntries } from "../../lib/patterns.ts";
import type { FieldIssue } from "../../lib/site-validate.ts";
import { AuthorizationCandidates } from "./AuthorizationCandidates.tsx";

type Props = {
  spec: SiteSpec;
  issues: FieldIssue[];
  onChange: (spec: SiteSpec) => void;
};

export function AuthorizationEditor({ spec, issues, onChange }: Props) {
  const enabled = methodEntries(spec.entries);
  const rules = spec.authorization?.rules ?? [];
  // Keep focus on the same control when a key is edited or a preceding rule is removed.
  const [ids, setIds] = useState(() => rules.map((_, i) => i));
  const [picking, setPicking] = useState<number | "new" | null>(null);
  const hasObjects = !!(spec.objects?.functions?.length || spec.objects?.slots?.length);
  if (ids.length !== rules.length) setIds(rules.map((_, i) => i));
  const commit = (next: AuthorizationRule[]) =>
    onChange({
      ...spec,
      authorization: next.length ? { rules: next } : undefined,
    });
  const errors = issues.filter((issue) => issue.group === "authorization");
  const append = (rule: AuthorizationRule) => {
    setIds([...ids, (ids.at(-1) ?? -1) + 1]);
    commit([...rules, rule]);
  };
  return (
    <div className="stack">
      <div>
        <div className="field-label">授权规则（可选）</div>
        <div className="field-help">
          {enabled
            ? "按方法和路径约束业务操作。只填写需要检查的条件，位置填写字段路径。"
            : "请先在“入口”中为每条路径指定方法，再添加授权规则。"}
        </div>
        {errors
          .filter((issue) => issue.field === "authorization")
          .map(({ message }) => (
            <div key={message} role="alert" className="field-error">
              {message}
            </div>
          ))}
      </div>
      {rules.map((rule, index) => (
        <RuleFields
          key={ids[index]}
          rule={rule}
          index={index}
          errors={errors}
          onSources={
            enabled && spec.objects?.slots?.length && rule.object
              ? () => setPicking(index)
              : undefined
          }
          onChange={(patch) =>
            commit(rules.map((item, i) => (i === index ? { ...item, ...patch } : item)))
          }
          onRemove={() => {
            setIds(ids.filter((_, i) => i !== index));
            commit(rules.filter((_, i) => i !== index));
          }}
        />
      ))}
      <div className="row">
        <button
          type="button"
          className="btn"
          disabled={!enabled || rules.length >= 256}
          onClick={() => append({ key: "", action: "read" })}
        >
          ＋ 添加授权规则
        </button>
        {hasObjects ? (
          <button
            type="button"
            className="btn"
            disabled={!enabled || rules.length >= 256}
            onClick={() => setPicking("new")}
          >
            从对象表选择…
          </button>
        ) : null}
      </div>
      {picking !== null ? (
        <AuthorizationCandidates
          spec={spec}
          rule={picking === "new" ? undefined : rules[picking]}
          onCancel={() => setPicking(null)}
          onConfirm={(next) => {
            if (picking === "new") append(next);
            else commit(rules.map((item, i) => (i === picking ? next : item)));
            setPicking(null);
          }}
        />
      ) : null}
    </div>
  );
}

type RuleProps = {
  rule: AuthorizationRule;
  index: number;
  errors: FieldIssue[];
  onChange: (patch: Partial<AuthorizationRule>) => void;
  onRemove: () => void;
  onSources?: () => void;
};

function RuleFields({ rule, index, errors, onChange, onRemove, onSources }: RuleProps) {
  const flow = rule.flow;
  const changeFlow = (patch: Partial<NonNullable<AuthorizationRule["flow"]>>) => {
    if (flow) onChange({ flow: { ...flow, ...patch } });
  };
  const field = (
    name: string,
    label: string,
    placeholder: string,
    value: string | undefined,
    edit: (text: string) => void,
    kind: "text" | "list" | "number" = "text",
  ) => {
    const path = `rules[${index}].${name}`;
    const problem = errors.find((issue) => issue.field === path);
    const props = {
      id: `authorization-${path}`,
      className: "native-input mono",
      placeholder,
      value: value ?? "",
      "aria-invalid": !!problem,
    };
    return (
      <div className="stack-tight">
        <label className="field-label" htmlFor={props.id}>
          {label}
        </label>
        {kind === "list" ? (
          <textarea
            {...props}
            rows={2}
            onChange={(event) => edit(event.target.value)}
            onBlur={(event) => {
              const lines = event.target.value.replace(/\n+$/, "");
              if (lines !== event.target.value) edit(lines);
            }}
          />
        ) : (
          <input
            {...props}
            type={kind}
            min={kind === "number" ? 1 : undefined}
            onChange={(event) => edit(event.target.value)}
          />
        )}
        {problem ? (
          <div role="alert" className="field-error">
            {problem.message}
          </div>
        ) : null}
        {name === "sources" && onSources ? (
          <button type="button" className="linkbtn" onClick={onSources}>
            选择同类响应来源…
          </button>
        ) : null}
      </div>
    );
  };
  const list = (
    name: "sources" | "write_fields" | "deny_response_fields",
    label: string,
    example: string,
  ) =>
    field(
      name,
      label,
      example,
      rule[name]?.join("\n"),
      (text) => onChange({ [name]: text ? text.split("\n") : undefined }),
      "list",
    );
  return (
    <section className="route-card" aria-label={`授权规则 ${index + 1}`}>
      <div className="row between">
        <strong>规则 {index + 1}</strong>
        <button type="button" className="linkbtn" onClick={onRemove}>
          删除授权规则
        </button>
      </div>
      <div className="authorization-fields">
        {field("key", "方法和路径", "PATCH /orders/{id}", rule.key, (key) => onChange({ key }))}
        <label className="stack-tight">
          <span className="field-label">操作</span>
          <select
            className="native-input"
            value={rule.action}
            onChange={(event) => {
              const action = event.target.value;
              if (isAction(action)) onChange({ action });
            }}
          >
            {Object.entries(AUTH_ACTIONS).map(([key, label]) => (
              <option key={key} value={key}>
                {label} · {key}
              </option>
            ))}
          </select>
        </label>
        {field("role", "所需角色", "editor", rule.role, (role) =>
          onChange({ role: role || undefined }),
        )}
        {field("tenant", "租户位置", "query.tenantId", rule.tenant, (tenant) =>
          onChange({ tenant: tenant || undefined }),
        )}
      </div>
      <div className="field-help">路径段从 0 开始编号。可信来源和 JSON 叶子路径每行填写一项。</div>
      <div className="authorization-fields">
        {field("object", "对象位置", "path[1]", rule.object, (object) =>
          onChange({ object: object || undefined }),
        )}
        {list("sources", "可信响应来源", "GET /mine data[].id")}
        {list("write_fields", "允许写入字段", "profile.name")}
        {list("deny_response_fields", "禁止响应字段", "data.email")}
      </div>
      <div className="route-seg">
        <label className="row small">
          <input
            type="checkbox"
            checked={!!flow}
            onChange={(event) =>
              onChange({
                flow: event.target.checked
                  ? { name: "", from: [], to: "", ttl_seconds: 300 }
                  : undefined,
              })
            }
          />
          限定业务流程
        </label>
        {flow && (
          <div className="field-help">
            同名流程的起点留空前置状态，终点留空目标状态。每个中间状态都要有后续步骤。有效期为 1 至
            3600 秒。
          </div>
        )}
        {flow ? (
          <div className="authorization-fields">
            {field("flow.name", "流程名称", "order", flow.name, (name) => changeFlow({ name }))}
            {field(
              "flow.ttl_seconds",
              "有效期（秒）",
              "300",
              flow.ttl_seconds ? String(flow.ttl_seconds) : "",
              (value) => changeFlow({ ttl_seconds: Number(value) }),
              "number",
            )}
            {field(
              "flow.from",
              "前置状态（每行一项）",
              "draft",
              flow.from?.join("\n"),
              (text) => changeFlow({ from: text ? text.split("\n") : [] }),
              "list",
            )}
            {field("flow.to", "目标状态", "submitted", flow.to, (to) => changeFlow({ to }))}
            {field("flow.bind", "绑定请求位置", "path[1]", flow.bind, (bind) =>
              changeFlow({ bind: bind || undefined }),
            )}
            {field("flow.capture", "捕获响应位置", "data.id", flow.capture, (capture) =>
              changeFlow({ capture: capture || undefined }),
            )}
          </div>
        ) : null}
      </div>
    </section>
  );
}
