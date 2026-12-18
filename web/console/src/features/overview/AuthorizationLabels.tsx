import { useState } from "react";
import { AUTHORIZATION_REASONS } from "../../lib/vocab.ts";
import { LABEL_CHOICES, type Label, labelsJsonl, mergeLabels } from "./authorization-labels.ts";

const names = {
  source: "样本来源",
  category: "业务类别",
  risk: "风险等级",
  label: "预期权限",
  stage: "检查阶段",
  status: "测试要求",
};
const PAGE_SIZE = 10;

function download(rows: Label[]) {
  const url = URL.createObjectURL(
    new Blob([labelsJsonl(rows)], { type: "application/x-ndjson;charset=utf-8" }),
  );
  const link = document.createElement("a");
  link.href = url;
  link.download = "labels.jsonl";
  link.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function AuthorizationLabels({ maxBytes }: { maxBytes: number }) {
  const [rows, setRows] = useState<Label[]>([]);
  const [page, setPage] = useState(0);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [deny, setDeny] = useState(false);
  const add = (text: string) => {
    const next = mergeLabels(rows, text);
    if (!next.ok) {
      setError(next.error);
      return false;
    }
    setRows(next.rows);
    setPage(Math.floor((next.rows.length - 1) / PAGE_SIZE));
    setError("");
    return true;
  };
  const load = async (file: File) => {
    if (file.size > maxBytes) {
      setError("标签文件超过 8 MiB，请分批导入。");
      return;
    }
    setBusy(true);
    try {
      add(await file.text());
    } catch {
      setError("无法读取标签文件，请重新选择。");
    } finally {
      setBusy(false);
    }
  };
  const start = page * PAGE_SIZE;
  return (
    <details className="stack-tight">
      <summary>授权样本人工标注 · {rows.length} 条</summary>
      <div className="stack">
        <div className="small muted">
          标签仅供离线评测。请根据业务权限表或归属快照独立标注，重试沿用样本编号。仅填写脱敏代号，勿填报文、凭证或个人信息。关闭前请导出。
        </div>
        <div className="row between">
          <label className="row">
            导入标签
            <input
              type="file"
              accept=".jsonl,.ndjson,application/x-ndjson"
              disabled={busy}
              onChange={(event) => {
                const file = event.target.files?.[0];
                event.target.value = "";
                if (file) void load(file);
              }}
            />
          </label>
          <button
            type="button"
            className="btn"
            disabled={!rows.length || busy}
            onClick={() => download(rows)}
          >
            导出 labels.jsonl
          </button>
        </div>
        <form
          className="stack"
          autoComplete="off"
          onSubmit={(event) => {
            event.preventDefault();
            const form = event.currentTarget;
            const data = Object.fromEntries(new FormData(form));
            const requires = String(data.requires ?? "").trim();
            if (
              add(
                JSON.stringify({
                  ...data,
                  reason: deny ? data.reason : null,
                  requires: requires ? requires.split(/[,，\s]+/) : undefined,
                }),
              )
            ) {
              form.reset();
              setDeny(false);
            }
          }}
        >
          <div className="authorization-fields">
            {Object.entries({ request_id: "请求编号", case: "样本编号", business: "业务代号" }).map(
              ([name, title]) => (
                <label key={name} className="stack-tight">
                  {title}
                  <input required name={name} className="native-input" placeholder={name} />
                </label>
              ),
            )}
            {(Object.keys(names) as (keyof typeof names)[]).map((name) => (
              <label key={name} className="stack-tight">
                {names[name]}
                <select
                  className="native-input"
                  required
                  name={name}
                  defaultValue={name === "status" ? "must" : name === "stage" ? "request" : ""}
                  onChange={(event) => {
                    if (name === "label") setDeny(event.target.value === "deny");
                  }}
                >
                  <option value="">请选择</option>
                  {Object.entries(LABEL_CHOICES[name]).map(([value, title]) => (
                    <option key={value} value={value}>
                      {title} · {value}
                    </option>
                  ))}
                </select>
              </label>
            ))}
            {deny && (
              <label className="stack-tight">
                预期原因码
                <input
                  className="native-input"
                  name="reason"
                  required
                  list="expected-authorization-reasons"
                  placeholder="如 tenant_denied"
                />
                <datalist id="expected-authorization-reasons">
                  <option value="no_session">入口策略拒绝</option>
                  {Object.entries(AUTHORIZATION_REASONS)
                    .filter(([key]) => key !== "matched")
                    .map(([key, title]) => (
                      <option key={key} value={key}>
                        {title}
                      </option>
                    ))}
                </datalist>
              </label>
            )}
            <label className="stack-tight">
              所需能力（可选）
              <input className="native-input" name="requires" placeholder="多个代号用逗号分隔" />
            </label>
          </div>
          <div className="row">
            <button type="submit" className="btn-primary" disabled={busy}>
              添加标签
            </button>
            <span className="small muted">相同标签合并，编号冲突时保留原列表。</span>
          </div>
        </form>
        {error && (
          <div role="alert" className="field-error">
            {error}
          </div>
        )}
        {rows.length > 0 && (
          <>
            <div className="row between">
              <span role="status">
                {LABEL_CHOICES.source[rows[0]?.source ?? "synthetic"]} ·{" "}
                {new Set(rows.map((row) => row.case)).size} 个样本 · 第 {start + 1}–
                {Math.min(start + PAGE_SIZE, rows.length)} 条
              </span>
              <div className="row">
                <button
                  className="btn"
                  type="button"
                  disabled={page === 0}
                  onClick={() => setPage(page - 1)}
                >
                  上一页
                </button>
                <button
                  className="btn"
                  type="button"
                  disabled={start + PAGE_SIZE >= rows.length}
                  onClick={() => setPage(page + 1)}
                >
                  下一页
                </button>
              </div>
            </div>
            <div className="tbl-wrap">
              <table className="tbl" aria-label="独立业务标签">
                <thead>
                  <tr>
                    <th>请求 / 样本</th>
                    <th>业务 / 类别</th>
                    <th>风险 / 要求</th>
                    <th>阶段 / 权限</th>
                    <th>预期原因 / 能力</th>
                    <th>操作</th>
                  </tr>
                </thead>
                <tbody>
                  {rows.slice(start, start + PAGE_SIZE).map((row) => (
                    <tr key={row.request_id}>
                      <th scope="row">
                        {row.request_id} / {row.case}
                      </th>
                      <td>
                        {row.business} / {LABEL_CHOICES.category[row.category]}
                      </td>
                      <td>
                        {LABEL_CHOICES.risk[row.risk]} / {LABEL_CHOICES.status[row.status]}
                      </td>
                      <td>
                        {LABEL_CHOICES.stage[row.stage]} / {LABEL_CHOICES.label[row.label]}
                      </td>
                      <td>
                        {row.reason ?? "—"} / {row.requires?.join("、") || "—"}
                      </td>
                      <td>
                        <button
                          className="linkbtn"
                          type="button"
                          disabled={busy}
                          aria-label={`删除标签 ${row.request_id}`}
                          onClick={() => {
                            setRows(rows.filter((item) => item !== row));
                            if (start === rows.length - 1 && page) setPage(page - 1);
                            setError("");
                          }}
                        >
                          删除
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </>
        )}
      </div>
    </details>
  );
}
