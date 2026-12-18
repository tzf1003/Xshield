import { Modal } from "antd";
import { useState } from "react";
import { fmtInt } from "../../lib/format.ts";
import { SafeText } from "../../ui/SafeText.tsx";
import {
  type AuthorizationReport,
  CATEGORIES,
  DIMENSIONS,
  METRICS,
  parseAuthorizationReport,
  SAMPLE_COUNTS,
} from "./authorization-report.ts";

const MAX_BYTES = 8 * 1024 * 1024;

function percent(value: number | null) {
  return value === null ? "—" : `${(value * 100).toFixed(3)}%`;
}

function category(key: string) {
  return Object.hasOwn(CATEGORIES, key) ? CATEGORIES[key as keyof typeof CATEGORIES] : key;
}

function ReportView({ report }: { report: AuthorizationReport }) {
  const [group, setGroup] = useState("");
  const choices = (Object.keys(DIMENSIONS) as (keyof typeof DIMENSIONS)[]).flatMap((dimension) =>
    Object.entries(report.groups[dimension]).map(([name, metrics]) => ({
      label: `${DIMENSIONS[dimension]} · ${name}`,
      metrics,
    })),
  );
  const metrics = choices.find((option) => option.label === group)?.metrics ?? report.metrics;
  const failed = report.gates.filter((gate) => !gate.ok).length;
  const source =
    report.source === "real"
      ? "脱敏真实样本"
      : report.source === "synthetic"
        ? "合成样本"
        : "空标签集";
  return (
    <div className="stack">
      <div className="row between">
        <strong>
          {source} · {fmtInt(report.counts.cases)} 个独立样本
        </strong>
        <span className={failed ? "field-warn" : ""}>
          报告门禁{failed ? `未通过（${failed} 项未达标）` : "通过"}
        </span>
      </div>
      <div className="stack-tight">
        <label className="row small">
          评分分组
          <select
            aria-label="评分分组"
            className="native-input"
            value={group}
            onChange={(event) => setGroup(event.target.value)}
          >
            <option value="">全部样本</option>
            {choices.map(({ label }) => (
              <option key={label} value={label}>
                <SafeText text={label} />
              </option>
            ))}
          </select>
        </label>
        <div className="tbl-wrap">
          <table className="tbl" aria-label="授权评分">
            <thead>
              <tr>
                <th>分项指标</th>
                <th>分子 / 分母</th>
                <th>比例</th>
                <th>Wilson 95% 置信区间</th>
              </tr>
            </thead>
            <tbody>
              {(Object.keys(METRICS) as (keyof typeof METRICS)[]).map((key) => {
                const item = metrics[key];
                return (
                  <tr key={key}>
                    <th scope="row">{METRICS[key]}</th>
                    <td>
                      {fmtInt(item.num)} / {fmtInt(item.den)}
                    </td>
                    <td>{percent(item.value)}</td>
                    <td>{item.ci95 ? item.ci95.map(percent).join(" – ") : "—"}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
        <div className="small muted">
          分组只影响分项指标。门禁和覆盖按整份报告展示，结论仅适用于该批样本。
        </div>
      </div>
      <details open>
        <summary>
          门禁（{report.gates.length - failed} / {report.gates.length} 通过）
        </summary>
        <div className="tbl-wrap">
          <table className="tbl" aria-label="报告门禁">
            <thead>
              <tr>
                <th>检查项</th>
                <th>实测</th>
                <th>要求</th>
                <th>结果</th>
              </tr>
            </thead>
            <tbody>
              {report.gates.map((gate) => (
                <tr key={gate.name}>
                  <th scope="row">
                    <SafeText text={gate.name} />
                  </th>
                  <td>{gate.limit.includes("%") ? percent(gate.value) : fmtInt(gate.value)}</td>
                  <td>
                    <SafeText text={gate.limit} />
                  </td>
                  <td className={gate.ok ? "" : "field-warn"}>{gate.ok ? "通过" : "未通过"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </details>
      <details>
        <summary>样本与类别覆盖（缺测 {report.missing_categories.length} 类）</summary>
        {report.missing_categories.length > 0 ? (
          <p className="field-warn">
            缺测类别 · <SafeText text={report.missing_categories.map(category).join("、")} />
          </p>
        ) : null}
        <div className="tbl-wrap">
          <table className="tbl" aria-label="类别覆盖">
            <thead>
              <tr>
                <th>类别</th>
                <th>有效正常 / 正常</th>
                <th>违规</th>
                <th>入口拒绝</th>
                <th>有效必测</th>
                <th>高风险漏拦 / 必测</th>
                <th>漏拦</th>
                <th>观察</th>
              </tr>
            </thead>
            <tbody>
              {Object.entries(report.coverage).map(([name, row]) => (
                <tr key={name}>
                  <th scope="row">
                    <SafeText text={category(name)} />
                  </th>
                  <td>
                    {fmtInt(row.normal_samples)} / {fmtInt(row.normal)}
                  </td>
                  <td>{fmtInt(row.violations)}</td>
                  <td>{fmtInt(row.entry_policy)}</td>
                  <td>{fmtInt(row.covered)}</td>
                  <td>
                    {fmtInt(row.high_risk_misses)} / {fmtInt(row.high_risk)}
                  </td>
                  <td>{fmtInt(row.misses + row.entry_misses)}</td>
                  <td>{fmtInt(row.observed)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <ul className="changes">
          {(Object.keys(SAMPLE_COUNTS) as (keyof typeof SAMPLE_COUNTS)[]).map((key) => (
            <li key={key}>
              {SAMPLE_COUNTS[key]} · {fmtInt(report.counts[key])}
            </li>
          ))}
        </ul>
      </details>
    </div>
  );
}

function ReportFile() {
  const [report, setReport] = useState<AuthorizationReport | null>(null);
  const [error, setError] = useState("");
  const [reading, setReading] = useState(false);
  const load = async (file: File) => {
    setReport(null);
    setError("");
    if (file.size > MAX_BYTES) {
      setError("报告超过 8 MiB，请选择较小的汇总文件。");
      return;
    }
    setReading(true);
    try {
      const next = parseAuthorizationReport(await file.text());
      if (!next) setError("文件格式或指标有误，请选择权限评估导出的 report.json。");
      setReport(next);
    } catch {
      setError("无法读取报告，请重新选择文件。");
    } finally {
      setReading(false);
    }
  };
  return (
    <div className="stack">
      <div className="small muted">
        选择权限评估命令导出的
        report.json。文件仅在本地读取，关闭后清除。报告独立于线上站点和时间范围。
      </div>
      <label className="row">
        选择评分报告
        <input
          type="file"
          accept=".json,application/json"
          disabled={reading}
          onChange={(event) => {
            const file = event.target.files?.[0];
            if (file) void load(file);
            else {
              setReport(null);
              setError("");
            }
          }}
        />
      </label>
      {error ? (
        <div className="field-error" role="alert">
          {error}
        </div>
      ) : null}
      {report ? <ReportView report={report} /> : null}
    </div>
  );
}

export function AuthorizationReportDialog() {
  const [open, setOpen] = useState(false);
  return (
    <>
      <button type="button" className="btn" onClick={() => setOpen(true)}>
        导入授权评分报告…
      </button>
      {open ? (
        <Modal open title="授权评分报告" width={900} footer={null} onCancel={() => setOpen(false)}>
          <ReportFile />
        </Modal>
      ) : null}
    </>
  );
}
