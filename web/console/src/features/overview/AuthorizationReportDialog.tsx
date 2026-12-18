import { Modal } from "antd";
import { useState } from "react";
import { fmtInt } from "../../lib/format.ts";
import { SafeText } from "../../ui/SafeText.tsx";
import { AuthorizationLabels } from "./AuthorizationLabels.tsx";
import { LABEL_CHOICES } from "./authorization-labels.ts";
import {
  type AuthorizationReport,
  CATEGORIES,
  METRICS,
  parseAuthorizationReport,
  percentagePointChange,
  reportGroups,
  SAMPLE_COUNTS,
} from "./authorization-report.ts";

const MAX_BYTES = 8 * 1024 * 1024;

function percent(value: number | null) {
  return value === null ? "—" : `${(value * 100).toFixed(3)}%`;
}

function category(key: string) {
  return Object.hasOwn(CATEGORIES, key) ? CATEGORIES[key as keyof typeof CATEGORIES] : key;
}

function ReportView({
  report,
  baseline,
}: {
  report: AuthorizationReport;
  baseline: AuthorizationReport | null;
}) {
  const [group, setGroup] = useState("");
  const choices = reportGroups(report, baseline);
  const selected = choices.find((option) => option.label === group);
  const metrics = selected ? selected.current : report.metrics;
  const prior = selected ? selected.baseline : baseline?.metrics;
  const comparable = report.source !== null && report.source === baseline?.source;
  const priorGates = new Map(baseline?.gates.map((gate) => [gate.name, gate]));
  const currentGates = new Map(report.gates.map((gate) => [gate.name, gate]));
  const failed = report.gates.filter((gate) => !gate.ok).length;
  const source = report.source ? LABEL_CHOICES.source[report.source] : "空标签集";
  return (
    <div className="stack">
      <div className="row between">
        <strong>
          {baseline && "当前 · "}
          {source} · {fmtInt(report.counts.cases)} 个独立样本
        </strong>
        <span className={failed ? "field-warn" : ""}>
          报告门禁{failed ? `未通过（${failed} 项未达标）` : "通过"}
        </span>
      </div>
      {baseline && (
        <div className="stack-tight">
          <strong>
            基线 · {baseline.source ? LABEL_CHOICES.source[baseline.source] : "空标签集"} ·{" "}
            {fmtInt(baseline.counts.cases)} 个独立样本 · 门禁{baseline.passed ? "通过" : "未通过"}
          </strong>
          <div className={comparable ? "small muted" : "field-warn"}>
            {comparable
              ? "差值为当前减基线。请核对两版样本与评分口径，汇总报告无法确认样本是否相同。"
              : "样本来源不同或标签集为空，仅并列展示。"}
          </div>
        </div>
      )}
      <div className="stack-tight">
        <label className="row small">
          评分分组
          <select
            aria-label="评分分组"
            className="native-input"
            value={selected?.label ?? ""}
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
                {baseline && (
                  <>
                    <th>基线比例 · 分子 / 分母 · 95% 区间</th>
                    <th>差值</th>
                  </>
                )}
              </tr>
            </thead>
            <tbody>
              {(Object.keys(METRICS) as (keyof typeof METRICS)[]).map((key) => {
                const item = metrics?.[key];
                const old = prior?.[key];
                return (
                  <tr key={key}>
                    <th scope="row">{METRICS[key]}</th>
                    {item ? (
                      <>
                        <td>
                          {fmtInt(item.num)} / {fmtInt(item.den)}
                        </td>
                        <td>{percent(item.value)}</td>
                        <td>{item.ci95 ? item.ci95.map(percent).join(" – ") : "—"}</td>
                      </>
                    ) : (
                      <td colSpan={3}>当前无此分组</td>
                    )}
                    {baseline && (
                      <>
                        <td>
                          {old ? (
                            <>
                              {percent(old.value)} · {fmtInt(old.num)} / {fmtInt(old.den)}
                              <br />
                              {old.ci95 ? old.ci95.map(percent).join(" – ") : "—"}
                            </>
                          ) : (
                            "基线无此分组"
                          )}
                        </td>
                        <td>
                          {comparable && old && item
                            ? percentagePointChange(item.value, old.value)
                            : "—"}
                        </td>
                      </>
                    )}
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
                {baseline && (
                  <>
                    <th>基线实测 · 要求</th>
                    <th>门禁变化</th>
                  </>
                )}
              </tr>
            </thead>
            <tbody>
              {Array.from(new Set([...currentGates.keys(), ...priorGates.keys()]), (name) => {
                const gate = currentGates.get(name);
                const old = priorGates.get(name);
                return (
                  <tr key={name}>
                    <th scope="row">
                      <SafeText text={name} />
                    </th>
                    {gate ? (
                      <>
                        <td>
                          {gate.limit.includes("%") ? percent(gate.value) : fmtInt(gate.value)}
                        </td>
                        <td>
                          <SafeText text={gate.limit} />
                        </td>
                        <td className={gate.ok ? "" : "field-warn"}>
                          {gate.ok ? "通过" : "未通过"}
                        </td>
                      </>
                    ) : (
                      <td colSpan={3}>当前无此项</td>
                    )}
                    {baseline && (
                      <>
                        <td>
                          {old ? (
                            <>
                              {old.limit.includes("%") ? percent(old.value) : fmtInt(old.value)} ·{" "}
                              <SafeText text={old.limit} />
                            </>
                          ) : (
                            "—"
                          )}
                        </td>
                        <td>
                          {old ? (old.ok ? "通过" : "未通过") : "新增"} →{" "}
                          {gate ? (gate.ok ? "通过" : "未通过") : "移除"}
                        </td>
                      </>
                    )}
                  </tr>
                );
              })}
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
              {baseline && `（基线 ${fmtInt(baseline.counts[key])}）`}
            </li>
          ))}
        </ul>
      </details>
    </div>
  );
}

function ReportInput({
  title,
  setReport,
}: {
  title: string;
  setReport: (value: AuthorizationReport | null) => void;
}) {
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
      <label className="row">
        {title}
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
    </div>
  );
}

function ReportFile() {
  const [report, setReport] = useState<AuthorizationReport | null>(null);
  const [baseline, setBaseline] = useState<AuthorizationReport | null>(null);
  const [baselineInput, setBaselineInput] = useState(0);
  return (
    <div className="stack">
      <div className="small muted">
        选择权限评估命令导出的
        report.json。文件仅在本地读取，关闭后清除。报告独立于线上站点和时间范围。
      </div>
      <AuthorizationLabels maxBytes={MAX_BYTES} />
      <ReportInput title="选择评分报告" setReport={setReport} />
      <div className="row between">
        <ReportInput key={baselineInput} title="选择基线报告（可选）" setReport={setBaseline} />
        {baseline && (
          <button
            type="button"
            className="linkbtn"
            onClick={() => {
              setBaseline(null);
              setBaselineInput(baselineInput + 1);
            }}
          >
            移除基线
          </button>
        )}
      </div>
      {report && <ReportView report={report} baseline={baseline} />}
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
