import type { BusinessAiStats } from "../../api/types.ts";
import { fmtInt } from "../../lib/format.ts";
import { Card } from "../../ui/Page.tsx";
import { coverageRate } from "./business-coverage.ts";

export function BusinessCoverage({
  stats,
  complete,
}: {
  stats: BusinessAiStats;
  complete: boolean;
}) {
  const rates = [
    ["实际调用", stats.attempted],
    ["收到回答", stats.completed],
    ["明确结论", stats.conclusive],
    ["决定前明确结论", stats.pre_decision],
  ] as const;
  const outcomes = [
    ["放行", stats.allowed],
    ["拦截", stats.blocked],
    ["本应拦截", stats.would_block],
    ["例外放行", stats.unjudged],
  ] as const;
  const states = [
    ["排队中", stats.queued],
    ["等待回答", stats.started],
    ["尚未发出", stats.unsent],
    ["已丢弃", stats.dropped],
    ["调用失败", stats.failed],
    ["无法判断", stats.unknown],
    ["输入不完整", stats.partial],
    ["决定前收到回答", stats.pre_decision_completed],
    ["事后收到回答", stats.late],
  ] as const;
  return (
    <Card
      title="业务请求 AI 覆盖率"
      aside={`${complete ? "" : "部分记录 · "}业务 ${fmtInt(stats.requests)} · 公开静态资源 ${fmtInt(stats.static_requests)}`}
      className="ov-section"
    >
      <div className="ov-coverage">
        <dl className="ov-rates">
          {rates.map(([label, count]) => (
            <div key={label}>
              <dt>{label}</dt>
              <dd className="tnum">
                <strong>{coverageRate(count, stats.requests)}</strong>
                <span className="small muted">
                  {fmtInt(count)} / {fmtInt(stats.requests)}
                </span>
              </dd>
            </div>
          ))}
        </dl>
        <p className="ov-note">
          按请求编号去重，分批和重试合计一次。明确结论要求输入完整且模型回答允许或拒绝。
        </p>
        <div className="ov-coverage-line">
          <strong>网关决定</strong>
          {outcomes.map(([label, count]) => (
            <span key={label}>
              {label} <b className="tnum">{fmtInt(count)}</b>
            </span>
          ))}
        </div>
        <div className="ov-coverage-line">
          <strong>分析进度</strong>
          {states.map(([label, count]) => (
            <span key={label}>
              {label} <b className="tnum">{fmtInt(count)}</b>
            </span>
          ))}
        </div>
        <p className="ov-note">同一请求可以同时计入多项进度。排队中和已丢弃的任务可能尚未发出。</p>
      </div>
    </Card>
  );
}
