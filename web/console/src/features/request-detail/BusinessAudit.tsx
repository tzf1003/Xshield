import type { RequestDetail, RequestRow } from "../../api/types.ts";
import { fmtInt, fmtMs } from "../../lib/format.ts";
import { shortRequestId } from "../../lib/ids.ts";
import { DecisionTag, JevCell, OutcomeTag } from "../../ui/Badges.tsx";
import { Card, Kv, Notice } from "../../ui/Page.tsx";
import { SafeText } from "../../ui/SafeText.tsx";
import {
  analysisLabel,
  answerText,
  batchText,
  deliveryText,
  evidenceText,
  failureText,
  policyText,
  targetRows,
} from "./business-ai.ts";
import { LinkedRequest } from "./parts.tsx";

export function AuditDecisionTag({ row }: { row: RequestRow }) {
  if (
    row.decision_path === "jev_unavailable" &&
    row.business_ai_mode === "sync" &&
    row.business_ai_status === "dropped" &&
    row.status === 503
  ) {
    return (
      <span className="tag tag-path" title="判定排队超时或服务不可用，网关返回 503">
        判定不可用
      </span>
    );
  }
  return <DecisionTag path={row.decision_path} />;
}

export function AuditJevCell({ row }: { row: RequestRow }) {
  if (row.business_ai_mode === "async" && row.business_ai_status) {
    return <span className="small">{analysisLabel("async", row.business_ai_status)}</span>;
  }
  if (row.jev?.failure) {
    const info = failureText(row.jev.failure);
    return (
      <span className="jev-cell fail" title={info.desc}>
        {info.short}
      </span>
    );
  }
  return <JevCell jev={row.jev} />;
}

export function BusinessAudit({ detail }: { detail: RequestDetail }) {
  const { summary, trace, sources } = detail;
  const ai = trace.business_ai;
  if (ai?.version !== 1) return null;
  const evidence = evidenceText(ai);
  const counts = batchText(ai);
  const rows = targetRows(ai);
  const isStatic = ai.mode === "static";
  const queue =
    ai.mode === "sync" && trace.timing?.queue_us !== undefined
      ? `${fmtInt(trace.timing.queue_us)} μs`
      : fmtMs(ai.queue_ms);
  return (
    <Card
      title="业务判定"
      aside={<span aria-live="polite">{analysisLabel(ai.mode, ai.status)}</span>}
    >
      <div className="rd-audit">
        <Kv
          items={[
            [
              "网关决定",
              <span className="row" key="outcome">
                <OutcomeTag outcome={summary.outcome} />
                {deliveryText(detail)}
              </span>,
            ],
            ["生效策略", policyText(ai)],
            ["原因来源", evidence.source],
          ]}
        />
        {!isStatic && (
          <>
            <Kv
              items={[
                ["操作", evidence.action],
                ["页面报告", evidence.hook],
                [ai.mode === "async" ? "事后分析" : "判定状态", answerText(ai)],
                ["调用", counts.calls],
                ["分批", counts.batches],
                ["耗时", `队列 ${queue} · 模型 ${fmtMs(ai.model_ms)}`],
                ["模型依据", `${evidence.reason} · ${evidence.references}`],
              ]}
            />
            {ai.mode === "async" && (
              <Notice tone="info">事后分析仅用于审计，网关决定保持原样。</Notice>
            )}
            {ai.partial && <Notice>模型输入或分批覆盖不完整。</Notice>}
            {rows.length > 0 && (
              <div className="tbl-wrap">
                <table className="tbl" aria-label="目标与操作依据">
                  <thead>
                    <tr>
                      <th scope="col">目标摘要</th>
                      <th scope="col">源站操作</th>
                      <th scope="col">页面状态</th>
                      <th scope="col">来源请求</th>
                    </tr>
                  </thead>
                  <tbody>
                    {rows.map((target) => (
                      <tr key={target.key}>
                        <td className="mono rd-audit-target">
                          <SafeText text={target.object} />
                        </td>
                        <td>{target.originText}</td>
                        <td>
                          {target.pageText}
                          {target.conflict && <strong> · 冲突</strong>}
                        </td>
                        <td>
                          {target.source ? (
                            sources[target.source] ? (
                              <LinkedRequest id={target.source}>
                                {shortRequestId(target.source)}
                              </LinkedRequest>
                            ) : (
                              <span className="muted">未查到来源记录</span>
                            )
                          ) : (
                            "未关联"
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
            {ai.targets_omitted > 0 && (
              <span className="small muted">
                审计样本省略了 {fmtInt(ai.targets_omitted)} 个目标。
              </span>
            )}
          </>
        )}
      </div>
    </Card>
  );
}
