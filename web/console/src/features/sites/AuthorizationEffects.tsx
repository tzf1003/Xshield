import { Link } from "@tanstack/react-router";
import { useState } from "react";
import { qs } from "../../api/client.ts";
import { useRequests } from "../../api/queries.ts";
import { useNowBucket } from "../../app/scope.ts";
import { isAuthorizationReason, serializeFilter } from "../../lib/filter-dsl.ts";
import { fmtInt, fmtMs } from "../../lib/format.ts";
import { authorizationReason } from "../../lib/vocab.ts";
import { Card, ErrorBar, Loading, Tile } from "../../ui/Page.tsx";
import { AuthorizationReportDialog } from "../overview/AuthorizationReportDialog.tsx";
import { authorizationEffects } from "./authorization-effects.ts";
import { DAY_MS, RECENT_ROWS } from "./route-records.ts";

export function AuthorizationEffects({ site }: { site: string }) {
  const now = useNowBucket(60_000);
  const [reason, setReason] = useState("");
  const records = useRequests(
    qs({ site, since_millis: now - DAY_MS, until_millis: now, limit: RECENT_ROWS }),
  );
  const rows = records.data?.rows ?? [];
  const stats = authorizationEffects(rows, reason);
  const reasons = new Set(stats.reasons.keys());
  if (reason) reasons.add(reason);
  const { request, jev } = stats;
  return (
    <Card title="授权效果 · 最近 24 小时" aside={<AuthorizationReportDialog />}>
      {records.isError ? (
        <ErrorBar error={records.error} onRetry={() => void records.refetch()} />
      ) : records.isPending ? (
        <Loading height={80} />
      ) : (
        <div className="stack-tight">
          <div className="row between">
            <label className="row small">
              授权原因
              <select
                className="native-input"
                aria-label="授权原因"
                value={reason}
                onChange={(event) => setReason(event.target.value)}
              >
                <option value="">全部原因（{fmtInt(stats.total)}）</option>
                {[...reasons].map((code) => (
                  <option key={code} value={code}>
                    {authorizationReason(code)}（{fmtInt(stats.reasons.get(code) ?? 0)}）
                  </option>
                ))}
              </select>
            </label>
            {isAuthorizationReason(reason) ? (
              <Link
                to="/requests"
                search={{
                  site,
                  range: "24h",
                  q: serializeFilter({ authorization_reason: reason }),
                }}
              >
                追溯同一原因的请求
              </Link>
            ) : null}
          </div>
          <div className="small muted">
            按本站最近 {fmtInt(rows.length)}{" "}
            条已判定记录中的授权请求计算，包含时间窗内的各配置版本。
            {records.data?.next_cursor ? "样本已截断。" : ""}
          </div>
          {stats.count === 0 ? (
            <div className="small muted">样本内暂无符合条件的授权请求。</div>
          ) : (
            <div className="tiles" aria-live="polite">
              <Tile label="授权请求" value={fmtInt(stats.count)} sub="按最终结论统计" />
              <Tile
                label="拦截"
                value={fmtInt(stats.blocked)}
                sub={`本应拦截 ${fmtInt(stats.wouldBlock)}`}
              />
              <Tile
                label={`请求总耗时 p95 · ${fmtInt(request.count)} 条`}
                value={fmtMs(request.p95)}
                sub={`p50 ${fmtMs(request.p50)} · p99 ${fmtMs(request.p99)}`}
              />
              <Tile
                label={`Jev 耗时 p95 · ${fmtInt(jev.count)} 条`}
                value={fmtMs(jev.p95)}
                sub={`p50 ${fmtMs(jev.p50)} · p99 ${fmtMs(jev.p99)}`}
              />
            </div>
          )}
        </div>
      )}
    </Card>
  );
}
