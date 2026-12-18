import type { RequestRow } from "../../api/types.ts";

type Sample = Pick<
  RequestRow,
  "decision_path" | "authorization_reason" | "outcome" | "total_ms" | "jev"
>;

/** Nearest rank over recorded durations. A missing timer is distinct from a sub-millisecond result. */
function latency(durations: (number | null | undefined)[]) {
  const sorted = durations
    .filter((ms): ms is number => typeof ms === "number" && Number.isFinite(ms) && ms >= 0)
    .sort((a, b) => a - b);
  const at = (fraction: number) => sorted[Math.ceil(sorted.length * fraction) - 1] ?? null;
  return { count: sorted.length, p50: at(0.5), p95: at(0.95), p99: at(0.99) };
}

/** A matched rule can still be refused by Jev. Count the final outcome independently of the reason. */
export function authorizationEffects(rows: Sample[], reason: string) {
  const relevant = rows.filter(
    (row) => row.authorization_reason || row.decision_path === "authorization_denied",
  );
  const reasons = new Map<string, number>();
  for (const row of relevant) {
    const code = row.authorization_reason;
    if (code) reasons.set(code, (reasons.get(code) ?? 0) + 1);
  }
  const selected = reason
    ? relevant.filter((row) => row.authorization_reason === reason)
    : relevant;
  return {
    reasons,
    total: relevant.length,
    count: selected.length,
    blocked: selected.filter((row) => row.outcome === "blocked").length,
    wouldBlock: selected.filter((row) => row.outcome === "would_block").length,
    request: latency(selected.map((row) => row.total_ms)),
    jev: latency(selected.map((row) => row.jev?.ms)),
  };
}
