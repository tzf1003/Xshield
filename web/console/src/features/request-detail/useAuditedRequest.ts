import { useEffect } from "react";
import { useRequestDetail } from "../../api/queries.ts";
import { analysisPending } from "./business-ai.ts";

/** Most decision details are immutable. Revisit pending analyses while
 * visible, backing off if the writer has not delivered a terminal result. */
export function useAuditedRequest(id: string | null) {
  const detail = useRequestDetail(id);
  const { refetch } = detail;
  const pending = analysisPending(detail.data?.trace.business_ai);
  useEffect(() => {
    if (!id || !pending) return;
    let cancelled = false;
    let delay = 2_000;
    let timer: number;
    const poll = async () => {
      if (!document.hidden) {
        const next = await refetch({ cancelRefetch: false });
        if (!analysisPending(next.data?.trace.business_ai)) return;
        delay = Math.min(30_000, delay * 2);
      }
      if (!cancelled) timer = window.setTimeout(poll, delay);
    };
    timer = window.setTimeout(poll, delay);
    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [id, pending, refetch]);
  return detail;
}
