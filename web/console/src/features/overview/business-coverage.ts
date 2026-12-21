/** Preserve a visible gap even when ordinary rounding would show 100%. */
export function coverageRate(count: number, requests: number): string {
  if (requests <= 0 || count < 0 || count > requests) return "—";
  if (count === requests) return "100%";
  if (count === 0) return "0%";
  const percent = (count / requests) * 100;
  if (percent > 99.99) return ">99.99%";
  if (percent < 0.01) return "<0.01%";
  return `${Number(percent.toFixed(2))}%`;
}
