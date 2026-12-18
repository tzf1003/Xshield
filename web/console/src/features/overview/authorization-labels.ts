import { isRecord } from "../../lib/storage.ts";
import { CATEGORIES } from "./authorization-report.ts";

export const LABEL_CHOICES = {
  source: { synthetic: "合成样本", real: "脱敏真实样本" },
  category: CATEGORIES,
  risk: { low: "低", medium: "中", high: "高" },
  label: { allow: "允许", deny: "拒绝", unknown: "未知" },
  stage: { request: "请求", response: "响应" },
  status: { must: "必测", known_gap: "已知缺口" },
};

type Label = { [K in keyof typeof LABEL_CHOICES]: keyof (typeof LABEL_CHOICES)[K] } & {
  request_id: string;
  case: string;
  business: string;
  reason: string | null;
  requires?: string[];
};
const fields = [
  "request_id",
  "case",
  "business",
  ...Object.keys(LABEL_CHOICES),
  "reason",
  "requires",
];
const code = (v: unknown) =>
  typeof v === "string" && /^[\p{L}\p{N}_][\p{L}\p{N}_.:/-]{0,127}$/u.test(v) && !v.includes("//");

type Batch = { ok: true; rows: Label[] } | { ok: false; error: string };

// Use the same closed contract for the manual form and imported JSONL. Build a new
// batch so a conflict on the last line cannot change the previously reviewed rows.
export function mergeLabels(rows: Label[], text: string): Batch {
  const ids = new Map(rows.map((row) => [row.request_id, row]));
  const cases = new Map(rows.map((row) => [row.case, row]));
  let source = rows[0]?.source;
  let found = false;
  for (const [index, line] of text.split(/\r\n?|\n/).entries()) {
    if (!line.trim()) continue;
    found = true;
    const fail = (message: string): Batch => ({
      ok: false,
      error: `第 ${index + 1} 行 · ${message}`,
    });
    let raw: unknown;
    try {
      raw = JSON.parse(line);
    } catch {
      return fail("请按 JSONL 格式每行填写一个标签对象");
    }
    if (!isRecord(raw) || Object.keys(raw).some((k) => !fields.includes(k)))
      return fail("仅接受独立授权标签字段");
    // Labels are flat. Count JSON key tokens before accepting JSON.parse's last value for a duplicate key.
    if (line.match(/"(?:[^"\\]|\\.)*"\s*:/g)?.length !== Object.keys(raw).length)
      return fail("存在重复字段或嵌套对象");
    for (const key of ["request_id", "case", "business"])
      if (!code(raw[key])) return fail(`${key} 需要 1–128 个字符的有效代号`);
    for (const [key, choices] of Object.entries(LABEL_CHOICES)) {
      const value = raw[key];
      if (typeof value !== "string" || !Object.hasOwn(choices, value))
        return fail(`请核对 ${key} 的取值`);
    }
    if (raw.label === "deny" ? !code(raw.reason) : raw.reason !== null)
      return fail("拒绝需填写预期原因码，允许或未知的 reason 应为 null");
    if (raw.label === "deny" && (raw.category === "response") !== (raw.stage === "response"))
      return fail("响应违规的类别和阶段都应为响应");
    if (raw.requires !== undefined && (!Array.isArray(raw.requires) || !raw.requires.every(code)))
      return fail("requires 需要能力代号数组");
    const row = raw as Label;
    if (source && row.source !== source) return fail("合成样本和真实样本请分开导出");
    source = row.source;
    const previous = ids.get(row.request_id) ?? cases.get(row.case);
    if (
      previous &&
      fields.some(
        (key) =>
          key !== "request_id" &&
          JSON.stringify(previous[key as keyof Label]) !== JSON.stringify(raw[key]),
      )
    )
      return fail("同一请求编号或样本编号的标签冲突");
    ids.set(row.request_id, row);
    cases.set(row.case, row);
  }
  return found ? { ok: true, rows: [...ids.values()] } : { ok: false, error: "文件中没有标签" };
}

export function labelsJsonl(rows: Label[]) {
  return rows.map((row) => JSON.stringify(row)).join("\n") + "\n";
}
export type { Label };
