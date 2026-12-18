import { Modal } from "antd";
import { useState } from "react";
import { entryProblem, parseMethodKey, staticFile, suggestEntry } from "../../lib/patterns.ts";

/** Review separately from the site draft. Closing the dialog leaves even a valid proposal unapplied. */
export function EntryMigration({
  entries,
  bypass,
  onChange,
}: {
  entries: string[];
  bypass: string[];
  onChange: (entries: string[]) => void;
}) {
  const [proposal, setProposal] = useState<string | null>(null);
  if (!entries.length || !entries.every((entry) => entry.startsWith("/"))) return null;
  const next = (proposal ?? "")
    .split("\n")
    .map((line) => line.trim())
    .filter(Boolean);
  const bad = next.findIndex((line) => !parseMethodKey(line).ok);
  const error =
    next.length < 1 || next.length > 64
      ? "请保留 1 至 64 条入口"
      : bad >= 0
        ? `请核对第 ${bad + 1} 条的方法和路径，动态段写成 {id}`
        : entryProblem(next);
  const incompatible = bypass.filter((path) => !staticFile(path));
  return (
    <div className="stack-tight">
      <div className="row">
        <span className="small muted">纯路径入口适用于所有方法。</span>
        <button
          type="button"
          className="linkbtn"
          onClick={() => setProposal(entries.map(suggestEntry).join("\n"))}
        >
          查看方法入口迁移建议…
        </button>
      </div>
      <Modal
        open={proposal !== null}
        onCancel={() => setProposal(null)}
        footer={null}
        title="核对方法入口迁移建议"
      >
        <div className="stack">
          <div className="small">
            建议按路径名称推测方法。请逐项核对，多个方法分行填写。保存后只有列出的方法和路径能作为入口。
          </div>
          {entries.some((entry) => entry.endsWith("*")) ? (
            <div className="notice">
              原来的 * 可匹配多段后缀。{"{id}"} 只匹配一个非空段，请为其他路径分别登记入口。
            </div>
          ) : null}
          {incompatible.length ? (
            <div className="notice">
              迁移后只允许 GET、HEAD
              绕过精确静态文件。以下规则保留在草稿里，请在“绕过”中调整后再保存。
              <div className="mono">{incompatible.join("、")}</div>
            </div>
          ) : null}
          <div className="stack-tight">
            <div className="field-label">当前入口</div>
            <div className="small mono">{entries.join("、")}</div>
          </div>
          <label className="stack-tight">
            <span className="field-label">建议入口（每行一条）</span>
            <textarea
              className="native-input mono"
              rows={Math.min(12, Math.max(4, next.length + 1))}
              value={proposal ?? ""}
              onChange={(event) => setProposal(event.target.value)}
            />
          </label>
          {error ? (
            <div className="field-error" role="alert">
              {error}
            </div>
          ) : null}
          <div className="row between">
            <button type="button" className="btn" onClick={() => setProposal(null)}>
              取消
            </button>
            <button
              type="button"
              className="btn-primary"
              disabled={!!error}
              onClick={() => {
                setProposal(null);
                onChange(next);
              }}
            >
              确认并写入草稿
            </button>
          </div>
        </div>
      </Modal>
    </div>
  );
}
