// The change history of a site (docs/06 6.4.9): every version with its kind, who made it, its note and what it changed
// against the version before. Two versions can be compared (the address keeps the pair as `diff=a..b`); a version can be
// read in full, rolled back to, or used to find the requests it judged. The full text of a version opens in a row of
// its own under its summary, across the whole table, so its lines are kept and it scrolls sideways instead. An automatic
// version (written by the learning task) can be undone: the rollback goes back to the version before it, and its note
// is the reason the rollback starts from.

import { Link } from "@tanstack/react-router";
import { Fragment, useState } from "react";
import { useVersions } from "../../api/queries.ts";
import type { ChangeKind, SiteDetail, SiteSpec, SiteVersion } from "../../api/types.ts";
import { useSetSearch } from "../../app/scope.ts";
import { semanticChanges, yamlDiff } from "../../lib/diff.ts";
import { fmtInt, fmtLocalDateTime } from "../../lib/format.ts";
import { AUTHOR_LABEL } from "../../lib/vocab.ts";
import { specToYaml } from "../../lib/yaml.ts";
import { ErrorBar, Loading } from "../../ui/Page.tsx";
import { DiffView } from "./DiffView.tsx";
import type { RollbackTarget } from "./RollbackDialog.tsx";

const KIND_LABEL: Record<ChangeKind, string> = {
  create: "创建",
  update: "修改",
  rollback: "回滚",
  delete: "删除",
  import: "导入",
  auto_tighten: "自动收紧",
  auto_pause: "自动暂停",
  auto_body: "自动学习正文大小",
};

type Props = {
  site: SiteDetail;
  /** The compared pair from the address, written `a..b`. */
  diff: string | undefined;
  onRollback: (version: SiteVersion) => void;
};

function parsePair(text: string | undefined): [number, number] | null {
  const match = text === undefined ? null : /^(\d{1,6})\.\.(\d{1,6})$/.exec(text);
  if (match === null) return null;
  return [Number(match[1]), Number(match[2])];
}

function isAutomatic(change: ChangeKind): boolean {
  return change === "auto_tighten" || change === "auto_pause" || change === "auto_body";
}

/** The first three changes, then how many there are in all. */
function listed(changes: string[]): string {
  const head = changes.slice(0, 3).join("、");
  return changes.length > 3 ? `${head} 等 ${fmtInt(changes.length)} 项` : head;
}

type Summary = {
  text: string;
  /** The summary is the note itself, so the note is not written a second time above it. */
  noteIsSummary: boolean;
};

/**
 * What a version changed against the one before it, in a few words for the table. An automatic version names its change
 * in the form of design 5 ("自动收紧：响应 … 从医生改为文档"); when the routes and objects show nothing, its note stands in.
 */
function summaryOf(item: SiteVersion, before: SiteSpec | null): Summary {
  if (item.spec === null) return { text: "删除站点", noteIsSummary: false };
  if (before === null) {
    return { text: item.change === "create" ? "新建站点" : "首个版本", noteIsSummary: false };
  }
  const changes = semanticChanges(before, item.spec);
  if (isAutomatic(item.change)) {
    if (changes.length > 0) {
      return { text: `${KIND_LABEL[item.change]}：${listed(changes)}`, noteIsSummary: false };
    }
    return { text: item.note ?? "内容没有变化", noteIsSummary: item.note !== null };
  }
  return { text: changes.length === 0 ? "内容没有变化" : listed(changes), noteIsSummary: false };
}

export function HistoryTab({ site, diff, onRollback }: Props) {
  const versions = useVersions(site.name);
  const setSearch = useSetSearch();
  const [open, setOpen] = useState<number | null>(null);

  if (versions.isPending) return <Loading height={160} />;
  if (versions.isError)
    return <ErrorBar error={versions.error} onRetry={() => void versions.refetch()} />;

  const list = [...(versions.data?.versions ?? [])].sort((a, b) => b.version - a.version);
  const byVersion = new Map(list.map((item): [number, SiteVersion] => [item.version, item]));
  const specs = new Map(list.map((item): [number, SiteSpec | null] => [item.version, item.spec]));
  const specOf = (version: number): SiteSpec | null => specs.get(version) ?? null;
  const [newest, previous] = list;
  const defaultPair: [number, number] | null =
    newest && previous ? [previous.version, newest.version] : null;
  const requested = parsePair(diff);
  const pair =
    requested !== null && specs.has(requested[0]) && specs.has(requested[1])
      ? requested
      : defaultPair;

  const setPair = (from: number, to: number) => setSearch({ diff: `${from}..${to}` }, true);

  return (
    <div className="stack">
      <section className="stack-tight" aria-label="比较两个版本">
        <div className="compare-row small">
          {pair ? (
            <>
              <label>
                从{" "}
                <select
                  className="native-input"
                  value={pair[0]}
                  onChange={(event) => setPair(Number(event.target.value), pair[1])}
                >
                  {list.map((item) => (
                    <option key={item.version} value={item.version}>
                      v{item.version}
                    </option>
                  ))}
                </select>
              </label>
              <label>
                到{" "}
                <select
                  className="native-input"
                  value={pair[1]}
                  onChange={(event) => setPair(pair[0], Number(event.target.value))}
                >
                  {list.map((item) => (
                    <option key={item.version} value={item.version}>
                      v{item.version}
                    </option>
                  ))}
                </select>
              </label>
            </>
          ) : (
            <span className="muted">至少需要两个版本才能比较。</span>
          )}
        </div>
        {pair !== null && pair[0] === pair[1] ? (
          <div className="small muted">选择两个不同的版本。</div>
        ) : null}
        {pair !== null &&
        pair[0] !== pair[1] &&
        (specOf(pair[0]) === null || specOf(pair[1]) === null) ? (
          <div className="small muted">删除记录没有配置内容，无法比较。</div>
        ) : null}
        {pair !== null &&
        pair[0] !== pair[1] &&
        specOf(pair[0]) !== null &&
        specOf(pair[1]) !== null ? (
          <DiffView ops={yamlDiff(specOf(pair[0]), specOf(pair[1]))} mode="unified" />
        ) : null}
      </section>

      <div className="tbl-wrap">
        <table className="tbl history-tbl" aria-label="版本历史">
          <thead>
            <tr>
              <th scope="col">版本</th>
              <th scope="col">时间</th>
              <th scope="col">类型</th>
              <th scope="col">作者</th>
              <th scope="col">备注与改动</th>
              <th scope="col">
                <span className="sr-only">操作</span>
              </th>
            </tr>
          </thead>
          <tbody>
            {list.map((item) => {
              const before = specOf(item.version - 1);
              const expanded = open === item.version && item.spec !== null;
              const fullId = `history-full-${item.version}`;
              const summary = summaryOf(item, before);
              const automatic = isAutomatic(item.change);
              // Undoing an automatic version goes back to the one before it. A deletion has no content to go back to.
              const earlier = byVersion.get(item.version - 1);
              const undo: RollbackTarget | null =
                automatic && earlier !== undefined && earlier.spec !== null
                  ? { ...earlier, undoes: item }
                  : null;
              return (
                <Fragment key={item.version}>
                  <tr>
                    <td className="tnum">
                      v{item.version}
                      {item.version === site.version ? <span className="pill"> 当前</span> : null}
                    </td>
                    <td className="tnum wrap">{fmtLocalDateTime(Date.parse(item.changed_at))}</td>
                    <td className="wrap">
                      {KIND_LABEL[item.change]}
                      {item.rollback_of !== null ? `（回到 v${item.rollback_of}）` : ""}
                    </td>
                    <td className="keep">
                      {automatic ? AUTHOR_LABEL.learning : AUTHOR_LABEL.admin}
                    </td>
                    <td className="history-note wrap">
                      {item.note && !summary.noteIsSummary ? <div>{item.note}</div> : null}
                      <div className="small muted">{summary.text}</div>
                    </td>
                    <td className="wrap">
                      <div className="history-actions">
                        {item.spec !== null ? (
                          <button
                            type="button"
                            className="linkbtn history-act-full"
                            aria-expanded={expanded}
                            aria-controls={expanded ? fullId : undefined}
                            onClick={() => setOpen(expanded ? null : item.version)}
                          >
                            {expanded ? "收起全文" : "查看全文"}
                          </button>
                        ) : null}
                        {item.spec !== null && item.version !== site.version ? (
                          <button
                            type="button"
                            className="btn history-act-rollback"
                            onClick={() => onRollback(item)}
                          >
                            以此版本回滚…
                          </button>
                        ) : null}
                        <Link
                          to="/requests"
                          search={{ site: site.name, q: `version:${item.version}` }}
                          className="linkbtn history-act-request"
                        >
                          查看用此版本判定的请求
                        </Link>
                        {/* Last in the row: the grid puts it under the rollback column, on a line of its own. */}
                        {undo !== null ? (
                          <button
                            type="button"
                            className="linkbtn history-act-rollback"
                            onClick={() => onRollback(undo)}
                          >
                            撤销…
                          </button>
                        ) : null}
                      </div>
                    </td>
                  </tr>
                  {expanded && item.spec !== null ? (
                    <tr className="history-full">
                      <td colSpan={6}>
                        <section id={fullId} aria-label={`v${item.version} 全文`}>
                          {/* biome-ignore lint/a11y/noNoninteractiveTabindex: a block that scrolls must be reachable by keyboard */}
                          <pre className="codeblock nowrap history-yaml" tabIndex={0}>
                            {specToYaml(item.spec)}
                          </pre>
                        </section>
                      </td>
                    </tr>
                  ) : null}
                </Fragment>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
}
