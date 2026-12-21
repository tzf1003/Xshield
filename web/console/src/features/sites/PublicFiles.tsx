// An explicit bypass list is the administrator's declaration that these files
// are public. Review inherited paths too when switching policies or origins.
import { useState } from "react";
import type { SiteSpec } from "../../api/types.ts";
import { staticFile } from "../../lib/patterns.ts";

export function usePublicFileReview(next: SiteSpec | null, current?: SiteSpec) {
  const [confirmed, setConfirmed] = useState<string | null>(null);
  if (!next?.business_ai || !next.bypass?.length) return { ready: true, prompt: null };

  const sameSite =
    current?.business_ai &&
    current.name === next.name &&
    current.origin === next.origin &&
    next.hosts.every((host) => current.hosts.includes(host)) &&
    current.session.cookie === next.session.cookie &&
    current.session.header === next.session.header;
  const paths = next.bypass.filter(
    (path) => staticFile(path) && !(sameSite && current.bypass?.includes(path)),
  );
  if (!paths.length) return { ready: true, prompt: null };

  const key = JSON.stringify([next.name, next.hosts, next.origin, next.session, paths]);
  const ready = key === confirmed;
  return {
    ready,
    prompt: (
      <div className="notice">
        <div>以下文件的 GET 和 HEAD 请求可跳过 Jev 判定。</div>
        <ul className="mono small" aria-label="待确认的公开静态文件">
          {paths.map((path) => (
            <li key={path}>{path}</li>
          ))}
        </ul>
        <label className="adv-radio">
          <input
            type="checkbox"
            checked={ready}
            onChange={(event) => setConfirmed(event.target.checked ? key : null)}
          />
          我已确认这些文件对所有访客公开
        </label>
      </div>
    ),
  };
}
