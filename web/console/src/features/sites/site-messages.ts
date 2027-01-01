// The message for a configuration the server refused (docs/06 6.6.5). A host clash names the host, so the user
// sees which one to change; a refused function of the object map is named in the words of its check; every other
// code reads from the shared table.

import { ApiError } from "../../api/client.ts";
import type { SiteSpec } from "../../api/types.ts";
import { functionRefusalWords } from "../../lib/objects-validate.ts";
import { errorText, TAKEOVER_REASON_TEXT } from "../../lib/vocab.ts";

export function serverProblem(
  code: string,
  field: string | undefined,
  spec: SiteSpec,
  reason?: string,
): string {
  if (code === "SITE_HOST_TAKEN" && field) {
    const index = /^hosts\[(\d+)\]$/.exec(field)?.[1];
    const host = index === undefined ? field : spec.hosts[Number(index)];
    return `Host ${host ?? field} 已属于其他站点`;
  }
  if (code === "SITE_CONFIG_OBJECTS_INVALID" && field !== undefined) {
    const words = functionRefusalWords(field, reason, spec.objects);
    if (words !== null) return words;
  }
  if (code === "SITE_CONFIG_TAKEOVER_INVALID" && field !== undefined) {
    const words = reason === undefined ? undefined : TAKEOVER_REASON_TEXT[reason];
    return `${errorText(code)}：${field}${words === undefined ? "" : `，${words}`}`;
  }
  return errorText(code);
}

/** The text of any failed request about a configuration; errors that are not from the API stay generic. */
export function requestProblem(error: unknown, spec: SiteSpec): string {
  if (error instanceof ApiError) {
    return serverProblem(error.code ?? "", error.field, spec, error.reason);
  }
  return errorText(undefined);
}
