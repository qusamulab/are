import type { ThreatEvent } from "./events.js";
import { signBody } from "./auth.js";
import { eventSeverity } from "./analysis.js";

export type FetchLike = (
  url: string,
  init: { method: string; headers: Record<string, string>; body: string },
) => Promise<{ ok: boolean; status: number }>;

/** Forward an event to a webhook (e.g. a Kohaku ingest), signed when a secret is set. */
export async function forwardEvent(
  url: string,
  event: ThreatEvent,
  opts: { secret?: string; token?: string; fetchFn?: FetchLike } = {},
): Promise<void> {
  const body = JSON.stringify({ ...event, severity: eventSeverity(event) });
  const headers: Record<string, string> = { "content-type": "application/json" };
  if (opts.token) headers.authorization = `Bearer ${opts.token}`;
  if (opts.secret) headers["x-are-signature"] = signBody(body, opts.secret);
  const f = opts.fetchFn ?? ((u, i) => fetch(u, i));
  const res = await f(url, { method: "POST", headers, body });
  if (!res.ok) throw new Error(`forward failed: HTTP ${res.status}`);
}

