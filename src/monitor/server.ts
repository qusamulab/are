import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { authorize, type AuthOptions } from "./auth.js";
import { dashboardHtml } from "./dashboard.js";
import { EventValidationError, parseEvent, type ThreatEvent } from "./events.js";

/**
 * The `are monitor` ingest: `POST` an event, `GET /dashboard` for the live view,
 * any other `GET` for usage. It owns HTTP and authentication only; storing,
 * printing and forwarding an accepted event is the caller's `onEvent`.
 */

const MAX_BODY_BYTES = 1_000_000;

export interface MonitorServerOptions extends AuthOptions {
  /** Called for each accepted event, before the client is told it was accepted. */
  onEvent(event: ThreatEvent): Promise<void>;
}

export interface MonitorServer {
  server: Server;
  /** Every event accepted so far, oldest first. */
  events: readonly ThreatEvent[];
}

const USAGE = `ARE monitor
POST runtime detection events here as JSON:
{ "app": "com.example", "platform": "android", "module": "android.frida-detection", "indicators": ["frida-in-maps"], "deviceId": "opaque", "ts": "ISO-8601" }
`;

function sendJson(res: ServerResponse, status: number, body: object): void {
  res.writeHead(status, { "content-type": "application/json" }).end(JSON.stringify(body));
}

/** Read a request body as text, or null once it exceeds the limit. */
async function readBody(req: IncomingMessage): Promise<string | null> {
  // Join before decoding: a multi-byte character can straddle two chunks.
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req.iterator({ destroyOnReturn: false }) as AsyncIterable<Buffer>) {
    size += chunk.length;
    if (size > MAX_BODY_BYTES) return null;
    chunks.push(chunk);
  }
  return Buffer.concat(chunks).toString("utf8");
}

/** Build the ingest server (not yet listening). */
export function createMonitorServer({ token, secret, onEvent }: MonitorServerOptions): MonitorServer {
  const events: ThreatEvent[] = [];

  function handleGet(req: IncomingMessage, res: ServerResponse): void {
    if (req.url !== "/dashboard") {
      res.writeHead(200, { "content-type": "text/plain" }).end(`${USAGE}received so far: ${events.length}\n`);
    } else if (token && !authorize(req.headers, "", { token }).ok) {
      res.writeHead(401).end("unauthorized");
    } else {
      res.writeHead(200, { "content-type": "text/html; charset=utf-8" }).end(dashboardHtml(events));
    }
  }

  async function handlePost(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const body = await readBody(req);
    if (body === null) {
      res.once("finish", () => req.destroy());
      return sendJson(res, 413, { error: "payload too large" });
    }
    const auth = authorize(req.headers, body, { token, secret });
    if (!auth.ok) return sendJson(res, 401, { error: auth.reason });

    let event: ThreatEvent;
    try {
      event = parseEvent(JSON.parse(body));
    } catch (err) {
      return sendJson(res, 400, { error: err instanceof EventValidationError ? err.message : "invalid JSON" });
    }
    await onEvent(event);
    events.push(event);
    sendJson(res, 202, { ok: true });
  }

  const server = createServer((req, res) => {
    if (req.method === "GET") return handleGet(req, res);
    if (req.method !== "POST") return void res.writeHead(405).end("method not allowed");
    handlePost(req, res).catch(() => {
      // The client went away mid-request, or `onEvent` failed: the event was not fully handled.
      if (!res.headersSent && !res.destroyed) sendJson(res, 500, { error: "could not record the event" });
    });
  });
  return { server, events };
}
