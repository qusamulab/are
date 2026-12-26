import { StringDecoder } from "node:string_decoder";
import type { Readable, Writable } from "node:stream";
import { errorMessage } from "../core/text.js";
import { VERSION } from "../core/version.js";
import { TOOLS, type McpOptions } from "./tools.js";

/**
 * ARE as an MCP server (stdio, newline-delimited JSON-RPC 2.0), so an agent can
 * diagnose, verify and harden the user's own apps. Zero dependencies: the
 * protocol surface we need (initialize, tools/list, tools/call, ping) is small.
 *
 * Safety defaults for agent use:
 *  - `are_protect` is a dry run unless the agent passes `dryRun:false`.
 *  - All paths must stay inside `ARE_MCP_ROOT` when set (else the cwd for output).
 *  - Output paths for protect can never escape the working directory / root.
 */

const SUPPORTED_PROTOCOLS = ["2025-06-18", "2025-03-26", "2024-11-05"];
const MAX_TEXT = 200_000;

type Json = Record<string, unknown>;
interface Request { jsonrpc: "2.0"; id?: string | number | null; method: string; params?: Json }

function ok(id: Request["id"], result: unknown) { return { jsonrpc: "2.0", id, result }; }
function err(id: Request["id"], code: number, message: string) { return { jsonrpc: "2.0", id: id ?? null, error: { code, message } }; }

function truncate(text: string): string {
  return text.length <= MAX_TEXT ? text : text.slice(0, MAX_TEXT) + `\n…[truncated ${text.length - MAX_TEXT} chars; narrow the request]`;
}

/** Handle one parsed JSON-RPC message. Returns null for notifications (no reply). */
export async function handleMessage(msg: unknown, opts: McpOptions = {}): Promise<object | null> {
  if (typeof msg !== "object" || msg === null || (msg as Request).jsonrpc !== "2.0" || typeof (msg as Request).method !== "string") {
    return err((msg as Request | null)?.id, -32600, "Invalid Request");
  }
  const req = msg as Request;
  const isNotification = req.id === undefined;

  switch (req.method) {
    case "initialize": {
      const asked = String(req.params?.protocolVersion ?? "");
      return ok(req.id, {
        protocolVersion: SUPPORTED_PROTOCOLS.includes(asked) ? asked : SUPPORTED_PROTOCOLS[0],
        capabilities: { tools: { listChanged: false } },
        serverInfo: { name: "are", version: VERSION },
        instructions:
          "ARE diagnoses and hardens software the user owns against reverse engineering. Only point it at the user's own apps. Client-side defenses raise attacker cost; trust decisions belong on the server. are_protect is a dry run unless dryRun=false.",
      });
    }
    case "ping":
      return ok(req.id, {});
    case "tools/list":
      return ok(req.id, { tools: TOOLS.map(({ run: _run, ...t }) => t) });
    case "tools/call": {
      const name = String(req.params?.name ?? "");
      const tool = TOOLS.find((t) => t.name === name);
      if (!tool) return err(req.id, -32602, `Unknown tool: ${name}`);
      try {
        const result = await tool.run((req.params?.arguments as Json) ?? {}, opts);
        return ok(req.id, { content: [{ type: "text", text: truncate(JSON.stringify(result, null, 2)) }] });
      } catch (e) {
        // Tool failures are results the model can read and act on, not protocol errors.
        return ok(req.id, { content: [{ type: "text", text: errorMessage(e) }], isError: true });
      }
    }
    default:
      if (isNotification || req.method.startsWith("notifications/")) return null;
      return err(req.id, -32601, `Method not found: ${req.method}`);
  }
}

/** Serve newline-delimited JSON-RPC on the given streams until input ends. */
export async function serveStdio(input: Readable, output: Writable, opts: McpOptions = {}): Promise<void> {
  // Decode across chunks: a multi-byte character (a non-ASCII path) can straddle two reads.
  const decoder = new StringDecoder("utf8");
  let buffer = "";
  let chain: Promise<void> = Promise.resolve();
  const send = (m: object) => output.write(JSON.stringify(m) + "\n");

  const handleLine = async (line: string) => {
    let parsed: unknown;
    try {
      parsed = JSON.parse(line);
    } catch {
      send(err(null, -32700, "Parse error"));
      return;
    }
    const items = Array.isArray(parsed) ? parsed : [parsed];
    for (const item of items) {
      const reply = await handleMessage(item, opts);
      if (reply) send(reply);
    }
  };

  for await (const chunk of input) {
    buffer += decoder.write(chunk);
    let nl: number;
    while ((nl = buffer.indexOf("\n")) !== -1) {
      const line = buffer.slice(0, nl).trim();
      buffer = buffer.slice(nl + 1);
      // Sequential: replies keep request order, and protect writes must not interleave.
      if (line) chain = chain.then(() => handleLine(line));
    }
  }
  if (buffer.trim()) chain = chain.then(() => handleLine(buffer.trim()));
  await chain;
}
