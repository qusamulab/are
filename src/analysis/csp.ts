/**
 * Content-Security-Policy extraction & evaluation.
 *
 * A CSP can live in a <meta> tag or in server/CDN config (`_headers`,
 * `vercel.json`, `nginx.conf`, …). We can't see runtime headers, so this reads
 * what's in the project. Evaluation is deliberately limited to the
 * script-execution directives, which are the ones that decide whether an
 * injected or tampered script can run.
 */

export interface CspIssue {
  id: "unsafe-inline" | "unsafe-eval" | "wildcard-script-src";
  detail: string;
}

/** Pull candidate policy strings out of a file's text. */
export function extractPolicies(text: string): string[] {
  const out: string[] = [];
  // <meta http-equiv="Content-Security-Policy" content="...">, either attribute order.
  const metaA = /<meta[^>]*http-equiv\s*=\s*["']content-security-policy["'][^>]*content\s*=\s*"([^"]*)"/gi;
  const metaB = /<meta[^>]*content\s*=\s*"([^"]*)"[^>]*http-equiv\s*=\s*["']content-security-policy["']/gi;
  for (const re of [metaA, metaB]) {
    let m: RegExpExecArray | null;
    while ((m = re.exec(text))) out.push(m[1]);
  }
  // Header form: take a bounded window after the header name and cut at the
  // statement end (policies contain single quotes, so we cannot split on quotes).
  const hdr = /content-security-policy(?!-report-only)/gi;
  let h: RegExpExecArray | null;
  while ((h = hdr.exec(text))) {
    // The name inside <meta http-equiv="Content-Security-Policy"> was already
    // handled above; re-reading it would also swallow whatever follows the tag.
    if (/http-equiv\s*=\s*["']?$/i.test(text.slice(Math.max(0, h.index - 30), h.index))) continue;
    const window = text.slice(h.index + h[0].length, h.index + h[0].length + 1500);
    const end = window.search(/\r?\n|"\s*(?:always)?\s*;|",?\s*\n|\}/);
    out.push(end === -1 ? window : window.slice(0, end));
  }
  return out.filter((p) => /-src|default-src|\bscript\b/i.test(p));
}

function directive(policy: string, name: string): string | undefined {
  const m = new RegExp(`(?:^|[;\\s"'])${name}\\s+([^;"\\n]*)`, "i").exec(policy);
  return m?.[1];
}

/** Evaluate script-execution safety of a policy. */
export function evaluatePolicy(policy: string): CspIssue[] {
  const script = directive(policy, "script-src") ?? directive(policy, "default-src");
  if (script === undefined) return [];
  const tokens = script.split(/\s+/).filter(Boolean);
  const hardened = tokens.some((t) => /^'(nonce-|sha(256|384|512)-|strict-dynamic)/i.test(t));
  const issues: CspIssue[] = [];
  if (tokens.includes("'unsafe-inline'") && !hardened) {
    issues.push({ id: "unsafe-inline", detail: "script execution allows 'unsafe-inline' (inline <script>/handlers run)" });
  }
  if (tokens.includes("'unsafe-eval'")) {
    issues.push({ id: "unsafe-eval", detail: "script execution allows 'unsafe-eval' (eval/new Function run)" });
  }
  if (tokens.some((t) => t === "*" || t === "https:" || t === "http:" || t === "data:")) {
    issues.push({ id: "wildcard-script-src", detail: "script sources include a wildcard or whole scheme (any host can supply script)" });
  }
  return issues;
}
