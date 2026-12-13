import { createHmac, timingSafeEqual } from "node:crypto";

/** Ingest authentication: bearer token and/or HMAC-SHA256 body signature. */
export interface AuthOptions {
  /** Shared bearer token (`Authorization: Bearer <token>`). */
  token?: string;
  /** HMAC secret; requires `X-ARE-Signature: sha256=<hex of HMAC(body)>`. */
  secret?: string;
}

function safeEqual(a: string, b: string): boolean {
  const x = Buffer.from(a);
  const y = Buffer.from(b);
  return x.length === y.length && timingSafeEqual(x, y);
}

/** Compute the signature header value a client must send for `body`. */
export function signBody(body: string, secret: string): string {
  return "sha256=" + createHmac("sha256", secret).update(body).digest("hex");
}

/**
 * Check a request. Every configured mechanism must pass (token AND signature);
 * with neither configured the ingest is open (loopback-only by default).
 */
export function authorize(
  headers: Record<string, string | string[] | undefined>,
  body: string,
  opts: AuthOptions,
): { ok: true } | { ok: false; reason: string } {
  const h = (k: string) => {
    const v = headers[k];
    return Array.isArray(v) ? v[0] : v;
  };
  if (opts.token) {
    const m = /^Bearer\s+(.+)$/i.exec(h("authorization") ?? "");
    if (!m || !safeEqual(m[1], opts.token)) return { ok: false, reason: "invalid token" };
  }
  if (opts.secret) {
    const sig = h("x-are-signature");
    if (!sig || !safeEqual(sig, signBody(body, opts.secret))) {
      return { ok: false, reason: "invalid signature" };
    }
  }
  return { ok: true };
}

