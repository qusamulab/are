/**
 * Secret detection.
 *
 * Anything shipped to a client — a JS bundle, a source map, an APK's strings.xml
 * or dex, an IPA's plist — is readable by whoever downloads it, so a credential
 * in there is a published credential. This module finds the ones with a
 * recognisable shape. Matches are always *redacted* before they leave this
 * module: ARE's findings end up in CI logs, SARIF and PR comments, and a
 * security tool must never be the thing that leaks the key a second time.
 */

export type SecretClass = "credential" | "public-key" | "generic";

export interface SecretRule {
  id: string;
  label: string;
  class: SecretClass;
  re: RegExp;
  /** Reduce false positives for loose patterns. */
  accept?: (match: string, groups: string[]) => boolean;
  /** Which capture group is the secret (default: whole match). */
  group?: number;
}

/** Shannon entropy in bits per character. */
export function entropy(s: string): number {
  if (!s) return 0;
  const freq = new Map<string, number>();
  for (const c of s) freq.set(c, (freq.get(c) ?? 0) + 1);
  let h = 0;
  for (const n of freq.values()) {
    const p = n / s.length;
    h -= p * Math.log2(p);
  }
  return h;
}

const PLACEHOLDER = /(example|your[_-]?|xxxx|changeme|placeholder|dummy|sample|test|todo|<.*>|\$\{|%s|\.\.\.)/i;

export const SECRET_RULES: SecretRule[] = [
  // Order matters: more specific rules first; overlapping later matches are dropped.
  { id: "private-key", label: "Private key block", class: "credential", re: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----/g },
  { id: "anthropic", label: "Anthropic API key", class: "credential", re: /\bsk-ant-[A-Za-z0-9_-]{20,}/g },
  { id: "openai", label: "OpenAI API key", class: "credential", re: /\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{40,}/g },
  { id: "aws-access-key", label: "AWS access key ID", class: "credential", re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  { id: "github-token", label: "GitHub token", class: "credential", re: /\bgh[pousr]_[A-Za-z0-9]{36,}\b/g },
  { id: "slack-token", label: "Slack token", class: "credential", re: /\bxox[abprs]-[A-Za-z0-9-]{10,}/g },
  { id: "stripe-secret", label: "Stripe secret key", class: "credential", re: /\b[sr]k_live_[A-Za-z0-9]{16,}\b/g },
  { id: "sendgrid", label: "SendGrid API key", class: "credential", re: /\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}/g },
  { id: "google-api-key", label: "Google API key", class: "public-key", re: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  {
    id: "generic-assignment",
    label: "Hard-coded secret assignment",
    class: "generic",
    re: /\b(?:api[_-]?key|api[_-]?secret|client[_-]?secret|secret[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key|passwd|password)\b["']?\s*[:=]\s*["']([A-Za-z0-9/+=_\-.]{16,})["']/gi,
    group: 1,
    accept: (_m, g) => {
      const v = g[0] ?? "";
      return !PLACEHOLDER.test(v) && entropy(v) >= 3.5;
    },
  },
];

/** Hide all but a short prefix of a secret. Never returns the full value. */
export function redact(secret: string, ruleId?: string): string {
  if (ruleId === "private-key") return "[private key block]";
  const prefix = secret.slice(0, Math.min(4, Math.floor(secret.length / 4)));
  return `${prefix}…[${secret.length} chars]`;
}

export interface SecretMatch {
  rule: SecretRule;
  /** Redacted display form. */
  redacted: string;
  /** Stable key for de-duplication (hash-free, derived from the value). */
  key: string;
}

/** Find redacted secret matches in a text. */
export function findSecrets(text: string): SecretMatch[] {
  const out: SecretMatch[] = [];
  const taken: [number, number][] = [];
  const overlaps = (a: number, b: number) => taken.some(([s, e]) => a < e && b > s);

  for (const rule of SECRET_RULES) {
    rule.re.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = rule.re.exec(text))) {
      const start = m.index;
      const end = start + m[0].length;
      if (m[0].length === 0) {
        rule.re.lastIndex++;
        continue;
      }
      if (overlaps(start, end)) continue;
      if (rule.accept && !rule.accept(m[0], m.slice(1))) continue;
      taken.push([start, end]);
      const value = rule.group ? (m[rule.group] ?? m[0]) : m[0];
      out.push({ rule, redacted: redact(value, rule.id), key: `${rule.id}:${value}` });
    }
  }
  return out;
}
