import { emitFiles, loadTargetUnits, SOURCE_EXTENSIONS } from "../../engine/scan.js";
import { findSecrets, type SecretClass } from "../../analysis/secrets.js";
import type {
  DefenseModule,
  Finding,
  ProtectOptions,
  ProtectResult,
  Severity,
  Target,
} from "../../core/types.js";

/**
 * Common — secret leakage.
 *
 * Everything a client ships is readable by its recipient. A credential in a JS
 * bundle, source map, strings.xml, plist or DEX string table is therefore a
 * published credential — the cheapest thing an attacker can find, with no
 * reverse engineering at all. Evidence is redacted; see core/secrets.ts.
 */

const ID = "common.secret-leak";
const THREATS = ["strings", "grep", "DevTools", "jadx", "source map recovery"];

const EXTENSIONS = new Set([
  ...SOURCE_EXTENSIONS,
  ".html",
  ".htm",
  ".xml",
  ".yml",
  ".yaml",
  ".properties",
  ".env",
  ".map",
  ".toml",
  ".ini",
  ".cfg",
]);
const MAX_UNIT_CHARS = 20_000_000;
const MAX_EVIDENCE = 12;

const CLASS_META: Record<
  SecretClass,
  { suffix: string; severity: Severity; title: string; description: string; remediation: string }
> = {
  credential: {
    suffix: "credentials",
    severity: "critical",
    title: "Live credentials embedded in shipped code",
    description:
      "Secrets with a recognisable provider format are present in the target. Anyone who downloads the app or visits the site can extract and use them — no reverse engineering needed. Treat them as compromised.",
    remediation:
      "Rotate the credential NOW, then remove it from the client: call the provider from your backend and expose only a scoped, short-lived token to the app. Run `are protect --module common.secret-leak` for a checklist.",
  },
  "public-key": {
    suffix: "public-keys",
    severity: "medium",
    title: "API keys that must be restricted",
    description:
      "Keys of a type that is often shipped in clients by design (e.g. Google/Firebase) were found. They are only safe if restricted to your app (package + signing cert, bundle id, or HTTP referrer) and limited to the APIs you use; unrestricted, they can be abused at your expense.",
    remediation:
      "In the provider console, restrict each key to your app identity and the specific APIs it needs, and set quotas/alerts.",
  },
  generic: {
    suffix: "hardcoded-secrets",
    severity: "medium",
    title: "Hard-coded secret-looking values",
    description:
      "High-entropy values are assigned to variables named like secrets (key/token/password). They may be real credentials; if so they are readable by anyone with the artifact.",
    remediation:
      "Verify each. Move real secrets server-side or to a secrets manager; for build-time config, inject only non-sensitive values into the client.",
  },
};

const GUIDE = `# Secret leakage checklist (emitted by ARE)

A credential in a client artifact is a published credential. In this order:

1. **Rotate first.** Revoke/replace every credential \`are diagnose\` listed — assume
   it has been copied. Removing it from the next release does not un-leak it from
   old releases, CDN caches, source-map hosts or git history.
2. **Find who used it.** Check the provider's audit/usage logs for abuse.
3. **Remove it from the client.** Pattern: client → your backend (authenticated) →
   provider. The client holds at most a short-lived, narrowly scoped token.
4. **Restrict keys that must ship** (Google/Firebase/Maps): lock them to your
   package name + signing-cert SHA-1, iOS bundle id, or HTTP referrers, and to
   only the APIs you call.
5. **Stop it recurring.** Add secret scanning to CI and pre-commit.

## pre-commit (gitleaks)
\`\`\`yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/gitleaks/gitleaks
    rev: v8.18.4   # pin to a current release
    hooks:
      - id: gitleaks
\`\`\`

## Web builds
Never commit \`.map\` files or ship them (see web.sourcemap-exposure): they embed
your original source, including anything hard-coded in it.
Only variables intentionally prefixed for the client (e.g. \`NEXT_PUBLIC_\`,
\`VITE_\`) reach the bundle — never put a secret behind such a prefix.
`;

export const commonSecretLeak: DefenseModule = {
  id: ID,
  name: "Secret leakage",
  platform: "common",
  description:
    "Finds provider API keys, private keys and hard-coded secrets in source, bundles, source maps and packaged artifacts (redacted).",
  threats: THREATS,

  appliesTo(): boolean {
    return true;
  },

  async diagnose(target: Target): Promise<Finding[]> {
    const loaded = await loadTargetUnits(target, {
      extensions: EXTENSIONS,
      includeResources: true,
      includeName: (n) => n === ".env" || n.startsWith(".env."),
    });
    const platform = target.platform;
    if (loaded.kind === "missing") {
      return [{ id: `${ID}.target-missing`, title: "Target path not found", platform, severity: "info", description: `Could not read target at ${target.path}.`, threats: THREATS }];
    }
    if (!loaded.scannable) {
      return [
        {
          id: `${ID}.unsupported-target`,
          title: "Target could not be inspected",
          platform,
          severity: "info",
          description: loaded.hint ?? "Point ARE at a source/build directory or a packaged artifact.",
          threats: THREATS,
        },
      ];
    }

    // class → distinct secret key → { label, redacted, where[] }
    const byClass = new Map<SecretClass, Map<string, { label: string; redacted: string; where: Set<string> }>>();
    for (const unit of loaded.units) {
      if (unit.text.length > MAX_UNIT_CHARS) continue;
      for (const m of findSecrets(unit.text)) {
        const bucket = byClass.get(m.rule.class) ?? new Map();
        const entry = bucket.get(m.key) ?? { label: m.rule.label, redacted: m.redacted, where: new Set<string>() };
        entry.where.add(unit.name);
        bucket.set(m.key, entry);
        byClass.set(m.rule.class, bucket);
      }
    }

    const findings: Finding[] = [];
    for (const cls of ["credential", "public-key", "generic"] as SecretClass[]) {
      const bucket = byClass.get(cls);
      if (!bucket?.size) continue;
      const meta = CLASS_META[cls];
      const evidence = [...bucket.values()].slice(0, MAX_EVIDENCE).map(
        (e) => `${e.label} ${e.redacted} in ${[...e.where].slice(0, 3).join(", ")}${e.where.size > 3 ? ` (+${e.where.size - 3} more)` : ""}`,
      );
      findings.push({
        id: `${ID}.${meta.suffix}`,
        title: `${meta.title} (${bucket.size})`,
        platform,
        severity: meta.severity,
        description: meta.description,
        threats: THREATS,
        evidence,
        remediation: meta.remediation,
      });
    }

    if (findings.length === 0) {
      findings.push({
        id: `${ID}.none`,
        title: "No embedded secrets recognised",
        platform,
        severity: "info",
        description:
          "No provider-format keys or high-entropy secret assignments were found. This detects well-known formats only; it cannot prove a custom secret is absent.",
        threats: THREATS,
        evidence: [`scanned ${loaded.units.length} unit(s)`],
      });
    }
    return findings;
  },

  async protect(_target: Target, options: ProtectOptions): Promise<ProtectResult> {
    const written = await emitFiles(options, ["common", "secret-leak"], { "SECRETS.md": GUIDE });
    return {
      moduleId: ID,
      summary: "Emitted a secret-leak response checklist (rotate, relocate, restrict, prevent).",
      written,
      manualSteps: [
        "Rotate any credential reported by `are diagnose` before anything else.",
        "Add secret scanning (gitleaks) to pre-commit and CI.",
      ],
    };
  },
};
