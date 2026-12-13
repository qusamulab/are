import { runtimeModule, type FindingInput } from "../kit.js";
import { findMembers, readText } from "../../engine/members.js";

/**
 * Common — JavaScript-in-a-shell apps (React Native, Cordova, Capacitor).
 *
 * The app *is* the bundle. React Native ships `index.android.bundle` /
 * `main.jsbundle` (plain JS unless compiled to Hermes bytecode); Cordova ships
 * `assets/www`; Capacitor ships `public/`. Plain JS is read directly; Hermes
 * bytecode is not source but is decompiled by hermes-dec / hbctool.
 */

const ID = "common.hybrid-exposure";
const HERMES_MAGIC = Buffer.from([0xc6, 0x1f, 0xbc, 0x03, 0xc1, 0x03, 0x19, 0x1f]);
const RN_BUNDLE = /(^|\/)(index\.android\.bundle|main\.jsbundle|index\.ios\.bundle)$/;
const WEB_ROOT = /(^|\/)(assets\/www|www|assets\/public|public)\/.+\.(js|mjs)$/;

const GUIDE = `# React Native / Cordova / Capacitor hardening (emitted by ARE)

1. **Anything in the JS bundle is public.** Keep keys, pricing and entitlement
   logic on the server.
2. **React Native:** enable Hermes (\`hermesEnabled=true\`) so the bundle ships as
   bytecode, not text. Hermes is not encryption: hermes-dec/hbctool recover
   readable pseudo-code, so add obfuscation first (e.g. javascript-obfuscator
   on a Metro transform, or a commercial JS protector).
3. **Never ship source maps** (\`*.map\`); upload them to your crash tool instead.
4. **Cordova/Capacitor:** minify + obfuscate \`www\`/\`public\` JS; remove \`console.*\`
   and dev server URLs (\`server.url\` in capacitor.config) from release builds.
5. Pin TLS at the native layer (see ssl-pinning modules) — JS-level pinning is
   hooked in one line with Frida.
`;

export const commonHybridExposure = runtimeModule({
  id: ID,
  name: "React Native / Cordova / Capacitor exposure",
  description: "Flags plaintext JS bundles, shipped source maps and readable Cordova/Capacitor web roots; credits Hermes bytecode.",
  threats: ["hermes-dec", "hbctool", "apktool/unzip", "source map recovery", "Frida"],
  platforms: ["android", "ios"],
  guide: { dir: ["common", "hybrid"], file: "HYBRID_HARDENING.md", text: GUIDE, summary: "Emitted a React Native/Cordova/Capacitor hardening guide." },
  async detect(listing) {
    const out: FindingInput[] = [];
    const isArtifact = listing.kind !== "source-dir";
    const bundles = findMembers(listing, RN_BUNDLE);
    const maps = findMembers(listing, /\.(js|bundle|jsbundle)\.map$/);

    for (const b of bundles.slice(0, 5)) {
      const buf = await b.read();
      if (!buf) continue;
      if (buf.subarray(0, 8).equals(HERMES_MAGIC)) {
        out.push({ suffix: "hermes-bytecode", title: `React Native bundle is Hermes bytecode: ${b.name}`, severity: "low", description: "Not readable as text, but hermes-dec/hbctool decompile Hermes. Add obfuscation and keep logic server-side.", evidence: [b.name] });
      } else {
        out.push({ suffix: "plain-js-bundle", title: `React Native bundle is plain JavaScript: ${b.name}`, severity: "high", description: "The entire app logic ships as readable text (extract the APK/IPA and open the file). Routes, API calls and business rules are all visible.", evidence: [`${b.name} (${(buf.length / 1024).toFixed(0)} KiB)`], remediation: "Enable Hermes, obfuscate the bundle, and move sensitive logic to the server." });
      }
    }
    if (maps.length) {
      out.push({ suffix: "sourcemap-shipped", title: "JavaScript source map(s) shipped", severity: "high", description: "Source maps restore original file names, variable names and (often) full source.", evidence: maps.map((m) => m.name), remediation: "Exclude *.map from release builds; keep them for crash symbolication only." });
    }
    if (isArtifact) {
      const www = findMembers(listing, WEB_ROOT).filter((m) => !RN_BUNDLE.test(m.name));
      if (www.length >= 1) {
        let readable = 0;
        for (const m of www.slice(0, 20)) {
          const t = await readText(m);
          // Heuristic: minified code has very long lines; unminified has many short ones.
          const lines = t.split("\n");
          if (lines.length > 40 && t.length / lines.length < 120) readable++;
        }
        out.push({ suffix: "web-root-readable", title: `${www.length} web asset script(s) in the app package${readable ? `, ${readable} unminified` : ""}`, severity: readable ? "medium" : "low", description: "Cordova/Capacitor web code is plain files in the package. Unminified scripts read like source.", evidence: www.map((m) => m.name), remediation: "Minify and obfuscate production builds." });
      }
    } else {
      const cfg = findMembers(listing, /(^|\/)capacitor\.config\.(json|ts|js)$/)[0];
      if (cfg && /server\s*[:"]\s*\{?[^}]*url/.test(await readText(cfg))) {
        out.push({ suffix: "dev-server-url", title: "capacitor.config sets server.url", severity: "medium", description: "A live/dev server URL in the shipped config loads remote code and exposes your dev host.", evidence: [cfg.name], remediation: "Remove server.url from release configs." });
      }
    }
    return out;
  },
});
