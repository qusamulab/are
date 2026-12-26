import { moduleOfFinding } from "./finding.js";
import type { Finding, Platform } from "./types.js";

/**
 * OWASP MASVS v2.1.0 — which control of the Mobile Application Security
 * Verification Standard each finding is about.
 *
 * Controls are assigned the way OWASP does it for the matching MASTG tests and
 * MASWE weaknesses. ARE looks at one side of a control, usually from static
 * evidence, so a status here says what ARE saw. It is never a statement that
 * an app complies with MASVS.
 */

export const MASVS_VERSION = "2.1.0";

/** Every control with its statement (mas.owasp.org/MASVS, CC BY-SA 4.0). */
export const MASVS_CONTROLS = {
  "MASVS-STORAGE-1": "The app securely stores sensitive data.",
  "MASVS-STORAGE-2": "The app prevents leakage of sensitive data.",
  "MASVS-CRYPTO-1": "The app employs current strong cryptography and uses it according to industry best practices.",
  "MASVS-CRYPTO-2": "The app performs key management according to industry best practices.",
  "MASVS-AUTH-1": "The app uses secure authentication and authorization protocols and follows the relevant best practices.",
  "MASVS-AUTH-2": "The app performs local authentication securely according to the platform best practices.",
  "MASVS-AUTH-3": "The app secures sensitive operations with additional authentication.",
  "MASVS-NETWORK-1": "The app secures all network traffic according to the current best practices.",
  "MASVS-NETWORK-2": "The app performs identity pinning for all remote endpoints under the developer's control.",
  "MASVS-PLATFORM-1": "The app uses IPC mechanisms securely.",
  "MASVS-PLATFORM-2": "The app uses WebViews securely.",
  "MASVS-PLATFORM-3": "The app uses the user interface securely.",
  "MASVS-CODE-1": "The app requires an up-to-date platform version.",
  "MASVS-CODE-2": "The app has a mechanism for enforcing app updates.",
  "MASVS-CODE-3": "The app only uses software components without known vulnerabilities.",
  "MASVS-CODE-4": "The app validates and sanitizes all untrusted inputs.",
  "MASVS-RESILIENCE-1": "The app validates the integrity of the platform.",
  "MASVS-RESILIENCE-2": "The app implements anti-tampering mechanisms.",
  "MASVS-RESILIENCE-3": "The app implements anti-static analysis mechanisms.",
  "MASVS-RESILIENCE-4": "The app implements anti-dynamic analysis techniques.",
  "MASVS-PRIVACY-1": "The app minimizes access to sensitive data and resources.",
  "MASVS-PRIVACY-2": "The app prevents identification of the user.",
  "MASVS-PRIVACY-3": "The app is transparent about data collection and usage.",
  "MASVS-PRIVACY-4": "The app offers user control over their data.",
} as const;

export type MasvsControl = keyof typeof MASVS_CONTROLS;

/** Platforms MASVS is about. (OWASP's testing guide covers Android and iOS; the controls themselves fit HarmonyOS too.) */
const MOBILE: ReadonlySet<Platform> = new Set<Platform>(["android", "ios", "harmonyos"]);

const STORAGE_1 = "MASVS-STORAGE-1";
const STORAGE_2 = "MASVS-STORAGE-2";
const NETWORK_1 = "MASVS-NETWORK-1";
const NETWORK_2 = "MASVS-NETWORK-2";
const PLATFORM_1 = "MASVS-PLATFORM-1";
const CODE_4 = "MASVS-CODE-4";
const PLATFORM_INTEGRITY = "MASVS-RESILIENCE-1";
const ANTI_TAMPERING = "MASVS-RESILIENCE-2";
const ANTI_STATIC = "MASVS-RESILIENCE-3";
const ANTI_DYNAMIC = "MASVS-RESILIENCE-4";

/**
 * Controls by module id: what a module that found nothing wrong has looked at,
 * and the default for its findings. A finding id (module id plus suffix)
 * overrides that for findings about something narrower.
 */
const CONTROLS_BY_ID: Record<string, readonly MasvsControl[]> = {
  "android.frida-detection": [ANTI_DYNAMIC],
  "android.root-detection": [PLATFORM_INTEGRITY],
  "android.debugger-detection": [ANTI_DYNAMIC],
  "android.dex-obfuscation-check": [ANTI_STATIC],
  "android.repackage-detection": [ANTI_TAMPERING],
  "android.apk-packing": [ANTI_STATIC],
  "android.manifest-exposure": [STORAGE_2, NETWORK_1, PLATFORM_1, ANTI_DYNAMIC],
  "android.manifest-exposure.debuggable": [ANTI_DYNAMIC],
  "android.manifest-exposure.allow-backup": [STORAGE_2],
  "android.manifest-exposure.cleartext": [NETWORK_1],
  "android.manifest-exposure.exported-components": [PLATFORM_1],
  "android.signing-scheme": [ANTI_TAMPERING],
  "android.ssl-pinning": [NETWORK_2],
  "android.ssl-pinning.capture-cleartext": [NETWORK_1],
  "android.emulator-detection": [PLATFORM_INTEGRITY],
  "android.play-integrity": [PLATFORM_INTEGRITY, ANTI_TAMPERING],

  "ios.jailbreak-detection": [PLATFORM_INTEGRITY],
  "ios.debugger-detection": [ANTI_DYNAMIC],
  "ios.class-dump-exposure": [ANTI_STATIC],
  "ios.ssl-pinning": [NETWORK_2],
  "ios.ssl-pinning.capture-cleartext": [NETWORK_1],
  "ios.keychain-exposure": [STORAGE_1, PLATFORM_1],
  "ios.keychain-exposure.accessible-always": [STORAGE_1],
  "ios.keychain-exposure.userdefaults-secrets": [STORAGE_1],
  "ios.keychain-exposure.pasteboard": [PLATFORM_1],
  "ios.app-config": [STORAGE_2, NETWORK_1, PLATFORM_1],
  "ios.app-config.ats-disabled": [NETWORK_1],
  "ios.app-config.insecure-http-domains": [NETWORK_1],
  "ios.app-config.ats-relaxed": [NETWORK_1],
  "ios.app-config.file-sharing": [STORAGE_2],
  "ios.app-config.url-schemes": [PLATFORM_1],
  "ios.app-attest": [PLATFORM_INTEGRITY, ANTI_TAMPERING],

  "harmonyos.app-config": [NETWORK_1, PLATFORM_1, ANTI_DYNAMIC],
  "harmonyos.app-config.debug": [ANTI_DYNAMIC],
  "harmonyos.app-config.exported-abilities": [PLATFORM_1],
  "harmonyos.app-config.cleartext": [NETWORK_1],
  "harmonyos.arkguard-obfuscation": [ANTI_STATIC],
  "harmonyos.ssl-pinning": [NETWORK_2],
  "harmonyos.ssl-pinning.capture-cleartext": [NETWORK_1],

  "common.hook-detection": [ANTI_DYNAMIC],
  "common.value-encryption": [ANTI_DYNAMIC],
  "common.kagura-obfuscation": [ANTI_STATIC],
  "common.binary-hardening": [CODE_4, ANTI_STATIC],
  "common.binary-hardening.no-pie": [CODE_4],
  "common.binary-hardening.no-nx": [CODE_4],
  "common.binary-hardening.no-canary": [CODE_4],
  "common.binary-hardening.relro": [CODE_4],
  "common.binary-hardening.symbols": [ANTI_STATIC],
  "common.binary-hardening.unsigned-macho": [ANTI_TAMPERING],
  "common.binary-hardening.get-task-allow": [ANTI_DYNAMIC],
  "common.secret-leak": [STORAGE_1],
  "common.sqlite-exposure": [STORAGE_1],
  "common.unity-exposure": [ANTI_STATIC],
  "common.flutter-exposure": [ANTI_STATIC],
  "common.flutter-exposure.debug-build": [ANTI_STATIC, ANTI_DYNAMIC],
  "common.hybrid-exposure": [ANTI_STATIC],
  "common.godot-exposure": [ANTI_STATIC],
  "common.go-exposure": [ANTI_STATIC],
  "common.rust-exposure": [ANTI_STATIC],
  "common.python-exposure": [ANTI_STATIC],
};

/** Ids the table knows; exported so tests can check them against the modules. */
export const MASVS_MAPPED_IDS: readonly string[] = Object.keys(CONTROLS_BY_ID);

/** Controls a finding is about: the module's own claim (plugins), else the table. */
function controlsOf(f: Finding): readonly string[] {
  return f.masvs ?? CONTROLS_BY_ID[f.id] ?? CONTROLS_BY_ID[moduleOfFinding(f)] ?? [];
}

/**
 * - `gap`: ARE reported a weakness.
 * - `accepted`: the only weaknesses reported are suppressed by the project's ignore rules.
 * - `no-gap`: ARE checked something about this control and reported nothing.
 * - `not-assessed`: no check that ran could say anything about it.
 */
export type MasvsStatus = "gap" | "accepted" | "no-gap" | "not-assessed";

export interface MasvsSummary {
  version: string;
  controls: { id: MasvsControl; status: MasvsStatus; findings: string[] }[];
}

/** True for a target MASVS applies to. */
export function isMasvsPlatform(platform: Platform): boolean {
  return MOBILE.has(platform);
}

/** Label findings with their controls. One that couldn't judge the target isn't evidence about any. */
export function withMasvs(findings: Finding[]): Finding[] {
  return findings.map((f) => {
    const controls = f.inconclusive ? [] : controlsOf(f);
    return controls.length ? { ...f, masvs: [...controls] } : f;
  });
}

/** What a run says about each control. `suppressed` are findings the project chose to ignore. */
export function summarizeMasvs(findings: Finding[], suppressed: Finding[] = []): MasvsSummary {
  const isGap = (f: Finding) => f.severity !== "info";
  const covers = (list: Finding[], id: string) => [...new Set(list.filter((f) => isGap(f) && controlsOf(f).includes(id)).map((f) => f.id))];
  // A module that reached a verdict on one thing has checked everything it looks at.
  const assessed = new Set([...findings, ...suppressed].filter((f) => !f.inconclusive).flatMap((f) => [...controlsOf(f), ...(CONTROLS_BY_ID[moduleOfFinding(f)] ?? [])]));
  return {
    version: MASVS_VERSION,
    controls: (Object.keys(MASVS_CONTROLS) as MasvsControl[]).map((id) => {
      const open = covers(findings, id);
      if (open.length) return { id, status: "gap", findings: open };
      const accepted = covers(suppressed, id);
      if (accepted.length) return { id, status: "accepted", findings: accepted };
      return { id, status: assessed.has(id) ? "no-gap" : "not-assessed", findings: [] };
    }),
  };
}

/** "MASVS-NETWORK-1" → "NETWORK-1", where the context already says MASVS. */
export function shortControl(id: string): string {
  return id.replace(/^MASVS-/, "");
}
