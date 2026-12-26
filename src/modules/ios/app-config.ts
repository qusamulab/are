import { findingKit } from "../../core/finding.js";
import { errorMessage } from "../../core/text.js";
import type { DefenseModule, Finding, Target } from "../../core/types.js";
import { findMembers, listMembers } from "../../engine/members.js";
import { emitProtect } from "../../engine/scan.js";
import { isZipKind } from "../../formats/artifact.js";
import { analyzeInfoPlist, type InfoPlistFacts } from "../../formats/infoplist.js";
import { parsePlist } from "../../formats/plist.js";

/**
 * iOS — app configuration exposure.
 *
 * The iOS counterpart of android.manifest-exposure. Info.plist sits in every
 * .ipa unencrypted, so it is the first file an analyst opens: it tells them
 * where App Transport Security is off (traffic a proxy reads without defeating
 * anything), whether the Documents folder can be copied out with Finder, and
 * which URL schemes reach into the app — or can be claimed by another one.
 */

const ID = "ios.app-config";
const THREATS = ["MITM proxy", "Burp Suite", "Finder / iMazing file sharing", "URL scheme hijacking", "plist reading"];
const kit = findingKit(ID, "ios", THREATS);

const INFO_PLIST = /(?:^|\/)[^/]*Info\.plist$/i;
/** In a built app: the app's own plist and those of its extensions, which have their own ATS settings. */
const BUNDLED_PLIST = /\.(?:app|appex)\/Info\.plist$/i;
/** Other SDKs' settings files, and trees that aren't part of the shipped iOS app. */
const IGNORED_PATH = /GoogleService-Info\.plist$|(?:^|\/)(?:macos|windows|linux|[^/]*Tests?|build|\.build)\//i;
/** Frameworks and resource bundles have an Info.plist, but iOS only reads ATS from the app or extension. */
const NOT_AN_APP = new Set(["FMWK", "BNDL"]);

interface Loaded {
  where: string;
  facts: InfoPlistFacts;
}

const GUIDE = `# iOS app configuration hardening (emitted by ARE)

## Keep App Transport Security on
Delete \`NSAllowsArbitraryLoads\` from the release Info.plist. ATS then requires
HTTPS with TLS 1.2 and forward secrecy everywhere. If one legacy host can't do
that yet, make an exception for that host only (see ATS.plist.xml next to this
guide) and plan its removal. Pin your own API with \`NSPinnedDomains\`:
\`are protect --module ios.ssl-pinning\`.

Keep development exceptions (localhost, staging hosts) in a separate Info.plist
or build configuration, so they never reach the App Store build.

## Don't share the Documents folder by accident
\`UIFileSharingEnabled\` lets anyone with the unlocked device and a cable copy the
whole Documents folder in Finder, no jailbreak needed. Remove it unless users
are meant to manage those files, and keep databases, caches and tokens in
Application Support (or the keychain), never in Documents.

## Prefer universal links to custom URL schemes
Any app can register the same scheme, and iOS doesn't say which one opens. Never
deliver OAuth codes, tokens or password-reset links over a custom scheme.
- Use universal links (\`applinks:\` associated domains) for your own links.
- For OAuth, use \`ASWebAuthenticationSession\` with an https callback and PKCE.
- Where a scheme has to stay, treat its input as hostile: validate every
  parameter and ask the user before doing anything that changes state.

Re-run \`are diagnose MyApp.ipa --module ios.app-config\` on the built app.
`;

const ATS = `<!-- ATS.plist.xml — emitted by ARE.
     Merge into your app's Info.plist. An empty NSAppTransportSecurity (or none)
     is the strictest setting; keep the exception only while a host needs it. -->
<key>NSAppTransportSecurity</key>
<dict>
    <key>NSAllowsArbitraryLoads</key>
    <false/>
    <key>NSExceptionDomains</key>
    <dict>
        <key>legacy.example.com</key>
        <dict>
            <key>NSExceptionAllowsInsecureHTTPLoads</key>
            <false/>
            <key>NSExceptionRequiresForwardSecrecy</key>
            <false/>
        </dict>
    </dict>
</dict>
<key>UIFileSharingEnabled</key>
<false/>
`;

/** Findings for the app's plists. Exported for tests. */
export function assessInfoPlists(loaded: Loaded[]): Finding[] {
  const where = (pred: (f: InfoPlistFacts) => boolean) => loaded.filter((p) => pred(p.facts)).map((p) => p.where);
  const each = (pick: (f: InfoPlistFacts) => string[]) => [...new Set(loaded.flatMap((p) => pick(p.facts).map((s) => `${s} (${p.where})`)))];
  const findings: Finding[] = [];

  const open = where((f) => f.arbitraryLoads);
  if (open.length) {
    findings.push(
      kit.make({
        suffix: "ats-disabled",
        title: "App Transport Security is turned off",
        severity: "medium",
        description:
          "NSAllowsArbitraryLoads is true, so the app may use plain HTTP and weak TLS with any server. Traffic like that can be read and changed by anyone on the network path, and nothing stops a forgotten http:// URL from shipping.",
        evidence: open,
        remediation: `Remove NSAllowsArbitraryLoads and add exceptions only for hosts that need them. Run \`are protect --module ${ID}\`.`,
      }),
    );
  }

  const insecure = each((f) => f.domains.filter((d) => d.insecureHttp).map((d) => d.domain));
  if (insecure.length) {
    findings.push(
      kit.make({
        suffix: "insecure-http-domains",
        title: `Plain HTTP allowed for ${insecure.length === 1 ? "a domain" : `${insecure.length} domains`}`,
        severity: "medium",
        description: "ATS exceptions let the app talk to these domains over unencrypted HTTP, which any proxy on the network path can read and modify.",
        evidence: insecure.slice(0, 20),
        remediation: "Serve these hosts over HTTPS and delete NSExceptionAllowsInsecureHTTPLoads.",
      }),
    );
  }

  const relaxed = [
    ...each((f) => f.domains.filter((d) => d.weakTls.length).map((d) => `${d.domain}: ${d.weakTls.join(", ")}`)),
    ...each((f) => f.partialLoads),
  ];
  if (relaxed.length) {
    findings.push(
      kit.make({
        suffix: "ats-relaxed",
        title: `App Transport Security is relaxed (${relaxed.length})`,
        severity: "low",
        description: "Some connections are allowed to fall below the ATS default (HTTPS, TLS 1.2, forward secrecy): older TLS for a domain, or anything at all in web views or media playback.",
        evidence: relaxed.slice(0, 20),
        remediation: "Upgrade the servers to TLS 1.2+ with ECDHE and remove the exceptions.",
      }),
    );
  }

  const sharing = where((f) => f.fileSharing);
  if (sharing.length) {
    findings.push(
      kit.make({
        suffix: "file-sharing",
        title: "Documents folder is open to file sharing",
        severity: "medium",
        description:
          "UIFileSharingEnabled is true. Anyone with the unlocked device can copy the app's Documents folder in Finder or iMazing, and put modified files back, without a jailbreak.",
        evidence: sharing,
        remediation: "Remove UIFileSharingEnabled, or make sure Documents only holds files the user is meant to manage.",
      }),
    );
  }

  const schemes = each((f) => f.urlSchemes.map((s) => `${s}://`));
  if (schemes.length) {
    findings.push(
      kit.make({
        suffix: "url-schemes",
        title: `Custom URL schemes (${schemes.length})`,
        severity: "low",
        description:
          "Any app or web page can open these URLs with parameters of its choosing, and any app can register the same scheme and receive links meant for this one, such as an OAuth callback.",
        evidence: schemes.slice(0, 20),
        remediation: "Use universal links for anything sensitive, and validate every parameter a scheme accepts.",
      }),
    );
  }

  if (findings.length === 0) {
    findings.push(
      kit.info(
        "ok",
        "App configuration looks hardened",
        "App Transport Security is on without exceptions, the Documents folder isn't shared and no custom URL scheme is registered.",
        loaded.map((p) => p.where).slice(0, 20),
      ),
    );
  }
  return findings;
}

export const iosAppConfig: DefenseModule = {
  id: ID,
  name: "iOS app configuration exposure",
  platform: "ios",
  description: "Reads Info.plist (XML or binary, app and extensions) for App Transport Security exceptions, file sharing and hijackable URL schemes.",
  threats: THREATS,

  appliesTo: (t: Target) => t.platform === "ios",

  async diagnose(target: Target): Promise<Finding[]> {
    const listing = await listMembers(target.path);
    if (!listing) return [kit.targetMissing(target.path)];
    const built = isZipKind(listing.kind);
    if (!built && listing.kind !== "source-dir") return [kit.needsArtifact("Point ARE at the .ipa or the Xcode project directory; a lone binary has no Info.plist.")];

    const loaded: Loaded[] = [];
    const unreadable: string[] = [];
    for (const member of findMembers(listing, built ? BUNDLED_PLIST : INFO_PLIST)) {
      if (!built && IGNORED_PATH.test(member.name)) continue;
      const bytes = await member.read();
      if (!bytes) continue;
      try {
        const facts = analyzeInfoPlist(parsePlist(bytes));
        if (facts && !NOT_AN_APP.has(facts.packageType ?? "")) loaded.push({ where: member.name, facts });
      } catch (err) {
        unreadable.push(`${member.name}: ${errorMessage(err)}`);
      }
    }
    if (loaded.length === 0) {
      return unreadable.length
        ? [kit.notice("unreadable", "Info.plist could not be read", "An Info.plist was found but it isn't a property list ARE can parse.", unreadable.slice(0, 5))]
        : [kit.notice("no-plist", "No Info.plist found", "Point ARE at the built .ipa. Xcode can generate Info.plist at build time, so a project may not contain one.")];
    }
    return assessInfoPlists(loaded);
  },

  protect: emitProtect(ID, {
    subdir: ["ios", "app-config"],
    files: { "HARDENING.md": GUIDE, "ATS.plist.xml": ATS },
    summary: "Emitted an iOS configuration hardening guide and a strict App Transport Security snippet.",
    manualSteps: [
      "Remove NSAllowsArbitraryLoads and UIFileSharingEnabled from the release Info.plist, and merge ATS.plist.xml if a host still needs an exception.",
      "Move sensitive callbacks from custom URL schemes to universal links.",
    ],
  }),
};
