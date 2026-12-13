import { emitFiles, loadTargetUnits } from "../../engine/scan.js";
import type {
  DefenseModule,
  Finding,
  ProtectOptions,
  ProtectResult,
  Target,
} from "../../core/types.js";

/**
 * iOS — TLS certificate pinning.
 *
 * Same threat as Android: a proxy CA on the device lets an analyst read and
 * rewrite the app's traffic. The least error-prone fix on iOS 14+ is ATS's
 * declarative `NSPinnedDomains`, enforced by the system with no hand-written
 * trust code (hand-rolled SPKI hashing is easy to get subtly wrong).
 *
 * In a built IPA, libraries like Alamofire contain pinning *types* whether or
 * not the app uses them, so only evidence of use counts there.
 */

const ID = "ios.ssl-pinning";
const THREATS = ["mitmproxy", "Burp Suite", "Charles", "SSL Kill Switch", "traffic inspection"];

const SOURCE_API = [
  "NSPinnedDomains",
  "SPKI-SHA256-BASE64",
  "TrustKit",
  "PinnedCertificatesTrustEvaluator",
  "PublicKeysTrustEvaluator",
  "SecTrustSetAnchorCertificates",
];
const ARTIFACT_MARKERS = ["NSPinnedDomains", "SPKI-SHA256-BASE64", "TrustKit"];

const PLIST = `<!-- ATS-pinning.plist.xml — emitted by ARE.
     Merge into your app's Info.plist (iOS 14+). The system enforces the pins for
     these domains with no custom trust code. Always include a BACKUP pin.

     Compute a pin (Base64 SHA-256 of the SubjectPublicKeyInfo):
       openssl s_client -connect api.example.com:443 -servername api.example.com </dev/null \\
         | openssl x509 -pubkey -noout | openssl pkey -pubin -outform der \\
         | openssl dgst -sha256 -binary | openssl enc -base64
-->
<key>NSAppTransportSecurity</key>
<dict>
    <key>NSPinnedDomains</key>
    <dict>
        <key>api.example.com</key>
        <dict>
            <key>NSIncludesSubdomains</key>
            <true/>
            <key>NSPinnedCAIdentities</key>
            <array>
                <dict>
                    <key>SPKI-SHA256-BASE64</key>
                    <string>REPLACE_WITH_PRIMARY_CA_SPKI_SHA256_BASE64=</string>
                </dict>
                <dict>
                    <key>SPKI-SHA256-BASE64</key>
                    <string>REPLACE_WITH_BACKUP_CA_SPKI_SHA256_BASE64=</string>
                </dict>
            </array>
        </dict>
    </dict>
</dict>
`;

export const iosSslPinning: DefenseModule = {
  id: ID,
  name: "iOS TLS pinning",
  platform: "ios",
  description: "Checks for certificate pinning (ATS NSPinnedDomains / TrustKit / trust evaluators).",
  threats: THREATS,

  appliesTo(target: Target): boolean {
    return target.platform === "ios";
  },

  async diagnose(target: Target): Promise<Finding[]> {
    const loaded = await loadTargetUnits(target);
    if (loaded.kind === "missing") {
      return [{ id: `${ID}.target-missing`, title: "Target path not found", platform: "ios", severity: "info", description: `Could not read target at ${target.path}.`, threats: THREATS }];
    }
    if (!loaded.scannable) {
      return [{ id: `${ID}.unsupported-target`, title: "Target could not be inspected", platform: "ios", severity: "info", description: loaded.hint ?? "Point ARE at the app source or an .ipa.", threats: THREATS }];
    }
    const markers = loaded.kind === "source-dir" ? SOURCE_API : ARTIFACT_MARKERS;
    const evidence = loaded.units.filter((u) => markers.some((m) => u.text.includes(m))).map((u) => u.name);
    if (evidence.length === 0) {
      return [
        {
          id: `${ID}.missing`,
          title: "No TLS certificate pinning found",
          platform: "ios",
          severity: "medium",
          description:
            "No NSPinnedDomains, TrustKit or trust-evaluator pinning was found. Anyone who can install a profile with a CA on a device can read and modify the app's HTTPS traffic with a proxy.",
          threats: THREATS,
          evidence: [`scanned ${loaded.units.length} unit(s) of ${loaded.kind}`],
          remediation: "Run `are protect --module ios.ssl-pinning` for an ATS NSPinnedDomains snippet.",
        },
      ];
    }
    return [
      {
        id: `${ID}.present`,
        title: "TLS pinning indicators present",
        platform: "ios",
        severity: "info",
        description:
          "Pinning appears to be configured. Verify a backup pin exists and that every API host is covered. Tools like SSL Kill Switch / Frida can bypass it on a jailbroken device; keep trust decisions server-side.",
        threats: THREATS,
        evidence: evidence.slice(0, 20),
      },
    ];
  },

  async protect(_target: Target, options: ProtectOptions): Promise<ProtectResult> {
    const written = await emitFiles(options, ["ios", "ssl-pinning"], { "ATS-pinning.plist.xml": PLIST });
    return {
      moduleId: ID,
      summary: "Emitted an Info.plist NSPinnedDomains snippet with primary + backup pin placeholders.",
      written,
      manualSteps: [
        "Compute real SPKI pins (command in the file) and keep a backup pin.",
        "Merge the snippet into Info.plist; test against staging before release.",
      ],
    };
  },
};
