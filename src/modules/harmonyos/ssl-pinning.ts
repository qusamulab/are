import { presenceModule } from "../../engine/scan.js";

/**
 * HarmonyOS — TLS certificate pinning.
 *
 * Pinning on HarmonyOS is configured declaratively (`pin-set` in
 * resources/base/profile/network_config.json) or per request
 * (`certificatePinning` in @kit.NetworkKit http options). Without it, a proxy
 * whose CA the device trusts reads every request.
 */

const PINNING_ETS = `// Pinning.ets — emitted by ARE.
// Per-request public-key pinning with @kit.NetworkKit. Compute the hash with:
//   openssl s_client -connect api.example.com:443 </dev/null 2>/dev/null \\
//     | openssl x509 -pubkey -noout | openssl pkey -pubin -outform der \\
//     | openssl dgst -sha256 -binary | base64
// Keep a BACKUP pin (a second key you hold offline) so rotation can't brick the app.
import { http } from '@kit.NetworkKit';

const PINS: http.CertificatePinning[] = [
  { publicKeyHash: 'REPLACE_WITH_PRIMARY_SPKI_SHA256_BASE64=', hashAlgorithm: 'SHA-256' },
  { publicKeyHash: 'REPLACE_WITH_BACKUP_SPKI_SHA256_BASE64=', hashAlgorithm: 'SHA-256' },
];

export async function pinnedGet(url: string): Promise<http.HttpResponse> {
  const req = http.createHttp();
  try {
    return await req.request(url, { method: http.RequestMethod.GET, certificatePinning: PINS });
  } finally {
    req.destroy();
  }
}
`;

export const harmonyosSslPinning = presenceModule({
  id: "harmonyos.ssl-pinning",
  name: "HarmonyOS TLS pinning",
  platform: "harmonyos",
  description: "Checks for certificate pinning (network_config.json pin-set or http certificatePinning).",
  threats: ["mitmproxy", "Burp Suite", "Charles", "trusted user CA", "traffic inspection"],
  indicators: ["pin-set", "certificatePinning", "publicKeyHash"],
  extensions: new Set([".ets", ".ts", ".js", ".json", ".json5"]),
  missingSeverity: "medium",
  missingTitle: "No TLS certificate pinning found",
  missingDescription:
    "No pin-set or certificatePinning was found. Anyone who can get a CA trusted on the device can read and modify the app's HTTPS traffic with a proxy — usually the first step in mapping its backend.",
  presentTitle: "TLS pinning indicators present",
  presentDescription:
    "Pinning appears to be configured. Check that a backup pin exists and that every API host is covered; confirm it holds with `are diagnose --capture` against an intercepting proxy.",
  nonDirHint: "Point ARE at the DevEco project or a built .hap.",
  emit: {
    subdir: ["harmonyos", "ssl-pinning"],
    files: { "Pinning.ets": PINNING_ETS },
    summary: "Emitted an @kit.NetworkKit request helper with primary + backup public-key pins.",
    manualSteps: [
      "Compute real SPKI hashes (command in Pinning.ets) and keep a backup pin.",
      "Or pin declaratively with a pin-set in network_config.json (`are protect --module harmonyos.app-config`).",
    ],
  },
});
