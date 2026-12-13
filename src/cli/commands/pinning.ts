import type { Command } from "commander";
import pc from "picocolors";
import path from "node:path";
import { analyzeCaptureFile, verdictsByHost, type PinningOutcome } from "../../verify/pinning.js";

const COLOR: Record<PinningOutcome, (s: string) => string> = { bypassed: pc.red, enforced: pc.green, inconclusive: pc.yellow };

export function registerPinning(program: Command): void {
  program
    .command("pinning")
    .description("Judge certificate pinning from a pcap/pcapng recorded while the app ran through an intercepting proxy")
    .argument("<capture>", "pcap or pcapng file (record the device side of the proxied session)")
    .option("--host <pattern...>", "only judge connections to these hosts (SNI or address; `*` wildcard)")
    .option("--connections", "list every TLS connection, not just the per-host verdict")
    .option("--json", "output the analysis as JSON")
    .option("--fail-on-bypass", "exit 1 if any host's traffic flowed through the proxy")
    .action(async (capture: string, opts: { host?: string[]; connections?: boolean; json?: boolean; failOnBypass?: boolean }) => {
      const analysis = await analyzeCaptureFile(path.resolve(capture), { hosts: opts.host });
      const hosts = verdictsByHost(analysis);

      if (opts.json) {
        console.log(JSON.stringify({ ...analysis, hosts }, null, 2));
      } else {
        console.log(pc.bold(`\nARE pinning — ${capture}`));
        console.log(pc.gray(`${analysis.packets} packet(s), ${analysis.tcpConnections} TCP connection(s), ${analysis.tls.length} TLS\n`));
        if (hosts.length === 0) console.log(pc.gray("No TLS handshakes found (for the selected hosts).\n"));
        for (const h of hosts) {
          const tag = COLOR[h.outcome](`[${h.outcome.toUpperCase()}]`);
          console.log(`${tag} ${pc.bold(h.host)}  ${pc.gray(`${h.connections} conn · ${h.versions.join("/")}${h.interceptor ? ` · cert by ${h.interceptor}` : ""}`)}`);
          for (const r of h.reasons) console.log(pc.gray(`  ${r}`));
        }
        if (opts.connections && analysis.tls.length) {
          console.log(pc.bold("\nConnections"));
          for (const c of analysis.tls) {
            console.log(`  ${COLOR[c.outcome](c.outcome.padEnd(12))} ${c.client} → ${c.server}  ${c.sni ?? "(no SNI)"}  ${c.version}${c.alert ? `  alert=${c.alert}` : ""}`);
          }
        }
        if (analysis.cleartext.length) {
          console.log(pc.yellow(`\n${analysis.cleartext.length} cleartext HTTP request(s):`));
          for (const h of analysis.cleartext.slice(0, 20)) console.log(pc.yellow(`  ${h.host ?? h.server} ${h.request}`));
        }
        console.log();
      }

      const bypassed = hosts.filter((h) => h.outcome === "bypassed");
      if (opts.failOnBypass && bypassed.length) {
        console.error(pc.red(`✗ pinning bypassed for ${bypassed.length} host(s): ${bypassed.map((h) => h.host).join(", ")}`));
        process.exitCode = 1;
      }
    });
}
