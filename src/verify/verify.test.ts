import { describe, it, expect } from "vitest";
import { mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { measureRecoverability, compareMetrics, runJadx, type Runner } from "./verify.js";
import { makeZip, makeDex, makePe } from "../test/builders.js";

async function apk(classes: string[], extra: Record<string, string> = {}): Promise<string> {
  const dir = await mkdtemp(path.join(tmpdir(), "are-verify-"));
  const file = path.join(dir, "app.apk");
  const entries = [
    { name: "classes.dex", data: makeDex(classes) },
    ...Object.entries(extra).map(([name, data]) => ({ name, data: Buffer.from(data) })),
  ];
  await writeFile(file, makeZip(entries));
  return file;
}
const t = (p: string, platform: "android" | "windows" = "android") => ({ path: p, platform, kind: "apk" });

describe("recoverability", () => {
  const plain = ["Lcom/acme/billing/LicenseValidator;", "Lcom/acme/billing/PaymentGateway;", "Lcom/acme/net/ApiClient;"];
  const obf = ["La/a/a;", "La/a/b;", "La/b/a;"];

  it("measures class-name obfuscation and leaked debug artifacts", async () => {
    const m = await measureRecoverability(t(await apk(plain, { "mapping.txt": "x" })));
    expect(m.classes!.obfuscatedRatio).toBe(0);
    expect(m.debugArtifacts).toBe(1);
    const o = await measureRecoverability(t(await apk(obf)));
    expect(o.classes!.obfuscatedRatio).toBe(1);
    expect(o.debugArtifacts).toBe(0);
  });

  it("flags improvement when hardening removes leaks, never prints secrets", async () => {
    const fake = ["sk", "live", "x".repeat(12) + "AbCdEf1234567890"].join("_"); // assembled at runtime
    const before = await measureRecoverability(t(await apk(plain, {
      "assets/config.json": JSON.stringify({ url: "https://api.acme.example/v1", key: fake, src: "/Users/dev/proj/Main.kt" }),
    })));
    const after = await measureRecoverability(t(await apk(obf)));
    expect(JSON.stringify(before)).not.toContain(fake);
    const cmp = compareMetrics(before, after);
    expect(cmp.regressed).toBe(false);
    expect(cmp.improved).toBeGreaterThanOrEqual(3);
    expect(cmp.deltas.find((d) => d.metric === "class-name obfuscation")!.verdict).toBe("improved");
  });

  it("detects a regression (hardened build leaks more than the baseline)", async () => {
    const better = await measureRecoverability(t(await apk(obf)));
    const worse = await measureRecoverability(t(await apk(plain, { "assets/a.json": "https://leak.example.com/x" })));
    const cmp = compareMetrics(better, worse);
    expect(cmp.regressed).toBe(true);
  });

  it("counts a leaked PDB path in a PE", async () => {
    const dir = await mkdtemp(path.join(tmpdir(), "are-verify-"));
    const exe = path.join(dir, "a.exe");
    await writeFile(exe, makePe({ aslr: true, nx: true, cfg: true, dotnet: false, pdb: "C:\\Users\\dev\\proj\\obj\\app.pdb" }));
    const m = await measureRecoverability(t(exe, "windows"));
    expect(m.binaries!.pdbLeaks).toBe(1);
  });
});

describe("jadx adversary", () => {
  it("is skipped, not failed, when jadx is missing", async () => {
    const r = await runJadx("x.apk", async () => ({ code: null, stdout: "", stderr: "", missing: true }));
    expect(r.status).toBe("skipped");
  });
  it("parses decompile counts and errors from output", async () => {
    const runner: Runner = async () => ({ code: 1, stdout: "INFO - 120 classes decompiled", stderr: "ERROR - a\nMethod not decompiled\n" });
    const r = await runJadx("x.apk", runner);
    expect(r).toMatchObject({ status: "ok", decompiledClasses: 120, decompileErrors: 2 });
  });
  it("reports a timeout as failed", async () => {
    expect((await runJadx("x.apk", async () => ({ code: null, stdout: "", stderr: "" }))).status).toBe("failed");
  });
});

describe("regression: secrets in APK assets", () => {
  it("common.secret-leak sees credentials bundled under assets/", async () => {
    const { commonSecretLeak } = await import("../modules/common/secret-leak.js");
    const key = ["sk", "live", "q".repeat(12) + "ZyXwVu9876543210"].join("_");
    const file = await apk(["La/a/a;"], { "assets/config.json": JSON.stringify({ stripe: key }) });
    const findings = await commonSecretLeak.diagnose(t(file));
    expect(findings.some((f) => f.id.endsWith(".credentials"))).toBe(true);
    expect(JSON.stringify(findings)).not.toContain(key);
  });
});

describe("nm adversary and runtime symbols", () => {
  it("counts only defined symbols; skipped when nm is absent", async () => {
    const { runNm } = await import("./verify.js");
    const out = "0000000000001000 T _main\n0000000000001010 t _helper\n                 U _printf\n0000000000002000 D _data\n";
    expect((await runNm("x", async () => ({ code: 0, stdout: out, stderr: "" }))).definedSymbols).toBe(3);
    expect((await runNm("x", async () => ({ code: null, stdout: "", stderr: "", missing: true }))).status).toBe("skipped");
  });
  it("counts ObjC class symbols and Swift mangled names in a binary", async () => {
    const dir = await mkdtemp(path.join(tmpdir(), "are-verify-"));
    const exe = path.join(dir, "a.exe");
    await writeFile(exe, Buffer.concat([makePe({ aslr: true, nx: true, cfg: true, dotnet: false }), Buffer.from("\0_OBJC_CLASS_$_LicenseManager\0_OBJC_CLASS_$_PaymentGateway\0_$s7MyApp12AuthServiceC\0")]));
    expect((await measureRecoverability({ path: exe, platform: "windows", kind: "pe" })).runtimeSymbols).toBe(3);
  });
});
