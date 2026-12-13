import { describe, it, expect, beforeAll } from "vitest";
import { execFileSync } from "node:child_process";
import { mkdtemp, readFile, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { pathToFileURL } from "node:url";
import ts from "typescript";
import { iosAppAttest } from "./app-attest.js";

let hasOpenssl = true;
try { execFileSync("openssl", ["version"], { stdio: "ignore" }); } catch { hasOpenssl = false; }

type Verifier = {
  validateChain(x5c: Buffer[], rootPem: string, now?: Date): string[];
  extractNonce(der: Buffer): Buffer | null;
};

let mod: Verifier;
let dir: string;
const sh = (args: string[]) => execFileSync("openssl", args, { cwd: dir, stdio: "pipe" });
const der = async (name: string) => {
  sh(["x509", "-in", `${name}.pem`, "-outform", "DER", "-out", `${name}.der`]);
  return readFile(path.join(dir, `${name}.der`));
};

/** Build root -> intermediate -> leaf with the openssl CLI. */
function makeChain(prefix: string) {
  const ca = (name: string, signer?: string) => {
    sh(["req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", `${name}.key`, "-subj", `/CN=${prefix}-${name}`, "-out", `${name}.csr`]);
    writeFile(path.join(dir, `${name}.ext`), "basicConstraints=critical,CA:TRUE\n");
    if (!signer) sh(["x509", "-req", "-in", `${name}.csr`, "-signkey", `${name}.key`, "-days", "30", "-extfile", `${name}.ext`, "-out", `${name}.pem`]);
    else sh(["x509", "-req", "-in", `${name}.csr`, "-CA", `${signer}.pem`, "-CAkey", `${signer}.key`, "-CAcreateserial", "-days", "30", "-extfile", `${name}.ext`, "-out", `${name}.pem`]);
  };
  ca("root"); ca("inter", "root");
  sh(["req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", "leaf.key", "-subj", `/CN=${prefix}-leaf`, "-out", "leaf.csr"]);
  sh(["x509", "-req", "-in", "leaf.csr", "-CA", "inter.pem", "-CAkey", "inter.key", "-CAcreateserial", "-days", "30", "-out", "leaf.pem"]);
}

beforeAll(async () => {
  if (!hasOpenssl) return;
  dir = await mkdtemp(path.join(tmpdir(), "are-attest-"));
  const out = path.join(dir, "out");
  const r = await iosAppAttest.protect!({ path: dir, platform: "ios", kind: "x" }, { outDir: out });
  const tsFile = r.written.find((w) => w.endsWith("app-attest-verify.ts"))!;
  const js = ts.transpileModule(await readFile(tsFile, "utf8"), { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } }).outputText;
  const jsFile = path.join(out, "verify.mjs");
  await writeFile(jsFile, js);
  mod = (await import(pathToFileURL(jsFile).href)) as Verifier;
  makeChain("good");
});

describe.skipIf(!hasOpenssl)("emitted App Attest chain validation (real X.509 via openssl)", () => {
  it("accepts leaf -> intermediate -> supplied root", async () => {
    const x5c = [await der("leaf"), await der("inter")];
    expect(mod.validateChain(x5c, await readFile(path.join(dir, "root.pem"), "utf8"))).toEqual([]);
  });

  it("rejects a root that did not sign the chain", async () => {
    const x5c = [await der("leaf"), await der("inter")];
    const other = await mkdtemp(path.join(tmpdir(), "are-attest-other-"));
    execFileSync("openssl", ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", "k", "-subj", "/CN=evil-root", "-days", "30", "-out", "root.pem"], { cwd: other, stdio: "pipe" });
    const reasons = mod.validateChain(x5c, await readFile(path.join(other, "root.pem"), "utf8"));
    expect(reasons.join()).toMatch(/not signed by/);
  });

  it("rejects a skipped intermediate and an expired chain", async () => {
    const root = await readFile(path.join(dir, "root.pem"), "utf8");
    expect(mod.validateChain([await der("leaf")], root).join()).toMatch(/not signed by/);
    const future = new Date(Date.now() + 365 * 24 * 3600 * 1000);
    expect(mod.validateChain([await der("leaf"), await der("inter")], root, future).join()).toMatch(/validity/);
    expect(mod.validateChain([], root)).toEqual(["empty certificate chain"]);
  });

  it("extracts the nonce from Apple's extension encoding", () => {
    const nonce = Buffer.alloc(32, 7);
    const ext = Buffer.concat([Buffer.from("060A2A864886F763640802", "hex"), Buffer.from("0424", "hex"), Buffer.from("3022", "hex"), Buffer.from("A120", "hex"), Buffer.from("0420", "hex"), nonce]);
    expect(mod.extractNonce(Buffer.concat([Buffer.alloc(10), ext]))!.equals(nonce)).toBe(true);
    expect(mod.extractNonce(Buffer.alloc(40))).toBeNull();
  });
});
