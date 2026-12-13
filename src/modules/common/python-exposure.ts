import { runtimeModule, readCapped, isNativeBinary, isBinaryCandidate, type FindingInput } from "../kit.js";
import { findMembers } from "../../engine/members.js";

/**
 * Common — packaged Python applications.
 *
 * PyInstaller/py2exe/cx_Freeze bundle `.pyc` bytecode, not machine code.
 * `pyinstxtractor` unpacks a PyInstaller exe in seconds and decompilers (pycdc,
 * decompyle3) turn the bytecode back into near-original Python. Nuitka compiles
 * to C and is a real step up; PyArmor encrypts bytecode (and is itself a known
 * unpacking target, so it raises cost rather than preventing recovery).
 */

const ID = "common.python-exposure";
const PYI_COOKIE = Buffer.from([0x4d, 0x45, 0x49, 0x0c, 0x0b, 0x0a, 0x0b, 0x0e]); // "MEI\x0c\x0b\x0a\x0b\x0e"
const PYI_HINTS = [Buffer.from("PYZ-00.pyz"), Buffer.from("_MEIPASS"), Buffer.from("pyi-runtime-tmpdir")];
const PYARMOR = [Buffer.from("pyarmor_runtime"), Buffer.from("__pyarmor__")];
const NUITKA = [Buffer.from("Nuitka"), Buffer.from("__nuitka")];
const CXFREEZE = Buffer.from("cx_Freeze");

const GUIDE = `# Python app hardening (emitted by ARE)

- PyInstaller output is **not compiled**: \`pyinstxtractor\` + a decompiler
  recover the source. Treat it as shipping your code with a wrapper.
- Better: **Nuitka** (\`--standalone --onefile\`) compiles to C, removing the
  bytecode layer. Add \`--follow-imports\` and avoid shipping \`.py\` next to it.
- **PyArmor** encrypts bytecode and binds to a runtime; useful as an extra layer
  over PyInstaller but known to be unpackable by determined analysts.
- Strip docstrings and asserts (\`python -OO\`), drop \`.py\` sources from the
  distribution and never ship \`.pyc\` of sensitive modules unprotected.
- Keep secrets and licence checks server-side: a licence check inside
  Python is one \`if\` away from being patched.
`;

export const commonPythonExposure = runtimeModule({
  id: ID,
  name: "Packaged Python exposure",
  description: "Detects PyInstaller/cx_Freeze bundles (recoverable bytecode), shipped .pyc files, and credits Nuitka/PyArmor.",
  threats: ["pyinstxtractor", "pycdc", "decompyle3", "uncompyle6", "strings"],
  platforms: ["windows", "macos", "common"],
  guide: { dir: ["common", "python"], file: "PYTHON_HARDENING.md", text: GUIDE, summary: "Emitted a packaged-Python hardening guide (Nuitka, PyArmor, -OO)." },
  async detect(listing) {
    const out: FindingInput[] = [];
    const pyc = findMembers(listing, /\.pyc$/).filter((m) => !/(^|\/)(site-packages|lib\/python[\d.]+)\//.test(m.name));
    let pyi: string | undefined;
    let armor: string | undefined;
    let nuitka: string | undefined;
    let cx: string | undefined;

    {
      for (const m of listing.members.filter((x) => isBinaryCandidate(x.name)).slice(0, 300)) {
        const buf = await readCapped(m);
        if (!buf) continue;
        const bin = isNativeBinary(buf);
        if (bin && (buf.includes(PYI_COOKIE) || PYI_HINTS.some((k) => buf.includes(k)))) pyi ??= m.name;
        if (PYARMOR.some((k) => buf.includes(k))) armor ??= m.name;
        if (bin && NUITKA.some((k) => buf.includes(k))) nuitka ??= m.name;
        if (bin && buf.includes(CXFREEZE)) cx ??= m.name;
      }
    }
    if (pyi) {
      out.push(armor
        ? { suffix: "pyinstaller-pyarmor", title: "PyInstaller bundle with PyArmor", severity: "low", description: "Bytecode is wrapped by PyArmor. This raises the cost but PyArmor unpackers exist; keep sensitive logic server-side.", evidence: [pyi, armor] }
        : { suffix: "pyinstaller", title: `PyInstaller bundle: bytecode is recoverable (${pyi})`, severity: "high", description: "A PyInstaller archive holds .pyc bytecode. `pyinstxtractor` unpacks it and decompilers rebuild near-original Python source.", evidence: [pyi], remediation: "Compile with Nuitka, or at minimum add PyArmor; keep secrets and licence checks server-side." });
    } else if (cx) {
      out.push({ suffix: "cx-freeze", title: `cx_Freeze bundle: bytecode is recoverable (${cx})`, severity: "high", description: "cx_Freeze ships compiled .pyc in a zip; decompilers recover the source.", evidence: [cx], remediation: "Compile with Nuitka or add PyArmor." });
    }
    if (nuitka) out.push({ suffix: "nuitka", title: "Nuitka-compiled Python detected", severity: "info", description: "Python is compiled to C — the bytecode layer is gone. Native-level hardening now applies (see binary-hardening).", evidence: [nuitka] });
    if (pyc.length) {
      out.push({ suffix: "pyc-shipped", title: `${pyc.length} .pyc file(s) shipped outside the standard library`, severity: "medium", description: "Loose bytecode files decompile directly.", evidence: pyc.map((m) => m.name), remediation: "Package with Nuitka, or encrypt with PyArmor." });
    }
    return out;
  },
});
