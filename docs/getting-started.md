# Getting started

## Install
ARE needs Node.js 18+.

```bash
git clone https://github.com/qusamulab/are && cd are
npm install && npm run build
alias are="node $PWD/dist/cli/main.js"      # or: npm link
are --version
```
> The npm package is prepared but **not yet published**; once it is, `npx -y are …` works without cloning (see [Releasing](releasing.md)).

## 1. Diagnose
Point ARE at a source/build directory **or straight at a packaged artifact**. The
platform is auto-detected for `.apk`, `.aab`, `.ipa`, `.exe`, `.dll`, `.so` and Mach-O files.

```bash
are diagnose ./app-release.apk
are diagnose ./web/dist --platform web
```
Each finding has a severity, the evidence ARE saw, the RE tools it relates to,
and a remediation. The **exposure score** (lower is better) is the sum of
severity weights ([Concepts](concepts.md)). Secrets are never printed in full.

Useful variants:
```bash
are diagnose app.apk --json                       # machine-readable (schema: report.schema.json)
are diagnose app.apk --sarif are.sarif            # GitHub Code Scanning
are diagnose app.apk --fail-on high               # exit 1 if any high/critical finding
```

## 2. Protect
```bash
are diagnose ./android-src --platform android --json > d.json
are protect  ./android-src --platform android --from-diagnosis d.json
```
`protect` writes hardening code and guides into `.are-out/` for **only the modules that
had gaps**, plus `.are-out/WIRING.md`: an index of what was emitted and the manual steps
left (checkboxes). Preview with `--dry-run`. For serious protection, `are tools` lists
external tools (obfuscators, packers, attestation) linked to each module.

## 3. Verify
Build the hardened app, then compare against the build before hardening:
```bash
are verify app-hardened.apk --before app-plain.apk
```
You get per-metric verdicts (improved / same / regressed) for readable identifiers, URLs,
leaked build paths, secrets, class-name obfuscation and native symbols, and exit code 1 if
anything got worse. These are cheap-attacker proxies, **not proof of resistance**.

![Illustrative verify output: before vs after hardening](assets/before-after.png)


## 4. Gate it in CI
```bash
are init .          # scaffolds are.config.json, .areignore and a GitHub Actions workflow
```
See [CI & gating](ci.md) for baselines (fail only on *new* problems) and accepting risks.

## 5. Monitor (optional)
Instrumented apps report detections to `are monitor`; it aggregates them and flags
bursts. Always verify trust decisions server-side ([Monitor](monitor.md)).

## Use it from a coding agent
```bash
are setup claude-code     # writes ./.mcp.json; also cursor, vscode, claude-desktop
```
See [MCP server](mcp.md).
