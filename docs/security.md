# Scope and limits

## Intended use
ARE is for protecting software **you own or are authorised to assess**. It reads
artifacts and emits defensive code; it does not exploit anything, and it is not a
tool for analysing someone else's app.

## What ARE cannot promise
- **Hardening raises cost; it does not stop a determined analyst.** Obfuscation,
  packing, root/jailbreak/debugger/Frida detection and certificate pinning are all
  bypassable by someone controlling the device. Treat results as "no cheap wins left".
- **Trust belongs on the server.** Use platform attestation (Play Integrity, App
  Attest) and **verify tokens server-side**; ARE emits both halves, but the verdict
  must never be decided on the device.
- **`verify` is a proxy.** It measures what basic tooling recovers (strings, class
  tables, symbol tables, headers). A decompiler plus time recovers more.
- **Heuristics have false positives and negatives.** Presence checks look for known
  indicators; in built artifacts only evidence of *use* counts (a bundled pinning
  library is not pinning). Plugin and runtime modules are tested mostly on synthetic
  artifacts, so confirm important findings by hand.

## Secrets
Findings never print a full secret; evidence is redacted. Treat any credential ARE
reports as **compromised** — rotate it. Keep secrets on the server; anything in a
client artifact is public.

## ARE's own safety defaults
- `are protect` writes only into the output directory you give it; over MCP it is a
  **dry run** unless `dryRun:false`, and paths can be confined with `--root`.
- Config plugins execute code; they are **not loaded over MCP** unless you opt in.
- `are monitor` binds to loopback by default and refuses a public bind without a token
  or signing secret.
- `are setup` backs up a client config before editing it and never overwrites a file it
  cannot parse.

## Reporting a vulnerability
Open a private security advisory on the repository (Security tab → Report a vulnerability).
