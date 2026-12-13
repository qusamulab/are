---
title: ARE — Anti Reverse Engineering
---
# ARE — Anti Reverse Engineering

ARE shows you **how exposed your own app is to reverse-engineering tools**, emits
hardening for the gaps, **measures what an analyst can still recover**, and
collects runtime tamper signals. It is the defensive counterpart to
[REA](https://github.com/morluto/rea) (Reverse Engineer Anything): where REA
asks "what is inside this binary?", ARE asks "what would REA find in mine?".

| step | command | question it answers |
|---|---|---|
| **Diagnose** | `are diagnose` | Which RE techniques work against this build, and how badly? |
| **Protect** | `are protect` | What code/config closes each gap? |
| **Verify** | `are verify` | Did the hardening measurably reduce what can be recovered? |
| **Monitor** | `are monitor` | Which checks are firing in the field, and where? |

![Workflow: diagnose, protect, verify, monitor](assets/pillars.png)


Covers Android, iOS, macOS, Windows and web, plus runtimes such as Flutter, Unity,
Electron, Godot, React Native, Go, Rust and packaged Python — see the
[module catalog](modules.md).

> ARE is for software **you own or are authorised to test**. Client-side defenses
> only raise an attacker's cost; the trust decision belongs on your server. Read
> [Scope and limits](security.md).

## Start here
1. [Getting started](getting-started.md) — install, first diagnosis, fix, verify (10 minutes)
2. [Concepts](concepts.md) — findings, severity, exposure score, exit codes, platform detection

## Guides
- [CI & gating](ci.md) — fail builds on regressions, baselines, SARIF
- [Platform guides](platforms.md) — Android, iOS, Windows, macOS, web, runtimes
- [MCP server](mcp.md) — let a coding agent use ARE (`are setup`)
- [Monitor](monitor.md) — ingest, signed events, forwarding, dashboard
- [Writing plugins](plugins.md) — private modules without forking

## Reference
- [CLI reference](cli.md) *(generated)*
- [Module catalog](modules.md) *(generated)*
- [JSON report format](json.md) · [schema](report.schema.json)
- [Architecture](architecture.md) — layout and dependency rules
- [Releasing](releasing.md)
