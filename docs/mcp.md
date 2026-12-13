# ARE as an MCP server

Let your coding agent diagnose and harden **your own** apps.

```bash
are setup claude-code        # writes ./.mcp.json (also: cursor, vscode, claude-desktop); --dry-run to preview
claude mcp add are -- npx -y are mcp                 # Claude Code, alternative
npx -y are mcp --print-config                        # JSON snippet for other MCP clients
npx -y are mcp --root /path/to/projects              # confine every path the agent supplies
```

## Tools
| tool | what it does | writes files? |
|---|---|---|
| `are_list_modules` | modules, threats, protect-capable | no |
| `are_diagnose` | schema-versioned report; optional `failOn` gate verdict and `capture` pinning evidence | no |
| `are_verify` | recoverability metrics, optional before/after comparison | no |
| `are_protect` | emit hardening + `WIRING.md` | **only with `dryRun:false`** |
| `are_pinning` | per-host pinning verdicts from a pcap/pcapng | no |
| `are_diff` | compare two saved reports (new / worsened / resolved / improved) | no |
| `are_tools` | recommended external tools by platform/module | no |
| `are_monitor_report` | summarise a saved monitor capture | no |

## Safety defaults
- `are_protect` is a **dry run** unless the agent passes `dryRun:false`; output stays inside the working directory (or `--root`).
- `--root` / `ARE_MCP_ROOT` confine every path argument; `..` escapes are refused.
- Config **plugins are not loaded** over MCP unless `ARE_MCP_ALLOW_PLUGINS=1` (they run arbitrary code and the agent chooses the path).
- stdout carries only protocol messages; logs go to stderr.
- Secrets are redacted in every result.

Transport: stdio, newline-delimited JSON-RPC 2.0 (MCP protocol 2024-11-05 / 2025-03-26 / 2025-06-18).
