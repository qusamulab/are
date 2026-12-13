# Releasing

1. Bump `version` in `package.json` (the CLI reads it; no other place to edit).
2. If the `--json` shape changed incompatibly, bump `REPORT_SCHEMA_VERSION` in
   `src/core/version.ts` and update `docs/json.md` + `docs/report.schema.json`.
3. `npm run typecheck && npm run build && npm test` (also runs as `prepublishOnly`).
4. `npm pack --dry-run` — confirm only `dist`, `docs`, `README.md`, `LICENSE` ship.
5. Tag `vX.Y.Z`, then `npm publish` (needs the maintainer's npm credentials; never commit tokens).
