# Writing plugins

A plugin is an ES module exporting `modules` (or a default) as `DefenseModule[]`
(or a function returning one). List it in `are.config.json` under `plugins`.

```js
// are-plugins/internal.mjs
export const modules = [{
  id: "android.internal-packer",           // "platform.name"
  name: "Internal packer check",
  platform: "android",
  description: "Verifies our in-house packer wrapped the build.",
  threats: ["static analysis"],
  appliesTo: (t) => t.platform === "android",
  async diagnose(target) {
    return [{ id: "android.internal-packer.missing", title: "Not packed", platform: "android",
              severity: "high", description: "…", threats: ["static analysis"] }];
  },
  // optional: async protect(target, { outDir, dryRun }) { return { moduleId, summary, written: [] }; }
}];
```

Rules checked at load (a bad plugin exits 2 with the reason): `id` matches
`platform.name`, `name`, valid `platform`, `description`, `threats[]`,
`appliesTo()`, `diagnose()`. Finding ids should start with the module id so
`--from-diagnosis` and baselines map them back.

Two optional finding fields matter for reports: `masvs: ["MASVS-RESILIENCE-3"]` puts a
finding under those OWASP MASVS controls (ARE doesn't know your module, so it can't add
them), and `inconclusive: true` marks a notice that the check couldn't judge the target.

Plugins run with full privileges, like any imported code — only list ones you trust.
Helpers are exported from `dist/engine/scan.js`: `presenceModule` (declarative
"is this defense present?" modules), `scanTarget` / `loadTargetUnits` /
`scanSource` (text of a source tree or artifact), `inspectTarget` (exists / kind),
`findingKit` (ids, platform and threats bound once; standard notices),
`requireSourceDir` (the notice to return when a source-only check gets an artifact) and
`emitFiles` / `emitProtect`. Inside `are diagnose` these share the run's scan
session, so a plugin re-reading the target costs nothing extra.
