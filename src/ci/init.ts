import { promises as fs } from "node:fs";
import path from "node:path";
import { CONFIG_FILE, IGNORE_FILE } from "./config.js";
import type { Platform } from "../core/types.js";

/** Files `are init` scaffolds, as name → content. */
export function initFiles(platform: Platform | undefined, artifactHint: string): Record<string, string> {
  const config = {
    $comment: "ARE config — see https://github.com/qusamulab/are. CLI flags override these values.",
    ...(platform ? { platform } : {}),
    failOn: "high",
    modules: { exclude: [] as string[] },
    ignore: [] as string[],
  };

  const ignore = `# .areignore — accepted risks, one finding id (or pattern) per line.
# A finding id like android.root-detection.missing, a module like
# android.apk-packing, or a glob like web.*
#
# Example:
# android.apk-packing.recommended   # we don't ship a packer yet
`;

  const workflow = `# .github/workflows/are.yml — scaffolded by \`are init\`.
# Gates PRs on ARE findings and uploads results to GitHub Code Scanning.
name: are
on:
  pull_request:
  push:
    branches: [main]
permissions:
  contents: read
  security-events: write
jobs:
  diagnose:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: 22
      # TODO: build your app so there is an artifact to inspect (e.g. gradlew assembleRelease).
      - name: ARE diagnose
        run: |
          npx --yes github:qusamulab/are diagnose ${artifactHint} \\
            --fail-on high \\
            --sarif are.sarif \\
            --markdown "$GITHUB_STEP_SUMMARY"
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: are.sarif
`;

  return {
    [CONFIG_FILE]: JSON.stringify(config, null, 2) + "\n",
    [IGNORE_FILE]: ignore,
    ".github/workflows/are.yml": workflow,
  };
}

export interface InitResult {
  written: string[];
  skipped: string[];
}

/** Write scaffold files into `dir`, never overwriting unless `force`. */
export async function runInit(
  dir: string,
  opts: { platform?: Platform; artifactHint?: string; force?: boolean; dryRun?: boolean },
): Promise<InitResult> {
  const files = initFiles(opts.platform, opts.artifactHint ?? ".");
  const result: InitResult = { written: [], skipped: [] };
  for (const [rel, content] of Object.entries(files)) {
    const dest = path.join(dir, rel);
    const exists = await fs.stat(dest).then(() => true).catch(() => false);
    if (exists && !opts.force) {
      result.skipped.push(rel);
      continue;
    }
    if (!opts.dryRun) {
      await fs.mkdir(path.dirname(dest), { recursive: true });
      await fs.writeFile(dest, content, "utf8");
    }
    result.written.push(rel);
  }
  return result;
}
