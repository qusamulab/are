import { writeFile } from "node:fs/promises";
import { registry } from "../src/core/registry.js";
import { registerBuiltins } from "../src/modules/index.js";
import { renderCatalog } from "../src/modules/catalog.js";

registerBuiltins();
await writeFile(new URL("../docs/modules.md", import.meta.url), renderCatalog(registry) + "\n", "utf8");
console.log(`wrote docs/modules.md (${registry.all().length} modules)`);
