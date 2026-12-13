import { writeFile } from "node:fs/promises";
import { registry } from "../src/core/registry.js";
import { renderCatalog } from "../src/modules/catalog.js";
import { buildProgram } from "../src/cli/program.js";
import { renderCliReference } from "../src/cli/reference.js";

const program = buildProgram(); // also registers the built-in modules
await writeFile(new URL("../docs/modules.md", import.meta.url), renderCatalog(registry) + "\n", "utf8");
await writeFile(new URL("../docs/cli.md", import.meta.url), renderCliReference(program) + "\n", "utf8");
console.log(`wrote docs/modules.md (${registry.all().length} modules) and docs/cli.md (${program.commands.length} commands)`);
