import { Command } from "commander";
import { registerBuiltins } from "../modules/index.js";
import { VERSION } from "../core/version.js";
import { registerList } from "./commands/list.js";
import { registerTools } from "./commands/tools.js";
import { registerDiagnose } from "./commands/diagnose.js";
import { registerProtect } from "./commands/protect.js";
import { registerInit } from "./commands/init.js";
import { registerVerify } from "./commands/verify.js";
import { registerMcp } from "./commands/mcp.js";
import { registerMonitor } from "./commands/monitor.js";
import { registerSetup } from "./commands/setup.js";
import { registerDiff } from "./commands/diff.js";
import { registerPinning } from "./commands/pinning.js";

/** Build the `are` command tree (without parsing argv) so docs and tests can introspect it. */
export function buildProgram(): Command {
  registerBuiltins();
  const program = new Command();
  program
    .name("are")
    .description(
      "ARE — Anti Reverse Engineering. Diagnose, harden, and monitor your own apps against RE tooling.",
    )
    .version(VERSION);

  registerList(program);
  registerTools(program);
  registerDiagnose(program);
  registerProtect(program);
  registerInit(program);
  registerVerify(program);
  registerPinning(program);
  registerDiff(program);
  registerMcp(program);
  registerMonitor(program);
  registerSetup(program);
  return program;
}
