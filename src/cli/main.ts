#!/usr/bin/env node
import { Command } from "commander";
import pc from "picocolors";
import { registerBuiltins } from "../modules/index.js";
import { VERSION } from "../core/version.js";
import { TargetError } from "../engine/engine.js";
import { ConfigError } from "../ci/config.js";
import { PluginError } from "../ci/plugins.js";
import { SetupError } from "../mcp/setup.js";
import { DiagnosisFileError } from "../protect/wiring.js";
import { registerList } from "./commands/list.js";
import { registerTools } from "./commands/tools.js";
import { registerDiagnose } from "./commands/diagnose.js";
import { registerProtect } from "./commands/protect.js";
import { registerInit } from "./commands/init.js";
import { registerVerify } from "./commands/verify.js";
import { registerMcp } from "./commands/mcp.js";
import { registerMonitor } from "./commands/monitor.js";
import { registerSetup } from "./commands/setup.js";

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
registerMcp(program);
registerMonitor(program);
registerSetup(program);

program.parseAsync(process.argv).catch((err) => {
  const known = err instanceof DiagnosisFileError || err instanceof TargetError || err instanceof ConfigError || err instanceof PluginError || err instanceof SetupError;
  console.error(pc.red(err instanceof Error ? err.message : String(err)));
  if (!known && process.env.ARE_DEBUG && err instanceof Error) console.error(err.stack);
  // Exit codes: 1 = CI gate failed, 2 = usage/config/tool error.
  process.exitCode = 2;
});

