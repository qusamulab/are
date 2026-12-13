#!/usr/bin/env node
import pc from "picocolors";
import { TargetError } from "../engine/engine.js";
import { ConfigError } from "../ci/config.js";
import { PluginError } from "../ci/plugins.js";
import { SetupError } from "../mcp/setup.js";
import { DiagnosisFileError } from "../protect/wiring.js";
import { ReportFileError } from "../ci/gate.js";
import { CaptureError } from "../formats/pcap.js";
import { buildProgram } from "./program.js";

buildProgram().parseAsync(process.argv).catch((err) => {
  const known = err instanceof DiagnosisFileError || err instanceof TargetError || err instanceof ConfigError || err instanceof PluginError || err instanceof SetupError || err instanceof ReportFileError || err instanceof CaptureError;
  console.error(pc.red(err instanceof Error ? err.message : String(err)));
  if (!known && process.env.ARE_DEBUG && err instanceof Error) console.error(err.stack);
  // Exit codes: 1 = CI gate failed, 2 = usage/config/tool error.
  process.exitCode = 2;
});
