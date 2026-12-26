#!/usr/bin/env node
import pc from "picocolors";
import { UserError } from "../core/errors.js";
import { errorMessage } from "../core/text.js";
import { buildProgram } from "./program.js";

buildProgram().parseAsync(process.argv).catch((err) => {
  console.error(pc.red(errorMessage(err)));
  if (process.env.ARE_DEBUG && err instanceof Error && !(err instanceof UserError)) console.error(err.stack);
  // Exit codes: 1 = CI gate failed, 2 = usage/config/tool error.
  process.exitCode = 2;
});
