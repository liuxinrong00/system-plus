#!/usr/bin/env node
import { pathToFileURL } from "node:url";
import { createDefaultCliPorts } from "./default-ports.mjs";
import { runCli } from "./runner.mjs";

export { runCli } from "./runner.mjs";

const invokedPath = process.argv[1];
if (invokedPath !== undefined && import.meta.url === pathToFileURL(invokedPath).href) {
  process.exitCode = await runCli(process.argv.slice(2), {
    portsFactory: createDefaultCliPorts,
  });
}
