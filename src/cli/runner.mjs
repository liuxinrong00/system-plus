import { parseCliArguments } from "./arguments.mjs";
import { executeCliCommand } from "./commands.mjs";
import { asSafeCliError } from "./errors.mjs";

function outputLine(stream, value) {
  stream.write(value.endsWith("\n") ? value : `${value}\n`);
}

export async function runCli(
  argv,
  {
    ports,
    portsFactory,
    stdout = process.stdout,
    stderr = process.stderr,
  } = {},
) {
  try {
    const parsed = parseCliArguments(argv);
    let activePorts = ports;
    if (parsed.command !== "help" && activePorts === undefined) {
      if (typeof portsFactory !== "function") {
        throw new TypeError("A CLI ports factory is required");
      }
      activePorts = await portsFactory();
    }
    const result = await executeCliCommand(parsed, activePorts);
    outputLine(stdout, result.message);
    if (Array.isArray(result.findings)) {
      for (const finding of result.findings) {
        outputLine(stdout, `${finding.status.toUpperCase()} ${finding.code}`);
      }
    }
    return 0;
  } catch (error) {
    const safeError = asSafeCliError(error);
    outputLine(stderr, `ERROR ${safeError.code}: ${safeError.safeMessage}`);
    return safeError.exitCode;
  }
}
