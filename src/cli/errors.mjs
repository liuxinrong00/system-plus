export class CliError extends Error {
  constructor(code, safeMessage, exitCode = 1, options = undefined) {
    super(safeMessage, options);
    this.name = "CliError";
    this.code = code;
    this.safeMessage = safeMessage;
    this.exitCode = exitCode;
  }
}

export class CliUsageError extends CliError {
  constructor(code = "USAGE", safeMessage = "Invalid command usage.") {
    super(code, safeMessage, 2);
    this.name = "CliUsageError";
  }
}

export function asSafeCliError(error) {
  if (error instanceof CliError) {
    return error;
  }
  return new CliError("INTERNAL", "The command failed safely. Consult protected application logs.");
}

export function commandFailure(code, safeMessage, cause) {
  return new CliError(code, safeMessage, 1, cause === undefined ? undefined : { cause });
}
