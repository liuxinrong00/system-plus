const FINDING_CODE = /^[A-Z0-9_]{1,64}$/;
const FINDING_STATUSES = new Set(["ok", "warn", "error"]);
const MAX_FINDINGS = 64;

const INVALID_FINDING = Object.freeze({ code: "INVALID_FINDING", status: "error" });

function normalizeFinding(value) {
  try {
    if (value === null || typeof value !== "object" || Array.isArray(value)) {
      return INVALID_FINDING;
    }
    const codeDescriptor = Object.getOwnPropertyDescriptor(value, "code");
    const statusDescriptor = Object.getOwnPropertyDescriptor(value, "status");
    const code = codeDescriptor !== undefined && Object.hasOwn(codeDescriptor, "value")
      ? codeDescriptor.value
      : undefined;
    const status = statusDescriptor !== undefined && Object.hasOwn(statusDescriptor, "value")
      ? statusDescriptor.value
      : undefined;
    if (typeof code !== "string" || !FINDING_CODE.test(code) || !FINDING_STATUSES.has(status)) {
      return INVALID_FINDING;
    }
    return Object.freeze({ code, status });
  } catch {
    return INVALID_FINDING;
  }
}

function normalizeExpectedFindings(value, expectedCodes) {
  let fallback;
  try {
    if (!Array.isArray(expectedCodes)
        || expectedCodes.length === 0
        || expectedCodes.length > MAX_FINDINGS
        || new Set(expectedCodes).size !== expectedCodes.length
        || expectedCodes.some((code) => typeof code !== "string" || !FINDING_CODE.test(code))) {
      return Object.freeze([INVALID_FINDING]);
    }
    fallback = Object.freeze(expectedCodes.map((code) => Object.freeze({ code, status: "error" })));
    if (!Array.isArray(value)) return fallback;
    const length = Object.getOwnPropertyDescriptor(value, "length")?.value;
    if (length !== expectedCodes.length) return fallback;
    const findings = [];
    for (let index = 0; index < expectedCodes.length; index += 1) {
      const descriptor = Object.getOwnPropertyDescriptor(value, String(index));
      const finding = normalizeFinding(
        descriptor !== undefined && Object.hasOwn(descriptor, "value")
          ? descriptor.value
          : undefined,
      );
      findings.push(finding.code === expectedCodes[index]
        ? finding
        : Object.freeze({ code: expectedCodes[index], status: "error" }));
    }
    return Object.freeze(findings);
  } catch {
    return fallback ?? Object.freeze([INVALID_FINDING]);
  }
}

export function normalizeCliFindings(value, expectedCodes = undefined) {
  if (expectedCodes !== undefined) return normalizeExpectedFindings(value, expectedCodes);
  try {
    if (!Array.isArray(value)) return Object.freeze([INVALID_FINDING]);
    const lengthDescriptor = Object.getOwnPropertyDescriptor(value, "length");
    const length = lengthDescriptor?.value;
    if (!Number.isSafeInteger(length) || length === 0 || length > MAX_FINDINGS) {
      return Object.freeze([INVALID_FINDING]);
    }
    const findings = [];
    for (let index = 0; index < length; index += 1) {
      const descriptor = Object.getOwnPropertyDescriptor(value, String(index));
      findings.push(normalizeFinding(
        descriptor !== undefined && Object.hasOwn(descriptor, "value")
          ? descriptor.value
          : undefined,
      ));
    }
    return Object.freeze(findings);
  } catch {
    return Object.freeze([INVALID_FINDING]);
  }
}

export class CliError extends Error {
  constructor(code, safeMessage, exitCode = 1, options = undefined) {
    super(safeMessage, options);
    this.name = "CliError";
    this.code = code;
    this.safeMessage = safeMessage;
    this.exitCode = exitCode;
    if (options?.findings !== undefined) {
      this.findings = normalizeCliFindings(options.findings);
    }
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
