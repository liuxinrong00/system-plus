import { CliUsageError } from "./errors.mjs";

const COMMANDS = new Map([
  ["init-runtime", {
    id: "init-runtime",
    words: ["init-runtime"],
    options: {
      root: { required: true },
      force: { flag: true },
    },
  }],
  ["config check", {
    id: "config-check",
    words: ["config", "check"],
    options: {
      config: { required: true },
      "require-loopback": { flag: true },
    },
  }],
  ["migrate", {
    id: "migrate",
    words: ["migrate"],
    options: { config: { required: true } },
  }],
  ["user add", {
    id: "user-add",
    words: ["user", "add"],
    options: {
      config: { required: true },
      username: { required: true },
      "display-name": {},
      roles: { required: true },
      "enrollment-file": { required: true },
    },
  }],
  ["user disable", {
    id: "user-disable",
    words: ["user", "disable"],
    options: {
      config: { required: true },
      "user-id": { required: true },
    },
  }],
  ["user roles", {
    id: "user-roles",
    words: ["user", "roles"],
    options: {
      config: { required: true },
      "user-id": { required: true },
      roles: { required: true },
    },
  }],
  ["backup create", {
    id: "backup-create",
    words: ["backup", "create"],
    options: {
      config: { required: true },
      to: { required: true },
      "actor-id": { required: true },
      "retention-class": { required: true },
    },
  }],
  ["backup verify", {
    id: "backup-verify",
    words: ["backup", "verify"],
    options: {
      config: { required: true },
      backup: { required: true },
    },
  }],
  ["restore", {
    id: "restore",
    words: ["restore"],
    options: {
      config: { required: true },
      backup: { required: true },
      to: { required: true },
    },
  }],
  ["audit verify", {
    id: "audit-verify",
    words: ["audit", "verify"],
    options: { config: { required: true } },
  }],
  ["audit export", {
    id: "audit-export",
    words: ["audit", "export"],
    options: {
      config: { required: true },
      to: { required: true },
    },
  }],
  ["audit checkpoint", {
    id: "audit-checkpoint",
    words: ["audit", "checkpoint"],
    options: {
      config: { required: true },
      to: {},
    },
  }],
  ["maintenance status", {
    id: "maintenance-status",
    words: ["maintenance", "status"],
    options: { config: { required: true } },
  }],
  ["maintenance inventory", {
    id: "maintenance-inventory",
    words: ["maintenance", "inventory"],
    options: { config: { required: true } },
  }],
  ["maintenance freeze", {
    id: "maintenance-freeze",
    words: ["maintenance", "freeze"],
    options: {
      config: { required: true },
      "actor-id": { required: true },
      reason: { required: true },
    },
  }],
  ["maintenance activate", {
    id: "maintenance-activate",
    words: ["maintenance", "activate"],
    options: {
      config: { required: true },
      "actor-id": { required: true },
      "expected-epoch": { required: true },
      "target-fingerprint": { required: true },
      reason: { required: true },
    },
  }],
  ["doctor", {
    id: "doctor",
    words: ["doctor"],
    options: {
      config: { required: true },
      "require-loopback": { flag: true },
    },
  }],
]);

const PREFIXES = new Set(["config", "user", "backup", "audit", "maintenance"]);

export const CLI_USAGE = `System Plus operator CLI

Usage:
  system-plus init-runtime --root <external-runtime-dir> [--force]
  system-plus config check --config <file> [--require-loopback]
  system-plus migrate --config <file>
  system-plus user add --config <file> --username <name> [--display-name <name>] --roles <csv> --enrollment-file <new-file>
  system-plus user disable --config <file> --user-id <id>
  system-plus user roles --config <file> --user-id <id> --roles <csv>
  system-plus backup create --config <file> --to <new-backup-path> --actor-id <id> --retention-class <operational|quarterly|legal-hold>
  system-plus backup verify --config <file> --backup <backup-path>
  system-plus restore --config <file> --backup <backup-path> --to <new-database-path>
  system-plus audit verify --config <file>
  system-plus audit export --config <file> --to <new-export-file>
  system-plus audit checkpoint --config <file> [--to <new-checkpoint-file>]
  system-plus maintenance status --config <file>
  system-plus maintenance inventory --config <file>
  system-plus maintenance freeze --config <file> --actor-id <id> --reason <bounded-reason-code>
  system-plus maintenance activate --config <file> --actor-id <id> --expected-epoch <epoch> --target-fingerprint <sha256> --reason <bounded-reason-code>
  system-plus doctor --config <file> [--require-loopback]

Audit checkpoints are always stored in the configured database; --to additionally creates a new signed artifact.

Secret values are never accepted as command-line arguments.`;

function selectCommand(argv) {
  const first = argv[0];
  if (first === undefined || first === "help" || first === "--help" || first === "-h") {
    return { schema: null, consumed: first === undefined ? 0 : 1 };
  }

  if (PREFIXES.has(first)) {
    if (argv.length < 2 || argv[1].startsWith("-")) {
      throw new CliUsageError("USAGE", "A command group requires a subcommand.");
    }
    const schema = COMMANDS.get(`${first} ${argv[1]}`);
    if (schema === undefined) {
      throw new CliUsageError("USAGE", "Unknown command.");
    }
    return { schema, consumed: 2 };
  }

  const schema = COMMANDS.get(first);
  if (schema === undefined) {
    throw new CliUsageError("USAGE", "Unknown command.");
  }
  return { schema, consumed: 1 };
}

function parseOptionToken(token) {
  if (!token.startsWith("--") || token.length === 2) {
    throw new CliUsageError("USAGE", "Unexpected positional argument.");
  }
  const separator = token.indexOf("=");
  if (separator === -1) {
    return { name: token.slice(2), inlineValue: undefined };
  }
  return {
    name: token.slice(2, separator),
    inlineValue: token.slice(separator + 1),
  };
}

export function parseCliArguments(argv) {
  if (!Array.isArray(argv) || argv.some((value) => typeof value !== "string")) {
    throw new TypeError("argv must be an array of strings");
  }

  const { schema, consumed } = selectCommand(argv);
  if (schema === null) {
    if (argv.length > consumed) {
      throw new CliUsageError();
    }
    return { command: "help", options: Object.freeze({}) };
  }

  const options = Object.create(null);
  let index = consumed;
  while (index < argv.length) {
    const { name, inlineValue } = parseOptionToken(argv[index]);
    const definition = schema.options[name];
    if (definition === undefined) {
      throw new CliUsageError("USAGE", "Unknown option.");
    }
    if (Object.hasOwn(options, name)) {
      throw new CliUsageError("USAGE", "Duplicate option.");
    }

    if (definition.flag === true) {
      if (inlineValue !== undefined) {
        throw new CliUsageError("USAGE", "Boolean options do not accept a value.");
      }
      options[name] = true;
      index += 1;
      continue;
    }

    let value = inlineValue;
    if (value === undefined) {
      index += 1;
      value = argv[index];
    }
    if (value === undefined || value.length === 0 || value.startsWith("--")) {
      throw new CliUsageError("USAGE", "An option value is missing.");
    }
    if (value.includes("\0")) {
      throw new CliUsageError("USAGE", "An option value is invalid.");
    }
    options[name] = value;
    index += 1;
  }

  for (const [name, definition] of Object.entries(schema.options)) {
    if (definition.required === true && !Object.hasOwn(options, name)) {
      throw new CliUsageError("USAGE", "A required option is missing.");
    }
  }

  return { command: schema.id, options: Object.freeze(options) };
}

export function parseRoles(value) {
  if (typeof value !== "string") {
    throw new CliUsageError("USAGE", "Roles must be a comma-separated list.");
  }
  const roles = value.split(",").map((role) => role.trim().toUpperCase());
  if (roles.length === 0 || roles.some((role) => role.length === 0)) {
    throw new CliUsageError("USAGE", "Roles must be a comma-separated list.");
  }
  if (new Set(roles).size !== roles.length) {
    throw new CliUsageError("USAGE", "Duplicate roles are not allowed.");
  }
  return Object.freeze(roles);
}
