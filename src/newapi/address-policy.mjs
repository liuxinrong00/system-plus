import { promises as dns } from "node:dns";
import { BlockList, isIP } from "node:net";

import {
  NewApiDestinationError,
  NewApiUnavailableError,
} from "./errors.mjs";

const TARGET_POLICY_KEYS = new Set([
  "baseUrl",
  "allowHttpInTest",
  "allowNonPublicInTest",
  "testMode",
  "allowedAddresses",
  "allowedCidrs",
]);

const NON_PUBLIC_V4 = Object.freeze([
  ["0.0.0.0", 8],
  ["10.0.0.0", 8],
  ["100.64.0.0", 10],
  ["127.0.0.0", 8],
  ["169.254.0.0", 16],
  ["172.16.0.0", 12],
  ["192.0.0.0", 24],
  ["192.0.2.0", 24],
  ["192.88.99.0", 24],
  ["192.168.0.0", 16],
  ["198.18.0.0", 15],
  ["198.51.100.0", 24],
  ["203.0.113.0", 24],
  ["224.0.0.0", 4],
  ["240.0.0.0", 4],
]);

const NON_PUBLIC_V6 = Object.freeze([
  ["::", 128],
  ["::1", 128],
  ["::ffff:0:0", 96],
  ["64:ff9b::", 96],
  ["100::", 64],
  ["2001::", 32],
  ["2001:2::", 48],
  ["2001:db8::", 32],
  ["2002::", 16],
  ["fc00::", 7],
  ["fe80::", 10],
  ["ff00::", 8],
]);

const NON_PUBLIC = new BlockList();
for (const [address, prefix] of NON_PUBLIC_V4) {
  NON_PUBLIC.addSubnet(address, prefix, "ipv4");
}
for (const [address, prefix] of NON_PUBLIC_V6) {
  NON_PUBLIC.addSubnet(address, prefix, "ipv6");
}

function isRecord(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function rejectUnknownKeys(value, allowed) {
  if (!isRecord(value)) {
    throw new NewApiDestinationError();
  }
  for (const key of Object.keys(value)) {
    if (!allowed.has(key)) {
      throw new NewApiDestinationError();
    }
  }
}

function normalizeBoolean(value, fallback) {
  if (value === undefined) return fallback;
  if (typeof value !== "boolean") throw new NewApiDestinationError();
  return value;
}

function rawHostname(baseUrl) {
  const schemeEnd = baseUrl.indexOf("://");
  if (schemeEnd < 0) return "";
  const authority = baseUrl.slice(schemeEnd + 3).split(/[/?#]/u, 1)[0];
  if (authority.startsWith("[")) {
    const close = authority.indexOf("]");
    return close > 0 ? authority.slice(0, close + 1) : authority;
  }
  const lastColon = authority.lastIndexOf(":");
  return lastColon > -1 ? authority.slice(0, lastColon) : authority;
}

function ipTextFromUrlHostname(hostname) {
  return hostname.startsWith("[") && hostname.endsWith("]")
    ? hostname.slice(1, -1)
    : hostname;
}

function assertCanonicalHostname(baseUrl, url) {
  const hostname = url.hostname;
  if (hostname.endsWith(".")) throw new NewApiDestinationError();

  const ipText = ipTextFromUrlHostname(hostname);
  if (isIP(ipText) !== 0) {
    if (rawHostname(baseUrl).toLowerCase() !== hostname.toLowerCase()) {
      throw new NewApiDestinationError();
    }
    return;
  }

  if (hostname.length === 0 || hostname.length > 253) {
    throw new NewApiDestinationError();
  }
  for (const label of hostname.split(".")) {
    if (
      label.length === 0 ||
      label.length > 63 ||
      !/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/u.test(label)
    ) {
      throw new NewApiDestinationError();
    }
  }
}

function parseAllowedAddresses(values) {
  if (values === undefined) return [];
  if (!Array.isArray(values) || values.length > 128) {
    throw new NewApiDestinationError();
  }
  const result = [];
  for (const value of values) {
    if (typeof value !== "string" || isIP(value) === 0) {
      throw new NewApiDestinationError();
    }
    result.push(value.toLowerCase());
  }
  return result;
}

function parseAllowedCidrs(values) {
  if (values === undefined) return [];
  if (!Array.isArray(values) || values.length > 128) {
    throw new NewApiDestinationError();
  }
  const result = [];
  for (const value of values) {
    if (typeof value !== "string") throw new NewApiDestinationError();
    const pieces = value.split("/");
    if (pieces.length !== 2 || !/^\d{1,3}$/u.test(pieces[1])) {
      throw new NewApiDestinationError();
    }
    const family = isIP(pieces[0]);
    const prefix = Number(pieces[1]);
    const maximum = family === 4 ? 32 : family === 6 ? 128 : -1;
    if (prefix < 0 || prefix > maximum) throw new NewApiDestinationError();
    result.push(Object.freeze({
      address: pieces[0].toLowerCase(),
      prefix,
      family,
    }));
  }
  return result;
}

function createConstraintBlockList(addresses, cidrs) {
  const list = new BlockList();
  for (const address of addresses) {
    const family = isIP(address);
    list.addAddress(address, family === 4 ? "ipv4" : "ipv6");
  }
  for (const cidr of cidrs) {
    list.addSubnet(
      cidr.address,
      cidr.prefix,
      cidr.family === 4 ? "ipv4" : "ipv6",
    );
  }
  return list;
}

function blockListContains(list, address, family) {
  return list.check(address, family === 4 ? "ipv4" : "ipv6");
}

/**
 * Compiles immutable destination configuration. Unknown options are rejected so
 * proxy/agent/dispatcher overrides cannot enter the outbound boundary.
 *
 * Non-public addresses are permitted only by an exact configured address/CIDR,
 * or by both explicit test-mode switches.
 *
 * @param {unknown} input
 */
export function compileTargetPolicy(input) {
  rejectUnknownKeys(input, TARGET_POLICY_KEYS);
  const baseUrl = input.baseUrl;
  if (typeof baseUrl !== "string" || baseUrl.length > 2048) {
    throw new NewApiDestinationError();
  }

  let url;
  try {
    url = new URL(baseUrl);
  } catch {
    throw new NewApiDestinationError();
  }

  if (
    (url.protocol !== "https:" && url.protocol !== "http:") ||
    url.username !== "" ||
    url.password !== "" ||
    url.hash !== "" ||
    url.search !== "" ||
    url.pathname !== "/"
  ) {
    throw new NewApiDestinationError();
  }

  const testMode = normalizeBoolean(input.testMode, false);
  const allowHttpInTest = normalizeBoolean(input.allowHttpInTest, false);
  const allowNonPublicInTest = normalizeBoolean(
    input.allowNonPublicInTest,
    false,
  );
  if (allowHttpInTest && !testMode) throw new NewApiDestinationError();
  if (allowNonPublicInTest && !testMode) throw new NewApiDestinationError();
  if (url.protocol === "http:" && !(testMode && allowHttpInTest)) {
    throw new NewApiDestinationError();
  }

  assertCanonicalHostname(baseUrl, url);
  const allowedAddresses = parseAllowedAddresses(input.allowedAddresses);
  const allowedCidrs = parseAllowedCidrs(input.allowedCidrs);
  const constraints = createConstraintBlockList(allowedAddresses, allowedCidrs);
  const hasConstraints = allowedAddresses.length > 0 || allowedCidrs.length > 0;
  const hostname = ipTextFromUrlHostname(url.hostname).toLowerCase();

  return Object.freeze({
    origin: url.origin,
    protocol: url.protocol,
    hostname,
    port: url.port === ""
      ? url.protocol === "https:" ? 443 : 80
      : Number(url.port),
    hostHeader: url.host,
    tlsServerName: isIP(hostname) === 0 ? hostname : undefined,
    testMode,
    allowNonPublicInTest,
    hasConstraints,
    constraints,
  });
}

/**
 * Validates one resolver answer against the compiled target policy.
 *
 * @param {ReturnType<typeof compileTargetPolicy>} policy
 * @param {unknown} address
 * @param {unknown} familyHint
 */
export function validateResolvedAddress(policy, address, familyHint) {
  if (typeof address !== "string") throw new NewApiDestinationError();
  const family = isIP(address);
  if (family === 0 || (familyHint !== undefined && Number(familyHint) !== family)) {
    throw new NewApiDestinationError();
  }

  const normalized = address.toLowerCase();
  const explicitlyAllowed = policy.hasConstraints &&
    blockListContains(policy.constraints, normalized, family);
  if (policy.hasConstraints && !explicitlyAllowed) {
    throw new NewApiDestinationError();
  }

  const nonPublic = blockListContains(NON_PUBLIC, normalized, family);
  if (
    nonPublic &&
    !explicitlyAllowed &&
    !(policy.testMode && policy.allowNonPublicInTest)
  ) {
    throw new NewApiDestinationError();
  }

  return Object.freeze({ address: normalized, family });
}

function normalizeLookupAnswers(answers) {
  if (!Array.isArray(answers) || answers.length === 0 || answers.length > 64) {
    throw new NewApiUnavailableError({ requestBytesSent: false });
  }
  const normalized = [];
  const seen = new Set();
  for (const answer of answers) {
    if (!isRecord(answer)) throw new NewApiDestinationError();
    const family = Number(answer.family);
    const key = `${family}:${String(answer.address).toLowerCase()}`;
    if (seen.has(key)) continue;
    seen.add(key);
    normalized.push({ address: answer.address, family });
  }
  if (normalized.length === 0) {
    throw new NewApiUnavailableError({ requestBytesSent: false });
  }
  return normalized;
}

/**
 * Resolves and validates every A/AAAA answer, then returns one exact address to
 * use for the socket. The caller must not perform another DNS lookup.
 *
 * @param {ReturnType<typeof compileTargetPolicy>} policy
 * @param {{ lookup?: typeof dns.lookup }} [options]
 */
export async function resolvePinnedDestination(policy, options = {}) {
  const literalFamily = isIP(policy.hostname);
  if (literalFamily !== 0) {
    const selected = validateResolvedAddress(
      policy,
      policy.hostname,
      literalFamily,
    );
    return Object.freeze({
      ...selected,
      addresses: Object.freeze([selected]),
    });
  }

  const lookup = options.lookup ?? dns.lookup;
  if (typeof lookup !== "function") throw new NewApiDestinationError();

  let answers;
  try {
    answers = await lookup(policy.hostname, { all: true, verbatim: true });
  } catch (error) {
    if (error instanceof NewApiDestinationError) throw error;
    throw new NewApiUnavailableError({ requestBytesSent: false });
  }

  const validated = normalizeLookupAnswers(answers).map((answer) =>
    validateResolvedAddress(policy, answer.address, answer.family)
  );
  return Object.freeze({
    ...validated[0],
    addresses: Object.freeze(validated),
  });
}
