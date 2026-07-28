import {
  NEWAPI_OUTCOMES,
  NewApiDriftError,
  NewApiError,
  NewApiIncompatibleError,
} from "./errors.mjs";
import { compileJsonLimits } from "./json-safety.mjs";
import {
  buildCapabilityRequest,
  normalizeCapabilityResponse,
} from "./profile.mjs";

const ADAPTER_KEYS = new Set(["client", "profile", "normalizationLimits", "mutationGuard"]);
const WRITE_INPUT_KEYS = new Set(["values", "expectedProjection", "writerEpoch"]);
const UPDATE_INPUT_KEYS = new Set(["channelId", "values", "expectedProjection", "writerEpoch"]);
const STATE_INPUT_KEYS = new Set([
  "channelId",
  "enabled",
  "values",
  "expectedProjection",
  "writerEpoch",
]);
const OBSERVE_STATE_INPUT_KEYS = new Set(["channelId", "enabled", "expectedProjection"]);

function isRecord(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function exactRecord(value, allowed) {
  if (!isRecord(value)) {
    throw new NewApiIncompatibleError({ requestBytesSent: false });
  }
  for (const key of Object.keys(value)) {
    if (!allowed.has(key)) {
      throw new NewApiIncompatibleError({ requestBytesSent: false });
    }
  }
  return value;
}

function safeCapabilityError(capability) {
  return new NewApiIncompatibleError({
    requestBytesSent: false,
    outcome: NEWAPI_OUTCOMES.FAILED_SAFE,
    capability,
  });
}

function sameValue(left, right) {
  if (Object.is(left, right)) return true;
  if (Array.isArray(left) && Array.isArray(right)) {
    return left.length === right.length &&
      left.every((value, index) => sameValue(value, right[index]));
  }
  if (isRecord(left) && isRecord(right)) {
    const leftKeys = Object.keys(left).sort();
    const rightKeys = Object.keys(right).sort();
    return leftKeys.length === rightKeys.length &&
      leftKeys.every((key, index) =>
        key === rightKeys[index] && sameValue(left[key], right[key])
      );
  }
  return false;
}

function scalarIdentifier(value) {
  if (
    (typeof value !== "string" && !Number.isSafeInteger(value)) ||
    String(value).length < 1 ||
    String(value).length > 256
  ) {
    throw new NewApiIncompatibleError({ requestBytesSent: false });
  }
  return value;
}

function oneChannel(data, capability) {
  if (Array.isArray(data)) {
    if (data.length !== 1) throw safeCapabilityError(capability);
    return data[0];
  }
  if (!isRecord(data)) throw safeCapabilityError(capability);
  return data;
}

function makeExpectedProjection(channel, provided, channelId, forcedStatus) {
  if (!isRecord(provided)) throw safeCapabilityError("queryChannel");
  const allowed = new Set(channel.comparisonFields);
  for (const key of Object.keys(provided)) {
    if (!allowed.has(key) || key === channel.idField) {
      throw safeCapabilityError("queryChannel");
    }
  }
  const result = Object.create(null);
  for (const field of channel.comparisonFields) {
    if (field === channel.idField) {
      result[field] = channelId;
      continue;
    }
    if (field === channel.statusField && forcedStatus !== undefined) {
      result[field] = forcedStatus;
      continue;
    }
    if (!Object.hasOwn(provided, field)) throw safeCapabilityError("queryChannel");
    result[field] = provided[field];
  }
  return Object.freeze(result);
}

/**
 * Compares only the profile's approved channel projection.
 *
 * @param {readonly string[]} fields
 * @param {Record<string, unknown>} expected
 * @param {Record<string, unknown>} observed
 */
export function compareChannelProjection(fields, expected, observed) {
  const differingFields = [];
  for (const field of fields) {
    if (!Object.hasOwn(observed, field) || !sameValue(expected[field], observed[field])) {
      differingFields.push(field);
    }
  }
  return Object.freeze({
    matches: differingFields.length === 0,
    differingFields: Object.freeze(differingFields),
  });
}

function annotateNormalizationFailure(error, capability, mutation, sent) {
  const result = error instanceof NewApiError
    ? error
    : safeCapabilityError(capability);
  result.capability = capability;
  result.requestBytesSent = sent;
  if (mutation && sent) result.outcome = NEWAPI_OUTCOMES.OUTCOME_UNKNOWN;
  return result;
}

/**
 * Builds the closed NewAPI adapter. It deliberately exposes no generic request,
 * URL, method, path, header, Root, delete, bulk, or collection-wide probe API.
 *
 * @param {unknown} input
 */
export function createNewApiAdapter(input) {
  exactRecord(input, ADAPTER_KEYS);
  const client = input.client;
  const profile = input.profile;
  if (
    !isRecord(client) ||
    typeof client.requestJson !== "function" ||
    typeof client.close !== "function" ||
    !isRecord(profile) ||
    !isRecord(profile.capabilities) ||
    typeof profile.hash !== "string"
  ) {
    throw new TypeError("Compiled NewAPI client and profile are required");
  }
  const normalizationLimits = compileJsonLimits(input.normalizationLimits);
  let writesLockedReason = profile.writesEnabled ? null : "PROFILE_READ_ONLY";
  let closed = false;
  const mutationGuard = input.mutationGuard;
  if (mutationGuard !== undefined && typeof mutationGuard !== "function") {
    throw new TypeError("Mutation guard must be a function");
  }

  const assertMutationFence = (capabilityName, writerEpoch) => {
    if (mutationGuard === undefined) return;
    if (!Number.isSafeInteger(writerEpoch) || writerEpoch < 1) {
      throw safeCapabilityError(capabilityName);
    }
    mutationGuard(Object.freeze({ capability: capabilityName, writerEpoch }));
  };

  const lockWrites = (reason) => {
    if (writesLockedReason === null) writesLockedReason = reason;
  };

  const capability = (name) => {
    const selected = profile.capabilities[name];
    if (selected === undefined) throw safeCapabilityError(name);
    return selected;
  };

  const execute = async (name, values = {}) => {
    if (closed) throw safeCapabilityError(name);
    const selected = capability(name);
    const request = buildCapabilityRequest(selected, values);
    const transportResult = await client.requestJson(request);
    let normalized;
    try {
      normalized = normalizeCapabilityResponse(
        selected,
        transportResult.body,
        normalizationLimits,
      );
    } catch (error) {
      if (error instanceof NewApiIncompatibleError) {
        lockWrites(`INCOMPATIBLE_${name}`);
      }
      throw annotateNormalizationFailure(
        error,
        name,
        selected.kind === "write",
        transportResult.requestBytesSent,
      );
    }
    if (normalized.writeLockReasons.length > 0) {
      lockWrites(`${name}:${normalized.writeLockReasons.join(",")}`);
    }
    return normalized;
  };

  const assertWritesAvailable = (name) => {
    if (!profile.writesEnabled || writesLockedReason !== null) {
      throw new NewApiIncompatibleError({
        requestBytesSent: false,
        outcome: NEWAPI_OUTCOMES.FAILED_SAFE,
        capability: name,
      });
    }
    capability(name);
  };

  const queryObservedChannel = async (channelId) => {
    const result = await execute("queryChannel", { channelId });
    const observed = oneChannel(result.data, "queryChannel");
    if (!sameValue(observed[profile.channel.idField], channelId)) {
      lockWrites("QUERY_ID_DRIFT");
      throw new NewApiDriftError({
        requestBytesSent: false,
        outcome: NEWAPI_OUTCOMES.FAILED_SAFE,
        capability: "queryChannel",
      });
    }
    return Object.freeze({ result, observed });
  };

  const queryForVerification = async (channelId) => {
    try {
      return await queryObservedChannel(channelId);
    } catch (error) {
      if (error instanceof NewApiError) {
        error.requestBytesSent = true;
        error.outcome = NEWAPI_OUTCOMES.OUTCOME_UNKNOWN;
      }
      throw error;
    }
  };

  const verifyProjection = async (channelId, provided, forcedStatus) => {
    const expected = makeExpectedProjection(
      profile.channel,
      provided,
      channelId,
      forcedStatus,
    );
    const { result, observed } = await queryForVerification(channelId);
    const comparison = compareChannelProjection(
      profile.channel.comparisonFields,
      expected,
      observed,
    );
    if (!comparison.matches) {
      lockWrites("CHANNEL_CONFIGURATION_DRIFT");
      throw new NewApiDriftError({
        requestBytesSent: true,
        outcome: NEWAPI_OUTCOMES.FAILED_SAFE,
        capability: "queryChannel",
      });
    }
    return Object.freeze({ result, observed, comparison });
  };

  const adapter = {
    async status() {
      const result = await execute("status");
      if (profile.compatibility !== undefined) {
        if (!isRecord(result.data)) {
          lockWrites("STATUS_SHAPE_DRIFT");
          throw new NewApiDriftError({ capability: "status" });
        }
        const version = result.data[profile.compatibility.statusField];
        const accepted = profile.compatibility.acceptedValues.some((value) =>
          sameValue(value, version)
        );
        if (!accepted) {
          lockWrites("TARGET_VERSION_DRIFT");
          throw new NewApiDriftError({ capability: "status" });
        }
      }
      return result;
    },

    async listChannels(parameters = {}) {
      return execute("channels", parameters);
    },

    async listGroups(parameters = {}) {
      return execute("groups", parameters);
    },

    async listLogs(parameters = {}) {
      return execute("logs", parameters);
    },

    async listTasks(parameters = {}) {
      return execute("tasks", parameters);
    },

    async queryChannel(parameters) {
      return execute("queryChannel", parameters);
    },

    async observeChannelState(stateInput) {
      exactRecord(stateInput, OBSERVE_STATE_INPUT_KEYS);
      if (typeof stateInput.enabled !== "boolean") {
        throw safeCapabilityError("queryChannel");
      }
      const channelId = scalarIdentifier(stateInput.channelId);
      const observedResult = await queryObservedChannel(channelId);
      const observedStatus = observedResult.observed[profile.channel.statusField];
      const normalizedState = stateInput.enabled
        ? profile.channel.enabledValue
        : profile.channel.disabledValue;
      const expectedProjection = makeExpectedProjection(
        profile.channel,
        stateInput.expectedProjection,
        channelId,
        observedStatus,
      );
      const comparison = compareChannelProjection(
        profile.channel.comparisonFields,
        expectedProjection,
        observedResult.observed,
      );
      const observedEnabled = sameValue(observedStatus, profile.channel.enabledValue)
        ? true
        : sameValue(observedStatus, profile.channel.disabledValue)
          ? false
          : null;
      return Object.freeze({
        result: observedResult.result,
        observed: observedResult.observed,
        comparison,
        stateMatches: sameValue(observedStatus, normalizedState),
        observedEnabled,
        capabilityHash: profile.hash,
      });
    },

    async discoverModels(channelId, parameters = {}) {
      exactRecord(parameters, new Set(capability("models").request.inputNames));
      return execute("models", { ...parameters, channelId: scalarIdentifier(channelId) });
    },

    async testChannel(channelId) {
      return execute("testChannel", { channelId: scalarIdentifier(channelId) });
    },

    async refreshChannelBalance(channelId) {
      return execute("balance", { channelId: scalarIdentifier(channelId) });
    },

    async createDisabledChannel(writeInput) {
      exactRecord(writeInput, WRITE_INPUT_KEYS);
      assertWritesAvailable("createDisabled");
      assertMutationFence("createDisabled", writeInput.writerEpoch);
      const created = await execute("createDisabled", writeInput.values);
      const idField = profile.capabilities.createDisabled.idField;
      const channelId = scalarIdentifier(
        isRecord(created.data) ? created.data[idField] : undefined,
      );
      const verified = await verifyProjection(
        channelId,
        writeInput.expectedProjection,
        profile.channel.disabledValue,
      );
      return Object.freeze({
        channelId,
        created: created.data,
        observed: verified.observed,
        comparison: verified.comparison,
        shapeSummary: created.shapeSummary,
        capabilityHash: profile.hash,
      });
    },

    async updateChannel(updateInput) {
      exactRecord(updateInput, UPDATE_INPUT_KEYS);
      assertWritesAvailable("updateChannel");
      assertMutationFence("updateChannel", updateInput.writerEpoch);
      const channelId = scalarIdentifier(updateInput.channelId);
      if (!isRecord(updateInput.values) || Object.hasOwn(updateInput.values, "channelId")) {
        throw safeCapabilityError("updateChannel");
      }
      const updated = await execute("updateChannel", {
        ...updateInput.values,
        channelId,
      });
      const verified = await verifyProjection(
        channelId,
        updateInput.expectedProjection,
        undefined,
      );
      return Object.freeze({
        channelId,
        updated: updated.data,
        observed: verified.observed,
        comparison: verified.comparison,
        shapeSummary: updated.shapeSummary,
        capabilityHash: profile.hash,
      });
    },

    async setChannelEnabled(stateInput) {
      exactRecord(stateInput, STATE_INPUT_KEYS);
      assertWritesAvailable("updateChannel");
      assertMutationFence("updateChannel", stateInput.writerEpoch);
      if (typeof stateInput.enabled !== "boolean") {
        throw safeCapabilityError("updateChannel");
      }
      const updateCapability = profile.capabilities.updateChannel;
      const values = stateInput.values === undefined ? {} : stateInput.values;
      if (!isRecord(values) || Object.hasOwn(values, updateCapability.stateInput.input)) {
        throw safeCapabilityError("updateChannel");
      }
      const wireState = stateInput.enabled
        ? updateCapability.stateInput.enabledValue
        : updateCapability.stateInput.disabledValue;
      const normalizedState = stateInput.enabled
        ? profile.channel.enabledValue
        : profile.channel.disabledValue;
      const channelId = scalarIdentifier(stateInput.channelId);
      const updated = await execute("updateChannel", {
        ...values,
        channelId,
        [updateCapability.stateInput.input]: wireState,
      });
      const verified = await verifyProjection(
        channelId,
        stateInput.expectedProjection,
        normalizedState,
      );
      return Object.freeze({
        channelId,
        updated: updated.data,
        observed: verified.observed,
        comparison: verified.comparison,
        shapeSummary: updated.shapeSummary,
        capabilityHash: profile.hash,
      });
    },

    getCapabilitySnapshot() {
      return Object.freeze({
        schemaVersion: profile.schemaVersion,
        profileId: profile.profileId,
        targetVersion: profile.targetVersion,
        capabilityHash: profile.hash,
        capabilities: Object.freeze(Object.keys(profile.capabilities).sort()),
        writesEnabled: profile.writesEnabled,
        writesLockedReason,
      });
    },

    close() {
      if (closed) return;
      closed = true;
      client.close();
    },
  };

  return Object.freeze(adapter);
}
