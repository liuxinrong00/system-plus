import { createHash } from "node:crypto";
import { createJobIntent, JOB_KINDS, PROBE_CAPABILITIES } from "./contracts.mjs";

const SCHEDULE_KEYS = new Set([
  "id", "kind", "scope", "intervalMs", "staggerMs", "maxAttempts", "capability",
]);
const SUBJECT_KEYS = new Set(["subjectKey", "instanceId", "memberId", "operationId", "capabilities"]);

function assertInteger(value, name, minimum) {
  if (!Number.isSafeInteger(value) || value < minimum) {
    throw new TypeError(`${name} must be a safe integer >= ${minimum}`);
  }
}

function assertExactKeys(value, keys, name) {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new TypeError(`${name} must be an object`);
  }
  for (const key of Object.keys(value)) {
    if (!keys.has(key)) throw new TypeError(`${name} contains unsupported field: ${key}`);
  }
}

export function deterministicOffset(key, spreadMs) {
  if (typeof key !== "string" || key.length === 0) throw new TypeError("offset key is required");
  assertInteger(spreadMs, "spreadMs", 0);
  if (spreadMs === 0) return 0;
  const digest = createHash("sha256").update(key, "utf8").digest();
  return Number(digest.readBigUInt64BE(0) % BigInt(spreadMs + 1));
}

export function scheduleWindow({ schedule, subjectKey, windowIndex }) {
  validateSchedule(schedule);
  if (typeof subjectKey !== "string" || subjectKey.length === 0 || subjectKey.length > 512) {
    throw new TypeError("subjectKey must be a bounded string");
  }
  assertInteger(windowIndex, "windowIndex", 0);
  const windowStart = windowIndex * schedule.intervalMs;
  const spread = Math.min(schedule.staggerMs ?? 0, schedule.intervalMs - 1);
  const offset = deterministicOffset(`${schedule.id}\u0000${subjectKey}`, spread);
  const subjectDigest = createHash("sha256").update(subjectKey, "utf8").digest("hex").slice(0, 24);
  return Object.freeze({
    index: windowIndex,
    startsAt: windowStart,
    endsAt: windowStart + schedule.intervalMs,
    runAt: windowStart + offset,
    dedupeKey: `s1:${schedule.id}:${subjectDigest}:${windowIndex}`,
  });
}

export function windowIndexAt(schedule, now) {
  validateSchedule(schedule);
  assertInteger(now, "now", 0);
  return Math.floor(now / schedule.intervalMs);
}

export function validateSchedule(schedule) {
  assertExactKeys(schedule, SCHEDULE_KEYS, "schedule");
  if (typeof schedule.id !== "string" || !/^[a-z][a-z0-9-]{0,47}$/.test(schedule.id)) {
    throw new TypeError("schedule id must be a bounded slug");
  }
  if (!Object.values(JOB_KINDS).includes(schedule.kind)) throw new TypeError("unsupported schedule kind");
  if (!new Set(["GLOBAL", "INSTANCE", "MEMBER"]).has(schedule.scope)) {
    throw new TypeError("unsupported schedule scope");
  }
  assertInteger(schedule.intervalMs, "intervalMs", 1);
  assertInteger(schedule.staggerMs ?? 0, "staggerMs", 0);
  assertInteger(schedule.maxAttempts ?? 5, "maxAttempts", 1);
  if ((schedule.maxAttempts ?? 5) > 100) throw new TypeError("maxAttempts exceeds 100");
  if (schedule.capability !== undefined && !Object.values(PROBE_CAPABILITIES).includes(schedule.capability)) {
    throw new TypeError("unsupported probe capability");
  }
  return schedule;
}

/**
 * Reconciles the current and configured look-ahead windows. enqueue() must be
 * unique by dedupeKey, making restarts and overlapping scheduler ticks safe.
 */
export class Scheduler {
  #store;
  #inventory;
  #clock;
  #schedules;
  #lookAhead;

  constructor({ store, inventory, schedules, clock = { now: Date.now }, lookAheadWindows = 1 }) {
    if (!store || typeof store.enqueue !== "function") throw new TypeError("schedule store.enqueue is required");
    if (!inventory || typeof inventory.listSubjects !== "function") {
      throw new TypeError("inventory.listSubjects is required");
    }
    if (!Array.isArray(schedules) || schedules.length === 0) throw new TypeError("schedules are required");
    if (!clock || typeof clock.now !== "function") throw new TypeError("clock.now is required");
    assertInteger(lookAheadWindows, "lookAheadWindows", 0);
    this.#store = store;
    this.#inventory = inventory;
    this.#clock = clock;
    this.#schedules = Object.freeze(schedules.map((schedule) => Object.freeze({ ...validateSchedule(schedule) })));
    this.#lookAhead = lookAheadWindows;
  }

  async reconcile(now = this.#clock.now()) {
    assertInteger(now, "now", 0);
    let inserted = 0;
    let existing = 0;
    let capabilitySkipped = 0;
    for (const schedule of this.#schedules) {
      const subjects = await this.#inventory.listSubjects(schedule.scope, schedule.kind);
      if (!Array.isArray(subjects)) throw new TypeError("inventory subjects must be an array");
      const ordered = subjects.map((subject) => normalizeSubject(subject)).sort((a, b) => a.subjectKey.localeCompare(b.subjectKey));
      const firstWindow = windowIndexAt(schedule, now);
      for (const subject of ordered) {
        if (schedule.capability && subject.capabilities?.[schedule.capability] !== true) {
          capabilitySkipped += 1;
          continue;
        }
        for (let offset = 0; offset <= this.#lookAhead; offset += 1) {
          const window = scheduleWindow({ schedule, subjectKey: subject.subjectKey, windowIndex: firstWindow + offset });
          const intent = createJobIntent({
            kind: schedule.kind,
            instanceId: subject.instanceId,
            memberId: subject.memberId,
            operationId: subject.operationId,
            runAt: window.runAt,
            dedupeKey: window.dedupeKey,
            maxAttempts: schedule.maxAttempts ?? 5,
          });
          const result = await this.#store.enqueue(intent);
          if (result?.inserted === true || result === true) inserted += 1;
          else existing += 1;
        }
      }
    }
    return Object.freeze({ inserted, existing, capabilitySkipped });
  }
}

function normalizeSubject(subject) {
  assertExactKeys(subject, SUBJECT_KEYS, "schedule subject");
  const subjectKey = subject.subjectKey;
  if (typeof subjectKey !== "string" || subjectKey.length === 0 || subjectKey.length > 512) {
    throw new TypeError("schedule subjectKey must be a bounded string");
  }
  return Object.freeze({ ...subject, subjectKey });
}

export function monitoringSchedules(intervals) {
  const definitions = [
    ["liveness", JOB_KINDS.LIVENESS, "INSTANCE"],
    ["channels", JOB_KINDS.CHANNEL_SNAPSHOT, "INSTANCE"],
    ["groups", JOB_KINDS.GROUP_SNAPSHOT, "INSTANCE"],
    ["logs", JOB_KINDS.LOG_SNAPSHOT, "INSTANCE"],
    ["tasks", JOB_KINDS.TASK_SNAPSHOT, "INSTANCE"],
    ["usage", JOB_KINDS.USAGE_SNAPSHOT, "INSTANCE"],
    ["models", JOB_KINDS.MODEL_SNAPSHOT, "INSTANCE"],
    ["drift", JOB_KINDS.DRIFT_DETECTION, "INSTANCE"],
    ["health", JOB_KINDS.MEMBER_HEALTH_PROBE, "MEMBER", PROBE_CAPABILITIES.SINGLE_CHANNEL_TEST],
    ["balance", JOB_KINDS.MEMBER_BALANCE_PROBE, "MEMBER", PROBE_CAPABILITIES.SINGLE_CHANNEL_BALANCE],
    ["alerts", JOB_KINDS.ALERT_EVALUATION, "INSTANCE"],
    ["audit", JOB_KINDS.AUDIT_CHECKPOINT, "GLOBAL"],
  ];
  return Object.freeze(definitions.map(([id, kind, scope, capability]) => {
    const settings = intervals[id];
    if (!settings) throw new TypeError(`missing schedule interval: ${id}`);
    return Object.freeze({
      id,
      kind,
      scope,
      intervalMs: settings.intervalMs,
      staggerMs: settings.staggerMs ?? 0,
      maxAttempts: settings.maxAttempts ?? 5,
      ...(capability ? { capability } : {}),
    });
  }));
}
