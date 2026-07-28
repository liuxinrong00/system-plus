import { SafeError } from '../shared/core.mjs';

export const OPERATIONAL_MODES = Object.freeze({
  ACTIVE: 'ACTIVE',
  FREEZING: 'FREEZING',
  FROZEN: 'FROZEN',
});

export const OPERATIONAL_MODE_VALUES = Object.freeze(Object.values(OPERATIONAL_MODES));
export const OPERATIONAL_REASON_PATTERN = /^[A-Z][A-Z0-9_:-]{0,63}$/;

export function validateOperationalReasonCode(value) {
  if (typeof value !== 'string' || !OPERATIONAL_REASON_PATTERN.test(value)) {
    throw new SafeError('MAINTENANCE_REASON_INVALID', 'The maintenance reason code is invalid.', 422);
  }
  return value;
}

export function validateWriterEpoch(value, name = 'writer epoch') {
  if (!Number.isSafeInteger(value) || value < 1) {
    throw new TypeError(`${name} must be a positive safe integer`);
  }
  return value;
}

export function assertOperationalMutation({
  executionMode,
  runtimeWriterEpoch,
  persisted,
  intentWriterEpoch,
}) {
  validateWriterEpoch(runtimeWriterEpoch, 'runtime writer epoch');
  if (executionMode !== 'active') {
    throw new SafeError('OPERATIONAL_MODE_BLOCKED', 'Mutations are disabled by the runtime execution mode.', 409);
  }
  if (persisted === null || typeof persisted !== 'object' || persisted.mode !== OPERATIONAL_MODES.ACTIVE) {
    throw new SafeError('OPERATIONAL_MODE_BLOCKED', 'Mutations are disabled by persisted operational control.', 409);
  }
  validateWriterEpoch(persisted.writerEpoch, 'persisted writer epoch');
  if (persisted.writerEpoch !== runtimeWriterEpoch) {
    throw new SafeError('STALE_WRITER_EPOCH', 'The runtime writer epoch is stale.', 409);
  }
  if (intentWriterEpoch !== undefined && intentWriterEpoch !== null) {
    validateWriterEpoch(intentWriterEpoch, 'intent writer epoch');
    if (intentWriterEpoch !== persisted.writerEpoch) {
      throw new SafeError('STALE_WRITER_EPOCH', 'The mutation intent writer epoch is stale.', 409);
    }
  }
  return persisted;
}
