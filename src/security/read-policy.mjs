const ALL_ROLES = Object.freeze(['REQUESTER', 'APPROVER', 'OPERATOR', 'AUDITOR', 'ADMIN']);
const OPERATIONS_ROLES = Object.freeze(['OPERATOR', 'AUDITOR', 'ADMIN']);
const AUDIT_ROLES = Object.freeze(['AUDITOR', 'ADMIN']);

export const READ_RESOURCE = Object.freeze({
  SESSION: 'session',
  DASHBOARD: 'dashboard',
  POOLS: 'pools',
  MEMBERS: 'members',
  OPERATIONS: 'operations',
  ALERTS: 'alerts',
  INSTANCES: 'instances',
  HEALTH: 'health',
  DRIFT: 'drift',
  JOBS: 'jobs',
  AUDIT: 'audit',
  AUDIT_VERIFY: 'audit-verify',
});

/**
 * The sole browser/API read policy. Unknown resources and unknown roles are
 * deliberately absent and therefore denied.
 */
export const READ_POLICY = Object.freeze({
  [READ_RESOURCE.SESSION]: ALL_ROLES,
  [READ_RESOURCE.DASHBOARD]: OPERATIONS_ROLES,
  [READ_RESOURCE.POOLS]: ALL_ROLES,
  [READ_RESOURCE.MEMBERS]: ALL_ROLES,
  [READ_RESOURCE.OPERATIONS]: ALL_ROLES,
  [READ_RESOURCE.ALERTS]: OPERATIONS_ROLES,
  [READ_RESOURCE.INSTANCES]: OPERATIONS_ROLES,
  [READ_RESOURCE.HEALTH]: OPERATIONS_ROLES,
  [READ_RESOURCE.DRIFT]: OPERATIONS_ROLES,
  [READ_RESOURCE.JOBS]: OPERATIONS_ROLES,
  [READ_RESOURCE.AUDIT]: AUDIT_ROLES,
  [READ_RESOURCE.AUDIT_VERIFY]: AUDIT_ROLES,
});

/**
 * @param {unknown} user
 * @param {unknown} resource
 */
export function canReadResource(user, resource) {
  if (typeof resource !== 'string' || user === null || typeof user !== 'object') return false;
  const allowedRoles = READ_POLICY[resource];
  const roles = user.roles;
  if (!allowedRoles || !Array.isArray(roles)) return false;
  return roles.some((role) => typeof role === 'string' && allowedRoles.includes(role));
}
