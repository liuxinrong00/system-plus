import { READ_RESOURCE } from '../security/read-policy.mjs';

/**
 * Closed mapping for every authenticated GET route. A route must appear here
 * before its handler may perform service, Store, or capability work.
 */
export const READ_ROUTE_RESOURCES = Object.freeze({
  '/auth/session': READ_RESOURCE.SESSION,
  '/dashboard': READ_RESOURCE.DASHBOARD,
  '/pools': READ_RESOURCE.POOLS,
  '/members': READ_RESOURCE.MEMBERS,
  '/operations': READ_RESOURCE.OPERATIONS,
  '/alerts': READ_RESOURCE.ALERTS,
  '/instances': READ_RESOURCE.INSTANCES,
  '/health': READ_RESOURCE.HEALTH,
  '/drift': READ_RESOURCE.DRIFT,
  '/jobs': READ_RESOURCE.JOBS,
  '/audit': READ_RESOURCE.AUDIT,
  '/audit/verify': READ_RESOURCE.AUDIT_VERIFY,
});

/** @param {unknown} path */
export function readResourceForRoute(path) {
  return typeof path === 'string' && Object.hasOwn(READ_ROUTE_RESOURCES, path)
    ? READ_ROUTE_RESOURCES[path]
    : null;
}
