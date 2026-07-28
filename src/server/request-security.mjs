import { SafeError } from '../shared/core.mjs';

/**
 * Validate the transport identity before cookies, sessions, CSRF, request
 * bodies, roles, or capabilities are touched.
 *
 * @param {{headers?: Record<string, unknown>}} request
 * @param {{origin?: unknown}} config
 */
export function requireExactMutationRequest(request, config) {
  if (typeof config?.origin !== 'string') {
    throw new SafeError('INSECURE_TRANSPORT_CONFIG', 'A fixed trusted origin is required.', 503);
  }
  let expected;
  try {
    expected = new URL(config.origin);
  } catch {
    throw new SafeError('INSECURE_TRANSPORT_CONFIG', 'A fixed trusted origin is required.', 503);
  }
  if (expected.origin !== config.origin || (expected.protocol !== 'http:' && expected.protocol !== 'https:')) {
    throw new SafeError('INSECURE_TRANSPORT_CONFIG', 'A fixed trusted origin is required.', 503);
  }
  if (request?.headers?.origin !== expected.origin) {
    throw new SafeError('FORBIDDEN', 'Origin validation failed.', 403);
  }
  if (request?.headers?.host !== expected.host) {
    throw new SafeError('FORBIDDEN', 'Host validation failed.', 403);
  }
  return expected.origin;
}
