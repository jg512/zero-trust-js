import { ZeroTrustClient } from './client.js';

export { ZeroTrustClient };

export function initializeZeroTrust(config) {
  return new ZeroTrustClient(config);
}
