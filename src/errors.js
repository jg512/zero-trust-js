export class ZeroTrustError extends Error {
  constructor(message, { code, traceId, remediation, details = {} } = {}) {
    const payload = {
      code,
      traceId,
      remediation,
      details
    };
    super(`${message}\nSecurityContext=${JSON.stringify(payload, null, 2)}`);
    this.name = 'ZeroTrustError';
    this.code = code;
    this.traceId = traceId;
    this.remediation = remediation;
    this.details = details;
  }
}

export const ErrorCodes = {
  AUTH_MISSING_API_KEY: 'AUTH_MISSING_API_KEY',
  AUTH_EXPIRED_API_KEY: 'AUTH_EXPIRED_API_KEY',
  AUTH_INVALID_SIGNATURE: 'AUTH_INVALID_SIGNATURE',
  MTLS_HANDSHAKE_FAILED: 'MTLS_HANDSHAKE_FAILED',
  RBAC_INSUFFICIENT_PERMISSION: 'RBAC_INSUFFICIENT_PERMISSION',
  PIPELINE_UNTRUSTED_INPUT: 'PIPELINE_UNTRUSTED_INPUT'
};
