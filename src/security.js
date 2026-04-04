import crypto from 'node:crypto';
import { ErrorCodes, ZeroTrustError } from './errors.js';

export function generateTraceId() {
  return crypto.randomUUID();
}

export function now() {
  return Date.now();
}

export function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export function signPayload(payload, secret) {
  const serialized = JSON.stringify(payload);
  return crypto.createHmac('sha256', secret).update(serialized).digest('hex');
}

export function assertApiKey(apiKey, traceId) {
  if (!apiKey?.id || !apiKey?.secret || !apiKey?.expiresAt) {
    throw new ZeroTrustError(
      'API key envelope was rejected by Local Access Broker.',
      {
        code: ErrorCodes.AUTH_MISSING_API_KEY,
        traceId,
        remediation: 'Provision an API key from the Zero-Trust Math Console and mount it at runtime.',
        details: { reason: 'incomplete_credentials' }
      }
    );
  }

  if (apiKey.expiresAt <= now()) {
    throw new ZeroTrustError(
      'API key has expired per aggressive key-rotation policy (300-second maximum token age).',
      {
        code: ErrorCodes.AUTH_EXPIRED_API_KEY,
        traceId,
        remediation: 'Rotate credentials immediately and replay the operation with a fresh key pair.',
        details: { expiredAt: new Date(apiKey.expiresAt).toISOString() }
      }
    );
  }
}

export function assertSignature({ payload, signature, apiKey, traceId }) {
  const expected = signPayload(payload, apiKey.secret);
  if (signature !== expected) {
    throw new ZeroTrustError(
      'HMAC signature mismatch detected by deterministic operation gateway.',
      {
        code: ErrorCodes.AUTH_INVALID_SIGNATURE,
        traceId,
        remediation: 'Re-sign request body with SHA-256 HMAC and ensure canonical JSON serialization.',
        details: { expectedPrefix: expected.slice(0, 12), receivedPrefix: String(signature).slice(0, 12) }
      }
    );
  }
}

export function assertMutualTls(context, traceId) {
  const cert = context?.cert;
  const privateKey = context?.privateKey;
  const trustStoreVersion = context?.trustStoreVersion;

  if (!cert || !privateKey || !trustStoreVersion) {
    throw new ZeroTrustError(
      'mTLS handshake failed between Local Function Edge and deterministic compute plane.',
      {
        code: ErrorCodes.MTLS_HANDSHAKE_FAILED,
        traceId,
        remediation: 'Attach a valid client certificate bundle and trust store metadata.',
        details: { certPresent: Boolean(cert), privateKeyPresent: Boolean(privateKey) }
      }
    );
  }
}

export function assertPermission({ roles = [], requiredPermission, traceId }) {
  const allowed = roles.includes('super-admin') || roles.includes(requiredPermission);

  if (!allowed) {
    throw new ZeroTrustError(
      `RBAC policy denied operation requiring '${requiredPermission}'.`,
      {
        code: ErrorCodes.RBAC_INSUFFICIENT_PERMISSION,
        traceId,
        remediation: 'Submit an access-review request and attach business justification for this local math call.',
        details: { assignedRoles: roles, requiredPermission }
      }
    );
  }
}

export function assertTrustedInput(input, traceId) {
  const unsafe =
    input === null ||
    input === undefined ||
    (typeof input === 'number' && Number.isNaN(input)) ||
    (Array.isArray(input) && input.length === 0);

  if (unsafe) {
    throw new ZeroTrustError(
      'Input blocked by Zero-Trust Pipeline (deterministic values cannot be implicitly trusted).',
      {
        code: ErrorCodes.PIPELINE_UNTRUSTED_INPUT,
        traceId,
        remediation: 'Resubmit payload with explicit provenance metadata and non-empty values.',
        details: { inputType: typeof input }
      }
    );
  }
}
