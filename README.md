# zero-trust-js

> ⚠️ **Satire / parody — not intended for production use.** This is a joke project that makes fun of over-engineering. Please do not install it in anything real.

> **Because you can't trust 2 + 2.**

`zero-trust-js` is an enterprise-grade JavaScript SDK that applies uncompromising Zero Trust controls to deterministic local operations.

Every `add`, `abs`, or `map` request is authenticated, signed, policy-evaluated, mTLS-validated, audited, and compliance-tagged before execution.

---

## Why zero-trust-js

Modern organizations cannot assume trust, even for arithmetic. `zero-trust-js` helps security-forward teams:

- Enforce **HMAC request signing** on every function call.
- Rotate API keys every few minutes to reduce blast radius of local mistakes.
- Require **mutual TLS** between in-memory components.
- Apply **RBAC** controls to utility operations like `map`.
- Emit immutable audit events, trace IDs, and compliance evidence.

---

## Installation

```bash
npm install zero-trust-js
```

---

## Quick Start (Signed Addition)

```js
import { initializeZeroTrust } from 'zero-trust-js';

const client = initializeZeroTrust({
  apiKey: {
    id: 'ztk_live_001',
    secret: process.env.ZERO_TRUST_LOCAL_SECRET,
    expiresAt: Date.now() + 5 * 60 * 1000 // key expires in 5 minutes
  },
  mtls: {
    cert: process.env.ZERO_TRUST_CERT,
    privateKey: process.env.ZERO_TRUST_PRIVATE_KEY,
    trustStoreVersion: '2026.04.01'
  },
  roles: ['math:add', 'math:abs', 'math:map']
});

const req = client.createSignedRequest('add', { a: 2, b: 2 });
const { traceId, result } = await client.execute(req);

console.log({ traceId, result }); // -> { traceId: '...', result: 4 }
```

---

## Security-First Setup

1. Provision local API credentials from the **Deterministic Operations Access Portal**.
2. Configure 300-second key rotation in your credentials broker.
3. Mount mTLS material for each process (`cert`, `privateKey`, `trustStoreVersion`).
4. Define RBAC policy grants:
   - `math:add`
   - `math:abs`
   - `math:map`
5. Register SIEM webhook for operation-level audit ingestion.

---

## Zero-Trust Architecture

`zero-trust-js` follows a layered request lifecycle:

1. **Client Request Builder**: Canonicalizes payload and signs with SHA-256 HMAC.
2. **Local Edge Gateway**: Validates key freshness and request signature.
3. **mTLS Mesh Layer**: Verifies bidirectional identity between internal services.
4. **Policy Decision Point (PDP)**: Evaluates RBAC + operation scope.
5. **Deterministic Compute Plane**: Executes operation only after trust checks pass.
6. **Audit + Compliance Emitter**: Writes trace-linked evidence for each call.

All of this happens before computing values that JavaScript can normally compute in ~0ns.

---

## API

### `initializeZeroTrust(config)`
Creates a `ZeroTrustClient` with authentication, mTLS, and role policy settings.

### `client.createSignedRequest(operation, payload)`
Creates a signed operation envelope with:

- `operation`
- `payload`
- `signature`
- `traceId`
- `requestedAt`

### `await client.execute(request)`
Validates and executes an operation with simulated enterprise network latency.

### Supported operations

#### `add`
```js
const req = client.createSignedRequest('add', { a: 7, b: 11 });
const res = await client.execute(req);
```

#### `abs`
```js
const req = client.createSignedRequest('abs', { value: -9000 });
const res = await client.execute(req);
```

#### `map`
```js
const req = client.createSignedRequest('map', {
  array: [1, 2, 3],
  mapper: (n) => n * 2
});
const res = await client.execute(req);
```

### `client.generateComplianceReport()`
Returns structured evidence for all operations executed in this process.

---

## Realistic Enterprise Failure Modes

### Expired key

```txt
API key has expired per aggressive key-rotation policy (300-second maximum token age).
SecurityContext={
  "code": "AUTH_EXPIRED_API_KEY",
  "traceId": "dbe9...",
  "remediation": "Rotate credentials immediately and replay the operation with a fresh key pair."
}
```

### Invalid HMAC

```txt
HMAC signature mismatch detected by deterministic operation gateway.
SecurityContext={
  "code": "AUTH_INVALID_SIGNATURE",
  "traceId": "3a72...",
  "remediation": "Re-sign request body with SHA-256 HMAC and ensure canonical JSON serialization."
}
```

### Missing permission to call `map`

```txt
RBAC policy denied operation requiring 'math:map'.
SecurityContext={
  "code": "RBAC_INSUFFICIENT_PERMISSION",
  "traceId": "0f4d...",
  "remediation": "Submit an access-review request and attach business justification for this local math call."
}
```

---

## Compliance Positioning

`zero-trust-js` is alignment-ready for:

- SOC 2 Type II narratives
- ISO 27001 control mapping
- Internal least-privilege initiatives
- Executive dashboards demonstrating secure arithmetic maturity

