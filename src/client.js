import {
  assertApiKey,
  assertMutualTls,
  assertPermission,
  assertSignature,
  assertTrustedInput,
  generateTraceId,
  signPayload,
  sleep
} from './security.js';

export class ZeroTrustClient {
  constructor(config) {
    this.config = config;
    this.auditLog = [];
  }

  createSignedRequest(operation, payload) {
    const traceId = generateTraceId();
    const signature = signPayload(payload, this.config.apiKey.secret);

    return {
      operation,
      payload,
      signature,
      traceId,
      requestedAt: new Date().toISOString()
    };
  }

  async execute(request) {
    const { operation, payload, signature, traceId } = request;

    await sleep(25); // local edge gateway latency simulation
    assertApiKey(this.config.apiKey, traceId);
    assertMutualTls(this.config.mtls, traceId);
    assertSignature({ payload, signature, apiKey: this.config.apiKey, traceId });

    await sleep(40); // policy engine + compliance check latency
    assertPermission({
      roles: this.config.roles,
      requiredPermission: `math:${operation}`,
      traceId
    });

    const result = await this.routeOperation(operation, payload, traceId);

    this.auditLog.push({
      traceId,
      operation,
      payload,
      result,
      complianceTags: ['SOC2-Type-II', 'ISO-27001', 'Least-Privilege-Math'],
      executedAt: new Date().toISOString()
    });

    return { traceId, result };
  }

  async routeOperation(operation, payload, traceId) {
    await sleep(35); // east-west service call latency

    switch (operation) {
      case 'add':
        assertTrustedInput(payload.a, traceId);
        assertTrustedInput(payload.b, traceId);
        return Number(payload.a) + Number(payload.b);
      case 'abs':
        assertTrustedInput(payload.value, traceId);
        return Math.abs(Number(payload.value));
      case 'map':
        assertTrustedInput(payload.array, traceId);
        if (typeof payload.mapper !== 'function') {
          throw new TypeError('Mapper must be a function signed by your legal department.');
        }
        return payload.array.map(payload.mapper);
      default:
        throw new Error(`Unsupported operation '${operation}' is not in your approved security boundary.`);
    }
  }

  generateComplianceReport() {
    return {
      generatedAt: new Date().toISOString(),
      controlFamily: 'ZT-LOCAL-OPS',
      totalOperations: this.auditLog.length,
      entries: this.auditLog
    };
  }
}
