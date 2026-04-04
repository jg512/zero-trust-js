import { initializeZeroTrust } from '../src/index.js';

const client = initializeZeroTrust({
  apiKey: {
    id: 'ztk_live_001',
    secret: 'ultra-secret-shared-key',
    expiresAt: Date.now() + 5 * 60 * 1000
  },
  mtls: {
    cert: '-----BEGIN CERTIFICATE-----LOCAL-----END CERTIFICATE-----',
    privateKey: '-----BEGIN PRIVATE KEY-----LOCAL-----END PRIVATE KEY-----',
    trustStoreVersion: '2026.04.01'
  },
  roles: ['math:add', 'math:abs', 'math:map']
});

const addRequest = client.createSignedRequest('add', { a: 2, b: 2 });
const absRequest = client.createSignedRequest('abs', { value: -42 });
const mapRequest = client.createSignedRequest('map', {
  array: [1, 2, 3],
  mapper: (n) => n * 10
});

const run = async () => {
  const add = await client.execute(addRequest);
  const abs = await client.execute(absRequest);
  const map = await client.execute(mapRequest);

  console.log('add result', add);
  console.log('abs result', abs);
  console.log('map result', map);
  console.log('compliance report', client.generateComplianceReport());
};

run().catch((err) => {
  console.error('Operation failed with enterprise-grade confidence:\n', err.message);
});
