const test = require('node:test');
const assert = require('node:assert/strict');
const {
  defaultChunksDirForDataDir,
  validateNetworkStorageStep,
  parseBootnodeInput,
  buildInitPayload,
  formatDiscoveredCapsuleBanner,
} = require('../src/utils/initWizard.cjs');

test('defaultChunksDirForDataDir appends platform separator + chunks', () => {
  assert.equal(
    defaultChunksDirForDataDir('C:\\Users\\Dev\\AppData\\Roaming\\backdit\\data\\'),
    'C:\\Users\\Dev\\AppData\\Roaming\\backdit\\data\\chunks'
  );
  assert.equal(defaultChunksDirForDataDir('/var/lib/backdit/data/'), '/var/lib/backdit/data/chunks');
  assert.equal(defaultChunksDirForDataDir(''), '');
});

test('validateNetworkStorageStep blocks blank paths and invalid data/chunks containment', () => {
  assert.equal(validateNetworkStorageStep('', '').valid, false);
  assert.equal(validateNetworkStorageStep('C:\\BackditData', '').valid, false);
  assert.equal(validateNetworkStorageStep('C:\\BackditData', 'C:\\BackditData').valid, false);
  assert.equal(
    validateNetworkStorageStep('C:\\Backdit\\data', 'C:\\Backdit').valid,
    false
  );

  const nestedOk = validateNetworkStorageStep('C:\\Backdit\\data', 'C:\\Backdit\\data\\chunks');
  assert.equal(nestedOk.valid, true);
  assert.equal(nestedOk.chunksInsideData, true);

  const splitOk = validateNetworkStorageStep('C:\\Backdit\\data', 'E:\\BackditChunks');
  assert.equal(splitOk.valid, true);
  assert.equal(splitOk.chunksInsideData, false);
});

test('buildInitPayload never leaks empty strings for optional fields', () => {
  const minimal = buildInitPayload({
    dataDir: '  C:\\Backdit\\data ',
    chunksDir: '',
    quotaGB: '25',
  });
  assert.deepEqual(minimal, {
    data_dir: 'C:\\Backdit\\data',
    chunks_dir: undefined,
    quota_gb: 25,
    port: 9010,
  });

  const withChunks = buildInitPayload({
    dataDir: 'C:\\Backdit\\data',
    chunksDir: 'C:\\Backdit\\data\\chunks',
    quotaGB: '0',
    bootnodes: '/ip4/127.0.0.1/tcp/9010/p2p/12D3KooWabc, /ip4/127.0.0.1/tcp/9010/p2p/12D3KooWabc\n/ip4/203.0.113.10/tcp/9010/p2p/12D3KooWdef',
  });
  assert.equal(withChunks.quota_gb, 50);
  assert.equal(withChunks.chunks_dir, 'C:\\Backdit\\data\\chunks');
  assert.deepEqual(withChunks.bootnodes, [
    '/ip4/127.0.0.1/tcp/9010/p2p/12D3KooWabc',
    '/ip4/203.0.113.10/tcp/9010/p2p/12D3KooWdef',
  ]);
  assert.deepEqual(parseBootnodeInput('  , \n  '), []);
});

test('formatDiscoveredCapsuleBanner formats sequence, UTC date, and confirming host count', () => {
  assert.equal(formatDiscoveredCapsuleBanner(null), null);
  assert.equal(
    formatDiscoveredCapsuleBanner({
      found: false,
      capsule_sequence: null,
      capsule_published_unix: null,
      confirming_hosts: 0,
    }),
    null
  );
  const banner = formatDiscoveredCapsuleBanner({
    found: true,
    capsule_sequence: 14,
    capsule_published_unix: 1700000000,
    confirming_hosts: 18,
  });
  assert.equal(
    banner,
    'Discovered Recovery Capsule #14 · Published 2023-11-14 22:13:20 UTC · Confirmed across 18 hosts'
  );
  assert.equal(
    formatDiscoveredCapsuleBanner({
      found: true,
      capsule_sequence: 1,
      capsule_published_unix: 1700000000,
      confirming_hosts: 1,
    }),
    'Discovered Recovery Capsule #1 · Published 2023-11-14 22:13:20 UTC · Confirmed across 1 host · Low quorum (< 3 hosts — verify with offline checkpoint if available)'
  );
  assert.equal(
    formatDiscoveredCapsuleBanner({
      found: true,
      capsule_sequence: 9,
      capsule_published_unix: 1700000000,
      confirming_hosts: 3,
      equivocation_detected: true,
    }),
    'Discovered Recovery Capsule #9 · Published 2023-11-14 22:13:20 UTC · Confirmed across 3 hosts · Warning: conflicting signed capsules detected at this sequence'
  );
});
