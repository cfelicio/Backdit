const test = require('node:test');
const assert = require('node:assert/strict');
const {
  ApiError,
  classifyErrorOrigin,
  errorEnvelope,
  localFailure,
  normalizeApiError,
} = require('../src/utils/errors.cjs');

test('normalizeApiError preserves existing ApiError instance', () => {
  const original = new ApiError(localFailure('disk_full', 'Out of space', 'Storage root is full', false), 507);
  const normalized = normalizeApiError(original);
  assert.equal(normalized, original);
  assert.equal(normalized.code, 'disk_full');
  assert.equal(normalized.status, 507);
});

test('normalizeApiError converts valid error envelope object', () => {
  const envelope = {
    code: 'authentication_required',
    message: 'Token expired',
    details: 'Bearer token rejected by daemon',
    retryable: false,
  };
  const normalized = normalizeApiError(envelope);
  assert(normalized instanceof ApiError);
  assert.equal(normalized.code, 'authentication_required');
  assert.equal(normalized.message, 'Token expired Bearer token rejected by daemon');
  assert.equal(normalized.retryable, false);
});

test('normalizeApiError handles plain error string', () => {
  const normalized = normalizeApiError('Something went wrong');
  assert(normalized instanceof ApiError);
  assert.equal(normalized.code, 'internal_error');
  assert.equal(normalized.message.includes('Something went wrong'), true);
});

test('normalizeApiError classifies network fetch errors as network_unreachable and retryable', () => {
  const fetchErr = new Error('Failed to fetch from http://127.0.0.1:9011');
  const normalized = normalizeApiError(fetchErr);
  assert(normalized instanceof ApiError);
  assert.equal(normalized.code, 'network_unreachable');
  assert.equal(normalized.retryable, true);
});

test('normalizeApiError falls back safely on null or undefined', () => {
  const fromNull = normalizeApiError(null);
  assert(fromNull instanceof ApiError);
  assert.equal(fromNull.code, 'internal_error');

  const fromUndefined = normalizeApiError(undefined);
  assert(fromUndefined instanceof ApiError);
  assert.equal(fromUndefined.code, 'internal_error');
});

test('classifyErrorOrigin separates local daemon auth from remote P2P failures', () => {
  const localAuth = classifyErrorOrigin(
    localFailure('authentication_required', 'Local authentication is required', 'Restart app', false)
  );
  assert.equal(localAuth.origin, 'local_auth');

  const p2pNetwork = classifyErrorOrigin(
    localFailure('network_unreachable', 'Peer unreachable', 'Placement failed', true)
  );
  assert.equal(p2pNetwork.origin, 'p2p_network');
  assert.equal(p2pNetwork.retryable, true);

  const p2pCredit = classifyErrorOrigin(
    localFailure('insufficient_credit', 'Bootstrap pool limit reached', 'Host more data', true)
  );
  assert.equal(p2pCredit.origin, 'p2p_network');
  assert.equal(p2pCredit.label, 'Bilateral Credit Limit');

  const p2pPermission = classifyErrorOrigin(
    localFailure('permission_denied', 'Unauthorized deletion', 'Remote owner mismatch', false)
  );
  assert.equal(p2pPermission.origin, 'p2p_network');

  const rawStringLocal = classifyErrorOrigin('Local authentication is required Restart the application');
  assert.equal(rawStringLocal.origin, 'local_auth');

  const rawStringP2p = classifyErrorOrigin('Placement authentication failed on peer 12D3KooW...');
  assert.equal(rawStringP2p.origin, 'p2p_network');
});
