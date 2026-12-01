const test = require('node:test');
const assert = require('node:assert/strict');
const { classifyFileDurability } = require('../src/utils/durability.cjs');

test('passive committed file maps to calm neutral Awaiting Audit with backend reason tooltip', () => {
  const reason =
    'Committed placements recorded (14/14 shards across 14 unbanned hosts); unverified until Sentinel or manual Merkle audit';
  const result = classifyFileDurability(
    {
      state: 'unknown',
      reconstructable: null,
      durable: null,
      degraded: null,
      min_reachable_shards: null,
      min_independent_hosts: null,
      reachable_shards: null,
      total_chunks: 1,
      total_shards: 14,
      observed_at: null,
      valid_for_secs: 900,
      policy: 'independent_hosts',
      reason,
    },
    1_700_000_000_000,
    'unknown'
  );
  assert.equal(result.label, 'Awaiting Audit');
  assert.equal(result.badgeClass, 'badge-neutral');
  assert.equal(result.dotClass, 'neutral');
  assert.equal(result.isAwaitingAudit, true);
  assert.equal(result.tooltip, reason);
});

test('unknown file with insufficient unbanned shards keeps Audit Needed warning', () => {
  const reason =
    'Locally unbanned committed placements (5/14 shards across 5 hosts); manual Merkle audit or repair required';
  const result = classifyFileDurability(
    {
      state: 'unknown',
      total_chunks: 1,
      total_shards: 14,
      observed_at: null,
      valid_for_secs: 900,
      reason,
    },
    1_700_000_000_000,
    'at_risk'
  );
  assert.equal(result.label, 'Audit Needed');
  assert.equal(result.badgeClass, 'badge-warning');
  assert.equal(result.dotClass, 'warn');
  assert.equal(result.isAwaitingAudit, false);
  assert.equal(result.tooltip, reason);
});

test('active durable, degraded, and unavailable states map accurately and expire cleanly', () => {
  const nowSec = 1_700_000_000;
  const durable = classifyFileDurability(
    {
      state: 'durable',
      total_chunks: 2,
      total_shards: 28,
      observed_at: nowSec - 60,
      valid_for_secs: 900,
      reason: 'All shards verified',
    },
    nowSec * 1000
  );
  assert.equal(durable.label, 'Durable');
  assert.equal(durable.badgeClass, 'badge-success');
  assert.equal(durable.dotClass, 'good');

  const degraded = classifyFileDurability(
    {
      state: 'degraded',
      total_chunks: 2,
      total_shards: 28,
      observed_at: nowSec - 60,
      valid_for_secs: 900,
      reason: '10/14 hosts verified',
    },
    nowSec * 1000
  );
  assert.equal(degraded.label, 'Degraded');
  assert.equal(degraded.badgeClass, 'badge-warning');

  const unavailable = classifyFileDurability(
    {
      state: 'unavailable',
      total_chunks: 2,
      total_shards: 28,
      observed_at: nowSec - 60,
      valid_for_secs: 900,
      reason: 'Only 6 shards reachable',
    },
    nowSec * 1000
  );
  assert.equal(unavailable.label, 'Unavailable');
  assert.equal(unavailable.badgeClass, 'badge-danger');
  assert.equal(unavailable.dotClass, 'bad');

  // Expired prior check reverts to Awaiting Audit rather than reporting false Durable.
  const expired = classifyFileDurability(
    {
      state: 'durable',
      total_chunks: 2,
      total_shards: 28,
      observed_at: nowSec - 1_200,
      valid_for_secs: 900,
      reason: '',
    },
    nowSec * 1000
  );
  assert.equal(expired.label, 'Awaiting Audit');
  assert.equal(expired.badgeClass, 'badge-neutral');
  assert.equal(expired.isAwaitingAudit, true);
});

test('intentional small-swarm policies with 14/14 pieces keep amber badge without repair alarm label', () => {
  const nowSec = 1_700_000_000;
  const privateSmall = classifyFileDurability(
    {
      state: 'degraded',
      min_reachable_shards: 14,
      min_independent_hosts: 4,
      total_chunks: 1,
      total_shards: 14,
      observed_at: nowSec - 60,
      valid_for_secs: 900,
      policy: 'degraded_private',
      reason: 'All 14/14 pieces verified across 4 private hosts.',
    },
    nowSec * 1000
  );
  assert.equal(privateSmall.label, 'Private');
  assert.equal(privateSmall.badgeClass, 'badge-warning');
  assert.equal(privateSmall.dotClass, 'warn');

  const alphaSmall = classifyFileDurability(
    {
      state: 'degraded',
      min_reachable_shards: 14,
      min_independent_hosts: 6,
      total_chunks: 1,
      total_shards: 14,
      observed_at: nowSec - 60,
      valid_for_secs: 900,
      policy: 'degraded_alpha',
      reason: 'All 14/14 pieces verified across 6 hosts (alpha small-swarm mode).',
    },
    nowSec * 1000
  );
  assert.equal(alphaSmall.label, 'Alpha Mesh');
  assert.equal(alphaSmall.badgeClass, 'badge-warning');
  assert.equal(alphaSmall.dotClass, 'warn');
});
