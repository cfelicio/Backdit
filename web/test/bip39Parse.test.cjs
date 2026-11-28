const test = require('node:test');
const assert = require('node:assert/strict');
const { BIP39_ENGLISH_WORDS, BIP39_WORD_SET } = require('../src/utils/bip39Wordlist.cjs');
const {
  parseMnemonicPaste,
  isValidBip39Word,
  suggestBip39Words,
  validateMnemonicSlots,
} = require('../src/utils/bip39Parse.cjs');

test('BIP39 wordlist contains exact 2048 canonical English words', () => {
  assert.equal(BIP39_ENGLISH_WORDS.length, 2048);
  assert.equal(BIP39_WORD_SET.size, 2048);
  assert.equal(BIP39_ENGLISH_WORDS[0], 'abandon');
  assert.equal(BIP39_ENGLISH_WORDS[2047], 'zoo');
});

test('parseMnemonicPaste parses space, newline, comma, and numbered recovery lists', () => {
  const sample = [
    '1. abandon',
    '2) ability',
    '03: able',
    '#4-about, above; absent',
    '5 absorb  6 abstract   ABUSED',
  ].join('\n');

  const parsed = parseMnemonicPaste(sample);
  assert.deepEqual(parsed, [
    'abandon',
    'ability',
    'able',
    'about',
    'above',
    'absent',
    'absorb',
    'abstract',
    'abused',
  ]);
});

test('validateMnemonicSlots identifies valid and invalid BIP-39 words accurately', () => {
  assert.equal(isValidBip39Word('  ABANDON  '), true);
  assert.equal(isValidBip39Word('notaword'), false);

  const valid24 = Array(24).fill('abandon');
  const ok = validateMnemonicSlots(valid24);
  assert.equal(ok.filledCount, 24);
  assert.equal(ok.validCount, 24);
  assert.deepEqual(ok.invalidIndices, []);
  assert.equal(ok.isCompleteAndValid, true);

  const withTypo = [...valid24];
  withTypo[5] = 'abandn';
  withTypo[10] = '';
  const bad = validateMnemonicSlots(withTypo);
  assert.equal(bad.filledCount, 23);
  assert.equal(bad.validCount, 22);
  assert.deepEqual(bad.invalidIndices, [5]);
  assert.equal(bad.statuses[5], 'invalid');
  assert.equal(bad.statuses[10], 'empty');
  assert.equal(bad.isCompleteAndValid, false);

  const hints = suggestBip39Words('aband', 4);
  assert.ok(hints.includes('abandon'));
});
