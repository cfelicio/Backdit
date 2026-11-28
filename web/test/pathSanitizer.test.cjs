const test = require('node:test');
const assert = require('node:assert/strict');
const {
  sanitizeFilename,
  isSafeRelativePath,
} = require('../src/utils/pathSanitizer.cjs');

test('sanitizeFilename removes Windows invalid characters and control chars', () => {
  assert.equal(sanitizeFilename('normal_file.txt'), 'normal_file.txt');
  assert.equal(sanitizeFilename('file<bad>:name*?.txt'), 'file_bad__name__.txt');
  assert.equal(sanitizeFilename('path/with\\slash.bin'), 'path_with_slash.bin');
  assert.equal(sanitizeFilename('pipe|char"quote.doc'), 'pipe_char_quote.doc');
  assert.equal(sanitizeFilename('   '), 'download');
  assert.equal(sanitizeFilename('trailing_dots...'), 'trailing_dots');
  assert.equal(sanitizeFilename('trailing_spaces   '), 'trailing_spaces');
  assert.equal(sanitizeFilename(''), 'download');
});

test('isSafeRelativePath blocks traversal and absolute roots', () => {
  assert.equal(isSafeRelativePath('documents/report.pdf'), true);
  assert.equal(isSafeRelativePath('image.png'), true);
  assert.equal(isSafeRelativePath('../secrets.txt'), false);
  assert.equal(isSafeRelativePath('folder/../../etc/passwd'), false);
  assert.equal(isSafeRelativePath('/usr/bin'), false);
  assert.equal(isSafeRelativePath('\\Windows\\System32'), false);
  assert.equal(isSafeRelativePath('C:\\Users\\file.txt'), false);
  assert.equal(isSafeRelativePath(''), false);
});
