const test = require('node:test');
const assert = require('node:assert/strict');
const {
    stripExtendedPrefix,
    parentDirForFileFallback,
    isNotDirectoryError,
} = require('../src/utils/fsPicker.cjs');

test('stripExtendedPrefix removes Windows verbatim prefixes cleanly', () => {
    assert.equal(
        stripExtendedPrefix('\\\\?\\C:\\Users\\Dev\\video.mp4'),
        'C:\\Users\\Dev\\video.mp4'
    );
    assert.equal(
        stripExtendedPrefix('\\\\?\\UNC\\nas\\share\\archive.tar'),
        '\\\\nas\\share\\archive.tar'
    );
    assert.equal(stripExtendedPrefix('  /sources/photos  '), '/sources/photos');
});

test('parentDirForFileFallback resolves parent directories and preserves roots', () => {
    assert.equal(
        parentDirForFileFallback('C:\\Users\\Developer\\Downloads\\video.mp4'),
        'C:\\Users\\Developer\\Downloads'
    );
    assert.equal(parentDirForFileFallback('C:\\video.mp4'), 'C:\\');
    assert.equal(parentDirForFileFallback('C:\\'), null);
    assert.equal(parentDirForFileFallback('/sources/photo.png'), '/sources');
    assert.equal(parentDirForFileFallback('/photo.png'), '/');
    assert.equal(parentDirForFileFallback('/'), null);
    assert.equal(
        parentDirForFileFallback('\\\\?\\C:\\Users\\Dev\\Babylon.5.mkv'),
        'C:\\Users\\Dev'
    );
    assert.equal(parentDirForFileFallback('\\\\nas\\share'), null);
    assert.equal(
        parentDirForFileFallback('\\\\nas\\share\\folder\\file.bin'),
        '\\\\nas\\share\\folder'
    );
});

test('isNotDirectoryError identifies fs/list non-directory rejections', () => {
    assert.equal(
        isNotDirectoryError({
            status: 400,
            code: 'invalid_request',
            message: 'The request is invalid Requested path is not a directory.',
        }),
        true
    );
    assert.equal(
        isNotDirectoryError({
            status: 404,
            code: 'not_found',
            message: 'The requested item was not found',
        }),
        false
    );
});
