const test = require('node:test');
const assert = require('node:assert/strict');

const {
    DELETE_CONFIRM_COPY,
    createDeleteConfirmState,
    requestDeleteConfirm,
    cancelDeleteConfirm,
    executeConfirmedDelete,
} = require('../src/utils/deleteConfirm.cjs');

test('inline delete requires explicit confirmation before deleting', () => {
    const deletedIds = [];
    const sample = { id: 'file-123', name: 'archive.tar.zst' };

    let state = createDeleteConfirmState();
    assert.equal(state.pendingFile, null);

    // Step 1: clicking row X opens confirmation without calling delete handler.
    state = requestDeleteConfirm(state, sample);
    assert.deepEqual(state.pendingFile, sample);
    assert.equal(deletedIds.length, 0);

    // Step 2a: canceling dismisses modal without deleting.
    const canceled = cancelDeleteConfirm();
    assert.equal(canceled.pendingFile, null);
    assert.equal(deletedIds.length, 0);

    // Step 2b: confirming executes delete once and clears modal state.
    const confirmed = executeConfirmedDelete(state, (id) => deletedIds.push(id));
    assert.equal(confirmed.deletedId, 'file-123');
    assert.equal(confirmed.nextState.pendingFile, null);
    assert.deepEqual(deletedIds, ['file-123']);
});

test('delete confirmation copy is clear and omits bilateral charge language', () => {
    assert.equal(
        DELETE_CONFIRM_COPY,
        'Permanently deletes this backup from remote hosts. This cannot be undone.'
    );
    assert.ok(!/30[- ]day|bilateral|charge|severance/i.test(DELETE_CONFIRM_COPY));
});
