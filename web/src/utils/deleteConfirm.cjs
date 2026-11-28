// Pure state helpers and copy for two-step file delete confirmation.
const DELETE_CONFIRM_COPY =
    'Permanently deletes this backup from remote hosts. This cannot be undone.';

function createDeleteConfirmState() {
    return { pendingFile: null };
}

function requestDeleteConfirm(state, file) {
    if (!file || !file.id) {
        return state;
    }
    return { pendingFile: file };
}

function cancelDeleteConfirm() {
    return { pendingFile: null };
}

function executeConfirmedDelete(state, onDelete) {
    if (!state || !state.pendingFile || !state.pendingFile.id) {
        return { deletedId: null, nextState: { pendingFile: null } };
    }
    const deletedId = state.pendingFile.id;
    onDelete(deletedId);
    return { deletedId, nextState: { pendingFile: null } };
}

module.exports = {
    DELETE_CONFIRM_COPY,
    createDeleteConfirmState,
    requestDeleteConfirm,
    cancelDeleteConfirm,
    executeConfirmedDelete,
};
