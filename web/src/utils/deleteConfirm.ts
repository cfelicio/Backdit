// Pure state helpers and copy for two-step file delete confirmation.
export const DELETE_CONFIRM_COPY =
  'Permanently deletes this backup from remote hosts. This cannot be undone.';

export interface DeleteConfirmState<T> {
  pendingFile: T | null;
}

export function createDeleteConfirmState<T>(): DeleteConfirmState<T> {
  return { pendingFile: null };
}

export function requestDeleteConfirm<T extends { id: string }>(
  state: DeleteConfirmState<T>,
  file: T | null
): DeleteConfirmState<T> {
  if (!file || !file.id) {
    return state;
  }
  return { pendingFile: file };
}

export function cancelDeleteConfirm<T>(): DeleteConfirmState<T> {
  return { pendingFile: null };
}

export function executeConfirmedDelete<T extends { id: string }>(
  state: DeleteConfirmState<T>,
  onDelete: (id: string) => void
): { deletedId: string | null; nextState: DeleteConfirmState<T> } {
  if (!state || !state.pendingFile || !state.pendingFile.id) {
    return { deletedId: null, nextState: { pendingFile: null } };
  }
  const deletedId = state.pendingFile.id;
  onDelete(deletedId);
  return { deletedId, nextState: { pendingFile: null } };
}
