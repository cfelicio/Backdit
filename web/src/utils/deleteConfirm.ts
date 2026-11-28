/**
 * Type-safe TypeScript facade for two-step file delete confirmation.
 * Single source of truth for runtime copy & transitions: `./deleteConfirm.cjs`.
 */
// @ts-expect-error - CommonJS runtime module import
import deleteConfirmCjs from './deleteConfirm.cjs';

export const DELETE_CONFIRM_COPY: string = deleteConfirmCjs.DELETE_CONFIRM_COPY;
export const requestDeleteConfirm: <T extends { id: string }>(
    state: { pendingFile: T | null },
    file: T | null
) => { pendingFile: T | null } = deleteConfirmCjs.requestDeleteConfirm;
export const cancelDeleteConfirm: <T>() => { pendingFile: T | null } =
    deleteConfirmCjs.cancelDeleteConfirm;
export const executeConfirmedDelete: <T extends { id: string }>(
    state: { pendingFile: T | null },
    onDelete: (id: string) => void
) => { deletedId: string | null; nextState: { pendingFile: T | null } } =
    deleteConfirmCjs.executeConfirmedDelete;
