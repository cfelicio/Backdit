/**
 * Type-safe TypeScript facade for local file/folder picker helpers.
 * Runtime module: `./fsPicker.cjs`.
 */
// @ts-expect-error - CommonJS runtime module import
import fsPickerCjs from './fsPicker.cjs';

export const stripExtendedPrefix: (rawPath: string) => string =
    fsPickerCjs.stripExtendedPrefix;
export const parentDirForFileFallback: (rawPath: string) => string | null =
    fsPickerCjs.parentDirForFileFallback;
export const isNotDirectoryError: (apiErr: unknown) => boolean =
    fsPickerCjs.isNotDirectoryError;
