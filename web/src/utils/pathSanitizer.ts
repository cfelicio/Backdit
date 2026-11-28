/**
 * Type-safe TypeScript facade for path sanitization utilities.
 * Single source of truth for runtime logic: `./pathSanitizer.cjs` (tested offline via `node --test`).
 */
// @ts-expect-error - CommonJS runtime module import
import pathSanitizerCjs from './pathSanitizer.cjs';

export const sanitizeFilename: (name: string) => string = pathSanitizerCjs.sanitizeFilename;
export const isSafeRelativePath: (path: string) => boolean = pathSanitizerCjs.isSafeRelativePath;
