// Pure path helpers for the local file/folder picker modal.

/**
 * Strip Windows verbatim prefixes (`\\?\`, `\\?\UNC\`) for cleaner path display/parent lookup.
 */
export function stripExtendedPrefix(rawPath: string): string {
  if (typeof rawPath !== 'string') return '';
  const trimmed = rawPath.trim();
  if (/^\\\\\?\\UNC\\/i.test(trimmed)) {
    return `\\\\${trimmed.slice(8)}`;
  }
  if (trimmed.startsWith('\\\\?\\')) {
    return trimmed.slice(4);
  }
  return trimmed;
}

/**
 * Derive a parent directory when `GET /api/v1/fs/list` rejects a file path as non-directory.
 * Returns `null` for filesystem/drive roots or empty paths.
 */
export function parentDirForFileFallback(rawPath: string): string | null {
  const clean = stripExtendedPrefix(rawPath);
  if (!clean || clean === '/') return null;
  if (/^[A-Za-z]:[\\/]?$/.test(clean)) return null;

  const noTrailing = clean.replace(/[\\/]+$/, '');
  if (!noTrailing || /^[A-Za-z]:$/.test(noTrailing)) return null;

  const lastSlash = noTrailing.lastIndexOf('/');
  const lastBackslash = noTrailing.lastIndexOf('\\');
  const lastSep = Math.max(lastSlash, lastBackslash);
  if (lastSep < 0) return null;
  if (lastSep === 0) return '/';

  // Preserve Windows drive root separator (e.g. `C:\file.mp4` -> `C:\`).
  if (lastSep === 2 && /^[A-Za-z]:/.test(noTrailing)) {
    return noTrailing.slice(0, 3);
  }

  // Never climb above UNC `\\server\share`.
  if (noTrailing.startsWith('\\\\')) {
    const rest = noTrailing.slice(2);
    const parts = rest.split('\\').filter(Boolean);
    if (parts.length <= 2) return null;
  }

  return noTrailing.slice(0, lastSep);
}

/**
 * Check if an error returned by `listFs` indicates the path points to a file instead of a dir.
 */
export function isNotDirectoryError(apiErr: unknown): boolean {
  if (!apiErr || typeof apiErr !== 'object') return false;
  const err = apiErr as { message?: unknown; status?: unknown; code?: unknown };
  const msg = String(err.message ?? '').toLowerCase();
  return (
    msg.includes('not a directory') ||
    (err.status === 400 && err.code === 'invalid_request')
  );
}
