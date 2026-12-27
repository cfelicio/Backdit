// Pure filename and path sanitization utilities.

export function sanitizeFilename(name: string): string {
  if (typeof name !== 'string') return 'download';

  const cleaned = name
    .split('')
    .map((c) => {
      // Windows-invalid characters: < > : " / \ | ? *
      if ('<>:"/\\|?*'.includes(c)) return '_';
      // Control characters are not allowed
      const code = c.charCodeAt(0);
      if (code < 32 || (code >= 127 && code <= 159)) return '_';
      return c;
    })
    .join('')
    .trim();

  // Strip trailing periods or spaces which Windows filesystem disallows
  const trimmed = cleaned.replace(/[. ]+$/, '');
  return trimmed.length === 0 ? 'download' : trimmed;
}

export function isSafeRelativePath(path: string): boolean {
  if (typeof path !== 'string' || path.length === 0) return false;
  // Disallow directory traversal or absolute roots
  if (
    path.includes('..') ||
    path.startsWith('/') ||
    path.startsWith('\\') ||
    /^[a-zA-Z]:/.test(path)
  ) {
    return false;
  }
  return true;
}
