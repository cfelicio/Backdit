export const TOKEN_SESSION_KEY = 'backdit_api_token';
export const TOKEN_REMEMBER_KEY = 'backdit_api_token_remember';

export interface PlatformCapabilities {
  isBrowser: boolean;
  canBrowseLocalFolders: boolean;
  canManageAutostart: boolean;
}

export interface StorageLike {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
  removeItem(key: string): void;
}

export function getPlatformCapabilities(): PlatformCapabilities {
  return {
    isBrowser: true,
    canBrowseLocalFolders: true,
    canManageAutostart: true,
  };
}

export function loadBrowserToken(
  sessionStore?: StorageLike | null,
  localStore?: StorageLike | null
): string | null {
  try {
    const sess = sessionStore?.getItem?.(TOKEN_SESSION_KEY);
    if (typeof sess === 'string' && sess.trim()) {
      return sess.trim();
    }
  } catch {
    // Ignore storage access failures
  }
  try {
    const remembered = localStore?.getItem?.(TOKEN_REMEMBER_KEY);
    if (typeof remembered === 'string' && remembered.trim()) {
      return remembered.trim();
    }
  } catch {
    // Ignore storage access failures
  }
  return null;
}

export function saveBrowserToken(
  token: string,
  remember: boolean,
  sessionStore?: StorageLike | null,
  localStore?: StorageLike | null
): void {
  const clean = typeof token === 'string' ? token.trim() : '';
  if (!clean) {
    clearBrowserToken(sessionStore, localStore);
    return;
  }
  try {
    sessionStore?.setItem?.(TOKEN_SESSION_KEY, clean);
  } catch {
    // Ignore sessionStorage errors
  }
  try {
    if (remember) {
      localStore?.setItem?.(TOKEN_REMEMBER_KEY, clean);
    } else {
      localStore?.removeItem?.(TOKEN_REMEMBER_KEY);
    }
  } catch {
    // Ignore localStorage errors
  }
}

export function clearBrowserToken(
  sessionStore?: StorageLike | null,
  localStore?: StorageLike | null
): void {
  try {
    sessionStore?.removeItem?.(TOKEN_SESSION_KEY);
  } catch {
    // Ignore
  }
  try {
    localStore?.removeItem?.(TOKEN_REMEMBER_KEY);
  } catch {
    // Ignore
  }
}

export function extractLaunchCodeFromHash(hash: string): string | null {
  if (typeof hash !== 'string' || !hash.startsWith('#')) {
    return null;
  }
  const params = new URLSearchParams(hash.slice(1));
  const raw = params.get('code');
  if (typeof raw !== 'string') {
    return null;
  }
  const clean = raw.trim();
  return /^[0-9a-fA-F]{64}$/.test(clean) ? clean : null;
}
