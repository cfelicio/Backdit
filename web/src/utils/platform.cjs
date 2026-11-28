const TOKEN_SESSION_KEY = 'backdit_api_token';
const TOKEN_REMEMBER_KEY = 'backdit_api_token_remember';

function getPlatformCapabilities() {
  return {
    isBrowser: true,
    canBrowseLocalFolders: true,
    canManageAutostart: true,
  };
}

function loadBrowserToken(sessionStore, localStore) {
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

function saveBrowserToken(token, remember, sessionStore, localStore) {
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

function clearBrowserToken(sessionStore, localStore) {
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

function extractLaunchCodeFromHash(hash) {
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

module.exports = {
  TOKEN_SESSION_KEY,
  TOKEN_REMEMBER_KEY,
  getPlatformCapabilities,
  loadBrowserToken,
  saveBrowserToken,
  clearBrowserToken,
  extractLaunchCodeFromHash,
};
