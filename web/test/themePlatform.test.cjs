const test = require('node:test');
const assert = require('node:assert/strict');
const {
  normalizeThemePreference,
  resolveEffectiveTheme,
} = require('../src/utils/theme.cjs');
const {
  TOKEN_SESSION_KEY,
  TOKEN_REMEMBER_KEY,
  getPlatformCapabilities,
  loadBrowserToken,
  saveBrowserToken,
  clearBrowserToken,
  extractLaunchCodeFromHash,
} = require('../src/utils/platform.cjs');

function createMockStorage() {
  const map = new Map();
  return {
    getItem: (k) => (map.has(k) ? map.get(k) : null),
    setItem: (k, v) => map.set(k, String(v)),
    removeItem: (k) => map.delete(k),
  };
}

test('theme preference normalization and system resolution work deterministically', () => {
  assert.equal(normalizeThemePreference('dark'), 'dark');
  assert.equal(normalizeThemePreference('LIGHT'), 'light');
  assert.equal(normalizeThemePreference('invalid'), 'system');

  assert.equal(resolveEffectiveTheme('system', true), 'dark');
  assert.equal(resolveEffectiveTheme('system', false), 'light');
  assert.equal(resolveEffectiveTheme('light', true), 'light');
  assert.equal(resolveEffectiveTheme('dark', false), 'dark');
});

test('platform adapter exposes browser capabilities and stores token safely', () => {
  const caps = getPlatformCapabilities();
  assert.equal(caps.isBrowser, true);
  assert.equal(caps.canBrowseLocalFolders, true);
  assert.equal(caps.canManageAutostart, true);

  const sessionStore = createMockStorage();
  const localStore = createMockStorage();

  // Ephemeral session only
  saveBrowserToken('tok-session', false, sessionStore, localStore);
  assert.equal(sessionStore.getItem(TOKEN_SESSION_KEY), 'tok-session');
  assert.equal(localStore.getItem(TOKEN_REMEMBER_KEY), null);
  assert.equal(loadBrowserToken(sessionStore, localStore), 'tok-session');

  // Remembered across sessions
  saveBrowserToken('tok-persistent', true, sessionStore, localStore);
  assert.equal(localStore.getItem(TOKEN_REMEMBER_KEY), 'tok-persistent');

  clearBrowserToken(sessionStore, localStore);
  assert.equal(loadBrowserToken(sessionStore, localStore), null);
});

test('extractLaunchCodeFromHash validates strict 64-hex #code= fragments', () => {
  const valid = 'a'.repeat(64);
  assert.equal(extractLaunchCodeFromHash(`#code=${valid}`), valid);
  assert.equal(extractLaunchCodeFromHash(`#foo=bar&code=${valid}`), valid);
  assert.equal(extractLaunchCodeFromHash('#code=too-short'), null);
  assert.equal(extractLaunchCodeFromHash(`?code=${valid}`), null);
  assert.equal(extractLaunchCodeFromHash(''), null);
});
