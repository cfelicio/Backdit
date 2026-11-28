const THEME_STORAGE_KEY = 'backdit_theme';
const VALID_PREFERENCES = new Set(['system', 'light', 'dark']);

function normalizeThemePreference(value) {
  if (typeof value !== 'string') return 'system';
  const normalized = value.trim().toLowerCase();
  return VALID_PREFERENCES.has(normalized) ? normalized : 'system';
}

function resolveEffectiveTheme(preference, systemPrefersDark) {
  const pref = normalizeThemePreference(preference);
  if (pref === 'light') return 'light';
  if (pref === 'dark') return 'dark';
  return systemPrefersDark ? 'dark' : 'light';
}

module.exports = {
  THEME_STORAGE_KEY,
  normalizeThemePreference,
  resolveEffectiveTheme,
};
