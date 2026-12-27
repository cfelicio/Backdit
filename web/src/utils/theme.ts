export type ThemePreference = 'system' | 'light' | 'dark';
export type EffectiveTheme = 'light' | 'dark';

export const THEME_STORAGE_KEY = 'backdit_theme';
const VALID_PREFERENCES = new Set<ThemePreference>(['system', 'light', 'dark']);

export function normalizeThemePreference(value: unknown): ThemePreference {
  if (typeof value !== 'string') return 'system';
  const normalized = value.trim().toLowerCase() as ThemePreference;
  return VALID_PREFERENCES.has(normalized) ? normalized : 'system';
}

export function resolveEffectiveTheme(
  preference: ThemePreference,
  systemPrefersDark: boolean
): EffectiveTheme {
  const pref = normalizeThemePreference(preference);
  if (pref === 'light') return 'light';
  if (pref === 'dark') return 'dark';
  return systemPrefersDark ? 'dark' : 'light';
}
