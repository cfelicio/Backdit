// @ts-expect-error - CommonJS runtime module import
import themeCjs from './theme.cjs';

export type ThemePreference = 'system' | 'light' | 'dark';
export type EffectiveTheme = 'light' | 'dark';

export const THEME_STORAGE_KEY: string = themeCjs.THEME_STORAGE_KEY;

export const normalizeThemePreference: (value: unknown) => ThemePreference =
  themeCjs.normalizeThemePreference;

export const resolveEffectiveTheme: (
  preference: ThemePreference,
  systemPrefersDark: boolean
) => EffectiveTheme = themeCjs.resolveEffectiveTheme;
