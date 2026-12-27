import {
  clearBrowserToken,
  extractLaunchCodeFromHash,
  getPlatformCapabilities,
  loadBrowserToken,
  saveBrowserToken,
  type PlatformCapabilities,
} from '../utils/platform';

export type { PlatformCapabilities };

export const capabilities: PlatformCapabilities = getPlatformCapabilities();

export function getStoredBrowserToken(): string | null {
  if (typeof window === 'undefined') return null;
  return loadBrowserToken(window.sessionStorage, window.localStorage);
}

export function storeBrowserToken(token: string, remember = false): void {
  if (typeof window === 'undefined') return;
  saveBrowserToken(token, remember, window.sessionStorage, window.localStorage);
}

export function clearStoredBrowserToken(): void {
  if (typeof window === 'undefined') return;
  clearBrowserToken(window.sessionStorage, window.localStorage);
}

export { extractLaunchCodeFromHash };
