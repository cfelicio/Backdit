// @ts-expect-error - CommonJS runtime module import
import platformCjs from '../utils/platform.cjs';

export interface PlatformCapabilities {
  isBrowser: boolean;
  canBrowseLocalFolders: boolean;
  canManageAutostart: boolean;
}

export const capabilities: PlatformCapabilities = platformCjs.getPlatformCapabilities();

export function getStoredBrowserToken(): string | null {
  if (typeof window === 'undefined') return null;
  return platformCjs.loadBrowserToken(window.sessionStorage, window.localStorage);
}

export function storeBrowserToken(token: string, remember = false): void {
  if (typeof window === 'undefined') return;
  platformCjs.saveBrowserToken(token, remember, window.sessionStorage, window.localStorage);
}

export function clearStoredBrowserToken(): void {
  if (typeof window === 'undefined') return;
  platformCjs.clearBrowserToken(window.sessionStorage, window.localStorage);
}

export function extractLaunchCodeFromHash(hash: string): string | null {
  return platformCjs.extractLaunchCodeFromHash(hash);
}
