import { useEffect, useRef, useState } from 'react';
import { NavLink, Outlet, useLocation } from 'react-router-dom';
import { useStatus } from '../hooks/useApi';
import { useErrors } from '../hooks/errors';
import { useTransfers } from '../context/TransferContext';
import { useTheme } from '../context/ThemeContext';
import { useAdvancedMode } from '../context/AdvancedModeContext';
import { BrandMark } from './BrandMark';
import { isNewerVersion } from '../utils/integrityAlerts';
import { version as APP_VERSION } from '../../package.json';
import { TransferProgress } from './TransferProgress';

const primaryNavItems = [
  { to: '/', label: 'Dashboard', icon: '◈' },
  { to: '/files', label: 'Files', icon: '▤' },
  { to: '/upload', label: 'Backup', icon: '↑' },
  { to: '/nodes', label: 'Network', icon: '◎' },
  { to: '/settings', label: 'Settings', icon: '⚙' },
];

export function Layout() {
  const { status } = useStatus(5000);
  const { errorCount } = useErrors();
  const { transfers } = useTransfers();
  const { preference, effectiveTheme, cycleTheme } = useTheme();
  const { advancedMode, toggleAdvancedMode } = useAdvancedMode();
  const location = useLocation();
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [dismissedUpdateVersion, setDismissedUpdateVersion] = useState<string | null>(() => {
    try {
      return window.localStorage.getItem('backdit_dismissed_update_version');
    } catch {
      return null;
    }
  });
  const mainRef = useRef<HTMLElement>(null);

  useEffect(() => {
    void location.pathname;
    void location.search;
    setDrawerOpen(false);
    mainRef.current?.scrollTo({ top: 0 });
  }, [location.pathname, location.search]);

  useEffect(() => {
    if (!drawerOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setDrawerOpen(false);
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [drawerOpen]);

  const latestBootnodeVersion = status?.latest_bootnode_version ?? null;
  const showUpdateBanner =
    Boolean(latestBootnodeVersion) &&
    isNewerVersion(latestBootnodeVersion, APP_VERSION) &&
    dismissedUpdateVersion !== latestBootnodeVersion;

  const dismissUpdateBanner = () => {
    if (!latestBootnodeVersion) return;
    setDismissedUpdateVersion(latestBootnodeVersion);
    try {
      window.localStorage.setItem('backdit_dismissed_update_version', latestBootnodeVersion);
    } catch {
      // Ignore storage failures in restricted browser contexts.
    }
  };

  const failedTransferCount = transfers.filter((t) => t.status === 'failed').length;
  const degradedFilesCount =
    (status?.durability?.degraded_files ?? 0) + (status?.durability?.unavailable_files ?? 0);
  const isOffline = Boolean(status && status.connected_peers === 0);
  const totalErrorCount = errorCount + failedTransferCount + degradedFilesCount;

  const themeBadgeLabel =
    preference === 'system'
      ? `Theme: Auto (${effectiveTheme === 'dark' ? 'Dark' : 'Light'})`
      : `Theme: ${preference === 'dark' ? 'Dark' : 'Light'}`;

  const linkClass = (isActive: boolean) =>
    `flex items-center gap-3 px-3 py-2 rounded-lg text-sm transition-colors ${
      isActive
        ? 'nav-pill-active'
        : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-elevated)]'
    }`;

  const sidebarContent = (
    <div className="flex flex-col h-full">
      {/* Brand Header */}
      <div className="mb-6 px-2 flex items-center justify-between gap-2">
        <div className="flex items-center gap-2.5 min-w-0">
          <BrandMark size={28} />
          <div className="min-w-0 flex items-center gap-2">
            <span className="text-sm font-bold tracking-tight text-[var(--text-primary)] leading-tight">
              Backdit
            </span>
            <span className="badge badge-neutral text-[10px] py-0 px-1.5 mono">
              v{APP_VERSION}
            </span>
          </div>
        </div>
        <button
          type="button"
          onClick={() => setDrawerOpen(false)}
          className="lg:hidden btn btn-ghost px-2 py-1 text-sm"
          aria-label="Close navigation menu"
        >
          ✕
        </button>
      </div>

      {/* Navigation */}
      <nav className="flex-1 overflow-y-auto" aria-label="Sidebar navigation">
        <ul className="space-y-1">
          {primaryNavItems.map((item) => (
            <li key={item.to}>
              <NavLink
                to={item.to}
                end={item.to === '/'}
                className={({ isActive }) => linkClass(isActive)}
              >
                <span className="mono text-base w-5 text-center shrink-0" aria-hidden="true">
                  {item.icon}
                </span>
                <span className="truncate">{item.label}</span>
              </NavLink>
            </li>
          ))}

          {advancedMode && (
            <>
              <li>
                <NavLink to="/metrics" className={({ isActive }) => linkClass(isActive)}>
                  <span className="mono text-base w-5 text-center shrink-0" aria-hidden="true">
                    ∿
                  </span>
                  <span className="truncate">Metrics</span>
                </NavLink>
              </li>
              <li>
                <NavLink to="/errors" className={({ isActive }) => linkClass(isActive)}>
                  <span className="mono text-base w-5 text-center font-bold shrink-0" aria-hidden="true">
                    !
                  </span>
                  <span className="truncate">Errors & Integrity</span>
                  {totalErrorCount > 0 && (
                    <span
                      role="status"
                      aria-label={`${totalErrorCount} errors or failed transfers`}
                      className="badge-count ml-auto"
                    >
                      {totalErrorCount}
                    </span>
                  )}
                </NavLink>
              </li>
            </>
          )}
        </ul>
      </nav>

      {/* Advanced Mode Switch & Controls Footer */}
      <div className="pt-4 border-t border-[var(--border-subtle)] space-y-2.5 text-xs">
        {status?.is_metered_mode && (
          <NavLink to="/settings?tab=bandwidth" className="badge badge-warning w-full justify-center">
            Metered Mode On
          </NavLink>
        )}

        <button
          type="button"
          role="switch"
          aria-checked={advancedMode}
          onClick={toggleAdvancedMode}
          className="btn btn-secondary w-full justify-between text-xs py-1.5 px-2.5"
          title="Toggle between Simple View and full protocol telemetry"
        >
          <span>Advanced Mode</span>
          <span
            aria-hidden="true"
            className={`inline-flex items-center w-8 h-4 rounded-full p-0.5 transition-colors ${
              advancedMode ? 'bg-[var(--accent-primary)] justify-end' : 'bg-[var(--border-default)] justify-start'
            }`}
          >
            <span className="w-3 h-3 rounded-full bg-white shadow-sm" />
          </span>
        </button>

        <button
          type="button"
          onClick={cycleTheme}
          className="btn btn-secondary w-full justify-between text-xs py-1.5 px-2.5"
          title="Cycle theme: Auto -> Light -> Dark"
        >
          <span>{themeBadgeLabel}</span>
          <span aria-hidden="true" className="mono">
            {effectiveTheme === 'dark' ? '☾' : '☀'}
          </span>
        </button>

        <div className="flex items-center justify-between gap-2 px-1 text-[var(--text-muted)] mono">
          <span>Network</span>
          {status ? (
            <span className="inline-flex items-center gap-1.5 text-[var(--text-primary)]">
              <span className={`status-dot ${status.connected_peers > 0 ? 'good pulse' : 'bad'}`} />
              <span>{status.connected_peers} peers</span>
            </span>
          ) : (
            <span>…</span>
          )}
        </div>
      </div>
    </div>
  );

  return (
    <div className="flex h-screen flex-col bg-[var(--bg-canvas)] overflow-hidden">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:top-2 focus:left-2 focus:z-[120] focus:px-3 focus:py-1.5 focus:rounded-md focus:bg-[var(--accent-primary)] focus:text-[var(--accent-primary-contrast)] focus:text-xs focus:font-semibold"
      >
        Skip to main content
      </a>
      {/* Offline Banner */}
      {isOffline && (
        <div
          role="status"
          aria-live="polite"
          className="no-print bg-[var(--accent-warning)]/12 border-b border-[var(--accent-warning)]/30 px-4 py-1.5 text-center text-xs font-medium text-[var(--accent-warning)]"
        >
          Offline · Searching for P2P peers…
        </div>
      )}

      {/* Responsive Header (< lg) */}
      <header className="no-print lg:hidden flex items-center justify-between gap-3 px-4 py-2.5 bg-[var(--bg-surface)] border-b border-[var(--border-subtle)] shrink-0">
        <div className="flex items-center gap-2.5">
          <button
            type="button"
            onClick={() => setDrawerOpen((o) => !o)}
            aria-expanded={drawerOpen}
            aria-controls="mobile-sidebar"
            aria-label={drawerOpen ? 'Close navigation menu' : 'Open navigation menu'}
            className="btn btn-secondary px-2.5 py-1.5 text-sm"
          >
            ☰
          </button>
          <BrandMark size={22} />
          <span className="font-bold tracking-tight text-[var(--text-primary)]">Backdit</span>
        </div>
        <div className="flex items-center gap-2 text-xs mono">
          <button
            type="button"
            onClick={cycleTheme}
            className="btn btn-ghost px-2 py-1 text-xs"
            title={themeBadgeLabel}
            aria-label={themeBadgeLabel}
          >
            {effectiveTheme === 'dark' ? '☾' : '☀'}
          </button>
          {status && (
            <span className="inline-flex items-center gap-1.5 text-[var(--text-secondary)]">
              <span
                className={`status-dot ${status.connected_peers > 0 ? 'good pulse' : 'bad'}`}
                aria-hidden="true"
              />
              <span>{status.connected_peers}p</span>
            </span>
          )}
        </div>
      </header>

      <div className="flex flex-1 min-h-0 overflow-hidden relative">
        {/* Desktop Persistent Sidebar */}
        <aside
          aria-label="Main Navigation"
          className="no-print hidden lg:flex w-60 shrink-0 bg-[var(--bg-surface)] border-r border-[var(--border-subtle)] p-4 flex-col"
        >
          {sidebarContent}
        </aside>

        {/* Collapsible Mobile/Tablet Drawer */}
        {drawerOpen && (
          <div className="no-print lg:hidden fixed inset-0 z-40 flex">
            <div
              className="fixed inset-0 bg-black/55 backdrop-blur-[1px]"
              onClick={() => setDrawerOpen(false)}
              aria-hidden="true"
            />
            <aside
              id="mobile-sidebar"
              aria-label="Mobile Navigation"
              className="relative z-50 w-64 max-w-[82vw] h-full bg-[var(--bg-surface)] border-r border-[var(--border-subtle)] p-4 flex flex-col shadow-2xl"
            >
              {sidebarContent}
            </aside>
          </div>
        )}

        {/* Main View Canvas */}
        <main
          ref={mainRef}
          tabIndex={-1}
          className="flex-1 min-w-0 px-4 pt-5 pb-10 sm:px-6 sm:pt-6 sm:pb-12 overflow-y-auto overflow-x-hidden"
          id="main-content"
        >
          <div className="max-w-[1440px] mx-auto fade-in min-w-0">
            {showUpdateBanner && latestBootnodeVersion && (
              <div
                role="status"
                className="mb-5 flex flex-wrap items-center justify-between gap-3 rounded-lg border border-[var(--accent-primary)]/40 bg-[var(--accent-primary)]/10 px-4 py-2.5 text-sm"
              >
                <div className="flex flex-wrap items-center gap-2 min-w-0">
                  <span className="badge badge-info">Update Available</span>
                  <span className="text-[var(--text-primary)]">
                    Backdit <span className="mono font-medium">v{latestBootnodeVersion}</span> is
                    available (you are running <span className="mono">v{APP_VERSION}</span>).
                  </span>
                </div>
                <div className="flex items-center gap-3 shrink-0">
                  <a
                    href="https://github.com/cfelicio/Backdit/releases/latest"
                    target="_blank"
                    rel="noopener noreferrer"
                    className="text-xs font-medium text-[var(--accent-primary)] hover:underline"
                  >
                    Download latest release →
                  </a>
                  <button
                    type="button"
                    onClick={dismissUpdateBanner}
                    className="text-xs text-[var(--text-muted)] hover:text-[var(--text-primary)] px-1.5 py-0.5 rounded"
                    aria-label={`Dismiss Backdit v${latestBootnodeVersion} update notice`}
                  >
                    ✕
                  </button>
                </div>
              </div>
            )}
            <Outlet />
          </div>
        </main>
      </div>

      {/* Floating Transfer Progress Panel */}
      <TransferProgress />
    </div>
  );
}
