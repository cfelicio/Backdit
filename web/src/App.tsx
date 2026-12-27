import { lazy, Suspense, useState, useCallback, useEffect } from 'react';
import { HashRouter, Routes, Route } from 'react-router-dom';
import { ErrorsProvider } from './hooks/errors';
import { StatusProvider } from './context/StatusContext';
import { TransferProvider } from './context/TransferContext';
import { ThemeProvider } from './context/ThemeContext';
import { AdvancedModeProvider } from './context/AdvancedModeContext';
import { shouldMountTransferProvider } from './utils/settingsState';
import { ErrorBoundary } from './components/ErrorBoundary';
import { StartupDiagnostics } from './components/StartupDiagnostics';
import { TokenLoginScreen } from './components/TokenLoginScreen';
import { Layout } from './components/Layout';
import { Dashboard } from './components/Dashboard';
import './index.css';

const FileManager = lazy(() =>
  import('./components/FileManager').then((m) => ({ default: m.FileManager }))
);
const UploadZone = lazy(() =>
  import('./components/UploadZone').then((m) => ({ default: m.UploadZone }))
);
const Settings = lazy(() =>
  import('./components/Settings').then((m) => ({ default: m.Settings }))
);
const Errors = lazy(() =>
  import('./components/Errors').then((m) => ({ default: m.Errors }))
);
const Nodes = lazy(() =>
  import('./components/Nodes').then((m) => ({ default: m.Nodes }))
);
const Metrics = lazy(() =>
  import('./components/Metrics').then((m) => ({ default: m.Metrics }))
);
const InitWizard = lazy(() =>
  import('./components/InitWizard').then((m) => ({ default: m.InitWizard }))
);

function RouteLoadingFallback() {
  return (
    <div role="status" aria-live="polite" className="flex items-center justify-center h-64">
      <div className="text-center space-y-2">
        <div className="text-[var(--accent-primary)] text-2xl spin" aria-hidden="true">◈</div>
        <p className="text-[var(--text-muted)] mono text-sm">Loading view…</p>
      </div>
    </div>
  );
}

function App() {
  const [ready, setReady] = useState(false);
  const [initialized, setInitialized] = useState<boolean | null>(null);
  const [needsAuth, setNeedsAuth] = useState(false);
  const [authReason, setAuthReason] = useState<string | null>(null);

  const handleStartupReady = useCallback((isInitialized: boolean) => {
    setNeedsAuth(false);
    setAuthReason(null);
    setInitialized(isInitialized);
    setReady(true);
  }, []);

  const handleNeedsAuth = useCallback((reason?: string) => {
    setNeedsAuth(true);
    setAuthReason(reason ?? null);
    setReady(false);
    setInitialized(null);
  }, []);

  const handleWizardComplete = useCallback(() => {
    setReady(false);
    setInitialized(null);
  }, []);

  useEffect(() => {
    const onAuthRequired = () => {
      handleNeedsAuth('Session expired or token rejected. Enter your API token to continue.');
    };
    window.addEventListener('backdit:auth-required', onAuthRequired);
    return () => window.removeEventListener('backdit:auth-required', onAuthRequired);
  }, [handleNeedsAuth]);

  return (
    <ErrorBoundary>
      <ThemeProvider>
        <AdvancedModeProvider>
          <ErrorsProvider>
              {needsAuth ? (
                <TokenLoginScreen
                  initialError={authReason}
                  onAuthenticated={handleStartupReady}
                />
              ) : !ready || initialized === null ? (
                <StartupDiagnostics
                  onReady={handleStartupReady}
                  onNeedsAuth={handleNeedsAuth}
                />
              ) : initialized === false ? (
                <Suspense fallback={<RouteLoadingFallback />}>
                  <InitWizard
                    onComplete={handleWizardComplete}
                    onChangeToken={() => handleNeedsAuth()}
                  />
                </Suspense>
              ) : shouldMountTransferProvider({ needsAuth, ready, initialized }) ? (
                <StatusProvider>
                  <TransferProvider>
                    <HashRouter>
                      <Routes>
                        <Route path="/" element={<Layout />}>
                          <Route index element={<Dashboard />} />
                          <Route
                            path="files"
                            element={
                              <Suspense fallback={<RouteLoadingFallback />}>
                                <FileManager />
                              </Suspense>
                            }
                          />
                          <Route
                            path="upload"
                            element={
                              <Suspense fallback={<RouteLoadingFallback />}>
                                <UploadZone />
                              </Suspense>
                            }
                          />
                          <Route
                            path="nodes"
                            element={
                              <Suspense fallback={<RouteLoadingFallback />}>
                                <Nodes />
                              </Suspense>
                            }
                          />
                          <Route
                            path="metrics"
                            element={
                              <Suspense fallback={<RouteLoadingFallback />}>
                                <Metrics />
                              </Suspense>
                            }
                          />
                          <Route
                            path="settings"
                            element={
                              <Suspense fallback={<RouteLoadingFallback />}>
                                <Settings onSignOut={() => handleNeedsAuth()} />
                              </Suspense>
                            }
                          />
                          <Route
                            path="errors"
                            element={
                              <Suspense fallback={<RouteLoadingFallback />}>
                                <Errors />
                              </Suspense>
                            }
                          />
                        </Route>
                      </Routes>
                    </HashRouter>
                  </TransferProvider>
                </StatusProvider>
              ) : null}
            </ErrorsProvider>
        </AdvancedModeProvider>
      </ThemeProvider>
    </ErrorBoundary>
  );
}

export default App;
