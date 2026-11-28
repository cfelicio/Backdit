import { useState, useCallback, useEffect } from 'react';
import { HashRouter, Routes, Route } from 'react-router-dom';
import { ErrorsProvider } from './hooks/errors';
import { TransferProvider } from './context/TransferContext';
import { ThemeProvider } from './context/ThemeContext';
import { ToastProvider } from './context/ToastContext';
import { AdvancedModeProvider } from './context/AdvancedModeContext';
import { shouldMountTransferProvider } from './utils/settingsState';
import { ErrorBoundary } from './components/ErrorBoundary';
import { StartupDiagnostics } from './components/StartupDiagnostics';
import { TokenLoginScreen } from './components/TokenLoginScreen';
import { Layout } from './components/Layout';
import { Dashboard } from './components/Dashboard';
import { FileManager } from './components/FileManager';
import { UploadZone } from './components/UploadZone';
import { Settings } from './components/Settings';
import { Errors } from './components/Errors';
import { Nodes } from './components/Nodes';
import { Metrics } from './components/Metrics';
import { InitWizard } from './components/InitWizard';
import './index.css';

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
          <ToastProvider>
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
                <InitWizard
                  onComplete={handleWizardComplete}
                  onChangeToken={() => handleNeedsAuth()}
                />
              ) : shouldMountTransferProvider({ needsAuth, ready, initialized }) ? (
                <TransferProvider>
                  <HashRouter>
                    <Routes>
                      <Route path="/" element={<Layout />}>
                        <Route index element={<Dashboard />} />
                        <Route path="files" element={<FileManager />} />
                        <Route path="upload" element={<UploadZone />} />
                        <Route path="nodes" element={<Nodes />} />
                        <Route path="metrics" element={<Metrics />} />
                        <Route path="settings" element={<Settings onSignOut={() => handleNeedsAuth()} />} />
                        <Route path="errors" element={<Errors />} />
                      </Route>
                    </Routes>
                  </HashRouter>
                </TransferProvider>
              ) : null}
            </ErrorsProvider>
          </ToastProvider>
        </AdvancedModeProvider>
      </ThemeProvider>
    </ErrorBoundary>
  );
}

export default App;
