import { createContext, useContext, useState, useEffect, useCallback, ReactNode } from 'react';

const STORAGE_KEY = 'backdit_advanced_mode';

interface AdvancedModeContextType {
  advancedMode: boolean;
  setAdvancedMode: (enabled: boolean) => void;
  toggleAdvancedMode: () => void;
}

const AdvancedModeContext = createContext<AdvancedModeContextType | undefined>(undefined);

function readInitialAdvancedMode(): boolean {
  try {
    return window.localStorage.getItem(STORAGE_KEY) === 'true';
  } catch {
    return false;
  }
}

export function AdvancedModeProvider({ children }: { children: ReactNode }) {
  const [advancedMode, setAdvancedModeState] = useState<boolean>(readInitialAdvancedMode);

  useEffect(() => {
    try {
      window.localStorage.setItem(STORAGE_KEY, advancedMode ? 'true' : 'false');
    } catch {
      // Ignore storage errors in restricted browser environments.
    }
  }, [advancedMode]);

  const setAdvancedMode = useCallback((enabled: boolean) => {
    setAdvancedModeState(enabled);
  }, []);

  const toggleAdvancedMode = useCallback(() => {
    setAdvancedModeState((prev) => !prev);
  }, []);

  return (
    <AdvancedModeContext.Provider value={{ advancedMode, setAdvancedMode, toggleAdvancedMode }}>
      {children}
    </AdvancedModeContext.Provider>
  );
}

export function useAdvancedMode(): AdvancedModeContextType {
  const ctx = useContext(AdvancedModeContext);
  if (!ctx) {
    throw new Error('useAdvancedMode must be used within AdvancedModeProvider');
  }
  return ctx;
}
