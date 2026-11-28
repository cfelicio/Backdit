import { createContext, useContext, useState, useCallback, ReactNode, useEffect } from 'react';

// ============================================================================
// Types
// ============================================================================

export type ErrorSeverity = 'error' | 'warning' | 'info';

export interface ErrorInfo {
    id: string;
    message: string;
    severity: ErrorSeverity;
    timestamp: number;
    source?: string;
}

export interface ErrorsContextValue {
    errors: ErrorInfo[];
    addError: (message: string, severity?: ErrorSeverity, source?: string) => void;
    dismissError: (id: string) => void;
    clearAll: () => void;
    errorCount: number;
}

// ============================================================================
// Context
// ============================================================================

const ErrorsContext = createContext<ErrorsContextValue | null>(null);

// ============================================================================
// Provider Component
// ============================================================================

interface ErrorsProviderProps {
    children: ReactNode;
}

export function ErrorsProvider({ children }: ErrorsProviderProps) {
    const STORAGE_KEY = 'backdit.errors.v1';

    const [errors, setErrors] = useState<ErrorInfo[]>([]);

    // Load persisted errors once.
    useEffect(() => {
        try {
            const raw = localStorage.getItem(STORAGE_KEY);
            if (!raw) return;
            const parsed = JSON.parse(raw);
            if (!Array.isArray(parsed)) return;

            // Basic shape validation (defensive against older formats).
            const restored: ErrorInfo[] = parsed
                .filter((e: any) => e && typeof e === 'object')
                .filter((e: any) => typeof e.id === 'string' && typeof e.message === 'string')
                .map((e: any) => ({
                    id: e.id,
                    message: e.message,
                    severity: (e.severity === 'warning' || e.severity === 'info' || e.severity === 'error')
                        ? e.severity
                        : 'error',
                    timestamp: typeof e.timestamp === 'number' ? e.timestamp : Date.now(),
                    source: typeof e.source === 'string' ? e.source : undefined,
                }));

            // Keep newest first.
            restored.sort((a, b) => b.timestamp - a.timestamp);
            setErrors(restored);
        } catch {
            // Ignore corrupt storage.
        }
        // eslint-disable-next-line react-hooks/exhaustive-deps
    }, []);

    // Persist whenever errors change.
    useEffect(() => {
        try {
            // Avoid unbounded growth. “Forever” here means “until dismissed”,
            // but we still cap to prevent localStorage abuse.
            const capped = errors.slice(0, 500);
            localStorage.setItem(STORAGE_KEY, JSON.stringify(capped));
        } catch {
            // Ignore storage quota errors.
        }
    }, [errors]);

    const addError = useCallback((message: string, severity: ErrorSeverity = 'error', source?: string) => {
        const newError: ErrorInfo = {
            id: `${Date.now()}-${Math.random().toString(36).slice(2, 9)}`,
            message,
            severity,
            timestamp: Date.now(),
            source,
        };
        setErrors(prev => [newError, ...prev]);
    }, []);

    const dismissError = useCallback((id: string) => {
        setErrors(prev => prev.filter(e => e.id !== id));
    }, []);

    const clearAll = useCallback(() => {
        setErrors([]);
    }, []);

    const value: ErrorsContextValue = {
        errors,
        addError,
        dismissError,
        clearAll,
        errorCount: errors.length,
    };

    return (
        <ErrorsContext.Provider value={value}>
            {children}
        </ErrorsContext.Provider>
    );
}

// ============================================================================
// Hook
// ============================================================================

export function useErrors(): ErrorsContextValue {
    const context = useContext(ErrorsContext);
    if (!context) {
        throw new Error('useErrors must be used within an ErrorsProvider');
    }
    return context;
}

// Export context for manual access if needed
export { ErrorsContext };
