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

function loadPersistedErrors(storageKey: string): ErrorInfo[] {
    try {
        const raw = localStorage.getItem(storageKey);
        if (!raw) return [];
        const parsed = JSON.parse(raw);
        if (!Array.isArray(parsed)) return [];
        const restored: ErrorInfo[] = parsed
            .filter((e: unknown): e is Record<string, unknown> => Boolean(e && typeof e === 'object'))
            .filter((e) => typeof e.id === 'string' && typeof e.message === 'string')
            .map((e) => ({
                id: e.id as string,
                message: e.message as string,
                severity: (e.severity === 'warning' || e.severity === 'info' || e.severity === 'error')
                    ? e.severity
                    : 'error',
                timestamp: typeof e.timestamp === 'number' ? e.timestamp : Date.now(),
                source: typeof e.source === 'string' ? e.source : undefined,
            }));
        restored.sort((a, b) => b.timestamp - a.timestamp);
        return restored;
    } catch {
        return [];
    }
}

export function ErrorsProvider({ children }: ErrorsProviderProps) {
    const STORAGE_KEY = 'backdit.errors.v1';

    const [errors, setErrors] = useState<ErrorInfo[]>(() => loadPersistedErrors(STORAGE_KEY));

    // Persist whenever errors change.
    useEffect(() => {
        try {
            // Avoid unbounded growth. "Forever" here means "until dismissed",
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
