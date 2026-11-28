import { Component, type ErrorInfo, type ReactNode } from 'react';

interface ErrorBoundaryProps {
  children: ReactNode;
}

interface ErrorBoundaryState {
  hasError: boolean;
  error: Error | null;
  info: ErrorInfo | null;
  copied: boolean;
  showDetails: boolean;
}

export class ErrorBoundary extends Component<ErrorBoundaryProps, ErrorBoundaryState> {
  constructor(props: ErrorBoundaryProps) {
    super(props);
    this.state = {
      hasError: false,
      error: null,
      info: null,
      copied: false,
      showDetails: false,
    };
  }

  static getDerivedStateFromError(error: Error): Partial<ErrorBoundaryState> {
    return { hasError: true, error };
  }

  componentDidCatch(error: Error, info: ErrorInfo): void {
    this.setState({ info });
    console.error('Unhandled React render error in component tree:', error, info);
  }

  private handleReset = (): void => {
    // Guardrail 3: Change route hash AND clear error state so child tree remounts cleanly.
    window.location.hash = '#/';
    this.setState({
      hasError: false,
      error: null,
      info: null,
      copied: false,
      showDetails: false,
    });
  };

  private handleReload = (): void => {
    window.location.reload();
  };

  private handleCopyDiagnostics = async (): Promise<void> => {
    const diagnostics = [
      `=== Backdit Client Crash Diagnostics ===`,
      `Timestamp: ${new Date().toISOString()}`,
      `Route: ${window.location.hash || '#/'}`,
      `User Agent: ${navigator.userAgent}`,
      `Error Name: ${this.state.error?.name ?? 'Unknown'}`,
      `Error Message: ${this.state.error?.message ?? 'No message'}`,
      `Error Stack:\n${this.state.error?.stack ?? 'No stack available'}`,
      `Component Stack:\n${this.state.info?.componentStack ?? 'No component stack'}`,
    ].join('\n\n');

    try {
      await navigator.clipboard.writeText(diagnostics);
      this.setState({ copied: true });
      setTimeout(() => this.setState({ copied: false }), 2500);
    } catch (err) {
      console.warn('Failed to copy diagnostics to clipboard:', err);
    }
  };

  render(): ReactNode {
    if (!this.state.hasError) {
      return this.props.children;
    }

    const { error, info, copied, showDetails } = this.state;

    return (
      <div
        className="min-h-screen flex items-center justify-center p-6 bg-[var(--bg-primary)]"
        role="alert"
        aria-live="assertive"
      >
        <div className="card p-8 max-w-2xl w-full border border-[var(--border-color)] bg-[var(--bg-secondary)] shadow-xl">
          <div className="flex items-center gap-3 mb-4">
            <span
              className="flex items-center justify-center w-10 h-10 rounded-full bg-[var(--accent-danger-dim,#451a1a)] text-[var(--accent-danger,#ef4444)] font-bold text-xl"
              aria-hidden="true"
            >
              !
            </span>
            <div>
              <h1 className="text-lg font-semibold text-[var(--text-primary)]">
                Application Rendering Error
              </h1>
              <p className="text-xs text-[var(--text-muted)]">
                An unexpected failure interrupted interface rendering.
              </p>
            </div>
          </div>

          <div className="p-4 rounded bg-[var(--bg-tertiary,#18181b)] border border-[var(--border-subtle,#27272a)] text-sm mb-6">
            <div className="mono font-semibold text-[var(--accent-danger,#ef4444)] break-words">
              {error?.name || 'Error'}: {error?.message || 'Unknown error occurred'}
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-3 mb-4">
            <button
              type="button"
              onClick={this.handleReset}
              className="btn btn-primary px-4 py-2 text-sm font-medium focus-visible:ring-2 focus-visible:outline-none"
              aria-label="Reset to Dashboard"
            >
              Reset to Dashboard
            </button>
            <button
              type="button"
              onClick={this.handleReload}
              className="btn btn-secondary px-4 py-2 text-sm font-medium focus-visible:ring-2 focus-visible:outline-none"
              aria-label="Reload Application"
            >
              Reload Application
            </button>
            <button
              type="button"
              onClick={this.handleCopyDiagnostics}
              className="btn btn-secondary px-4 py-2 text-sm font-medium focus-visible:ring-2 focus-visible:outline-none"
              aria-label="Copy crash diagnostics to clipboard"
            >
              {copied ? '✓ Copied Diagnostics' : 'Copy Diagnostics'}
            </button>
            <button
              type="button"
              onClick={() => this.setState({ showDetails: !showDetails })}
              className="text-xs text-[var(--text-muted)] hover:text-[var(--text-primary)] underline ml-auto"
              aria-expanded={showDetails}
              aria-controls="crash-details"
            >
              {showDetails ? 'Hide Stack Trace' : 'View Stack Trace'}
            </button>
          </div>

          {showDetails && (
            <div
              id="crash-details"
              className="mt-4 p-4 rounded bg-black/40 border border-[var(--border-subtle,#27272a)] text-xs mono overflow-x-auto max-h-64 text-[var(--text-muted)]"
            >
              <div className="font-semibold text-[var(--text-secondary)] mb-1">Stack Trace:</div>
              <pre className="whitespace-pre-wrap">{error?.stack || 'No JavaScript stack trace'}</pre>
              {info?.componentStack && (
                <>
                  <div className="font-semibold text-[var(--text-secondary)] mt-3 mb-1">
                    Component Hierarchy:
                  </div>
                  <pre className="whitespace-pre-wrap">{info.componentStack}</pre>
                </>
              )}
            </div>
          )}
        </div>
      </div>
    );
  }
}
