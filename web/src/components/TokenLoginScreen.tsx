import { useState } from 'react';
import { authenticateBrowserSession, normalizeApiError } from '../hooks/api';
import { BrandMark } from './BrandMark';

interface TokenLoginScreenProps {
  initialError?: string | null;
  onAuthenticated: (initialized: boolean) => void;
}

export function TokenLoginScreen({ initialError, onAuthenticated }: TokenLoginScreenProps) {
  const [token, setToken] = useState('');
  const [showToken, setShowToken] = useState(false);
  const [rememberToken, setRememberToken] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(initialError ?? null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const clean = token.trim();
    if (!clean) {
      setError('Paste your node API token to continue.');
      return;
    }

    setSubmitting(true);
    setError(null);
    try {
      const status = await authenticateBrowserSession(clean, rememberToken);
      onAuthenticated(status.initialized);
    } catch (err) {
      const norm = normalizeApiError(err);
      if (norm.code === 'authentication_required') {
        setError('Invalid or rejected API token. Verify the value from your api_token or init_token file and try again.');
      } else {
        setError(norm.message);
      }
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen flex items-center justify-center p-6 bg-[var(--bg-canvas)]">
      <div className="card max-w-md w-full p-7 space-y-5 fade-in">
        <div className="flex items-center gap-3">
          <BrandMark size={40} />
          <div>
            <h1 className="text-lg font-semibold">Backdit</h1>
            <p className="text-xs text-[var(--text-secondary)]">
              Double-click Backdit (or run <code className="mono">backdit web</code>) to reconnect automatically, or paste the token from <code className="mono">&lt;config_dir&gt;/api_token</code>.
            </p>
          </div>
        </div>

        <form onSubmit={handleSubmit} className="space-y-4">
          <div className="space-y-1.5">
            <label htmlFor="api-token-input" className="block text-sm font-medium text-[var(--text-primary)]">
              Node API Token
            </label>
            <div className="flex gap-2">
              <input
                id="api-token-input"
                type={showToken ? 'text' : 'password'}
                value={token}
                onChange={(e) => setToken(e.target.value)}
                placeholder="Paste api_token or init_token…"
                className="input input-mono text-sm flex-1"
                autoComplete="current-password"
                autoFocus
              />
              <button
                type="button"
                onClick={() => setShowToken((s) => !s)}
                className="btn btn-secondary px-3 text-xs shrink-0"
              >
                {showToken ? 'Hide' : 'Show'}
              </button>
            </div>
          </div>

          <label className="flex items-center gap-2.5 text-sm text-[var(--text-secondary)] cursor-pointer">
            <input
              type="checkbox"
              className="checkbox"
              checked={rememberToken}
              onChange={(e) => setRememberToken(e.target.checked)}
            />
            <span>Remember token in this browser (localStorage)</span>
          </label>

          {error && (
            <div
              role="alert"
              className="p-3 rounded-lg bg-[var(--accent-danger)]/10 border border-[var(--accent-danger)]/30 text-xs text-[var(--accent-danger)]"
            >
              {error}
            </div>
          )}

          <button
            type="submit"
            disabled={submitting || !token.trim()}
            className="btn btn-primary w-full py-2.5"
          >
            {submitting ? 'Verifying token…' : 'Sign In to Node'}
          </button>
        </form>

        <div className="pt-3 border-t border-[var(--border-subtle)] space-y-2 text-xs text-[var(--text-secondary)]">
          <p className="font-medium text-[var(--text-primary)]">Where to find your token:</p>
          <div className="p-2.5 rounded-md bg-[var(--bg-elevated)] border border-[var(--border-subtle)] mono text-[11px] space-y-1 overflow-x-auto">
            <div>Portable: &lt;backdit-folder&gt;/config/api_token</div>
            <div>Docker:   docker exec backdit-node cat /data/api_token</div>
            <div className="text-[var(--text-muted)]">System:   %APPDATA%\backdit\api_token or ~/.config/backdit/api_token</div>
          </div>
          <p className="text-[11px] text-[var(--text-muted)]">
            By default your token stays in this browser tab only and clears when closed.
          </p>
        </div>
      </div>
    </div>
  );
}
