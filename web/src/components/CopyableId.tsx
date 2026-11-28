import { useState } from 'react';
import { middleEllipsis } from '../utils/formatters';

interface CopyableIdProps {
  value: string;
  head?: number;
  tail?: number;
  className?: string;
}

export function CopyableId({ value, head = 8, tail = 8, className = '' }: CopyableIdProps) {
  const [copied, setCopied] = useState(false);

  const handleCopy = async (e: React.MouseEvent) => {
    e.stopPropagation();
    if (!value) return;
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    } catch {
      // Clipboard may be unavailable in restricted contexts
    }
  };

  return (
    <span className={`inline-flex items-center gap-1.5 max-w-full ${className}`}>
      <code
        className="mono text-xs whitespace-nowrap text-[var(--text-primary)] select-all"
        title={value}
      >
        {middleEllipsis(value, head, tail)}
      </code>
      <button
        type="button"
        onClick={handleCopy}
        className="px-1.5 py-0.5 text-[10px] mono rounded border border-[var(--border-subtle)] bg-[var(--bg-secondary)] hover:border-[var(--border-focus)] text-[var(--text-secondary)] hover:text-[var(--text-primary)] whitespace-nowrap transition-colors focus-visible:ring-2 focus-visible:outline-none"
        title={copied ? 'Copied!' : `Copy full ID: ${value}`}
        aria-label={copied ? 'Copied ID to clipboard' : `Copy ${value}`}
      >
        {copied ? 'Copied' : 'Copy'}
      </button>
    </span>
  );
}
