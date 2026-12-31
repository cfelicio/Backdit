import { createPortal } from 'react-dom';
import { useCallback, useEffect, useId, useLayoutEffect, useRef, useState } from 'react';

interface InfoTooltipProps {
  text: string;
  label?: string;
}

interface TooltipCoords {
  left: number;
  top: number;
  placement: 'top' | 'bottom';
}

/**
 * Accessible plain-English tooltip trigger for operator stats and settings.
 * Renders via a portal with fixed viewport positioning so parent overflow containers
 * (tables, drawers, scroll panels) never clip the tooltip.
 */
export function InfoTooltip({ text, label = 'More information' }: InfoTooltipProps) {
  const [open, setOpen] = useState(false);
  const [coords, setCoords] = useState<TooltipCoords | null>(null);
  const triggerRef = useRef<HTMLButtonElement | null>(null);
  const tooltipRef = useRef<HTMLSpanElement | null>(null);
  const tooltipId = useId();

  const updatePosition = useCallback(() => {
    const btn = triggerRef.current;
    if (!btn || typeof window === 'undefined') return;
    const rect = btn.getBoundingClientRect();
    const gap = 8;
    const margin = 12;
    const tipWidth = tooltipRef.current?.offsetWidth ?? Math.min(288, window.innerWidth - margin * 2);
    const tipHeight = tooltipRef.current?.offsetHeight ?? 96;

    const placeBelow = rect.top < tipHeight + gap + margin && window.innerHeight - rect.bottom > rect.top;
    const placement: 'top' | 'bottom' = placeBelow ? 'bottom' : 'top';
    const rawTop = placement === 'bottom' ? rect.bottom + gap : rect.top - tipHeight - gap;
    const top = Math.max(margin, Math.min(rawTop, window.innerHeight - tipHeight - margin));

    const centerLeft = rect.left + rect.width / 2 - tipWidth / 2;
    const left = Math.max(margin, Math.min(centerLeft, window.innerWidth - tipWidth - margin));

    setCoords({ left, top, placement });
  }, []);

  useLayoutEffect(() => {
    void text;
    if (!open) {
      setCoords(null);
      return;
    }
    updatePosition();
  }, [open, text, updatePosition]);

  useEffect(() => {
    if (!open) return;
    const handleReposition = () => updatePosition();
    window.addEventListener('scroll', handleReposition, true);
    window.addEventListener('resize', handleReposition);
    return () => {
      window.removeEventListener('scroll', handleReposition, true);
      window.removeEventListener('resize', handleReposition);
    };
  }, [open, updatePosition]);

  return (
    <span
      className="relative inline-flex items-center align-middle ml-1"
      onMouseEnter={() => setOpen(true)}
      onMouseLeave={() => setOpen(false)}
    >
      <button
        ref={triggerRef}
        type="button"
        aria-label={label}
        aria-describedby={open ? tooltipId : undefined}
        aria-expanded={open}
        onClick={(e) => {
          e.preventDefault();
          e.stopPropagation();
          setOpen((prev) => !prev);
        }}
        onFocus={() => setOpen(true)}
        onBlur={() => setOpen(false)}
        onKeyDown={(e) => {
          if (e.key === 'Escape') {
            setOpen(false);
          }
        }}
        className="inline-flex items-center justify-center w-6 h-6 sm:w-4 sm:h-4 rounded-full text-[10px] font-semibold leading-none border border-[var(--border-default)] text-[var(--text-muted)] hover:text-[var(--accent-primary)] hover:border-[var(--accent-primary)] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent-primary)] transition-colors cursor-help"
      >
        ?
      </button>
      {open &&
        typeof document !== 'undefined' &&
        createPortal(
          <span
            ref={tooltipRef}
            id={tooltipId}
            role="tooltip"
            style={
              coords
                ? { left: `${coords.left}px`, top: `${coords.top}px` }
                : { left: '-9999px', top: '-9999px' }
            }
            className="fixed z-[100] w-64 sm:w-72 max-w-[calc(100vw-24px)] p-2.5 rounded-lg bg-[var(--bg-surface)] border border-[var(--border-default)] shadow-xl text-[11px] leading-relaxed font-normal normal-case tracking-normal text-[var(--text-secondary)] pointer-events-none text-left"
          >
            {text}
          </span>,
          document.body
        )}
    </span>
  );
}
