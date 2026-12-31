import type { MutableRefObject } from 'react';
import type { DiscoverRecoveryResponse } from '../../hooks/api';
import { InfoTooltip } from '../InfoTooltip';
import { formatDiscoveredCapsuleBanner } from '../../utils/initWizard';
import { parseMnemonicPaste, type MnemonicValidationSummary } from '../../utils/bip39Parse';

interface RestoreMnemonicStepProps {
  recoveryMnemonic: string[];
  setRecoveryMnemonic: React.Dispatch<React.SetStateAction<string[]>>;
  recoverySummary: MnemonicValidationSummary;
  discoveryChecked: boolean;
  setDiscoveryChecked: (val: boolean) => void;
  discoveredCapsule: DiscoverRecoveryResponse | null;
  setDiscoveredCapsule: (val: DiscoverRecoveryResponse | null) => void;
  focusedSlot: number;
  setFocusedSlot: (slot: number) => void;
  slotRefs: MutableRefObject<Array<HTMLInputElement | null>>;
  suggestions: string[];
  handlePasteIntoSlots: (rawText: string, startSlot: number) => void;
  bootnodesText: string;
  setBootnodesText: (val: string) => void;
  hasDefaultBootnodes: boolean;
  onRecheckDiscovery: () => void;
  loading: boolean;
}

export function RestoreMnemonicStep({
  recoveryMnemonic,
  setRecoveryMnemonic,
  recoverySummary,
  discoveryChecked,
  setDiscoveryChecked,
  discoveredCapsule,
  setDiscoveredCapsule,
  focusedSlot,
  setFocusedSlot,
  slotRefs,
  suggestions,
  handlePasteIntoSlots,
  bootnodesText,
  setBootnodesText,
  hasDefaultBootnodes,
  onRecheckDiscovery,
  loading,
}: RestoreMnemonicStepProps) {
  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between flex-wrap gap-2">
        <p className="text-sm text-[var(--text-secondary)]">
          Paste your entire 24-word phrase into any slot (numbered lists accepted) or type word-by-word.
        </p>
        <div className="flex items-center gap-2">
          <span
            className={`badge ${
              recoverySummary.isCompleteAndValid
                ? 'badge-success'
                : recoverySummary.invalidIndices.length > 0
                  ? 'badge-danger'
                  : 'badge-neutral'
            }`}
          >
            {recoverySummary.validCount} / 24 valid
          </span>
          <button
            type="button"
            onClick={() => {
              setRecoveryMnemonic(Array(24).fill(''));
              setDiscoveryChecked(false);
              setDiscoveredCapsule(null);
              setFocusedSlot(0);
              slotRefs.current[0]?.focus();
            }}
            className="btn btn-ghost text-xs px-2 py-1"
          >
            Clear All
          </button>
        </div>
      </div>

      <div className="grid grid-cols-2 sm:grid-cols-3 md:grid-cols-4 gap-2 p-3.5 bg-[var(--bg-elevated)] rounded-xl border border-[var(--border-subtle)]">
        {recoveryMnemonic.map((word, slotIndex) => ({ slot: slotIndex + 1, i: slotIndex, word })).map(({ slot, i, word }) => {
          const slotStatus = recoverySummary.statuses[i];
          const borderStyle =
            slotStatus === 'valid'
              ? 'border-[var(--accent-primary)]/60'
              : slotStatus === 'invalid'
                ? 'border-[var(--accent-danger)] bg-[var(--accent-danger)]/5'
                : '';
          return (
            <div key={`restore-slot-${slot}`} className="relative flex items-center gap-1.5">
              <span className="text-[11px] text-[var(--text-muted)] mono w-5 text-right shrink-0">
                {i + 1}.
              </span>
              <input
                ref={(el) => {
                  slotRefs.current[i] = el;
                }}
                type="text"
                value={word}
                spellCheck={false}
                autoCapitalize="none"
                autoCorrect="off"
                aria-label={`Recovery word ${i + 1}`}
                onFocus={() => setFocusedSlot(i)}
                onPaste={(e) => {
                  const pasted = e.clipboardData.getData('text');
                  const words = parseMnemonicPaste(pasted);
                  if (words.length > 1) {
                    e.preventDefault();
                    handlePasteIntoSlots(pasted, i);
                  }
                }}
                onKeyDown={(e) => {
                  if ((e.key === ' ' || e.key === 'Enter') && word.trim()) {
                    e.preventDefault();
                    if (i < 23) slotRefs.current[i + 1]?.focus();
                  } else if (e.key === 'Backspace' && !word && i > 0) {
                    e.preventDefault();
                    slotRefs.current[i - 1]?.focus();
                  }
                }}
                onChange={(e) => {
                  const val = e.target.value;
                  if (/\s/.test(val.trim()) && val.trim().split(/\s+/).length > 1) {
                    handlePasteIntoSlots(val, i);
                    return;
                  }
                  const clean = val.replace(/\s+/g, '').toLowerCase();
                  setDiscoveryChecked(false);
                  setDiscoveredCapsule(null);
                  setRecoveryMnemonic((prev) => {
                    const next = [...prev];
                    next[i] = clean;
                    return next;
                  });
                }}
                placeholder="word"
                className={`input input-mono text-xs py-1.5 px-2 flex-1 ${borderStyle}`}
              />
            </div>
          );
        })}
      </div>

      {suggestions.length > 0 && (
        <div className="flex items-center gap-2 flex-wrap text-xs">
          <span className="text-[var(--accent-warning)] font-medium">
            Slot #{focusedSlot + 1} isn’t a BIP-39 word. Suggestions:
          </span>
          {suggestions.map((suggestion) => (
            <button
              key={suggestion}
              type="button"
              onClick={() => {
                setDiscoveryChecked(false);
                setDiscoveredCapsule(null);
                setRecoveryMnemonic((prev) => {
                  const next = [...prev];
                  next[focusedSlot] = suggestion;
                  return next;
                });
                if (focusedSlot < 23) {
                  slotRefs.current[focusedSlot + 1]?.focus();
                }
              }}
              className="badge badge-info hover:opacity-80 cursor-pointer"
            >
              {suggestion}
            </button>
          ))}
        </div>
      )}

      {recoverySummary.invalidIndices.length > 0 && suggestions.length === 0 && (
        <p className="text-xs text-[var(--accent-danger)]">
          Word{recoverySummary.invalidIndices.length > 1 ? 's' : ''}{' '}
          {recoverySummary.invalidIndices.map((idx) => `#${idx + 1}`).join(', ')}{' '}
          not found in the BIP-39 English wordlist.
        </p>
      )}

      {(!hasDefaultBootnodes || !bootnodesText.trim() || (discoveryChecked && discoveredCapsule && !discoveredCapsule.found)) && (
        <div className="p-3.5 bg-[var(--bg-elevated)] border border-[var(--border-subtle)] rounded-xl space-y-2">
          <div className="flex items-center justify-between gap-2 flex-wrap">
            <span className="text-xs font-medium text-[var(--text-primary)] inline-flex items-center gap-1.5">
              Bootnode Multiaddress(es)
              <InfoTooltip
                label="Restore Bootnode"
                text="Enter one or more peer multiaddresses (ending with /p2p/<PeerId>) so the wizard can reach the DHT and locate your Recovery Capsule before finalizing restore."
              />
            </span>
            {discoveryChecked && (
              <button
                type="button"
                disabled={loading || !recoverySummary.isCompleteAndValid}
                onClick={onRecheckDiscovery}
                className="btn btn-secondary text-xs px-2.5 py-1"
              >
                {loading ? 'Checking...' : 'Check Bootnode'}
              </button>
            )}
          </div>
          <textarea
            rows={2}
            value={bootnodesText}
            onChange={(e) => {
              setBootnodesText(e.target.value);
              setDiscoveryChecked(false);
              setDiscoveredCapsule(null);
            }}
            placeholder="/ip4/203.0.113.10/tcp/9010/p2p/12D3KooW..."
            spellCheck={false}
            className="input input-mono text-xs w-full resize-y"
          />
        </div>
      )}

      {discoveryChecked && discoveredCapsule && (
        discoveredCapsule.found ? (
          <div className="p-3.5 bg-[var(--accent-primary-tint)] border border-[var(--accent-primary)]/40 rounded-xl space-y-1.5">
            <div className="flex items-center justify-between gap-2">
              <span className="text-sm font-semibold text-[var(--accent-primary)] inline-flex items-center gap-1">
                {formatDiscoveredCapsuleBanner(discoveredCapsule)}
                <InfoTooltip
                  label="Restore Capsule Confirmation"
                  text="Shows the highest confirmed sequence number, last publish timestamp, and how many peer hosts attested to your encrypted Root Index and 2 MiB catalog segments."
                />
              </span>
              <button
                type="button"
                disabled={loading}
                onClick={onRecheckDiscovery}
                className="btn btn-ghost text-xs px-2 py-0.5"
              >
                Re-check
              </button>
            </div>
            <p className="text-xs text-[var(--text-secondary)]">
              Verify the capsule sequence and publish date look current before finalizing metadata hydration.
            </p>
          </div>
        ) : (
          <div className="p-3.5 bg-[var(--accent-warning)]/10 border border-[var(--accent-warning)]/30 rounded-xl space-y-1.5">
            <div className="flex items-center justify-between gap-2">
              <span className="text-sm font-semibold text-[var(--accent-warning)]">
                No prior Recovery Capsule found on reachable peers yet
              </span>
              <button
                type="button"
                disabled={loading}
                onClick={onRecheckDiscovery}
                className="btn btn-ghost text-xs px-2 py-0.5"
              >
                Re-check
              </button>
            </div>
            <p className="text-xs text-[var(--text-secondary)]">
              {discoveredCapsule.reason ||
                'You can still finalize account recovery now; the daemon will automatically retry metadata sync once connected.'}
            </p>
          </div>
        )
      )}
    </div>
  );
}

interface GeneratedMnemonicStepProps {
  mnemonic: string[];
  wordsHidden: boolean;
  setWordsHidden: React.Dispatch<React.SetStateAction<boolean>>;
  copyCountdown: number;
  handleCopyAllWords: () => void;
  handleDownloadRecoveryTxt: () => void;
  confirmed: boolean;
  setConfirmed: (val: boolean) => void;
}

export function GeneratedMnemonicStep({
  mnemonic,
  wordsHidden,
  setWordsHidden,
  copyCountdown,
  handleCopyAllWords,
  handleDownloadRecoveryTxt,
  confirmed,
  setConfirmed,
}: GeneratedMnemonicStepProps) {
  return (
    <div className="space-y-4">
      <div className="p-3.5 bg-[var(--accent-danger)]/10 border border-[var(--accent-danger)]/30 rounded-xl flex items-center justify-between gap-3 flex-wrap">
        <div>
          <p className="text-[var(--accent-danger)] font-semibold text-sm">
            Save These 24 Recovery Words Now
          </p>
          <p className="text-xs text-[var(--text-secondary)]">
            This screen is shown once during account creation.
          </p>
        </div>
        <button
          type="button"
          onClick={() => setWordsHidden((h) => !h)}
          className="btn btn-secondary text-xs"
        >
          {wordsHidden ? 'Reveal Words' : 'Hide Words'}
        </button>
      </div>

      <div className="grid grid-cols-2 sm:grid-cols-3 md:grid-cols-4 gap-2 p-3.5 bg-[var(--bg-elevated)] rounded-xl border border-[var(--border-subtle)]">
        {mnemonic.map((word, slotIndex) => ({ slot: slotIndex + 1, word })).map(({ slot, word }) => (
          <div
            key={`gen-slot-${slot}`}
            className="flex items-center gap-2 py-1.5 px-2.5 bg-[var(--bg-surface)] border border-[var(--border-subtle)] rounded-md"
          >
            <span className="text-[11px] text-[var(--text-muted)] mono w-5 text-right shrink-0">
              {String(slot).padStart(2, '0')}.
            </span>
            <span
              className={`mono text-sm font-medium text-[var(--text-primary)] select-all ${
                wordsHidden ? 'blur-[5px]' : ''
              }`}
            >
              {word}
            </span>
          </div>
        ))}
      </div>

      <div className="flex flex-wrap gap-2">
        <button type="button" onClick={handleCopyAllWords} className="btn btn-secondary text-xs">
          {copyCountdown > 0 ? `Copied · Auto-clearing in ${copyCountdown}s` : 'Copy All Words'}
        </button>
        <button type="button" onClick={handleDownloadRecoveryTxt} className="btn btn-secondary text-xs">
          Download Recovery Backup (.txt)
        </button>
        <button type="button" onClick={() => window.print()} className="btn btn-secondary text-xs">
          Print Sheet
        </button>
      </div>

      <label className="flex items-center gap-3 p-3.5 bg-[var(--bg-elevated)] border border-[var(--border-subtle)] rounded-xl cursor-pointer hover:border-[var(--border-default)] transition-colors">
        <input
          type="checkbox"
          checked={confirmed}
          onChange={(e) => setConfirmed(e.target.checked)}
          className="checkbox"
        />
        <span className="text-sm font-medium">
          I have securely backed up all 24 recovery words
        </span>
      </label>
    </div>
  );
}
