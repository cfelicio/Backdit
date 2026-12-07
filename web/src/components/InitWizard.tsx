import { useEffect, useRef, useState } from 'react';
import {
  normalizeApiError,
  api,
  type CheckStorageResponse,
  type DiscoverRecoveryResponse,
  type DiskInfoResponse,
  type InitResponse,
} from '../hooks/api';
import { capabilities, clearStoredBrowserToken, storeBrowserToken } from '../lib/platform';
import { FolderPickerModal } from './FolderPickerModal';
import { BrandMark } from './BrandMark';
import { PaperRecoverySheet } from './init/PaperRecoverySheet';
import { GeneratedMnemonicStep, RestoreMnemonicStep } from './init/RecoveryWordsStep';
import { NetworkStorageStep, StorageQuotaStep } from './init/StorageSteps';
import {
  buildInitPayload,
  defaultChunksDirForDataDir,
  parseBootnodeInput,
  validateNetworkStorageStep,
} from '../utils/initWizard';
import {
  parseMnemonicPaste,
  suggestBip39Words,
  validateMnemonicSlots,
} from '../utils/bip39Parse';

interface WizardStep {
  title: string;
}

const STEPS: WizardStep[] = [
  { title: 'Welcome' },
  { title: 'Network Storage' },
  { title: 'Storage Quota' },
  { title: 'Recovery Words' },
  { title: 'Complete' },
];

interface InitWizardProps {
  onComplete: () => void;
  onChangeToken?: () => void;
}

export function InitWizard({ onComplete, onChangeToken }: InitWizardProps) {
  const [step, setStep] = useState(0);
  const [isRecoveryMode, setIsRecoveryMode] = useState(false);
  const [recoveryMnemonic, setRecoveryMnemonic] = useState<string[]>(Array(24).fill(''));
  const [discoveryChecked, setDiscoveryChecked] = useState(false);
  const [discoveredCapsule, setDiscoveredCapsule] = useState<DiscoverRecoveryResponse | null>(null);
  const [focusedSlot, setFocusedSlot] = useState<number>(0);
  const slotRefs = useRef<Array<HTMLInputElement | null>>([]);
  const [dataDir, setDataDir] = useState('');
  const [chunksDir, setChunksDir] = useState('');
  const [configDir, setConfigDir] = useState('');
  const [logsDir, setLogsDir] = useState('');
  const [portableMode, setPortableMode] = useState(false);
  const [isContainer, setIsContainer] = useState(false);
  const [bootnodesText, setBootnodesText] = useState('');
  const [hasDefaultBootnodes, setHasDefaultBootnodes] = useState(false);
  const [storageCheck, setStorageCheck] = useState<CheckStorageResponse | null>(null);
  const [checkingStorage, setCheckingStorage] = useState(false);
  const [chunksDirAuto, setChunksDirAuto] = useState(true);
  const [pickerTarget, setPickerTarget] = useState<'data' | 'chunks' | null>(null);
  const [quotaGB, setQuotaGB] = useState<string>('50');
  const [maxQuotaGB, setMaxQuotaGB] = useState(500);
  const [mnemonic, setMnemonic] = useState<string[]>([]);
  const [peerId, setPeerId] = useState('');
  const [wordsHidden, setWordsHidden] = useState(false);
  const [copyCountdown, setCopyCountdown] = useState<number>(0);
  const copiedTextRef = useRef<string>('');
  const [confirmed, setConfirmed] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [apiReady, setApiReady] = useState(false);
  const [autostartSupported, setAutostartSupported] = useState(false);
  const [enableAutoStart, setEnableAutoStart] = useState(false);
  const [autostartExecutablePath, setAutostartExecutablePath] = useState('');
  const [autostartTempWarning, setAutostartTempWarning] = useState<string | null>(null);
  const [autoStartStatus, setAutoStartStatus] = useState<'pending' | 'success' | 'error'>('pending');
  const [autoStartError, setAutoStartError] = useState<string | null>(null);
  const [retryCount, setRetryCount] = useState(0);
  const [diskInfoError, setDiskInfoError] = useState<string | null>(null);

  useEffect(() => {
    void checkApiReady();
  }, []);

  useEffect(() => {
    if (chunksDirAuto && dataDir) {
      setChunksDir(defaultChunksDirForDataDir(dataDir));
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [dataDir]);

  useEffect(() => {
    if (!apiReady || step !== 1) return;
    const validation = validateNetworkStorageStep(dataDir, chunksDir);
    if (!validation.valid) {
      setStorageCheck(null);
      return;
    }
    let cancelled = false;
    setCheckingStorage(true);
    const timer = window.setTimeout(() => {
      void api
        .checkStoragePaths(dataDir, chunksDir)
        .then((res) => {
          if (!cancelled) setStorageCheck(res);
        })
        .catch(() => {
          if (!cancelled) setStorageCheck(null);
        })
        .finally(() => {
          if (!cancelled) setCheckingStorage(false);
        });
    }, 250);
    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [apiReady, step, dataDir, chunksDir]);

  // Auto-clear clipboard countdown for 60s after clicking Copy All
  useEffect(() => {
    if (copyCountdown <= 0) return;
    const timer = window.setInterval(() => {
      setCopyCountdown((prev) => {
        if (prev <= 1) {
          if (navigator.clipboard && copiedTextRef.current) {
            navigator.clipboard.readText?.().then((cur) => {
              if (cur === copiedTextRef.current) {
                return navigator.clipboard.writeText('');
              }
            }).catch(() => {
              void navigator.clipboard.writeText('').catch(() => {});
            });
          }
          copiedTextRef.current = '';
          return 0;
        }
        return prev - 1;
      });
    }, 1000);
    return () => window.clearInterval(timer);
  }, [copyCountdown]);

  const checkApiReady = async () => {
    const maxRetries = 10;
    const retryDelay = 1000;

    for (let i = 0; i < maxRetries; i++) {
      try {
        const info: DiskInfoResponse = await api.getDiskInfo();

        if (info.error || info.available_gb === null) {
          setDiskInfoError(
            info.error
              ? normalizeApiError(info.error).message
              : 'Could not determine available disk space'
          );
          setMaxQuotaGB(1000);
          setQuotaGB('50');
        } else {
          const maxGb = Math.max(1, Math.floor(info.available_gb) - 1);
          setMaxQuotaGB(maxGb);
          setQuotaGB(
            Math.min(maxGb, Math.max(1, Math.min(50, Math.floor(info.available_gb / 4)))).toString()
          );
          setDiskInfoError(null);
        }

        if (info.default_data_dir) {
          setDataDir((prev) => prev || info.default_data_dir!);
          setChunksDir((prev) => prev || defaultChunksDirForDataDir(info.default_data_dir!));
          setChunksDirAuto(true);
        }
        if (info.config_dir) setConfigDir(info.config_dir);
        if (info.logs_dir) setLogsDir(info.logs_dir);
        setPortableMode(Boolean(info.portable_mode));
        setIsContainer(Boolean(info.is_container));
        if (info.default_bootnodes && info.default_bootnodes.length > 0) {
          setBootnodesText((prev) => prev || info.default_bootnodes!.join('\n'));
        }
        setHasDefaultBootnodes(Boolean(info.has_default_bootnodes));
        if (info.default_data_has_existing_state) {
          setStorageCheck({
            fresh: false,
            chunks_inside_data: true,
            reason:
              'Selected Node Data or Hosted Shards folder already contains Backdit data or shard files from an earlier node. Choose a new empty folder (or clear the old folder) before continuing.',
          });
        }

        try {
          const auto = await api.getAutostart();
          setAutostartSupported(Boolean(auto.supported));
          setEnableAutoStart(Boolean(auto.enabled));
          setAutostartExecutablePath(auto.executable_path ?? '');
          setAutostartTempWarning(auto.temporary_location_warning ?? null);
        } catch {
          setAutostartSupported(false);
          setEnableAutoStart(false);
          setAutostartExecutablePath('');
          setAutostartTempWarning(null);
        }

        setApiReady(true);
        return;
      } catch {
        setRetryCount(i + 1);
        await new Promise((resolve) => setTimeout(resolve, retryDelay));
      }
    }
    setError('Unable to connect to daemon');
  };

  const quotaNum = parseInt(quotaGB, 10) || 0;
  const userStorageGB = Math.floor(quotaNum / 2);

  const handleBrowseDataDir = () => {
    if (!capabilities.canBrowseLocalFolders) return;
    setPickerTarget('data');
  };

  const handleBrowseChunksDir = () => {
    if (!capabilities.canBrowseLocalFolders) return;
    setPickerTarget('chunks');
  };

  const validateQuota = (value: string): boolean => {
    const num = parseInt(value, 10);
    return !isNaN(num) && num >= 1 && num <= maxQuotaGB;
  };

  const storageValidation = validateNetworkStorageStep(dataDir, chunksDir);
  const recoverySummary = validateMnemonicSlots(recoveryMnemonic);

  const canAdvanceStep = (): boolean => {
    if (loading) return false;
    if (step === 1) {
      if (!storageValidation.valid || checkingStorage) return false;
      if (storageCheck && !storageCheck.fresh) return false;
      return true;
    }
    if (step === 2) return validateQuota(quotaGB);
    if (step === 3 && isRecoveryMode) return recoverySummary.isCompleteAndValid;
    if (step === 3 && !isRecoveryMode && mnemonic.length > 0 && !confirmed) return false;
    return true;
  };

  const formatSetupError = (err: unknown, fallback: string): string => {
    const normalized = normalizeApiError(err);
    if (normalized.details && normalized.message.endsWith(normalized.details)) {
      const title = normalized.message
        .slice(0, normalized.message.length - normalized.details.length)
        .trim();
      return title ? `${title}: ${normalized.details}` : normalized.details;
    }
    return normalized.message || fallback;
  };

  const handleCopyAllWords = async () => {
    if (!mnemonic.length) return;
    const phrase = mnemonic.join(' ');
    try {
      await navigator.clipboard.writeText(phrase);
      copiedTextRef.current = phrase;
      setCopyCountdown(60);
    } catch {
      setError('Clipboard access blocked. Use Download Recovery Backup (.txt) or Print Sheet.');
    }
  };

  const handleDownloadRecoveryTxt = () => {
    if (!mnemonic.length) return;
    const content = [
      'BACKDIT ACCOUNT RECOVERY PHRASE',
      '==============================',
      `Peer ID: ${peerId}`,
      `Generated: ${new Date().toISOString()}`,
      '',
      'WARNING: Anyone with these 24 words owns your encrypted files and storage balance.',
      'Store offline cleanly. Never share with anyone.',
      '',
      ...mnemonic.map((w, i) => `${String(i + 1).padStart(2, '0')}. ${w}`),
      '',
    ].join('\n');
    const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `backdit-recovery-${peerId ? peerId.slice(0, 8) : 'backup'}.txt`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    window.setTimeout(() => URL.revokeObjectURL(url), 5000);
  };

  const handlePasteIntoSlots = (rawText: string, startSlot: number) => {
    const parsed = parseMnemonicPaste(rawText);
    if (parsed.length === 0) return;
    setError(null);
    setDiscoveryChecked(false);
    setDiscoveredCapsule(null);

    setRecoveryMnemonic((prev) => {
      const next = [...prev];
      const anchor = parsed.length >= 12 ? 0 : startSlot;
      for (let offset = 0; offset < parsed.length && anchor + offset < 24; offset++) {
        next[anchor + offset] = parsed[offset];
      }
      return next;
    });

    const targetFocus =
      parsed.length >= 12 ? Math.min(23, parsed.length - 1) : Math.min(23, startSlot + parsed.length);
    window.requestAnimationFrame(() => {
      slotRefs.current[targetFocus]?.focus();
    });
  };

  const runDiscoveryCheck = async (words: string[]) => {
    setLoading(true);
    setError(null);
    try {
      const bootnodes = parseBootnodeInput(bootnodesText);
      const discovered = await api.discoverRecoveryCapsule(words, bootnodes);
      setDiscoveredCapsule(discovered);
      setDiscoveryChecked(true);
    } catch (err) {
      setError(formatSetupError(err, 'Capsule discovery failed'));
    } finally {
      setLoading(false);
    }
  };

  const handleNext = async () => {
    if (!canAdvanceStep()) return;

    if (step === 1) {
      setLoading(true);
      setError(null);
      try {
        const res = await api.checkStoragePaths(dataDir, chunksDir);
        setStorageCheck(res);
        if (!res.fresh) {
          setError(
            res.reason ||
              'Selected folder already contains Backdit files. Choose an empty folder before continuing.'
          );
          return;
        }
      } catch (err) {
        setError(formatSetupError(err, 'Invalid storage paths'));
        return;
      } finally {
        setLoading(false);
      }
    }

    if (step === 3 && isRecoveryMode) {
      const cleanedWords = recoveryMnemonic.map((w) => w.trim().toLowerCase());
      if (cleanedWords.filter((w) => w.length > 0).length !== 24) {
        setError('Please enter all 24 recovery words.');
        return;
      }

      if (!discoveryChecked) {
        await runDiscoveryCheck(cleanedWords);
        return;
      }

      setLoading(true);
      setError(null);
      try {
        const payload = buildInitPayload({
          dataDir,
          chunksDir,
          quotaGB,
          port: 9010,
          bootnodes: bootnodesText,
        });
        const result = await api.recoverNode({
          mnemonic: cleanedWords,
          ...payload,
        });
        if (result.api_token) {
          storeBrowserToken(result.api_token, false);
        }
        setPeerId(result.peer_id);
        setStep(4);
      } catch (err) {
        setError(formatSetupError(err, 'Recovery failed'));
      } finally {
        setLoading(false);
      }
      return;
    }

    if (step === 3 && !isRecoveryMode && mnemonic.length === 0) {
      setLoading(true);
      setError(null);
      try {
        const payload = buildInitPayload({
          dataDir,
          chunksDir,
          quotaGB,
          port: 9010,
          bootnodes: bootnodesText,
        });
        const result: InitResponse = await api.initNode(payload);
        if (result.api_token) {
          storeBrowserToken(result.api_token, false);
        }
        setMnemonic(result.mnemonic);
        setPeerId(result.peer_id);
      } catch (err) {
        setError(formatSetupError(err, 'Initialization failed'));
      } finally {
        setLoading(false);
      }
      return;
    }

    if (step === 3 && mnemonic.length > 0 && confirmed) {
      setError(null);
      setStep(step + 1);
      return;
    }

    if (step === 4) {
      if (enableAutoStart && capabilities.canManageAutostart && autostartSupported && autoStartStatus !== 'error') {
        try {
          await api.setAutostart(true);
          setAutoStartStatus('success');
          setAutoStartError(null);
        } catch (err) {
          const errorMsg = err instanceof Error ? err.message : String(err);
          setAutoStartStatus('error');
          setAutoStartError(errorMsg);
          return;
        }
      }
      onComplete();
      return;
    }

    setError(null);
    setStep(step + 1);
  };

  const handleBack = () => {
    setError(null);
    if (step > 0) setStep(step - 1);
  };

  if (!apiReady && retryCount > 0) {
    return (
      <div className="min-h-screen flex items-center justify-center p-8 bg-[var(--bg-canvas)]">
        <div className="text-center card p-10 max-w-md w-full space-y-3">
          <div className="text-3xl text-[var(--accent-primary)]">◈</div>
          <h2 className="text-lg font-semibold">Starting Setup…</h2>
          <p className="text-muted text-sm mono">Connecting ({retryCount}/10)</p>
          {error && (
            <div className="mt-3 p-3 bg-[var(--accent-danger)]/10 border border-[var(--accent-danger)]/30 rounded-lg text-[var(--accent-danger)] text-sm">
              {error}
            </div>
          )}
        </div>
      </div>
    );
  }

  const activeWord = recoveryMnemonic[focusedSlot] || '';
  const activeWordStatus = recoverySummary.statuses[focusedSlot];
  const suggestions =
    activeWordStatus === 'invalid'
      ? suggestBip39Words(activeWord, 6)
      : [];

  return (
    <div className="min-h-screen flex items-center justify-center p-4 sm:p-8 bg-[var(--bg-canvas)]">
      {/* Main Interactive Setup Wizard */}
      <div className="no-print w-full max-w-2xl fade-in space-y-6">
        <div className="flex items-center justify-between px-1">
          <div className="flex items-center gap-2.5">
            <BrandMark className="w-7 h-7 shrink-0" />
            <span className="font-semibold text-sm tracking-tight">Backdit Setup</span>
          </div>
          {onChangeToken && (
            <button
              type="button"
              onClick={() => {
                clearStoredBrowserToken();
                onChangeToken();
              }}
              className="btn btn-ghost text-xs"
            >
              Switch Token
            </button>
          )}
        </div>

        {/* Stepper */}
        <div className="flex items-center justify-between px-2">
          {STEPS.map((s, i) => (
            <div key={s.title} className="flex items-center flex-1 last:flex-none">
              <div className="flex items-center gap-2">
                <div
                  className={`w-7 h-7 rounded-full flex items-center justify-center mono text-xs font-semibold transition-colors ${
                    i <= step
                      ? 'bg-[var(--accent-primary)] text-[var(--accent-primary-contrast)]'
                      : 'bg-[var(--bg-surface)] text-[var(--text-muted)] border border-[var(--border-default)]'
                  }`}
                >
                  {i < step ? '✓' : i + 1}
                </div>
                <span className="hidden md:inline text-xs font-medium text-[var(--text-secondary)]">
                  {s.title}
                </span>
              </div>
              {i < STEPS.length - 1 && (
                <div
                  className={`flex-1 h-0.5 mx-2 ${
                    i < step ? 'bg-[var(--accent-primary)]' : 'bg-[var(--border-subtle)]'
                  }`}
                />
              )}
            </div>
          ))}
        </div>

        {/* Content Card */}
        <div className="card p-6 sm:p-8 space-y-5">
          <div className="flex items-center justify-between gap-2">
            <h2 className="text-xl font-semibold">{STEPS[step].title}</h2>
            <span className="badge badge-neutral mono">
              Step {step + 1} / {STEPS.length}
            </span>
          </div>

          {/* Step 0: Welcome */}
          {step === 0 && (
            <div className="space-y-5">
              <p className="text-sm text-[var(--text-secondary)]">
                Set up a new encrypted storage identity or restore an existing node from its 24-word BIP-39 recovery phrase.
              </p>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <button
                  type="button"
                  onClick={() => setIsRecoveryMode(false)}
                  className={`p-4 rounded-xl border-2 text-left transition-all ${
                    !isRecoveryMode
                      ? 'border-[var(--accent-primary)] bg-[var(--accent-primary-tint)]'
                      : 'border-[var(--border-subtle)] hover:border-[var(--border-default)]'
                  }`}
                >
                  <p className="font-semibold text-[var(--text-primary)] mb-1">Create New Identity</p>
                  <p className="text-xs text-[var(--text-secondary)]">
                    Generate a fresh 24-word recovery phrase for this node
                  </p>
                </button>
                <button
                  type="button"
                  onClick={() => setIsRecoveryMode(true)}
                  className={`p-4 rounded-xl border-2 text-left transition-all ${
                    isRecoveryMode
                      ? 'border-[var(--accent-primary)] bg-[var(--accent-primary-tint)]'
                      : 'border-[var(--border-subtle)] hover:border-[var(--border-default)]'
                  }`}
                >
                  <p className="font-semibold text-[var(--text-primary)] mb-1">Restore Existing Account</p>
                  <p className="text-xs text-[var(--text-secondary)]">
                    Smart-paste or type your 24 recovery words
                  </p>
                </button>
              </div>
            </div>
          )}

          {/* Step 1: Network Storage */}
          {step === 1 && (
            <NetworkStorageStep
              configDir={configDir}
              logsDir={logsDir}
              portableMode={portableMode}
              isContainer={isContainer}
              dataDir={dataDir}
              setDataDir={setDataDir}
              chunksDir={chunksDir}
              setChunksDir={setChunksDir}
              setChunksDirAuto={setChunksDirAuto}
              onBrowseDataDir={handleBrowseDataDir}
              onBrowseChunksDir={handleBrowseChunksDir}
              storageValidation={storageValidation}
              storageCheck={storageCheck}
              checkingStorage={checkingStorage}
              bootnodesText={bootnodesText}
              setBootnodesText={setBootnodesText}
              hasDefaultBootnodes={hasDefaultBootnodes}
            />
          )}

          {/* Step 2: Storage Quota */}
          {step === 2 && (
            <StorageQuotaStep
              diskInfoError={diskInfoError}
              quotaGB={quotaGB}
              setQuotaGB={setQuotaGB}
              maxQuotaGB={maxQuotaGB}
              userStorageGB={userStorageGB}
              validateQuota={validateQuota}
            />
          )}

          {/* Step 3: Restore Mode (24-word Smart Paste & Real-time BIP-39 Validation) */}
          {step === 3 && isRecoveryMode && (
            <RestoreMnemonicStep
              recoveryMnemonic={recoveryMnemonic}
              setRecoveryMnemonic={setRecoveryMnemonic}
              recoverySummary={recoverySummary}
              discoveryChecked={discoveryChecked}
              setDiscoveryChecked={setDiscoveryChecked}
              discoveredCapsule={discoveredCapsule}
              setDiscoveredCapsule={setDiscoveredCapsule}
              focusedSlot={focusedSlot}
              setFocusedSlot={setFocusedSlot}
              slotRefs={slotRefs}
              suggestions={suggestions}
              handlePasteIntoSlots={handlePasteIntoSlots}
              bootnodesText={bootnodesText}
              setBootnodesText={setBootnodesText}
              hasDefaultBootnodes={hasDefaultBootnodes}
              loading={loading}
              onRecheckDiscovery={() => {
                const cleanedWords = recoveryMnemonic.map((w) => w.trim().toLowerCase());
                if (cleanedWords.filter((w) => w.length > 0).length === 24) {
                  void runDiscoveryCheck(cleanedWords);
                }
              }}
            />
          )}

          {/* Step 3: New Setup Pre-Generation Warning */}
          {step === 3 && !isRecoveryMode && mnemonic.length === 0 && (
            <div className="space-y-4">
              <div className="p-4 bg-[var(--accent-warning)]/10 border border-[var(--accent-warning)]/30 rounded-xl space-y-1.5">
                <p className="text-[var(--accent-warning)] font-semibold text-sm">
                  Important: Back Up Your Recovery Key
                </p>
                <p className="text-sm text-[var(--text-secondary)]">
                  You will receive <strong>24 recovery words</strong>. This is the only way to recover your files, host ledgers, and account identity on a new machine.
                </p>
              </div>
              <div className="p-4 bg-[var(--bg-elevated)] rounded-xl border border-[var(--border-subtle)] space-y-2 text-sm text-[var(--text-secondary)]">
                <p>• Store a copy offline (written sheet or hardware password manager)</p>
                <p>• Never share your words or post them online</p>
                <p>• Backdit cannot reset or recover lost phrases</p>
              </div>
            </div>
          )}

          {/* Step 3: New Setup - 4x6 Recovery Words Grid & Tools */}
          {step === 3 && !isRecoveryMode && mnemonic.length > 0 && (
            <GeneratedMnemonicStep
              mnemonic={mnemonic}
              wordsHidden={wordsHidden}
              setWordsHidden={setWordsHidden}
              copyCountdown={copyCountdown}
              handleCopyAllWords={handleCopyAllWords}
              handleDownloadRecoveryTxt={handleDownloadRecoveryTxt}
              confirmed={confirmed}
              setConfirmed={setConfirmed}
            />
          )}

          {/* Step 4: Complete */}
          {step === 4 && (
            <div className="space-y-4">
              <div className="text-center space-y-1">
                <div className="w-12 h-12 rounded-full bg-[var(--accent-primary-tint)] text-[var(--accent-primary)] flex items-center justify-center text-2xl mx-auto">
                  ✓
                </div>
                <h3 className="text-lg font-semibold">Node Ready</h3>
              </div>

              <div className="p-4 bg-[var(--bg-elevated)] border border-[var(--border-subtle)] rounded-xl space-y-3 text-sm">
                <div>
                  <p className="text-xs text-[var(--text-muted)]">Peer ID</p>
                  <p className="mono text-xs break-all mt-0.5">{peerId}</p>
                </div>
              </div>

              {capabilities.canManageAutostart && autostartSupported && (
                <div className="space-y-2.5">
                  <div className="flex items-center justify-between gap-4 p-3.5 bg-[var(--bg-elevated)] border border-[var(--border-subtle)] rounded-xl">
                    <div className="min-w-0 flex-1">
                      <span className="text-sm font-medium block">Start Backdit automatically on login</span>
                      <span className="text-xs text-[var(--text-secondary)] block mt-0.5">
                        Starts silently when you sign in (visible in Task Manager -&gt; Startup Apps, or via <code className="mono">backdit autostart enable</code>). On Linux/macOS servers, you can also run <code className="mono">backdit service install</code>.
                      </span>
                      {autostartExecutablePath && (
                        <span className="text-[11px] text-[var(--text-muted)] mono break-all block mt-1">
                          {autostartExecutablePath}
                        </span>
                      )}
                    </div>
                    <button
                      type="button"
                      onClick={() => setEnableAutoStart(!enableAutoStart)}
                      className={`toggle shrink-0 ${enableAutoStart ? 'active' : ''}`}
                      role="switch"
                      aria-checked={enableAutoStart}
                      aria-label="Start Backdit automatically on login"
                    />
                  </div>
                  {autostartTempWarning && (
                    <div className="p-3 bg-[var(--accent-warning)]/10 border border-[var(--accent-warning)]/30 rounded-lg text-xs text-[var(--accent-warning)]">
                      {autostartTempWarning} Move <span className="mono">backdit</span> to a permanent folder before enabling autostart.
                    </div>
                  )}
                </div>
              )}

              {autoStartStatus === 'success' && (
                <p className="text-[var(--accent-primary)] text-sm">✓ Auto-start enabled</p>
              )}
              {autoStartStatus === 'error' && (
                <div className="p-3 bg-[var(--accent-warning)]/10 border border-[var(--accent-warning)]/30 rounded-lg">
                  <p className="text-[var(--accent-warning)] text-sm font-medium">
                    ⚠ Could not enable auto-start
                  </p>
                  {autoStartError && <p className="text-xs text-muted mt-1 mono">{autoStartError}</p>}
                </div>
              )}
            </div>
          )}

          {error && (
            <div
              role="alert"
              className="p-3.5 bg-[var(--accent-danger)]/10 border border-[var(--accent-danger)]/30 rounded-lg text-[var(--accent-danger)] text-sm"
            >
              {error}
            </div>
          )}

          {/* Navigation */}
          <div className="flex justify-between pt-2">
            <button
              type="button"
              onClick={handleBack}
              disabled={step === 0 || loading || (step === 3 && mnemonic.length > 0)}
              className="btn btn-secondary"
            >
              ← Back
            </button>
            <button
              type="button"
              onClick={handleNext}
              disabled={!canAdvanceStep()}
              className="btn btn-primary"
            >
              {loading ? (
                <span className="flex items-center gap-2">
                  <span className="spin">◈</span>
                  {isRecoveryMode
                    ? discoveryChecked
                      ? 'Recovering…'
                      : 'Searching Capsule…'
                    : 'Initializing…'}
                </span>
              ) : step === 3 && !isRecoveryMode && mnemonic.length === 0 ? (
                'Generate Recovery Words'
              ) : step === 3 && isRecoveryMode ? (
                discoveryChecked ? (
                  'Confirm & Restore →'
                ) : (
                  'Inspect Recovery Capsule →'
                )
              ) : step === 4 ? (
                'Open Dashboard →'
              ) : (
                'Continue →'
              )}
            </button>
          </div>
        </div>
      </div>

      {/* Printable Offline Paper Recovery Sheet (@media print only) */}
      <PaperRecoverySheet mnemonic={mnemonic} peerId={peerId} />

      <FolderPickerModal
        open={pickerTarget !== null}
        title={
          pickerTarget === 'data'
            ? 'Select Node Data Folder'
            : 'Select Hosted Shards Folder'
        }
        initialPath={pickerTarget === 'data' ? dataDir : chunksDir}
        onSelect={(selected) => {
          if (pickerTarget === 'data') {
            setDataDir(selected);
            if (chunksDirAuto) {
              setChunksDir(defaultChunksDirForDataDir(selected));
            }
          } else if (pickerTarget === 'chunks') {
            setChunksDir(selected);
            setChunksDirAuto(false);
          }
        }}
        onClose={() => setPickerTarget(null)}
      />
    </div>
  );
}
