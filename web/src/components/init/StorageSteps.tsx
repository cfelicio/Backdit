import { capabilities } from '../../lib/platform';
import type { CheckStorageResponse } from '../../hooks/api';
import { InfoTooltip } from '../InfoTooltip';
import type { NetworkStorageValidation } from '../../utils/initWizard';

interface StorageStepProps {
  configDir: string;
  logsDir: string;
  portableMode: boolean;
  isContainer: boolean;
  dataDir: string;
  setDataDir: (val: string) => void;
  chunksDir: string;
  setChunksDir: (val: string) => void;
  setChunksDirAuto: (val: boolean) => void;
  onBrowseDataDir: () => void;
  onBrowseChunksDir: () => void;
  storageValidation: NetworkStorageValidation;
  storageCheck: CheckStorageResponse | null;
  checkingStorage: boolean;
  bootnodesText: string;
  setBootnodesText: (val: string) => void;
  hasDefaultBootnodes: boolean;
}

export function NetworkStorageStep({
  configDir,
  logsDir,
  portableMode,
  isContainer,
  dataDir,
  setDataDir,
  chunksDir,
  setChunksDir,
  setChunksDirAuto,
  onBrowseDataDir,
  onBrowseChunksDir,
  storageValidation,
  storageCheck,
  checkingStorage,
  bootnodesText,
  setBootnodesText,
  hasDefaultBootnodes,
}: StorageStepProps) {
  const modeLabel = isContainer
    ? 'Docker / Container Mode'
    : portableMode
      ? 'Portable Mode'
      : 'System Mode';

  return (
    <div className="space-y-4">
      <div className="p-3.5 bg-[var(--bg-elevated)] border border-[var(--border-subtle)] rounded-xl space-y-2">
        <div className="flex items-center justify-between gap-2 flex-wrap">
          <span className="text-sm font-medium text-[var(--text-primary)]">
            App &amp; Config Folder
          </span>
          <span className="badge badge-info">{modeLabel}</span>
        </div>
        <p className="text-xs text-[var(--text-secondary)]">
          Stores configuration (<span className="mono">config.toml</span>), encrypted identity keys, API token, and daemon logs.
        </p>
        <div className="p-2 bg-[var(--bg-surface)] border border-[var(--border-subtle)] rounded text-xs mono break-all text-[var(--text-primary)]">
          {configDir || 'Resolving...'}
        </div>
        {logsDir && (
          <div className="text-[11px] text-[var(--text-muted)] mono break-all">
            Logs: {logsDir}
          </div>
        )}
      </div>

      <div className="space-y-3">
        <label className="block space-y-1.5">
          <span className="text-sm font-medium">Backup Database &amp; Hosted Shards Folder</span>
          <p className="text-xs text-[var(--text-secondary)]">
            Stores your local backup index (<span className="mono">metadata.redb</span>) plus a{' '}
            <span className="mono">chunks/</span> subfolder holding encrypted, unreadable peer shards you host in exchange for offsite space.
          </p>
          <div className="flex gap-2">
            <input
              type="text"
              value={dataDir}
              onChange={(e) => setDataDir(e.target.value)}
              placeholder="/data"
              className="input input-mono flex-1"
            />
            {capabilities.canBrowseLocalFolders && (
              <button type="button" onClick={onBrowseDataDir} className="btn btn-secondary">
                Browse
              </button>
            )}
          </div>
        </label>

        <label className="block space-y-1.5">
          <span className="text-xs font-medium text-[var(--text-secondary)]">
            Hosted Shards Subfolder (defaults to <span className="mono">&lt;folder&gt;/chunks</span>)
          </span>
          <div className="flex gap-2">
            <input
              type="text"
              value={chunksDir}
              onChange={(e) => {
                setChunksDir(e.target.value);
                setChunksDirAuto(false);
              }}
              placeholder="/data/chunks"
              className="input input-mono text-xs flex-1"
            />
            {capabilities.canBrowseLocalFolders && (
              <button type="button" onClick={onBrowseChunksDir} className="btn btn-secondary text-xs">
                Browse
              </button>
            )}
          </div>
        </label>
      </div>

      {!storageValidation.valid && storageValidation.error && (
        <p className="text-[var(--accent-danger)] text-sm">{storageValidation.error}</p>
      )}

      {storageValidation.valid && checkingStorage && (
        <p className="text-xs text-[var(--text-muted)]">Checking whether selected storage folder is empty...</p>
      )}

      {storageValidation.valid && !checkingStorage && storageCheck && !storageCheck.fresh && (
        <div
          role="alert"
          className="p-3.5 bg-[var(--accent-danger)]/10 border border-[var(--accent-danger)]/30 rounded-xl space-y-1 text-xs text-[var(--accent-danger)]"
        >
          <p className="font-semibold">Selected storage folder already contains Backdit files</p>
          <p>
            {storageCheck.reason ||
              'A new setup or clean restore must start in an empty folder so existing database or shard files are never mixed. Pick a fresh folder or clear old data first.'}
          </p>
        </div>
      )}

      <div className="p-3.5 bg-[var(--bg-elevated)] border border-[var(--border-subtle)] rounded-xl space-y-2">
        <div className="flex items-center justify-between gap-2 flex-wrap">
          <span className="text-sm font-medium inline-flex items-center gap-1.5">
            Bootstrap Peers (Multiaddress)
            <InfoTooltip
              label="Bootstrap Peers"
              text="Initial P2P entry nodes used to join the DHT network, discover peers, and locate your Recovery Capsule during restore."
            />
          </span>
          <span className={`badge ${hasDefaultBootnodes ? 'badge-info' : 'badge-neutral'}`}>
            {hasDefaultBootnodes ? 'Defaults Loaded' : 'Optional / Private Net'}
          </span>
        </div>
        <p className="text-xs text-[var(--text-secondary)]">
          {hasDefaultBootnodes
            ? 'Pre-filled from defaults or environment. You can add or replace bootnodes here (one multiaddress per line or comma-separated).'
            : 'No built-in public bootnodes are configured yet. Enter a bootnode multiaddress below to join a network or restore right away, or leave blank to add one later in Settings.'}
        </p>
        <textarea
          rows={2}
          value={bootnodesText}
          onChange={(e) => setBootnodesText(e.target.value)}
          placeholder="/ip4/203.0.113.10/tcp/9010/p2p/12D3KooW..."
          spellCheck={false}
          className="input input-mono text-xs w-full resize-y"
        />
      </div>
    </div>
  );
}

interface QuotaStepProps {
  diskInfoError: string | null;
  quotaGB: string;
  setQuotaGB: (val: string) => void;
  maxQuotaGB: number;
  userStorageGB: number;
  validateQuota: (val: string) => boolean;
}

export function StorageQuotaStep({
  diskInfoError,
  quotaGB,
  setQuotaGB,
  maxQuotaGB,
  userStorageGB,
  validateQuota,
}: QuotaStepProps) {
  return (
    <div className="space-y-4">
      {diskInfoError && (
        <div className="p-3 bg-[var(--accent-warning)]/10 border border-[var(--accent-warning)]/30 rounded-lg text-sm">
          <span className="text-[var(--accent-warning)] font-medium">⚠ {diskInfoError}</span>
          <p className="text-[var(--text-secondary)] text-xs mt-1">
            Verify available disk space before setting your storage contribution.
          </p>
        </div>
      )}

      <label className="block space-y-2">
        <span className="text-sm font-medium inline-flex items-center gap-1">
          Storage Contribution
          <InfoTooltip
            label="Offered Storage Rule of Thumb"
            text="Backing up 1 TB typically requires offering ~2.2-2.5 TB to cover 1.75x Reed-Solomon (8+6) redundancy plus repair and bootstrap pool headroom."
          />
        </span>
        <div className="flex items-center gap-3 flex-wrap">
          <input
            type="number"
            min="1"
            max={maxQuotaGB}
            value={quotaGB}
            onChange={(e) => setQuotaGB(e.target.value)}
            className={`input input-mono w-28 text-center text-lg font-semibold ${
              !validateQuota(quotaGB) ? 'border-[var(--accent-danger)]' : ''
            }`}
          />
          <span className="text-sm text-[var(--text-secondary)]">GB offered -&gt;</span>
          <span className="mono font-semibold text-[var(--accent-success)]">
            ~{userStorageGB} GB usable backup quota
          </span>
        </div>
        {!validateQuota(quotaGB) && (
          <p className="text-[var(--accent-danger)] text-xs">
            Enter between 1 and {maxQuotaGB} GB.
          </p>
        )}
      </label>

      {!diskInfoError && (
        <p className="text-xs text-[var(--text-secondary)]">
          Disk available: <span className="mono">{maxQuotaGB} GB</span>
        </p>
      )}
    </div>
  );
}
