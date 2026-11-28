import { InfoTooltip } from '../InfoTooltip';

interface LocalBackupCardProps {
  localPath: string;
  setLocalPath: (path: string) => void;
  localSubmitting: boolean;
  localNotice: string | null;
  localError: string | null;
  onOpenPicker: () => void;
  onStartBackup: () => void;
}

export function LocalBackupCard({
  localPath,
  setLocalPath,
  localSubmitting,
  localNotice,
  localError,
  onOpenPicker,
  onStartBackup,
}: LocalBackupCardProps) {
  return (
    <div className="card space-y-3 border-[var(--accent-primary)]/40">
      <div className="flex items-center gap-1.5">
        <span className="card-title text-[var(--accent-primary)]">
          Back Up Local File / Folder
        </span>
        <InfoTooltip
          label="Direct local-path backup"
          text="Streams files straight from disk in 64 MiB stripes with zero staging copy and bounded RAM. Ideal for multi-GB/TB desktop or NAS folders, and records the local path (locally only) so future shard repairs can avoid re-downloading from peers."
        />
      </div>
      <p className="text-xs text-[var(--text-secondary)]">
        Choose a file or folder directly readable by this daemon (including read-only NAS/Docker mounts). Closing the browser tab will not interrupt the backup.
      </p>
      <div className="flex flex-wrap gap-2">
        <input
          type="text"
          value={localPath}
          onChange={(e) => setLocalPath(e.target.value)}
          placeholder="/sources/photos or C:\Backups\archive"
          className="input input-mono flex-1 min-w-[220px]"
          aria-label="Local file or folder path"
        />
        <button
          type="button"
          onClick={onOpenPicker}
          disabled={localSubmitting}
          className="btn btn-secondary text-xs"
        >
          Browse Local File / Folder
        </button>
        <button
          type="button"
          onClick={onStartBackup}
          disabled={localSubmitting || !localPath.trim()}
          className="btn btn-primary text-xs"
        >
          {localSubmitting ? 'Starting…' : 'Start Direct Backup'}
        </button>
      </div>
      {localNotice && (
        <div role="status" className="p-2.5 rounded bg-[var(--accent-primary-tint)] border border-[var(--accent-primary)]/40 text-xs text-[var(--text-primary)]">
          {localNotice}
        </div>
      )}
      {localError && (
        <div role="alert" className="p-2.5 rounded bg-[var(--accent-danger)]/10 border border-[var(--accent-danger)]/30 text-xs text-[var(--accent-danger)]">
          {localError}
        </div>
      )}
    </div>
  );
}
