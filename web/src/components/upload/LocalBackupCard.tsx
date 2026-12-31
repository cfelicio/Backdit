import { InfoTooltip } from '../InfoTooltip';

interface LocalBackupCardProps {
  localPath: string;
  setLocalPath: (path: string) => void;
  localSubmitting: boolean;
  localNotice: string | null;
  localSkipped?: { count: number; items: string[] } | null;
  localError: string | null;
  onOpenPicker: () => void;
  onStartBackup: () => void;
}

export function LocalBackupCard({
  localPath,
  setLocalPath,
  localSubmitting,
  localNotice,
  localSkipped,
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
      {localSkipped && localSkipped.count > 0 && (
        <details className="p-2.5 rounded bg-[var(--accent-warning)]/10 border border-[var(--accent-warning)]/30 text-xs text-[var(--text-primary)]">
          <summary className="cursor-pointer font-medium text-[var(--accent-warning)]">
            Skipped {localSkipped.count} item{localSkipped.count === 1 ? '' : 's'} during folder scan
          </summary>
          {localSkipped.items.length > 0 && (
            <ul className="mt-2 space-y-1 max-h-40 overflow-y-auto mono text-[11px] text-[var(--text-secondary)]">
              {localSkipped.items.map((item, idx) => (
                <li key={`${idx}-${item}`} className="break-all">
                  {item}
                </li>
              ))}
            </ul>
          )}
          {localSkipped.count > localSkipped.items.length && (
            <p className="mt-1.5 text-[11px] text-[var(--text-muted)]">
              Showing first {localSkipped.items.length} of {localSkipped.count} skipped items.
            </p>
          )}
        </details>
      )}
      {localError && (
        <div role="alert" className="p-2.5 rounded bg-[var(--accent-danger)]/10 border border-[var(--accent-danger)]/30 text-xs text-[var(--accent-danger)]">
          {localError}
        </div>
      )}
    </div>
  );
}
