// Pure transfer math and formatting utilities.

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  const k = 1024;
  const sizes = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  if (i <= 0) return `${Math.round(bytes)} B`;
  const val = bytes / Math.pow(k, i);
  return `${val.toFixed(val >= 100 ? 0 : 1)} ${sizes[i] || 'B'}`;
}

export function formatDuration(seconds: number): string {
  if (!Number.isFinite(seconds) || seconds <= 0) return '0s';
  const sec = Math.round(seconds);
  if (sec < 60) return `${sec}s`;
  if (sec < 3600) {
    const mins = Math.floor(sec / 60);
    const remSec = sec % 60;
    return `${mins}m ${remSec}s`;
  }
  const hours = Math.floor(sec / 3600);
  const remMins = Math.floor((sec % 3600) / 60);
  return `${hours}h ${remMins}m`;
}

export function calculatePercent(current: number, total: number): number {
  if (!Number.isFinite(current) || !Number.isFinite(total) || total <= 0) return 0;
  if (current >= total) return 100;
  const pct = (current / total) * 100;
  return Math.max(0, Math.min(100, parseFloat(pct.toFixed(1))));
}

export function calculateEta(bytesRemaining: number, bytesPerSec: number): number | null {
  if (!Number.isFinite(bytesRemaining) || bytesRemaining <= 0) return 0;
  if (!Number.isFinite(bytesPerSec) || bytesPerSec <= 0) return null;
  return Math.round(bytesRemaining / bytesPerSec);
}

export function calculateSpeed(bytesDelta: number, timeDeltaSec: number): number {
  if (!Number.isFinite(bytesDelta) || bytesDelta <= 0) return 0;
  if (!Number.isFinite(timeDeltaSec) || timeDeltaSec <= 0) return 0;
  return bytesDelta / timeDeltaSec;
}
