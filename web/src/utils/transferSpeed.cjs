// Rolling 3-5s EMA transfer speed & smoothed ETA utilities

const DEFAULT_EMA_WINDOW_MS = 4000;

function updateEmaSpeedSample(prevState, bytesTransferred, nowMs, windowMs = DEFAULT_EMA_WINDOW_MS) {
  const safeBytes = Number.isFinite(bytesTransferred) && bytesTransferred >= 0 ? bytesTransferred : 0;
  const safeNow = Number.isFinite(nowMs) ? nowMs : 0;

  if (!prevState) {
    return {
      lastBytes: safeBytes,
      lastTimeMs: safeNow,
      emaBps: 0,
      hasRate: false,
    };
  }

  const dtMs = safeNow - prevState.lastTimeMs;
  if (dtMs <= 0) {
    return prevState;
  }

  // Handle reset / new transfer reusing slot cleanly
  if (safeBytes < prevState.lastBytes) {
    return {
      lastBytes: safeBytes,
      lastTimeMs: safeNow,
      emaBps: 0,
      hasRate: false,
    };
  }

  const dtSec = dtMs / 1000;
  const deltaBytes = safeBytes - prevState.lastBytes;
  const instBps = deltaBytes / dtSec;

  if (!prevState.hasRate) {
    if (deltaBytes === 0) {
      return {
        lastBytes: safeBytes,
        lastTimeMs: safeNow,
        emaBps: 0,
        hasRate: false,
      };
    }
    return {
      lastBytes: safeBytes,
      lastTimeMs: safeNow,
      emaBps: instBps,
      hasRate: true,
    };
  }

  const tauSec = Math.max(1, windowMs / 1000);
  const alpha = 1 - Math.exp(-dtSec / tauSec);
  const nextEma = alpha * instBps + (1 - alpha) * prevState.emaBps;

  return {
    lastBytes: safeBytes,
    lastTimeMs: safeNow,
    emaBps: nextEma,
    hasRate: true,
  };
}

function formatTransferRate(bytesPerSec) {
  if (!Number.isFinite(bytesPerSec) || bytesPerSec <= 0) return '0 B/s';
  if (bytesPerSec < 1024) return `${Math.round(bytesPerSec)} B/s`;
  const kb = bytesPerSec / 1024;
  if (kb < 1024) return `${kb.toFixed(kb >= 100 ? 0 : 1)} KB/s`;
  const mb = kb / 1024;
  if (mb < 1024) return `${mb.toFixed(mb >= 100 ? 0 : 1)} MB/s`;
  const gb = mb / 1024;
  return `${gb.toFixed(2)} GB/s`;
}

function computeSmoothedEtaSeconds(bytesRemaining, emaBps) {
  if (!Number.isFinite(bytesRemaining) || bytesRemaining <= 0) return 0;
  if (!Number.isFinite(emaBps) || emaBps < 1) return null;
  return Math.max(1, Math.round(bytesRemaining / emaBps));
}

function formatSmoothedEta(seconds) {
  if (seconds === null || seconds === undefined || !Number.isFinite(seconds)) return null;
  if (seconds <= 0) return '~0s';
  const s = Math.round(seconds);
  if (s < 60) return `~${s}s`;
  if (s < 3600) {
    const mins = Math.floor(s / 60);
    const rem = s % 60;
    return `~${mins}m ${rem}s`;
  }
  const hrs = Math.floor(s / 3600);
  const mins = Math.floor((s % 3600) / 60);
  return `~${hrs}h ${mins}m`;
}

module.exports = {
  DEFAULT_EMA_WINDOW_MS,
  updateEmaSpeedSample,
  formatTransferRate,
  computeSmoothedEtaSeconds,
  formatSmoothedEta,
};
