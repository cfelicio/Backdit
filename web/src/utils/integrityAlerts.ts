/**
 * Pure helper for Dashboard integrity alert banner visibility and copy.
 */

export interface IntegrityBannerInput {
  unavailableFiles?: number;
  degradedFiles?: number;
  failedTransfers?: number;
  auditFailures?: number;
  activeRepairs?: number;
  expiringHosts?: number;
}

export interface IntegrityBannerSummary {
  show: boolean;
  severity: 'info' | 'warning' | 'danger';
  title: string;
  detail: string;
}

export interface ProblemPeerLike {
  score: number;
  ban_reason?: string | null;
  merkle_audits_fail: number;
  full_fetch_audits_fail: number;
}

export function summarizeIntegrityBanner(input: IntegrityBannerInput): IntegrityBannerSummary {
  const unavailableFiles = Math.max(0, Number(input?.unavailableFiles || 0));
  const degradedFiles = Math.max(0, Number(input?.degradedFiles || 0));
  const failedTransfers = Math.max(0, Number(input?.failedTransfers || 0));
  const auditFailures = Math.max(0, Number(input?.auditFailures || 0));
  const activeRepairs = Math.max(0, Number(input?.activeRepairs || 0));
  const expiringHosts = Math.max(0, Number(input?.expiringHosts || 0));

  const show =
    unavailableFiles > 0 ||
    degradedFiles > 0 ||
    failedTransfers > 0 ||
    auditFailures > 0 ||
    activeRepairs > 0 ||
    expiringHosts > 0;

  if (!show) {
    return {
      show: false,
      severity: 'info',
      title: '',
      detail: '',
    };
  }

  const parts: string[] = [];
  if (unavailableFiles > 0) {
    parts.push(`${unavailableFiles} file${unavailableFiles === 1 ? '' : 's'} unavailable`);
  }
  if (degradedFiles > 0) {
    parts.push(`${degradedFiles} degraded file${degradedFiles === 1 ? '' : 's'}`);
  }
  if (activeRepairs > 0) {
    parts.push(`${activeRepairs} repair${activeRepairs === 1 ? '' : 's'} queued`);
  }
  if (failedTransfers > 0) {
    parts.push(`${failedTransfers} failed transfer${failedTransfers === 1 ? '' : 's'}`);
  }
  if (auditFailures > 0) {
    parts.push(`${auditFailures} peer audit failure${auditFailures === 1 ? '' : 's'}`);
  }
  if (expiringHosts > 0) {
    parts.push(
      `${expiringHosts} host${expiringHosts === 1 ? '' : 's'} may soon delete your pieces`
    );
  }

  const severity = unavailableFiles > 0 || failedTransfers > 0 ? 'danger' : 'warning';
  const title =
    unavailableFiles > 0
      ? 'Action needed: backup redundancy is critical'
      : failedTransfers > 0
        ? 'Transfer error requires review'
        : degradedFiles > 0 || activeRepairs > 0
          ? 'Automatic shard repair in progress'
          : expiringHosts > 0
            ? 'Some hosts will stop keeping your backups'
            : 'Peer audit warnings detected';

  return {
    show: true,
    severity,
    title,
    detail: parts.join(' · '),
  };
}

/**
 * Count audit failures only for peers that are currently degraded (`score < 0`)
 * or actively banned (`ban_reason` set), so recovered peers with historical
 * lifetime audit failures do not keep the Dashboard warning banner stuck on.
 */
export function countActivePeerAuditFailures(
  problemPeers: ProblemPeerLike[] | null | undefined
): number {
  if (!Array.isArray(problemPeers)) return 0;
  return problemPeers.reduce((sum, peer) => {
    const isActivelyUnhealthy = Boolean(peer?.ban_reason) || Number(peer?.score ?? 0) < 0;
    if (!isActivelyUnhealthy) return sum;
    const merkleFails = Math.max(0, Number(peer?.merkle_audits_fail || 0));
    const fullFetchFails = Math.max(0, Number(peer?.full_fetch_audits_fail || 0));
    return sum + merkleFails + fullFetchFails;
  }, 0);
}

function parseSemverTriplet(raw: string | null | undefined): number[] | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim().replace(/^v/i, '');
  const core = trimmed.split(/[-+]/)[0];
  const parts = core.split('.');
  if (parts.length !== 3) return null;
  const nums = parts.map((p) => (/^\d+$/.test(p) ? Number(p) : NaN));
  if (nums.some((n) => !Number.isFinite(n))) return null;
  return nums;
}

/**
 * Returns true strictly when `candidate` is a valid SemVer triplet newer than `current`.
 */
export function isNewerVersion(
  candidate: string | null | undefined,
  current: string | null | undefined
): boolean {
  const c = parseSemverTriplet(candidate);
  const cur = parseSemverTriplet(current);
  if (!c || !cur) return false;
  for (let i = 0; i < 3; i++) {
    if (c[i] > cur[i]) return true;
    if (c[i] < cur[i]) return false;
  }
  return false;
}
