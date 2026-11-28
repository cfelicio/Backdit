/**
 * Pure helper for Dashboard integrity alert banner visibility and copy.
 */

function summarizeIntegrityBanner(input) {
  const unavailableFiles = Math.max(0, Number(input?.unavailableFiles || 0));
  const degradedFiles = Math.max(0, Number(input?.degradedFiles || 0));
  const failedTransfers = Math.max(0, Number(input?.failedTransfers || 0));
  const auditFailures = Math.max(0, Number(input?.auditFailures || 0));
  const activeRepairs = Math.max(0, Number(input?.activeRepairs || 0));

  const show =
    unavailableFiles > 0 ||
    degradedFiles > 0 ||
    failedTransfers > 0 ||
    auditFailures > 0 ||
    activeRepairs > 0;

  if (!show) {
    return {
      show: false,
      severity: 'info',
      title: '',
      detail: '',
    };
  }

  const parts = [];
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

  const severity = unavailableFiles > 0 || failedTransfers > 0 ? 'danger' : 'warning';
  const title =
    unavailableFiles > 0
      ? 'Action needed: backup redundancy is critical'
      : failedTransfers > 0
        ? 'Transfer error requires review'
        : degradedFiles > 0 || activeRepairs > 0
          ? 'Automatic shard repair in progress'
          : 'Peer audit warnings detected';

  return {
    show: true,
    severity,
    title,
    detail: parts.join(' · '),
  };
}

module.exports = {
  summarizeIntegrityBanner,
};
