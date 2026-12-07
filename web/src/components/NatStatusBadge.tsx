interface ReachabilityDiagnostic {
  kind: string;
  label: string;
  detail: string;
}

interface NatStatusBadgeProps {
  status: string;
  diagnostic?: ReachabilityDiagnostic;
  showLabel?: boolean;
}

export function NatStatusBadge({ status, diagnostic, showLabel = true }: NatStatusBadgeProps) {
  const isDirect =
    diagnostic?.kind === 'direct_dual_stack' ||
    diagnostic?.kind === 'direct_ipv4' ||
    diagnostic?.kind === 'direct_ipv6_only' ||
    (!diagnostic && status === 'public');
  const isWarn =
    diagnostic?.kind === 'relayed_cgnat' ||
    (!diagnostic && (status === 'private' || status === 'relay_only'));

  const dotClass = isDirect ? 'good' : isWarn ? 'warn' : 'neutral';

  const badgeClass = isDirect
    ? 'badge-success'
    : isWarn
      ? 'badge-warning'
      : 'badge-neutral';

  const label =
    diagnostic?.label ??
    (status === 'public'
      ? 'Public'
      : status === 'relay_only'
        ? 'Relay Only'
        : status === 'private'
          ? 'Behind NAT'
          : 'Probing / Detecting');

  const tooltip =
    diagnostic?.detail ??
    (status === 'public'
      ? 'Directly dialable from public internet peers'
      : status === 'relay_only'
        ? 'Behind NAT with active Circuit Relay v2 signaling for DCUtR hole-punching'
        : status === 'private'
          ? 'Behind NAT without direct public ingress; port-forward UDP/TCP for best performance'
          : 'Probing network reachability via AutoNAT & UPnP…');

  return (
    <span
      role="status"
      aria-label={`NAT reachability: ${label}: ${tooltip}`}
      className={`badge ${badgeClass}`}
      title={tooltip}
    >
      <span className={`status-dot ${dotClass}`} aria-hidden="true" />
      {showLabel && <span>{label}</span>}
    </span>
  );
}
