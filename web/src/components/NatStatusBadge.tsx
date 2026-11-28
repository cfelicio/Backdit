interface NatStatusBadgeProps {
  status: string;
  showLabel?: boolean;
}

export function NatStatusBadge({ status, showLabel = true }: NatStatusBadgeProps) {
  const dotClass =
    status === 'public'
      ? 'good'
      : status === 'private' || status === 'relay_only'
        ? 'warn'
        : 'neutral';

  const badgeClass =
    status === 'public'
      ? 'badge-success'
      : status === 'private' || status === 'relay_only'
        ? 'badge-warning'
        : 'badge-neutral';

  const label =
    status === 'public'
      ? 'Public'
      : status === 'relay_only'
        ? 'Relay Only'
        : status === 'private'
          ? 'Behind NAT'
          : 'Probing NAT';

  const tooltip =
    status === 'public'
      ? 'Directly dialable from public internet peers'
      : status === 'relay_only'
        ? 'Behind NAT with active Circuit Relay v2 signaling for DCUtR hole-punching'
        : status === 'private'
          ? 'Behind NAT without direct public ingress; port-forward UDP/TCP for best performance'
          : 'Probing network reachability via AutoNAT & UPnP…';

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
