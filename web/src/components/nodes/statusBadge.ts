export function getStatusBadge(
    riskLevel: string,
    softBanned: boolean,
    hardBannedUntil: number | null | undefined,
    nowSeconds: number
): { label: string; className: string } {
    const hardBannedActive = !!hardBannedUntil && hardBannedUntil > nowSeconds;
    const isBanned = softBanned || hardBannedActive;

    if (isBanned) {
        return {
            label: 'Banned',
            className: 'bg-[var(--accent-banned)]/20 text-[var(--accent-banned)]',
        };
    }

    if (riskLevel === 'Suspect') {
        return {
            label: 'Degraded',
            className: 'bg-[var(--accent-danger)]/20 text-[var(--accent-danger)]',
        };
    }

    if (riskLevel === 'Client') {
        return {
            label: 'Peer Client',
            className: 'bg-[var(--accent-primary)]/20 text-[var(--accent-primary)]',
        };
    }

    if (riskLevel === 'Intern') {
        return {
            label: 'New Host',
            className: 'bg-[var(--accent-warning)]/20 text-[var(--accent-warning)]',
        };
    }

    return {
        label: riskLevel === 'Tenured' || !riskLevel ? 'Trusted' : riskLevel,
        className: 'bg-[var(--accent-success)]/20 text-[var(--accent-success)]',
    };
}
