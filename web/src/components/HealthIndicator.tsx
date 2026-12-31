import { useEffect, useState } from 'react';
import type { FileDurability, FileHealthDetails } from '../hooks/api';
import { classifyFileDurability } from '../utils/durability';

interface HealthIndicatorProps {
    healthStatus: 'healthy' | 'at_risk' | 'critical' | 'unknown';
    healthyShards: number;
    totalShards: number;
    showLabel?: boolean;
    healthDetails?: FileHealthDetails;
    durability?: FileDurability;
}

export function HealthIndicator({ showLabel = false, healthStatus, durability }: HealthIndicatorProps) {
    const [now, setNow] = useState(Date.now());
    useEffect(() => {
        const timer = setInterval(() => setNow(Date.now()), 1000);
        return () => clearInterval(timer);
    }, []);
    const info = classifyFileDurability(durability, now, healthStatus);
    return (
        <div
            role="status"
            className="flex items-center gap-2 whitespace-nowrap"
            title={info.tooltip}
            aria-label={`${info.label}: ${info.tooltip}`}
        >
            {showLabel ? (
                <>
                    <span className={`badge ${info.badgeClass} inline-flex items-center gap-1.5`}>
                        <span className={`status-dot ${info.dotClass}`} aria-hidden="true" />
                        <span>{info.label}</span>
                    </span>
                    {info.state !== 'unknown' && (
                        <span className="text-xs mono text-[var(--text-secondary)]">
                            {durability?.total_chunks === 0 ? 'empty file' : <>
                                pieces {durability?.min_reachable_shards}/14 · hosts {durability?.min_independent_hosts}/14
                            </>}
                        </span>
                    )}
                </>
            ) : (
                <span className={`status-dot ${info.dotClass}`} aria-hidden="true" />
            )}
        </div>
    );
}
