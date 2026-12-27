// @ts-expect-error - CommonJS runtime module import
import integrityAlertsCjs from './integrityAlerts.cjs';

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

export const summarizeIntegrityBanner: (input: IntegrityBannerInput) => IntegrityBannerSummary =
  integrityAlertsCjs.summarizeIntegrityBanner;

export const countActivePeerAuditFailures: (
  problemPeers: ProblemPeerLike[] | null | undefined
) => number = integrityAlertsCjs.countActivePeerAuditFailures;

export const isNewerVersion: (
  candidate: string | null | undefined,
  current: string | null | undefined
) => boolean = integrityAlertsCjs.isNewerVersion;
