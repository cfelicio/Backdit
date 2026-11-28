// @ts-expect-error - CommonJS runtime module import
import integrityAlertsCjs from './integrityAlerts.cjs';

export interface IntegrityBannerInput {
  unavailableFiles?: number;
  degradedFiles?: number;
  failedTransfers?: number;
  auditFailures?: number;
  activeRepairs?: number;
}

export interface IntegrityBannerSummary {
  show: boolean;
  severity: 'info' | 'warning' | 'danger';
  title: string;
  detail: string;
}

export const summarizeIntegrityBanner: (input: IntegrityBannerInput) => IntegrityBannerSummary =
  integrityAlertsCjs.summarizeIntegrityBanner;
