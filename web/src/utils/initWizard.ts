// @ts-expect-error - CommonJS runtime module import
import initWizardCjs from './initWizard.cjs';

export interface StepValidation {
  valid: boolean;
  error: string | null;
}

export interface NetworkStorageValidation extends StepValidation {
  chunksInsideData: boolean;
}

export interface BuildInitPayloadArgs {
  dataDir: string;
  chunksDir: string;
  quotaGB: string;
  port?: number;
  bootnodes?: string[] | string;
}

export interface InitPayload {
  data_dir: string;
  chunks_dir?: string;
  quota_gb: number;
  port: number;
  bootnodes?: string[];
}

export const defaultChunksDirForDataDir: (dir: string) => string =
  initWizardCjs.defaultChunksDirForDataDir;

export const validateNetworkStorageStep: (
  dataDir: string,
  chunksDir: string
) => NetworkStorageValidation = initWizardCjs.validateNetworkStorageStep;

export const parseBootnodeInput: (raw: string) => string[] =
  initWizardCjs.parseBootnodeInput;

export interface DiscoveredCapsuleSummary {
  found: boolean;
  capsule_sequence: number | null;
  capsule_published_unix: number | null;
  confirming_hosts: number;
  equivocation_detected?: boolean;
  reason?: string | null;
}

export const buildInitPayload: (args: BuildInitPayloadArgs) => InitPayload =
  initWizardCjs.buildInitPayload;

export const formatDiscoveredCapsuleBanner: (
  summary: DiscoveredCapsuleSummary | null | undefined
) => string | null = initWizardCjs.formatDiscoveredCapsuleBanner;
