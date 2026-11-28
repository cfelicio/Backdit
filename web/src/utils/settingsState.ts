// @ts-expect-error - CommonJS runtime module import
import settingsState from './settingsState.cjs';

export const MAX_QUOTA_GB: number = settingsState.MAX_QUOTA_GB;

export const shouldMountTransferProvider: (params: {
  needsAuth: boolean;
  ready: boolean;
  initialized: boolean | null;
}) => boolean = settingsState.shouldMountTransferProvider;

export const validateQuotaInput: (value: string) => boolean = settingsState.validateQuotaInput;

export const resolveQuotaInputOnStatusPoll: (params: {
  currentInput: string;
  quotaDirty: boolean;
  statusQuotaBytes?: number;
}) => string = settingsState.resolveQuotaInputOnStatusPoll;

export const resolveErrorsPageState: (params: {
  loading: boolean;
  fetchError: string | null;
  activeIssueCount: number;
}) => 'error' | 'loading' | 'issues' | 'healthy' = settingsState.resolveErrorsPageState;

export const resolveSettingsSaveLabel: (params: {
  saving: boolean;
  configLoading: boolean;
  configLoadError: string | null;
  isDirty: boolean;
}) => string = settingsState.resolveSettingsSaveLabel;
