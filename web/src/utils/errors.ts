/**
 * Type-safe TypeScript facade for API error types and normalization.
 * Single source of truth for runtime logic: `./errors.cjs` (tested offline via `node --test`).
 */
// @ts-expect-error - CommonJS runtime module import
import errorsCjs from './errors.cjs';

export type ErrorCode =
  | 'disk_full'
  | 'permission_denied'
  | 'network_unreachable'
  | 'insufficient_peers'
  | 'insufficient_credit'
  | 'corrupted_object'
  | 'recovery_metadata_unavailable'
  | 'authentication_required'
  | 'version_mismatch'
  | 'daemon_unavailable'
  | 'invalid_request'
  | 'not_found'
  | 'conflict'
  | 'payload_too_large'
  | 'rate_limited'
  | 'timeout'
  | 'quota_exceeded'
  | 'internal_error';

export type ErrorOrigin =
  | 'local_auth'
  | 'p2p_network'
  | 'daemon'
  | 'local_io'
  | 'validation'
  | 'unknown';

export interface ErrorOriginClassification {
  origin: ErrorOrigin;
  label: string;
  hint: string;
  retryable: boolean;
}

export interface ErrorResponse {
  code: ErrorCode;
  message: string;
  details: string;
  retryable: boolean;
  context?: string;
  source?: string;
}

export interface ApiError extends Error {
  readonly code: ErrorCode;
  readonly details: string;
  readonly retryable: boolean;
  readonly context?: string;
  readonly source?: string;
  readonly status?: number;
}

export const ApiError: new (envelope: ErrorResponse, status?: number) => ApiError = errorsCjs.ApiError;
export const errorEnvelope: (value: unknown) => ErrorResponse | undefined = errorsCjs.errorEnvelope;
export const localFailure: (
  code: ErrorCode,
  message: string,
  details: string,
  retryable?: boolean
) => ErrorResponse = errorsCjs.localFailure;
export const normalizeApiError: (error: unknown) => ApiError = errorsCjs.normalizeApiError;
export const classifyErrorOrigin: (error: unknown) => ErrorOriginClassification =
  errorsCjs.classifyErrorOrigin;

export function getErrorOriginBadgeClass(origin: ErrorOrigin): string {
  switch (origin) {
    case 'local_auth':
    case 'daemon':
      return 'badge-danger';
    case 'p2p_network':
    case 'local_io':
      return 'badge-warning';
    case 'validation':
    case 'unknown':
    default:
      return 'badge-neutral';
  }
}
