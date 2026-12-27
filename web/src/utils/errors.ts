// Pure API error normalization and origin classification.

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

export class ApiError extends Error {
  readonly code: ErrorCode;
  readonly details: string;
  readonly retryable: boolean;
  readonly context?: string;
  readonly source?: string;
  readonly status?: number;

  constructor(envelope: ErrorResponse, status?: number) {
    super(`${envelope.message}${envelope.details ? ` ${envelope.details}` : ''}`);
    this.name = 'ApiError';
    this.code = envelope.code;
    this.details = envelope.details;
    this.retryable = envelope.retryable;
    this.context = envelope.context;
    this.source = envelope.source;
    this.status = status;
  }
}

export function errorEnvelope(value: unknown): ErrorResponse | undefined {
  if (value == null || typeof value !== 'object') return undefined;
  const candidate = value as Record<string, unknown>;
  if (
    typeof candidate.code !== 'string' ||
    typeof candidate.message !== 'string' ||
    typeof candidate.details !== 'string' ||
    typeof candidate.retryable !== 'boolean'
  ) {
    return undefined;
  }
  return candidate as unknown as ErrorResponse;
}

export function localFailure(
  code: ErrorCode,
  message: string,
  details: string,
  retryable = false
): ErrorResponse {
  return { code, message, details, retryable };
}

export function normalizeApiError(error: unknown): ApiError {
  if (error instanceof ApiError) return error;

  const envelope = errorEnvelope(error);
  if (envelope) return new ApiError(envelope);

  if (typeof error === 'string') {
    return new ApiError(
      localFailure('internal_error', error, 'Unspecified failure message.', false)
    );
  }

  if (error instanceof Error) {
    const isNetwork =
      error.message.includes('fetch') ||
      error.message.includes('network') ||
      error.message.includes('Failed to fetch');
    return new ApiError(
      localFailure(
        isNetwork ? 'network_unreachable' : 'internal_error',
        error.message,
        'Check network connectivity and daemon status.',
        isNetwork
      )
    );
  }

  return new ApiError(
    localFailure(
      'internal_error',
      'The operation could not be completed.',
      'Check the local logs for diagnostic information.'
    )
  );
}

const P2P_CODES = new Set<ErrorCode>([
  'network_unreachable',
  'insufficient_peers',
  'insufficient_credit',
  'corrupted_object',
  'recovery_metadata_unavailable',
  'rate_limited',
  'timeout',
  'permission_denied',
]);

/**
 * Classifies an error envelope or message so UI surfaces can clearly distinguish
 * local daemon authentication issues from remote P2P network/placement rejections.
 */
export function classifyErrorOrigin(errorOrMessage: unknown): ErrorOriginClassification {
  if (typeof errorOrMessage === 'string') {
    const lower = errorOrMessage.toLowerCase();
    if (lower.includes('local authentication is required')) {
      return {
        origin: 'local_auth',
        label: 'Local Daemon Auth',
        hint: 'Restart Backdit to reload the local API credential file.',
        retryable: false,
      };
    }
    if (lower.includes('daemon is unavailable') || lower.includes('daemonunavailable')) {
      return {
        origin: 'daemon',
        label: 'Daemon Offline',
        hint: 'Ensure the local Backdit daemon is running in Settings > General & Storage.',
        retryable: true,
      };
    }
    if (
      lower.includes('insufficient') ||
      lower.includes('credit') ||
      lower.includes('peer') ||
      lower.includes('placement') ||
      lower.includes('timeout') ||
      lower.includes('network') ||
      lower.includes('rejected') ||
      lower.includes('permission denied')
    ) {
      return {
        origin: 'p2p_network',
        label: 'P2P Network / Placement',
        hint: 'Remote host or network placement failed; retry once peers stabilize.',
        retryable: true,
      };
    }
    return {
      origin: 'unknown',
      label: 'Error',
      hint: 'Check Errors or daemon logs for diagnostic details.',
      retryable: false,
    };
  }

  const normalized = normalizeApiError(errorOrMessage);
  if (normalized.code === 'authentication_required' || normalized.status === 401) {
    return {
      origin: 'local_auth',
      label: 'Local Daemon Auth',
      hint: 'Restart Backdit to reload the local API credential file.',
      retryable: false,
    };
  }
  if (normalized.code === 'daemon_unavailable') {
    return {
      origin: 'daemon',
      label: 'Daemon Offline',
      hint: 'Start or restart the local Backdit daemon.',
      retryable: true,
    };
  }
  if (normalized.code === 'insufficient_credit') {
    return {
      origin: 'p2p_network',
      label: 'Bilateral Credit Limit',
      hint: 'Remote hosts reached bootstrap/credit headroom; host data or wait for credit accrual.',
      retryable: normalized.retryable,
    };
  }
  if (normalized.code === 'insufficient_peers') {
    return {
      origin: 'p2p_network',
      label: 'Insufficient P2P Peers',
      hint: 'Wait for enough independent peers to connect before retrying.',
      retryable: normalized.retryable,
    };
  }
  if (P2P_CODES.has(normalized.code)) {
    return {
      origin: 'p2p_network',
      label: 'P2P Network / Placement',
      hint: 'Remote peer rejected or interrupted the placement operation (not a local credential issue).',
      retryable: normalized.retryable,
    };
  }
  if (
    normalized.code === 'disk_full' ||
    normalized.code === 'quota_exceeded' ||
    normalized.code === 'payload_too_large'
  ) {
    return {
      origin: 'local_io',
      label: 'Storage / Quota Limit',
      hint: 'Free local disk space or adjust quota/batch size.',
      retryable: false,
    };
  }
  return {
    origin: 'validation',
    label: 'Request / State Error',
    hint: normalized.details || 'Review input or refresh node state.',
    retryable: normalized.retryable,
  };
}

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
