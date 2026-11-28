// Pure API Error normalization and types (CommonJS for offline node --test compatibility)

class ApiError extends Error {
  constructor(envelope, status) {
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

function errorEnvelope(value) {
  if (value == null || typeof value !== 'object') return undefined;
  if (
    typeof value.code !== 'string' ||
    typeof value.message !== 'string' ||
    typeof value.details !== 'string' ||
    typeof value.retryable !== 'boolean'
  ) {
    return undefined;
  }
  return value;
}

function localFailure(code, message, details, retryable = false) {
  return { code, message, details, retryable };
}

function normalizeApiError(error) {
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

const P2P_CODES = new Set([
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
function classifyErrorOrigin(errorOrMessage) {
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

module.exports = {
  ApiError,
  classifyErrorOrigin,
  errorEnvelope,
  localFailure,
  normalizeApiError,
};
