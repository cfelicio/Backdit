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

export interface DiscoveredCapsuleSummary {
  found: boolean;
  capsule_sequence: number | null;
  capsule_published_unix: number | null;
  confirming_hosts: number;
  equivocation_detected?: boolean;
  reason?: string | null;
}

export function defaultChunksDirForDataDir(dir: string): string {
  if (typeof dir !== 'string' || !dir.trim()) return '';
  const base = dir.trim().replace(/[\\/]+$/, '');
  const sep = base.includes('\\') ? '\\' : '/';
  return `${base}${sep}chunks`;
}

export function normalizeWizardPath(path: string): string {
  if (typeof path !== 'string') return '';
  const normalized = path.trim().replace(/[\\/]+$/, '');
  return normalized.toLowerCase();
}

export function isChildOf(child: string, parent: string): boolean {
  if (!child || !parent) return false;
  const nChild = normalizeWizardPath(child);
  const nParent = normalizeWizardPath(parent);
  if (!nChild || !nParent) return false;
  return nChild.startsWith(`${nParent}\\`) || nChild.startsWith(`${nParent}/`);
}

export function pathsOverlap(a: string, b: string): boolean {
  if (!a || !b) return false;
  const na = normalizeWizardPath(a);
  const nb = normalizeWizardPath(b);
  if (!na || !nb) return false;
  return na === nb || isChildOf(na, nb) || isChildOf(nb, na);
}

export function validateNetworkStorageStep(
  dataDir: string,
  chunksDir: string
): NetworkStorageValidation {
  const cleanData = typeof dataDir === 'string' ? dataDir.trim() : '';
  const cleanChunks = typeof chunksDir === 'string' ? chunksDir.trim() : '';

  if (!cleanData || !cleanChunks) {
    return {
      valid: false,
      error: 'Select both a Node Data folder and a Hosted Shards folder to continue.',
      chunksInsideData: false,
    };
  }

  if (normalizeWizardPath(cleanData) === normalizeWizardPath(cleanChunks)) {
    return {
      valid: false,
      error: 'Hosted Shards folder cannot be the same as your Node Data folder.',
      chunksInsideData: false,
    };
  }

  if (isChildOf(cleanData, cleanChunks)) {
    return {
      valid: false,
      error: 'Hosted Shards folder cannot contain your Node Data folder.',
      chunksInsideData: false,
    };
  }

  return {
    valid: true,
    error: null,
    chunksInsideData: isChildOf(cleanChunks, cleanData),
  };
}

export function parseBootnodeInput(raw: string): string[] {
  if (typeof raw !== 'string' || !raw.trim()) return [];
  const seen = new Set<string>();
  const out: string[] = [];
  for (const part of raw.split(/[\r\n,]+/)) {
    const trimmed = part.trim();
    if (!trimmed || seen.has(trimmed)) continue;
    seen.add(trimmed);
    out.push(trimmed);
  }
  return out;
}

export function buildInitPayload({
  dataDir,
  chunksDir,
  quotaGB,
  port = 9010,
  bootnodes,
}: BuildInitPayloadArgs): InitPayload {
  const cleanChunks = typeof chunksDir === 'string' ? chunksDir.trim() : '';
  const parsedQuota = Number.parseInt(String(quotaGB ?? ''), 10);
  const parsedBootnodes = Array.isArray(bootnodes)
    ? parseBootnodeInput(bootnodes.join('\n'))
    : typeof bootnodes === 'string'
      ? parseBootnodeInput(bootnodes)
      : [];

  const payload: InitPayload = {
    data_dir: typeof dataDir === 'string' ? dataDir.trim() : '',
    chunks_dir: cleanChunks || undefined,
    quota_gb: Number.isFinite(parsedQuota) && parsedQuota >= 1 ? parsedQuota : 50,
    port,
  };
  if (parsedBootnodes.length > 0) {
    payload.bootnodes = parsedBootnodes;
  }
  return payload;
}

export function formatDiscoveredCapsuleBanner(
  summary: DiscoveredCapsuleSummary | null | undefined
): string | null {
  if (!summary || !summary.found || summary.capsule_sequence == null) {
    return null;
  }
  const dateText =
    typeof summary.capsule_published_unix === 'number' && summary.capsule_published_unix > 0
      ? new Date(summary.capsule_published_unix * 1000)
          .toISOString()
          .replace('T', ' ')
          .slice(0, 19) + ' UTC'
      : 'Unknown timestamp';
  const hosts = typeof summary.confirming_hosts === 'number' ? summary.confirming_hosts : 0;
  const base = `Discovered Recovery Capsule #${summary.capsule_sequence} · Published ${dateText} · Confirmed across ${hosts} ${hosts === 1 ? 'host' : 'hosts'}`;
  if (summary.equivocation_detected) {
    return `${base} · Warning: conflicting signed capsules detected at this sequence`;
  }
  if (hosts > 0 && hosts < 3) {
    return `${base} · Low quorum (< 3 hosts — verify with offline checkpoint if available)`;
  }
  return base;
}
