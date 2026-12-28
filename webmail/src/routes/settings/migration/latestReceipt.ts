import {
  permissions, pstAccounting, type Checkpoint, type Delegate, type Grants,
  type MigrationReview, type PstImport, type ReviewOwner
} from './migrationStatus';

const MAX_INT64 = '9223372036854775807';
const SOURCE_ORDER = ['imap', 'ics', 'vcf', 'ews', 'm365', 'pst'] as const;
const JOB_STATUSES = ['pending', 'testing', 'fetching', 'importing', 'paused', 'completed', 'failed', 'cancelled'] as const;

type Source = (typeof SOURCE_ORDER)[number];
type JobStatus = (typeof JOB_STATUSES)[number];
type AttachmentProgress = { imported?: number; skipped?: number };
type ConnectorProgress = { imported?: number; items_done?: number; items_failed?: number };
type Progress = { connector?: ConnectorProgress; ics?: AttachmentProgress; vcf?: AttachmentProgress; review?: MigrationReview };

export type LatestReceipt =
  | { projection: 'latest'; status: 'none' }
  | { projection: 'latest'; status: JobStatus; id: string; sources: Source[]; progress: Progress };

const NONE_KEYS = ['projection', 'status'] as const;
const RECEIPT_KEYS = ['projection', 'status', 'id', 'sources', 'progress'] as const;
const CONNECTOR_KEYS = ['imported', 'items_done', 'items_failed'] as const;
const ATTACHMENT_KEYS = ['imported', 'skipped'] as const;
const PROGRESS_KEYS = ['connector', 'ics', 'vcf', 'review'] as const;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function hasExactKeys(value: Record<string, unknown>, keys: readonly string[]): boolean {
  const actual = Object.keys(value);
  return actual.length === keys.length && actual.every((key) => keys.includes(key));
}

function hasOnlyKeys(value: Record<string, unknown>, keys: readonly string[]): boolean {
  return Object.keys(value).every((key) => keys.includes(key));
}

function isCounter(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
}

function isValidId(value: unknown): value is string {
  if (typeof value !== 'string' || !/^[1-9][0-9]*$/.test(value)) return false;
  if (value.length > MAX_INT64.length) return false;
  return value.length < MAX_INT64.length || value <= MAX_INT64;
}

function isJobStatus(value: unknown): value is JobStatus {
  return typeof value === 'string' && JOB_STATUSES.some((status) => status === value);
}

function parseConnector(value: unknown): ConnectorProgress | null {
  if (!isRecord(value) || !hasOnlyKeys(value, CONNECTOR_KEYS)) return null;
  const keys = Object.keys(value);
  if (keys.length === 0) return null;
  const result: ConnectorProgress = {};
  for (const key of keys) {
    const count = value[key];
    if (!isCounter(count)) return null;
    if (key === 'imported') result.imported = count;
    else if (key === 'items_done') result.items_done = count;
    else if (key === 'items_failed') result.items_failed = count;
    else return null;
  }
  return result;
}

function parseAttachment(value: unknown): AttachmentProgress | null {
  if (!isRecord(value) || !hasOnlyKeys(value, ATTACHMENT_KEYS)) return null;
  const keys = Object.keys(value);
  if (keys.length === 0) return null;
  const result: AttachmentProgress = {};
  for (const key of keys) {
    const count = value[key];
    if (!isCounter(count)) return null;
    if (key === 'imported') result.imported = count;
    else if (key === 'skipped') result.skipped = count;
    else return null;
  }
  return result;
}

function isGrants(value: unknown): value is Grants {
  return isRecord(value) && hasExactKeys(value, permissions)
    && permissions.every(key => typeof value[key] === 'boolean');
}

function parseDelegates(value: unknown): Delegate[] | null {
  if (!Array.isArray(value)) return null;
  const pairs = new Set<string>();
  const delegates: Delegate[] = [];
  for (const row of value) {
    if (!isRecord(row) || !hasExactKeys(row, ['mailbox_id', 'delegate_id', 'source', 'target'])
      || !isValidId(row.mailbox_id) || !isValidId(row.delegate_id)
      || !isGrants(row.source) || !isGrants(row.target)) return null;
    const pair = row.mailbox_id + '/' + row.delegate_id;
    if (pairs.has(pair)) return null;
    pairs.add(pair);
    delegates.push({ mailbox_id: row.mailbox_id, delegate_id: row.delegate_id, source: row.source, target: row.target });
  }
  return delegates;
}

function isCheckpoint(value: unknown): value is Checkpoint {
  return isRecord(value) && hasExactKeys(value, ['watermark', 'resumable', 'finished', 'errors', 'skipped'])
    && (value.watermark === null || isCounter(value.watermark))
    && typeof value.resumable === 'boolean' && typeof value.finished === 'boolean'
    && isCounter(value.errors) && isCounter(value.skipped);
}

function isPst(value: unknown): value is PstImport {
  return isRecord(value)
    && hasOnlyKeys(value, ['source_manifest_sha256', 'total', 'imported', 'corrupt', 'skipped', 'corrupt_acknowledged'])
    && typeof value.source_manifest_sha256 === 'string'
    && typeof value.total === 'number' && typeof value.imported === 'number'
    && typeof value.corrupt === 'number' && typeof value.skipped === 'number'
    && (!('corrupt_acknowledged' in value) || typeof value.corrupt_acknowledged === 'boolean');
}

// Optional owner-only summary. Only the server can attest tenant membership and
// authorization. Never accept provider cursors, raw UIDs or item error details.
function parseReview(value: unknown, id: string, owner?: ReviewOwner): MigrationReview | null {
  if (!owner || !isRecord(value) || !hasOnlyKeys(value, [
    'job_id', 'owner_id', 'mailbox_id', 'authorized', 'same_tenant', 'delegates', 'recurring', 'checkpoint', 'pst'
  ])) return null;
  if (value.authorized !== true || value.same_tenant !== true || value.job_id !== id
    || !isCounter(owner.userId) || owner.userId === 0 || value.owner_id !== owner.userId
    || !owner.mailboxId.trim() || value.mailbox_id !== owner.mailboxId) return null;
  const review: MigrationReview = {};
  if ('delegates' in value) {
    const delegates = parseDelegates(value.delegates);
    if (delegates === null) return null;
    review.delegates = delegates;
  }
  if ('recurring' in value) {
    const series = value.recurring;
    if (!isRecord(series) || !hasExactKeys(series, ['total', 'preserved'])
      || !isCounter(series.total) || !isCounter(series.preserved) || series.preserved > series.total) return null;
    review.recurring = { total: series.total, preserved: series.preserved };
  }
  if ('checkpoint' in value) {
    if (!isCheckpoint(value.checkpoint)) return null;
    review.checkpoint = value.checkpoint;
  }
  if ('pst' in value) {
    if (!isPst(value.pst) || !pstAccounting(value.pst)) return null;
    review.pst = value.pst;
  }
  return review;
}

function parseProgress(value: unknown, id: string, owner?: ReviewOwner): Progress | null {
  if (!isRecord(value) || !hasOnlyKeys(value, PROGRESS_KEYS)) return null;
  const progress: Progress = {};
  if ('review' in value) {
    const review = parseReview(value.review, id, owner);
    if (!review) return null;
    progress.review = review;
  }
  if ('connector' in value) {
    const connector = parseConnector(value.connector);
    if (connector === null) return null;
    progress.connector = connector;
  }
  if ('ics' in value) {
    const ics = parseAttachment(value.ics);
    if (ics === null) return null;
    progress.ics = ics;
  }
  if ('vcf' in value) {
    const vcf = parseAttachment(value.vcf);
    if (vcf === null) return null;
    progress.vcf = vcf;
  }
  return progress;
}

function parseSources(value: unknown): Source[] | null {
  if (!Array.isArray(value)) return null;
  const sources: Source[] = [];
  let previousIndex = -1;
  for (const item of value) {
    if (typeof item !== 'string') return null;
    const index = SOURCE_ORDER.findIndex((source) => source === item);
    if (index <= previousIndex) return null;
    const source = SOURCE_ORDER[index];
    if (source === undefined) return null;
    sources.push(source);
    previousIndex = index;
  }
  return sources;
}

export function parseLatestReceipt(value: unknown, owner?: ReviewOwner): LatestReceipt | null {
  if (!isRecord(value)) return null;
  if (value.projection !== 'latest') return null;
  const status = value.status;
  if (status === 'none') {
    if (!hasExactKeys(value, NONE_KEYS)) return null;
    return { projection: 'latest', status: 'none' };
  }
  if (!isJobStatus(status)) return null;
  if (!hasExactKeys(value, RECEIPT_KEYS)) return null;
  if (!isValidId(value.id)) return null;
  const sources = parseSources(value.sources);
  if (sources === null) return null;
  const progress = parseProgress(value.progress, value.id, owner);
  if (progress === null || (progress.review?.pst && !sources.includes('pst'))) return null;
  return { projection: 'latest', status, id: value.id, sources, progress };
}
