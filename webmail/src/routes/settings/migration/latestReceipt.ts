const MAX_INT64 = '9223372036854775807';
const SOURCE_ORDER = ['imap', 'ics', 'vcf', 'ews', 'm365'] as const;
const JOB_STATUSES = ['pending', 'testing', 'fetching', 'importing', 'paused', 'completed', 'failed', 'cancelled'] as const;

type Source = (typeof SOURCE_ORDER)[number];
type JobStatus = (typeof JOB_STATUSES)[number];
type AttachmentProgress = { imported?: number; skipped?: number };
type ConnectorProgress = { imported?: number; items_done?: number; items_failed?: number };
type Progress = { connector?: ConnectorProgress; ics?: AttachmentProgress; vcf?: AttachmentProgress };

export type LatestReceipt =
  | { projection: 'latest'; status: 'none' }
  | { projection: 'latest'; status: JobStatus; id: string; sources: Source[]; progress: Progress };

const NONE_KEYS = ['projection', 'status'] as const;
const RECEIPT_KEYS = ['projection', 'status', 'id', 'sources', 'progress'] as const;
const CONNECTOR_KEYS = ['imported', 'items_done', 'items_failed'] as const;
const ATTACHMENT_KEYS = ['imported', 'skipped'] as const;
const PROGRESS_KEYS = ['connector', 'ics', 'vcf'] as const;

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

function parseProgress(value: unknown): Progress | null {
  if (!isRecord(value) || !hasOnlyKeys(value, PROGRESS_KEYS)) return null;
  const progress: Progress = {};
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

export function parseLatestReceipt(value: unknown): LatestReceipt | null {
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
  const progress = parseProgress(value.progress);
  if (progress === null) return null;
  return { projection: 'latest', status, id: value.id, sources, progress };
}
