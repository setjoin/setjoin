import type { HttpOptions } from '$lib/http';
import { adminFetch } from './transport';

export type MailRequest = Pick<HttpOptions, 'signal' | 'stillCurrent'>;

function current(request?: MailRequest) {
  if (request?.signal?.aborted || request?.stillCurrent?.() === false) {
    throw new DOMException('Operation expired', 'AbortError');
  }
}

export function verifyReceipt(condition: unknown): asserts condition {
  if (!condition) throw new Error('Unconfirmed administration response');
}

export function validId(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value > 0;
}

export function requireRows<T extends { id: number }>(rows: T[], valid: (row: T) => boolean): T[] {
  const ids = new Set<number>();
  verifyReceipt(Array.isArray(rows));
  for (const row of rows) {
    verifyReceipt(validId(row?.id) && !ids.has(row.id) && valid(row));
    ids.add(row.id);
  }
  return rows;
}

// The transport guards dispatch (including admission recovery). A successful
// HTTP response can still arrive after the view, actor or selection changed.
export async function mailResponse(
  path: string, request: MailRequest | undefined, status: number | readonly number[], options: HttpOptions = {},
) {
  current(request);
  const response = await adminFetch(path, {
    ...options, signal: request?.signal, stillCurrent: request?.stillCurrent,
  });
  current(request);
  verifyReceipt(typeof status === 'number' ? response.status === status : status.includes(response.status));
  return response;
}

export async function mailJson<T>(
  path: string, request: MailRequest | undefined, status: number | readonly number[], options: HttpOptions = {},
): Promise<T> {
  const response = await mailResponse(path, request, status, options);
  current(request);
  const value: unknown = await response.json();
  current(request);
  return value as T;
}

export async function mailboxBlob(path: string, request: MailRequest | undefined, type: string) {
  const response = await mailResponse(path, request, 200);
  current(request);
  verifyReceipt(response.headers.get('content-type')?.split(';')[0].trim().toLowerCase() === type);
  const blob = await response.blob();
  current(request);
  return blob;
}
