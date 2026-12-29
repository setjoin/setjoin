import type { AvailabilityQuery, AvailabilityResult } from '$lib/types/jmap';

const MAX_PEER_COUNT = 32;
const MAX_WINDOW_COUNT = 7;
const MAX_WINDOW_HOURS = 26;
const MAX_SPAN_DAYS = 8;
const HOUR_MS = 3_600_000;
const DAY_MS = 86_400_000;
const GRID_MINUTES = 15;
const MAX_BIGINT_ID = '9223372036854775807';
const SUPPORTED_DURATIONS = new Set([15, 30, 45, 60, 90]);
const POSITIVE_ID_PATTERN = /^[1-9][0-9]*$/;
const INSTANT_PATTERN =
  /^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:[.]([0-9]+))?(Z|[+-][0-9]{2}:[0-9]{2})$/;
const ZERO_FRACTION_PATTERN = /^0{1,9}$/;
const MONTH_DAYS: readonly number[] = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
const QUERY_KEYS = ['personIds', 'windows', 'timeZone', 'durationMinutes'] as const;
const INTERVAL_KEYS = ['start', 'end'] as const;
const RESULT_KEYS = ['accountId', 'durationMinutes', 'windows', 'slots'] as const;
const WINDOW_KEYS = ['start', 'end', 'people'] as const;
const KNOWN_PERSON_KEYS = ['index', 'state', 'busy'] as const;
const UNKNOWN_PERSON_KEYS = ['index', 'state'] as const;
const SLOT_KEYS = [
  'windowIndex',
  'start',
  'end',
  'score',
  'contiguousFreeMinutes',
  'conflictCount'
] as const;

interface ParsedInstant {
  epochSeconds: number;
  fraction: string;
  epochMs: number;
}

interface ParsedWindow {
  startText: string;
  endText: string;
  start: ParsedInstant;
  end: ParsedInstant;
}

interface CheckedQuery {
  durationMinutes: number;
  personIds: readonly (string | null)[];
  windows: ParsedWindow[];
}

interface BusySpan {
  start: ParsedInstant;
  end: ParsedInstant;
}

interface CheckedWindow {
  hasUnknown: boolean;
  busy: BusySpan[];
}

interface CheckedSlot {
  score: number;
  start: ParsedInstant;
}

type CheckedPersonRow =
  | { index: number; unknown: true }
  | { index: number; unknown: false; busy: BusySpan[] };

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function hasExactKeys(value: Record<string, unknown>, expected: readonly string[]): boolean {
  const actual = Object.keys(value);
  if (actual.length !== expected.length) return false;
  for (const key of expected) {
    if (!Object.prototype.hasOwnProperty.call(value, key)) return false;
  }
  return true;
}

function isLeapYear(year: number): boolean {
  return year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
}

function daysInMonth(year: number, month: number): number {
  if (month === 2 && isLeapYear(year)) return 29;
  return MONTH_DAYS[month - 1] ?? 0;
}

function parseInstant(value: string, minutePrecision: boolean): ParsedInstant | null {
  const match = INSTANT_PATTERN.exec(value);
  if (match === null) return null;
  const year = Number(match[1] ?? '');
  const month = Number(match[2] ?? '');
  const day = Number(match[3] ?? '');
  const hour = Number(match[4] ?? '');
  const minute = Number(match[5] ?? '');
  const second = Number(match[6] ?? '');
  const hasFraction = match[7] !== undefined;
  const fractionText = match[7] ?? '';
  const zone = match[8] ?? '';
  if (month < 1 || month > 12) return null;
  if (day < 1 || day > daysInMonth(year, month)) return null;
  if (hour > 23 || minute > 59 || second > 59) return null;
  if (minutePrecision) {
    if (second !== 0 || (hasFraction && !ZERO_FRACTION_PATTERN.test(fractionText))) {
      return null;
    }
  }
  if (zone !== 'Z' && zone.length !== 6) return null;
  let offsetSeconds = 0;
  if (zone !== 'Z') {
    const sign = zone[0] === '+' ? 1 : -1;
    const offsetHour = Number(zone.slice(1, 3));
    const offsetMinute = Number(zone.slice(4, 6));
    if (offsetHour > 23 || offsetMinute > 59) return null;
    offsetSeconds = sign * (offsetHour * 3600 + offsetMinute * 60);
  }
  const date = new Date(0);
  date.setUTCFullYear(year, month - 1, day);
  date.setUTCHours(hour, minute, second, 0);
  const localMs = date.getTime();
  if (!Number.isFinite(localMs)) return null;
  if (
    date.getUTCFullYear() !== year ||
    date.getUTCMonth() !== month - 1 ||
    date.getUTCDate() !== day ||
    date.getUTCHours() !== hour ||
    date.getUTCMinutes() !== minute ||
    date.getUTCSeconds() !== second
  ) {
    return null;
  }
  const epochSeconds = localMs / 1000 - offsetSeconds;
  if (!Number.isSafeInteger(epochSeconds)) return null;
  const epochMs = epochSeconds * 1000;
  if (!Number.isSafeInteger(epochMs)) return null;
  return {
    epochSeconds,
    fraction: fractionText.replace(/0+$/, ''),
    epochMs
  };
}

function compareInstants(left: ParsedInstant, right: ParsedInstant): number {
  if (left.epochSeconds !== right.epochSeconds) {
    return left.epochSeconds < right.epochSeconds ? -1 : 1;
  }
  const width = Math.max(left.fraction.length, right.fraction.length);
  const leftFraction = left.fraction.padEnd(width, '0');
  const rightFraction = right.fraction.padEnd(width, '0');
  if (leftFraction === rightFraction) return 0;
  return leftFraction < rightFraction ? -1 : 1;
}

export function isPositiveBigIntId(value: unknown): value is string {
  if (typeof value !== 'string' || !POSITIVE_ID_PATTERN.test(value)) return false;
  if (value.length !== MAX_BIGINT_ID.length) return value.length < MAX_BIGINT_ID.length;
  return value <= MAX_BIGINT_ID;
}

function isIanaTimeZone(value: unknown): value is string {
  if (
    typeof value !== 'string' ||
    value.length === 0 ||
    value.trim() !== value ||
    value.startsWith('+') ||
    value.startsWith('-')
  ) {
    return false;
  }
  for (const character of value) {
    if (character.trim().length === 0) return false;
  }
  try {
    const resolved = new Intl.DateTimeFormat('en-US', { timeZone: value }).resolvedOptions().timeZone;
    return typeof resolved === 'string' && resolved.length > 0;
  } catch {
    return false;
  }
}

function isOrdinal(value: unknown, count: number): value is number {
  return typeof value === 'number' && Number.isInteger(value) && value >= 0 && value < count;
}

function checkAvailabilityQuery(accountId: string, value: unknown): CheckedQuery {
  if (!isPositiveBigIntId(accountId)) {
    throw new Error('A verified primary calendar account is required.');
  }
  if (!isRecord(value) || !hasExactKeys(value, QUERY_KEYS)) {
    throw new Error('Invalid availability query shape.');
  }
  const rawPersonIds = value.personIds;
  if (!Array.isArray(rawPersonIds)) {
    throw new Error('personIds must be an explicit array.');
  }
  if (rawPersonIds.length > MAX_PEER_COUNT) {
    throw new Error(`At most ${MAX_PEER_COUNT} additional people can be checked in one read.`);
  }
  const personIds: (string | null)[] = [];
  const seenIds = new Set<string>();
  for (const personId of rawPersonIds) {
    if (personId === null) {
      personIds.push(null);
      continue;
    }
    if (!isPositiveBigIntId(personId)) {
      throw new Error('Each personId must be a canonical positive directory identifier.');
    }
    if (seenIds.has(personId)) {
      throw new Error('Each personId may appear only once.');
    }
    seenIds.add(personId);
    personIds.push(personId);
  }
  const rawWindows = value.windows;
  if (!Array.isArray(rawWindows) || rawWindows.length < 1 || rawWindows.length > MAX_WINDOW_COUNT) {
    throw new Error(`windows must contain 1 to ${MAX_WINDOW_COUNT} checked intervals.`);
  }
  const windows: ParsedWindow[] = [];
  let firstStart: ParsedInstant | null = null;
  let previousEnd: ParsedInstant | null = null;
  let lastEnd: ParsedInstant | null = null;
  for (const rawWindow of rawWindows) {
    if (!isRecord(rawWindow) || !hasExactKeys(rawWindow, INTERVAL_KEYS)) {
      throw new Error('Each availability window must contain start and end.');
    }
    const startText = rawWindow.start;
    const endText = rawWindow.end;
    if (typeof startText !== 'string' || typeof endText !== 'string') {
      throw new Error('Each window start and end must be an RFC 3339 string.');
    }
    const start = parseInstant(startText, true);
    const end = parseInstant(endText, true);
    if (start === null || end === null) {
      throw new Error('Each window must use valid local dates, minute precision and an explicit offset.');
    }
    if (compareInstants(start, end) >= 0) {
      throw new Error('Each window must have a positive duration.');
    }
    if (end.epochMs - start.epochMs > MAX_WINDOW_HOURS * HOUR_MS) {
      throw new Error(`A window cannot exceed ${MAX_WINDOW_HOURS} elapsed hours.`);
    }
    if (previousEnd !== null && compareInstants(previousEnd, start) > 0) {
      throw new Error('Windows must be ordered and non-overlapping.');
    }
    if (firstStart === null) firstStart = start;
    previousEnd = end;
    lastEnd = end;
    windows.push({ startText, endText, start, end });
  }
  if (firstStart === null || lastEnd === null) {
    throw new Error('Invalid availability windows.');
  }
  if (lastEnd.epochMs - firstStart.epochMs > MAX_SPAN_DAYS * DAY_MS) {
    throw new Error('The checked windows cannot span more than eight elapsed days.');
  }
  if (!isIanaTimeZone(value.timeZone)) {
    throw new Error('timeZone must be a valid IANA display time zone.');
  }
  const durationMinutes = value.durationMinutes;
  if (
    typeof durationMinutes !== 'number' ||
    !Number.isInteger(durationMinutes) ||
    !SUPPORTED_DURATIONS.has(durationMinutes)
  ) {
    throw new Error('durationMinutes must be one of the selector values.');
  }
  return { durationMinutes, personIds, windows };
}

function validatePersonRow(
  value: unknown,
  window: ParsedWindow,
  rowCount: number
): CheckedPersonRow | null {
  if (!isRecord(value)) return null;
  const rawIndex = value.index;
  if (!isOrdinal(rawIndex, rowCount)) return null;
  if (value.state === 'unknown') {
    if (!hasExactKeys(value, UNKNOWN_PERSON_KEYS)) return null;
    return { index: rawIndex, unknown: true };
  }
  if (value.state !== 'known') return null;
  if (!hasExactKeys(value, KNOWN_PERSON_KEYS)) return null;
  const rawBusy = value.busy;
  if (!Array.isArray(rawBusy)) return null;
  const spans: BusySpan[] = [];
  let previousEnd: ParsedInstant | null = null;
  for (const rawSpan of rawBusy) {
    if (!isRecord(rawSpan) || !hasExactKeys(rawSpan, INTERVAL_KEYS)) return null;
    const startText = rawSpan.start;
    const endText = rawSpan.end;
    if (typeof startText !== 'string' || typeof endText !== 'string') return null;
    const start = parseInstant(startText, false);
    const end = parseInstant(endText, false);
    if (start === null || end === null) return null;
    if (compareInstants(start, end) >= 0) return null;
    if (compareInstants(start, window.start) < 0 || compareInstants(end, window.end) > 0) {
      return null;
    }
    if (previousEnd !== null && compareInstants(previousEnd, start) >= 0) return null;
    previousEnd = end;
    spans.push({ start, end });
  }
  return { index: rawIndex, unknown: false, busy: spans };
}

function validateResponseWindow(
  value: unknown,
  expected: ParsedWindow,
  personIds: readonly (string | null)[]
): CheckedWindow | null {
  if (!isRecord(value) || !hasExactKeys(value, WINDOW_KEYS)) return null;
  if (typeof value.start !== 'string' || typeof value.end !== 'string') return null;
  const parsedStart = parseInstant(value.start, true);
  const parsedEnd = parseInstant(value.end, true);
  if (!parsedStart || !parsedEnd ||
      compareInstants(parsedStart, expected.start) !== 0 ||
      compareInstants(parsedEnd, expected.end) !== 0) return null;
  const rawPeople = value.people;
  const rowCount = personIds.length + 1;
  if (!Array.isArray(rawPeople) || rawPeople.length !== rowCount) return null;
  const seen = new Set<number>();
  const busy: BusySpan[] = [];
  let hasUnknown = false;
  for (const rawPerson of rawPeople) {
    const row = validatePersonRow(rawPerson, expected, rowCount);
    if (row === null || seen.has(row.index) || row.index !== seen.size) return null;
    if (row.index > 0 && personIds[row.index - 1] === null && !row.unknown) return null;
    seen.add(row.index);
    if (row.unknown) {
      hasUnknown = true;
    } else {
      busy.push(...row.busy);
    }
  }
  if (seen.size !== rowCount) return null;
  return { hasUnknown, busy };
}

function checkSlot(
  value: unknown,
  query: CheckedQuery,
  checkedWindows: readonly CheckedWindow[]
): CheckedSlot | null {
  if (!isRecord(value) || !hasExactKeys(value, SLOT_KEYS)) return null;
  const rawWindowIndex = value.windowIndex;
  if (!isOrdinal(rawWindowIndex, query.windows.length)) return null;
  const expectedWindow = query.windows[rawWindowIndex];
  const checkedWindow = checkedWindows[rawWindowIndex];
  if (expectedWindow === undefined || checkedWindow === undefined || checkedWindow.hasUnknown) {
    return null;
  }
  const startText = value.start;
  const endText = value.end;
  if (typeof startText !== 'string' || typeof endText !== 'string') return null;
  const start = parseInstant(startText, true);
  const end = parseInstant(endText, true);
  if (start === null || end === null) return null;
  if (compareInstants(start, end) >= 0) return null;
  if (end.epochMs - start.epochMs !== query.durationMinutes * 60_000) return null;
  if (compareInstants(start, expectedWindow.start) < 0) return null;
  if (compareInstants(end, expectedWindow.end) > 0) return null;
  if (value.conflictCount !== 0) return null;
  if ((start.epochMs - expectedWindow.start.epochMs) % (GRID_MINUTES * 60_000) !== 0) return null;
  const score = value.score;
  if (typeof score !== 'number' || !Number.isFinite(score)) return null;
  const contiguous = value.contiguousFreeMinutes;
  if (typeof contiguous !== 'number' || !Number.isInteger(contiguous)) return null;
  if (contiguous < query.durationMinutes) return null;
  let freeStart = expectedWindow.start;
  let freeEnd = expectedWindow.end;
  for (const span of checkedWindow.busy) {
    if (compareInstants(span.end, start) <= 0) {
      if (compareInstants(span.end, freeStart) > 0) freeStart = span.end;
    } else if (compareInstants(span.start, end) >= 0) {
      if (compareInstants(span.start, freeEnd) < 0) freeEnd = span.start;
    } else {
      return null;
    }
  }
  // Count only whole minutes between the nearest busy spans across all people.
  const seconds = freeEnd.epochSeconds - freeStart.epochSeconds;
  if (contiguous * 60 > seconds ||
      (contiguous * 60 === seconds && freeStart.fraction > freeEnd.fraction)) return null;
  return { score, start };
}

function isAvailabilityResult(
  value: unknown,
  accountId: string,
  query: CheckedQuery
): value is AvailabilityResult {
  if (!isRecord(value) || !hasExactKeys(value, RESULT_KEYS)) return false;
  if (value.accountId !== accountId || value.durationMinutes !== query.durationMinutes) {
    return false;
  }
  const rawWindows = value.windows;
  if (!Array.isArray(rawWindows) || !rawWindows.length || rawWindows.length > query.windows.length) return false;
  const checkedWindows: CheckedWindow[] = [];
  let hasUnknown = false;
  for (let index = 0; index < rawWindows.length; index += 1) {
    const expected = query.windows[index];
    if (expected === undefined) return false;
    const checked = validateResponseWindow(rawWindows[index], expected, query.personIds);
    if (checked === null) return false;
    checkedWindows.push(checked);
    if (checked.hasUnknown) hasUnknown = true;
  }
  const rawSlots = value.slots;
  if (!Array.isArray(rawSlots) || rawSlots.length > 20) return false;
  if (hasUnknown && rawSlots.length > 0) return false;
  if (rawWindows.length < query.windows.length && rawSlots.length !== 20) return false;
  const seenStarts = new Set<number>();
  let previousSlot: CheckedSlot | null = null;
  for (const rawSlot of rawSlots) {
    const slot = checkSlot(rawSlot, query, checkedWindows);
    if (slot === null) return false;
    if (seenStarts.has(slot.start.epochMs)) return false;
    seenStarts.add(slot.start.epochMs);
    if (previousSlot !== null) {
      if (slot.score > previousSlot.score) return false;
      if (
        slot.score === previousSlot.score &&
        compareInstants(previousSlot.start, slot.start) > 0
      ) {
        return false;
      }
    }
    previousSlot = slot;
  }
  return true;
}

export function validateAvailabilityQuery(accountId: string, query: AvailabilityQuery): void {
  checkAvailabilityQuery(accountId, query);
}

export function checkedAvailability(
  accountId: string,
  query: AvailabilityQuery,
  body: unknown
): AvailabilityResult {
  const checkedQuery = checkAvailabilityQuery(accountId, query);
  if (!isAvailabilityResult(body, accountId, checkedQuery)) {
    throw new Error('Invalid calendar availability response.');
  }
  return body;
}
