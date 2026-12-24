/**
 * Threat-flow view types and view-specific response mapping.
 *
 * Maps GET /admin/threat/{view} envelopes into explicit rows per view.
 * Missing or empty server fields remain null instead of being guessed.
 */

import { localeCode } from '$lib/i18n';

export const THREAT_VIEWS = ['attempts', 'lockouts', 'feed-blocks', 'rate-counters'] as const;
export type ThreatViewSlug = (typeof THREAT_VIEWS)[number];

export type RiskLevel = 'low' | 'medium' | 'high';
export type BadgeVariantName = 'neutral' | 'success' | 'warning' | 'danger' | 'info' | 'accent';

export interface ThreatApiResponse {
	rows: Record<string, unknown>[];
	total: number;
	limit: number;
	offset: number;
}

export interface ThreatBaseRow {
	id: number;
	view: ThreatViewSlug;
}

export interface ThreatAttemptRow extends ThreatBaseRow {
	view: 'attempts';
	occurredAt: string | null;
	sourceIp: string | null;
	targetUsername: string | null;
	protocol: string | null;
	outcome: string | null;
	failureReason: string | null;
	geoCountry: string | null;
}

export interface ThreatLockoutRow extends ThreatBaseRow {
	view: 'lockouts';
	lockoutKey: string | null;
	failedCount: number | null;
	lockedUntil: string | null;
	escalationLevel: number | null;
	updatedAt: string | null;
}

export interface ThreatFeedBlockRow extends ThreatBaseRow {
	view: 'feed-blocks';
	cidr: string | null;
	source: string | null;
	addedAt: string | null;
}

export interface ThreatRateCounterRow extends ThreatBaseRow {
	view: 'rate-counters';
	key: string | null;
	count: number | null;
	windowStart: string | null;
	blockedUntil: string | null;
}

export type ThreatRow = ThreatAttemptRow | ThreatLockoutRow | ThreatFeedBlockRow | ThreatRateCounterRow;

export interface ParsedThreatResult {
	rows: ThreatRow[];
	total: number;
	limit: number;
	offset: number;
}

export type ThreatDataErrorCode =
	| 'invalid_response'
	| 'invalid_csv'
	| 'unexpected_media_type'
	| 'too_many_records';

export class ThreatDataError extends Error {
	readonly code: ThreatDataErrorCode;

	constructor(code: ThreatDataErrorCode, message = code) {
		super(message);
		this.name = 'ThreatDataError';
		this.code = code;
	}
}

export function isThreatViewSlug(value: unknown): value is ThreatViewSlug {
	return typeof value === 'string' && (THREAT_VIEWS as readonly string[]).includes(value);
}

function invalid(): never {
	throw new ThreatDataError('invalid_response');
}

function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function readOptionalString(row: Record<string, unknown>, key: string): string | null {
	const value = row[key];
	if (value === undefined || value === null) return null;
	if (typeof value !== 'string') invalid();
	return value.trim().length === 0 ? null : value;
}

function readOptionalTimestamp(row: Record<string, unknown>, key: string): string | null {
	const value = readOptionalString(row, key);
	if (value === null) return null;
	if (!Number.isFinite(Date.parse(value))) invalid();
	return value;
}

function readOptionalCount(row: Record<string, unknown>, key: string): number | null {
	const value = row[key];
	if (value === undefined || value === null) return null;
	if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 0) invalid();
	return value;
}

function hasExpectedField(row: Record<string, unknown>, keys: readonly string[]): boolean {
	return keys.some((key) => {
		const value = row[key];
		if (value === undefined || value === null) return false;
		if (typeof value === 'string') return value.trim().length > 0;
		return typeof value === 'number';
	});
}

function readEnvelopeCount(data: Record<string, unknown>, key: string): number {
	const value = data[key];
	if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 0) invalid();
	return value;
}

let nextRowId = 0;

function allocateRowId(): number {
	nextRowId = nextRowId >= Number.MAX_SAFE_INTEGER ? 1 : nextRowId + 1;
	return nextRowId;
}

function parseAttemptRow(raw: Record<string, unknown>): ThreatAttemptRow {
	if (!hasExpectedField(raw, ['occurredAt', 'sourceIp', 'targetUsername', 'protocol', 'outcome', 'failureReason', 'geoCountry'])) invalid();
	return {
		id: allocateRowId(),
		view: 'attempts',
		occurredAt: readOptionalTimestamp(raw, 'occurredAt'),
		sourceIp: readOptionalString(raw, 'sourceIp'),
		targetUsername: readOptionalString(raw, 'targetUsername'),
		protocol: readOptionalString(raw, 'protocol'),
		outcome: readOptionalString(raw, 'outcome'),
		failureReason: readOptionalString(raw, 'failureReason'),
		geoCountry: readOptionalString(raw, 'geoCountry'),
	};
}

function parseLockoutRow(raw: Record<string, unknown>): ThreatLockoutRow {
	if (!hasExpectedField(raw, ['lockoutKey', 'failedCount', 'lockedUntil', 'escalationLevel', 'updatedAt'])) invalid();
	return {
		id: allocateRowId(),
		view: 'lockouts',
		lockoutKey: readOptionalString(raw, 'lockoutKey'),
		failedCount: readOptionalCount(raw, 'failedCount'),
		lockedUntil: readOptionalTimestamp(raw, 'lockedUntil'),
		escalationLevel: readOptionalCount(raw, 'escalationLevel'),
		updatedAt: readOptionalTimestamp(raw, 'updatedAt'),
	};
}

function parseFeedBlockRow(raw: Record<string, unknown>): ThreatFeedBlockRow {
	if (!hasExpectedField(raw, ['cidr', 'source', 'addedAt'])) invalid();
	return {
		id: allocateRowId(),
		view: 'feed-blocks',
		cidr: readOptionalString(raw, 'cidr'),
		source: readOptionalString(raw, 'source'),
		addedAt: readOptionalTimestamp(raw, 'addedAt'),
	};
}

function parseRateCounterRow(raw: Record<string, unknown>): ThreatRateCounterRow {
	if (!hasExpectedField(raw, ['key', 'count', 'windowStart', 'blockedUntil'])) invalid();
	return {
		id: allocateRowId(),
		view: 'rate-counters',
		key: readOptionalString(raw, 'key'),
		count: readOptionalCount(raw, 'count'),
		windowStart: readOptionalTimestamp(raw, 'windowStart'),
		blockedUntil: readOptionalTimestamp(raw, 'blockedUntil'),
	};
}

function parseRow(view: ThreatViewSlug, raw: Record<string, unknown>): ThreatRow {
	switch (view) {
		case 'attempts':
			return parseAttemptRow(raw);
		case 'lockouts':
			return parseLockoutRow(raw);
		case 'feed-blocks':
			return parseFeedBlockRow(raw);
		case 'rate-counters':
			return parseRateCounterRow(raw);
	}
}

export function parseThreatResponse(view: ThreatViewSlug, data: unknown): ParsedThreatResult {
	if (!isRecord(data)) invalid();
	const rows = data.rows;
	if (!Array.isArray(rows)) invalid();
	const total = readEnvelopeCount(data, 'total');
	const limit = readEnvelopeCount(data, 'limit');
	const offset = readEnvelopeCount(data, 'offset');
	const parsedRows = rows.map((raw) => {
		if (!isRecord(raw)) invalid();
		return parseRow(view, raw);
	});
	return { rows: parsedRows, total, limit, offset };
}

export function formatThreatTime(iso: string | null): string | null {
	if (iso === null) return null;
	const date = new Date(iso);
	if (Number.isNaN(date.getTime())) return null;
	try {
		return new Intl.DateTimeFormat(localeCode(), {
			year: 'numeric',
			month: 'short',
			day: '2-digit',
			hour: '2-digit',
			minute: '2-digit',
			second: '2-digit',
			hourCycle: 'h23',
			timeZoneName: 'short',
		}).format(date);
	} catch {
		return null;
	}
}

export function riskBars(level: string): number {
	switch (level) {
		case 'high':
			return 3;
		case 'medium':
			return 2;
		case 'low':
			return 1;
		default:
			return 0;
	}
}

export type ThreatAction = 'Block' | 'Tarpit' | 'CAPTCHA' | 'Allow' | 'Challenge' | 'Pass';

export interface ThreatFlow {
	id: number;
	time: string;
	src: string;
	country: string;
	dst: string;
	service: string;
	risk: RiskLevel;
	rule: string;
	action: ThreatAction;
}

export function actionBadgeVariant(action: string): BadgeVariantName {
	switch (action) {
		case 'Block':
			return 'danger';
		case 'Tarpit':
			return 'warning';
		case 'CAPTCHA':
			return 'info';
		case 'Challenge':
			return 'info';
		case 'Allow':
			return 'success';
		case 'Pass':
			return 'success';
		default:
			return 'neutral';
	}
}
