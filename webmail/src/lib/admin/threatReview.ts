import { adminFetch } from '$lib/admin/transport';
import {
	isThreatViewSlug,
	parseThreatResponse,
	ThreatDataError,
	type BadgeVariantName,
	type ParsedThreatResult,
	type RiskLevel,
	type ThreatRow,
	type ThreatViewSlug,
} from '$lib/admin/threatView';

export const THREAT_PAGE_SIZE_OPTIONS = [25, 50, 100] as const;
export const THREAT_EXPORT_LIMIT = 500;
export const THREAT_SINCE_OPTIONS = ['1h', '6h', '24h', '7d'] as const;

export type ThreatSince = (typeof THREAT_SINCE_OPTIONS)[number];
export type ThreatSortDir = 'asc' | 'desc';
export type ThreatRiskFilter = 'All' | 'Low' | 'Medium' | 'High';

export interface ThreatViewConfig {
	slug: ThreatViewSlug;
	labelKey: string;
	defaultSort: string;
	sortKeys: readonly string[];
	supportsSince: boolean;
	supportsRisk: boolean;
	searchPlaceholderKey: string;
	csvHeader: readonly string[];
}

export const THREAT_VIEW_CONFIG: Record<ThreatViewSlug, ThreatViewConfig> = {
	attempts: {
		slug: 'attempts',
		labelKey: 'admin.threats.view.attempts',
		defaultSort: 'occurred_at',
		sortKeys: ['occurred_at', 'source_ip', 'outcome'],
		supportsSince: true,
		supportsRisk: true,
		searchPlaceholderKey: 'admin.threats.filter_placeholder',
		csvHeader: ['source_ip', 'target_username', 'protocol', 'outcome', 'failure_reason', 'geo_country', 'occurred_at'],
	},
	lockouts: {
		slug: 'lockouts',
		labelKey: 'admin.threats.view.lockouts',
		defaultSort: 'locked_until',
		sortKeys: ['locked_until', 'failed_count', 'updated_at'],
		supportsSince: false,
		supportsRisk: false,
		searchPlaceholderKey: 'admin.threat_review.search_placeholder.lockouts',
		csvHeader: ['lockout_key', 'failed_count', 'locked_until', 'escalation_level', 'updated_at'],
	},
	'feed-blocks': {
		slug: 'feed-blocks',
		labelKey: 'admin.threats.view.feed_blocks',
		defaultSort: 'added_at',
		sortKeys: ['added_at', 'source'],
		supportsSince: false,
		supportsRisk: false,
		searchPlaceholderKey: 'admin.threat_review.search_placeholder.feed_blocks',
		csvHeader: ['cidr', 'source', 'added_at'],
	},
	'rate-counters': {
		slug: 'rate-counters',
		labelKey: 'admin.threats.view.rate_counters',
		defaultSort: 'count',
		sortKeys: ['count', 'window_start', 'blocked_until'],
		supportsSince: false,
		supportsRisk: false,
		searchPlaceholderKey: 'admin.threat_review.search_placeholder.rate_counters',
		csvHeader: ['key', 'count', 'window_start', 'blocked_until'],
	},
};

export function getThreatViewConfig(view: ThreatViewSlug): ThreatViewConfig {
	return THREAT_VIEW_CONFIG[view];
}

export function isThreatSince(value: unknown): value is ThreatSince {
	return typeof value === 'string' && (THREAT_SINCE_OPTIONS as readonly string[]).includes(value);
}

function normalizeSortDir(dir: string | undefined): ThreatSortDir {
	return dir === 'asc' ? 'asc' : 'desc';
}

function normalizeSort(view: ThreatViewSlug, sort: string | undefined): string {
	const config = THREAT_VIEW_CONFIG[view];
	return sort !== undefined && config.sortKeys.includes(sort) ? sort : config.defaultSort;
}

function normalizePageSize(value: number): number {
	return (THREAT_PAGE_SIZE_OPTIONS as readonly number[]).includes(value) ? value : THREAT_PAGE_SIZE_OPTIONS[0];
}

export interface ThreatListInput {
	page: number;
	pageSize: number;
	q: string;
	since: ThreatSince;
	sort: string;
	dir: ThreatSortDir;
}

export interface ThreatExportScope {
	view: ThreatViewSlug;
	q: string;
	since: ThreatSince;
	sort: string;
	dir: ThreatSortDir;
}

export interface ThreatExportScopeInput {
	q: string;
	since: ThreatSince;
	sort: string;
	dir: ThreatSortDir;
}

export function buildThreatListSearch(view: ThreatViewSlug, input: ThreatListInput): string {
	const config = THREAT_VIEW_CONFIG[view];
	const page = Number.isSafeInteger(input.page) && input.page > 0 ? input.page : 1;
	const pageSize = normalizePageSize(input.pageSize);
	const rawOffset = (page - 1) * pageSize;
	const offset = Number.isSafeInteger(rawOffset) && rawOffset >= 0 ? rawOffset : 0;
	const params = new URLSearchParams();
	params.set('limit', String(pageSize));
	params.set('offset', String(offset));
	const q = input.q.trim();
	if (q) params.set('q', q);
	if (config.supportsSince) params.set('since', isThreatSince(input.since) ? input.since : '1h');
	params.set('sort', normalizeSort(view, input.sort));
	params.set('dir', normalizeSortDir(input.dir));
	return params.toString();
}

export function threatListPath(view: ThreatViewSlug, input: ThreatListInput): string {
	return `/admin/threat/${encodeURIComponent(view)}?${buildThreatListSearch(view, input)}`;
}

export function buildThreatExportScope(view: ThreatViewSlug, input: ThreatExportScopeInput): ThreatExportScope {
	return {
		view,
		q: input.q.trim(),
		since: isThreatSince(input.since) ? input.since : '1h',
		sort: normalizeSort(view, input.sort),
		dir: normalizeSortDir(input.dir),
	};
}

export function buildThreatExportSearch(scope: ThreatExportScope): string {
	const config = THREAT_VIEW_CONFIG[scope.view];
	const params = new URLSearchParams();
	params.set('format', 'csv');
	params.set('limit', String(THREAT_EXPORT_LIMIT));
	params.set('offset', '0');
	if (scope.q) params.set('q', scope.q);
	if (config.supportsSince) params.set('since', isThreatSince(scope.since) ? scope.since : '1h');
	params.set('sort', normalizeSort(scope.view, scope.sort));
	params.set('dir', normalizeSortDir(scope.dir));
	return params.toString();
}

export function threatExportPath(scope: ThreatExportScope): string {
	return `/admin/threat/${encodeURIComponent(scope.view)}?${buildThreatExportSearch(scope)}`;
}

export type ThreatExportBlockReason = 'risk' | 'unsupported_sort' | 'unsupported_view';

export function threatExportBlockReason(state: {
	view: string;
	risk: ThreatRiskFilter;
	sort: string;
}): ThreatExportBlockReason | null {
	if (!isThreatViewSlug(state.view)) return 'unsupported_view';
	if (state.risk !== 'All') return 'risk';
	if (!THREAT_VIEW_CONFIG[state.view].sortKeys.includes(state.sort)) return 'unsupported_sort';
	return null;
}

export function riskForOutcome(outcome: string | null): RiskLevel | null {
	if (outcome === null) return null;
	const normalized = outcome.trim().toLowerCase();
	if (normalized === 'threat_blocked' || normalized === 'geo_blocked' || normalized === 'lockout'
		|| normalized === 'spray_detected' || normalized === 'rate_limited'
		|| normalized === 'blocked' || normalized === 'denied'
		|| normalized === 'failure' || normalized === 'failed') return 'high';
	if (normalized === 'captcha_needed' || normalized === 'challenged' || normalized === 'captcha'
		|| normalized.includes('captcha') || normalized === 'tarpit' || normalized.includes('tarpit')) return 'medium';
	if (normalized === 'success' || normalized === 'succeeded' || normalized === 'allow'
		|| normalized === 'allowed' || normalized === 'pass' || normalized === 'passed') return 'low';
	return null;
}

export function filterThreatRowsByRisk(rows: readonly ThreatRow[], risk: ThreatRiskFilter): ThreatRow[] {
	if (risk === 'All') return [...rows];
	const target = risk.toLowerCase() as RiskLevel;
	return rows.filter((row) => row.view === 'attempts' && riskForOutcome(row.outcome) === target);
}

export function outcomeInterpretationKey(outcome: string | null): string | null {
	if (outcome === null) return null;
	const normalized = outcome.trim().toLowerCase();
	if (normalized === 'threat_blocked') return 'admin.threat_review.outcome.threat_blocked';
	if (normalized === 'geo_blocked') return 'admin.threat_review.outcome.geo_blocked';
	if (normalized === 'lockout') return 'admin.threat_review.outcome.lockout';
	if (normalized === 'spray_detected') return 'admin.threat_review.outcome.spray_detected';
	if (normalized === 'rate_limited') return 'admin.threat_review.outcome.rate_limited';
	if (normalized === 'captcha_needed') return 'admin.threat_review.outcome.captcha_needed';
	if (normalized === 'blocked') return 'admin.threat_review.outcome.blocked';
	if (normalized === 'denied') return 'admin.threat_review.outcome.denied';
	if (normalized === 'failure' || normalized === 'failed') return 'admin.threat_review.outcome.failed';
	if (normalized === 'success' || normalized === 'succeeded') return 'admin.threat_review.outcome.succeeded';
	if (normalized === 'allow' || normalized === 'allowed') return 'admin.threat_review.outcome.allowed';
	if (normalized === 'pass' || normalized === 'passed') return 'admin.threat_review.outcome.passed';
	if (normalized === 'challenged') return 'admin.threat_review.outcome.challenged';
	if (normalized === 'tarpit' || normalized.includes('tarpit')) return 'admin.threat_review.outcome.tarpitted';
	if (normalized === 'captcha' || normalized.includes('captcha')) return 'admin.threat_review.outcome.captcha';
	return 'admin.threat_review.outcome.unrecognized';
}

export function outcomeBadgeVariant(outcome: string | null): BadgeVariantName {
	const risk = riskForOutcome(outcome);
	if (risk === 'high') return 'danger';
	if (risk === 'medium') return 'warning';
	if (risk === 'low') return 'success';
	return 'neutral';
}

export class ThreatHttpError extends Error {
	readonly status: number;

	constructor(status: number) {
		super(`HTTP ${status}`);
		this.name = 'ThreatHttpError';
		this.status = status;
	}
}

export async function fetchThreatListView(
	view: ThreatViewSlug,
	input: ThreatListInput,
	signal?: AbortSignal,
): Promise<ParsedThreatResult> {
	const response = await adminFetch(threatListPath(view, input), { signal });
	if (!response.ok) throw new ThreatHttpError(response.status);
	let data: unknown;
	try {
		data = await response.json();
	} catch {
		throw new ThreatDataError('invalid_response');
	}
	return parseThreatResponse(view, data);
}

export interface ThreatCsvResult {
	blob: Blob;
	count: number;
	text: string;
}

function parseCsvRows(input: string): string[][] {
	const rows: string[][] = [];
	let row: string[] = [];
	let field = '';
	let inQuotes = false;
	let quoteClosed = false;

	for (let index = 0; index < input.length; index++) {
		const character = input[index];

		if (inQuotes) {
			if (character === '"') {
				if (input[index + 1] === '"') {
					field += '"';
					index++;
				} else {
					inQuotes = false;
					quoteClosed = true;
				}
			} else {
				field += character;
			}
			continue;
		}

		if (quoteClosed) {
			if (character === ',') {
				row.push(field);
				field = '';
				quoteClosed = false;
				continue;
			}
			if (character === '\r' || character === '\n') {
				if (character === '\r' && input[index + 1] === '\n') index++;
				row.push(field);
				field = '';
				rows.push(row);
				row = [];
				quoteClosed = false;
				continue;
			}
			throw new ThreatDataError('invalid_csv');
		}

		if (character === '"') {
			if (field.length > 0) throw new ThreatDataError('invalid_csv');
			inQuotes = true;
		} else if (character === ',') {
			row.push(field);
			field = '';
		} else if (character === '\r' || character === '\n') {
			if (character === '\r' && input[index + 1] === '\n') index++;
			row.push(field);
			field = '';
			rows.push(row);
			row = [];
		} else {
			field += character;
		}
	}

	if (inQuotes) throw new ThreatDataError('invalid_csv');
	if (quoteClosed || field.length > 0 || row.length > 0) {
		row.push(field);
		rows.push(row);
	}
	return rows;
}

export function validateThreatCsv(view: ThreatViewSlug, text: string): { count: number } {
	const config = THREAT_VIEW_CONFIG[view];
	const normalized = text.charCodeAt(0) === 0xfeff ? text.slice(1) : text;
	const rows = parseCsvRows(normalized);
	if (rows.length === 0) throw new ThreatDataError('invalid_csv');
	const header = rows[0];
	if (header.length !== config.csvHeader.length || header.some((value, index) => value !== config.csvHeader[index])) {
		throw new ThreatDataError('invalid_csv');
	}
	const records = rows.slice(1);
	if (records.length > THREAT_EXPORT_LIMIT) throw new ThreatDataError('too_many_records');
	for (const record of records) {
		if (record.length !== config.csvHeader.length) throw new ThreatDataError('invalid_csv');
	}
	return { count: records.length };
}

export async function fetchThreatCsv(scope: ThreatExportScope, signal?: AbortSignal): Promise<ThreatCsvResult> {
	const response = await adminFetch(threatExportPath(scope), { signal });
	if (!response.ok) throw new ThreatHttpError(response.status);
	const contentHeader = typeof response.headers?.get === 'function' ? response.headers.get('content-type') ?? '' : '';
	const mediaType = contentHeader.split(';')[0].trim().toLowerCase();
	if (mediaType !== 'text/csv') throw new ThreatDataError('unexpected_media_type');
	const text = await response.text();
	const { count } = validateThreatCsv(scope.view, text);
	return {
		blob: new Blob([text], { type: 'text/csv;charset=utf-8' }),
		count,
		text,
	};
}
