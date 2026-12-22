import type { AuditEntry } from './audit';
import { localeCode, t } from '$lib/i18n';

export type AuditReviewCopyParams = Record<string, string | number>;

export function auditReviewText(
	key: string,
	fallback: string,
	params?: AuditReviewCopyParams,
): string {
	let translated: unknown;
	if (params) {
		const stringParams: Record<string, string> = {};
		for (const [name, value] of Object.entries(params)) {
			stringParams[name] = String(value);
		}
		translated = t(key, stringParams);
	} else {
		translated = t(key);
	}
	if (typeof translated === 'string' && translated.length > 0 && translated !== key) {
		return translated;
	}
	if (!params) return fallback;
	return fallback.replace(/\{([a-zA-Z0-9_]+)\}/g, (match: string, name: string) => {
		const value = params[name];
		return value === undefined ? match : String(value);
	});
}

export interface AuditListValidationOk {
	ok: true;
	items: AuditEntry[];
	total: number;
}

export interface AuditListValidationFailed {
	ok: false;
}

export type AuditListValidation = AuditListValidationOk | AuditListValidationFailed;

function isPlainRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isSafePositiveInteger(value: unknown): value is number {
	return typeof value === 'number' && Number.isSafeInteger(value) && value > 0;
}

function isSafeNonNegativeInteger(value: unknown): value is number {
	return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
}

function isParseableTimestamp(value: unknown): value is string {
	return typeof value === 'string' && value.length > 0 && Number.isFinite(Date.parse(value));
}

function validateAuditEntry(value: unknown): AuditEntry | null {
	if (!isPlainRecord(value)) return null;
	const id = value['id'];
	const occurredAt = value['occurredAt'];
	const userEmail = value['userEmail'];
	const ip = value['ip'];
	const action = value['action'];
	if (!isSafePositiveInteger(id)) return null;
	if (!isParseableTimestamp(occurredAt)) return null;
	if (typeof userEmail !== 'string' || typeof ip !== 'string') return null;
	if (typeof action !== 'string' || action.length === 0) return null;
	const userId = value['userId'];
	if (userId !== undefined && userId !== null && !isSafeNonNegativeInteger(userId)) return null;
	const targetType = value['targetType'];
	if (targetType !== undefined && targetType !== null && typeof targetType !== 'string') return null;
	const targetId = value['targetId'];
	if (targetId !== undefined && targetId !== null && !isSafeNonNegativeInteger(targetId)) return null;
	const notes = value['notes'];
	if (notes !== undefined && notes !== null && typeof notes !== 'string') return null;
	const entry: AuditEntry = { id, occurredAt, userEmail, ip, action };
	if (userId === null) {
		entry.userId = null;
	} else if (typeof userId === 'number') {
		entry.userId = userId;
	}
	if (targetType === null) {
		entry.targetType = null;
	} else if (typeof targetType === 'string') {
		entry.targetType = targetType;
	}
	if (targetId === null) {
		entry.targetId = null;
	} else if (typeof targetId === 'number') {
		entry.targetId = targetId;
	}
	if (typeof notes === 'string') entry.notes = notes;
	if (Object.prototype.hasOwnProperty.call(value, 'beforeState')) {
		entry.beforeState = value['beforeState'];
	}
	if (Object.prototype.hasOwnProperty.call(value, 'afterState')) {
		entry.afterState = value['afterState'];
	}
	return entry;
}

export function validateAuditList(payload: unknown): AuditListValidation {
	if (!isPlainRecord(payload)) return { ok: false };
	const total = payload['total'];
	if (!isSafeNonNegativeInteger(total)) return { ok: false };
	const rawItems = payload['items'];
	if (rawItems === null) return { ok: true, items: [], total };
	if (!Array.isArray(rawItems)) return { ok: false };
	const items: AuditEntry[] = [];
	for (const raw of rawItems) {
		const entry = validateAuditEntry(raw);
		if (!entry) return { ok: false };
		items.push(entry);
	}
	if (items.length > total) return { ok: false };
	return { ok: true, items, total };
}

export function formatAuditDateTime(iso: string): string {
	const date = new Date(iso);
	if (!Number.isFinite(date.getTime())) {
		return auditReviewText('admin.audit_review.not_recorded', 'Not recorded');
	}
	try {
		return new Intl.DateTimeFormat(localeCode(), {
			year: 'numeric',
			month: 'short',
			day: '2-digit',
			hour: '2-digit',
			minute: '2-digit',
			second: '2-digit',
			hour12: false,
			timeZoneName: 'short',
		}).format(date);
	} catch {
		return iso;
	}
}

export function formatAuditActor(userEmail: string, userId?: number | null): string {
	const email = userEmail.trim();
	if (email.length > 0) return email;
	if (userId !== undefined && userId !== null) {
		return auditReviewText('admin.audit_review.user_id', 'User #{id}', { id: userId });
	}
	return auditReviewText('admin.audit_review.not_recorded', 'Not recorded');
}

export function formatAuditTargetDisplay(
	targetType?: string | null,
	targetId?: number | null,
): string {
	const type = typeof targetType === 'string' ? targetType.trim() : '';
	const id = targetId !== undefined && targetId !== null ? targetId : null;
	if (type.length > 0 && id !== null) return type + ' #' + String(id);
	if (type.length > 0) return type;
	if (id !== null) return '#' + String(id);
	return auditReviewText('admin.audit_review.not_recorded', 'Not recorded');
}

export function formatAuditText(value: string | null | undefined): string {
	if (typeof value === 'string' && value.length > 0) return value;
	return auditReviewText('admin.audit_review.not_recorded', 'Not recorded');
}

export function formatAuditState(value: unknown): string {
	if (typeof value === 'string') return value;
	if (value === null) return 'null';
	try {
		const serialized = JSON.stringify(value, null, 2);
		return serialized === undefined ? String(value) : serialized;
	} catch {
		return String(value);
	}
}

export interface AuditVerificationIdentity {
	id: number;
	occurredAt: string;
	action: string;
}

export interface AuditVerificationOutcome {
	status: 'intact' | 'invalid' | 'incomplete';
	rowsById: Map<number, boolean>;
	returnedCount: number;
	validCount: number;
	firstInvalidId: number | null;
	chainBreak: boolean;
}

function emptyVerificationOutcome(): AuditVerificationOutcome {
	return {
		status: 'incomplete',
		rowsById: new Map(),
		returnedCount: 0,
		validCount: 0,
		firstInvalidId: null,
		chainBreak: false,
	};
}

export function evaluateAuditVerification(
	payload: unknown,
	fromId: number,
	toId: number,
	displayed: readonly AuditVerificationIdentity[],
): AuditVerificationOutcome {
	if (!isSafePositiveInteger(fromId) || !isSafePositiveInteger(toId) || fromId > toId) {
		return emptyVerificationOutcome();
	}
	if (!isPlainRecord(payload)) return emptyVerificationOutcome();
	const rawChain = payload['chain'];
	if (!Array.isArray(rawChain) || rawChain.length === 0) return emptyVerificationOutcome();

	const displayedById = new Map<number, AuditVerificationIdentity>();
	for (const item of displayed) {
		if (!isSafePositiveInteger(item.id) || displayedById.has(item.id)) {
			return emptyVerificationOutcome();
		}
		displayedById.set(item.id, item);
	}

	const rowsById = new Map<number, boolean>();
	let validCount = 0;
	let minId = Number.POSITIVE_INFINITY;
	let maxId = -1;

	for (const raw of rawChain) {
		if (!isPlainRecord(raw)) return emptyVerificationOutcome();
		const id = raw['id'];
		const valid = raw['valid'];
		const occurredAt = raw['occurredAt'];
		const action = raw['action'];
		if (!isSafePositiveInteger(id)) return emptyVerificationOutcome();
		if (id < fromId || id > toId) return emptyVerificationOutcome();
		if (rowsById.has(id)) return emptyVerificationOutcome();
		if (typeof valid !== 'boolean') return emptyVerificationOutcome();
		if (!isParseableTimestamp(occurredAt)) return emptyVerificationOutcome();
		if (typeof action !== 'string' || action.length === 0) return emptyVerificationOutcome();
		const displayedItem = displayedById.get(id);
		if (displayedItem && (displayedItem.occurredAt !== occurredAt || displayedItem.action !== action)) {
			return emptyVerificationOutcome();
		}
		rowsById.set(id, valid);
		if (valid) validCount += 1;
		if (id < minId) minId = id;
		if (id > maxId) maxId = id;
	}

	for (const displayedId of displayedById.keys()) {
		if (displayedId < fromId || displayedId > toId) return emptyVerificationOutcome();
	}

	const span = toId - fromId + 1;
	let complete = Number.isSafeInteger(span) && rowsById.size === span && minId === fromId && maxId === toId;
	if (complete) {
		for (const displayedId of displayedById.keys()) {
			if (!rowsById.has(displayedId)) {
				complete = false;
				break;
			}
		}
	}

	let firstInvalidId: number | null = null;
	for (const [id, valid] of rowsById) {
		if (!valid && (firstInvalidId === null || id < firstInvalidId)) {
			firstInvalidId = id;
		}
	}

	let chainBreak = false;
	if (complete && validCount < rowsById.size && firstInvalidId !== null) {
		chainBreak = true;
		for (const [id, valid] of rowsById) {
			if (id >= firstInvalidId && valid) {
				chainBreak = false;
				break;
			}
		}
	}

	if (complete) {
		return {
			status: validCount === rowsById.size ? 'intact' : 'invalid',
			rowsById,
			returnedCount: rowsById.size,
			validCount,
			firstInvalidId,
			chainBreak,
		};
	}

	return {
		status: 'incomplete',
		rowsById,
		returnedCount: rowsById.size,
		validCount,
		firstInvalidId,
		chainBreak: false,
	};
}

export const AUDIT_CSV_HEADER = 'ID,Timestamp,User,IP,Action,Target Type,Target ID,Notes';

export type AuditCsvParseResult =
	| { ok: true; recordCount: number }
	| { ok: false };

export function isAuditCsvMediaType(mediaType: string): boolean {
	return /^text\/csv(?:\s*;|$)/i.test(mediaType.trim());
}

function parseCsvRows(input: string): string[][] | null {
	const text = input.charCodeAt(0) === 0xfeff ? input.slice(1) : input;
	if (text.length === 0) return null;
	const QUOTE = 34;
	const COMMA = 44;
	const CR = 13;
	const LF = 10;
	const rows: string[][] = [];
	let row: string[] = [];
	let field = '';
	let inQuotes = false;
	let quoteClosed = false;
	let fieldStarted = false;

	for (let i = 0; i < text.length; i += 1) {
		const code = text.charCodeAt(i);
		if (inQuotes) {
			if (code === QUOTE) {
				if (text.charCodeAt(i + 1) === QUOTE) {
					field += String.fromCharCode(QUOTE);
					i += 1;
				} else {
					inQuotes = false;
					quoteClosed = true;
				}
			} else {
				field += String.fromCharCode(code);
			}
			continue;
		}
		if (quoteClosed) {
			if (code === COMMA) {
				row.push(field);
				field = '';
				fieldStarted = false;
				quoteClosed = false;
				continue;
			}
			if (code === CR || code === LF) {
				if (code === CR && text.charCodeAt(i + 1) === LF) i += 1;
				row.push(field);
				rows.push(row);
				row = [];
				field = '';
				fieldStarted = false;
				quoteClosed = false;
				continue;
			}
			return null;
		}
		if (code === QUOTE) {
			if (field.length !== 0) return null;
			inQuotes = true;
			fieldStarted = true;
			continue;
		}
		if (code === COMMA) {
			row.push(field);
			field = '';
			fieldStarted = false;
			continue;
		}
		if (code === CR || code === LF) {
			if (code === CR && text.charCodeAt(i + 1) === LF) i += 1;
			row.push(field);
			rows.push(row);
			row = [];
			field = '';
			fieldStarted = false;
			continue;
		}
		field += String.fromCharCode(code);
		fieldStarted = true;
	}

	if (inQuotes) return null;
	if (quoteClosed || field.length > 0 || fieldStarted || row.length > 0) {
		row.push(field);
		rows.push(row);
	}
	return rows.length > 0 ? rows : null;
}

export function parseAuditCsv(text: string): AuditCsvParseResult {
	const rows = parseCsvRows(text);
	if (!rows || rows.length === 0) return { ok: false };
	if (rows.length > 10001) return { ok: false };
	const expectedHeader = AUDIT_CSV_HEADER.split(',');
	const header = rows[0];
	if (!header || header.length !== expectedHeader.length) return { ok: false };
	for (let i = 0; i < expectedHeader.length; i += 1) {
		if (header[i] !== expectedHeader[i]) return { ok: false };
	}
	for (let i = 1; i < rows.length; i += 1) {
		const record = rows[i];
		if (!record || record.length !== expectedHeader.length) return { ok: false };
	}
	return { ok: true, recordCount: rows.length - 1 };
}

export function readAdminErrorStatus(value: unknown): number | undefined {
	if (typeof value !== 'object' || value === null) return undefined;
	const record = value as Record<string, unknown>;
	for (const key of ['status', 'statusCode']) {
		const candidate = record[key];
		if (typeof candidate === 'number' && Number.isInteger(candidate)) return candidate;
	}
	const response = record['response'];
	if (typeof response === 'object' && response !== null) {
		const status = (response as Record<string, unknown>)['status'];
		if (typeof status === 'number' && Number.isInteger(status)) return status;
	}
	return undefined;
}

export function isAuthorizationMessage(message: string): boolean {
	return /\b(?:401|403)\b|admin access required|forbidden|unauthorized|not permitted|access denied|no permission|not authorized/i.test(message);
}
