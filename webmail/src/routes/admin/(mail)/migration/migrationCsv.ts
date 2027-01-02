// T55: route-local CSV target parser and validator for the admin migration
// console. This is a deterministic RFC 4180 subset: quoted fields may contain
// commas, escaped quotes (`""`) and newlines; CRLF/LF and a UTF-8 BOM are
// accepted; an unclosed or stray quote is a file error and is never guessed.
//
// Every non-blank data record lands in exactly one of four buckets
// (needsCorrection, skipped, duplicate, valid) so the preview can reconcile
// `total = valid + duplicate + skipped + needsCorrection`. Nothing is silently
// dropped, and passwords are returned only to the caller that appends targets;
// row results carry a boolean `hasPassword` so templates can mask them.
import type { TargetEntry } from './migrationAdmin.svelte';

export type CsvSourceKey = 'imap' | 'ews' | 'm365';
export type CsvAuthMode = 'impersonation' | 'per_user';

export const MAX_CSV_CHARS = 1_000_000;
export const MAX_CSV_ROWS = 5_000;

export interface CsvRecord {
	line: number;
	fields: string[];
	singleQuotedField?: true;
}

export type CsvFileErrorCode =
	| 'empty'
	| 'too_large'
	| 'too_many_rows'
	| 'unclosed_quote'
	| 'malformed_quote'
	| 'missing_columns'
	| 'duplicate_columns';

export interface CsvFileError {
	code: CsvFileErrorCode;
	line?: number;
	columns?: string[];
	limit?: number;
}

export type CsvParseResult = { ok: true; records: CsvRecord[] } | { ok: false; error: CsvFileError };

export type CsvRowStatus = 'valid' | 'duplicate' | 'skipped' | 'needsCorrection';

export type CsvRowReason =
	| 'columns'
	| 'missing_source'
	| 'missing_target'
	| 'invalid_source'
	| 'invalid_target'
	| 'missing_password'
	| 'skipped'
	| 'duplicate';

export interface CsvRowResult {
	line: number;
	status: CsvRowStatus;
	reason: CsvRowReason | null;
	sourceEmail: string;
	targetEmail: string;
	hasPassword: boolean;
}

export interface CsvCounts {
	total: number;
	valid: number;
	duplicate: number;
	skipped: number;
	needsCorrection: number;
}

export interface CsvPreview {
	fileName: string;
	sourceType: CsvSourceKey;
	authMode: CsvAuthMode;
	targetsRevision: string;
	header: string[];
	extraColumns: string[];
	counts: CsvCounts;
	rows: CsvRowResult[];
	validEntries: TargetEntry[];
}

export interface CsvValidationContext {
	sourceType: CsvSourceKey;
	authMode: CsvAuthMode;
	existingTargets: TargetEntry[];
	fileName?: string;
}

export type CsvValidationResult = { ok: true; preview: CsvPreview } | { ok: false; error: CsvFileError };

const REQUIRED_BASE = ['source_email', 'target_email'];
const PASSWORD_COLUMN = 'password';

/**
 * Per-user credentials only exist for IMAP/EWS (the EWS auth-mode toggle and
 * the IMAP target rows). M365 is app-only and never asks for a password.
 */
export function requiresPassword(sourceType: CsvSourceKey, authMode: CsvAuthMode): boolean {
	return sourceType !== 'm365' && authMode === 'per_user';
}

function normalizeEmail(value: string): string {
	return value.trim().toLowerCase();
}

function isValidEmail(value: string): boolean {
	return /^[^\s@]+@[^\s@]+$/.test(value.trim());
}

function pairKey(sourceEmail: string, targetEmail: string): string {
	return `${normalizeEmail(sourceEmail)}\u0000${normalizeEmail(targetEmail)}`;
}

/**
 * Stable identity for "the current target list". Case/whitespace changes in
 * the pair do not invalidate a preview; adding/removing/reordering a target or
 * changing whether it carries a password does. Passwords themselves never
 * enter the revision string.
 */
export function targetsRevision(targets: TargetEntry[]): string {
	return targets
		.map((entry) => `${normalizeEmail(entry.sourceEmail)}>${normalizeEmail(entry.targetEmail)}${entry.password ? '#p' : ''}`)
		.join('|');
}

export function previewMatchesContext(
	preview: CsvPreview,
	context: Pick<CsvValidationContext, 'sourceType' | 'authMode' | 'existingTargets'>,
): boolean {
	return (
		preview.sourceType === context.sourceType &&
		preview.authMode === context.authMode &&
		preview.targetsRevision === targetsRevision(context.existingTargets)
	);
}

export function parseCsvRecords(input: string): CsvParseResult {
	const text = input.charCodeAt(0) === 0xfeff ? input.slice(1) : input;
	const records: CsvRecord[] = [];
	if (text.length === 0) return { ok: true, records };

	let line = 1;
	let recordLine = 1;
	let fields: string[] = [];
	let field = '';
	let recordStarted = false;
	let inQuotes = false;
	let afterQuote = false;
	let quoteStartLine = 1;
	let i = 0;
	const n = text.length;

	const endRecord = () => {
		fields.push(field);
		const record: CsvRecord = { line: recordLine, fields };
		if (afterQuote && fields.length === 1) record.singleQuotedField = true;
		records.push(record);
		fields = [];
		field = '';
		recordStarted = false;
		afterQuote = false;
	};

	while (i < n) {
		const ch = text[i];
		if (inQuotes) {
			if (ch === '"') {
				if (text[i + 1] === '"') {
					field += '"';
					i += 2;
					continue;
				}
				inQuotes = false;
				afterQuote = true;
				i += 1;
				continue;
			}
			if (ch === '\r' || ch === '\n') {
				const start = i;
				if (ch === '\r' && text[i + 1] === '\n') i += 2;
				else i += 1;
				field += text.slice(start, i);
				line += 1;
				continue;
			}
			field += ch;
			i += 1;
			continue;
		}
		if (afterQuote) {
			if (ch === ' ' || ch === '\t') {
				i += 1;
				continue;
			}
			if (ch === ',') {
				fields.push(field);
				field = '';
				afterQuote = false;
				recordStarted = true;
				i += 1;
				continue;
			}
			if (ch !== '\r' && ch !== '\n') {
				return { ok: false, error: { code: 'malformed_quote', line } };
			}
		}
		if (ch === '"') {
			// A quote may only open a field. Anything else is a stray quote.
			if (field.length === 0) {
				inQuotes = true;
				quoteStartLine = line;
				recordStarted = true;
				i += 1;
				continue;
			}
			return { ok: false, error: { code: 'malformed_quote', line } };
		}
		if (ch === ',') {
			fields.push(field);
			field = '';
			afterQuote = false;
			recordStarted = true;
			i += 1;
			continue;
		}
		if (ch === '\r' || ch === '\n') {
			if (ch === '\r' && text[i + 1] === '\n') i += 2;
			else i += 1;
			endRecord();
			line += 1;
			recordLine = line;
			continue;
		}
		field += ch;
		recordStarted = true;
		i += 1;
	}

	if (inQuotes) {
		return { ok: false, error: { code: 'unclosed_quote', line: quoteStartLine } };
	}
	if (recordStarted || afterQuote || fields.length > 0 || field.length > 0) {
		endRecord();
	}
	return { ok: true, records };
}

function isBlankRecord(record: CsvRecord): boolean {
	// Only a physical line without delimiters (empty or whitespace) is blank.
	// A row such as `,` or `,,` contains delimiters and is a data record with
	// missing fields; it must be reconciled in the preview, never dropped.
	return !record.singleQuotedField && record.fields.length === 1 && record.fields[0].trim() === '';
}

/**
 * Validate the header against the currently selected source/auth mode, then
 * classify every non-blank data record. Order is fixed and tested:
 * needsCorrection -> skipped (already in the target list) -> duplicate (same
 * normalized pair as an earlier data row) -> valid.
 */
export function validateCsv(input: string, context: CsvValidationContext): CsvValidationResult {
	const text = input.charCodeAt(0) === 0xfeff ? input.slice(1) : input;
	if (text.length > MAX_CSV_CHARS) {
		return { ok: false, error: { code: 'too_large', limit: MAX_CSV_CHARS } };
	}
	const parsed = parseCsvRecords(text);
	if (!parsed.ok) return { ok: false, error: parsed.error };
	const records = parsed.records;
	const headerIndex = records.findIndex((record) => !isBlankRecord(record));
	if (headerIndex < 0) return { ok: false, error: { code: 'empty' } };

	const headerRecord = records[headerIndex];
	const rawHeaders = headerRecord.fields.map((value) => value.trim());
	const normalized = rawHeaders.map((value, index) => (value ? value.toLowerCase() : `column_${index + 1}`));
	const seenHeaders = new Set<string>();
	const duplicateColumns: string[] = [];
	for (const name of normalized) {
		if (seenHeaders.has(name)) {
			if (!duplicateColumns.includes(name)) duplicateColumns.push(name);
		} else {
			seenHeaders.add(name);
		}
	}
	if (duplicateColumns.length > 0) {
		return { ok: false, error: { code: 'duplicate_columns', columns: duplicateColumns } };
	}

	const needsPassword = requiresPassword(context.sourceType, context.authMode);
	const required = needsPassword ? [...REQUIRED_BASE, PASSWORD_COLUMN] : [...REQUIRED_BASE];
	const missing = required.filter((column) => !normalized.includes(column));
	if (missing.length > 0) {
		return { ok: false, error: { code: 'missing_columns', columns: missing } };
	}

	const dataRecords = records.slice(headerIndex + 1).filter((record) => !isBlankRecord(record));
	if (dataRecords.length > MAX_CSV_ROWS) {
		return { ok: false, error: { code: 'too_many_rows', limit: MAX_CSV_ROWS } };
	}

	const sourceIndex = normalized.indexOf('source_email');
	const targetIndex = normalized.indexOf('target_email');
	const passwordIndex = normalized.indexOf(PASSWORD_COLUMN);
	const extraColumns = rawHeaders
		.map((value, index) => (required.includes(normalized[index]) ? '' : value || normalized[index]))
		.filter((value) => value !== '');

	const existingPairs = new Set<string>();
	for (const target of context.existingTargets) {
		existingPairs.add(pairKey(target.sourceEmail, target.targetEmail));
	}
	const seenPairs = new Set<string>();
	const counts: CsvCounts = { total: 0, valid: 0, duplicate: 0, skipped: 0, needsCorrection: 0 };
	const rows: CsvRowResult[] = [];
	const validEntries: TargetEntry[] = [];

	for (const record of dataRecords) {
		const fields = record.fields;
		const columnsMismatch = fields.length !== headerRecord.fields.length;
		const sourceEmail = (fields[sourceIndex] ?? '').trim();
		const targetEmail = (fields[targetIndex] ?? '').trim();
		// Passwords are opaque CSV values (quotes already handle delimiters and
		// whitespace); trimming them would silently corrupt a valid credential.
		const password = passwordIndex >= 0 ? (fields[passwordIndex] ?? '') : '';
		const hasBothEmails = sourceEmail.length > 0 && targetEmail.length > 0;
		const key = hasBothEmails ? pairKey(sourceEmail, targetEmail) : '';

		let issue: CsvRowReason | null = null;
		if (columnsMismatch) issue = 'columns';
		else if (sourceEmail.length === 0) issue = 'missing_source';
		else if (!isValidEmail(sourceEmail)) issue = 'invalid_source';
		else if (targetEmail.length === 0) issue = 'missing_target';
		else if (!isValidEmail(targetEmail)) issue = 'invalid_target';
		else if (needsPassword && password.length === 0) issue = 'missing_password';

		let status: CsvRowStatus;
		let reason: CsvRowReason | null = issue;
		if (issue !== null) {
			status = 'needsCorrection';
		} else if (key !== '' && existingPairs.has(key)) {
			status = 'skipped';
			reason = 'skipped';
		} else if (key !== '' && seenPairs.has(key)) {
			status = 'duplicate';
			reason = 'duplicate';
		} else {
			status = 'valid';
			reason = null;
		}
		// Earlier data rows claim the pair even when they themselves need
		// correction: the first occurrence is the one the operator must fix.
		if (key !== '') seenPairs.add(key);

		const ambiguousCredentials = columnsMismatch && passwordIndex >= 0;
		rows.push({
			line: record.line,
			status,
			reason,
			sourceEmail: ambiguousCredentials ? '' : sourceEmail,
			targetEmail: ambiguousCredentials ? '' : targetEmail,
			hasPassword: password.length > 0,
		});
		counts.total += 1;
		counts[status] += 1;
		if (status === 'valid') {
			validEntries.push({
				sourceEmail,
				targetEmail,
				...(needsPassword ? { password } : {}),
			});
		}
	}

	return {
		ok: true,
		preview: {
			fileName: context.fileName ?? '',
			sourceType: context.sourceType,
			authMode: context.authMode,
			targetsRevision: targetsRevision(context.existingTargets),
			header: rawHeaders,
			extraColumns,
			counts,
			rows,
			validEntries,
		},
	};
}
