import { filesProblem } from './migrationChoices';
import { httpRequest } from '$lib/http';
import { parseLatestReceipt, type LatestReceipt } from './latestReceipt';
import type { ReviewOwner } from './migrationStatus';

const LATEST_RECEIPT_PATH = '/auth/me/migration?projection=latest';
const MIGRATION_PATH = '/auth/me/migration';
const MAX_INT64_TEXT = '9223372036854775807';

function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function hasExactKeys(value: Record<string, unknown>, expected: readonly string[]): boolean {
	const keys = Object.keys(value);
	return keys.length === expected.length
		&& expected.every((key) => Object.prototype.hasOwnProperty.call(value, key));
}

async function readJson(response: Response): Promise<unknown> {
	const text = await response.text();
	try {
		const value: unknown = JSON.parse(text);
		return value;
	} catch {
		throw new Error('invalid migration response');
	}
}

function isPositiveSafeInteger(value: unknown): value is number {
	return typeof value === 'number' && Number.isSafeInteger(value) && value > 0;
}

function isNonNegativeSafeInteger(value: unknown): value is number {
	return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
}

function isPositiveDecimalInt64(value: string): boolean {
	if (!/^[1-9][0-9]*$/.test(value)) {
		return false;
	}
	if (value.length < MAX_INT64_TEXT.length) {
		return true;
	}
	if (value.length > MAX_INT64_TEXT.length) {
		return false;
	}
	return value <= MAX_INT64_TEXT;
}

export async function readReceipt(signal: AbortSignal, owner?: ReviewOwner): Promise<LatestReceipt> {
	const response = await httpRequest(LATEST_RECEIPT_PATH, {
		method: 'GET',
		cache: 'no-store',
		signal
	});
	if (response.status !== 200) {
		throw new Error('unexpected migration receipt status');
	}
	const value = await readJson(response);
	const receipt = parseLatestReceipt(value, owner);
	if (receipt === null) {
		throw new Error('invalid migration receipt');
	}
	return receipt;
}

export async function controlReceipt(
	action: 'pause' | 'resume' | 'cancel',
	signal: AbortSignal
): Promise<void> {
	const expectedStatus = action === 'cancel' ? 204 : 202;
	const response = await httpRequest(`${MIGRATION_PATH}/${action}`, {
		method: 'POST',
		signal
	});
	if (response.status !== expectedStatus) {
		throw new Error('unexpected migration control status');
	}
}

export async function postNewJob(
	body: Record<string, unknown>,
	signal: AbortSignal
): Promise<string> {
	const payload = JSON.stringify(body);
	if (payload === undefined) {
		throw new Error('invalid migration create body');
	}
	const response = await httpRequest(MIGRATION_PATH, {
		method: 'POST',
		headers: { 'Content-Type': 'application/json' },
		body: payload,
		signal
	});
	if (response.status !== 201) {
		throw new Error('unexpected migration create status');
	}
	const value = await readJson(response);
	if (!isRecord(value) || !hasExactKeys(value, ['id', 'status'])) {
		throw new Error('invalid migration create response');
	}
	if (value.status !== 'pending' || !isPositiveSafeInteger(value.id)) {
		throw new Error('invalid migration create response');
	}
	return String(value.id);
}

export async function uploadFiles(
	id: string,
	ics: File | null,
	vcf: File | null,
	signal: AbortSignal
): Promise<void> {
	if (!isPositiveDecimalInt64(id)) {
		throw new Error('invalid migration job id');
	}
	if (filesProblem(ics, vcf) !== null) {
		throw new Error('invalid migration upload selection');
	}
	const expectedIcsSize = ics === null ? 0 : ics.size;
	const expectedVcfSize = vcf === null ? 0 : vcf.size;
	if (!isNonNegativeSafeInteger(expectedIcsSize) || !isNonNegativeSafeInteger(expectedVcfSize)) {
		throw new Error('invalid migration upload size');
	}
	const form = new FormData();
	if (ics !== null) {
		form.append('ics', ics, 'calendar.ics');
	}
	if (vcf !== null) {
		form.append('vcf', vcf, 'contacts.vcf');
	}
	const response = await httpRequest(`${MIGRATION_PATH}/upload?job_id=${id}`, {
		method: 'POST',
		body: form,
		signal
	});
	if (response.status !== 200) {
		throw new Error('unexpected migration upload status');
	}
	const value = await readJson(response);
	if (!isRecord(value) || !hasExactKeys(value, ['ics_size', 'vcf_size'])) {
		throw new Error('invalid migration upload response');
	}
	if (
		!isNonNegativeSafeInteger(value.ics_size)
		|| !isNonNegativeSafeInteger(value.vcf_size)
		|| value.ics_size !== expectedIcsSize
		|| value.vcf_size !== expectedVcfSize
	) {
		throw new Error('invalid migration upload response');
	}
}
