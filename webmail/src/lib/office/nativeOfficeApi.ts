import type { Client } from 'openapi-fetch';
import type { OfficeChoice, OfficeChoicesResult } from '$lib/drive/api';
import { createEdgeClient, EDGE_DEFAULT_ALLOW_STATUSES, type paths } from '$lib/edge/client';
import { ProblemError, problemFromPayload, problemFromResponse } from '$lib/http';
import { mailLoginSignal } from '$lib/offline/mailLogin';

export type OfficeFamily = 'docx' | 'xlsx' | 'pptx';

export interface OfficeFile {
	readonly nodeId: number;
	readonly family: OfficeFamily;
}

export interface OfficeVersion extends OfficeFile {
	readonly versionId: number;
	readonly versionToken: string;
}

export interface OfficeDocument extends OfficeVersion {
	readonly contentBase64: string;
}

export interface OfficeSave extends OfficeFile {
	readonly baseVersionId: number;
	readonly versionToken: string;
	readonly contentBase64: string;
}

export interface OfficeSaveReceipt extends OfficeVersion {
	readonly baseVersionId: number;
}

export interface OfficePdf extends OfficeFile {
	readonly versionId: number;
	readonly pdfBase64: string;
}

export type OpenVersion = Omit<OfficeVersion, 'versionToken'>;
export type Workbook = OfficeVersion & { readonly family: 'xlsx' };
export type Platform = OfficeChoicesResult['platform'];

export type OfficeRefusal = 'invalid-input' | 'invalid-response' | 'aborted' | 'revoked'
	| 'conflict' | 'problem' | 'transport';

export class OfficeApiError extends Error {
	readonly problem?: ProblemError;

	constructor(readonly code: OfficeRefusal, cause?: unknown) {
		super(code, { cause });
		this.name = code === 'aborted' ? 'AbortError' : 'OfficeApiError';
		if (cause instanceof ProblemError) this.problem = cause;
	}
}

// Provisional native POSTs pending publication in the generated edge contract.
// Keep their types local and decode every response from unknown.
const saveStatuses = [200, 201] as const;
type NativePost<T, Status extends number = 200> = {
	post: {
		parameters: { path: { id: number } };
		requestBody: { content: { 'application/json': Omit<T, 'nodeId'> } };
		responses: Record<Status, { content: { 'application/json': unknown } }>;
	};
};
type NativePaths = {
	'/api/drive/files/{id}/office/native/open': NativePost<OpenVersion>;
	'/api/drive/files/{id}/office/native/versions': NativePost<OfficeSave, typeof saveStatuses[number]>;
	'/api/drive/files/{id}/office/native/recalculate': NativePost<Workbook>;
	'/api/drive/files/{id}/office/native/export/pdf': NativePost<OfficeVersion>;
};

const edge = createEdgeClient({
	cache: 'no-store',
	allowStatuses: [...EDGE_DEFAULT_ALLOW_STATUSES, 423],
	onError: problemFromResponse,
}) as Client<paths & NativePaths>;

function record(value: unknown): value is Record<string, unknown> {
	return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function positive(id: unknown): id is number {
	return typeof id === 'number' && Number.isSafeInteger(id) && id > 0;
}

function token(value: unknown): value is string {
	return typeof value === 'string' && value.length > 0 && !/[\s\p{Cc}]/u.test(value);
}

// The sixth Base64 character completes PK 03 04 and includes four bits of the next byte.
const zipPrefix = /^UEsDB[A-P]/;

// Check the wire envelope only. Package admission belongs to the format engine.
function encoded(value: unknown, prefix: RegExp): value is string {
	return typeof value === 'string' && prefix.test(value) && value.length % 4 === 0
		&& /^[A-Za-z0-9+/]+={0,2}$/.test(value);
}

function invalid(): never {
	throw new OfficeApiError('invalid-input');
}

function malformed(): never {
	throw new OfficeApiError('invalid-response');
}

function file(input: OfficeFile) {
	if (!record(input)) invalid();
	const { nodeId, family } = input;
	if (!positive(nodeId) || (family !== 'docx' && family !== 'xlsx' && family !== 'pptx')) invalid();
	return { nodeId, family };
}

function version(input: OfficeVersion) {
	const target = file(input);
	const { versionId, versionToken } = input;
	if (!positive(versionId) || !token(versionToken)) invalid();
	return { ...target, versionId, versionToken };
}

function classify(error: unknown): OfficeApiError {
	if (error instanceof OfficeApiError) return error;
	if (record(error)) {
		if (error.name === 'AbortError') return new OfficeApiError('aborted', error);
		const { status, code } = error;
		if (status === 401 || status === 403 || status === 410
			|| code === 'BZ139' || code === 'BZ321' || code === 'BZ323' || code === 'BZ324'
			|| code === 'revoked' || code === 'access_revoked' || code === 'session_revoked' || code === 'lock_revoked') {
			return new OfficeApiError('revoked', error);
		}
		if (status === 409 || status === 412 || status === 423) return new OfficeApiError('conflict', error);
	}
	if (error instanceof SyntaxError) return new OfficeApiError('invalid-response', error);
	return new OfficeApiError(error instanceof ProblemError ? 'problem' : 'transport', error);
}

type EdgeResult = { data?: unknown; error?: unknown; response: Response };

async function request<T>(
	signal: AbortSignal,
	send: (current: AbortSignal) => Promise<EdgeResult>,
	decode: (data: unknown) => T,
	expectedStatuses: readonly number[] = [200],
): Promise<T> {
	if (!(signal instanceof AbortSignal)) invalid();
	const login = mailLoginSignal();
	if (login.aborted) throw new OfficeApiError('revoked');
	if (signal.aborted) throw new OfficeApiError('aborted');
	const current = new AbortController();
	const cancel = () => current.abort();
	signal.addEventListener('abort', cancel, { once: true });
	login.addEventListener('abort', cancel, { once: true });
	try {
		const { data, error, response } = await send(current.signal);
		current.signal.throwIfAborted();
		if (!response.ok || error !== undefined) throw problemFromPayload(error, response);
		if (response.redirected || !expectedStatuses.includes(response.status)) malformed();
		if (record(data)) {
			if (data.revoked === true) throw new OfficeApiError('revoked');
			if (data.conflict === true) throw new OfficeApiError('conflict');
			if (data.error !== undefined || (data.ok !== undefined && data.ok !== true)
				|| (data.revoked !== undefined && data.revoked !== false)
				|| (data.conflict !== undefined && data.conflict !== false)) malformed();
		}
		return decode(data);
	} catch (error) {
		if (login.aborted) throw new OfficeApiError('revoked', error);
		if (signal.aborted) throw new OfficeApiError('aborted', error);
		throw classify(error);
	} finally {
		signal.removeEventListener('abort', cancel);
		login.removeEventListener('abort', cancel);
	}
}

function receipt(data: unknown, target: OfficeFile) {
	if (!record(data) || data.nodeId !== target.nodeId || data.family !== target.family
		|| !positive(data.versionId)) malformed();
	return data;
}

function document(data: unknown, target: OpenVersion): OfficeDocument {
	const result = receipt(data, target);
	if (result.versionId !== target.versionId || !token(result.versionToken)
		|| !encoded(result.contentBase64, zipPrefix)) malformed();
	return { ...target, versionToken: result.versionToken, contentBase64: result.contentBase64 };
}

export async function openOfficeDocument(input: OpenVersion, signal: AbortSignal): Promise<OfficeDocument> {
	const { nodeId, family } = file(input);
	const { versionId } = input;
	if (!positive(versionId)) invalid();
	return request(signal, current => edge.POST('/api/drive/files/{id}/office/native/open', {
		params: { path: { id: nodeId } }, body: { family, versionId }, signal: current,
	}), data => document(data, { nodeId, family, versionId }));
}

export async function saveOfficeVersion(input: OfficeSave, signal: AbortSignal): Promise<OfficeSaveReceipt> {
	const { nodeId, family } = file(input);
	const { baseVersionId, versionToken, contentBase64 } = input;
	if (!positive(baseVersionId) || !token(versionToken) || !encoded(contentBase64, zipPrefix)) invalid();
	// Snapshot the original base before dispatch. Never retry against a newer head.
	return request(signal, current => edge.POST('/api/drive/files/{id}/office/native/versions', {
		params: { path: { id: nodeId } }, body: { family, baseVersionId, versionToken, contentBase64 },
		signal: current,
	}), data => {
		const result = receipt(data, { nodeId, family });
		if (result.baseVersionId !== baseVersionId || !positive(result.versionId)
			|| result.versionId === baseVersionId || !token(result.versionToken)
			|| (result.overwritten !== undefined && result.overwritten !== false)
			|| result.versionToken === versionToken) malformed();
		return { nodeId, family, baseVersionId, versionId: result.versionId, versionToken: result.versionToken };
	}, saveStatuses);
}

export async function recalculateWorkbook(input: Workbook, signal: AbortSignal): Promise<OfficeDocument> {
	const { nodeId, family, versionId, versionToken } = version(input);
	if (family !== 'xlsx') invalid();
	return request(signal, current => edge.POST('/api/drive/files/{id}/office/native/recalculate', {
		params: { path: { id: nodeId } }, body: { family, versionId, versionToken }, signal: current,
	}), data => {
		const result = document(data, { nodeId, family, versionId });
		if (result.versionToken !== versionToken) malformed();
		return result;
	});
}

export async function exportOfficePdf(input: OfficeVersion, signal: AbortSignal): Promise<OfficePdf> {
	const { nodeId, family, versionId, versionToken } = version(input);
	return request(signal, current => edge.POST('/api/drive/files/{id}/office/native/export/pdf', {
		params: { path: { id: nodeId } }, body: { family, versionId, versionToken }, signal: current,
	}), data => {
		const result = receipt(data, { nodeId, family });
		if (result.versionId !== versionId || result.versionToken !== versionToken
			|| !encoded(result.pdfBase64, /^JVBERi0/)) malformed();
		return { nodeId, family, versionId, pdfBase64: result.pdfBase64 };
	});
}

const driveFamily = { docx: 'word', xlsx: 'sheet', pptx: 'presentation' } as const;

export async function getOfficeChoices(
	input: OfficeFile, platform: Platform, signal: AbortSignal,
): Promise<OfficeChoicesResult> {
	const { nodeId, family } = file(input);
	if (platform !== 'web' && platform !== 'electron') invalid();
	const fileFamily = driveFamily[family];
	return request(signal, current => edge.GET('/api/drive/files/{id}/office/choices', {
		params: { path: { id: nodeId }, query: { platform } }, signal: current,
	}), data => {
		if (!record(data) || data.fileFamily !== fileFamily || data.platform !== platform
			|| (data.nodeId !== undefined && data.nodeId !== nodeId)
			|| typeof data.localOpenAllowed !== 'boolean' || (platform === 'web' && data.localOpenAllowed)
			|| !Array.isArray(data.choices)) malformed();
		const choices = data.choices.map((item: unknown): OfficeChoice => {
			if (!record(item) || !token(item.providerId) || item.fileFamily !== fileFamily
				|| item.mode !== 'edit_online' || typeof item.available !== 'boolean'
				|| (item.buildId !== null && !token(item.buildId))) malformed();
			return { providerId: item.providerId, fileFamily, mode: item.mode,
				available: item.available, buildId: item.buildId };
		});
		return { fileFamily, platform, localOpenAllowed: data.localOpenAllowed, choices };
	});
}

/** Release the caller's Drive checkout. Never request a lock break. */
export async function releaseOfficeLock(input: OfficeFile, signal: AbortSignal): Promise<void> {
	const { nodeId } = file(input);
	return request(signal, current => edge.DELETE('/api/drive/files/{id}/lock', {
		params: { path: { id: nodeId } }, signal: current,
	}), data => {
		if (data !== undefined) malformed();
	}, [204]);
}
