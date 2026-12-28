import type { ErpModule } from '$lib/components/erp/shell-gate/shellGate';
import { httpRequest, ProblemError, problemFromResponse } from '$lib/http';

export interface ErpShellOptions {
	readonly companyId: number;
	readonly erpEnabled?: boolean;
	readonly signal?: AbortSignal;
	/** Recheck the session and active company after asynchronous work. */
	readonly stillCurrent?: () => boolean;
}

export class ErpDisabledError extends Error {
	constructor() {
		super('ERP is disabled');
		this.name = 'ErpDisabledError';
	}
}

// The shell gate projects visible module IDs. Personal shortcuts are a proposed
// navigation preference resource. Neither a shortcut nor a module grants access.
export interface ShellShortcutInput {
	readonly module: ErpModule;
	readonly label: string;
}

export interface ShellShortcut extends ShellShortcutInput {
	readonly id: string;
	readonly companyId: string;
	readonly isDefault: boolean;
}

const modules: Record<ErpModule, true> = {
	accounting: true, crm: true, sales: true, purchasing: true, inventory: true,
	manufacturing: true, hr: true, expenses: true, reports: true, consolidation: true
};

function isModule(value: unknown): value is ErpModule {
	return typeof value === 'string' && Object.hasOwn(modules, value);
}

function isId(value: unknown): value is string {
	return typeof value === 'string' && /^[a-zA-Z0-9][a-zA-Z0-9_-]{0,127}$/.test(value);
}

function isLabel(value: unknown): value is string {
	return typeof value === 'string' && value.length <= 128 && !!value.trim() && !/\p{Cc}/u.test(value);
}

function shortcutPath(id: string): string {
	if (!isId(id)) throw new TypeError('Invalid shortcut ID');
	return `/shortcuts/${id}`;
}

function unexpected(): never {
	throw new Error('Unexpected ERP shell response');
}

// A conflict may include the existing record. Keep only the machine-readable
// problem metadata when access to that record is uncertain.
async function shellProblem(response: Response): Promise<ProblemError> {
	const { status, code, requestId } = await problemFromResponse(response);
	return new ProblemError({ status, code, requestId, detail: `ERP shell request failed (${status})` });
}

function shell(options: ErpShellOptions) {
	if (!options || !Object.hasOwn(options, 'erpEnabled') || options.erpEnabled !== true) {
		throw new ErpDisabledError();
	}
	const { companyId, signal, stillCurrent } = options;
	if (!Number.isSafeInteger(companyId) || companyId <= 0) throw new RangeError('Invalid companyId');
	const company = String(companyId);

	function current() {
		return options.erpEnabled === true && options.companyId === companyId &&
			(stillCurrent === undefined || stillCurrent() === true);
	}

	function checkCurrent() {
		if (signal?.aborted || !current()) throw new DOMException('Operation expired', 'AbortError');
	}

	async function request(
		method: 'GET' | 'POST' | 'PUT' | 'DELETE', path: string, body?: ShellShortcutInput
	): Promise<unknown> {
		checkCurrent();
		const response = await httpRequest(`/api/erp/shell${path}`, {
			method, signal, stillCurrent: current, cache: 'no-store', onError: shellProblem,
			headers: {
				'X-Company-Id': company,
				...(body && { 'content-type': 'application/json' })
			},
			body: body && JSON.stringify(body)
		});
		checkCurrent();
		if (!response.ok) throw await shellProblem(response);
		const echoed = response.headers.get('X-Company-Id');
		if (echoed !== null && echoed !== company) unexpected();
		if (method === 'DELETE') {
			if (response.status !== 204) unexpected();
			return;
		}
		if (response.status !== 200 && !(method === 'POST' && body && response.status === 201)) unexpected();
		const data: unknown = await response.json().catch(() => {
			checkCurrent();
			unexpected();
		});
		checkCurrent();
		return data;
	}

	function shortcut(data: unknown, expectedId?: string): ShellShortcut {
		if (!data || typeof data !== 'object' || Array.isArray(data)) unexpected();
		const { id, companyId, module, label, isDefault } = data as Partial<ShellShortcut>;
		if (
			companyId !== company || !isId(id) || (expectedId !== undefined && id !== expectedId) ||
			!isModule(module) || !isLabel(label) || typeof isDefault !== 'boolean'
		) unexpected();
		return { id, companyId, module, label, isDefault };
	}

	return { request, shortcut };
}

/** The navigation gate accepts only a GET without a query or body. */
export async function getErpShell(options: ErpShellOptions): Promise<readonly ErpModule[]> {
	const data = await shell(options).request('GET', '');
	if (!Array.isArray(data) || !data.length || !data.every(isModule) || new Set(data).size !== data.length) {
		unexpected();
	}
	return data;
}

export async function listShellShortcuts(
	options: ErpShellOptions, page: { limit?: number; offset?: number } = {}
): Promise<readonly ShellShortcut[]> {
	const { request, shortcut } = shell(options);
	const { limit = 25, offset = 0 } = page;
	if (!Number.isSafeInteger(limit) || limit < 1 || limit > 100 ||
		!Number.isSafeInteger(offset) || offset < 0 || offset > 1_000_000) {
		throw new RangeError('Invalid shortcut pagination');
	}
	const data = await request('GET', `/shortcuts?limit=${limit}&offset=${offset}`);
	if (!Array.isArray(data) || data.length > limit) unexpected();
	return data.map(row => shortcut(row));
}

export async function getShellShortcut(options: ErpShellOptions, id: string): Promise<ShellShortcut> {
	const { request, shortcut } = shell(options);
	return shortcut(await request('GET', shortcutPath(id)), id);
}

async function saveShortcut(
	options: ErpShellOptions, input: ShellShortcutInput, target?: { id: string }
): Promise<ShellShortcut> {
	const { request, shortcut } = shell(options);
	const { module, label } = input;
	if (!isModule(module) || !isLabel(label)) throw new TypeError('Invalid shortcut');
	const data = target === undefined
		? await request('POST', '/shortcuts', { module, label })
		: await request('PUT', shortcutPath(target.id), { module, label });
	const saved = shortcut(data, target?.id);
	if (saved.module !== module || saved.label !== label) unexpected();
	return saved;
}

export function createShellShortcut(options: ErpShellOptions, input: ShellShortcutInput): Promise<ShellShortcut> {
	return saveShortcut(options, input);
}

export function updateShellShortcut(
	options: ErpShellOptions, id: string, input: ShellShortcutInput
): Promise<ShellShortcut> {
	return saveShortcut(options, input, { id });
}

export async function deleteShellShortcut(options: ErpShellOptions, id: string): Promise<void> {
	await shell(options).request('DELETE', shortcutPath(id));
}

export async function setDefaultShellShortcut(options: ErpShellOptions, id: string): Promise<ShellShortcut> {
	const { request, shortcut } = shell(options);
	const saved = shortcut(await request('POST', `${shortcutPath(id)}/default`), id);
	if (!saved.isDefault) unexpected();
	return saved;
}
