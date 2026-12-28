import { fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { copy } from './copy';
import HandoffPage from './+page.svelte';

const mocks = await vi.hoisted(async () => {
	const { writable } = await import('svelte/store');
	return {
		user: writable({ accountType: 'member' }),
		authIdentity: () => 'member',
		authGeneration: writable(1),
		discoveryRevision: writable(1),
		sessionResolved: writable(true),
		isGuestSession: writable(false),
		effectiveCaps: writable({ enabledApps: ['drive'] }),
		httpRequest: vi.fn<typeof import('$lib/http').httpRequest>(),
		goto: vi.fn<(url: string) => Promise<void>>()
	};
});

vi.mock('$app/state', () => ({ page: { url: new URL('https://setjoin.test/office/handoff?fileId=47') } }));
vi.mock('$app/navigation', () => ({ goto: mocks.goto }));
vi.mock('$lib/stores/auth', () => mocks);
vi.mock('$lib/stores/session', () => mocks);
vi.mock('$lib/http', () => ({ httpRequest: mocks.httpRequest }));

const labels = copy.en;
const head = {
	id: 9, sha256: 'a'.repeat(64), branchId: null, createdAt: '2026-03-10T10:00:00Z',
	deleteProtected: false, effectiveDeleteProtected: false, legalHoldActive: false, wormActive: false
};
const old = { ...head, id: 7, sha256: 'b'.repeat(64) };
const file = {
	nodeId: 47, spaceId: 3, kind: 'file', name: 'Minutes.docx', deletedAt: null, traverseOnly: false,
	capabilities: ['read_metadata', 'download', 'modify_content'], headVersionId: head.id,
	contentSha256: head.sha256, contentType: null
};
const request = mocks.httpRequest;

beforeEach(() => {
	mocks.goto.mockReset().mockResolvedValue(undefined);
	mocks.isGuestSession.set(false);
	request.mockReset().mockImplementation(async path => {
		if (path === '/api/drive/nodes?ids=47') return Response.json([file]);
		if (path === '/api/drive/files/47/versions') return Response.json([head, old]);
		throw new Error('Unexpected request');
	});
});

async function review() {
	const trigger = await screen.findByRole('button', { name: labels.review + ' · ' + labels.version + ' 7' });
	trigger.focus();
	await fireEvent.click(trigger);
	const dialog = screen.getByRole('dialog', { name: labels.dialog });
	const input = within(dialog).getByRole('textbox', { name: labels.digest });
	const submit = within(dialog).getByRole('button', { name: labels.restore });
	return { trigger, dialog, input, submit };
}

describe('Office handoff', () => {
	it('keeps Drive data out of guest sessions and dismisses a revoked confirmation', async () => {
		mocks.isGuestSession.set(true);
		render(HandoffPage);
		expect(request).not.toHaveBeenCalled();
		mocks.isGuestSession.set(false);
		await review();
		mocks.isGuestSession.set(true);
		await tick();
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(screen.queryByText(file.name)).toBeNull();
		expect(request).toHaveBeenCalledTimes(2);
	});

	it('focuses without navigating and confines both Tab directions until Escape', async () => {
		render(HandoffPage);
		const open = await screen.findByRole('button', { name: labels.docx });
		const shortcut = { altKey: true, shiftKey: true };
		await fireEvent.keyDown(document, { ...shortcut, key: 'V' });
		expect(screen.getByRole('heading', { name: labels.versions })).toHaveFocus();
		await fireEvent.keyDown(document, { ...shortcut, key: 'O' });
		expect(open).toHaveFocus();
		expect(mocks.goto).not.toHaveBeenCalled();

		const { trigger, dialog, input } = await review();
		expect(dialog).toHaveFocus();
		await fireEvent.keyDown(dialog, { key: 'Tab', shiftKey: true });
		const cancel = within(dialog).getByRole('button', { name: labels.cancel });
		expect(cancel).toHaveFocus();
		await fireEvent.keyDown(cancel, { key: 'Tab' });
		expect(within(dialog).getAllByRole('button')[0]).toHaveFocus();
		input.focus();
		await fireEvent.keyDown(input, { ...shortcut, key: 'O' });
		expect(input).toHaveFocus();
		await fireEvent.keyDown(input, { key: 'Escape' });
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(trigger).toHaveFocus();
		expect(request).toHaveBeenCalledTimes(2);
	});

	it('opens a read-only workbook with restrictions and hides restore controls', async () => {
		request.mockResolvedValueOnce(Response.json([{
			...file, name: 'Minutes.xlsx', capabilities: ['read_metadata', 'download']
		}]));
		render(HandoffPage);
		const open = await screen.findByRole('button', { name: labels.xlsx });
		expect(open).toHaveAccessibleDescription(expect.stringContaining(labels.readOnly));
		expect(screen.getByText(labels.xlsxHint)).toBeVisible();
		expect(screen.queryByText(labels.review)).toBeNull();
		await fireEvent.click(open);
		expect(mocks.goto).toHaveBeenCalledExactlyOnceWith('/office/excel?fileId=47');
	});

	it('refuses an unsupported file without offering a destination or restore', async () => {
		request.mockResolvedValueOnce(Response.json([{ ...file, name: 'Minutes.docm' }]));
		render(HandoffPage);
		expect(await screen.findByRole('alert')).toHaveTextContent(labels.unsupported);
		expect(screen.getAllByRole('button')).toHaveLength(1);
		expect(screen.getByRole('button', { name: labels.refresh })).toBeEnabled();
	});

	it('does not submit when the selected digest changes during review', async () => {
		render(HandoffPage);
		const { input, submit } = await review();
		expect(submit).toBeDisabled();
		await fireEvent.input(input, { target: { value: head.sha256 } });
		expect(submit).toBeDisabled();
		expect(screen.getByText(labels.mismatch)).toBeVisible();
		await fireEvent.input(input, { target: { value: old.sha256 } });
		expect(submit).toBeEnabled();
		request.mockResolvedValueOnce(Response.json([file]))
			.mockResolvedValueOnce(Response.json([head, { ...old, sha256: 'c'.repeat(64) }]));
		await fireEvent.click(submit);
		expect(await screen.findByRole('alert')).toHaveTextContent(labels.changed);
		expect(request).toHaveBeenCalledTimes(4);
		expect(request.mock.calls.every(([, options]) => options?.method === 'GET')).toBe(true);
	});

	it('submits the selected source against the reviewed head and verifies the new version', async () => {
		render(HandoffPage);
		const { input, submit } = await review();
		await fireEvent.input(input, { target: { value: old.sha256 } });
		const saved = { ...old, id: 10 };
		request.mockResolvedValueOnce(Response.json([file]))
			.mockResolvedValueOnce(Response.json([head, old]))
			.mockResolvedValueOnce(Response.json({
				versionId: 10, headVersionId: 10, branchId: null, conflict: false, wormPending: false
			}, { status: 201 }))
			.mockResolvedValueOnce(Response.json([{ ...file, headVersionId: 10, contentSha256: saved.sha256 }]))
			.mockResolvedValueOnce(Response.json([saved, head, old]));
		await fireEvent.click(submit);
		expect(await screen.findByText(labels.restored)).toHaveAttribute('role', 'status');
		const writes = request.mock.calls.filter(([, options]) => options?.method === 'POST');
		expect(writes).toHaveLength(1);
		expect(writes[0][0]).toBe('/api/drive/files/47/versions/7/restore');
		expect(JSON.parse(String(writes[0][1]?.body))).toEqual({ baseVersionId: 9, note: labels.restore });
		expect(request).toHaveBeenCalledTimes(7);
	});

	it('refreshes once after a lost receipt without resending the restore', async () => {
		render(HandoffPage);
		const { input, submit } = await review();
		await fireEvent.input(input, { target: { value: old.sha256 } });
		request.mockResolvedValueOnce(Response.json([file]))
			.mockResolvedValueOnce(Response.json([head, old]))
			.mockRejectedValueOnce(new DOMException('Timeout', 'TimeoutError'));
		await fireEvent.click(submit);
		expect(await screen.findByRole('alert')).toHaveTextContent(labels.uncertain);
		expect(request.mock.calls.map(([, options]) => options?.method))
			.toEqual(['GET', 'GET', 'GET', 'GET', 'POST', 'GET', 'GET']);
		expect(screen.queryByText(labels.restored)).toBeNull();
	});
});
