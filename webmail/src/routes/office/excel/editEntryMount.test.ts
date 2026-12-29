import { readFileSync } from 'node:fs';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { getNodesMeta, listVersions, type DriveNodeMeta } from '$lib/drive/api';
import { mailLoginSignal } from '$lib/offline/mailLogin';
import { openOfficeDocument, recalculateWorkbook, saveOfficeVersion } from '$lib/office/nativeOfficeApi';
import { driveVersion } from '../compatibility.fixtures';
import Excel from './+page.svelte';

vi.mock('$app/state', () => ({ page: { url: new URL('https://example.test/office/excel?fileId=7') } }));
vi.mock('$lib/drive/api', () => ({ getNodesMeta: vi.fn(), listVersions: vi.fn() }));
vi.mock('$lib/offline/mailLogin', async importOriginal => ({
	...await importOriginal<typeof import('$lib/offline/mailLogin')>(), mailLoginSignal: vi.fn()
}));
vi.mock('$lib/stores/auth', async () => {
	const { readable } = await import('svelte/store');
	return { user: readable({ userId: 1, accountType: 'member' }), authIdentity: () => 'user:1', authGeneration: readable(1) };
});
vi.mock('$lib/stores/session', async () => {
	const { readable } = await import('svelte/store');
	return {
		effectiveCaps: readable({ enabledApps: ['drive'] }),
		isGuestSession: readable(false), sessionResolved: readable(true)
	};
});
vi.mock('$lib/office/nativeOfficeApi', async importOriginal => ({
	...await importOriginal<typeof import('$lib/office/nativeOfficeApi')>(),
	openOfficeDocument: vi.fn(), recalculateWorkbook: vi.fn(), saveOfficeVersion: vi.fn(), exportOfficePdf: vi.fn()
}));

const meta: DriveNodeMeta = {
	nodeId: 7, spaceId: 1, parentId: null, kind: 'file', name: 'Budget.xlsx', deletedAt: null,
	headVersionId: 23, contentSha256: null, sizeBytes: null, contentType: null, branchCount: 0,
	capabilities: ['download', 'modify_content'], traverseOnly: false
};
const toolbar = { name: 'Document actions · GridSet · Budget.xlsx' };
let login: AbortController;

beforeEach(() => {
	vi.resetAllMocks();
	login = new AbortController();
	vi.mocked(mailLoginSignal).mockReturnValue(login.signal);
	vi.mocked(getNodesMeta).mockResolvedValue([meta]);
	vi.mocked(listVersions).mockResolvedValue([driveVersion(23)]);
	vi.mocked(openOfficeDocument).mockResolvedValue({
		nodeId: 7, family: 'xlsx', versionId: 23, versionToken: 'v23',
		contentBase64: readFileSync('../server/crates/spreadsheet/tests/fixtures/grid_edit_workbook.xlsx').toString('base64')
	});
});

afterEach(cleanup);

describe('Excel edit entry', () => {
	it('keeps the original workspace for absent, false and non-boolean flags', async () => {
		const { rerender } = render(Excel);
		const grid = await screen.findByRole('grid', { name: 'Grid' });
		expect(screen.getByRole('toolbar', { name: 'Document actions' })).toBeVisible();
		expect(screen.queryByRole('toolbar', toolbar)).toBeNull();
		await rerender({ editEntryA11yEnabled: false, onEditEntryAction: vi.fn() });
		expect(screen.queryByRole('toolbar', toolbar)).toBeNull();
		await rerender({ editEntryA11yEnabled: 'true' as unknown as boolean });
		expect(screen.queryByRole('toolbar', toolbar)).toBeNull();
		expect(screen.getByRole('grid')).toBe(grid);
		expect(screen.getByRole('button', { name: 'Refresh' })).toBeEnabled();
		expect(openOfficeDocument).toHaveBeenCalledOnce();
	});

	it('forwards requests with the workbook pin and unmounts without reopening the grid', async () => {
		const onEditEntryAction = vi.fn();
		const { rerender } = render(Excel, { editEntryA11yEnabled: true, onEditEntryAction });
		expect(screen.queryByRole('toolbar', toolbar)).toBeNull();
		const actions = within(await screen.findByRole('toolbar', toolbar));
		const grid = screen.getByRole('grid');
		const view = actions.getByRole('button', { name: /^View/ });
		const edit = actions.getByRole('button', { name: /^Edit/ });
		expect(edit).toHaveAccessibleDescription('Editable. DriveSet version 23.');
		view.focus();
		await fireEvent.keyDown(view, { key: 'ArrowRight' });
		expect(edit).toHaveFocus();
		await fireEvent.keyDown(edit, { key: 'Enter' });
		await fireEvent.click(actions.getByRole('button', { name: /^Send/ }));
		expect(onEditEntryAction.mock.calls).toEqual([['edit', 23], ['handoff', 23]]);
		expect(recalculateWorkbook).not.toHaveBeenCalled();
		expect(saveOfficeVersion).not.toHaveBeenCalled();
		await rerender({ editEntryA11yEnabled: false });
		expect(screen.queryByRole('region', { name: 'GridSet · Budget.xlsx' })).toBeNull();
		expect(screen.getByRole('grid')).toBe(grid);
		expect(openOfficeDocument).toHaveBeenCalledOnce();
	});

	it('moves View to the selected cell when no host handles requests', async () => {
		render(Excel, { editEntryA11yEnabled: true });
		const actions = within(await screen.findByRole('toolbar', toolbar));
		expect(actions.getByRole('button', { name: /^Edit/ })).toHaveAttribute('aria-disabled', 'true');
		expect(actions.getByRole('button', { name: /^Send/ })).toHaveAttribute('aria-disabled', 'true');
		await fireEvent.click(actions.getByRole('button', { name: /^View/ }));
		expect(screen.getByRole('gridcell', { name: 'A1 Item' })).toHaveFocus();
	});

	it('respects version protection and withdraws the toolbar on revocation', async () => {
		vi.mocked(listVersions).mockResolvedValue([driveVersion(23, { legalHoldActive: true })]);
		const onEditEntryAction = vi.fn();
		render(Excel, { editEntryA11yEnabled: true, onEditEntryAction });
		const actions = within(await screen.findByRole('toolbar', toolbar));
		await fireEvent.click(actions.getByRole('button', { name: /^Edit/ }));
		await fireEvent.click(actions.getByRole('button', { name: /^Send/ }));
		await fireEvent.click(actions.getByRole('button', { name: /^View/ }));
		expect(onEditEntryAction.mock.calls).toEqual([['view', 23]]);
		login.abort();
		await screen.findByRole('alert');
		expect(screen.queryByRole('toolbar', toolbar)).toBeNull();
		expect(screen.queryByRole('grid')).toBeNull();
	});
});
