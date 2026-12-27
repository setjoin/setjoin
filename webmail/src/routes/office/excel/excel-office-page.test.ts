import { readFileSync } from 'node:fs';
import { tick } from 'svelte';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { page } from '$app/state';
import { getNodesMeta, type DriveNodeMeta } from '$lib/drive/api';
import { mailLoginSignal } from '$lib/offline/mailLogin';
import { sessionResolved } from '$lib/stores/session';
import {
	OfficeApiError, exportOfficePdf, openOfficeDocument, recalculateWorkbook, saveOfficeVersion,
	type OfficeDocument, type OfficePdf
} from '$lib/office/nativeOfficeApi';
import { downloadBlob } from '$lib/utils/downloadBlob';
import Excel, { parseActiveTab } from './+page.svelte';

vi.mock('$app/state', async () => {
	const { SvelteURL } = await import('svelte/reactivity');
	return { page: { url: new SvelteURL('https://example.test/office/excel') } };
});
vi.mock('$lib/drive/api', () => ({ getNodesMeta: vi.fn() }));
vi.mock('$lib/utils/downloadBlob', () => ({ downloadBlob: vi.fn() }));
vi.mock('$lib/offline/mailLogin', async importOriginal => ({
	...await importOriginal<typeof import('$lib/offline/mailLogin')>(), mailLoginSignal: vi.fn()
}));
vi.mock('$lib/stores/auth', async () => {
	const { readable } = await import('svelte/store');
	return { user: readable({ userId: 1 }), authIdentity: () => 'user:1' };
});
vi.mock('$lib/stores/session', async () => {
	const { derived, readable, writable } = await import('svelte/store');
	const sessionResolved = writable(true);
	return {
		effectiveCaps: derived(sessionResolved, ready => ({ enabledApps: ready ? ['drive'] : [] })),
		isGuestSession: readable(false), sessionResolved
	};
});
vi.mock('$lib/office/nativeOfficeApi', async importOriginal => ({
	...await importOriginal<typeof import('$lib/office/nativeOfficeApi')>(),
	openOfficeDocument: vi.fn(), recalculateWorkbook: vi.fn(), saveOfficeVersion: vi.fn(), exportOfficePdf: vi.fn()
}));

// Exercise actual packages shared with the format engine, including both
// shared strings and inline strings. No synthetic sheet data in API responses.
function fixture(name: string) {
	return readFileSync('../server/crates/spreadsheet/tests/fixtures/' + name + '.xlsx').toString('base64');
}

const meta: DriveNodeMeta = {
	nodeId: 7, spaceId: 1, parentId: null, kind: 'file', name: 'Budget.xlsx', deletedAt: null,
	headVersionId: 23, contentSha256: null, sizeBytes: null, contentType: null, branchCount: 0,
	capabilities: ['download', 'modify_content'], traverseOnly: false
};
const target = { nodeId: 7, family: 'xlsx' as const, versionId: 23 };
const pin = { ...target, versionToken: 'v23' };
const opened = { ...pin, contentBase64: fixture('grid_edit_workbook') };
const pdf = { ...target, pdfBase64: 'JVBERi0xLjc=' };
const button = (name: string) => screen.getByRole('button', { name });
let login: AbortController;

beforeEach(() => {
	vi.resetAllMocks();
	sessionResolved.set(true);
	page.url.search = '?fileId=7';
	login = new AbortController();
	vi.mocked(mailLoginSignal).mockReturnValue(login.signal);
	vi.mocked(getNodesMeta).mockResolvedValue([meta]);
	vi.mocked(openOfficeDocument).mockResolvedValue(opened);
	vi.mocked(exportOfficePdf).mockResolvedValue(pdf);
});

afterEach(cleanup);

async function show() {
	const view = render(Excel);
	await screen.findByRole('grid', { name: 'Grid' });
	return view;
}

describe('/office/excel', () => {
	it('defaults to the first tab when the workbook view or attribute is missing', () => {
		expect(parseActiveTab(undefined, 2)).toBe(0);
		expect(parseActiveTab(null, 2)).toBe(0);
	});

	it.each([' 1 ', '+1', '\t+001\n', '\u00851'])('accepts unsigned activeTab %j', saved => {
		expect(parseActiveTab(saved, 2)).toBe(1);
	});

	it.each(['', ' ', '+', '-0', '-1', '+ 1', '1.0', '1e0', '0x1', '2', '4294967296'])(
		'rejects malformed or out-of-range activeTab %j', saved => {
			expect(() => parseActiveTab(saved, 2)).toThrow('invalid-xlsx');
		}
	);

	it('shows the loading skeleton and waits for session resolution before opening Drive', async () => {
		sessionResolved.set(false);
		render(Excel);
		expect(screen.getByRole('status', { name: 'Loading files…' })).toHaveAttribute('aria-busy', 'true');
		expect(screen.queryByRole('alert')).toBeNull();
		expect(screen.getByRole('heading', { level: 1, name: 'Excel workbook (XLSX)' })).toHaveClass('sr-only');
		expect(getNodesMeta).not.toHaveBeenCalled();
		sessionResolved.set(true);
		await screen.findByRole('grid', { name: 'Grid' });
		expect(getNodesMeta).toHaveBeenCalledOnce();
	});

	it.each(['', '0', '-2', ' 7', '01', '1.5', '3e2', '0x10', '9007199254740992', '7&fileId=9', null])(
		'refuses fileId %s before contacting Drive', value => {
			page.url.search = value === null ? '' : '?fileId=' + value;
			render(Excel);
			expect(screen.getByRole('alert')).toHaveTextContent('Office request is invalid');
			expect(screen.queryByRole('grid')).toBeNull();
			expect(getNodesMeta).not.toHaveBeenCalled();
			expect(openOfficeDocument).not.toHaveBeenCalled();
		}
	);

	it.each<Partial<DriveNodeMeta>>([
		{ nodeId: 8 }, { deletedAt: 'deleted' }, { kind: 'folder' }, { name: 'Budget.docx' },
		{ headVersionId: null }, { headVersionId: 1.5 }, { capabilities: ['preview'] }
	])('refuses an unsuitable Drive response %o', async overrides => {
		vi.mocked(getNodesMeta).mockResolvedValue([{ ...meta, ...overrides }]);
		render(Excel);
		expect(await screen.findByRole('alert')).toBeVisible();
		expect(openOfficeDocument).not.toHaveBeenCalled();
	});

	it('pins Drive metadata, follows the selected cell and jumps from the formula bar', async () => {
		await show();
		expect(getNodesMeta).toHaveBeenCalledWith([7]);
		const [request, signal] = vi.mocked(openOfficeDocument).mock.calls[0];
		expect(request).toEqual(target);
		expect(signal).toBeInstanceOf(AbortSignal);
		expect(screen.getByRole('heading', { name: meta.name })).toBeVisible();
		expect(button('Save new version')).toBeDisabled();
		const formula = screen.getByRole('textbox', { name: 'Formula' });
		expect(formula).toHaveValue('Item');
		const input = screen.getByRole('textbox', { name: 'Name Box' });
		await fireEvent.input(input, { target: { value: 'E1' } });
		await fireEvent.keyDown(input, { key: 'Enter' });
		expect(formula).toHaveValue('=SUM(B1:D1)');
		await fireEvent.click(screen.getByRole('tab', { name: 'Data' }));
		expect(formula).toHaveValue("='Grid'!B2+Grid!B4");
		expect(input).toHaveValue('A1');
	});

	it('follows cell and sheet clicks when the mouse focuses each target before click', async () => {
		await show();
		const input = screen.getByRole('textbox', { name: 'Name Box' });
		const formula = screen.getByRole('textbox', { name: 'Formula' });
		const cell = screen.getByRole('gridcell', { name: 'B2 10' });
		cell.focus();
		await tick();
		await fireEvent.click(within(cell).getByText('10'));
		expect(input).toHaveValue('B2');
		expect(formula).toHaveValue('10');

		const tab = screen.getByRole('tab', { name: 'Data' });
		tab.focus();
		await tick();
		await fireEvent.click(tab);
		expect(input).toHaveValue('A1');
		expect(formula).toHaveValue("='Grid'!B2+Grid!B4");
	});

	it('exposes worksheet fields, chart preview and defined names through the real panels', async () => {
		await show();
		await fireEvent.click(button('Summary'));
		expect(screen.getByRole('dialog', { name: 'Pivot table fields' })).toBeVisible();
		await fireEvent.keyDown(document.activeElement ?? document.body, { key: 'Escape' });
		await fireEvent.click(button('Preview'));
		expect(screen.getByRole('dialog', { name: 'Chart inspector' })).toBeVisible();
		await fireEvent.keyDown(document.activeElement ?? document.body, { key: 'Escape' });
		await fireEvent.click(button('Details'));
		await fireEvent.click(screen.getByRole('tab', { name: 'Defined names' }));
		expect(screen.getByText('Total')).toBeVisible();
	});

	it('opens the saved tab with the same selection in the grid and formula bar', async () => {
		vi.mocked(openOfficeDocument).mockResolvedValue({ ...pin, contentBase64: fixture('openpyxl_workbook') });
		render(Excel);
		expect(await screen.findByRole('grid', { name: 'Data Set' })).toBeVisible();
		expect(screen.getByRole('tab', { name: 'Data Set', selected: true })).toBeVisible();
		expect(screen.getByRole('textbox', { name: 'Formula' })).toHaveValue('Amount');
	});

	it('saves only recalculated XLSX bytes against the original pin and adopts the receipt', async () => {
		const contentBase64 = fixture('openpyxl_workbook');
		vi.mocked(recalculateWorkbook).mockResolvedValue({ ...pin, contentBase64 });
		vi.mocked(saveOfficeVersion).mockResolvedValue({
			...target, baseVersionId: 23, versionId: 24, versionToken: 'v24'
		});
		await show();
		await fireEvent.click(button('Refresh'));
		expect(await screen.findByRole('grid', { name: 'Data Set' })).toBeVisible();
		await fireEvent.click(screen.getByRole('tab', { name: "Lookup's" }));
		const signal = vi.mocked(openOfficeDocument).mock.calls[0][1];
		expect(recalculateWorkbook).toHaveBeenCalledWith(pin, signal);
		expect(button('Print')).toBeDisabled();
		await fireEvent.click(button('Save new version'));
		expect(saveOfficeVersion).toHaveBeenCalledWith({
			nodeId: 7, family: 'xlsx', baseVersionId: 23, versionToken: 'v23', contentBase64
		}, signal);
		expect(await screen.findByText('24', { selector: 'code' })).toBeVisible();
		expect(screen.getByRole('grid', { name: 'Data Set' })).toBeVisible();
		expect(screen.getByRole('textbox', { name: 'Formula' })).toHaveValue('Amount');
		expect(button('Save new version')).toBeDisabled();
	});

	it('never retries a conflicted save against a newer base', async () => {
		vi.mocked(recalculateWorkbook).mockResolvedValue({ ...pin, contentBase64: fixture('openpyxl_workbook') });
		vi.mocked(saveOfficeVersion).mockRejectedValue(new OfficeApiError('conflict'));
		await show();
		await fireEvent.click(button('Refresh'));
		await screen.findByRole('grid', { name: 'Data Set' });
		await fireEvent.click(button('Save new version'));
		expect(await screen.findByRole('alert')).toHaveTextContent('Version conflict');
		expect(saveOfficeVersion).toHaveBeenCalledOnce();
		expect(getNodesMeta).toHaveBeenCalledOnce();
	});

	it('prevents recalculation and saving without modify permission', async () => {
		vi.mocked(getNodesMeta).mockResolvedValue([{ ...meta, capabilities: ['download'] }]);
		await show();
		expect(screen.queryByRole('button', { name: 'Refresh' })).toBeNull();
		expect(button('Save new version')).toBeDisabled();
		expect(screen.getByRole('grid')).toHaveAttribute('aria-readonly', 'true');
	});

	it('exports only a whole pinned workbook and downloads the PDF', async () => {
		await show();
		const trigger = button('Print');
		expect(trigger).toHaveAttribute('aria-haspopup', 'dialog');
		await fireEvent.click(trigger);
		expect(screen.getByRole('dialog', { name: 'Print area and PDF export' })).toBeVisible();
		expect(screen.queryByText('Export started.')).toBeNull();
		await fireEvent.click(button('Export PDF'));
		expect(exportOfficePdf).not.toHaveBeenCalled();
		await fireEvent.click(screen.getByRole('tab', { name: 'Entire workbook' }));
		await fireEvent.click(button('Export PDF'));
		expect(vi.mocked(exportOfficePdf).mock.calls[0][0]).toEqual(pin);
		expect(downloadBlob).toHaveBeenCalledWith(expect.objectContaining({ type: 'application/pdf' }), 'Budget.pdf');
	});

	it('discards a late PDF after losing the login and removes workbook content', async () => {
		const pending = Promise.withResolvers<OfficePdf>();
		vi.mocked(exportOfficePdf).mockReturnValue(pending.promise);
		await show();
		await fireEvent.click(button('Print'));
		await fireEvent.click(screen.getByRole('tab', { name: 'Entire workbook' }));
		await fireEvent.click(button('Export PDF'));
		login.abort();
		expect(vi.mocked(exportOfficePdf).mock.calls[0][1].aborted).toBe(true);
		pending.resolve(pdf);
		expect(await screen.findByRole('alert')).toHaveTextContent('permission');
		expect(screen.queryByText(meta.name)).toBeNull();
		expect(downloadBlob).not.toHaveBeenCalled();
	});

	it('ignores late metadata from the previous file and clears the workspace for an invalid link', async () => {
		const pending = Promise.withResolvers<DriveNodeMeta[]>();
		vi.mocked(getNodesMeta).mockReturnValueOnce(pending.promise)
			.mockResolvedValueOnce([{ ...meta, nodeId: 8, name: 'Next.xlsx' }]);
		vi.mocked(openOfficeDocument).mockResolvedValue({ ...opened, nodeId: 8 });
		render(Excel);
		expect(getNodesMeta).toHaveBeenCalledWith([7]);
		page.url.search = '?fileId=8';
		await screen.findByRole('heading', { name: 'Next.xlsx' });
		pending.resolve([meta]);
		await tick();
		expect(openOfficeDocument).toHaveBeenCalledOnce();
		expect(vi.mocked(openOfficeDocument).mock.calls[0][0].nodeId).toBe(8);
		page.url.search = '?fileId=0';
		await tick();
		expect(screen.queryByRole('grid')).toBeNull();
		expect(vi.mocked(openOfficeDocument).mock.calls[0][1].aborted).toBe(true);
	});

	it('aborts an in-flight open when the route unmounts', async () => {
		const pending = Promise.withResolvers<OfficeDocument>();
		vi.mocked(openOfficeDocument).mockReturnValue(pending.promise);
		const { unmount } = render(Excel);
		await waitFor(() => expect(openOfficeDocument).toHaveBeenCalledOnce());
		unmount();
		expect(vi.mocked(openOfficeDocument).mock.calls[0][1].aborted).toBe(true);
		pending.resolve(opened);
	});

	it('shows safe retry copy for an unreadable package and clears the grid on revocation', async () => {
		vi.mocked(openOfficeDocument).mockResolvedValueOnce({ ...pin, contentBase64: 'UEsDBBQAAAA=' });
		vi.mocked(recalculateWorkbook).mockRejectedValue(new OfficeApiError('revoked'));
		render(Excel);
		expect(await screen.findByRole('alert')).toHaveTextContent('Could not load');
		await fireEvent.click(button('Retry'));
		await screen.findByRole('grid');
		await fireEvent.click(button('Refresh'));
		expect(await screen.findByRole('alert')).toHaveTextContent('permission');
		expect(screen.queryByRole('grid')).toBeNull();
	});
});
