import { readFileSync } from 'node:fs';
import { tick } from 'svelte';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { page } from '$app/state';
import { getNodesMeta, listVersions, type DriveNodeMeta } from '$lib/drive/api';
import { mailLoginSignal } from '$lib/offline/mailLogin';
import { authGeneration } from '$lib/stores/auth';
import { sessionResolved } from '$lib/stores/session';
import {
	OfficeApiError, exportOfficePdf, openOfficeDocument, recalculateWorkbook, saveOfficeVersion,
	type OfficeDocument, type OfficePdf
} from '$lib/office/nativeOfficeApi';
import { downloadBlob } from '$lib/utils/downloadBlob';
import Excel, { parseActiveTab } from './+page.svelte';
import { compatibility, overwriteBlock } from '../compatibility';
import { driveVersion, officeZip } from '../compatibility.fixtures';

vi.mock('$app/state', async () => {
	const { SvelteURL } = await import('svelte/reactivity');
	return { page: { url: new SvelteURL('https://example.test/office/excel') } };
});
vi.mock('$lib/drive/api', () => ({ getNodesMeta: vi.fn(), listVersions: vi.fn() }));
vi.mock('$lib/utils/downloadBlob', () => ({ downloadBlob: vi.fn() }));
vi.mock('$lib/offline/mailLogin', async importOriginal => ({
	...await importOriginal<typeof import('$lib/offline/mailLogin')>(), mailLoginSignal: vi.fn()
}));
vi.mock('$lib/stores/auth', async () => {
	const { readable, writable } = await import('svelte/store');
	return { user: readable({ userId: 1, accountType: 'member' }), authIdentity: () => 'user:1', authGeneration: writable(1) };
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

function printWorkbook(extra = '', parts: Record<string, string> = {}) {
	const main = 'http://schemas.openxmlformats.org/spreadsheetml/2006/main';
	const rel = 'http://schemas.openxmlformats.org/officeDocument/2006/relationships';
	const pkg = 'http://schemas.openxmlformats.org/package/2006/relationships';
	return officeZip({
		'[Content_Types].xml': `<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
			<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
			<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
		</Types>`,
		'_rels/.rels': `<Relationships xmlns="${pkg}"><Relationship Id="r1" Type="${rel}/officeDocument" Target="xl/workbook.xml"/></Relationships>`,
		'xl/workbook.xml': `<workbook xmlns="${main}" xmlns:r="${rel}">
			<sheets><sheet name="Grid" sheetId="1" r:id="r1"/></sheets>
			<definedNames><definedName name="_xlnm.Print_Area" localSheetId="0" hidden="1">Grid!$A$1</definedName></definedNames>
			<calcPr calcMode="manual"/>
		</workbook>`,
		'xl/_rels/workbook.xml.rels': `<Relationships xmlns="${pkg}"><Relationship Id="r1" Type="${rel}/worksheet" Target="worksheets/sheet1.xml"/></Relationships>`,
		'xl/worksheets/sheet1.xml': `<worksheet xmlns="${main}"><sheetData><row r="1"><c r="A1"><f>1+1</f><v>2</v></c></row></sheetData>${extra}</worksheet>`,
		...parts
	});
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
	authGeneration.set(1);
	sessionResolved.set(true);
	page.url.search = '?fileId=7';
	login = new AbortController();
	vi.mocked(mailLoginSignal).mockReturnValue(login.signal);
	vi.mocked(getNodesMeta).mockResolvedValue([meta]);
	vi.mocked(listVersions).mockResolvedValue([driveVersion(23)]);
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
	it.each(['en', 'zh', 'de'] as const)('only clears the overwrite warning for a verified base in %s', locale => {
		const copy = compatibility[locale];
		expect(overwriteBlock(locale, 'clear', null)).toBeNull();
		expect(overwriteBlock(locale, 'unknown', null)).toContain(copy.blocked);
		expect(overwriteBlock(locale, 'clear', 'unreadable')).toContain(copy.blocked);
		const combined = overwriteBlock(locale, 'protected', 'unsupported');
		expect(combined).toContain(copy.protected);
		expect(combined).toContain(copy.unsupported);
		expect(combined).toContain(copy.blocked);
	});

	it('warns about a sheet-local print area and cached results without offering another mode', async () => {
		vi.mocked(openOfficeDocument).mockResolvedValue({ ...pin, contentBase64: printWorkbook() });
		const { container } = await show();
		expect(screen.getByText('MS Compatibility')).toBeVisible();
		expect(screen.getByText(/may ignore the saved print area/)).toBeVisible();
		expect(screen.getByText(/Formula results may be out of date/)).toBeVisible();
		expect(screen.getByText('Calculation · manual')).toBeVisible();
		expect(button('Refresh')).toBeEnabled();
		expect(container).not.toHaveTextContent(/macro|\bVBA\b|native mode|full fidelity/i);
		expect(screen.queryByRole('switch')).toBeNull();
		expect(screen.queryByRole('button', { name: /mode|compatibility|overwrite/i })).toBeNull();
	});

	it('reports a completed recalculation even when the engine returns the same bytes', async () => {
		vi.mocked(recalculateWorkbook).mockResolvedValue(opened);
		await show();
		expect(screen.getByText(/Check the print area/)).toBeVisible();
		await fireEvent.click(button('Refresh'));
		expect(await screen.findByText(/Recalculation completed/)).toBeVisible();
		expect(button('Save new version')).toBeDisabled();
	});

	it.each(['calcCompleted=" false "', 'fullCalcOnLoad=" 1 "', 'forceFullCalc=" true "'])(
		'keeps the stale result warning after recalculation with %s', async flag => {
			const contentBase64 = printWorkbook('', {
				'xl/workbook.xml': `<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"
					xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
					<sheets><sheet name="Updated" sheetId="1" r:id="r1"/></sheets><calcPr ${flag}/>
				</workbook>`
			});
			vi.mocked(recalculateWorkbook).mockResolvedValue({ ...pin, contentBase64 });
			await show();
			await fireEvent.click(button('Refresh'));
			await screen.findByRole('grid', { name: 'Updated' });
			expect(screen.getByText(/Formula results may be out of date/)).toBeVisible();
			expect(screen.queryByText(/Recalculation completed/)).toBeNull();
		}
	);

	it.each([
		['<sheetCalcPr fullCalcOnLoad=" true "/>', '0', true],
		['', ' 1 ', true],
		['<sheetCalcPr fullCalcOnLoad="0"/>', 'false', false]
	] as const)('checks cached results after recalculation with %s and ca="%s"', async (settings, ca, stale) => {
		const main = 'http://schemas.openxmlformats.org/spreadsheetml/2006/main';
		const contentBase64 = printWorkbook('', {
			'xl/workbook.xml': `<workbook xmlns="${main}" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
				<sheets><sheet name="Updated" sheetId="1" r:id="r1"/></sheets><calcPr calcCompleted="1"/>
			</workbook>`,
			'xl/worksheets/sheet1.xml': `<worksheet xmlns="${main}">
				<sheetData><row r="1"><c r="A1"><f ca="${ca}">1+1</f><v>2</v></c></row></sheetData>${settings}
			</worksheet>`
		});
		vi.mocked(recalculateWorkbook).mockResolvedValue({ ...pin, contentBase64 });
		await show();
		await fireEvent.click(button('Refresh'));
		await screen.findByRole('grid', { name: 'Updated' });
		expect(screen.getByText(stale ? compatibility.en.stale : compatibility.en.recalculated)).toBeVisible();
		expect(screen.queryByText(stale ? compatibility.en.recalculated : compatibility.en.stale)).toBeNull();
	});

	it.each(['deleteProtected', 'legalHoldActive', 'wormActive', 'effectiveDeleteProtected'] as const)(
		'blocks changes when %s is set on the pinned version', async flag => {
			vi.mocked(listVersions).mockResolvedValue([driveVersion(24), driveVersion(23, { [flag]: true })]);
			await show();
			expect(listVersions).toHaveBeenCalledWith(7);
			expect(screen.getByText(/Delete-Protected Version/)).toBeVisible();
			expect(screen.queryByRole('button', { name: 'Refresh' })).toBeNull();
			expect(button('Save new version')).toBeDisabled();
			expect(saveOfficeVersion).not.toHaveBeenCalled();
		}
	);

	it.each([
		{ versions: [] },
		{ versions: [driveVersion(22)] },
		{ versions: [driveVersion(23), driveVersion(23)] },
		{ versions: [driveVersion(23, { branchId: 3 })] },
		{ versions: [driveVersion(23, { effectiveDeleteProtected: undefined })] }
	])('keeps the preview read-only for ambiguous protection %#', async ({ versions }) => {
		vi.mocked(listVersions).mockResolvedValue(versions);
		await show();
		expect(screen.getByText(/Version protection is unknown/)).toBeVisible();
		expect(button('Save new version')).toBeDisabled();
		expect(screen.queryByRole('button', { name: 'Refresh' })).toBeNull();
	});

	it('warns on unload while recalculated bytes are unsaved, including during submission', async () => {
		const canUnload = () => window.dispatchEvent(new Event('beforeunload', { cancelable: true }));
		const pending = Promise.withResolvers<Awaited<ReturnType<typeof saveOfficeVersion>>>();
		vi.mocked(saveOfficeVersion).mockReturnValueOnce(pending.promise);
		vi.mocked(listVersions).mockResolvedValue([driveVersion(23), driveVersion(24)]);
		vi.mocked(recalculateWorkbook).mockResolvedValue({ ...pin, contentBase64: printWorkbook() });
		await show();
		expect(canUnload()).toBe(true);
		await fireEvent.click(button('Refresh'));
		await screen.findByText(/may ignore the saved print area/);
		expect(canUnload()).toBe(false);
		await fireEvent.click(button('Save new version'));
		await waitFor(() => expect(saveOfficeVersion).toHaveBeenCalledOnce());
		expect(canUnload()).toBe(false);
		pending.resolve({ ...target, baseVersionId: 23, versionId: 24, versionToken: 'v24' });
		await screen.findByText('24', { selector: 'code' });
		expect(canUnload()).toBe(true);
	});

	it('keeps the unload warning and refuses save when the pinned head is reported as a branch', async () => {
		vi.mocked(recalculateWorkbook).mockResolvedValue({ ...pin, contentBase64: printWorkbook() });
		await show();
		await fireEvent.click(button('Refresh'));
		await screen.findByText(/may ignore the saved print area/);
		vi.mocked(listVersions).mockResolvedValue([driveVersion(23, { branchId: 3 })]);
		await fireEvent.click(button('Save new version'));
		expect(await screen.findByText(/Version protection is unknown/)).toBeVisible();
		expect(button('Save new version')).toBeDisabled();
		expect(saveOfficeVersion).not.toHaveBeenCalled();
		expect(window.dispatchEvent(new Event('beforeunload', { cancelable: true }))).toBe(false);
	});

	it('rechecks retention after recalculation and refuses a newly protected base', async () => {
		vi.mocked(recalculateWorkbook).mockResolvedValue({ ...pin, contentBase64: printWorkbook() });
		await show();
		await fireEvent.click(button('Refresh'));
		await screen.findByText(/may ignore the saved print area/);
		expect(screen.getByText(/Formula results may be out of date/)).toBeVisible();
		expect(button('Save new version')).toBeEnabled();
		vi.mocked(listVersions).mockResolvedValue([driveVersion(23, { deleteProtected: true })]);
		await fireEvent.click(button('Save new version'));
		expect(await screen.findByText(/Delete-Protected Version/)).toBeVisible();
		expect(screen.getByText(/cannot overwrite the original/)).toBeVisible();
		expect(button('Save new version')).toBeDisabled();
		expect(saveOfficeVersion).not.toHaveBeenCalled();
	});

	it.each([
		{ change: { capabilities: ['download'] as DriveNodeMeta['capabilities'] }, message: 'permission' },
		{ change: { spaceId: 2 }, message: 'permission' },
		{ change: { headVersionId: 24 }, message: 'Version conflict' }
	])('refuses to save recalculated bytes after Drive metadata changes $change', async ({ change, message }) => {
		vi.mocked(recalculateWorkbook).mockResolvedValue({ ...pin, contentBase64: printWorkbook() });
		await show();
		await fireEvent.click(button('Refresh'));
		await screen.findByText(/may ignore the saved print area/);
		vi.mocked(getNodesMeta).mockResolvedValue([{ ...meta, ...change }]);
		await fireEvent.click(button('Save new version'));
		expect(await screen.findByRole('alert')).toHaveTextContent(message);
		expect(screen.queryByRole('grid')).toBeNull();
		expect(saveOfficeVersion).not.toHaveBeenCalled();
	});

	it('drops a late protection result after logout without dispatching a save', async () => {
		vi.mocked(recalculateWorkbook).mockResolvedValue({ ...pin, contentBase64: printWorkbook() });
		await show();
		await fireEvent.click(button('Refresh'));
		await screen.findByText(/may ignore the saved print area/);
		const pending = Promise.withResolvers<Awaited<ReturnType<typeof listVersions>>>();
		vi.mocked(listVersions).mockReturnValueOnce(pending.promise);
		await fireEvent.click(button('Save new version'));
		expect(listVersions).toHaveBeenCalledTimes(2);
		login.abort();
		pending.resolve([driveVersion(23)]);
		expect(await screen.findByRole('alert')).toHaveTextContent('permission');
		expect(screen.queryByRole('grid')).toBeNull();
		expect(saveOfficeVersion).not.toHaveBeenCalled();
	});

	it('discards a pending save when the same account enters a new auth generation', async () => {
		vi.mocked(recalculateWorkbook).mockResolvedValue({ ...pin, contentBase64: printWorkbook() });
		await show();
		const signal = vi.mocked(openOfficeDocument).mock.calls[0][1];
		await fireEvent.click(button('Refresh'));
		await screen.findByText(/may ignore the saved print area/);
		const pending = Promise.withResolvers<Awaited<ReturnType<typeof listVersions>>>();
		vi.mocked(listVersions).mockReturnValueOnce(pending.promise);
		await fireEvent.click(button('Save new version'));
		expect(listVersions).toHaveBeenCalledTimes(2);
		authGeneration.set(2);
		await tick();
		expect(signal.aborted).toBe(true);
		pending.resolve([driveVersion(23)]);
		expect(await screen.findByText(/Check the print area/)).toBeVisible();
		expect(openOfficeDocument).toHaveBeenCalledTimes(2);
		expect(button('Save new version')).toBeDisabled();
		expect(saveOfficeVersion).not.toHaveBeenCalled();
	});

	it('refuses an embedded object without displaying its payload', async () => {
		const contentBase64 = printWorkbook('', { 'xl/embeddings/object.bin': 'private payload' });
		vi.mocked(openOfficeDocument).mockResolvedValue({ ...pin, contentBase64 });
		const { container } = await show();
		expect(screen.getByText(/unsupported objects/)).toBeVisible();
		expect(container).not.toHaveTextContent('private payload');
		expect(screen.queryByRole('button', { name: 'Refresh' })).toBeNull();
		expect(button('Save new version')).toBeDisabled();
	});

	it('does not save unsupported objects introduced by recalculation', async () => {
		const contentBase64 = printWorkbook('<oleObjects><oleObject/></oleObjects>');
		vi.mocked(recalculateWorkbook).mockResolvedValue({ ...pin, contentBase64 });
		await show();
		await fireEvent.click(button('Refresh'));
		expect(await screen.findByText(/unsupported objects/)).toBeVisible();
		expect(button('Save new version')).toBeDisabled();
		expect(saveOfficeVersion).not.toHaveBeenCalled();
	});

	it('opens a worksheet whose relationship ID uses a different XML prefix', async () => {
		const contentBase64 = printWorkbook('', {
			'xl/workbook.xml': `<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"
				xmlns:link="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
				<sheets><sheet name="Grid" sheetId="1" link:id="r1"/></sheets>
			</workbook>`
		});
		vi.mocked(openOfficeDocument).mockResolvedValue({ ...pin, contentBase64 });
		await show();
		expect(button('Refresh')).toBeEnabled();
	});

	it.each(['nested', 'duplicate'])('refuses a %s worksheet list before opening the grid', async kind => {
		const list = '<sheets><sheet name="Grid" sheetId="1" r:id="r1"/></sheets>';
		const contentBase64 = printWorkbook('', {
			'xl/workbook.xml': `<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"
				xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
				${kind === 'nested' ? `<workbookPr>${list}</workbookPr>` : list + '<sheets/>'}
			</workbook>`
		});
		vi.mocked(openOfficeDocument).mockResolvedValue({ ...pin, contentBase64 });
		render(Excel);
		expect(await screen.findByRole('alert')).toHaveTextContent(/damaged or unsupported/);
		expect(screen.queryByRole('grid')).toBeNull();
		expect(recalculateWorkbook).not.toHaveBeenCalled();
	});

	it('accepts multiple workbook views in one list', async () => {
		const contentBase64 = printWorkbook('', {
			'xl/workbook.xml': `<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"
				xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
				<bookViews><workbookView activeTab="0"/><workbookView activeTab="0"/></bookViews>
				<sheets><sheet name="Grid" sheetId="1" r:id="r1"/></sheets>
			</workbook>`
		});
		vi.mocked(openOfficeDocument).mockResolvedValue({ ...pin, contentBase64 });
		await show();
		expect(button('Refresh')).toBeEnabled();
	});

	it.each([
		['duplicate views', '<bookViews><workbookView activeTab="0"/></bookViews><bookViews><workbookView activeTab="1"/></bookViews>', ''],
		['nested views', '<workbookPr><bookViews><workbookView activeTab="0"/></bookViews></workbookPr>', ''],
		['duplicate calculation settings', '', '<calcPr calcMode="auto"/><calcPr calcMode="manual"/>'],
		['invalid completion flag', '', '<calcPr calcCompleted="yes"/>'],
		['invalid iteration flag in manual mode', '', '<calcPr calcMode="manual" iterate=""/>'],
		['duplicate name lists', '', '<definedNames/><definedNames><definedName name="Total">Grid!$A$1</definedName></definedNames>'],
		['nested formula', '', '<definedNames><definedName name="Total">Grid!<t>$A$1</t></definedName></definedNames>']
	])('rejects ambiguous workbook metadata after recalculation (%s)', async (_, before, after) => {
		const contentBase64 = printWorkbook('', {
			'xl/workbook.xml': `<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"
				xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
				${before}<sheets><sheet name="Grid" sheetId="1" r:id="r1"/></sheets>${after}
			</workbook>`
		});
		vi.mocked(recalculateWorkbook).mockResolvedValue({ ...pin, contentBase64 });
		await show();
		await fireEvent.click(button('Refresh'));
		expect(await screen.findByRole('alert')).toHaveTextContent(/damaged or unsupported/);
		expect(screen.queryByRole('grid')).toBeNull();
		expect(saveOfficeVersion).not.toHaveBeenCalled();
	});

	it('opens a 31-character worksheet name with an internal apostrophe', async () => {
		const name = "O'Brien".padEnd(31, 'x');
		const contentBase64 = printWorkbook('', {
			'xl/workbook.xml': `<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"
				xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
				<sheets><sheet name="${name}" sheetId="1" r:id="r1"/></sheets>
			</workbook>`
		});
		vi.mocked(openOfficeDocument).mockResolvedValue({ ...pin, contentBase64 });
		render(Excel);
		expect(await screen.findByRole('grid', { name })).toBeVisible();
	});

	it.each([
		...['', '0', '1', '+001', '2e0', '4294967296'].map(sheetId => ({ sheetId, name: 'Data' })),
		...['x'.repeat(32), "'Data", "Data'", 'Q1:Q2', 'A/B', 'A\\B', 'A?', 'A*', '[A', 'A]']
			.map(name => ({ sheetId: '2', name })),
		{ sheetId: '2', name: 'Grid' }, { sheetId: '2', name: 'gRID' }
	])('refuses invalid or duplicate worksheet identity $sheetId / $name across distinct links', async ({ sheetId, name }) => {
		const main = 'http://schemas.openxmlformats.org/spreadsheetml/2006/main';
		const rel = 'http://schemas.openxmlformats.org/officeDocument/2006/relationships';
		const contentBase64 = printWorkbook('', {
			'xl/workbook.xml': `<workbook xmlns="${main}" xmlns:r="${rel}"><sheets>
				<sheet name="Grid" sheetId="1" r:id="r1"/>
				<sheet name="${name}" sheetId="${sheetId}" r:id="r2"/>
			</sheets></workbook>`,
			'xl/_rels/workbook.xml.rels': `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
				<Relationship Id="r1" Type="${rel}/worksheet" Target="worksheets/sheet1.xml"/>
				<Relationship Id="r2" Type="${rel}/worksheet" Target="worksheets/sheet2.xml"/>
			</Relationships>`,
			'xl/worksheets/sheet2.xml': `<worksheet xmlns="${main}"><sheetData/></worksheet>`
		});
		vi.mocked(recalculateWorkbook).mockResolvedValue({ ...pin, contentBase64 });
		await show();
		await fireEvent.click(button('Refresh'));
		expect(await screen.findByRole('alert')).toHaveTextContent(/damaged or unsupported/);
		expect(screen.queryByRole('grid')).toBeNull();
		expect(saveOfficeVersion).not.toHaveBeenCalled();
	});

	it('rejects a recalculated worksheet whose r:id belongs to an unrelated namespace', async () => {
		const contentBase64 = printWorkbook('', {
			'xl/workbook.xml': `<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="urn:example">
				<sheets><sheet name="Grid" sheetId="1" r:id="r1"/></sheets>
			</workbook>`
		});
		vi.mocked(recalculateWorkbook).mockResolvedValue({ ...pin, contentBase64 });
		await show();
		await fireEvent.click(button('Refresh'));
		expect(await screen.findByRole('alert')).toHaveTextContent(/damaged or unsupported/);
		expect(screen.queryByRole('grid')).toBeNull();
		expect(saveOfficeVersion).not.toHaveBeenCalled();
	});

	it.each(['xmlns="urn:example"', 'TargetMode="External"'])(
		'rejects a recalculated worksheet linked through %s even when the local part exists', async attribute => {
			const contentBase64 = printWorkbook('', {
				'xl/_rels/workbook.xml.rels': `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
					<Relationship ${attribute} Id="r1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet"
						Target="worksheets/sheet1.xml"/>
				</Relationships>`
			});
			vi.mocked(recalculateWorkbook).mockResolvedValue({ ...pin, contentBase64 });
			await show();
			await fireEvent.click(button('Refresh'));
			expect(await screen.findByRole('alert')).toHaveTextContent(/damaged or unsupported/);
			expect(screen.queryByRole('grid')).toBeNull();
			expect(saveOfficeVersion).not.toHaveBeenCalled();
		}
	);

	it.each([
		{ path: '_rels/.rels', xml: `<Relationships xmlns="urn:example">
			<Relationship Id="r1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>
		</Relationships>` },
		{ path: '[Content_Types].xml', xml: `<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
			<Override xmlns="urn:example" PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
		</Types>` }
	])('refuses a foreign package namespace in $path before opening the grid', async ({ path, xml }) => {
		vi.mocked(openOfficeDocument).mockResolvedValue({ ...pin, contentBase64: printWorkbook('', { [path]: xml }) });
		render(Excel);
		expect(await screen.findByRole('alert')).toHaveTextContent(/damaged or unsupported/);
		expect(screen.queryByRole('grid')).toBeNull();
		expect(recalculateWorkbook).not.toHaveBeenCalled();
	});

	it('refuses a duplicate package relationship ID across different link types', async () => {
		const rel = 'http://schemas.openxmlformats.org/officeDocument/2006/relationships';
		const contentBase64 = printWorkbook('', {
			'_rels/.rels': `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
				<Relationship Id="r1" Type="${rel}/officeDocument" Target="xl/workbook.xml"/>
				<Relationship Id="r1" Type="${rel}/extended-properties" Target="docProps/app.xml"/>
			</Relationships>`,
			'docProps/app.xml': '<Properties/>'
		});
		vi.mocked(openOfficeDocument).mockResolvedValue({ ...pin, contentBase64 });
		render(Excel);
		expect(await screen.findByRole('alert')).toHaveTextContent(/damaged or unsupported/);
		expect(screen.queryByRole('grid')).toBeNull();
	});

	it.each([6, 14, 18, 22])('rejects a contradictory local ZIP field at offset %i after recalculation', async offset => {
		const bytes = Buffer.from(printWorkbook(), 'base64');
		bytes[offset] ^= 1;
		vi.mocked(recalculateWorkbook).mockResolvedValue({ ...pin, contentBase64: bytes.toString('base64') });
		await show();
		await fireEvent.click(button('Refresh'));
		expect(await screen.findByRole('alert')).toHaveTextContent(/damaged or unsupported/);
		expect(screen.queryByRole('grid')).toBeNull();
		expect(saveOfficeVersion).not.toHaveBeenCalled();
	});

	it('rejects parseable XML with a bad ZIP checksum after recalculation', async () => {
		const bytes = Buffer.from(printWorkbook(), 'base64');
		bytes[bytes.indexOf('Grid!$A$1') + 8] = '2'.charCodeAt(0);
		vi.mocked(recalculateWorkbook).mockResolvedValue({ ...pin, contentBase64: bytes.toString('base64') });
		await show();
		await fireEvent.click(button('Refresh'));
		expect(await screen.findByRole('alert')).toHaveTextContent('Could not load');
		expect(screen.getByRole('alert')).toHaveTextContent(/damaged or unsupported/);
		expect(screen.queryByRole('grid')).toBeNull();
		expect(saveOfficeVersion).not.toHaveBeenCalled();
	});

	it.each([
		['nested data', '<sheetData/><sheetPr><sheetData><row r="1"><c r="A1"><v>2</v></c></row></sheetData></sheetPr>'],
		['orphan cell', '<sheetPr><row r="1"><c r="A1"><v>2</v></c></row></sheetPr><sheetData/>'],
		['mismatched row', '<sheetData><row r="2"><c r="A1"><v>2</v></c></row></sheetData>'],
		['mixed inferred row', '<sheetData><row><c r="A1"/><c r="B2"/></row></sheetData>'],
		['duplicate row', '<sheetData><row r="1"><c r="A1"/></row><row r="+01"><c r="B1"/></row></sheetData>'],
		['duplicate empty row', '<sheetData><row r="1"/><row r="1"><c r="A1"/></row></sheetData>'],
		['out-of-range empty row', '<sheetData><row r="1048577"/></sheetData>'],
		['reversed rows', '<sheetData><row r="2"><c r="A2"/></row><row r="1"><c r="A1"/></row></sheetData>'],
		['duplicate value', '<sheetData><row r="1"><c r="A1"><v>2</v><v>3</v></c></row></sheetData>'],
		['duplicate formula', '<sheetData><row r="1"><c r="A1"><f>1+1</f><f>1+2</f><v>2</v></c></row></sheetData>'],
		['invalid calculate flag', '<sheetData><row r="1"><c r="A1"><f ca="yes">1+1</f><v>2</v></c></row></sheetData>'],
		['invalid sheet calculation flag', '<sheetData/><sheetCalcPr fullCalcOnLoad="2"/>'],
		['nested value', '<sheetData><row r="1"><c r="A1"><f><v>2</v></f></c></row></sheetData>'],
		['duplicate text', '<sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>2</t><t>3</t></is></c></row></sheetData>'],
		['nested text', '<sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>2<v>3</v></t></is></c></row></sheetData>'],
		['nested run text', '<sheetData><row r="1"><c r="A1" t="inlineStr"><is><r><t>2<v>3</v></t></r></is></c></row></sheetData>'],
		['mixed inline value', '<sheetData><row r="1"><c r="A1" t="inlineStr"><v>2</v><is><t>3</t></is></c></row></sheetData>']
	])('rejects ambiguous worksheet cells after recalculation (%s)', async (_, xml) => {
		const contentBase64 = printWorkbook('', {
			'xl/worksheets/sheet1.xml': `<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">${xml}</worksheet>`
		});
		vi.mocked(recalculateWorkbook).mockResolvedValue({ ...pin, contentBase64 });
		await show();
		await fireEvent.click(button('Refresh'));
		expect(await screen.findByRole('alert')).toHaveTextContent(/damaged or unsupported/);
		expect(screen.queryByRole('grid')).toBeNull();
		expect(saveOfficeVersion).not.toHaveBeenCalled();
	});

	it('infers consistent row numbers from cell addresses across sparse rows', async () => {
		const contentBase64 = printWorkbook('', {
			'xl/worksheets/sheet1.xml': `<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
				<sheetData><row><c r="A1"><v>2</v></c><c r="B1"><v>3</v></c></row>
				<row><c r="A3"><v>4</v></c></row></sheetData>
			</worksheet>`
		});
		vi.mocked(openOfficeDocument).mockResolvedValue({ ...pin, contentBase64 });
		await show();
		expect(screen.getByRole('gridcell', { name: 'B1 3' })).toBeVisible();
		expect(screen.getByRole('gridcell', { name: 'A3 4' })).toBeVisible();
	});

	it.each(['0x10', '0b11', '   ', '1e-400', '-2.5E-999'])('rejects invalid or underflowing numeric cells %j after recalculation', async value => {
		const contentBase64 = printWorkbook('', {
			'xl/worksheets/sheet1.xml': `<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
				<sheetData><row r="1"><c r="A1" t="n"><v>${value}</v></c></row></sheetData>
			</worksheet>`
		});
		vi.mocked(recalculateWorkbook).mockResolvedValue({ ...pin, contentBase64 });
		await show();
		await fireEvent.click(button('Refresh'));
		expect(await screen.findByRole('alert')).toHaveTextContent(/damaged or unsupported/);
		expect(screen.queryByRole('grid')).toBeNull();
		expect(saveOfficeVersion).not.toHaveBeenCalled();
	});

	it.each(['missing', 'external', 'misdirected', 'duplicate'])('rejects a %s shared string relationship after recalculation', async kind => {
		const main = 'http://schemas.openxmlformats.org/spreadsheetml/2006/main';
		const rel = 'http://schemas.openxmlformats.org/officeDocument/2006/relationships';
		const target = kind === 'misdirected' ? 'worksheets/sheet1.xml' : 'sharedStrings.xml';
		const mode = kind === 'external' ? 'External' : 'Internal';
		const contentBase64 = printWorkbook('', {
			'xl/_rels/workbook.xml.rels': `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
				<Relationship Id="r1" Type="${rel}/worksheet" Target="worksheets/sheet1.xml"/>
				${kind === 'missing' ? '' : `<Relationship Id="r2" Type="${rel}/sharedStrings" Target="${target}" TargetMode="${mode}"/>`}
				${kind === 'duplicate' ? `<Relationship Id="r3" Type="${rel}/sharedStrings" Target="/xl/sharedStrings.xml"/>` : ''}
			</Relationships>`,
			'xl/sharedStrings.xml': `<sst xmlns="${main}"><si><t>Unlinked text</t></si></sst>`,
			'xl/worksheets/sheet1.xml': `<worksheet xmlns="${main}"><sheetData><row r="1">
				<c r="A1" t="s"><v>0</v></c>
			</row></sheetData></worksheet>`
		});
		vi.mocked(recalculateWorkbook).mockResolvedValue({ ...pin, contentBase64 });
		await show();
		await fireEvent.click(button('Refresh'));
		expect(await screen.findByRole('alert')).toHaveTextContent(/damaged or unsupported/);
		expect(screen.queryByRole('grid')).toBeNull();
		expect(saveOfficeVersion).not.toHaveBeenCalled();
	});

	it('keeps phonetic guides out of shared and inline cell values', async () => {
		const main = 'http://schemas.openxmlformats.org/spreadsheetml/2006/main';
		const rel = 'http://schemas.openxmlformats.org/officeDocument/2006/relationships';
		const contentBase64 = printWorkbook('', {
			'xl/_rels/workbook.xml.rels': `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
				<Relationship Id="r1" Type="${rel}/worksheet" Target="worksheets/sheet1.xml"/>
				<Relationship Id="r2" Type="${rel}/sharedStrings" Target="sharedStrings.xml"/>
			</Relationships>`,
			'xl/sharedStrings.xml': `<sst xmlns="${main}"><si>
				<r><t>東</t></r><r><t>京</t></r><rPh sb="0" eb="2"><t>トウキョウ</t></rPh>
			</si></sst>`,
			'xl/worksheets/sheet1.xml': `<worksheet xmlns="${main}"><sheetData><row r="1">
				<c r="A1" t="s"><v>0</v></c>
				<c r="B1" t="inlineStr"><is><t>大阪</t><rPh sb="0" eb="2"><t>オオサカ</t></rPh></is></c>
			</row></sheetData></worksheet>`
		});
		vi.mocked(openOfficeDocument).mockResolvedValue({ ...pin, contentBase64 });
		await show();
		const formula = screen.getByRole('textbox', { name: 'Formula' });
		expect(formula).toHaveValue('東京');
		await fireEvent.click(screen.getByRole('gridcell', { name: 'B1 大阪' }));
		expect(formula).toHaveValue('大阪');
	});

	it('shows decimal exponents and lists only visible workbook names for both XML boolean forms', async () => {
		const main = 'http://schemas.openxmlformats.org/spreadsheetml/2006/main';
		const contentBase64 = printWorkbook('', {
			'xl/workbook.xml': `<workbook xmlns="${main}" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
				<sheets><sheet name="Grid" sheetId="1" r:id="r1"/></sheets>
				<definedNames>
					<definedName name="PublicText" hidden="false">Grid!$A$1</definedName>
					<definedName name="PublicDigit" hidden="0">Grid!$A$1</definedName>
					<definedName name="HiddenText" hidden="true">Grid!$A$1</definedName>
					<definedName name="HiddenDigit" hidden="1">Grid!$A$1</definedName>
				</definedNames>
			</workbook>`,
			'xl/worksheets/sheet1.xml': `<worksheet xmlns="${main}">
				<sheetData><row r="1"><c r="A1"><v>-1.5E+2</v></c><c r="B1"><v>0.0e-400</v></c></row></sheetData>
			</worksheet>`
		});
		vi.mocked(openOfficeDocument).mockResolvedValue({ ...pin, contentBase64 });
		await show();
		expect(screen.getByRole('textbox', { name: 'Formula' })).toHaveValue('-150');
		expect(screen.getByRole('gridcell', { name: 'B1 0' })).toBeVisible();
		await fireEvent.click(button('Details'));
		await fireEvent.click(screen.getByRole('tab', { name: 'Defined names' }));
		expect(screen.getByText('PublicText')).toBeVisible();
		expect(screen.getByText('PublicDigit')).toBeVisible();
		expect(screen.queryByText('HiddenText')).toBeNull();
		expect(screen.queryByText('HiddenDigit')).toBeNull();
	});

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
		{ headVersionId: null }, { headVersionId: 1.5 }, { capabilities: ['preview'] },
		{ spaceId: 0 }, { spaceId: 1.5 }, { name: [meta.name] as unknown as string }
	])('refuses an unsuitable Drive response %o', async overrides => {
		vi.mocked(getNodesMeta).mockResolvedValue([{ ...meta, ...overrides }]);
		render(Excel);
		expect(await screen.findByRole('alert')).toBeVisible();
		expect(openOfficeDocument).not.toHaveBeenCalled();
	});

	it('withholds retry when Drive revokes metadata access before open', async () => {
		vi.mocked(getNodesMeta).mockRejectedValueOnce({ code: 'BZ323' });
		render(Excel);
		expect(await screen.findByRole('alert')).toHaveTextContent('You no longer have permission');
		expect(screen.queryByRole('button', { name: 'Retry' })).toBeNull();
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
		vi.mocked(listVersions).mockResolvedValue([driveVersion(23), driveVersion(24, { wormActive: true })]);
		const contentBase64 = fixture('openpyxl_workbook');
		vi.mocked(recalculateWorkbook).mockResolvedValue({ ...pin, contentBase64 });
		vi.mocked(saveOfficeVersion).mockResolvedValue({
			...target, baseVersionId: 23, versionId: 24, versionToken: 'v24'
		});
		await show();
		await fireEvent.click(button('Refresh'));
		expect(await screen.findByRole('grid', { name: 'Data Set' })).toBeVisible();
		expect(screen.getByText(/Formula results may be out of date/)).toBeVisible();
		await fireEvent.click(screen.getByRole('tab', { name: "Lookup's" }));
		const signal = vi.mocked(openOfficeDocument).mock.calls[0][1];
		expect(recalculateWorkbook).toHaveBeenCalledWith(pin, signal);
		expect(button('Print')).toBeDisabled();
		await fireEvent.click(button('Save new version'));
		expect(await screen.findByText('24', { selector: 'code' })).toBeVisible();
		expect(screen.getByText(/Delete-Protected Version/)).toBeVisible();
		expect(screen.queryByRole('button', { name: 'Refresh' })).toBeNull();
		expect(saveOfficeVersion).toHaveBeenCalledWith({
			nodeId: 7, family: 'xlsx', baseVersionId: 23, versionToken: 'v23', contentBase64
		}, signal);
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
		expect(getNodesMeta).toHaveBeenCalledTimes(2);
		expect(getNodesMeta).toHaveBeenLastCalledWith([7]);
		expect(openOfficeDocument).toHaveBeenCalledOnce();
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
