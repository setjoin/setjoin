import { crc32, deflateRawSync } from 'node:zlib';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { page } from '$app/state';
import { getNodesMeta, type DriveNodeMeta } from '$lib/drive/api';
import {
	exportOfficePdf, OfficeApiError, openOfficeDocument, saveOfficeVersion, type OfficeDocument
} from '$lib/office/nativeOfficeApi';
import { downloadBlob } from '$lib/utils/downloadBlob';
import WordPage from './+page.svelte';

vi.mock('$app/state', async () => {
	const { SvelteURL } = await import('svelte/reactivity');
	return { page: { url: new SvelteURL('https://setjoin.test/office/word') } };
});
vi.mock('$lib/stores/auth', async () => {
	const { readable } = await import('svelte/store');
	return { user: readable({ accountType: 'member' }) };
});
vi.mock('$lib/stores/session', async () => {
	const { readable } = await import('svelte/store');
	return {
		effectiveCaps: readable({ enabledApps: ['drive'] }),
		isGuestSession: readable(false), sessionResolved: readable(true)
	};
});
vi.mock('$lib/drive/api', () => ({ getNodesMeta: vi.fn() }));
vi.mock('$lib/utils/downloadBlob', () => ({ downloadBlob: vi.fn() }));
vi.mock('$lib/office/nativeOfficeApi', async importOriginal => ({
	...await importOriginal<typeof import('$lib/office/nativeOfficeApi')>(),
	openOfficeDocument: vi.fn(), exportOfficePdf: vi.fn(), saveOfficeVersion: vi.fn()
}));

// Build a fixed ZIP fixture, including a deflated main part and stored metadata.
function fixture(first = 'First paragraph') {
	const ns = 'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"';
	const parts = {
		'word/document.xml': `<w:document ${ns}><w:body>
			<w:p><w:r><w:t>${first}</w:t></w:r></w:p>
			<w:p><w:pPr><w:pStyle w:val="Heading2"/></w:pPr><w:r><w:t>Next steps</w:t></w:r></w:p>
		</w:body></w:document>`,
		'word/footnotes.xml': `<w:footnotes ${ns}><w:footnote w:id="1"><w:p><w:r>
			<w:t>Supporting evidence</w:t></w:r></w:p></w:footnote></w:footnotes>`,
		'word/comments.xml': `<w:comments ${ns}><w:comment w:id="1" w:author="Sam" w:date="2026-01-05T12:00:00Z">
			<w:p><w:r><w:t>Check the date</w:t></w:r></w:p></w:comment></w:comments>`,
		'docProps/app.xml': '<Properties><Pages>1</Pages></Properties>'
	};
	const entries: Buffer[] = [];
	const directory: Buffer[] = [];
	let offset = 0;
	for (const [path, xml] of Object.entries(parts)) {
		const name = Buffer.from(path);
		const raw = Buffer.from(xml);
		const data = path === 'word/document.xml' ? deflateRawSync(raw) : raw;
		const local = Buffer.alloc(30);
		local.writeUInt32LE(0x04034b50);
		local.writeUInt16LE(20, 4);
		local.writeUInt16LE(data === raw ? 0 : 8, 8);
		local.writeUInt32LE(crc32(raw), 14);
		local.writeUInt32LE(data.length, 18);
		local.writeUInt32LE(raw.length, 22);
		local.writeUInt16LE(name.length, 26);
		const record = Buffer.alloc(46);
		record.writeUInt32LE(0x02014b50);
		local.copy(record, 6, 4);
		record.writeUInt32LE(offset, 42);
		entries.push(local, name, data);
		directory.push(record, name);
		offset += local.length + name.length + data.length;
	}
	const end = Buffer.alloc(22);
	end.writeUInt32LE(0x06054b50);
	end.writeUInt16LE(Object.keys(parts).length, 8);
	end.writeUInt16LE(Object.keys(parts).length, 10);
	end.writeUInt32LE(Buffer.concat(directory).length, 12);
	end.writeUInt32LE(offset, 16);
	return Buffer.concat([...entries, ...directory, end]);
}

const bytes = fixture();
const meta: DriveNodeMeta = {
	nodeId: 42, spaceId: 3, parentId: null, kind: 'file', name: 'Brief.docx', deletedAt: null,
	headVersionId: 7, contentSha256: null, sizeBytes: bytes.length, contentType: null, branchCount: 0,
	capabilities: ['download', 'modify_content'], traverseOnly: false
};
const pin = { nodeId: 42, versionId: 7, family: 'docx' as const };
const version = { ...pin, versionToken: 'pinned-7' };
const opened = { ...version, contentBase64: bytes.toString('base64') };
const button = (name: string) => screen.getByRole('button', { name });
const editor = () => screen.findByRole('region', { name: 'Word document editor' });

async function submitReplacement(data: Buffer) {
	const replacement = new File([new Uint8Array(data)], 'Revision.docx');
	await fireEvent.change(screen.getByLabelText('Save a new version from a file'), { target: { files: [replacement] } });
	const actions = within(screen.getByRole('toolbar', { name: 'Document actions' }));
	await fireEvent.click(actions.getByRole('button', { name: 'Save new version' }));
}

beforeEach(() => {
	vi.resetAllMocks();
	page.url.search = '?fileId=42';
	vi.mocked(getNodesMeta).mockResolvedValue([meta]);
	vi.mocked(openOfficeDocument).mockResolvedValue(opened);
	vi.mocked(exportOfficePdf).mockResolvedValue({ ...pin, pdfBase64: 'JVBERi0xLjc=' });
});

describe('/office/word', () => {
	it.each(['', '?fileId=', '?fileId=0', '?fileId=-1', '?fileId=01', '?fileId=1.2',
		'?fileId=1e2', '?fileId=+42', '?fileId=9007199254740992', '?fileId=42&fileId=43'])(
		'refuses an ambiguous or invalid query %s before Drive access', async query => {
			page.url.search = query;
			render(WordPage);
			await tick();
			expect(screen.getByRole('alert')).toHaveTextContent('The Office request is invalid');
			expect(getNodesMeta).not.toHaveBeenCalled();
			expect(openOfficeDocument).not.toHaveBeenCalled();
		}
	);

	it.each([{ nodeId: 41 }, { headVersionId: null }, { name: 'Other.xlsx' }, { capabilities: [] }])(
		'does not open an unverified Drive target %j', async overrides => {
			vi.mocked(getNodesMeta).mockResolvedValue([{ ...meta, ...overrides }]);
			render(WordPage);
			expect(await screen.findByRole('alert')).toHaveTextContent('Could not load this file');
			expect(openOfficeDocument).not.toHaveBeenCalled();
		}
	);

	it('uses the Drive head, renders the document, and jumps to a real heading', async () => {
		page.url.search = '?fileId=42&versionId=999';
		render(WordPage);
		const region = await editor();
		expect(getNodesMeta).toHaveBeenCalledWith([42]);
		expect(openOfficeDocument).toHaveBeenCalledWith(pin, expect.anything());
		expect(screen.getByText(/Pinned Drive version/)).toHaveTextContent('Pinned Drive version 7');
		const field = within(region).getByRole('textbox');
		expect(field).toHaveValue('First paragraph');
		expect(field).toHaveAttribute('readonly');
		await fireEvent.click(screen.getByRole('treeitem', { name: 'Next steps, page 1' }));
		expect(field).toHaveValue('Next steps');
		expect(screen.getByText('Check the date')).toBeVisible();
		await fireEvent.click(button('Notes · Sources'));
		expect(screen.getByRole('dialog', { name: 'References' })).toHaveTextContent('Supporting evidence');
		await fireEvent.click(button('Close'));
		await fireEvent.click(button('Recipients'));
		expect(screen.getByRole('dialog', { name: 'Mail merge' })).toHaveTextContent('No CSV or XLSX sources');
		expect(saveOfficeVersion).not.toHaveBeenCalled();
	});

	it('exports only the pinned version and hides file replacement without write access', async () => {
		vi.mocked(getNodesMeta).mockResolvedValue([{ ...meta, capabilities: ['download'] }]);
		render(WordPage);
		await editor();
		expect(screen.queryByLabelText('Save a new version from a file')).toBeNull();
		await fireEvent.click(button('Print'));
		const dialog = screen.getByRole('dialog', { name: 'Print or export to PDF' });
		await fireEvent.click(within(dialog).getByRole('tab', { name: 'Export to PDF' }));
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Export to PDF' }));
		await waitFor(() => expect(downloadBlob).toHaveBeenCalledWith(expect.objectContaining({ type: 'application/pdf' }), 'Brief.pdf'));
		expect(exportOfficePdf).toHaveBeenCalledWith(version, expect.anything());
	});

	it('saves the selected package against its original pin and reloads the Drive head', async () => {
		vi.mocked(saveOfficeVersion).mockResolvedValue({ ...pin, baseVersionId: 7, versionId: 8, versionToken: 'next' });
		render(WordPage);
		await editor();
		const revised = fixture('Updated paragraph');
		vi.mocked(getNodesMeta).mockResolvedValue([{ ...meta, headVersionId: 8 }]);
		vi.mocked(openOfficeDocument).mockResolvedValue({
			...opened, versionId: 8, versionToken: 'next', contentBase64: revised.toString('base64')
		});
		await submitReplacement(revised);
		expect(await screen.findByText('Version saved.')).toBeVisible();
		expect(saveOfficeVersion).toHaveBeenCalledWith({
			nodeId: 42, family: 'docx', versionToken: 'pinned-7', baseVersionId: 7, contentBase64: revised.toString('base64')
		}, expect.anything());
		expect(screen.getByText(/Pinned Drive version/)).toHaveTextContent('Pinned Drive version 8');
		expect(within(await editor()).getByRole('textbox')).toHaveValue('Updated paragraph');
	});

	it('requires a fresh open and explicit file selection after a version conflict', async () => {
		vi.mocked(saveOfficeVersion).mockRejectedValue(new OfficeApiError('conflict'));
		render(WordPage);
		await editor();
		await submitReplacement(fixture('Conflicting edit'));
		expect(await screen.findByText(/Version conflict/)).toBeVisible();
		expect(getNodesMeta).toHaveBeenCalledOnce();
		await fireEvent.click(button('Retry'));
		await editor();
		expect(openOfficeDocument).toHaveBeenCalledTimes(2);
		expect(saveOfficeVersion).toHaveBeenCalledOnce();
		const actions = within(screen.getByRole('toolbar', { name: 'Document actions' }));
		expect(actions.getByRole('button', { name: 'Save new version' })).toBeDisabled();
	});

	it('reports a malformed package without exposing bytes, then retries', async () => {
		vi.mocked(openOfficeDocument).mockResolvedValueOnce({ ...opened, contentBase64: 'UEsDBBQAAAA=' });
		render(WordPage);
		expect(await screen.findByRole('alert')).toHaveTextContent('Could not load this file');
		await fireEvent.click(button('Retry'));
		expect(await editor()).toBeVisible();
		expect(openOfficeDocument).toHaveBeenCalledTimes(2);
	});

	it('does not publish a stale response after same-route navigation', async () => {
		const pending = Promise.withResolvers<OfficeDocument>();
		vi.mocked(openOfficeDocument).mockReturnValueOnce(pending.promise);
		render(WordPage);
		await waitFor(() => expect(openOfficeDocument).toHaveBeenCalledOnce());
		const signal = vi.mocked(openOfficeDocument).mock.calls[0][1];
		page.url.search = '?fileId=invalid';
		await tick();
		expect(signal.aborted).toBe(true);
		pending.resolve(opened);
		await tick();
		expect(screen.queryByRole('region', { name: 'Office workspace' })).toBeNull();
		expect(screen.getByRole('alert')).toHaveTextContent('The Office request is invalid');
	});

	it('clears the workspace when export reports revoked access', async () => {
		vi.mocked(exportOfficePdf).mockRejectedValue(new OfficeApiError('revoked'));
		render(WordPage);
		await editor();
		await fireEvent.click(button('Export'));
		expect(await screen.findByRole('alert')).toHaveTextContent('You no longer have permission');
		expect(screen.queryByText('First paragraph')).toBeNull();
		expect(downloadBlob).not.toHaveBeenCalled();
	});
});
