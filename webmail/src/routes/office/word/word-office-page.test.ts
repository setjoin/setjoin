import { crc32, deflateRawSync } from 'node:zlib';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { page } from '$app/state';
import { getNodesMeta, listVersions, type DriveNodeMeta, type DriveVersion } from '$lib/drive/api';
import {
	exportOfficePdf, OfficeApiError, openOfficeDocument, saveOfficeVersion, type OfficeDocument, type OfficePdf
} from '$lib/office/nativeOfficeApi';
import { downloadBlob } from '$lib/utils/downloadBlob';
import WordPage from './+page.svelte';
import { versionProtection } from './wordCompatibility';

const session = vi.hoisted(() => ({ login: new AbortController(), guest: false, drive: true }));
vi.mock('$app/state', async () => {
	const { SvelteURL } = await import('svelte/reactivity');
	return { page: { url: new SvelteURL('https://setjoin.test/office/word') } };
});
vi.mock('$lib/stores/auth', async () => {
	const { readable } = await import('svelte/store');
	return { user: readable({ accountType: 'member' }), authGeneration: readable(1) };
});
vi.mock('$lib/stores/session', async () => {
	const { readable } = await import('svelte/store');
	return {
		discoveryRevision: readable(1),
		effectiveCaps: readable({}, set => set({ enabledApps: session.drive ? ['drive'] : [] })),
		isGuestSession: readable(false, set => set(session.guest)),
		sessionResolved: readable(true)
	};
});
vi.mock('$lib/offline/mailLogin', async importOriginal => ({
	...await importOriginal<typeof import('$lib/offline/mailLogin')>(),
	mailLoginSignal: () => session.login.signal
}));
vi.mock('$lib/drive/api', () => ({ getNodesMeta: vi.fn(), listVersions: vi.fn() }));
vi.mock('$lib/utils/downloadBlob', () => ({ downloadBlob: vi.fn() }));
vi.mock('$lib/office/nativeOfficeApi', async importOriginal => ({
	...await importOriginal<typeof import('$lib/office/nativeOfficeApi')>(),
	openOfficeDocument: vi.fn(), exportOfficePdf: vi.fn(), saveOfficeVersion: vi.fn()
}));

const ns = 'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"';
const reviewParts = {
	'word/footnotes.xml': `<w:footnotes ${ns}><w:footnote w:id="1"><w:p><w:r>
		<w:t>Supporting evidence</w:t></w:r></w:p></w:footnote></w:footnotes>`,
	'word/comments.xml': `<w:comments ${ns}><w:comment w:id="1" w:author="Sam" w:date="2026-01-05T12:00:00Z">
		<w:p><w:r><w:t>Check the date</w:t></w:r></w:p></w:comment></w:comments>`
};

// Build a fixed ZIP fixture, including a deflated main part and stored metadata.
function fixture(first = 'First paragraph', body = '', extra: Record<string, string> = {}, descriptor?: 'signed' | 'unsigned') {
	const parts = {
		'[Content_Types].xml': `<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
			<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
			<Default Extension="xml" ContentType="application/xml"/>
			<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
		</Types>`,
		'_rels/.rels': `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
			<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
		</Relationships>`,
		'word/document.xml': `<w:document ${ns}><w:body>
			<w:p><w:r><w:t>${first}</w:t></w:r></w:p>
			<w:p><w:pPr><w:pStyle w:val="Heading2"/></w:pPr><w:r><w:t>Next steps</w:t></w:r></w:p>
			${body}
		</w:body></w:document>`,
		'docProps/app.xml': '<Properties><Pages>1</Pages></Properties>',
		...extra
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
		if (descriptor && path === 'word/document.xml') {
			local.writeUInt16LE(8, 6);
			record.writeUInt16LE(8, 8);
			const trailer = Buffer.alloc(descriptor === 'signed' ? 16 : 12);
			if (descriptor === 'signed') trailer.writeUInt32LE(0x08074b50);
			local.copy(trailer, trailer.length - 12, 14, 26);
			local.fill(0, 14, 26);
			entries.push(trailer);
			offset += trailer.length;
		}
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
const driveVersion: DriveVersion = {
	id: 7, parentVersionId: null, conflictOf: null, sha256: 'a'.repeat(64), size: bytes.length,
	author: 1, previewStatus: 'ready', createdAt: '2026-01-05T12:00:00Z', branchId: null, labels: [],
	deleteProtected: false, legalHoldActive: false, wormActive: false, effectiveDeleteProtected: false
};
const version = { ...pin, versionToken: 'pinned-7' };
const opened = { ...version, contentBase64: bytes.toString('base64') };
const exported = { ...pin, pdfBase64: 'JVBERi0xLjc=' };
const button = (name: string) => screen.getByRole('button', { name });
const editor = () => screen.findByRole('region', { name: 'Word document editor' });
const saveButton = () => within(screen.getByRole('toolbar', { name: 'Document actions' }))
	.getByRole('button', { name: 'Save new version' });

function openFixture(data: Buffer) {
	vi.mocked(openOfficeDocument).mockResolvedValueOnce({ ...opened, contentBase64: data.toString('base64') });
	render(WordPage);
	return editor();
}

function expectReadOnly() {
	expect(screen.queryByLabelText('Save a new version from a file')).toBeNull();
	expect(saveButton()).toBeDisabled();
	expect(button('Export')).toBeEnabled();
	expect(saveOfficeVersion).not.toHaveBeenCalled();
}

async function submitReplacement(data: Buffer) {
	const replacement = new File([new Uint8Array(data)], 'Revision.docx');
	await fireEvent.change(screen.getByLabelText('Save a new version from a file'), { target: { files: [replacement] } });
	expect(saveButton()).toBeEnabled();
	await fireEvent.click(saveButton());
}

beforeEach(() => {
	vi.resetAllMocks();
	session.login = new AbortController();
	session.guest = false;
	session.drive = true;
	page.url.search = '?fileId=42';
	vi.mocked(getNodesMeta).mockResolvedValue([meta]);
	vi.mocked(listVersions).mockResolvedValue([driveVersion]);
	vi.mocked(openOfficeDocument).mockResolvedValue(opened);
	vi.mocked(exportOfficePdf).mockResolvedValue(exported);
});

describe('Word version protection', () => {
	it('requires an exact pin and explicit clearance of every protection flag', () => {
		expect(versionProtection([driveVersion], 7)).toBe('clear');
		expect(versionProtection([{ ...driveVersion, id: 0 }], 0)).toBe('unknown');
		expect(versionProtection([{ ...driveVersion, id: 8 }], 7)).toBe('unknown');
		for (const flag of ['deleteProtected', 'legalHoldActive', 'wormActive', 'effectiveDeleteProtected'] as const) {
			expect(versionProtection([{ ...driveVersion, [flag]: undefined }], 7)).toBe('unknown');
			expect(versionProtection([{ ...driveVersion, [flag]: true }], 7)).toBe('protected');
		}
	});
});

describe('/office/word', () => {
	it.each(['guest', 'disabled Drive'])('blocks a %s session before Drive access', async mode => {
		session.guest = mode === 'guest';
		session.drive = mode !== 'disabled Drive';
		render(WordPage);
		await tick();
		expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent('Word document (DOCX)');
		expect(screen.getByRole('alert')).toHaveTextContent('You no longer have permission');
		expect(getNodesMeta).not.toHaveBeenCalled();
		expect(openOfficeDocument).not.toHaveBeenCalled();
	});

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
		const region = await openFixture(fixture(undefined, '', reviewParts));
		expectReadOnly();
		expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent('Word document (DOCX)');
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

	it('keeps paragraphs, tabs and line breaks between numbers in comments and notes', async () => {
		const paragraphs = `<w:p><w:r><w:t>12</w:t><w:tab/><w:t>34</w:t></w:r></w:p>
			<w:p><w:r><w:t>56</w:t><w:br/><w:t>78</w:t></w:r></w:p>`;
		await openFixture(fixture(undefined, '', {
			'word/comments.xml': `<w:comments ${ns}><w:comment w:id="1" w:author="Sam" w:date="2026-01-05T12:00:00Z">
				${paragraphs}</w:comment></w:comments>`,
			'word/footnotes.xml': `<w:footnotes ${ns}><w:footnote w:id="1">${paragraphs}</w:footnote></w:footnotes>`
		}));
		expect(screen.getByText('12 34 56 78')).toBeVisible();
		await fireEvent.click(button('Notes · Sources'));
		expect(screen.getByRole('dialog', { name: 'References' })).toHaveTextContent('12 34 56 78');
	});

	it('includes explicitly normal footnotes and omits separators from References', async () => {
		await openFixture(fixture(undefined, '', {
			'word/footnotes.xml': `<w:footnotes ${ns}>
				<w:footnote w:id="-1" w:type="separator"><w:p><w:r><w:t>Separator text</w:t></w:r></w:p></w:footnote>
				<w:footnote w:id="1" w:type="normal"><w:p><w:r><w:t>Ordinary note</w:t></w:r></w:p></w:footnote>
			</w:footnotes>`
		}));
		await fireEvent.click(button('Notes · Sources'));
		const drawer = screen.getByRole('dialog', { name: 'References' });
		expect(drawer).toHaveTextContent('Ordinary note');
		expect(drawer).not.toHaveTextContent('Separator text');
	});

	it('shows one fixed compatibility mode and keeps the plain text preview read-only', async () => {
		vi.mocked(listVersions).mockResolvedValue([{ ...driveVersion, id: 6, deleteProtected: true }, driveVersion]);
		const region = await openFixture(fixture(undefined, '', {
			'word/settings.xml': `<w:settings ${ns}><w:trackRevisions w:val="0"/></w:settings>`
		}));
		expect(listVersions).toHaveBeenCalledWith(42);
		expect(screen.getByText('Microsoft Word compatibility mode')).toBeVisible();
		expect(screen.queryByRole('switch')).toBeNull();
		expect(screen.queryByRole('button', { name: /compatibility/i })).toBeNull();
		expect(screen.getByText('VBA macros never run')).toBeVisible();
		expect(screen.queryByText(/OOXML structures/)).toBeNull();
		expect(within(region).getByRole('textbox')).toHaveAttribute('readonly');
		expect(screen.getByLabelText('Save a new version from a file')).toBeEnabled();
		expect(saveButton()).toBeDisabled();
	});

	it.each([
		'<w:tbl><w:tr><w:tc><w:p/></w:tc></w:tr></w:tbl>',
		'<w:p><w:ins><w:r><w:t>Revision</w:t></w:r></w:ins></w:p>',
		'<w:p><w:r><w:drawing/></w:r></w:p>',
		'<w:p><w:r><w:br w:type="page"/></w:r></w:p>',
		'<w:p><w:r><w:t> ambiguous </w:t></w:r></w:p>',
		'<other:p xmlns:other="urn:example"/>'
	])('warns before editing and blocks replacement for unsupported OOXML %s', async body => {
		const region = await openFixture(fixture(undefined, body));
		const warning = screen.getByText(/Read-only.*OOXML structures/);
		expect(warning).toBeVisible();
		expect(warning.compareDocumentPosition(region) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
		expect(within(region).getByRole('textbox')).toHaveAttribute('readonly');
		expect(within(region).getByRole('button', { name: 'Save new version' })).toBeDisabled();
		expectReadOnly();
	});

	it.each([
		{ path: '_rels/.rels', xml: `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
			<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
			<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/extended-properties" Target="docProps/app.xml"/>
		</Relationships>` },
		{ path: 'word/settings.xml', xml: `<w:settings ${ns}><w:documentProtection w:enforcement="1"/></w:settings>` },
		{ path: 'word/header1.xml', xml: `<w:hdr ${ns}/>` },
		{ path: 'word/_rels/document.xml.rels', xml: `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
			<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles"
				TargetMode="External" Target="styles.xml"/>
		</Relationships>` }
	])('blocks restricted or unsupported content in $path', async ({ path, xml }) => {
		await openFixture(fixture(undefined, '', { [path]: xml }));
		expect(screen.getByText(/Read-only.*OOXML structures/)).toBeVisible();
		expectReadOnly();
	});

	it('never treats legacy VBA or a claimed URL mapping as an executable or equivalent action', async () => {
		page.url.search = '?fileId=42&macro=native_action_equivalent&readOnly=false';
		await openFixture(fixture(undefined, '', { 'word/vbaProject.bin': 'native_action_equivalent' }));
		expect(screen.getByText('VBA macros never run')).toBeVisible();
		expect(screen.queryByText(/native.action.equivalent|VBA compatib|supports VBA/i)).toBeNull();
		expect(screen.getByText(/Read-only.*OOXML structures/)).toBeVisible();
		expectReadOnly();
	});

	it('omits directly hidden runs from the editor, outline and notes while preserving explicit off values', async () => {
		const runs = `<w:r><w:rPr><w:vanish/></w:rPr><w:t>Draft</w:t></w:r>
			<w:r><w:rPr><w:vanish w:val="0"/></w:rPr><w:t>Public</w:t></w:r>
			<w:r><w:rPr><w:vanish w:val="true"/></w:rPr><w:t>Internal</w:t></w:r>`;
		const region = await openFixture(fixture(undefined, '', {
			'word/document.xml': `<w:document ${ns}><w:body><w:p>
				<w:pPr><w:pStyle w:val="Heading2"/></w:pPr>${runs}
			</w:p></w:body></w:document>`,
			'word/footnotes.xml': `<w:footnotes ${ns}><w:footnote w:id="1"><w:p>${runs}</w:p></w:footnote></w:footnotes>`
		}));
		expect(within(region).getByRole('textbox')).toHaveValue('Public');
		expect(screen.getByRole('treeitem', { name: 'Public, page 1' })).toBeVisible();
		await fireEvent.click(button('Notes · Sources'));
		const drawer = screen.getByRole('dialog', { name: 'References' });
		expect(drawer).toHaveTextContent('Public');
		expect(drawer).not.toHaveTextContent(/Draft|Internal/);
	});

	it('omits unresolved alternate runs without clearing the replacement block', async () => {
		const region = await openFixture(fixture(undefined, '', {
			'word/document.xml': `<w:document ${ns} xmlns:mc="http://schemas.openxmlformats.org/markup-compatibility/2006"
				xmlns:feature="urn:example"><w:body><w:p>
				<w:r><w:t>Before</w:t></w:r>
				<mc:AlternateContent>
					<mc:Choice Requires="feature"><w:r><w:t>Choice text</w:t></w:r></mc:Choice>
					<mc:Fallback><w:r><w:t>Fallback text</w:t></w:r></mc:Fallback>
				</mc:AlternateContent>
				<w:r><w:t>After</w:t></w:r>
			</w:p></w:body></w:document>`
		}));
		expect(within(region).getByRole('textbox')).toHaveValue('BeforeAfter');
		expect(screen.getByText(/Read-only.*OOXML structures/)).toBeVisible();
		expectReadOnly();
	});

	it('warns instead of showing a blank editor when no paragraph can be previewed', async () => {
		const data = fixture(undefined, '', {
			'word/document.xml': `<w:document ${ns}><w:body><w:altChunk/></w:body></w:document>`
		});
		vi.mocked(openOfficeDocument).mockResolvedValue({ ...opened, contentBase64: data.toString('base64') });
		render(WordPage);
		expect(await screen.findByText(/Read-only.*OOXML structures/)).toBeVisible();
		expect(screen.getByText(/A preview is not available/)).toBeVisible();
		expect(screen.queryByRole('region', { name: 'Word document editor' })).toBeNull();
		expectReadOnly();
	});

	it.each(['deleteProtected', 'legalHoldActive', 'wormActive', 'effectiveDeleteProtected'] as const)(
		'blocks replacement for %s on the pinned version even if other flags are false', async flag => {
			vi.mocked(listVersions).mockResolvedValue([{ ...driveVersion, [flag]: true }]);
			render(WordPage);
			await editor();
			expect(screen.getByText(/protected from deletion/)).toBeVisible();
			expectReadOnly();
		}
	);

	it.each([
		{ versions: [] },
		{ versions: [{ ...driveVersion, id: 8 }] },
		{ versions: [driveVersion, driveVersion] },
		{ versions: [{ ...driveVersion, branchId: 3 }] },
		{ versions: [{ ...driveVersion, effectiveDeleteProtected: undefined }] }
	])('fails closed for missing or ambiguous version protection %#', async ({ versions }) => {
		vi.mocked(listVersions).mockResolvedValue(versions);
		render(WordPage);
		await editor();
		expect(screen.getByText(/Version protection could not be verified/)).toBeVisible();
		expectReadOnly();
	});

	it('rechecks the pin after selection and drops the upload if protection changed', async () => {
		render(WordPage);
		await editor();
		vi.mocked(listVersions).mockResolvedValue([{ ...driveVersion, deleteProtected: true, effectiveDeleteProtected: true }]);
		await submitReplacement(bytes);
		expect(await screen.findByText(/protected from deletion/)).toBeVisible();
		expect(listVersions).toHaveBeenCalledTimes(2);
		expect(screen.queryByText(/Could not confirm the save/)).toBeNull();
		expectReadOnly();
	});

	it.each([{ spaceId: 4 }, { capabilities: ['download'] as DriveNodeMeta['capabilities'] }])(
		'withdraws the original when its Drive scope changes before save %j', async change => {
			render(WordPage);
			await editor();
			vi.mocked(getNodesMeta).mockResolvedValue([{ ...meta, ...change }]);
			await submitReplacement(bytes);
			expect(await screen.findByText(/You no longer have permission/)).toBeVisible();
			expect(screen.queryByRole('region', { name: 'Office workspace' })).toBeNull();
			expect(saveOfficeVersion).not.toHaveBeenCalled();
		}
	);

	it('withdraws the replacement and retry when Drive denies the protection refresh', async () => {
		render(WordPage);
		await editor();
		vi.mocked(listVersions).mockRejectedValueOnce({ status: 403 });
		await submitReplacement(bytes);
		await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent('You no longer have permission'));
		expect(screen.queryByRole('button', { name: 'Retry' })).toBeNull();
		expect(window.dispatchEvent(new Event('beforeunload', { cancelable: true }))).toBe(true);
		expect(saveOfficeVersion).not.toHaveBeenCalled();
	});

	it('does not submit after a failed protection refresh', async () => {
		render(WordPage);
		await editor();
		vi.mocked(listVersions).mockRejectedValue(new Error('lookup failed'));
		await submitReplacement(bytes);
		expect(await screen.findByText(/Could not load this file/)).toBeVisible();
		expect(saveOfficeVersion).not.toHaveBeenCalled();
	});

	it('never rebases the selected package onto a different Drive head', async () => {
		render(WordPage);
		await editor();
		vi.mocked(getNodesMeta).mockResolvedValue([{ ...meta, headVersionId: 8 }]);
		await submitReplacement(bytes);
		expect(await screen.findByText(/Version conflict/)).toBeVisible();
		expect(saveOfficeVersion).not.toHaveBeenCalled();
	});

	it('discards a late protection refresh on logout', async () => {
		render(WordPage);
		await editor();
		const pending = Promise.withResolvers<DriveVersion[]>();
		vi.mocked(listVersions).mockReturnValueOnce(pending.promise);
		await submitReplacement(bytes);
		await waitFor(() => expect(listVersions).toHaveBeenCalledTimes(2));
		session.login.abort();
		pending.resolve([driveVersion]);
		await tick();
		expect(screen.getByRole('alert')).toHaveTextContent('You no longer have permission');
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

	it('rejects markup before export and retries the clean copy on the original pin', async () => {
		const originalVersion = { ...version };
		const originalPackage = bytes.toString('base64');
		function expectOriginalDocument() {
			expect(openOfficeDocument).toHaveBeenCalledExactlyOnceWith(pin, expect.any(AbortSignal));
			expect(saveOfficeVersion).not.toHaveBeenCalled();
			expect(opened).toEqual({ ...originalVersion, contentBase64: originalPackage });
		}

		render(WordPage);
		const region = await editor();
		await fireEvent.click(button('Print'));
		const dialog = screen.getByRole('dialog', { name: 'Print or export to PDF' });
		const controls = within(dialog);
		await fireEvent.click(controls.getByRole('tab', { name: 'Export to PDF' }));
		const markup = controls.getByRole('checkbox', { name: 'Comments and tracked changes' });
		const submit = controls.getByRole('button', { name: 'Export to PDF' });
		await fireEvent.click(markup);
		expect(controls.getByRole('status')).toHaveTextContent('With markup');
		await fireEvent.click(submit);

		expect(await controls.findByRole('alert')).toHaveTextContent('Could not export the PDF. Try again.');
		expect(dialog).toBeVisible();
		expect(markup).toBeChecked();
		expect(submit).toBeEnabled();
		expect(exportOfficePdf).not.toHaveBeenCalled();
		expect(downloadBlob).not.toHaveBeenCalled();
		expectOriginalDocument();

		await fireEvent.click(markup);
		expect(controls.getByRole('status')).toHaveTextContent('Clean copy');
		await fireEvent.click(submit);
		await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
		expect(exportOfficePdf).toHaveBeenCalledExactlyOnceWith(originalVersion, expect.any(AbortSignal));
		expect(downloadBlob).toHaveBeenCalledExactlyOnceWith(expect.any(Blob), 'Brief.pdf');
		expect(vi.mocked(downloadBlob).mock.calls[0][0].type).toBe('application/pdf');
		expectOriginalDocument();
		expect(screen.getByText(/Pinned Drive version/)).toHaveTextContent('Pinned Drive version 7');
		expect(region).toBeVisible();
		expect(within(region).getByRole('textbox')).toHaveValue('First paragraph');
		expect(within(region).getByText('Next steps')).toBeVisible();
	});

	describe('Print', () => {
		const url = 'blob:word-pdf';
		const createObjectURL = vi.fn(() => url);
		const revokeObjectURL = vi.fn();

		async function printDocument(mode: 'open' | 'blocked' | 'navigation failure' = 'open') {
			const viewer = {
				closed: false, close: vi.fn(), print: vi.fn(),
				document: { URL: 'about:blank', readyState: 'complete' },
				location: { replace: vi.fn() }
			};
			if (mode === 'navigation failure') {
				viewer.location.replace.mockImplementation(() => { throw new DOMException('Denied', 'SecurityError'); });
			}
			vi.stubGlobal('open', vi.fn(() => mode === 'blocked' ? null : viewer));
			vi.stubGlobal('URL', class extends URL {
				static createObjectURL = createObjectURL;
				static revokeObjectURL = revokeObjectURL;
			});
			render(WordPage);
			await editor();
			await fireEvent.click(button('Print'));
			const dialog = screen.getByRole('dialog', { name: 'Print or export to PDF' });
			vi.useFakeTimers();
			await fireEvent.click(within(dialog).getByRole('button', { name: 'Print' }));
			await tick();
			return viewer;
		}

		afterEach(() => {
			vi.useRealTimers();
			vi.unstubAllGlobals();
		});

		it('prints the pinned PDF once after navigation and releases its URL on close', async () => {
			const viewer = await printDocument();
			expect(exportOfficePdf).toHaveBeenCalledWith(version, expect.anything());
			expect(createObjectURL).toHaveBeenCalledWith(expect.objectContaining({ type: 'application/pdf' }));
			expect(viewer.location.replace).toHaveBeenCalledWith(url);
			expect(revokeObjectURL).not.toHaveBeenCalled();
			vi.advanceTimersByTime(1000);
			viewer.document.URL = url;
			viewer.document.readyState = 'loading';
			vi.advanceTimersByTime(1000);
			expect(viewer.print).not.toHaveBeenCalled();
			viewer.document.readyState = 'complete';
			vi.advanceTimersByTime(1500);
			expect(viewer.print).toHaveBeenCalledOnce();
			expect(revokeObjectURL).not.toHaveBeenCalled();
			viewer.closed = true;
			vi.advanceTimersByTime(1000);
			expect(revokeObjectURL).toHaveBeenCalledWith(url);
			session.login.abort();
			vi.advanceTimersByTime(60_000);
			expect(revokeObjectURL).toHaveBeenCalledOnce();
			expect(downloadBlob).not.toHaveBeenCalled();
		});

		it('downloads the PDF when the popup is blocked', async () => {
			await printDocument('blocked');
			expect(downloadBlob).toHaveBeenCalledWith(expect.objectContaining({ type: 'application/pdf' }), 'Brief.pdf');
			expect(createObjectURL).not.toHaveBeenCalled();
		});

		it('releases the URL and downloads the PDF if navigation fails', async () => {
			const viewer = await printDocument('navigation failure');
			expect(viewer.close).toHaveBeenCalledOnce();
			expect(revokeObjectURL).toHaveBeenCalledWith(url);
			expect(downloadBlob).toHaveBeenCalledWith(expect.objectContaining({ type: 'application/pdf' }), 'Brief.pdf');
			vi.advanceTimersByTime(60_000);
			expect(revokeObjectURL).toHaveBeenCalledOnce();
			expect(viewer.print).not.toHaveBeenCalled();
		});

		it('expires the URL even when the viewer does not expose its document', async () => {
			const viewer = await printDocument();
			Object.defineProperty(viewer, 'document', { get() { throw new DOMException('Denied', 'SecurityError'); } });
			expect(revokeObjectURL).not.toHaveBeenCalled();
			vi.advanceTimersByTime(60_000);
			expect(revokeObjectURL).toHaveBeenCalledWith(url);
			expect(viewer.print).not.toHaveBeenCalled();
			expect(viewer.close).not.toHaveBeenCalled();
		});

		it('revokes the URL immediately on logout and prevents a late print', async () => {
			const viewer = await printDocument();
			expect(revokeObjectURL).not.toHaveBeenCalled();
			session.login.abort();
			expect(revokeObjectURL).toHaveBeenCalledWith(url);
			viewer.document.URL = url;
			vi.advanceTimersByTime(60_000);
			expect(viewer.print).not.toHaveBeenCalled();
			expect(revokeObjectURL).toHaveBeenCalledOnce();
		});

		it('aborts an in-flight print on logout and discards a late PDF', async () => {
			const pending = Promise.withResolvers<OfficePdf>();
			vi.mocked(exportOfficePdf).mockReturnValueOnce(pending.promise);
			const viewer = await printDocument();
			const signal = vi.mocked(exportOfficePdf).mock.calls[0][1];
			session.login.abort();
			expect(signal.aborted).toBe(true);
			expect(viewer.close).toHaveBeenCalledOnce();
			pending.resolve(exported);
			await tick();
			expect(screen.getByRole('alert')).toHaveTextContent('You no longer have permission');
			expect(screen.queryByRole('region', { name: 'Word document editor' })).toBeNull();
			expect(createObjectURL).not.toHaveBeenCalled();
			expect(downloadBlob).not.toHaveBeenCalled();
		});
	});

	it('warns on unload from file selection through submission and stops after the save', async () => {
		const canUnload = () => window.dispatchEvent(new Event('beforeunload', { cancelable: true }));
		const pending = Promise.withResolvers<Awaited<ReturnType<typeof saveOfficeVersion>>>();
		vi.mocked(saveOfficeVersion).mockReturnValueOnce(pending.promise);
		render(WordPage);
		await editor();
		expect(canUnload()).toBe(true);
		const file = new File([new Uint8Array(bytes)], 'Revision.docx');
		await fireEvent.change(screen.getByLabelText('Save a new version from a file'), { target: { files: [file] } });
		expect(canUnload()).toBe(false);
		await fireEvent.click(saveButton());
		await waitFor(() => expect(saveOfficeVersion).toHaveBeenCalledOnce());
		expect(canUnload()).toBe(false);
		vi.mocked(getNodesMeta).mockResolvedValue([{ ...meta, headVersionId: 8 }]);
		vi.mocked(listVersions).mockResolvedValue([{ ...driveVersion, id: 8 }]);
		vi.mocked(openOfficeDocument).mockResolvedValue({ ...opened, versionId: 8, versionToken: 'next' });
		pending.resolve({ ...pin, baseVersionId: 7, versionId: 8, versionToken: 'next' });
		await screen.findByText('Version saved.');
		expect(canUnload()).toBe(true);
	});

	it('saves the selected package against its original pin and reloads the Drive head', async () => {
		vi.mocked(saveOfficeVersion).mockResolvedValue({ ...pin, baseVersionId: 7, versionId: 8, versionToken: 'next' });
		render(WordPage);
		await editor();
		const revised = fixture('Updated paragraph');
		vi.mocked(getNodesMeta).mockResolvedValueOnce([meta]).mockResolvedValue([{ ...meta, headVersionId: 8 }]);
		vi.mocked(listVersions).mockResolvedValueOnce([driveVersion]).mockResolvedValue([{ ...driveVersion, id: 8 }]);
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

	it('locks the submitted file and ignores a late save receipt after PDF export revokes access', async () => {
		const pending = Promise.withResolvers<Awaited<ReturnType<typeof saveOfficeVersion>>>();
		vi.mocked(saveOfficeVersion).mockReturnValueOnce(pending.promise);
		vi.mocked(exportOfficePdf).mockRejectedValueOnce(new OfficeApiError('revoked'));
		render(WordPage);
		await editor();
		await submitReplacement(bytes);
		await waitFor(() => expect(saveOfficeVersion).toHaveBeenCalledOnce());
		expect(screen.getByLabelText('Save a new version from a file')).toBeDisabled();

		await fireEvent.click(button('Print'));
		const dialog = within(screen.getByRole('dialog', { name: 'Print or export to PDF' }));
		await fireEvent.click(dialog.getByRole('tab', { name: 'Export to PDF' }));
		await fireEvent.click(dialog.getByRole('button', { name: 'Export to PDF' }));
		await screen.findByText(/You no longer have permission/);
		expect(vi.mocked(saveOfficeVersion).mock.calls[0][1]).toMatchObject({ aborted: true });
		pending.resolve({ ...pin, baseVersionId: 7, versionId: 8, versionToken: 'next' });
		await pending.promise;
		await tick();
		expect(screen.getByRole('alert')).toHaveTextContent('You no longer have permission');
		expect(getNodesMeta).toHaveBeenCalledTimes(2);
		expect(openOfficeDocument).toHaveBeenCalledOnce();
	});

	it('requires a fresh open and explicit file selection after a version conflict', async () => {
		vi.mocked(saveOfficeVersion).mockRejectedValue(new OfficeApiError('conflict'));
		render(WordPage);
		await editor();
		await submitReplacement(fixture('Conflicting edit'));
		expect(await screen.findByText(/Version conflict/)).toBeVisible();
		expect(getNodesMeta).toHaveBeenCalledTimes(2);
		await fireEvent.click(button('Retry'));
		await editor();
		expect(openOfficeDocument).toHaveBeenCalledTimes(2);
		expect(saveOfficeVersion).toHaveBeenCalledOnce();
		const actions = within(screen.getByRole('toolbar', { name: 'Document actions' }));
		expect(actions.getByRole('button', { name: 'Save new version' })).toBeDisabled();
	});

	it.each(['signed', 'unsigned'] as const)('accepts a matching %s ZIP data descriptor', async descriptor => {
		await openFixture(fixture(undefined, '', {}, descriptor));
		expect(screen.getByLabelText('Save a new version from a file')).toBeEnabled();
	});

	it.each(['local size', 'descriptor checksum'])('refuses a contradictory %s on a streamed part', async field => {
		const data = fixture(undefined, '', {}, 'signed');
		const trailer = data.indexOf(Buffer.from([0x50, 0x4b, 0x07, 0x08]));
		expect(trailer).toBeGreaterThan(0);
		const local = trailer - data.readUInt32LE(trailer + 8) - 'word/document.xml'.length - 30;
		expect(data.readUInt32LE(local)).toBe(0x04034b50);
		data[field === 'local size' ? local + 18 : trailer + 4] ^= 1;
		vi.mocked(openOfficeDocument).mockResolvedValueOnce({ ...opened, contentBase64: data.toString('base64') });
		render(WordPage);
		expect(await screen.findByRole('alert')).toHaveTextContent('Could not load this file');
		expect(screen.queryByLabelText('Save a new version from a file')).toBeNull();
	});

	it.each([
		['local checksum', 14], ['disk number', bytes.length - 18],
		['entries on disk', bytes.length - 14], ['comment length', bytes.length - 2],
		['entry start disk', bytes.readUInt32LE(bytes.length - 6) + 34]
	] as const)('withholds replacement for an inconsistent ZIP %s', async (_, offset) => {
		const data = Buffer.from(bytes);
		data[offset] ^= 1;
		vi.mocked(openOfficeDocument).mockResolvedValueOnce({ ...opened, contentBase64: data.toString('base64') });
		render(WordPage);
		expect(await screen.findByRole('alert')).toHaveTextContent('Could not load this file');
		expect(screen.queryByLabelText('Save a new version from a file')).toBeNull();
	});

	it('rejects a checksum mismatch even when the damaged settings still parse as unprotected', async () => {
		const data = fixture(undefined, '', {
			'word/settings.xml': `<w:settings ${ns}><w:documentProtection w:enforcement="1"/></w:settings>`
		});
		const offset = data.indexOf('w:enforcement="1"');
		expect(offset).toBeGreaterThan(0);
		data[offset + 'w:enforcement="'.length] = '0'.charCodeAt(0);
		vi.mocked(openOfficeDocument).mockResolvedValueOnce({ ...opened, contentBase64: data.toString('base64') });
		render(WordPage);
		expect(await screen.findByRole('alert')).toHaveTextContent('Could not load this file');
		expect(screen.queryByRole('region', { name: 'Word document editor' })).toBeNull();
		expect(screen.queryByLabelText('Save a new version from a file')).toBeNull();
		expect(saveOfficeVersion).not.toHaveBeenCalled();
	});

	it('reports a malformed package without exposing bytes, then retries', async () => {
		vi.mocked(openOfficeDocument).mockResolvedValueOnce({ ...opened, contentBase64: 'UEsDBBQAAAA=' });
		render(WordPage);
		expect(await screen.findByRole('alert')).toHaveTextContent('Could not load this file');
		await fireEvent.click(button('Retry'));
		expect(await editor()).toBeVisible();
		expect(openOfficeDocument).toHaveBeenCalledTimes(2);
	});

	it('aborts a pending open on unmount', async () => {
		const pending = Promise.withResolvers<OfficeDocument>();
		vi.mocked(openOfficeDocument).mockReturnValueOnce(pending.promise);
		const { unmount } = render(WordPage);
		await waitFor(() => expect(openOfficeDocument).toHaveBeenCalledOnce());
		const signal = vi.mocked(openOfficeDocument).mock.calls[0][1];
		expect(signal.aborted).toBe(false);
		unmount();
		expect(signal.aborted).toBe(true);
		pending.resolve(opened);
		await tick();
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
		await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent('You no longer have permission'));
		expect(screen.queryByText('First paragraph')).toBeNull();
		expect(downloadBlob).not.toHaveBeenCalled();
	});
});
