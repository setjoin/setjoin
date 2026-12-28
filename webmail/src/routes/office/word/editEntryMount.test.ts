import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { getNodesMeta, listVersions } from '$lib/drive/api';
import { mailLoginSignal } from '$lib/offline/mailLogin';
import { openOfficeDocument, saveOfficeVersion } from '$lib/office/nativeOfficeApi';
import { driveVersion, officeZip } from '../compatibility.fixtures';
import WordPage from './+page.svelte';
import { word } from './wordCompatibility';

vi.mock('$app/state', () => ({
	page: { url: new URL('https://setjoin.test/office/word?fileId=42&versionId=999&editEntryA11yEnabled=true') }
}));
vi.mock('$lib/stores/auth', async () => {
	const { readable } = await import('svelte/store');
	return { user: readable({ accountType: 'member' }), authGeneration: readable(1) };
});
vi.mock('$lib/stores/session', async () => {
	const { readable } = await import('svelte/store');
	return {
		discoveryRevision: readable(1), effectiveCaps: readable({ enabledApps: ['drive'] }),
		isGuestSession: readable(false), sessionResolved: readable(true)
	};
});
vi.mock('$lib/offline/mailLogin', async importOriginal => ({
	...await importOriginal<typeof import('$lib/offline/mailLogin')>(), mailLoginSignal: vi.fn()
}));
vi.mock('$lib/drive/api', () => ({ getNodesMeta: vi.fn(), listVersions: vi.fn() }));
vi.mock('$lib/office/nativeOfficeApi', async importOriginal => ({
	...await importOriginal<typeof import('$lib/office/nativeOfficeApi')>(),
	openOfficeDocument: vi.fn(), saveOfficeVersion: vi.fn(), exportOfficePdf: vi.fn()
}));

const contentBase64 = officeZip({
	'[Content_Types].xml': `<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
		<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
	</Types>`,
	'_rels/.rels': `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
		<Relationship Id="r1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
	</Relationships>`,
	'word/document.xml': `<w:document xmlns:w="${word}"><w:body>
		<w:p><w:r><w:t>First paragraph</w:t></w:r></w:p>
	</w:body></w:document>`
});
const name = 'WordSet · Brief.docx';
const toolbar = { name: `Document actions · ${name}` };
let login: AbortController;

beforeEach(() => {
	vi.resetAllMocks();
	login = new AbortController();
	vi.mocked(mailLoginSignal).mockReturnValue(login.signal);
	vi.mocked(getNodesMeta).mockResolvedValue([{
		nodeId: 42, spaceId: 3, parentId: null, kind: 'file', name: 'Brief.docx', deletedAt: null,
		headVersionId: 7, contentSha256: null, sizeBytes: null, contentType: null, branchCount: 0,
		capabilities: ['download', 'modify_content'], traverseOnly: false
	}]);
	vi.mocked(listVersions).mockResolvedValue([driveVersion(7)]);
	vi.mocked(openOfficeDocument).mockResolvedValue({
		nodeId: 42, family: 'docx', versionId: 7, versionToken: 'fixture', contentBase64
	});
});

afterEach(cleanup);

describe('Word edit entry accessibility', () => {
	it.each([undefined, false, 'true', 1])('keeps the original workspace for flag %j', async flag => {
		if (flag === undefined) render(WordPage);
		else render(WordPage, { props: { data: { editEntryA11yEnabled: flag } } });

		expect(await screen.findByRole('textbox')).toHaveValue('First paragraph');
		expect(screen.getByRole('toolbar', { name: 'Document actions' })).toBeVisible();
		expect(screen.getByLabelText('Save a new version from a file')).toBeEnabled();
		expect(screen.queryByRole('region', { name })).toBeNull();
		expect(screen.queryByRole('toolbar', toolbar)).toBeNull();
	});

	it('focuses the pinned read-only preview and removes the entry without reloading', async () => {
		const { rerender } = render(WordPage, { props: { data: { editEntryA11yEnabled: true } } });
		const actions = within(await screen.findByRole('toolbar', toolbar));
		const view = actions.getByRole('button', { name: `View · ${name}` });
		expect(view).toHaveAccessibleDescription('Read-only. Editing is locked. DriveSet version 7.');
		expect(actions.getByRole('button', { name: /^Edit/ })).toHaveAttribute('aria-disabled', 'true');
		expect(actions.getByRole('button', { name: /^Send/ })).toHaveAttribute('aria-disabled', 'true');
		view.focus();
		await fireEvent.keyDown(view, { key: 'Enter' });
		const paragraph = screen.getByRole('button', { name: /First paragraph/ });
		expect(paragraph).toHaveFocus();
		expect(screen.getByRole('textbox')).toHaveAttribute('readonly');
		const upload = screen.getByLabelText('Save a new version from a file');
		await rerender({ data: { editEntryA11yEnabled: false } });
		expect(screen.queryByRole('toolbar', toolbar)).toBeNull();
		expect(paragraph).toHaveFocus();
		expect(screen.getByLabelText('Save a new version from a file')).toBe(upload);
		expect(openOfficeDocument).toHaveBeenCalledOnce();
		expect(saveOfficeVersion).not.toHaveBeenCalled();
	});

	it('withholds the entry during loading and removes it on revocation even when opted in', async () => {
		vi.mocked(listVersions).mockResolvedValue([driveVersion(7, { legalHoldActive: true })]);
		render(WordPage, { props: { data: { editEntryA11yEnabled: true } } });
		expect(screen.queryByRole('toolbar', toolbar)).toBeNull();
		expect(await screen.findByRole('toolbar', toolbar)).toBeVisible();
		expect(screen.queryByLabelText('Save a new version from a file')).toBeNull();
		login.abort();
		expect(await screen.findByText(/You no longer have permission/)).toBeVisible();
		expect(screen.queryByRole('region', { name })).toBeNull();
		expect(screen.queryByRole('toolbar', toolbar)).toBeNull();
	});

	it('keeps an empty preview programmatically focusable only while View is enabled', async () => {
		vi.mocked(openOfficeDocument).mockResolvedValue({
			nodeId: 42, family: 'docx', versionId: 7, versionToken: 'fixture',
			contentBase64: officeZip({ 'word/document.xml': `<w:document xmlns:w="${word}"><w:body/></w:document>` })
		});
		const { rerender } = render(WordPage, { props: { data: { editEntryA11yEnabled: true } } });
		const view = await screen.findByRole('button', { name: `View · ${name}` });
		view.focus();
		await fireEvent.keyDown(view, { key: 'Enter' });
		const target = document.activeElement;
		expect(target).toHaveAttribute('tabindex', '-1');
		expect(target).toHaveTextContent('A preview is not available for this file type.');
		await rerender({ data: { editEntryA11yEnabled: false } });
		expect(target).toBeInTheDocument();
		expect(target).not.toHaveAttribute('tabindex');
		expect(openOfficeDocument).toHaveBeenCalledOnce();
	});
});
