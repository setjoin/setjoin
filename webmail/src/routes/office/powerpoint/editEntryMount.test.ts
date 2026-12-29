import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { getNodesMeta, listVersions } from '$lib/drive/api';
import { t } from '$lib/i18n';
import { openOfficeDocument } from '$lib/office/nativeOfficeApi';
import { driveVersion, officeZip } from '../compatibility.fixtures';
import PowerPoint from './+page.svelte';
import source from './+page.svelte?raw';

vi.mock('$app/state', () => ({
	page: { url: new URL('https://example.test/office/powerpoint?fileId=17&versionId=31') }
}));
vi.mock('$lib/stores/auth', async () => {
	const { readable } = await import('svelte/store');
	return { user: readable({ accountType: 'member' }), authGeneration: readable(1) };
});
vi.mock('$lib/stores/session', async () => {
	const { readable } = await import('svelte/store');
	return {
		effectiveCaps: readable({ enabledApps: ['drive'] }),
		isGuestSession: readable(false),
		sessionResolved: readable(true)
	};
});
vi.mock('$lib/offline/mailLogin', async importOriginal => ({
	...await importOriginal<typeof import('$lib/offline/mailLogin')>(),
	mailLoginSignal: () => login.signal
}));
vi.mock('$lib/drive/api', () => ({ getNodesMeta: vi.fn(), listVersions: vi.fn(), DriveError: class extends Error {} }));
vi.mock('$lib/office/nativeOfficeApi', async importOriginal => ({
	...await importOriginal<typeof import('$lib/office/nativeOfficeApi')>(),
	openOfficeDocument: vi.fn()
}));

const ppt = 'http://schemas.openxmlformats.org/presentationml/2006/main';
const rel = 'http://schemas.openxmlformats.org/officeDocument/2006/relationships';
const opened = {
	nodeId: 17, versionId: 31, family: 'pptx', versionToken: '',
	contentBase64: officeZip({
		'ppt/presentation.xml': `<presentation xmlns="${ppt}" xmlns:r="${rel}">
			<sldIdLst><sldId id="256" r:id="a"/></sldIdLst></presentation>`,
		'ppt/_rels/presentation.xml.rels': `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
			<Relationship Id="a" Type="${rel}/slide" Target="slides/slide1.xml"/></Relationships>`,
		'ppt/slides/slide1.xml': `<sld xmlns="${ppt}"><cSld><spTree/></cSld></sld>`
	})
} as const;
const name = 'SlideSet · Review.pptx';
let login: AbortController;

beforeEach(() => {
	vi.resetAllMocks();
	login = new AbortController();
	vi.mocked(getNodesMeta).mockResolvedValue([{
		nodeId: 17, spaceId: 2, parentId: null, name: 'Review.pptx', kind: 'file', deletedAt: null,
		headVersionId: 42, sizeBytes: null, contentType: null, contentSha256: null, branchCount: 0,
		capabilities: ['download', 'modify_content'], traverseOnly: false
	}]);
	vi.mocked(listVersions).mockResolvedValue([driveVersion(42), driveVersion(31)]);
	vi.mocked(openOfficeDocument).mockResolvedValue(opened);
});

afterEach(cleanup);

describe('PowerPoint edit entry', () => {
	it('registers neither preview reference without explicit opt-in', () => {
		// A disabled bind:this still writes the reference without changing the rendered DOM.
		expect(source).not.toMatch(/bind:this\s*=\s*\{\s*previewTarget\s*\}/);
		const gated = /\{@attach\s+editEntryA11yEnabled\s*===\s*true\s*\?\s*registerPreview\s*:\s*undefined\s*\}/g;
		expect(source.match(gated)).toHaveLength(2);
	});

	it('keeps the existing preview alone unless the flag is boolean true', async () => {
		const { rerender } = render(PowerPoint);
		const slides = await screen.findByRole('tablist', { name: 'Slides' });
		expect(screen.queryByRole('region', { name })).toBeNull();
		for (const flag of [false, 'true', 1]) {
			await rerender({ editEntryA11yEnabled: flag as boolean });
			expect(screen.queryByRole('region', { name })).toBeNull();
			expect(screen.getByRole('toolbar', { name: 'Document actions' })).toBeVisible();
			expect(slides).toBeVisible();
		}
		await rerender({ editEntryA11yEnabled: true });
		await fireEvent.click(screen.getByRole('button', { name: `View · ${name}` }));
		expect(within(slides).getByRole('tab', { selected: true })).toHaveFocus();
		expect(openOfficeDocument).toHaveBeenCalledOnce();
	});

	it('uses the selected version, keeps edits locked and focuses the slide on View', async () => {
		const { rerender } = render(PowerPoint, { editEntryA11yEnabled: true });
		expect(screen.queryByRole('region', { name })).toBeNull();
		const entry = within(await screen.findByRole('region', { name }));
		expect(entry.getByRole('status')).toHaveTextContent('Read-only. Editing is locked. DriveSet version 31.');
		const toolbar = within(entry.getByRole('toolbar', { name: `Document actions · ${name}` }));
		for (const label of ['Edit', 'Send version to DriveSet']) {
			expect(toolbar.getByRole('button', { name: `${label} · ${name}` })).toHaveAttribute('aria-disabled', 'true');
		}
		const view = toolbar.getByRole('button', { name: `View · ${name}` });
		view.focus();
		await fireEvent.keyDown(view, { key: 'Enter' });
		const rail = screen.getByRole('tablist', { name: 'Slides' });
		const slide = within(rail).getByRole('tab', { selected: true });
		expect(slide).toHaveFocus();
		await rerender({ editEntryA11yEnabled: false });
		expect(screen.queryByRole('region', { name })).toBeNull();
		expect(slide).toHaveFocus();
		expect(openOfficeDocument).toHaveBeenCalledOnce();
	});

	it('focuses the unavailable preview notice and removes the entry on logout', async () => {
		vi.mocked(openOfficeDocument).mockResolvedValue({ ...opened, contentBase64: '' });
		const { rerender } = render(PowerPoint, { editEntryA11yEnabled: false });
		const notice = await screen.findByText(t('drive.viewer.previewUnsupported'));
		expect(notice).not.toHaveAttribute('tabindex');
		await rerender({ editEntryA11yEnabled: true });
		expect(notice).toHaveAttribute('tabindex', '-1');
		await rerender({ editEntryA11yEnabled: 'true' as unknown as boolean });
		expect(notice).not.toHaveAttribute('tabindex');
		expect(screen.queryByRole('region', { name })).toBeNull();
		await rerender({ editEntryA11yEnabled: true });
		await fireEvent.click(screen.getByRole('button', { name: `View · ${name}` }));
		expect(notice).toHaveFocus();
		login.abort();
		expect(await screen.findByRole('alert')).toHaveTextContent(t('drive.errors.BZ323'));
		expect(screen.queryByRole('region', { name })).toBeNull();
	});
});
