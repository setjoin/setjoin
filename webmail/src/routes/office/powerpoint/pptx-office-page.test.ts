import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { page } from '$app/state';
import { getNodesMeta, listVersions, type DriveNodeMeta } from '$lib/drive/api';
import { t } from '$lib/i18n';
import { exportOfficePdf, OfficeApiError, openOfficeDocument } from '$lib/office/nativeOfficeApi';
import { authGeneration, type AuthUser } from '$lib/stores/auth';
import { downloadBlob } from '$lib/utils/downloadBlob';
import PowerPoint from './+page.svelte';
import { driveVersion, officeZip } from '../compatibility.fixtures';

const session = vi.hoisted(() => ({
	login: new AbortController(), guest: false, drive: true,
	user: null as Pick<AuthUser, 'accountType'> | null
}));
vi.mock('$app/state', async () => {
	const { SvelteURL } = await import('svelte/reactivity');
	return { page: { url: new SvelteURL('https://example.test/office/powerpoint') } };
});
vi.mock('$lib/stores/auth', async () => {
	const { readable, writable } = await import('svelte/store');
	return { user: readable(session.user, set => set(session.user)), authGeneration: writable(1) };
});
vi.mock('$lib/stores/session', async () => {
	const { readable } = await import('svelte/store');
	return {
		effectiveCaps: readable({}, set => set({ enabledApps: session.drive ? ['drive'] : [] })),
		isGuestSession: readable(false, set => set(session.guest)),
		sessionResolved: readable(true)
	};
});
vi.mock('$lib/offline/mailLogin', async importOriginal => ({
	...await importOriginal<typeof import('$lib/offline/mailLogin')>(),
	mailLoginSignal: () => session.login.signal
}));
vi.mock('$lib/drive/api', () => ({ getNodesMeta: vi.fn(), listVersions: vi.fn(), DriveError: class extends Error {} }));
vi.mock('$lib/office/nativeOfficeApi', async importOriginal => ({
	...await importOriginal<typeof import('$lib/office/nativeOfficeApi')>(),
	openOfficeDocument: vi.fn(),
	exportOfficePdf: vi.fn()
}));
vi.mock('$lib/utils/downloadBlob', () => ({ downloadBlob: vi.fn() }));

const ppt = 'http://schemas.openxmlformats.org/presentationml/2006/main';

function slideXml(shapes: string, attrs = '', extra = '') {
	const a = 'http://schemas.openxmlformats.org/drawingml/2006/main';
	return `<p:sld xmlns:p="${ppt}" xmlns:a="${a}" ${attrs}><p:cSld><p:spTree>${shapes}</p:spTree></p:cSld>${extra}</p:sld>`;
}

// File order deliberately differs from presentation order.
function deckZip(first: string, second: string, third: string, { linkAttribute = '', extraLink = '', lastId = '256' } = {}) {
	const r = 'http://schemas.openxmlformats.org/officeDocument/2006/relationships';
	return officeZip({
		'ppt/presentation.xml': `<p:presentation xmlns:p="${ppt}" xmlns:r="${r}"><p:sldIdLst>
			<p:sldId id="258" r:id="c"/><p:sldId id="257" r:id="b"/><p:sldId id="${lastId}" r:id="a"/>
		</p:sldIdLst></p:presentation>`,
		'ppt/_rels/presentation.xml.rels': `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
			<Relationship Id="a" Type="${r}/slide" Target="slides/slide1.xml"/>
			<Relationship Id="b" Type="${r}/slide" Target="slides/slide2.xml"/>
			<Relationship Id="c" Type="${r}/slide" Target="slides/slide3.xml" ${linkAttribute}/>
			${extraLink}
		</Relationships>`,
		'ppt/slides/slide1.xml': third,
		'ppt/slides/slide2.xml': second,
		'ppt/slides/slide3.xml': first
	});
}

function fixture(effects = '<p:transition/><p:timing/><p:media/>') {
	const slide = (text: string, attrs = '', extra = '') =>
		slideXml(`<p:sp><p:txBody>
			<a:p><a:r><a:t>${text}</a:t></a:r></a:p><a:p><a:r><a:t>Q2 &amp; Q3</a:t></a:r></a:p>
		</p:txBody></p:sp>`, attrs, extra);
	return deckZip(slide('Overview'), slide('Hidden content', 'show="0"'), slide('Forecast', '', effects));
}

const file: DriveNodeMeta = {
	nodeId: 17, spaceId: 2, parentId: null, name: 'Review.pptx', kind: 'file', deletedAt: null,
	headVersionId: 42, sizeBytes: null, contentType: null, contentSha256: null, branchCount: 0,
	capabilities: ['read_metadata', 'preview', 'download'], traverseOnly: false
};
const target = { nodeId: 17, versionId: 42, family: 'pptx' } as const;
const pin = { ...target, versionToken: 'private-pin' };
const opened = { ...pin, contentBase64: fixture() };
const toolbarExport = () => within(screen.getByRole('toolbar', { name: 'Document actions' }))
	.getByRole('button', { name: 'Export' });

function expectReadOnly() {
	const saves = screen.getAllByRole('button', { name: 'Save new version' });
	expect(saves).toHaveLength(2);
	for (const save of saves) expect(save).toBeDisabled();
}

beforeEach(() => {
	vi.resetAllMocks();
	authGeneration.set(1);
	session.login = new AbortController();
	session.user = { accountType: 'member' };
	session.guest = false;
	session.drive = true;
	page.url.search = '?fileId=17';
	vi.mocked(getNodesMeta).mockResolvedValue([file]);
	vi.mocked(listVersions).mockResolvedValue([driveVersion(42)]);
	vi.mocked(openOfficeDocument).mockResolvedValue(opened);
	vi.mocked(exportOfficePdf).mockResolvedValue({ ...target, pdfBase64: 'JVBERi0xLjc=' });
});

describe('/office/powerpoint', () => {
	it('keeps a plain text deck read-only without claiming isolation or transition fidelity', async () => {
		vi.mocked(getNodesMeta).mockResolvedValue([{ ...file, capabilities: ['download', 'modify_content'] }]);
		vi.mocked(openOfficeDocument).mockResolvedValue({ ...pin, contentBase64: fixture('') });
		const { container } = render(PowerPoint);
		expect(await screen.findByText('MS Compatibility')).toBeVisible();
		expect(screen.getByText(/Presenter isolation is unverified/)).toBeVisible();
		expect(screen.getByText(/Transition fidelity is unverified/)).toBeVisible();
		expect(screen.queryByText(/unsupported objects/)).toBeNull();
		expectReadOnly();
		expect(screen.queryByRole('switch')).toBeNull();
		expect(screen.queryByRole('button', { name: /mode|compatibility|overwrite/i })).toBeNull();
		expect(container).not.toHaveTextContent(/macro|\bVBA\b|native mode|full fidelity|checks passed/i);
	});

	it('checks protection on the selected historical version independently of the head', async () => {
		page.url.searchParams.set('versionId', '31');
		vi.mocked(openOfficeDocument).mockResolvedValue({ ...opened, versionId: 31 });
		vi.mocked(listVersions).mockResolvedValue([driveVersion(42), driveVersion(31, { deleteProtected: true })]);
		render(PowerPoint);
		expect(await screen.findByText(/Delete-Protected Version/)).toBeVisible();
		expect(listVersions).toHaveBeenCalledWith(17);
		expect(screen.getByText(/unsupported objects/)).toBeVisible();
		expectReadOnly();
	});

	it('warns about embedded objects even without transitions or timing', async () => {
		vi.mocked(openOfficeDocument).mockResolvedValue({ ...pin, contentBase64: fixture('<p:oleObj/>') });
		vi.mocked(listVersions).mockRejectedValue(new Error('private diagnostics'));
		const { container } = render(PowerPoint);
		expect(await screen.findByText(/unsupported objects/)).toBeVisible();
		expect(screen.getByText(/Version protection is unknown/)).toBeVisible();
		expectReadOnly();
		expect(container).not.toHaveTextContent('private diagnostics');
	});

	it('discards all slide text if version access is revoked during the protection check', async () => {
		vi.mocked(listVersions).mockRejectedValue({ status: 403 });
		render(PowerPoint);
		expect(await screen.findByRole('alert')).toHaveTextContent(t('drive.errors.BZ323'));
		expect(screen.queryByText(file.name)).toBeNull();
		expect(screen.queryByRole('tab')).toBeNull();
		expect(screen.queryByText('MS Compatibility')).toBeNull();
	});

	it.each(['', 'fileId=', 'fileId=0', 'fileId=-1', 'fileId=1.2', 'fileId=1e3', 'fileId=01',
		'fileId=+17', 'fileId=17x', 'fileId=9007199254740992', 'fileId=17&fileId=18',
		'fileId=17&versionId=0', 'fileId=17&versionId=42&versionId=41'
	])('rejects ambiguous or invalid input before requesting metadata (%s)', query => {
		page.url.search = query;
		render(PowerPoint);
		expect(screen.getByRole('alert')).toHaveTextContent(t('drive.errors.BZ322'));
		expect(getNodesMeta).not.toHaveBeenCalled();
		expect(openOfficeDocument).not.toHaveBeenCalled();
	});

	it.each([
		{ guest: true },
		{ user: {} },
		{ user: { accountType: 'guest' } },
		{ user: null },
		{ drive: false }
	] satisfies Partial<typeof session>[])('blocks access before opening Drive for %j', change => {
		Object.assign(session, change);
		render(PowerPoint);
		expect(screen.getByRole('alert')).toHaveTextContent(t('drive.errors.BZ323'));
		expect(getNodesMeta).not.toHaveBeenCalled();
		expect(openOfficeDocument).not.toHaveBeenCalled();
	});

	it.each(['download', null])('denies malformed capabilities (%j) without offering retry', async capabilities => {
		const malformed = { ...file, capabilities } as unknown as DriveNodeMeta;
		vi.mocked(getNodesMeta).mockResolvedValue([malformed]);
		render(PowerPoint);
		expect(await screen.findByRole('alert')).toHaveTextContent(t('drive.errors.BZ323'));
		expect(screen.queryByRole('button', { name: t('common.retry') })).toBeNull();
		expect(openOfficeDocument).not.toHaveBeenCalled();
	});

	it.each([{ nodeId: 18 }, { name: 'Review.docx' }, { headVersionId: null }, { capabilities: [] },
		{ spaceId: 0 }, { spaceId: 1.5 }, { name: [file.name] as unknown as string }])(
		'requires matching authorized Drive metadata and a real version %j', async change => {
			vi.mocked(getNodesMeta).mockResolvedValue([{ ...file, ...change }]);
			render(PowerPoint);
			expect(await screen.findByRole('alert')).toBeVisible();
			expect(openOfficeDocument).not.toHaveBeenCalled();
		}
	);

	it.each(['xmlns="urn:example"', 'TargetMode="unknown"'])(
		'withholds slide text for an invalid slide relationship with %s', async attribute => {
			const slide = slideXml('<p:sp><p:txBody><a:p><a:r><a:t>Unlinked text</a:t></a:r></a:p></p:txBody></p:sp>');
			const contentBase64 = deckZip(slide, slideXml(''), slideXml(''), { linkAttribute: attribute });
			vi.mocked(openOfficeDocument).mockResolvedValue({ ...pin, contentBase64 });
			const { container } = render(PowerPoint);
			expect(await screen.findByText(/damaged or unsupported/)).toBeVisible();
			expect(screen.queryByRole('tablist', { name: 'Slides' })).toBeNull();
			expect(container).not.toHaveTextContent('Unlinked text');
		}
	);

	it.each(['local flags', 'directory size'])('withholds slide text for inconsistent ZIP %s', async field => {
		const bytes = Buffer.from(opened.contentBase64, 'base64');
		bytes[field === 'local flags' ? 6 : bytes.length - 10] ^= 1;
		vi.mocked(openOfficeDocument).mockResolvedValue({ ...pin, contentBase64: bytes.toString('base64') });
		const { container } = render(PowerPoint);
		expect(await screen.findByText(/damaged or unsupported/)).toBeVisible();
		expect(screen.queryByRole('tablist', { name: 'Slides' })).toBeNull();
		expect(container).not.toHaveTextContent('Overview');
	});

	it('withholds the deck when a non-slide relationship reuses a slide ID', async () => {
		const link = '<Relationship Id="c" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/theme" Target="theme/theme1.xml"/>';
		const contentBase64 = deckZip(slideXml(''), slideXml(''), slideXml(''), { extraLink: link });
		vi.mocked(openOfficeDocument).mockResolvedValue({ ...pin, contentBase64 });
		render(PowerPoint);
		expect(await screen.findByText(/damaged or unsupported/)).toBeVisible();
		expect(screen.queryByRole('tablist', { name: 'Slides' })).toBeNull();
	});

	it.each([
		'<p:sldIdLst><p:extLst><p:sldId id="256" r:id="a"/></p:extLst></p:sldIdLst>',
		'<p:sldIdLst><p:sldId id="256" r:id="a"/></p:sldIdLst><p:sldIdLst/>'
	])('withholds slide text for a nested entry or ambiguous slide list %s', async lists => {
		const r = 'http://schemas.openxmlformats.org/officeDocument/2006/relationships';
		const contentBase64 = officeZip({
			'ppt/presentation.xml': `<p:presentation xmlns:p="${ppt}" xmlns:r="${r}">${lists}</p:presentation>`,
			'ppt/_rels/presentation.xml.rels': `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
				<Relationship Id="a" Type="${r}/slide" Target="slides/slide1.xml"/>
			</Relationships>`,
			'ppt/slides/slide1.xml': slideXml('<p:sp><p:txBody><a:p><a:r><a:t>Unlisted slide</a:t></a:r></a:p></p:txBody></p:sp>')
		});
		vi.mocked(openOfficeDocument).mockResolvedValue({ ...pin, contentBase64 });
		const { container } = render(PowerPoint);
		expect(await screen.findByText(/damaged or unsupported/)).toBeVisible();
		expect(screen.queryByRole('tablist', { name: 'Slides' })).toBeNull();
		expect(container).not.toHaveTextContent('Unlisted slide');
	});

	it.each(['255', '2147483648', '257'])('rejects slide ID %s outside the range or reused from a hidden slide', async lastId => {
		const contentBase64 = deckZip(slideXml(''), slideXml('', 'show="0"'), slideXml(''), { lastId });
		vi.mocked(openOfficeDocument).mockResolvedValue({ ...pin, contentBase64 });
		render(PowerPoint);
		expect(await screen.findByText(/damaged or unsupported/)).toBeVisible();
		expect(screen.queryByRole('tablist', { name: 'Slides' })).toBeNull();
	});

	it.each(['nested', 'duplicate'])('withholds the deck for a %s slide shape tree', async kind => {
		const tree = '<p:spTree><p:sp><p:txBody><a:p><a:r><a:t>Unlisted text</a:t></a:r></a:p></p:txBody></p:sp></p:spTree>';
		const body = kind === 'nested' ? `<p:extLst>${tree}</p:extLst>` : tree + '<p:spTree/>';
		const slide = slideXml('').replace('<p:spTree></p:spTree>', body);
		const contentBase64 = deckZip(slide, slideXml(''), slideXml(''));
		vi.mocked(openOfficeDocument).mockResolvedValue({ ...pin, contentBase64 });
		const { container } = render(PowerPoint);
		expect(await screen.findByText(/damaged or unsupported/)).toBeVisible();
		expect(screen.queryByRole('tablist', { name: 'Slides' })).toBeNull();
		expect(container).not.toHaveTextContent('Unlisted text');
	});

	it('preserves line breaks between a run and a field in the preview and slideshow', async () => {
		const slide = slideXml(`<p:sp><p:txBody><a:p>
			<a:r><a:t>2026</a:t></a:r><a:br/>
			<a:fld id="{00000000-0000-0000-0000-000000000001}" type="slidenum"><a:t>1</a:t></a:fld>
		</a:p></p:txBody></p:sp>`);
		const contentBase64 = deckZip(slide, slideXml(''), slideXml(''));
		vi.mocked(openOfficeDocument).mockResolvedValue({ ...pin, contentBase64 });
		render(PowerPoint);
		const rail = await screen.findByRole('tablist', { name: 'Slides' });
		expect(within(rail).getByRole('tab', { selected: true })).toHaveTextContent('2026 1');
		await fireEvent.click(screen.getByRole('button', { name: 'Start slideshow' }));
		const dialog = screen.getByRole('dialog', { name: 'Slideshow' });
		const preview = within(dialog).getByRole('article', { name: 'Slide preview' });
		expect(within(preview).getByRole('heading').textContent).toBe('2026\n1');
	});

	it('keeps extension paragraphs and run metadata out of slideshow text', async () => {
		const slide = slideXml(`<p:sp><p:txBody><a:p>
			<a:r><a:rPr><a:extLst><a:ext uri="urn:example"><a:t>Run metadata</a:t></a:ext></a:extLst></a:rPr><a:t>Results </a:t></a:r>
			<a:fld id="{00000000-0000-0000-0000-000000000001}" type="slidenum"><a:t>1</a:t></a:fld>
		</a:p></p:txBody></p:sp><p:extLst><p:ext uri="urn:example">
			<a:p><a:r><a:t>Extra paragraph</a:t></a:r></a:p>
		</p:ext></p:extLst>`);
		const contentBase64 = deckZip(slide, slideXml(''), slideXml(''));
		vi.mocked(openOfficeDocument).mockResolvedValue({ ...pin, contentBase64 });
		const { container } = render(PowerPoint);
		await fireEvent.click(await screen.findByRole('button', { name: 'Start slideshow' }));
		const dialog = screen.getByRole('dialog', { name: 'Slideshow' });
		const preview = within(dialog).getByRole('article', { name: 'Slide preview' });
		expect(within(preview).getByRole('heading').textContent).toBe('Results 1');
		expect(dialog).not.toHaveTextContent(/Run metadata|Extra paragraph/);
		expect(container).not.toHaveTextContent(/Run metadata|Extra paragraph/);
	});

	it('omits unresolved alternate shapes from the slide preview and slideshow', async () => {
		const shape = (text: string) => `<p:sp><p:txBody><a:p><a:r><a:t>${text}</a:t></a:r></a:p></p:txBody></p:sp>`;
		const slide = slideXml(`<mc:AlternateContent xmlns:mc="http://schemas.openxmlformats.org/markup-compatibility/2006"
			xmlns:feature="urn:example">
			<mc:Choice Requires="feature">${shape('Choice text')}</mc:Choice>
			<mc:Fallback>${shape('Fallback text')}</mc:Fallback>
		</mc:AlternateContent>${shape('Overview')}`);
		const contentBase64 = deckZip(slide, slideXml(''), slideXml(''));
		vi.mocked(openOfficeDocument).mockResolvedValue({ ...pin, contentBase64 });
		const { container } = render(PowerPoint);
		expect(await screen.findByText(/unsupported objects/)).toBeVisible();
		expect(container).not.toHaveTextContent(/Choice text|Fallback text/);
		await fireEvent.click(screen.getByRole('button', { name: 'Start slideshow' }));
		const dialog = screen.getByRole('dialog', { name: 'Slideshow' });
		expect(dialog).toHaveTextContent('Overview');
		expect(dialog).not.toHaveTextContent(/Choice text|Fallback text/);
	});

	it('previews visible slide text in deck order and exports the pinned PDF', async () => {
		const { container } = render(PowerPoint);
		expect(screen.getByRole('status')).toHaveAttribute('aria-busy', 'true');
		const rail = await screen.findByRole('tablist', { name: 'Slides' });
		expect(getNodesMeta).toHaveBeenCalledWith([17]);
		const [request, signal] = vi.mocked(openOfficeDocument).mock.calls[0];
		expect(request).toEqual(target);
		expect(signal).toBeInstanceOf(AbortSignal);
		expect(within(rail).getAllByRole('tab')).toHaveLength(2);
		expect(within(rail).getByRole('tab', { selected: true })).toHaveTextContent('Overview');
		expect(within(screen.getByRole('tabpanel', { name: /Overview/ })).getByText('Q2 & Q3')).toBeVisible();
		expect(container).not.toHaveTextContent('Hidden content');
		expect(container).not.toHaveTextContent(pin.versionToken);
		expect(screen.getByText(/skips slide transitions/)).toBeVisible();
		expect(screen.getByText(/unsupported objects/)).toBeVisible();
		expect(screen.getByRole('button', { name: 'Add slide' })).toBeDisabled();
		await fireEvent.click(within(rail).getByRole('tab', { name: /Forecast/ }));
		await fireEvent.click(screen.getByRole('button', { name: 'Start slideshow' }));
		expect(screen.getByRole('dialog')).toHaveTextContent('Forecast');
		await fireEvent.click(screen.getByRole('button', { name: 'End slideshow' }));
		await fireEvent.click(screen.getByText(t('drive.history.tab.details')));
		for (const name of ['Slide transition', 'Animation timeline', 'Presenter view', 'Media and narration']) {
			expect(screen.getByRole('heading', { name })).toBeVisible();
		}
		expect(screen.getByRole('button', { name: 'Record narration' })).toBeDisabled();
		await fireEvent.change(screen.getByLabelText(t('drive.office.pptx')), { target: { value: '256' } });
		expect(screen.getByText(/Transition fidelity is unverified/)).toBeVisible();
		expect(container).not.toHaveTextContent(/will be preserved/i);
		expect(screen.getByText(t('meet.presentation.warningAnimation'))).toBeVisible();
		expect(screen.getByText(t('meet.presentation.warningMedia'))).toBeVisible();
		await fireEvent.click(toolbarExport());
		expect(exportOfficePdf).toHaveBeenCalledWith(pin, signal);
		expect(downloadBlob).toHaveBeenCalledWith(expect.objectContaining({ type: 'application/pdf' }), 'Review.pdf');
	});

	it('omits hidden shape and root group text across slideshow navigation and restart', async () => {
		const shape = (id: number, text: string, hidden?: string) =>
			`<p:sp><p:nvSpPr><p:cNvPr id="${id}" name="Shape ${id}"${hidden ? ` hidden="${hidden}"` : ''}/></p:nvSpPr>
				<p:txBody><a:p><a:r><a:t>${text}</a:t></a:r></a:p></p:txBody></p:sp>`;
		const slide = (shapes: string, hidden = false) =>
			slideXml(`<p:nvGrpSpPr><p:cNvPr id="1" name="Root"${hidden ? ' hidden="true"' : ''}/></p:nvGrpSpPr>
				<p:grpSpPr/>${shapes}`);
		const source = { ...pin, contentBase64: deckZip(
			slide(shape(2, 'DraftHeading', '1') + shape(3, 'Overview')
				+ shape(4, 'DraftBody', 'true') + shape(5, 'VisibleBody')),
			slide(shape(2, 'GroupDraft', 'false'), true),
			slide(shape(2, 'Forecast', '0'))
		) };
		const original = Buffer.from(source.contentBase64, 'base64');
		vi.mocked(openOfficeDocument).mockResolvedValueOnce(source);
		const { container, unmount } = render(PowerPoint);
		const rail = await screen.findByRole('tablist', { name: 'Slides' });
		const tabs = within(rail).getAllByRole('tab');
		expect(tabs).toHaveLength(3);
		const drafts = /DraftHeading|DraftBody|GroupDraft/;
		expect(container).not.toHaveTextContent(drafts);
		const start = screen.getByRole('button', { name: 'Start slideshow' });
		const expectFrame = (title: string, body: string[] = []) => {
			const dialog = screen.getByRole('dialog', { name: 'Slideshow' });
			const preview = within(dialog).getByRole('article', { name: 'Slide preview' });
			expect(within(preview).getByRole('heading').textContent).toBe(title);
			expect(Array.from(preview.querySelectorAll('p'), p => p.textContent)).toEqual(body);
			expect(dialog).not.toHaveTextContent(drafts);
			return dialog;
		};
		const exit = async (dialog: HTMLElement) => {
			await fireEvent.keyDown(dialog, { key: 'Escape' });
			await tick();
			expect(screen.queryByRole('dialog', { name: 'Slideshow' })).toBeNull();
			expect(start).toHaveFocus();
			expect(within(rail).getByRole('tab', { selected: true })).toBe(tabs[0]);
		};

		await fireEvent.click(start);
		const dialog = expectFrame('Overview', ['VisibleBody']);
		await fireEvent.keyDown(dialog, { key: 'ArrowRight' });
		expectFrame('Untitled slide');
		await fireEvent.keyDown(dialog, { key: 'ArrowRight' });
		expectFrame('Forecast');
		expect(within(dialog).getByRole('button', { name: 'Next slide' })).toBeDisabled();
		await fireEvent.keyDown(dialog, { key: 'Home' });
		expectFrame('Overview', ['VisibleBody']);
		await exit(dialog);
		await fireEvent.click(start);
		await exit(expectFrame('Overview', ['VisibleBody']));

		expectReadOnly();
		expect(Buffer.from(source.contentBase64, 'base64')).toEqual(original);
		expect(exportOfficePdf).not.toHaveBeenCalled();
		expect(downloadBlob).not.toHaveBeenCalled();
		unmount();
	});

	it('retries a failed open with the explicit pin and never exposes diagnostics or fabricated slides', async () => {
		page.url.searchParams.set('versionId', '31');
		vi.mocked(openOfficeDocument).mockRejectedValueOnce(new Error('private diagnostics'))
			.mockResolvedValueOnce({ ...opened, versionId: 31, contentBase64: 'UEsDBBQAAAA=' });
		render(PowerPoint);
		expect(await screen.findByRole('alert')).toHaveTextContent(t('drive.viewer.loadFailed'));
		await fireEvent.click(screen.getByRole('button', { name: t('common.retry') }));
		expect(await screen.findByText(t('drive.viewer.previewUnsupported'))).toBeVisible();
		expect(screen.getByText(/damaged or unsupported/)).toBeVisible();
		expect(screen.getByRole('button', { name: 'Save new version' })).toBeDisabled();
		expect(vi.mocked(openOfficeDocument).mock.calls.map(([input]) => input)).toEqual([
			{ ...target, versionId: 31 }, { ...target, versionId: 31 }
		]);
		expect(screen.queryByRole('tab')).toBeNull();
	});

	it('does not start an open after unmount while Drive metadata is pending', async () => {
		const pending = Promise.withResolvers<DriveNodeMeta[]>();
		vi.mocked(getNodesMeta).mockReturnValueOnce(pending.promise);
		const { unmount } = render(PowerPoint);
		expect(getNodesMeta).toHaveBeenCalledWith([17]);
		unmount();
		pending.resolve([file]);
		await tick();
		expect(openOfficeDocument).not.toHaveBeenCalled();
	});

	it('discards a late open when the URL changes', async () => {
		const pending = Promise.withResolvers<typeof opened>();
		vi.mocked(openOfficeDocument).mockReturnValueOnce(pending.promise);
		render(PowerPoint);
		await tick();
		const [, signal] = vi.mocked(openOfficeDocument).mock.calls[0];
		page.url.search = '?fileId=invalid';
		await tick();
		expect(signal.aborted).toBe(true);
		pending.resolve(opened);
		await tick();
		expect(screen.getByRole('alert')).toHaveTextContent(t('drive.errors.BZ322'));
		expect(screen.queryByText(file.name)).toBeNull();
	});

	it('removes the presentation on revocation during export', async () => {
		vi.mocked(exportOfficePdf).mockRejectedValue(new OfficeApiError('revoked'));
		render(PowerPoint);
		await screen.findByText(file.name);
		await fireEvent.click(toolbarExport());
		expect(screen.getByRole('alert')).toHaveTextContent(t('drive.errors.BZ323'));
		expect(screen.queryByRole('button', { name: t('common.retry') })).toBeNull();
		expect(screen.queryByText(file.name)).toBeNull();
		expect(downloadBlob).not.toHaveBeenCalled();
	});

	it('discards an in-flight PDF when the same account enters a new auth generation', async () => {
		const pending = Promise.withResolvers<Awaited<ReturnType<typeof exportOfficePdf>>>();
		vi.mocked(exportOfficePdf).mockReturnValueOnce(pending.promise);
		render(PowerPoint);
		await screen.findByText(file.name);
		await fireEvent.click(toolbarExport());
		vi.mocked(getNodesMeta).mockResolvedValueOnce([{ ...file, capabilities: [] }]);
		authGeneration.set(2);
		await tick();
		expect(vi.mocked(exportOfficePdf).mock.calls[0][1].aborted).toBe(true);
		pending.resolve({ ...target, pdfBase64: 'JVBERi0xLjc=' });
		expect(await screen.findByRole('alert')).toHaveTextContent(t('drive.errors.BZ323'));
		expect(getNodesMeta).toHaveBeenCalledTimes(2);
		expect(screen.queryByText(file.name)).toBeNull();
		expect(downloadBlob).not.toHaveBeenCalled();
	});

	it('aborts an export on logout and ignores a late PDF', async () => {
		const pending = Promise.withResolvers<Awaited<ReturnType<typeof exportOfficePdf>>>();
		vi.mocked(exportOfficePdf).mockReturnValueOnce(pending.promise);
		render(PowerPoint);
		await screen.findByText(file.name);
		await fireEvent.click(toolbarExport());
		expect(toolbarExport()).toBeDisabled();
		session.login.abort();
		pending.resolve({ ...target, pdfBase64: 'JVBERi0xLjc=' });
		await tick();
		expect(vi.mocked(exportOfficePdf).mock.calls[0][1].aborted).toBe(true);
		expect(screen.queryByText(file.name)).toBeNull();
		expect(downloadBlob).not.toHaveBeenCalled();
	});
});
