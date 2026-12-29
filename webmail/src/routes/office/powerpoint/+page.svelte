<svelte:options runes={true} />

<script lang="ts">
	import { SvelteSet } from 'svelte/reactivity';
	import { page } from '$app/state';
	import DocEditEntryA11y from '$lib/components/office/edit-entry-a11y/DocEditEntryA11y.svelte';
	import OfficeWorkspaceShell from '$lib/components/office/OfficeWorkspaceShell.svelte';
	import PptxSlideWorkspace from '$lib/components/office/PptxSlideWorkspace.svelte';
	import PptxTransitionInspector from '$lib/components/office/PptxTransitionInspector.svelte';
	import PptxAnimationTimeline from '$lib/components/office/PptxAnimationTimeline.svelte';
	import PptxPresenterConsole from '$lib/components/office/PptxPresenterConsole.svelte';
	import PptxMediaNarrationPanel from '$lib/components/office/PptxMediaNarrationPanel.svelte';
	import { Badge, Button, Select } from '$lib/components/ui';
	import { getNodesMeta } from '$lib/drive/api';
	import { editorErrorKey } from '$lib/drive/errors';
	import { locale, t } from '$lib/i18n';
	import { mailLoginSignal } from '$lib/offline/mailLogin';
	import {
		exportOfficePdf, OfficeApiError, openOfficeDocument, type OfficeVersion
	} from '$lib/office/nativeOfficeApi';
	import type { PptxSlide } from '$lib/office/pptxEditorStore.svelte';
	import { authGeneration, user } from '$lib/stores/auth';
	import { effectiveCaps, isGuestSession, sessionResolved } from '$lib/stores/session';
	import { downloadBlob } from '$lib/utils/downloadBlob';
	import { compatibility, overwriteBlock, readProtection, uniqueRelationshipIds, validPart, validPartHeader, type Protection } from '../compatibility';

	let { editEntryA11yEnabled = false }: { editEntryA11yEnabled?: boolean } = $props();

	type Slide = PptxSlide & { transition: boolean; timing: boolean; media: boolean };
	type Deck = {
		name: string;
		pin: OfficeVersion;
		slides: Slide[];
		objects: 'unsupported' | 'unreadable' | null;
		protection: Protection;
		signal: AbortSignal;
	};

	function queryId(key: string) {
		const values = page.url.searchParams.getAll(key);
		if (!values.length) return undefined;
		const id = Number(values[0]);
		return values.length === 1 && /^[1-9]\d*$/.test(values[0]) && Number.isSafeInteger(id) ? id : null;
	}

	function bytesOf(encoded: string) {
		const binary = atob(encoded);
		const bytes = new Uint8Array(binary.length);
		for (let i = 0; i < bytes.length; i++) bytes[i] = binary.charCodeAt(i);
		return bytes;
	}

	// The native API supplies package bytes, not an editable slide model. Read only
	// the XML parts needed for a bounded text preview. Never serialize this lossy view.
	function xmlReader(encoded: string, signal: AbortSignal) {
		if (encoded.length > 64 * 1024 * 1024) throw new RangeError();
		const bytes = bytesOf(encoded);
		const zip = new DataView(bytes.buffer);
		const word = (at: number) => zip.getUint16(at, true);
		const dword = (at: number) => zip.getUint32(at, true);
		const utf8 = new TextDecoder('utf-8', { fatal: true });
		const entries: Record<string, number> = Object.create(null);
		// Classic ZIP central directory, without multi-disk or ZIP64 extensions.
		let end = bytes.length - 22;
		const earliest = Math.max(0, end - 0xffff);
		while (end >= earliest && dword(end) !== 0x06054b50) end--;
		if (end < earliest || end + 22 + word(end + 20) !== bytes.length || dword(end + 4) !== 0
			|| word(end + 8) !== word(end + 10) || word(end + 10) > 8192) throw new RangeError();
		const directory = dword(end + 16);
		if (directory + dword(end + 12) !== end) throw new RangeError();
		let offset = directory;
		for (let i = 0; i < word(end + 10); i++) {
			if (dword(offset) !== 0x02014b50) throw new RangeError();
			const length = word(offset + 28);
			const name = utf8.decode(bytes.subarray(offset + 46, offset + 46 + length));
			if (Object.hasOwn(entries, name)) throw new RangeError();
			entries[name] = offset;
			offset += 46 + length + word(offset + 30) + word(offset + 32);
		}
		if (offset !== end) throw new RangeError();

		let remaining = 8 * 1024 * 1024;
		async function read(name: string) {
			signal.throwIfAborted();
			const entry = entries[name];
			if (entry === undefined) throw new RangeError();
			const local = dword(entry + 42);
			const start = local + 30 + word(local + 26) + word(local + 28);
			const size = dword(entry + 24);
			const stop = start + dword(entry + 20);
			const method = word(entry + 10);
			if (!validPartHeader(zip, entry, local, stop, directory)
				|| utf8.decode(bytes.subarray(local + 30, local + 30 + word(local + 26))) !== name
				|| size > remaining || stop - start > 2 * 1024 * 1024
				|| size > 1024 * 1024 || (method !== 0 && method !== 8)) throw new RangeError();
			remaining -= size;
			let data = bytes.subarray(start, stop);
			if (method === 8) {
				const output = new Uint8Array(size);
				let written = 0;
				const stream = new Response(data).body;
				if (!stream) throw new RangeError();
				await stream.pipeThrough(new DecompressionStream('deflate-raw')).pipeTo(new WritableStream({
					write(chunk) {
						output.set(chunk, written);
						written += chunk.length;
					}
				}), { signal });
				if (written !== size) throw new RangeError();
				data = output;
			}
			if (data.length !== size || !validPart(data, dword(entry + 16))) throw new RangeError();
			const xml = utf8.decode(data);
			if (xml.includes('<!DOCTYPE')) throw new RangeError();
			const doc = new DOMParser().parseFromString(xml, 'application/xml');
			if (doc.querySelector('parsererror')) throw new RangeError();
			return doc;
		}
		const embedded = Object.keys(entries).some(path =>
			/^ppt\/(?:embeddings|activeX|charts|diagrams|media|model3d)\/|\.bin$/i.test(path));
		return { read, embedded };
	}

	async function previewSlides(encoded: string, signal: AbortSignal): Promise<Pick<Deck, 'slides' | 'objects'>> {
		const { read, embedded } = xmlReader(encoded, signal);
		let unsupported = embedded;
		const presentation = await read('ppt/presentation.xml');
		const relationships = await read('ppt/_rels/presentation.xml.rels');
		const ppt = 'http://schemas.openxmlformats.org/presentationml/2006/main';
		const rel = 'http://schemas.openxmlformats.org/officeDocument/2006/relationships';
		const pkg = 'http://schemas.openxmlformats.org/package/2006/relationships';
		if (presentation.documentElement.namespaceURI !== ppt || presentation.documentElement.localName !== 'presentation'
			|| relationships.documentElement.namespaceURI !== pkg || relationships.documentElement.localName !== 'Relationships') throw new RangeError();
		const paths: Record<string, string> = Object.create(null);
		if (!uniqueRelationshipIds(relationships.documentElement.children)) throw new RangeError();
		for (const link of relationships.documentElement.children) {
			if (link.namespaceURI !== pkg || link.localName !== 'Relationship') throw new RangeError();
			if (link.getAttribute('Type') !== rel + '/slide') continue;
			const key = link.getAttribute('Id');
			const path = link.getAttribute('Target')?.replace(/^\/ppt\//, '');
			if (!key || !path || !/^slides\/slide\d+\.xml$/.test(path)
				|| (link.getAttribute('TargetMode') ?? 'Internal') !== 'Internal') throw new RangeError();
			paths[key] = 'ppt/' + path;
		}
		const lists = Array.from(presentation.documentElement.children).filter(node =>
			node.namespaceURI === ppt && node.localName === 'sldIdLst');
		if (lists.length !== 1) throw new RangeError();
		const ids = lists[0].children;
		if (ids.length > 512) throw new RangeError();
		const slideIds = new SvelteSet<string>();
		const slides: Slide[] = [];
		for (const ref of ids) {
			if (ref.namespaceURI !== ppt || ref.localName !== 'sldId') throw new RangeError();
			const id = ref.getAttribute('id');
			const path = paths[ref.getAttributeNS(rel, 'id') ?? ''];
			if (!id || !/^[1-9]\d*$/.test(id) || Number(id) < 256 || Number(id) >= 2147483648
				|| slideIds.has(id) || !path) throw new RangeError();
			slideIds.add(id);
			const slide = (await read(path)).documentElement;
			if (slide.namespaceURI !== ppt || slide.localName !== 'sld') throw new RangeError();
			// The workspace slideshow cannot skip hidden slides. Omit them entirely.
			const show = slide.getAttribute('show');
			if (show !== null && !['1', 'true', 'on'].includes(show)) continue;
			const common = slide.getElementsByTagNameNS(ppt, 'cSld');
			const trees = slide.getElementsByTagNameNS(ppt, 'spTree');
			if (common.length !== 1 || common[0].parentElement !== slide ||
				trees.length !== 1 || trees[0].parentElement !== common[0]) throw new RangeError();
			const tree = trees[0];
			const paragraphs = tree.getElementsByTagNameNS('http://schemas.openxmlformats.org/drawingml/2006/main', 'p');
			if (paragraphs.length > 1024) throw new RangeError();
			// cNvPr belongs to the shape or group enclosing its non-visual properties.
			// Only explicit false values are safe to show when hidden is present.
			const hidden = new SvelteSet<Element>();
			for (const props of tree.getElementsByTagNameNS(ppt, 'cNvPr')) {
				const flag = props.getAttribute('hidden');
				if (flag === null || ['0', 'false', 'off'].includes(flag)) continue;
				const owner = props.parentElement?.parentElement;
				if (!owner || !tree.contains(owner)) throw new RangeError();
				hidden.add(owner);
			}
			const lines = Array.from(paragraphs).filter(p => {
				for (let ancestor = p.parentElement; ancestor; ancestor = ancestor.parentElement) {
					if (hidden.has(ancestor) || ancestor.localName === 'extLst' || ancestor.localName === 'AlternateContent') return false;
				}
				return true;
			}).map(p => Array.from(p.children, run => {
				if (run.namespaceURI !== p.namespaceURI) return '';
				if (run.localName === 'br') return '\n';
				if (run.localName !== 'r' && run.localName !== 'fld') return '';
				return Array.from(run.children, text =>
					text.namespaceURI === p.namespaceURI && text.localName === 't' ? text.textContent : ''
				).join('');
			}).join('')).filter(line => line.trim());
			const has = (tag: string) => slide.getElementsByTagNameNS('*', tag).length > 0;
			const transition = has('transition');
			const timing = has('timing');
			const media = has('audioFile') || has('videoFile') || has('media') || has('wavAudioFile');
			if (transition || timing || media ||
				['pic', 'graphicFrame', 'oleObj', 'control', 'AlternateContent', 'extLst'].some(has)) unsupported = true;
			slides.push({
				id, title: lines[0] ?? '', elements: lines.slice(1), layout: 'PPTX',
				transition, timing, media
			});
		}
		return { slides, objects: unsupported ? 'unsupported' : null };
	}

	const fileId = $derived(queryId('fileId'));
	const versionId = $derived(queryId('versionId'));
	const owner = $derived($sessionResolved && $user?.accountType === 'member'
		&& !$isGuestSession && $effectiveCaps.enabledApps.includes('drive') ? $user : null);
	const labels = $derived(compatibility[$locale]);
	let attempt = $state(0);
	let deck = $state.raw<Deck>();
	let errorKey = $state('');
	let detailId = $derived(deck?.slides[0]?.id ?? '');
	let previewTarget: HTMLElement | undefined;

	function registerPreview(node: HTMLElement) {
		previewTarget = node;
		// The notice has no selected slide to receive focus from View.
		if (node instanceof HTMLParagraphElement) node.tabIndex = -1;
		return () => {
			if (node instanceof HTMLParagraphElement) node.removeAttribute('tabindex');
			if (previewTarget === node) previewTarget = undefined;
		};
	}

	function focusPreview(source: Deck, baseVersionId: number) {
		if (source !== deck || source.signal.aborted || baseVersionId !== source.pin.versionId) return;
		const slide = previewTarget?.querySelector<HTMLElement>('[role="tab"][aria-selected="true"]');
		(slide ?? previewTarget)?.focus();
	}

	function refuse(): never {
		throw new OfficeApiError('invalid-input');
	}

	async function loadDeck(nodeId: number, requested: number | undefined, signal: AbortSignal) {
		try {
			const rows = await getNodesMeta([nodeId]);
			signal.throwIfAborted();
			const file = rows[0];
			if (rows.length !== 1 || file.nodeId !== nodeId || file.kind !== 'file' || file.deletedAt !== null
				|| file.traverseOnly !== false || !Number.isSafeInteger(file.spaceId) || file.spaceId < 1
				|| typeof file.name !== 'string' || !/\.pptx$/i.test(file.name)
				|| !Array.isArray(file.capabilities) || !file.capabilities.includes('download')) {
				throw new OfficeApiError('revoked');
			}
			const pin = requested ?? file.headVersionId;
			if (!pin || !Number.isSafeInteger(pin) || pin < 1) {
				errorKey = 'drive.office.noVersion';
				return;
			}
			const { contentBase64, ...version } = await openOfficeDocument(
				{ nodeId, versionId: pin, family: 'pptx' }, signal
			);
			signal.throwIfAborted();
			const preview = await previewSlides(contentBase64, signal).catch(() =>
				({ slides: [], objects: 'unreadable' as const }));
			const protection = await readProtection(version, signal);
			if (!signal.aborted) deck = { name: file.name, pin: version, ...preview, protection, signal };
		} catch (error) {
			if (signal.aborted) return;
			errorKey = error instanceof OfficeApiError && error.code === 'revoked'
				? 'drive.errors.BZ323' : editorErrorKey(error, 'drive.viewer.loadFailed');
		}
	}

	$effect.pre(() => {
		void $authGeneration;
		void attempt;
		deck = undefined;
		errorKey = '';
		if (!fileId || versionId === null || !owner) return;
		const controller = new AbortController();
		const login = mailLoginSignal();
		const revoke = () => {
			controller.abort();
			deck = undefined;
			errorKey = 'drive.errors.BZ323';
		};
		if (login.aborted) return revoke();
		login.addEventListener('abort', revoke, { once: true });
		void loadDeck(fileId, versionId, controller.signal);
		return () => {
			login.removeEventListener('abort', revoke);
			controller.abort();
		};
	});

	async function exportPdf(source: Deck, baseVersionId: number) {
		if (source !== deck || source.signal.aborted || source.pin.versionId !== baseVersionId || !owner) refuse();
		try {
			const pdf = await exportOfficePdf(source.pin, source.signal);
			source.signal.throwIfAborted();
			downloadBlob(new Blob([bytesOf(pdf.pdfBase64)], { type: 'application/pdf' }),
				source.name.replace(/\.pptx$/i, '.pdf'));
		} catch (error) {
			if (source === deck && error instanceof OfficeApiError && error.code === 'revoked') {
				deck = undefined;
				errorKey = 'drive.errors.BZ323';
			}
			throw error;
		}
	}
</script>

<h1 class="sr-only">{t('drive.office.pptx')}</h1>
{#if !fileId || versionId === null}
	<p class="notice" role="alert">{t('drive.errors.BZ322')}</p>
{:else if !owner && $sessionResolved}
	<p class="notice" role="alert">{t('drive.errors.BZ323')}</p>
{:else if errorKey}
	<div class="notice">
		<p role="alert">{t(errorKey)}</p>
		{#if errorKey !== 'drive.errors.BZ323'}
			<Button variant="secondary" onclick={() => attempt++}>{t('common.retry')}</Button>
		{/if}
	</div>
{:else if deck && owner}
	{@const source = deck}
	{@const slides = source.slides}
	{@const block = overwriteBlock($locale, source.protection, source.objects)}
	<OfficeWorkspaceShell title={source.name} family="presentation" baseVersionId={source.pin.versionId}
		readOnly revoked={false} onExport={pin => exportPdf(source, pin)}>
		{#snippet preview()}
			{#if editEntryA11yEnabled === true}
				<DocEditEntryA11y
					featureEnabled={editEntryA11yEnabled}
					entry={{
						app: 'SlideSet', title: source.name,
						baseVersionId: source.pin.versionId, admission: 'ReadOnly'
					}}
					locale={$locale}
					onAction={(action, baseVersionId) => {
						if (action === 'view') focusPreview(source, baseVersionId);
					}}
				/>
			{/if}
			<div role="status" class="compatibility">
				<Badge dot variant="warning" label="MS Compatibility" />
				{#if block}<strong>{block}</strong>{/if}
				<span>{labels.presenter}</span>
				<span>{slides.some(slide => slide.transition) ? labels.transitions : labels.fidelity}</span>
			</div>
			{#if slides.length}
				{@const item = slides.find(slide => slide.id === detailId)}
				<div class="preview" {@attach editEntryA11yEnabled === true ? registerPreview : undefined}>
					<PptxSlideWorkspace title={t('compose.plainTextOnly')} initialSlides={slides} readOnly />
					<details>
						<summary>{t('drive.history.tab.details')}</summary>
						<Select label={t('drive.office.pptx')} bind:value={detailId}
							options={slides.map((slide, i) => ({ value: slide.id, label: `${i + 1}. ${slide.title}` }))} />
						{#if item}
							{#if item.transition}
								<p>{labels.fidelity}</p>
							{:else}
								<PptxTransitionInspector slideId={item.id} readOnly onSave={refuse} />
							{/if}
							{#if item.timing}
								<p>{t('meet.presentation.warningAnimation')}</p>
							{:else}
								<PptxAnimationTimeline steps={[]} targets={[]} readOnly />
							{/if}
							{#if item.media}
								<p>{t('meet.presentation.warningMedia')}</p>
							{:else}
								<PptxMediaNarrationPanel slideId={Number(item.id)} clips={[]} readOnly
									onSave={refuse} onRecord={refuse} onExport={refuse} />
							{/if}
						{/if}
						<PptxPresenterConsole displayMode="single-screen" elapsedSeconds={0} readOnly
							slides={slides.map(slide => ({ id: slide.id, lines: [slide.title, ...slide.elements] }))} />
					</details>
				</div>
			{:else}
				<p class="notice" role="status" {@attach editEntryA11yEnabled === true ? registerPreview : undefined}>
					{t('drive.viewer.previewUnsupported')}
				</p>
			{/if}
		{/snippet}
	</OfficeWorkspaceShell>
{:else}
	<p class="notice" role="status" aria-busy="true">{t('common.loading')}</p>
{/if}

<style>
	.compatibility {
		display: flex;
		align-items: center;
		flex-wrap: wrap;
		gap: var(--space-2);
		padding: var(--space-3);
		background: var(--warning-bg);
		color: var(--warning-fg);
		overflow-wrap: anywhere;
	}
	.notice, .preview {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-3);
		padding: var(--space-4);
		color: var(--text-primary);
		font-size: var(--text-sm);
	}
	.notice {
		justify-items: start;
	}
	details {
		padding: var(--space-3);
		background: var(--surface-card);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
	}
	summary {
		padding-block: var(--space-3);
		cursor: pointer;
		font-weight: var(--weight-semibold);
	}
	summary:focus-visible {
		box-shadow: var(--focus-ring);
	}

	@media (forced-colors: active) {
		summary:focus-visible { outline: 2px solid Highlight; }
		details { border-color: CanvasText; }
	}
</style>
