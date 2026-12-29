<svelte:options runes={true} />

<script lang="ts">
	import { SvelteDate } from 'svelte/reactivity';
	import { page } from '$app/state';
	import DocEditEntryA11y from '$lib/components/office/edit-entry-a11y/DocEditEntryA11y.svelte';
	import OfficeWorkspaceShell from '$lib/components/office/OfficeWorkspaceShell.svelte';
	import DocxEditorWorkspace from '$lib/components/office/DocxEditorWorkspace.svelte';
	import DocxOutlineTocPanel from '$lib/components/office/DocxOutlineTocPanel.svelte';
	import DocxReviewPane, { type DocxReviewItem } from '$lib/components/office/DocxReviewPane.svelte';
	import DocxReferencesDrawer from '$lib/components/office/DocxReferencesDrawer.svelte';
	import DocxPrintPdfDialog, { type DocxOutputOptions } from '$lib/components/office/DocxPrintPdfDialog.svelte';
	import DocxMailMergeWizard from '$lib/components/office/DocxMailMergeWizard.svelte';
	import { Badge, Button } from '$lib/components/ui';
	import { getNodesMeta, listVersions } from '$lib/drive/api';
	import { locale, t } from '$lib/i18n';
	import { mailLoginSignal } from '$lib/offline/mailLogin';
	import type { DocxBlock } from '$lib/office/docxEditorStore.svelte';
	import {
		exportOfficePdf, OfficeApiError, openOfficeDocument, saveOfficeVersion, type OfficeVersion
	} from '$lib/office/nativeOfficeApi';
	import { authGeneration, user } from '$lib/stores/auth';
	import { discoveryRevision, effectiveCaps, isGuestSession, sessionResolved } from '$lib/stores/session';
	import { downloadBlob } from '$lib/utils/downloadBlob';
	import { isDriveRevocation, validPart, validPartHeader } from '../compatibility';
	import {
		inspectedParts, supportsWordPackage, versionProtection, word, wordLabels, type WordParts
	} from './wordCompatibility';

	let { data }: { data?: { editEntryA11yEnabled?: unknown } } = $props();
	const editEntryA11yEnabled = $derived(data?.editEntryA11yEnabled === true);
	const fileId = $derived.by(() => {
		const ids = page.url.searchParams.getAll('fileId');
		if (ids.length !== 1 || !/^[1-9]\d*$/.test(ids[0])) return null;
		const id = Number(ids[0]);
		return Number.isSafeInteger(id) ? id : null;
	});
	const allowed = $derived($sessionResolved && $user?.accountType === 'member'
		&& !$isGuestSession && $effectiveCaps.enabledApps.includes('drive'));
	const labels = $derived(wordLabels[$locale]);
	const maxPackage = 32 * 1024 * 1024;

	function unavailable(): never {
		throw new OfficeApiError('invalid-input');
	}

	function decodeBytes(content: string) {
		const binary = atob(content);
		const bytes = new Uint8Array(binary.length);
		for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
		return bytes;
	}

	// Read only bounded XML for the text preview and compatibility warnings.
	// Never serialize the lossy preview back into a document.
	async function readParts(content: string, signal: AbortSignal) {
		if (content.length > 4 * Math.ceil(maxPackage / 3)) unavailable();
		const bytes = decodeBytes(content);
		const view = new DataView(bytes.buffer);
		const u16 = (at: number) => view.getUint16(at, true);
		const u32 = (at: number) => view.getUint32(at, true);
		const end = bytes.length - 22;
		if (bytes.length > maxPackage || end < 0 || u32(end) !== 0x06054b50 || u16(end + 10) > 512
			|| u32(end + 4) !== 0 || u16(end + 8) !== u16(end + 10) || u16(end + 20) !== 0) unavailable();
		const decoder = new TextDecoder('utf-8', { fatal: true });
		const parts: WordParts = {};
		const names: string[] = [];
		const directory = u32(end + 16);
		if (directory + u32(end + 12) !== end) unavailable();
		let offset = directory;
		let expanded = 0;
		for (let i = 0; i < u16(end + 10); i++) {
			signal.throwIfAborted();
			const entry = offset;
			if (u32(entry) !== 0x02014b50) unavailable();
			const name = decoder.decode(bytes.subarray(entry + 46, entry + 46 + u16(entry + 28)));
			offset += 46 + u16(entry + 28) + u16(entry + 30) + u16(entry + 32);
			if (offset > end) unavailable();
			if (!name || names.includes(name)) unavailable();
			names.push(name);
			if (!inspectedParts.includes(name)) continue;
			const local = u32(entry + 42);
			const method = u16(entry + 10);
			const length = u32(entry + 24);
			expanded += length;
			const start = local + 30 + u16(local + 26) + u16(local + 28);
			const stop = start + u32(entry + 20);
			if (expanded > maxPackage || !validPartHeader(view, entry, local, stop, directory)
				|| length > 8 * 1024 * 1024 || (method !== 0 && method !== 8)
				|| decoder.decode(bytes.subarray(local + 30, local + 30 + u16(local + 26))) !== name) unavailable();
			let data = bytes.subarray(start, stop);
			if (method === 8) {
				const reader = new Response(data).body!.pipeThrough(new DecompressionStream('deflate-raw'), { signal }).getReader();
				data = new Uint8Array(length);
				let written = 0;
				try {
					for (;;) {
						const chunk = await reader.read();
						if (chunk.done) break;
						data.set(chunk.value, written);
						written += chunk.value.length;
					}
				} finally {
					await reader.cancel();
				}
				if (written !== length) unavailable();
			}
			if (data.length !== length || !validPart(data, u32(entry + 16))) unavailable();
			const xml = decoder.decode(data);
			if (/<!DOCTYPE/i.test(xml)) unavailable();
			const part = new DOMParser().parseFromString(xml, 'application/xml');
			if (part.querySelector('parsererror')) unavailable();
			parts[name] = part;
		}
		if (offset !== end) unavailable();
		return { parts, supported: supportsWordPackage(parts, names) };
	}

	function preview(parts: WordParts) {
		// Compatibility has already checked the original markup. The preview cannot select an alternate branch.
		const mc = 'http://schemas.openxmlformats.org/markup-compatibility/2006';
		for (const part of Object.values(parts)) {
			if (!part) continue;
			for (const alternate of Array.from(part.getElementsByTagNameNS(mc, 'AlternateContent'))) alternate.remove();
			for (const vanish of Array.from(part.getElementsByTagNameNS(word, 'vanish'))) {
				if (['0', 'false', 'off'].includes(vanish.getAttributeNS(word, 'val') ?? '')) continue;
				const props = vanish.parentElement;
				const run = props?.parentElement;
				if (props?.namespaceURI === word && props.localName === 'rPr' &&
					run?.namespaceURI === word && run.localName === 'r') run.remove();
			}
		}
		const root = parts['word/document.xml']?.documentElement;
		const body = root?.getElementsByTagNameNS(word, 'body')[0];
		if (!body || body.parentElement !== root || root?.namespaceURI !== word || root.localName !== 'document') unavailable();
		const elements = (root: Element | XMLDocument, tag: string) =>
			Array.from(root.getElementsByTagNameNS(word, tag));
		function runText(run: Element, tag = 't') {
			return Array.from(run.children, item => {
				if (item.namespaceURI !== word) return '';
				if (item.localName === 'tab') return '\t';
				if (item.localName === 'br' || item.localName === 'cr') return '\n';
				return item.localName === tag ? item.textContent : '';
			}).join('');
		}
		function textOf(root: Element, tag = 't') {
			let text = '';
			for (const node of elements(root, '*')) {
				if (node.localName === 'p' && text) text += '\n';
				if (node.localName === 'r') text += runText(node, tag);
			}
			return text;
		}
		const headings = [];
		const blocks: DocxBlock[] = [];
		let pageNumber = 1;
		for (const paragraph of elements(body, 'p')) {
			const style = elements(paragraph, 'pStyle')[0]?.getAttributeNS(word, 'val');
			const level = Number(/^Heading([1-9])$/i.exec(style ?? '')?.[1]);
			const runs = elements(paragraph, 'r').map(run => ({
				text: runText(run),
				bold: !!elements(run, 'b').length, italic: !!elements(run, 'i').length,
				underline: !!elements(run, 'u').length
			}));
			const text = runs.map(run => run.text).join('');
			if (level && text.trim()) headings.push({ paragraph: blocks.length, level, text, page_number: pageNumber });
			blocks.push({ kind: level ? 'heading' : 'paragraph', runs });
			pageNumber += elements(paragraph, 'lastRenderedPageBreak').length
				|| elements(paragraph, 'br').filter(br => br.getAttributeNS(word, 'type') === 'page').length;
		}
		const items: DocxReviewItem[] = [];
		const comments = parts['word/comments.xml'];
		const revisions = elements(body, '*').filter(node => node.localName === 'ins' || node.localName === 'del');
		for (const node of revisions.concat(comments ? elements(comments, 'comment') : [])) {
			const author = node.getAttributeNS(word, 'author');
			const date = node.getAttributeNS(word, 'date');
			if (!author || !date || !Number.isFinite(Date.parse(date))) continue;
			const attribution = { id: items.length, author, timestampUtc: new SvelteDate(date).toISOString() };
			if (node.localName === 'comment') {
				items.push({ ...attribution, kind: 'comment', body: textOf(node), replies: [], resolved: false });
			} else if (node.localName === 'del') {
				items.push({ ...attribution, kind: 'deletion', text: textOf(node, 'delText') });
			} else items.push({ ...attribution, kind: 'insertion', text: textOf(node) });
		}
		const notes = (['footnote', 'endnote'] as const).flatMap(kind => {
			const part = parts[`word/${kind}s.xml`];
			return part ? elements(part, kind).filter(n => (n.getAttributeNS(word, 'type') ?? 'normal') === 'normal')
				.map((node, id) => ({ kind, id, number: id + 1, text: textOf(node) })) : [];
		});
		const pageCount = Number(parts['docProps/app.xml']?.getElementsByTagNameNS('*', 'Pages')[0]?.textContent);
		return { sections: [{ title: '', blocks }], items, headings, notes, pageCount };
	}

	interface Workspace {
		name: string;
		spaceId: number;
		version: OfficeVersion;
		canModify: boolean;
		supported: boolean;
		protection: ReturnType<typeof versionProtection>;
		lifetime: AbortController;
		signal: AbortSignal;
		report: ReturnType<typeof preview>;
	}

	function canUpload(current: Workspace) {
		return current.canModify && current.supported && current.protection === 'clear'
			&& !current.signal.aborted && allowed && current.version.nodeId === fileId;
	}

	let workspace = $state.raw<Workspace>();
	let failure = $state<'load' | 'revoked' | 'conflict'>();
	let retry = $state(0);
	let dialog = $state<'references' | 'print' | 'merge'>();
	let replacement = $state<File>();
	let saving = $state(false);
	let savedVersion = $state<number>();
	let editor = $state<HTMLDivElement>();

	function enableViewFocus(node: HTMLDivElement) {
		// View falls back to this container when the preview has no current paragraph.
		node.tabIndex = -1;
		return () => node.removeAttribute('tabindex');
	}

	function refuse(error: unknown) {
		workspace?.lifetime.abort();
		workspace = undefined;
		replacement = undefined;
		savedVersion = undefined;
		failure = isDriveRevocation(error) ? 'revoked'
			: error instanceof OfficeApiError && error.code === 'conflict' ? 'conflict' : 'load';
	}

	async function driveHead(nodeId: number, signal: AbortSignal) {
		const rows = await getNodesMeta([nodeId]);
		signal.throwIfAborted();
		const meta = rows[0];
		if (rows.length !== 1 || meta.nodeId !== nodeId || meta.kind !== 'file' || meta.deletedAt !== null
			|| !Number.isSafeInteger(meta.spaceId) || meta.spaceId < 1
			|| meta.traverseOnly !== false || !Array.isArray(meta.capabilities) || !meta.capabilities.includes('download')
			|| typeof meta.name !== 'string' || !/\.docx$/i.test(meta.name)
			|| !meta.headVersionId || !Number.isSafeInteger(meta.headVersionId)
			|| meta.headVersionId < 1) unavailable();
		return { name: meta.name, spaceId: meta.spaceId, versionId: meta.headVersionId,
			canModify: meta.capabilities.includes('modify_content') };
	}

	async function load(nodeId: number, lifetime: AbortController) {
		const { signal } = lifetime;
		try {
			const { name, spaceId, versionId, canModify } = await driveHead(nodeId, signal);
			signal.throwIfAborted();
			const target = { family: 'docx' as const, nodeId, versionId };
			const [opened, versions] = await Promise.all([openOfficeDocument(target, signal), listVersions(nodeId)]);
			signal.throwIfAborted();
			const { parts, supported } = await readParts(opened.contentBase64, signal);
			signal.throwIfAborted();
			workspace = {
				name, spaceId, version: { ...target, versionToken: opened.versionToken },
				canModify, supported, protection: versionProtection(versions, versionId), lifetime, signal, report: preview(parts)
			};
		} catch (error) {
			if (!signal.aborted) refuse(error);
		}
	}

	$effect(() => {
		// A receipt belongs only to this file and login, even on same-route navigation.
		void fileId;
		void allowed;
		void $authGeneration;
		void $discoveryRevision;
		savedVersion = undefined;
	});

	$effect(() => {
		void retry;
		void $authGeneration;
		void $discoveryRevision;
		workspace = undefined;
		failure = undefined;
		dialog = undefined;
		replacement = undefined;
		saving = false;
		if (!fileId || !allowed) return;
		const lifetime = new AbortController();
		const login = mailLoginSignal();
		function revoke() {
			lifetime.abort();
			refuse(new OfficeApiError('revoked'));
		}
		if (login.aborted) return revoke();
		login.addEventListener('abort', revoke, { once: true });
		void load(fileId, lifetime);
		return () => {
			login.removeEventListener('abort', revoke);
			lifetime.abort();
		};
	});

	$effect(() => {
		if (!replacement) return;
		function warn(event: BeforeUnloadEvent) {
			event.preventDefault();
			event.returnValue = true;
		}
		window.addEventListener('beforeunload', warn);
		return () => window.removeEventListener('beforeunload', warn);
	});

	function closeDialog() {
		dialog = undefined;
	}

	async function save(current: Workspace, file: File) {
		if (saving || workspace !== current || !canUpload(current) || !/\.docx$/i.test(file.name)
			|| !file.size || file.size > maxPackage) unavailable();
		saving = true;
		try {
			const contentBase64 = await new Promise<string>((resolve, reject) => {
				const reader = new FileReader();
				reader.onload = () => resolve(String(reader.result).split(',')[1]);
				reader.onerror = () => reject(reader.error);
				reader.readAsDataURL(file);
			});
			current.signal.throwIfAborted();
			const { nodeId, family, versionId, versionToken } = current.version;
			// Protection can change without advancing the head or rotating the version token.
			const [head, versions] = await Promise.all([driveHead(nodeId, current.signal), listVersions(nodeId)])
				.catch((error: unknown) => {
					if (!current.signal.aborted && workspace === current) refuse(error);
					throw error;
				});
			current.signal.throwIfAborted();
			if (workspace !== current || !canUpload(current) || replacement !== file) unavailable();
			if (head.spaceId !== current.spaceId || !head.canModify) throw new OfficeApiError('revoked');
			if (head.versionId !== versionId) throw new OfficeApiError('conflict');
			const protection = versionProtection(versions, versionId);
			if (protection !== 'clear') {
				replacement = undefined;
				workspace = { ...current, protection };
				unavailable();
			}
			const receipt = await saveOfficeVersion({ nodeId, family, baseVersionId: versionId, versionToken, contentBase64 }, current.signal);
			current.signal.throwIfAborted();
			savedVersion = receipt.versionId;
			retry++;
		} catch (error) {
			if (!current.signal.aborted && workspace === current && error instanceof OfficeApiError
				&& (error.code === 'revoked' || error.code === 'conflict')) refuse(error);
			throw error;
		} finally {
			if (!current.signal.aborted) saving = false;
		}
	}

	async function pdf(current: Workspace, signal: AbortSignal) {
		try {
			const result = await exportOfficePdf(current.version, signal);
			signal.throwIfAborted();
			return new Blob([decodeBytes(result.pdfBase64)], { type: 'application/pdf' });
		} catch (error) {
			if (!signal.aborted && !current.signal.aborted && error instanceof OfficeApiError && error.code === 'revoked') {
				refuse(error);
			}
			throw error;
		}
	}

	function openPrintViewer() {
		// Reserve the tab during the click, before waiting for the export.
		let viewer: Window | null = null;
		try {
			viewer = window.open('', '_blank');
			if (viewer) viewer.opener = null;
			return viewer;
		} catch {
			viewer?.close();
			return null;
		}
	}

	function showPdf(viewer: Window, blob: Blob, signal: AbortSignal) {
		const url = URL.createObjectURL(blob);
		// Navigation replaces the blank window's load listeners. Some native PDF
		// viewers also deny document access, so leave the PDF open for manual print.
		let pendingPrint = true;
		const poll = window.setInterval(() => {
			if (viewer.closed) return release();
			if (!pendingPrint) return;
			try {
				const doc = viewer.document;
				if (doc.URL !== url || doc.readyState !== 'complete') return;
				pendingPrint = false;
				if (typeof viewer.print === 'function') viewer.print();
			} catch {
				pendingPrint = false;
			}
		}, 500);
		const timeout = window.setTimeout(release, 60_000);
		function release() {
			window.clearInterval(poll);
			window.clearTimeout(timeout);
			signal.removeEventListener('abort', release);
			URL.revokeObjectURL(url);
		}
		signal.addEventListener('abort', release, { once: true });
		try {
			viewer.location.replace(url);
			return true;
		} catch {
			release();
			viewer.close();
			return false;
		}
	}

	async function output(current: Workspace, options: DocxOutputOptions, cancel: AbortSignal, print: boolean) {
		// This endpoint can only render the complete saved version with its original layout.
		if (options.pages !== 'all' || options.markup !== 'cleanCopy' || options.paperSize !== 'A4'
			|| options.orientation !== 'portrait' || options.marginPreset !== 'normal'
			|| !options.includeHeader || !options.includeFooter) unavailable();
		const signal = AbortSignal.any([current.signal, cancel]);
		signal.throwIfAborted();
		const viewer = print ? openPrintViewer() : null;
		const close = () => viewer?.close();
		signal.addEventListener('abort', close, { once: true });
		try {
			const blob = await pdf(current, signal);
			signal.throwIfAborted();
			if (viewer) {
				if (viewer.closed) return;
				// The dialog can abort its request on dismissal after a successful
				// handoff. The open PDF belongs to the workspace from here on.
				if (showPdf(viewer, blob, current.signal)) return;
			}
			downloadBlob(blob, current.name.replace(/\.docx$/i, '.pdf'));
		} catch (error) {
			if (!signal.aborted) close();
			throw error;
		} finally {
			signal.removeEventListener('abort', close);
		}
	}
</script>

<h1 class="sr-only">{t('drive.office.docx')}</h1>

{#if !fileId || failure || ($sessionResolved && !allowed)}
	<div class="message">
		<p role="alert">
			{#if !fileId}{t('drive.errors.BZ322')}
			{:else if !allowed || failure === 'revoked'}{t('drive.errors.BZ323')}
			{:else if failure === 'conflict'}{t('drive.office.conflict')}
			{:else}{t('drive.viewer.loadFailed')}{/if}
		</p>
		{#if fileId && allowed && failure !== 'revoked'}
			<Button onclick={() => retry++}>{t('common.retry')}</Button>
		{/if}
		<a href="/drive">{t('app.drive')}</a>
	</div>
{:else if !workspace || workspace.version.nodeId !== fileId || !allowed}
	<p class="message" role="status" aria-busy="true">{t('common.loading')}</p>
{:else}
	{@const current = workspace}
	{@const report = current.report}
	{@const file = replacement}
	{@const upload = canUpload(current)}
	{#snippet content()}
		{#if editEntryA11yEnabled}
			<!-- Replacement uploads never make the text preview editable. -->
			<DocEditEntryA11y
				featureEnabled={editEntryA11yEnabled}
				entry={{ app: 'WordSet', title: current.name, baseVersionId: current.version.versionId, admission: 'ReadOnly' }}
				locale={$locale}
				onAction={(action, baseVersionId) => {
					if (action !== 'view' || baseVersionId !== current.version.versionId || current.signal.aborted) return;
					(editor?.querySelector<HTMLButtonElement>('[data-current]') ?? editor)?.focus();
				}} />
		{/if}
		<div class="compatibility" lang={$locale}>
			<strong>{labels.mode}</strong>
			<Badge dot variant="info" label={labels.macros} />
		</div>
		{#if !current.supported || current.protection !== 'clear'}
			<div class="warning" role="alert" lang={$locale}>
				{#if !current.supported}<p>{labels.unsupported}</p>{/if}
				{#if current.protection !== 'clear'}<p>{labels[current.protection]}</p>{/if}
			</div>
		{/if}
		<div class="tools">
			<Button variant="secondary" aria-haspopup="dialog" onclick={() => dialog = 'references'}>
				{t('contacts.notes')} · {t('settings.migration_receipt.sources_label')}
			</Button>
			<Button variant="secondary" aria-haspopup="dialog" onclick={() => dialog = 'print'}>{t('triage.print')}</Button>
			<Button variant="secondary" aria-haspopup="dialog" onclick={() => dialog = 'merge'}>{t('compose.confirm_recipients')}</Button>
			{#if upload}
				<label>
					{t('drive.office.upload')}
					<input type="file" accept=".docx" disabled={saving} onchange={event => {
						if (saving) return;
						savedVersion = undefined;
						replacement = event.currentTarget.files?.[0];
					}} />
				</label>
			{/if}
			{#if savedVersion === current.version.versionId}
				<span role="status">{t('drive.office.saved')}</span>
			{/if}
		</div>
		<div class="panes">
			<DocxOutlineTocPanel headings={report.headings} readOnly
				onJump={index => editor?.querySelectorAll<HTMLButtonElement>('[data-block]')[index]?.click()} />
			<div bind:this={editor} {@attach editEntryA11yEnabled ? enableViewFocus : undefined}>
				{#if report.sections[0].blocks.length}
					<DocxEditorWorkspace
						document={{ nodeId: fileId, versionId: current.version.versionId, name: current.name, sections: report.sections }}
						admission={{ mode: 'read-only', reasons: [t('drive.access.capability.preview')] }}
						onSave={unavailable} />
				{:else}
					<p>{t('drive.viewer.previewUnsupported')}</p>
				{/if}
			</div>
			<DocxReviewPane items={report.items} canReview={false} />
		</div>
	{/snippet}
	<!-- A newly protected pin has no pending save or uncertain submission to report. -->
	{#key current.protection}
		<OfficeWorkspaceShell family="word" title={current.name} baseVersionId={current.version.versionId}
			revoked={false} readOnly={!upload} preview={content} children={content}
			onSave={upload && file ? () => save(current, file) : undefined}
			onExport={async () => {
				const blob = await pdf(current, current.signal);
				current.signal.throwIfAborted();
				downloadBlob(blob, current.name.replace(/\.docx$/i, '.pdf'));
			}} />
	{/key}
	{#if dialog === 'references'}
		<DocxReferencesDrawer notes={report.notes} readOnly onClose={closeDialog} />
	{:else if dialog === 'print'}
		<DocxPrintPdfDialog pageCount={report.pageCount} onClose={closeDialog}
			onPrint={(options, signal) => output(current, options, signal, true)}
			onExportPdf={(options, signal) => output(current, options, signal, false)} />
	{:else if dialog === 'merge'}
		<DocxMailMergeWizard sources={[]} placeholders={[]} readOnly onClose={closeDialog}
			onPrepare={unavailable} onConfirm={unavailable} onDispatch={unavailable} onControl={unavailable} />
	{/if}
{/if}

<style>
	.message, .tools, .compatibility {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-3);
		padding: var(--space-3) var(--space-4);
		background: var(--surface-card);
		color: var(--text-primary);
		font-size: var(--text-sm);
	}
	.compatibility, .warning {
		overflow-wrap: anywhere;
		border-bottom: 1px solid var(--border-default);
	}
	.compatibility :global(.badge) {
		height: auto;
		max-inline-size: 100%;
		white-space: normal;
		font-size: var(--text-sm);
	}
	.warning {
		padding: var(--space-2) var(--space-4);
		color: var(--warning-fg);
		background: var(--warning-bg);
	}
	.warning p { margin: 0; }

	@media (forced-colors: active) {
		.compatibility, .warning { border-bottom-color: CanvasText; }
	}
	.tools input {
		display: block;
		max-inline-size: 100%;
	}
	.panes {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		align-items: start;
		gap: var(--space-3);
		padding: var(--space-3);
	}

	@media (width >= 1280px) {
		.panes {
			grid-template-columns: minmax(0, 1fr) minmax(0, 3fr) minmax(0, 1fr);
		}
	}
</style>
