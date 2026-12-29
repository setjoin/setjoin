<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	// The refusal subset of office_docx::exchange::Finding, one entry per kind.
	const kinds = ['Vba', 'ActiveX', 'EmbeddedObject', 'ExternalTemplate'] as const;
	export type DocxMacroFinding = typeof kinds[number];
	export interface DocxMacroScan {
		documentName: string;
		findings: readonly DocxMacroFinding[];
		safePreviewAvailable: boolean;
	}

	function readScan(scan: DocxMacroScan | null) {
		if (!scan || typeof scan !== 'object' || Array.isArray(scan) || !Object.hasOwn(scan, 'documentName') ||
			!Object.hasOwn(scan, 'findings') || !Object.hasOwn(scan, 'safePreviewAvailable')) return null;
		const { documentName, findings, safePreviewAvailable } = scan;
		if (typeof safePreviewAvailable !== 'boolean') return null;
		// Bound the display label before processing it. Never display paths or relationship targets.
		if (typeof documentName !== 'string' || documentName.length > 512) return null;
		const name = documentName.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').trim();
		if (!name || /[\\/:]/.test(name)) return null;
		if (!Array.isArray(findings) || !findings.length || findings.length > kinds.length) return null;
		for (let i = 0; i < findings.length; i++) if (!Object.hasOwn(findings, i)) return null;
		const blocked = kinds.filter(kind => findings.includes(kind));
		// Unknown, duplicate or missing entries invalidate the entire report.
		if (blocked.length !== findings.length) return null;
		return { name, blocked, safePreviewAvailable };
	}

	const en = {
		title: 'Word document security',
		blocked: 'Blocked content',
		Vba: 'VBA macro', ActiveX: 'ActiveX control', EmbeddedObject: 'OLE package',
		ExternalTemplate: 'External attached template',
		unavailable: 'Security scan unavailable. You can’t preview this document.',
		readOnly: 'You can preview the document in read-only mode. Blocked content stays inactive.',
		noPreview: 'A safe preview is unavailable. Ask the sender for a copy without the blocked content.',
		preview: 'Open read-only preview', pending: 'Opening preview…', opened: 'Read-only preview opened.',
		failed: 'Could not open the preview. Please try again.'
	};
	const copy = {
		en,
		zh: {
			title: 'Word 文档安全性',
			blocked: '已阻止的内容',
			Vba: 'VBA 宏', ActiveX: 'ActiveX 控件', EmbeddedObject: 'OLE 程序包',
			ExternalTemplate: '外部附加模板',
			unavailable: '安全扫描暂不可用，您无法预览此文档。',
			readOnly: '您可以只读方式预览文档。已阻止的内容将保持停用状态。',
			noPreview: '安全预览暂不可用。请您向发件人索取不含上述内容的副本。',
			preview: '打开只读预览', pending: '正在打开预览…', opened: '已打开只读预览。',
			failed: '无法打开预览。请您重试。'
		},
		de: {
			title: 'Sicherheit des Word-Dokuments',
			blocked: 'Blockierte Inhalte',
			Vba: 'VBA-Makro', ActiveX: 'ActiveX-Steuerelement', EmbeddedObject: 'OLE-Paket',
			ExternalTemplate: 'Externe verknüpfte Dokumentvorlage',
			unavailable: 'Die Sicherheitsprüfung ist nicht verfügbar. Sie können das Dokument nicht in der Vorschau öffnen.',
			readOnly: 'Sie können das Dokument in der schreibgeschützten Vorschau öffnen. Blockierte Inhalte bleiben inaktiv.',
			noPreview: 'Eine sichere Vorschau ist nicht verfügbar. Bitten Sie den Absender um eine Kopie ohne die blockierten Inhalte.',
			preview: 'Schreibgeschützte Vorschau öffnen', pending: 'Vorschau wird geöffnet…',
			opened: 'Schreibgeschützte Vorschau geöffnet.',
			failed: 'Die Vorschau konnte nicht geöffnet werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import { Button } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { scan, onPreview }: {
		scan: DocxMacroScan | null;
		/** The owner opens only the sanitized, read-only rendition for this scan. */
		onPreview?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const labels = $derived(copy[$locale]);
	const report = $derived(readScan(scan));
	let heading: HTMLHeadingElement;

	// Each report and handler pair owns its own results, including late completions.
	function previewState() {
		const state = $state<{ result: 'idle' | 'pending' | 'opened' | 'failed' }>({ result: 'idle' });
		return state;
	}
	const preview = $derived(report?.safePreviewAvailable && typeof onPreview === 'function' ? previewState() : null);
	const canPreview = $derived(preview !== null);
	const pending = $derived(preview?.result === 'pending');

	$effect.pre(() => {
		if (!canPreview && document.activeElement?.id === uid + '-preview') heading.focus();
	});

	async function openPreview() {
		const current = preview;
		if (!current || pending || !onPreview) return;
		current.result = 'pending';
		try {
			await onPreview();
			current.result = 'opened';
		} catch {
			current.result = 'failed';
		}
	}
</script>

<section class="security" lang={$locale} aria-labelledby="{uid}-title">
	<h2 bind:this={heading} id="{uid}-title" tabindex="-1">{labels.title}</h2>
	<div role="alert" aria-atomic="true">
		{#if report}
			<p class="name"><bdi dir="auto">{report.name}</bdi></p>
			<p class="warning" id="{uid}-blocked">{labels.blocked}</p>
			<ul aria-labelledby="{uid}-blocked">
				{#each report.blocked as kind (kind)}
					<li>{labels[kind]}</li>
				{/each}
			</ul>
		{:else}
			<p class="warning">{labels.unavailable}</p>
		{/if}
	</div>
	{#if report}
		<p id="{uid}-hint">{canPreview ? labels.readOnly : labels.noPreview}</p>
	{/if}
	<!-- Keep keyboard focus on the action while the owner opens the preview. -->
	<div class="action">
		<Button id="{uid}-preview" disabled={!canPreview} aria-disabled={pending || !canPreview}
			aria-describedby={report ? uid + '-hint' : undefined} aria-busy={pending}
			onclick={() => void openPreview()}>
			{labels.preview}
		</Button>
		<p role="status" aria-live="polite" aria-atomic="true">
			{#if pending}{labels.pending}
			{:else if preview?.result === 'opened'}{labels.opened}{/if}
		</p>
		{#if preview?.result === 'failed'}
			<p role="alert">{labels.failed}</p>
		{/if}
	</div>
</section>

<style>
	.security {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-3);
		min-width: 0;
		padding: var(--space-4);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		background: var(--surface-card);
		color: var(--text-primary);
		font-size: var(--text-sm);
		overflow-wrap: anywhere;
	}
	h2, p, ul { margin: 0; }
	h2 { font-size: var(--text-lg); }
	.name { margin-bottom: var(--space-3); font-size: var(--text-md); }
	.warning {
		display: flex;
		align-items: baseline;
		gap: var(--space-2);
		font-weight: var(--weight-semibold);
	}
	.warning::before {
		content: "";
		flex: none;
		width: var(--badge-dot-size);
		height: var(--badge-dot-size);
		border-radius: var(--radius-full);
		background: var(--warning-solid);
	}
	ul { padding-inline-start: var(--space-6); }
	li { margin-block-start: var(--space-1); }
	.security > p, .action { color: var(--text-secondary); }
	.action p:not(:empty) { margin-top: var(--space-2); }
	.action [role="alert"] { color: var(--danger-fg); }
	.security :global(button.sj-btn) {
		max-width: 100%;
		min-height: var(--control-height);
		height: auto;
		white-space: normal;
		overflow-wrap: anywhere;
	}
	.security :global(button.sj-btn[aria-busy="true"]) { cursor: progress; }

	@media (pointer: coarse), (max-width: 767px) {
		.security :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		h2:focus-visible, .security :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.security, .security :global(button.sj-btn) { border: 1px solid ButtonBorder; }
		.warning::before { border: 1px solid CanvasText; }
		.security :global(button.sj-btn[aria-disabled="true"]) {
			forced-color-adjust: auto;
			color: GrayText;
			background: ButtonFace;
			border-color: GrayText;
			opacity: 1;
		}
		h2:focus-visible, .security :global(button.sj-btn:focus-visible) {
			outline: 2px solid Highlight;
			outline-offset: 2px;
			box-shadow: none;
		}
	}
</style>
