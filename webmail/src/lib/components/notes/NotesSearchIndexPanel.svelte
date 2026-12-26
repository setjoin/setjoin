<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	/** Parent-supplied aggregates only. Pass null when access or redaction is unconfirmed. */
	export interface NotesSearchIndexStatus {
		indexedPages: number;
		skippedLockedSections: number;
		redactedEmailSnippets: number;
	}
	const fields = ['indexedPages', 'skippedLockedSections', 'redactedEmailSnippets'] as const;

	function readCounts(status: NotesSearchIndexStatus | null) {
		if (!status || typeof status !== 'object' || Array.isArray(status)) return null;
		// Never enumerate the source or retain page, section or EmailReference data.
		if (!fields.every(field => Object.hasOwn(status, field))) return null;
		const { indexedPages, skippedLockedSections, redactedEmailSnippets } = status;
		const values = [indexedPages, skippedLockedSections, redactedEmailSnippets];
		return values.every(n => Number.isSafeInteger(n) && n >= 0)
			? { indexedPages, skippedLockedSections, redactedEmailSnippets }
			: null;
	}

	const en = {
		title: 'Notes search index',
		indexedPages: 'Indexed pages',
		skippedLockedSections: 'Locked sections skipped',
		redactedEmailSnippets: 'Email snippets redacted',
		unavailable: 'Search index status is unavailable.',
		refresh: 'Refresh status',
		busy: 'Refreshing status…',
		failed: 'Could not refresh the search index status. Please try again.'
	};
	const copy = {
		en,
		zh: {
			title: '笔记搜索索引',
			indexedPages: '已编入索引的页面',
			skippedLockedSections: '已跳过的锁定分区',
			redactedEmailSnippets: '已隐去的邮件片段',
			unavailable: '无法获取搜索索引状态。',
			refresh: '刷新状态',
			busy: '正在刷新状态…',
			failed: '无法刷新搜索索引状态。请您重试。'
		},
		de: {
			title: 'Suchindex für Notizen',
			indexedPages: 'Indexierte Seiten',
			skippedLockedSections: 'Übersprungene gesperrte Abschnitte',
			redactedEmailSnippets: 'Geschwärzte E-Mail-Auszüge',
			unavailable: 'Der Status des Suchindex ist nicht verfügbar.',
			refresh: 'Status aktualisieren',
			busy: 'Status wird aktualisiert…',
			failed: 'Der Indexstatus konnte nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import { Button } from '$lib/components/ui';
	import { formatNumber, locale } from '$lib/i18n';

	let { status, onRefresh }: {
		status: NotesSearchIndexStatus | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const text = $derived(copy[$locale]);
	const counts = $derived(readCounts(status));
	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	function displayCount(n: number) {
		// formatNumber reads the current locale without subscribing to live changes.
		void $locale;
		return formatNumber(n || 0).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '');
	}

	// Keep duplicate protection across count updates, but drop pending work on revocation.
	const canRefresh = $derived(counts !== null && typeof onRefresh === 'function');
	function createRequest() {
		const state = $state({ pending: false });
		return state;
	}
	const request = $derived(canRefresh ? createRequest() : null);
	let failedFor = $state.raw<NotesSearchIndexStatus | null>(null);

	$effect.pre(() => {
		if (!request) failedFor = null;
		if ((!request || request.pending) && header?.contains(document.activeElement)
			&& document.activeElement !== heading) heading.focus();
	});

	async function refresh() {
		const current = request;
		const snapshot = counts;
		if (!current || current.pending || !snapshot || typeof onRefresh !== 'function') return;
		current.pending = true;
		failedFor = null;
		try {
			await onRefresh();
		} catch {
			if (current === request && snapshot === counts) failedFor = snapshot;
		} finally {
			current.pending = false;
		}
	}
</script>

<section aria-labelledby="{uid}-heading">
	<header bind:this={header}>
		<h2 id="{uid}-heading" bind:this={heading} tabindex="-1">{text.title}</h2>
		{#if request}
			<Button variant="secondary" disabled={request.pending} onclick={() => void refresh()}>
				{text.refresh}
			</Button>
		{/if}
	</header>
	<div role="status" aria-atomic="true">
		{#if counts}
			<dl>
				{#each fields as field (field)}
					<div>
						<dt>{text[field]}</dt>
						<dd><bdi dir="auto">{displayCount(counts[field])}</bdi></dd>
					</div>
				{/each}
			</dl>
			{#if request?.pending}<p>{text.busy}</p>{/if}
		{:else}
			<p>{text.unavailable}</p>
		{/if}
	</div>
	{#if request && counts && failedFor === counts}
		<p role="alert">{text.failed}</p>
	{/if}
</section>

<style>
	section {
		background: var(--surface-card);
		color: var(--text-primary);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		padding: var(--space-4);
		overflow-wrap: anywhere;
	}
	h2, dl, dd, p { margin: 0; }
	h2 { font-size: var(--text-lg); }
	header, dl > div {
		display: flex;
		align-items: baseline;
		justify-content: space-between;
		flex-wrap: wrap;
		gap: var(--space-2);
	}
	dl > div {
		margin-top: var(--space-2);
		padding-top: var(--space-2);
		border-top: 1px solid var(--border-default);
	}
	dt, p { font-size: var(--text-sm); color: var(--text-secondary); }
	dd {
		margin-inline-start: auto;
		font-weight: var(--weight-semibold);
		font-variant-numeric: tabular-nums;
	}
	p { margin-top: var(--space-2); }
	p[role="alert"] { color: var(--danger-fg); }
	header :global(.sj-btn) {
		min-height: var(--control-height);
		max-width: 100%;
		height: auto;
		white-space: normal;
	}

	@media (pointer: coarse), (max-width: 767px) {
		header :global(.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		h2:focus-visible, header :global(.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		section, dl > div, header :global(.sj-btn) { border-color: ButtonBorder; box-shadow: none; }
		header :global(.sj-btn:disabled) { color: GrayText; border-color: GrayText; opacity: 1; }
		h2:focus-visible, header :global(.sj-btn:focus-visible) {
			outline: 2px solid CanvasText;
			outline-offset: 2px;
			box-shadow: none;
		}
	}
</style>
