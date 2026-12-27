<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const reasons = [
		'nestingDepthDenials', 'compressionRatioBlocks',
		'pathTraversalSymlinkRefusals', 'encryptedArchiveRejections'
	] as const;
	type Reason = (typeof reasons)[number];

	/** Counts by reason can overlap. They do not imply a unique attachment total. */
	export type ArchiveBombGuardReport = Readonly<Record<Reason, number>>;

	function snapshot(report: ArchiveBombGuardReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;

			const rows: { reason: Reason; count: number }[] = [];
			for (const reason of reasons) {
				// A preceding getter may have removed this property. Never read inherited values.
				if (!Object.hasOwn(report, reason)) return null;
				const n = report[reason];
				if (!Number.isSafeInteger(n) || n < 0) return null;
				rows.push({ reason, count: n || 0 });
			}
			return rows;
		} catch {
			return null;
		}
	}

	const en = {
		title: 'Archive bomb protection for attachments',
		nestingDepthDenials: 'Nesting depth exceeded',
		compressionRatioBlocks: 'Compression ratio exceeded',
		pathTraversalSymlinkRefusals: 'Path traversal or symbolic links',
		encryptedArchiveRejections: 'Encrypted archives',
		blocked: 'Archive checks blocked attachments.',
		empty: 'No blocked archives reported.',
		unavailable: 'Archive protection counts are unavailable.',
		refresh: 'Refresh counts',
		pending: 'Refreshing counts…',
		requested: 'Refresh requested.',
		failed: 'Could not refresh the counts.',
		retry: 'Please try again later.'
	};
	const messages = {
		en,
		zh: {
			title: '附件压缩炸弹防护',
			nestingDepthDenials: '嵌套深度超限',
			compressionRatioBlocks: '压缩比超限',
			pathTraversalSymlinkRefusals: '路径遍历或符号链接',
			encryptedArchiveRejections: '加密压缩包',
			blocked: '压缩包检查已拦截附件。',
			empty: '暂无压缩包拦截记录。',
			unavailable: '暂时无法获取压缩包防护统计。',
			refresh: '刷新统计',
			pending: '正在刷新统计…',
			requested: '已请求刷新。',
			failed: '无法刷新统计。',
			retry: '请您稍后再试。'
		},
		de: {
			title: 'Schutz vor Archivbomben in Anhängen',
			nestingDepthDenials: 'Verschachtelungstiefe überschritten',
			compressionRatioBlocks: 'Kompressionsverhältnis überschritten',
			pathTraversalSymlinkRefusals: 'Pfadmanipulation oder symbolische Links',
			encryptedArchiveRejections: 'Verschlüsselte Archive',
			blocked: 'Die Archivprüfung hat Anhänge blockiert.',
			empty: 'Keine blockierten Archive gemeldet.',
			unavailable: 'Die Statistik zum Archivschutz ist nicht verfügbar.',
			refresh: 'Statistik aktualisieren',
			pending: 'Statistik wird aktualisiert…',
			requested: 'Aktualisierung angefordert.',
			failed: 'Die Statistik konnte nicht aktualisiert werden.',
			retry: 'Versuchen Sie es später erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { formatNumber, locale } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace on scope changes. Pass null to withdraw both the counts and the action. */
		report: ArchiveBombGuardReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const rows = $derived(snapshot(report));
	const displayRows = $derived(rows?.map(({ reason, count }) => ({
		reason, label: copy[reason], value: format(count)
	})));
	const blocked = $derived(rows?.some(row => row.count > 0));
	const action = $derived(rows && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const status = $derived.by(() => {
		const space = $locale === "zh" ? "" : " ";
		if (!rows) return copy.unavailable + space + copy.retry;
		return [blocked ? copy.blocked : copy.empty, phase && copy[phase], phase === 'failed' && copy.retry]
			.filter(Boolean).join(space);
	});

	function format(n: number) {
		return formatNumber(n).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
	}

	let header: HTMLElement;
	let heading: HTMLHeadingElement;
	$effect.pre(() => {
		// Retire the old request and move focus before a withdrawn button disconnects.
		phase = undefined;
		if (!action && header?.contains(document.activeElement)) heading.focus();
	});

	async function refresh() {
		const current = action;
		if (!current || busy) return;
		phase = 'pending';
		try {
			const { run } = current;
			await run();
			if (action === current) phase = 'requested';
		} catch {
			if (action === current) phase = 'failed';
		}
	}
</script>

<section class="archive-bomb-guard" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 bind:this={heading} id="{uid}-title" tabindex="-1">{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-disabled={busy} aria-busy={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					{#if busy}
						<span class="archive-spinner" aria-hidden="true"><Spinner size={16} label={copy.pending} /></span>
					{:else}
						<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />
					{/if}
				{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true">
		<span class="archive-dot" class:archive-warning={!rows || blocked || phase === 'failed'} aria-hidden="true"></span>{status}
	</p>
	{#if displayRows}
		<dl>
			{#each displayRows as { reason, label, value } (reason)}
				<div>
					<dt>{label}</dt>
					<dd><bdi dir="auto">{value}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.archive-bomb-guard {
		display: grid;
		min-width: 0;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-3);
		padding: var(--space-4);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		background: var(--surface-card);
		color: var(--text-primary);
		font-size: var(--text-sm);
		overflow-wrap: anywhere;
	}
	h2, p, dl, dd { margin: 0; }
	h2 { font-size: var(--text-xl); }
	p, dt { color: var(--text-secondary); }
	header, dl > div {
		display: flex;
		align-items: center;
		justify-content: space-between;
		flex-wrap: wrap;
		gap: var(--space-2);
	}
	dl > div {
		padding-block: var(--space-2);
		border-top: 1px solid var(--border-default);
	}
	dd {
		font-size: var(--text-lg);
		font-weight: var(--weight-semibold);
		font-variant-numeric: tabular-nums;
	}
	.archive-dot {
		display: inline-block;
		vertical-align: middle;
		width: var(--space-2);
		height: var(--space-2);
		margin-inline-end: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.archive-warning { background: var(--warning-solid); }
	.archive-spinner { display: inline-flex; }
	.archive-bomb-guard :global(button.sj-btn) {
		min-height: var(--control-height);
		height: auto;
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
	}
	.archive-bomb-guard :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.archive-bomb-guard :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.archive-bomb-guard :global(button.sj-btn) { border-color: var(--text-caption); }
		.archive-bomb-guard :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.archive-bomb-guard :global(button.sj-btn[aria-disabled='true']),
		.archive-bomb-guard :global(button.sj-btn[aria-disabled='true']:hover),
		.archive-bomb-guard :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .archive-bomb-guard :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.archive-bomb-guard, .archive-bomb-guard :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.archive-bomb-guard, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.archive-dot { border: 1px solid CanvasText; }
		.archive-bomb-guard :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.archive-bomb-guard :global(button.sj-btn[aria-disabled='true']),
		.archive-bomb-guard :global(button.sj-btn[aria-disabled='true']:hover),
		.archive-bomb-guard :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .archive-bomb-guard :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
