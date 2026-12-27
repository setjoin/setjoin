<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const fields = ['admittedTags', 'shortenRefusalBlocks', 'tagCapDenials', 'legalHoldLatches'] as const;
	type Field = (typeof fields)[number];

	/** Independent counters for one authorized scope. A refusal need not have an admission. */
	export type MailboxRetentionTagFloorReport = Readonly<Record<Field, number>>;

	function snapshot(report: MailboxRetentionTagFloorReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const counts = {} as Record<Field, number>;
			for (const field of fields) {
				// An earlier getter can remove a later field. Check ownership immediately before reading.
				if (!Object.hasOwn(report, field)) return null;
				const n = report[field];
				if (!Number.isSafeInteger(n) || n < 0) return null;
				counts[field] = n || 0;
			}
			return counts;
		} catch {
			return null;
		}
	}

	const en = {
		title: 'Minimum retention period for MRM tags',
		admittedTags: 'Tags admitted',
		shortenRefusalBlocks: 'Blocked attempts to shorten retention',
		tagCapDenials: 'Denials at the tag limit',
		legalHoldLatches: 'Legal holds latched',
		blocked: 'Attempts to reduce retention below the minimum number of days were blocked.',
		capped: 'Tags were denied because the tag limit was reached.',
		held: 'Legal holds were latched to prevent further changes.',
		quiet: 'No blocked reductions, tag limit denials or legal hold latches reported.',
		unavailable: 'Retention tag counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'MRM 标签的最短保留期',
			admittedTags: '获准使用的标签数',
			shortenRefusalBlocks: '缩短保留期被阻止的次数',
			tagCapDenials: '因标签数量达到上限而被拒绝的次数',
			legalHoldLatches: '法律保留锁定次数',
			blocked: '已阻止将保留期缩短至最低天数以下的尝试。',
			capped: '因标签数量已达上限，部分标签被拒绝。',
			held: '已锁定法律保留措施，防止进一步更改。',
			quiet: '未报告缩短保留期被阻止、标签超限被拒绝或法律保留锁定的情况。',
			unavailable: '暂时无法获取保留标签统计。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新统计…', requested: '已请求刷新。',
			failed: '无法刷新统计。请您重试。'
		},
		de: {
			title: 'Mindestaufbewahrungsfrist für MRM-Tags',
			admittedTags: 'Zugelassene Tags',
			shortenRefusalBlocks: 'Blockierte Versuche zur Fristverkürzung',
			tagCapDenials: 'Ablehnungen wegen des Tag-Limits',
			legalHoldLatches: 'Gesetzliche Aufbewahrungssperren',
			blocked: 'Verkürzungen unter die Mindestanzahl an Tagen wurden blockiert.',
			capped: 'Tags wurden abgelehnt, weil das Tag-Limit erreicht war.',
			held: 'Gesetzliche Aufbewahrungssperren wurden gegen weitere Änderungen gesichert.',
			quiet: 'Keine blockierten Verkürzungen, Ablehnungen wegen des Tag-Limits oder Aufbewahrungssperren gemeldet.',
			unavailable: 'Die Zahlen zu Aufbewahrungstags sind nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Zahlen aktualisieren', pending: 'Zahlen werden aktualisiert…',
			requested: 'Aktualisierung angefordert.',
			failed: 'Die Zahlen konnten nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace on session or scope changes. Null withdraws both counts and refresh. */
		report: MailboxRetentionTagFloorReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const counts = $derived(snapshot(report));
	const action = $derived(counts && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const separator = $derived($locale === "zh" ? "" : " ");
	const warnings = $derived(counts && [
		counts.shortenRefusalBlocks > 0 && copy.blocked,
		counts.tagCapDenials > 0 && copy.capped,
		counts.legalHoldLatches > 0 && copy.held
	].filter(Boolean).join(separator));
	const status = $derived(counts
		? [warnings || copy.quiet, phase && copy[phase]].filter(Boolean).join(separator)
		: copy.unavailable);

	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	function format(n: number) {
		return numbers.format(n)
			.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "")
			.replace(/[\p{Zs}\p{Default_Ignorable_Code_Point}]/gu, '');
	}

	$effect.pre(() => {
		// Retire feedback with its report or callback, before removing a focused action.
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

<section class="mailbox-retention-tag-floor" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-busy={busy} aria-disabled={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					{#if busy}
						<span class="refresh-spinner" aria-hidden="true"><Spinner size={16} label={copy.pending} /></span>
					{:else}
						<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />
					{/if}
				{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true" class:warning={!counts || !!warnings || phase === 'failed'}>
		<span class="status-dot" aria-hidden="true"></span>{status}
	</p>
	{#if counts}
		<dl>
			{#each fields as field (field)}
				<div>
					<dt>{copy[field]}</dt>
					<dd><bdi dir="auto">{format(counts[field])}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.mailbox-retention-tag-floor {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		min-width: 0;
		gap: var(--space-3);
		padding: var(--space-4);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		background: var(--surface-card);
		color: var(--text-primary);
		font-size: var(--text-sm);
		overflow-wrap: anywhere;
	}
	header {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-2);
	}
	h2, p, dl, dd { margin: 0; }
	h2 { font-size: var(--text-xl); }
	p, dt { color: var(--text-secondary); }
	.status-dot {
		display: inline-block;
		vertical-align: middle;
		margin-inline-end: var(--space-2);
		width: var(--badge-dot-size);
		height: var(--badge-dot-size);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.warning .status-dot { background: var(--warning-solid); }
	dl {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 24ch), 1fr));
		gap: var(--space-3);
		padding-block-start: var(--space-3);
		border-block-start: 1px solid var(--border-default);
	}
	dl div { display: grid; min-width: 0; align-content: space-between; }
	dd {
		font-size: var(--text-xl);
		font-weight: var(--weight-semibold);
		font-variant-numeric: tabular-nums;
	}
	.refresh-spinner { display: inline-flex; }
	.mailbox-retention-tag-floor :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		border-color: var(--border-hover);
	}
	.mailbox-retention-tag-floor :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.mailbox-retention-tag-floor :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.mailbox-retention-tag-floor :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--border-active);
		}
		.mailbox-retention-tag-floor :global(button.sj-btn[aria-disabled='true']),
		.mailbox-retention-tag-floor :global(button.sj-btn[aria-disabled='true']:hover),
		.mailbox-retention-tag-floor :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .mailbox-retention-tag-floor :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.mailbox-retention-tag-floor, .mailbox-retention-tag-floor :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.mailbox-retention-tag-floor, p, dt { color: CanvasText; }
		dl { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.mailbox-retention-tag-floor :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.mailbox-retention-tag-floor :global(button.sj-btn[aria-disabled='true']),
		.mailbox-retention-tag-floor :global(button.sj-btn[aria-disabled='true']:hover),
		.mailbox-retention-tag-floor :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .mailbox-retention-tag-floor :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
