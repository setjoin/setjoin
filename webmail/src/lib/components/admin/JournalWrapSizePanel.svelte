<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = [
		'wrappedEnvelopes', 'byteCapDenials', 'depthCapDenials',
		'recipientExpansionRefusals', 'immutableHoldBlocks', 'sodBlocks'
	] as const;
	type Metric = (typeof metrics)[number];
	/** Authorized event counts only. Never pass message, recipient or rule data. */
	export type JournalWrapSizeReport = Readonly<Record<Metric, number>>;

	function snapshot(report: JournalWrapSizeReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const rows: { key: Metric; count: number }[] = [];
			for (const key of metrics) {
				// An earlier getter can delete a later field and expose its prototype value.
				if (!Object.hasOwn(report, key)) return null;
				const n = report[key];
				if (!Number.isSafeInteger(n) || n < 0) return null;
				rows.push({ key, count: n || 0 });
			}
			return rows;
		} catch {
			return null;
		}
	}

	const en = {
		title: 'Journal envelope wrapping',
		wrappedEnvelopes: { label: 'Wrapped envelopes' },
		byteCapDenials: {
			label: 'Denials at the byte limit',
			finding: 'Envelope size exceeded the byte limit.'
		},
		depthCapDenials: {
			label: 'Denials at the nesting limit',
			finding: 'Envelope nesting exceeded the depth limit.'
		},
		recipientExpansionRefusals: {
			label: 'Recipient expansion refusals',
			finding: 'Recipient expansion was refused.'
		},
		immutableHoldBlocks: {
			label: 'Blocks due to immutable holds',
			finding: 'An immutable hold blocked wrapping.'
		},
		sodBlocks: {
			label: 'Separation of duties (SoD) blocks',
			finding: 'Separation of duties blocked wrapping.'
		},
		quiet: 'No wrapping refusals or blocks reported.',
		unavailable: 'The journal wrapping report is unavailable.',
		refresh: 'Refresh report',
		pending: 'Refreshing the report…',
		requested: 'Refresh requested.',
		failed: 'Could not refresh the report.',
		retry: 'Please try again later.'
	};
	const messages = {
		en,
		zh: {
			title: '日志归档信封封装',
			wrappedEnvelopes: { label: '已封装的信封数' },
			byteCapDenials: {
				label: '因字节数超限而拒绝的次数',
				finding: '信封大小超出字节数上限。'
			},
			depthCapDenials: {
				label: '因嵌套深度超限而拒绝的次数',
				finding: '信封嵌套深度超出上限。'
			},
			recipientExpansionRefusals: {
				label: '拒绝展开收件人列表的次数',
				finding: '已拒绝展开收件人列表。'
			},
			immutableHoldBlocks: {
				label: '因不可变保留措施而阻止封装的次数',
				finding: '不可变保留措施已阻止封装。'
			},
			sodBlocks: {
				label: '因职责分离（SoD）而阻止封装的次数',
				finding: '职责分离要求已阻止封装。'
			},
			quiet: '暂无封装被拒绝或阻止的记录。',
			unavailable: '暂时无法获取日志归档信封封装报告。',
			refresh: '刷新报告',
			pending: '正在刷新报告…',
			requested: '已请求刷新。',
			failed: '无法刷新报告。',
			retry: '请您稍后再试。'
		},
		de: {
			title: 'Verpacken von Journalumschlägen',
			wrappedEnvelopes: { label: 'Verpackte Umschläge' },
			byteCapDenials: {
				label: 'Ablehnungen wegen Überschreitung des Byte-Limits',
				finding: 'Das Byte-Limit für Umschläge wurde überschritten.'
			},
			depthCapDenials: {
				label: 'Ablehnungen wegen zu tiefer Verschachtelung',
				finding: 'Die maximale Verschachtelungstiefe wurde überschritten.'
			},
			recipientExpansionRefusals: {
				label: 'Abgelehnte Auflösungen von Empfängerlisten',
				finding: 'Die Auflösung der Empfängerliste wurde abgelehnt.'
			},
			immutableHoldBlocks: {
				label: 'Sperren durch unveränderliche Aufbewahrungsanordnungen',
				finding: 'Eine unveränderliche Aufbewahrungsanordnung hat das Verpacken verhindert.'
			},
			sodBlocks: {
				label: 'Sperren durch Funktionstrennung (SoD)',
				finding: 'Die Funktionstrennung hat das Verpacken verhindert.'
			},
			quiet: 'Keine Ablehnungen oder Sperren beim Verpacken gemeldet.',
			unavailable: 'Der Bericht zu Journalumschlägen ist nicht verfügbar.',
			refresh: 'Bericht aktualisieren',
			pending: 'Bericht wird aktualisiert…',
			requested: 'Aktualisierung angefordert.',
			failed: 'Der Bericht konnte nicht aktualisiert werden.',
			retry: 'Versuchen Sie es später erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace the authorized totals on scope changes or withdraw them with null. */
		report: JournalWrapSizeReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived({ ...messages[$locale], numbers: new Intl.NumberFormat(localeCode()) });
	const view = $derived(snapshot(report));
	const findings = $derived(view?.flatMap(({ key, count }) =>
		key !== 'wrappedEnvelopes' && count > 0 ? [copy[key].finding] : []
	) ?? []);
	const action = $derived.by(() => {
		if (!view) return null;
		const run = onRefresh;
		return typeof run === 'function' ? { run } : null;
	});
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const status = $derived.by(() => {
		const separator = $locale === "zh" ? "" : " ";
		if (!view) return copy.unavailable + separator + copy.retry;
		return [
			findings.join(separator) || copy.quiet,
			phase && copy[phase],
			phase === 'failed' && copy.retry
		].filter(Boolean).join(separator);
	});

	function format(n: number) {
		return copy.numbers.format(n).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
	}

	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	$effect.pre(() => {
		// Retire feedback on replacement and move focus before the button disconnects.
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

<section class="journal-wrap-size" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-busy={busy} aria-disabled={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					<span class="refresh-icon" aria-hidden="true">
						{#if busy}<Spinner size={16} label={copy.pending} />
						{:else}<Icon name="RefreshCw" size={16} strokeWidth={1.75} />{/if}
					</span>
				{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true">
		<span class="status-dot" class:warning={!view || findings.length > 0 || phase === 'failed'}
			aria-hidden="true"></span>{status}
	</p>
	{#if view}
		<dl>
			{#each view as { key, count } (key)}
				<div>
					<dt>{copy[key].label}</dt>
					<dd><bdi dir="auto">{format(count)}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.journal-wrap-size {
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
		margin-inline-start: auto;
		font-size: var(--text-lg);
		font-weight: var(--weight-semibold);
		font-variant-numeric: tabular-nums;
	}
	.status-dot {
		display: inline-block;
		vertical-align: middle;
		width: var(--badge-dot-size);
		height: var(--badge-dot-size);
		margin-inline-end: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.warning { background: var(--warning-solid); }
	.refresh-icon { display: inline-flex; }
	.journal-wrap-size :global(button.sj-btn) {
		min-height: var(--control-height);
		height: auto;
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
	}
	.journal-wrap-size :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.journal-wrap-size :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.journal-wrap-size :global(button.sj-btn) { border-color: var(--text-caption); }
		.journal-wrap-size :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.journal-wrap-size :global(button.sj-btn[aria-disabled='true']),
		.journal-wrap-size :global(button.sj-btn[aria-disabled='true']:hover),
		.journal-wrap-size :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .journal-wrap-size :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.journal-wrap-size, .journal-wrap-size :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.journal-wrap-size, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.journal-wrap-size :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.journal-wrap-size :global(button.sj-btn[aria-disabled='true']),
		.journal-wrap-size :global(button.sj-btn[aria-disabled='true']:hover),
		.journal-wrap-size :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .journal-wrap-size :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
