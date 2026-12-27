<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = [
		'admittedLiterals', 'nonSyncOver4KiBRefusals', 'cumulativeByteCapDenials', 'latchedAbortResets'
	] as const;
	type Metric = (typeof metrics)[number];
	/** RFC 7888 event counts only. The 4 KiB threshold applies to LITERAL- alone. */
	export type LiteralPlusSizeReport = Readonly<Record<Metric, number>>;

	function snapshot(report: LiteralPlusSizeReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const rows: { key: Metric; count: number }[] = [];
			for (const key of metrics) {
				// An earlier getter can delete a later field and expose a prototype value.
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
		title: 'IMAP LITERAL+ and LITERAL- (RFC 7888)',
		admittedLiterals: { label: 'Admitted literals' },
		nonSyncOver4KiBRefusals: {
			label: 'Non-synchronizing literals refused above 4 KiB (LITERAL-)',
			warning: 'LITERAL- refused non-synchronizing literals over 4 KiB.'
		},
		cumulativeByteCapDenials: {
			label: 'Denials at the cumulative byte limit',
			warning: 'The cumulative byte limit blocked requests.'
		},
		latchedAbortResets: {
			label: 'Resets after latched aborts',
			warning: 'Latched aborts triggered resets.'
		},
		quiet: 'No refusals, denials or resets reported.',
		unavailable: 'Literal counts are unavailable. Please try again later.',
		refresh: 'Refresh counts',
		pending: 'Refreshing counts…',
		requested: 'Refresh requested.',
		failed: 'Could not refresh counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'IMAP LITERAL+ 和 LITERAL-（RFC 7888）',
			admittedLiterals: { label: '已接受的字面量数' },
			nonSyncOver4KiBRefusals: {
				label: '因超过 4 KiB 而被拒绝的非同步字面量数（LITERAL-）',
				warning: 'LITERAL- 已拒绝超过 4 KiB 的非同步字面量。'
			},
			cumulativeByteCapDenials: {
				label: '因累计字节数超限而拒绝的请求数',
				warning: '部分请求因累计字节数超限而被拒绝。'
			},
			latchedAbortResets: {
				label: '锁定中止状态后的重置次数',
				warning: '锁定的中止状态触发了重置。'
			},
			quiet: '暂无拒绝或重置记录。',
			unavailable: '暂时无法获取字面量统计信息。请您稍后再试。',
			refresh: '刷新统计',
			pending: '正在刷新统计…',
			requested: '已请求刷新。',
			failed: '无法刷新统计信息。请您重试。'
		},
		de: {
			title: 'IMAP LITERAL+ und LITERAL- (RFC 7888)',
			admittedLiterals: { label: 'Zugelassene Literale' },
			nonSyncOver4KiBRefusals: {
				label: 'Abgelehnte nicht synchronisierende Literale über 4 KiB (LITERAL-)',
				warning: 'LITERAL- hat nicht synchronisierende Literale über 4 KiB abgelehnt.'
			},
			cumulativeByteCapDenials: {
				label: 'Ablehnungen wegen Überschreitung des Gesamtlimits in Bytes',
				warning: 'Das Gesamtlimit in Bytes hat Anfragen blockiert.'
			},
			latchedAbortResets: {
				label: 'Zurücksetzungen nach dauerhaftem Abbruch',
				warning: 'Dauerhafte Abbrüche haben Zurücksetzungen ausgelöst.'
			},
			quiet: 'Keine Ablehnungen oder Zurücksetzungen gemeldet.',
			unavailable: 'Die Literalstatistik ist nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Statistik aktualisieren',
			pending: 'Statistik wird aktualisiert…',
			requested: 'Aktualisierung angefordert.',
			failed: 'Die Statistik konnte nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace authorized counts on scope changes. Null withdraws counts and refresh. */
		report: LiteralPlusSizeReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const rows = $derived(snapshot(report));
	const warnings = $derived(rows?.flatMap(({ key, count }) =>
		key !== 'admittedLiterals' && count > 0 ? [copy[key].warning] : []
	) ?? []);

	const action = $derived.by(() => {
		if (!rows) return null;
		const run = onRefresh;
		return typeof run === 'function' ? { run } : null;
	});
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const status = $derived(rows ? [
		...warnings, !warnings.length && copy.quiet, phase && copy[phase]
	].filter(Boolean).join($locale === "zh" ? "" : " ") : copy.unavailable);

	function format(n: number) {
		return numbers.format(n).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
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

<section class="literal-plus-size" lang={$locale} aria-labelledby="{uid}-title">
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
		<span class="status-dot" class:warning={!rows || warnings.length > 0 || phase === 'failed'}
			aria-hidden="true"></span>{status}
	</p>
	{#if rows}
		<dl>
			{#each rows as { key, count } (key)}
				<div>
					<dt>{copy[key].label}</dt>
					<dd><bdi dir="auto">{format(count)}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.literal-plus-size {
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
	.literal-plus-size :global(button.sj-btn) {
		min-height: var(--control-height);
		height: auto;
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
	}
	.literal-plus-size :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.literal-plus-size :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.literal-plus-size :global(button.sj-btn) { border-color: var(--text-caption); }
		.literal-plus-size :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.literal-plus-size :global(button.sj-btn[aria-disabled='true']),
		.literal-plus-size :global(button.sj-btn[aria-disabled='true']:hover),
		.literal-plus-size :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .literal-plus-size :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.literal-plus-size, .literal-plus-size :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.literal-plus-size, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.literal-plus-size :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.literal-plus-size :global(button.sj-btn[aria-disabled='true']),
		.literal-plus-size :global(button.sj-btn[aria-disabled='true']:hover),
		.literal-plus-size :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .literal-plus-size :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
