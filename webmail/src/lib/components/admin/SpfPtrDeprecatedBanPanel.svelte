<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const warningFields = ['ptrBanDenials', 'voidLookupBlocks', 'compromisedDomainLatches'] as const;
	const fields = ['acceptedRecords', ...warningFields] as const;
	type Field = (typeof fields)[number];

	/** Independent totals for one authorized scope. Never enumerate or display DNS data. */
	export type SpfPtrDeprecatedBanReport = Readonly<Record<Field, number>>;

	function snapshot(report: SpfPtrDeprecatedBanReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const counts = Object.create(null) as Record<Field, number>;
			for (const key of fields) {
				// A getter can remove a later own field. Never fall back to inherited data.
				if (!Object.hasOwn(report, key)) return null;
				const n = report[key];
				if (!Number.isSafeInteger(n) || n < 0) return null;
				counts[key] = n || 0;
			}
			return counts;
		} catch {
			return null;
		}
	}

	const en = {
		title: 'SPF ban on deprecated ptr and +all',
		acceptedRecords: 'Accepted SPF records',
		ptrBanDenials: 'Records denied for using ptr',
		voidLookupBlocks: 'Checks blocked by the void lookup limit',
		compromisedDomainLatches: 'Domains locked due to compromise',
		warnings: {
			ptrBanDenials: 'The policy denied records using the deprecated ptr mechanism.',
			voidLookupBlocks: 'SPF checks exceeded the void lookup limit.',
			compromisedDomainLatches: 'Compromised domains remain locked.'
		},
		clear: 'SPF records were accepted. No denials, blocks or domain locks reported.',
		empty: 'No SPF checks reported.',
		unavailable: 'SPF counts are unavailable. Please try again later.',
		refresh: 'Refresh counts',
		pending: 'Refreshing SPF counts…',
		requested: 'Refresh requested.',
		failed: 'Could not refresh SPF counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'SPF 对 ptr 和 +all 的禁令',
			acceptedRecords: '已接受的 SPF 记录数',
			ptrBanDenials: '因使用 ptr 而被拒绝的记录数',
			voidLookupBlocks: '因空结果查询次数超限而被拦截的检查次数',
			compromisedDomainLatches: '因遭入侵而被锁定的域名数',
			warnings: {
				ptrBanDenials: '策略已拒绝使用已弃用的 ptr 机制的记录。',
				voidLookupBlocks: '部分 SPF 检查的空结果查询次数超出限制。',
				compromisedDomainLatches: '遭入侵的域名仍处于锁定状态。'
			},
			clear: '已接受 SPF 记录，未报告拒绝、拦截或域名锁定事件。',
			empty: '暂无 SPF 检查记录。',
			unavailable: '暂时无法获取 SPF 统计数据。请您稍后再试。',
			refresh: '刷新统计数据',
			pending: '正在刷新 SPF 统计数据…',
			requested: '已请求刷新。',
			failed: '无法刷新 SPF 统计数据。请您重试。'
		},
		de: {
			title: 'SPF-Verbot für den veralteten ptr-Mechanismus und +all',
			acceptedRecords: 'Akzeptierte SPF-Einträge',
			ptrBanDenials: 'Wegen ptr abgelehnte Einträge',
			voidLookupBlocks: 'Blockierte Prüfungen wegen zu vieler DNS-Abfragen ohne Ergebnis',
			compromisedDomainLatches: 'Wegen Kompromittierung gesperrte Domains',
			warnings: {
				ptrBanDenials: 'Die Richtlinie hat Einträge mit dem veralteten ptr-Mechanismus abgelehnt.',
				voidLookupBlocks: 'SPF-Prüfungen haben das Limit für DNS-Abfragen ohne Ergebnis überschritten.',
				compromisedDomainLatches: 'Kompromittierte Domains bleiben gesperrt.'
			},
			clear: 'SPF-Einträge wurden akzeptiert. Es wurden keine Ablehnungen oder Sperren gemeldet.',
			empty: 'Keine SPF-Prüfungen gemeldet.',
			unavailable: 'Die SPF-Zahlen sind nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Zahlen aktualisieren',
			pending: 'Die SPF-Zahlen werden aktualisiert…',
			requested: 'Aktualisierung angefordert.',
			failed: 'Die SPF-Zahlen konnten nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace on scope or session change. Null withdraws both counts and refresh. */
		report: SpfPtrDeprecatedBanReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const counts = $derived(snapshot(report));
	// A new report or callback retires any pending request, even for identical totals.
	const action = $derived.by(() => {
		const run = counts && onRefresh;
		return typeof run === 'function' ? { run } : null;
	});
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const warnings = $derived(warningFields.filter(key => counts?.[key]).map(key => copy.warnings[key]));
	const status = $derived.by(() => {
		if (!counts) return copy.unavailable;
		const separator = $locale === "zh" ? "" : " ";
		const summary = warnings.join(separator) || (counts.acceptedRecords ? copy.clear : copy.empty);
		return phase ? summary + separator + copy[phase] : summary;
	});

	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	function format(n: number) {
		return numbers.format(n)
			.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '')
			.replaceAll("\u034f", "")
			.replace(/[\p{Zs}\p{Variation_Selector}\u115f\u1160\u3164\uffa0]/gu, '');
	}

	$effect.pre(() => {
		// Retire feedback with its inputs and move focus before removing the button.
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

<section class="spf-ptr-deprecated-ban" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 bind:this={heading} id="{uid}-title" tabindex="-1">{copy.title}</h2>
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
	<p id="{uid}-status" role="status" aria-atomic="true"
		class:warning={!counts || warnings.length > 0 || phase === 'failed'}>
		<span class="status-dot" aria-hidden="true"></span>{status}
	</p>
	{#if counts}
		<dl>
			{#each fields as key (key)}
				<div>
					<dt>{copy[key]}</dt>
					<dd><bdi dir="auto">{format(counts[key])}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.spf-ptr-deprecated-ban {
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
	header, dl > div {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-1) var(--space-3);
	}
	h2, p, dl, dd { margin: 0; }
	h2 { font-size: var(--text-xl); }
	dt, p { color: var(--text-secondary); }
	dl {
		display: grid;
		gap: var(--space-2);
		padding-block-start: var(--space-3);
		border-block-start: 1px solid var(--border-default);
	}
	dd {
		font-size: var(--text-md);
		font-weight: var(--weight-semibold);
		font-variant-numeric: tabular-nums;
	}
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
	.refresh-spinner { display: inline-flex; }
	.spf-ptr-deprecated-ban :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		border-color: var(--border-active);
		box-shadow: none;
	}
	.spf-ptr-deprecated-ban :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.spf-ptr-deprecated-ban :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.spf-ptr-deprecated-ban :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.spf-ptr-deprecated-ban :global(button.sj-btn[aria-disabled='true']),
		.spf-ptr-deprecated-ban :global(button.sj-btn[aria-disabled='true']:hover),
		.spf-ptr-deprecated-ban :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .spf-ptr-deprecated-ban :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.spf-ptr-deprecated-ban, .spf-ptr-deprecated-ban :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.spf-ptr-deprecated-ban, dt, p { color: CanvasText; }
		dl { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.spf-ptr-deprecated-ban :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.spf-ptr-deprecated-ban :global(button.sj-btn[aria-disabled='true']),
		.spf-ptr-deprecated-ban :global(button.sj-btn[aria-disabled='true']:hover),
		.spf-ptr-deprecated-ban :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .spf-ptr-deprecated-ban :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
