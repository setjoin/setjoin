<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const warningFields = ['oversizedDenials', 'pipelineOrderBlocks', 'abortedSessionLatches'] as const;
	const fields = ['admittedChunks', ...warningFields] as const;
	type Field = (typeof fields)[number];

	/** Authorized RFC 3030 totals. Admitting a chunk does not imply message delivery. */
	export type SmtpChunkingBdatCapReport = Readonly<Record<Field, number>>;

	function snapshot(report: SmtpChunkingBdatCapReport | null) {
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
		title: 'SMTP CHUNKING and BDAT (RFC 3030)',
		admittedChunks: 'Admitted chunks',
		oversizedDenials: 'Chunks denied for exceeding the size limit',
		pipelineOrderBlocks: 'Commands blocked for incorrect pipeline order',
		abortedSessionLatches: 'Sessions marked for mandatory abort',
		warnings: {
			oversizedDenials: 'Some BDAT chunks exceeded the size limit.',
			pipelineOrderBlocks: 'The server blocked out-of-order commands.',
			abortedSessionLatches: 'The server marked sessions for mandatory abort.'
		},
		clear: 'Chunks were admitted. No blocks or aborts were reported.',
		empty: 'No BDAT activity reported.',
		unavailable: 'BDAT counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'SMTP CHUNKING 和 BDAT（RFC 3030）',
			admittedChunks: '已接受的数据块数',
			oversizedDenials: '因超出大小限制而拒绝的数据块数',
			pipelineOrderBlocks: '因流水线顺序错误而拦截的命令数',
			abortedSessionLatches: '已标记为必须中止的会话数',
			warnings: {
				oversizedDenials: '部分 BDAT 数据块超出大小限制。',
				pipelineOrderBlocks: '服务器已拦截顺序错误的命令。',
				abortedSessionLatches: '服务器已将部分会话标记为必须中止。'
			},
			clear: '已接受数据块，暂无拦截或中止记录。',
			empty: '暂无 BDAT 活动记录。',
			unavailable: '暂时无法获取 BDAT 统计数据。请您稍后再试。',
			refresh: '刷新统计数据', pending: '正在刷新统计数据…', requested: '已请求刷新。',
			failed: '无法刷新统计数据。请您重试。'
		},
		de: {
			title: 'SMTP CHUNKING und BDAT (RFC 3030)',
			admittedChunks: 'Angenommene Datenblöcke',
			oversizedDenials: 'Wegen Übergröße abgelehnte Datenblöcke',
			pipelineOrderBlocks: 'Wegen falscher Reihenfolge in der Pipeline blockierte Befehle',
			abortedSessionLatches: 'Zum Abbruch vorgemerkte Sitzungen',
			warnings: {
				oversizedDenials: 'Einige BDAT-Datenblöcke waren zu groß.',
				pipelineOrderBlocks: 'Der Server hat Befehle in falscher Reihenfolge blockiert.',
				abortedSessionLatches: 'Der Server hat Sitzungen zum Abbruch vorgemerkt.'
			},
			clear: 'Datenblöcke wurden angenommen. Keine Blockierungen oder Abbrüche gemeldet.',
			empty: 'Keine BDAT-Aktivität gemeldet.',
			unavailable: 'Die BDAT-Statistik ist nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Zahlen aktualisieren', pending: 'Zahlen werden aktualisiert…', requested: 'Aktualisierung angefordert.',
			failed: 'Die Zahlen konnten nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace on scope or session change. Null withdraws both counts and refresh. */
		report: SmtpChunkingBdatCapReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const counts = $derived(snapshot(report));
	const action = $derived.by(() => {
		if (!counts) return null;
		const run = onRefresh;
		return typeof run === 'function' ? { run } : null;
	});
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const warnings = $derived(warningFields.filter(key => counts?.[key]).map(key => copy.warnings[key]));
	const status = $derived.by(() => {
		if (!counts) return copy.unavailable;
		const notices = warnings.length ? warnings : [counts.admittedChunks ? copy.clear : copy.empty];
		return [...notices, phase && copy[phase]].filter(Boolean).join($locale === "zh" ? "" : " ");
	});
	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	function format(n: number) {
		return numbers.format(n)
			.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "")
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

<section class="smtp-chunking-bdat-cap" lang={$locale} aria-labelledby="{uid}-title">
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
	.smtp-chunking-bdat-cap {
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
		margin-inline-start: auto;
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
	.smtp-chunking-bdat-cap :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
	}
	.smtp-chunking-bdat-cap :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.smtp-chunking-bdat-cap :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.smtp-chunking-bdat-cap :global(button.sj-btn) { border-color: var(--text-caption); }
		.smtp-chunking-bdat-cap :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.smtp-chunking-bdat-cap :global(button.sj-btn[aria-disabled='true']),
		.smtp-chunking-bdat-cap :global(button.sj-btn[aria-disabled='true']:hover),
		.smtp-chunking-bdat-cap :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .smtp-chunking-bdat-cap :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.smtp-chunking-bdat-cap, .smtp-chunking-bdat-cap :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.smtp-chunking-bdat-cap, dt, p { color: CanvasText; }
		dl { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.smtp-chunking-bdat-cap :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.smtp-chunking-bdat-cap :global(button.sj-btn[aria-disabled='true']),
		.smtp-chunking-bdat-cap :global(button.sj-btn[aria-disabled='true']:hover),
		.smtp-chunking-bdat-cap :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .smtp-chunking-bdat-cap :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
