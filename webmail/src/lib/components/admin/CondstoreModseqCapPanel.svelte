<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const warnings = [
		'regressedModseqDenials', 'byteCapRefusals', 'entryCapRefusals',
		'uidValidityResets', 'abortResets'
	] as const;
	const metrics = ['admittedChangedSinceQueries', ...warnings] as const;
	type Metric = (typeof metrics)[number];

	/** Aggregate events for one authorized scope. Both reset counts refer to latched resets. */
	export type CondstoreModseqCapReport = Readonly<Record<Metric, number>>;

	function snapshot(report: CondstoreModseqCapReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const counts = {} as Record<Metric, number>;
			for (const key of metrics) {
				// A preceding getter can delete this field and expose an inherited value.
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
		title: 'IMAP CONDSTORE (RFC 7162)',
		labels: {
			admittedChangedSinceQueries: 'CHANGEDSINCE queries admitted',
			regressedModseqDenials: 'Queries denied after a MODSEQ regression',
			byteCapRefusals: 'Queries refused at the byte limit',
			entryCapRefusals: 'Queries refused at the entry limit',
			uidValidityResets: 'Resets latched after a UIDVALIDITY change',
			abortResets: 'Resets latched after an abort'
		},
		findings: {
			regressedModseqDenials: 'Queries were denied because MODSEQ decreased.',
			byteCapRefusals: 'The byte limit blocked queries.',
			entryCapRefusals: 'The entry limit blocked queries.',
			uidValidityResets: 'A UIDVALIDITY change triggered a reset.',
			abortResets: 'An abort triggered a reset.'
		},
		empty: 'No CONDSTORE activity reported.',
		admitted: 'CHANGEDSINCE queries admitted without denials or resets.',
		unavailable: 'CONDSTORE counts are unavailable. Please try again later.',
		refresh: 'Refresh counts',
		pending: 'Refreshing counts…',
		requested: 'Refresh requested.',
		failed: 'Could not refresh counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'IMAP CONDSTORE（RFC 7162）',
			labels: {
				admittedChangedSinceQueries: '获准的 CHANGEDSINCE 查询次数',
				regressedModseqDenials: '因 MODSEQ 回退而拒绝的查询次数',
				byteCapRefusals: '因达到字节数上限而拒绝的查询次数',
				entryCapRefusals: '因达到条目数上限而拒绝的查询次数',
				uidValidityResets: '因 UIDVALIDITY 变更而锁定的重置次数',
				abortResets: '因操作中止而锁定的重置次数'
			},
			findings: {
				regressedModseqDenials: '查询因 MODSEQ 回退而被拒绝。',
				byteCapRefusals: '查询因达到字节数上限而被拒绝。',
				entryCapRefusals: '查询因达到条目数上限而被拒绝。',
				uidValidityResets: 'UIDVALIDITY 变更触发了重置。',
				abortResets: '操作中止触发了重置。'
			},
			empty: '暂无 CONDSTORE 活动记录。',
			admitted: 'CHANGEDSINCE 查询已获准，未发生拒绝或重置。',
			unavailable: '暂时无法获取 CONDSTORE 统计数据。请您稍后再试。',
			refresh: '刷新统计数据',
			pending: '正在刷新统计数据…',
			requested: '已请求刷新。',
			failed: '无法刷新统计数据。请您重试。'
		},
		de: {
			title: 'IMAP CONDSTORE (RFC 7162)',
			labels: {
				admittedChangedSinceQueries: 'Zugelassene CHANGEDSINCE-Abfragen',
				regressedModseqDenials: 'Wegen gesunkener MODSEQ abgelehnte Abfragen',
				byteCapRefusals: 'Wegen des Byte-Limits abgelehnte Abfragen',
				entryCapRefusals: 'Wegen des Eintragslimits abgelehnte Abfragen',
				uidValidityResets: 'Vorgemerkte Rücksetzungen nach UIDVALIDITY-Änderung',
				abortResets: 'Vorgemerkte Rücksetzungen nach Abbruch'
			},
			findings: {
				regressedModseqDenials: 'Abfragen wurden wegen gesunkener MODSEQ abgelehnt.',
				byteCapRefusals: 'Das Byte-Limit hat Abfragen blockiert.',
				entryCapRefusals: 'Das Eintragslimit hat Abfragen blockiert.',
				uidValidityResets: 'Eine UIDVALIDITY-Änderung hat eine Rücksetzung ausgelöst.',
				abortResets: 'Ein Abbruch hat eine Rücksetzung ausgelöst.'
			},
			empty: 'Keine CONDSTORE-Aktivität gemeldet.',
			admitted: 'CHANGEDSINCE-Abfragen zugelassen. Keine Ablehnungen oder Rücksetzungen.',
			unavailable: 'Die CONDSTORE-Zahlen sind nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Zahlen aktualisieren',
			pending: 'Zahlen werden aktualisiert…',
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
		/** Replace on scope changes. Null withdraws both the counts and the action. */
		report: CondstoreModseqCapReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const view = $derived(snapshot(report));
	const findings = $derived(warnings.filter(key => view?.[key]).map(key => copy.findings[key]));
	const action = $derived.by(() => {
		if (!view) return null;
		const run = onRefresh;
		return typeof run === 'function' ? { run } : null;
	});
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const status = $derived.by(() => {
		if (!view) return copy.unavailable;
		const separator = $locale === "zh" ? "" : " ";
		const summary = findings.join(separator) || (view.admittedChangedSinceQueries ? copy.admitted : copy.empty);
		return phase ? summary + separator + copy[phase] : summary;
	});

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

<section class="condstore-modseq-cap" lang={$locale} aria-labelledby="{uid}-title">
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
			{#each metrics as key (key)}
				<div>
					<dt>{copy.labels[key]}</dt>
					<dd><bdi dir="auto">{format(view[key])}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.condstore-modseq-cap {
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
	.condstore-modseq-cap :global(button.sj-btn) {
		min-height: var(--control-height);
		height: auto;
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
	}
	.condstore-modseq-cap :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.condstore-modseq-cap :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.condstore-modseq-cap :global(button.sj-btn) { border-color: var(--text-caption); }
		.condstore-modseq-cap :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.condstore-modseq-cap :global(button.sj-btn[aria-disabled='true']),
		.condstore-modseq-cap :global(button.sj-btn[aria-disabled='true']:hover),
		.condstore-modseq-cap :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .condstore-modseq-cap :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.condstore-modseq-cap, .condstore-modseq-cap :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.condstore-modseq-cap, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.condstore-modseq-cap :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.condstore-modseq-cap :global(button.sj-btn[aria-disabled='true']),
		.condstore-modseq-cap :global(button.sj-btn[aria-disabled='true']:hover),
		.condstore-modseq-cap :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .condstore-modseq-cap :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
