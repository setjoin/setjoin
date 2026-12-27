<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const fields = [
		'verifiedSteps', 'replayBlocks', 'skewDenials', 'compromisedUserLatches'
	] as const;
	type Field = (typeof fields)[number];

	/** One authorized scope. The first three totals count time steps or attempts, the last counts users. */
	export type TotpSkewReplayBurnReport = Readonly<Record<Field, number>>;

	function snapshot(report: TotpSkewReplayBurnReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;

			const counts: Record<Field, number> = Object.create(null);
			for (const field of fields) {
				// A getter can remove a later field. Check ownership immediately before each read.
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
		title: 'TOTP replay protection (RFC 6238)',
		scope: 'Each time step can be used only once.',
		verifiedSteps: 'Verified time steps',
		replayBlocks: 'Blocked replays',
		skewDenials: 'Clock skew denials',
		compromisedUserLatches: 'Accounts flagged as compromised',
		replay: 'Attempts to reuse a time step were blocked.',
		skew: 'Attempts outside the allowed time window were denied.',
		latched: 'TOTP remains blocked for compromised accounts.',
		clear: 'No replays, clock skew denials or compromised accounts reported.',
		empty: 'No TOTP activity reported.',
		unavailable: 'TOTP counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'TOTP 防重放保护（RFC 6238）',
			scope: '每个时间步只能使用一次。',
			verifiedSteps: '验证通过的时间步数',
			replayBlocks: '重放拦截次数',
			skewDenials: '因时钟偏差被拒绝的次数',
			compromisedUserLatches: '标记为已泄露的账户数',
			replay: '已拦截重复使用同一时间步的验证请求。',
			skew: '已拒绝超出允许时间窗口的验证请求。',
			latched: '已泄露账户的 TOTP 验证仍处于停用状态。',
			clear: '未报告重放、时钟偏差导致的拒绝或账户泄露。',
			empty: '暂无 TOTP 验证记录。',
			unavailable: '暂时无法获取 TOTP 统计数据。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新统计…', requested: '已请求刷新。',
			failed: '无法刷新统计数据。请您重试。'
		},
		de: {
			title: 'TOTP-Wiederholungsschutz (RFC 6238)',
			scope: 'Jeder Zeitschritt kann nur einmal verwendet werden.',
			verifiedSteps: 'Bestätigte Zeitschritte',
			replayBlocks: 'Blockierte Wiederholungen',
			skewDenials: 'Ablehnungen wegen Zeitabweichung',
			compromisedUserLatches: 'Als kompromittiert markierte Konten',
			replay: 'Die erneute Nutzung eines Zeitschritts wurde blockiert.',
			skew: 'Versuche außerhalb des zulässigen Zeitfensters wurden abgelehnt.',
			latched: 'TOTP bleibt für kompromittierte Konten gesperrt.',
			clear: 'Keine Wiederholungen, Ablehnungen wegen Zeitabweichung oder kompromittierten Konten gemeldet.',
			empty: 'Keine TOTP-Aktivität gemeldet.',
			unavailable: 'Die TOTP-Statistik ist nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Statistik aktualisieren', pending: 'Statistik wird aktualisiert…', requested: 'Aktualisierung angefordert.',
			failed: 'Die Statistik konnte nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace when the session or scope changes. Null withdraws the counts and action. */
		report: TotpSkewReplayBurnReport | null;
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
	const warnings = $derived.by(() => {
		if (!counts) return [copy.unavailable];
		const notices: string[] = [];
		if (counts.replayBlocks) notices.push(copy.replay);
		if (counts.skewDenials) notices.push(copy.skew);
		if (counts.compromisedUserLatches) notices.push(copy.latched);
		return notices;
	});
	const status = $derived.by(() => {
		const parts = warnings.length ? [...warnings] : [counts?.verifiedSteps ? copy.clear : copy.empty];
		if (phase && counts) parts.push(copy[phase]);
		return parts.join($locale === "zh" ? "" : " ");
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
		// Retire feedback on report or handler replacement, before a focused button disappears.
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

<section class="totp-skew-replay" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<div>
			<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
			<p>{copy.scope}</p>
		</div>
		{#if action}
			<Button variant="secondary" aria-busy={busy} aria-disabled={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					{#if busy}
						<span class="spinner" aria-hidden="true"><Spinner size={16} label={copy.pending} /></span>
					{:else}
						<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />
					{/if}
				{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true"
		class:warning={warnings.length > 0 || phase === 'failed'}>
		<span class="dot" aria-hidden="true"></span>{status}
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
	.totp-skew-replay {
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
	.spinner { display: inline-flex; }
	.dot {
		display: inline-block;
		vertical-align: middle;
		width: var(--space-2);
		height: var(--space-2);
		margin-inline-end: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.warning { color: var(--text-primary); font-weight: var(--weight-medium); }
	.warning .dot { background: var(--warning-solid); }
	dl {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 19ch), 1fr));
		gap: var(--space-3);
		padding-block-start: var(--space-3);
		border-block-start: 1px solid var(--border-default);
	}
	dl div { display: grid; min-width: 0; align-content: space-between; gap: var(--space-1); }
	dd {
		font-variant-numeric: tabular-nums;
		font-weight: var(--weight-semibold);
		font-size: var(--text-xl);
	}
	.totp-skew-replay :global(button.sj-btn) {
		height: auto;
		min-width: var(--control-height);
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		border-color: var(--text-caption);
	}
	.totp-skew-replay :global(button.sj-btn:hover:not([aria-disabled='true'])) {
		border-color: var(--text-primary);
	}
	.totp-skew-replay :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.totp-skew-replay :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.totp-skew-replay :global(button.sj-btn[aria-disabled='true']),
		.totp-skew-replay :global(button.sj-btn[aria-disabled='true']:hover),
		.totp-skew-replay :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .totp-skew-replay :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.totp-skew-replay, .totp-skew-replay :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.totp-skew-replay, p, dt, .warning { color: CanvasText; }
		dl { border-color: CanvasText; }
		.dot { border: 1px solid CanvasText; }
		.totp-skew-replay :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.totp-skew-replay :global(button.sj-btn[aria-disabled='true']),
		.totp-skew-replay :global(button.sj-btn[aria-disabled='true']:hover),
		.totp-skew-replay :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .totp-skew-replay :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
