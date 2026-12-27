<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const fields = [
		'verifiedCodes', 'skewRejectedAttempts', 'replayStepBlocks', 'compromisedUserLatches'
	] as const;
	type Field = (typeof fields)[number];

	/** Aggregate counts for a single authorized scope. No code or account data. */
	export type MfaTotpDriftWindowReport = Readonly<Record<Field, number>>;

	function snapshot(report: MfaTotpDriftWindowReport | null) {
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
		title: 'MFA TOTP drift window',
		scope: 'TOTP codes must fall within the allowed time window. Each time step can be used only once.',
		verifiedCodes: 'Verified codes',
		skewRejectedAttempts: 'Attempts rejected for clock skew',
		replayStepBlocks: 'Blocked time step replays',
		compromisedUserLatches: 'Accounts flagged as compromised',
		replay: 'Attempts to reuse a time step were blocked.',
		skew: 'Attempts outside the allowed time window were denied.',
		latched: 'TOTP remains blocked for compromised accounts.',
		clear: 'No clock skew rejections, replays or compromised accounts reported.',
		empty: 'No TOTP activity reported.',
		unavailable: 'TOTP counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: '多因素认证的 TOTP 时间偏差窗口',
			scope: 'TOTP 验证码必须在允许的时间窗口内使用，且每个时间步只能使用一次。',
			verifiedCodes: '验证通过的验证码数',
			skewRejectedAttempts: '因时钟偏差被拒绝的次数',
			replayStepBlocks: '时间步重放拦截次数',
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
			title: 'TOTP-Zeitfenster für die Mehrfaktorauthentifizierung',
			scope: 'TOTP-Codes gelten nur innerhalb des zulässigen Zeitfensters. Jeder Zeitschritt kann nur einmal verwendet werden.',
			verifiedCodes: 'Bestätigte Codes',
			skewRejectedAttempts: 'Ablehnungen wegen Zeitabweichung',
			replayStepBlocks: 'Blockierte Wiederholungen eines Zeitschritts',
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
	import { locale, localeCode } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace when the session or scope changes. Null withdraws the counts and action. */
		report: MfaTotpDriftWindowReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived({ ...messages[$locale], numbers: new Intl.NumberFormat(localeCode()) });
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
		if (counts.skewRejectedAttempts) notices.push(copy.skew);
		if (counts.replayStepBlocks) notices.push(copy.replay);
		if (counts.compromisedUserLatches) notices.push(copy.latched);
		return notices;
	});
	const status = $derived.by(() => {
		const parts = warnings.length ? [...warnings] : [counts?.verifiedCodes ? copy.clear : copy.empty];
		if (phase && counts) parts.push(copy[phase]);
		return parts.join($locale === "zh" ? "" : " ");
	});

	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	function format(n: number) {
		return copy.numbers.format(n)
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

<section class="mfa-totp-drift" lang={$locale} aria-labelledby="{uid}-title">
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
	.mfa-totp-drift {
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
	.mfa-totp-drift :global(button.sj-btn) {
		height: auto;
		min-width: var(--control-height);
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		border-color: var(--text-caption);
	}
	.mfa-totp-drift :global(button.sj-btn:hover:not([aria-disabled='true'])) {
		border-color: var(--text-primary);
	}
	.mfa-totp-drift :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.mfa-totp-drift :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.mfa-totp-drift :global(button.sj-btn[aria-disabled='true']),
		.mfa-totp-drift :global(button.sj-btn[aria-disabled='true']:hover),
		.mfa-totp-drift :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .mfa-totp-drift :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.mfa-totp-drift, .mfa-totp-drift :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.mfa-totp-drift, p, dt, .warning { color: CanvasText; }
		dl { border-color: CanvasText; }
		.dot { border: 1px solid CanvasText; }
		.mfa-totp-drift :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.mfa-totp-drift :global(button.sj-btn[aria-disabled='true']),
		.mfa-totp-drift :global(button.sj-btn[aria-disabled='true']:hover),
		.mfa-totp-drift :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .mfa-totp-drift :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
