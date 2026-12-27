<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const fields = [
		'freshAssertions', 'staleAgeDenials', 'amrDowngradeBlocks', 'replayedTokenRefusals'
	] as const;
	type Field = (typeof fields)[number];

	/** Aggregate MFA step-up outcomes for one authorized scope. */
	export type MfaStepupFreshnessReport = Readonly<Record<Field, number>>;

	function snapshot(report: MfaStepupFreshnessReport | null) {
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
		title: 'MFA step-up freshness',
		freshAssertions: 'Fresh assertions',
		staleAgeDenials: 'Denials for stale assertions',
		amrDowngradeBlocks: 'AMR downgrade blocks',
		replayedTokenRefusals: 'Replayed tokens refused',
		stale: 'MFA assertions were denied because they were too old.',
		downgrade: 'Attempts to use a weaker authentication method (AMR) were blocked.',
		replay: 'Replayed tokens were refused.',
		clear: 'No MFA step-up denials reported.',
		empty: 'No MFA step-up activity reported.',
		unavailable: 'MFA step-up counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'MFA 加强验证时效性',
			freshAssertions: '有效期内的断言数',
			staleAgeDenials: '因断言超时而拒绝的次数',
			amrDowngradeBlocks: '验证方式（AMR）降级拦截次数',
			replayedTokenRefusals: '令牌重放拒绝次数',
			stale: '已拒绝超出时限的 MFA 断言。',
			downgrade: '已阻止切换到较弱的验证方式（AMR）。',
			replay: '已拒绝重放的令牌。',
			clear: '暂无 MFA 加强验证被拒绝的记录。',
			empty: '暂无 MFA 加强验证记录。',
			unavailable: '暂时无法获取 MFA 加强验证统计数据。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新统计…', requested: '已请求刷新。',
			failed: '无法刷新统计数据。请您重试。'
		},
		de: {
			title: 'Aktualität der zusätzlichen MFA-Prüfung',
			freshAssertions: 'Aktuelle MFA-Nachweise',
			staleAgeDenials: 'Ablehnungen wegen veralteter Nachweise',
			amrDowngradeBlocks: 'Blockierte AMR-Herabstufungen',
			replayedTokenRefusals: 'Ablehnungen wegen erneuter Token-Nutzung',
			stale: 'Veraltete MFA-Nachweise wurden abgelehnt.',
			downgrade: 'Der Wechsel zu einem schwächeren Anmeldeverfahren (AMR) wurde blockiert.',
			replay: 'Erneut verwendete Token wurden abgelehnt.',
			clear: 'Keine Ablehnungen bei der zusätzlichen MFA-Prüfung gemeldet.',
			empty: 'Keine zusätzlichen MFA-Prüfungen gemeldet.',
			unavailable: 'Die MFA-Statistik ist nicht verfügbar. Versuchen Sie es später erneut.',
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
		report: MfaStepupFreshnessReport | null;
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
	const critical = $derived(!!(counts?.amrDowngradeBlocks || counts?.replayedTokenRefusals));
	const warning = $derived(!critical && (!counts || counts.staleAgeDenials > 0 || phase === 'failed'));
	const status = $derived.by(() => {
		if (!counts) return copy.unavailable;
		const notices = [];
		if (counts.staleAgeDenials) notices.push(copy.stale);
		if (counts.amrDowngradeBlocks) notices.push(copy.downgrade);
		if (counts.replayedTokenRefusals) notices.push(copy.replay);
		if (!notices.length) notices.push(counts.freshAssertions ? copy.clear : copy.empty);
		if (phase) notices.push(copy[phase]);
		return notices.join($locale === "zh" ? "" : " ");
	});
	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	function format(n: number) {
		return numbers.format(n).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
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

<section class="mfa-freshness" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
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
	<p id="{uid}-status" role="status" aria-atomic="true" class:warning class:critical>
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
	.mfa-freshness {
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
	.warning, .critical { color: var(--text-primary); font-weight: var(--weight-medium); }
	.warning .dot { background: var(--warning-solid); }
	.critical .dot { background: var(--danger-solid); }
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
	.mfa-freshness :global(button.sj-btn) {
		height: auto;
		min-width: var(--control-height);
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		border-color: var(--text-caption);
	}
	.mfa-freshness :global(button.sj-btn:hover:not([aria-disabled='true'])) {
		border-color: var(--text-primary);
	}
	.mfa-freshness :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.mfa-freshness :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.mfa-freshness :global(button.sj-btn[aria-disabled='true']),
		.mfa-freshness :global(button.sj-btn[aria-disabled='true']:hover),
		.mfa-freshness :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .mfa-freshness :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.mfa-freshness, .mfa-freshness :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.mfa-freshness, p, dt, .warning, .critical { color: CanvasText; }
		dl { border-color: CanvasText; }
		.dot { border: 1px solid CanvasText; }
		.mfa-freshness :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.mfa-freshness :global(button.sj-btn[aria-disabled='true']),
		.mfa-freshness :global(button.sj-btn[aria-disabled='true']:hover),
		.mfa-freshness :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .mfa-freshness :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
