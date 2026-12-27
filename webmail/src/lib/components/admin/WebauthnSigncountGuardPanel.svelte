<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const fields = [
		'monotonicPasses', 'zeroCounterExceptions', 'cloneRegressionBlocks', 'latchedCredentialRevocations'
	] as const;
	type Field = (typeof fields)[number];

	/** Authorized totals for one scope. The first three count attempts, the last counts credentials. */
	export type WebauthnSigncountSummary = Readonly<Record<Field, number>>;

	function snapshot(summary: WebauthnSigncountSummary | null) {
		try {
			if (!summary || typeof summary !== 'object' || Array.isArray(summary)) return null;
			const counts: Record<Field, number> = Object.create(null);
			for (const field of fields) {
				// An earlier getter may remove a later own property and expose an inherited value.
				if (!Object.hasOwn(summary, field)) return null;
				const n = summary[field];
				if (!Number.isSafeInteger(n) || n < 0) return null;
				counts[field] = n || 0;
			}
			return counts;
		} catch {
			return null;
		}
	}

	const en = {
		title: 'WebAuthn signature counters (signCount)',
		monotonicPasses: 'Checks passed with a higher counter',
		zeroCounterExceptions: 'Checks passed with both counters at zero',
		cloneRegressionBlocks: 'Sign-ins blocked for suspected cloning',
		latchedCredentialRevocations: 'Permanently revoked passkeys',
		blocked: 'Sign-ins were blocked because a previously positive counter did not increase. This may indicate cloning.',
		revoked: 'Revoked passkeys remain permanently blocked.',
		zero: 'Some checks passed with both counters at zero.',
		passed: 'All reported counters increased.',
		empty: 'No counter checks or revocations reported.',
		unavailable: 'Counter data is unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'WebAuthn 签名计数器（signCount）',
			monotonicPasses: '计数值递增的验证通过次数',
			zeroCounterExceptions: '两次计数值均为零的验证通过次数',
			cloneRegressionBlocks: '因疑似克隆而被拦截的登录次数',
			latchedCredentialRevocations: '永久撤销的通行密钥数',
			blocked: '非零计数值未递增，可能存在克隆风险，相关登录请求已被拦截。',
			revoked: '已撤销的通行密钥将永久停用。',
			zero: '部分通过验证的请求中，两次计数值均为零。',
			passed: '所有上报的计数值均已递增。',
			empty: '暂无计数器检查或通行密钥撤销记录。',
			unavailable: '暂时无法获取计数器数据。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新统计…', requested: '已请求刷新。',
			failed: '无法刷新统计数据。请您重试。'
		},
		de: {
			title: 'WebAuthn-Signaturzähler (signCount)',
			monotonicPasses: 'Bestandene Prüfungen mit höherem Zählerstand',
			zeroCounterExceptions: 'Bestandene Prüfungen mit zwei Nullwerten',
			cloneRegressionBlocks: 'Wegen Klonverdachts blockierte Anmeldungen',
			latchedCredentialRevocations: 'Dauerhaft widerrufene Passkeys',
			blocked: 'Anmeldungen wurden blockiert, weil ein positiver Zählerstand nicht gestiegen ist. Dies kann auf Klonen hindeuten.',
			revoked: 'Widerrufene Passkeys bleiben dauerhaft gesperrt.',
			zero: 'Bei einigen bestandenen Prüfungen waren beide Zählerstände null.',
			passed: 'Alle gemeldeten Zählerstände sind gestiegen.',
			empty: 'Keine Zählerprüfungen oder Widerrufe gemeldet.',
			unavailable: 'Die Zählerdaten sind nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Statistik aktualisieren', pending: 'Statistik wird aktualisiert…', requested: 'Aktualisierung angefordert.',
			failed: 'Die Statistik konnte nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { summary, onRefresh }: {
		/** Replace on scope changes. Null withdraws the counts and refresh action. */
		summary: WebauthnSigncountSummary | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const counts = $derived(snapshot(summary));
	const critical = $derived(counts && (counts.cloneRegressionBlocks > 0 || counts.latchedCredentialRevocations > 0));
	const action = $derived(counts && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const status = $derived(counts ? [
		counts.cloneRegressionBlocks && copy.blocked,
		counts.latchedCredentialRevocations && copy.revoked,
		counts.zeroCounterExceptions && copy.zero,
		!critical && !counts.zeroCounterExceptions && (counts.monotonicPasses ? copy.passed : copy.empty),
		phase && copy[phase]
	].filter(Boolean).join($locale === "zh" ? "" : " ") : copy.unavailable);
	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	function format(n: number) {
		return numbers.format(n).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
	}

	$effect.pre(() => {
		// A replacement snapshot or callback retires the previous request before DOM updates.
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

<section class="signcount-panel" lang={$locale} aria-labelledby="{uid}-title">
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
	<p id="{uid}-status" role="status" aria-atomic="true"
		class:warning={!counts || counts.zeroCounterExceptions > 0 || phase === 'failed'} class:critical={critical}>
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
	.signcount-panel {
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
	.signcount-panel :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		border-color: var(--border-hover);
	}
	.signcount-panel :global(button.sj-btn:hover:not([aria-disabled='true'])) {
		border-color: var(--border-active);
	}
	.signcount-panel :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.signcount-panel :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.signcount-panel :global(button.sj-btn[aria-disabled='true']),
		.signcount-panel :global(button.sj-btn[aria-disabled='true']:hover),
		.signcount-panel :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .signcount-panel :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.signcount-panel, .signcount-panel :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.signcount-panel, p, dt, .warning, .critical { color: CanvasText; }
		dl { border-color: CanvasText; }
		.dot { border: 1px solid CanvasText; }
		.signcount-panel :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.signcount-panel :global(button.sj-btn[aria-disabled='true']),
		.signcount-panel :global(button.sj-btn[aria-disabled='true']:hover),
		.signcount-panel :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .signcount-panel :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
