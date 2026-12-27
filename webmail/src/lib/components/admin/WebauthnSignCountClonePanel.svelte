<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const fields = [
		'verifiedAssertions', 'regressionDenials', 'zeroCountAnomalies', 'compromisedCredentialLatches'
	] as const;
	type Field = (typeof fields)[number];

	/** Authorized totals for one scope. The first three count attempts, the last counts credentials. */
	export type WebauthnSignCountCloneSummary = Readonly<Record<Field, number>>;

	function snapshot(summary: WebauthnSignCountCloneSummary | null) {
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
		title: 'WebAuthn clone detection (signCount)',
		verifiedAssertions: 'Verified assertions',
		regressionDenials: 'Assertions denied for counter regression',
		zeroCountAnomalies: 'Zero-count anomalies',
		compromisedCredentialLatches: 'Compromised credentials permanently blocked',
		blocked: 'Some assertions were denied because a positive counter did not increase. This may indicate cloning.',
		compromised: 'Compromised credentials remain blocked.',
		zero: 'Some signature counters unexpectedly returned zero.',
		clear: 'No counter anomalies or compromised credentials reported.',
		empty: 'No assertion activity or blocked credentials reported.',
		unavailable: 'Counter data is unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'WebAuthn 克隆检测（signCount）',
			verifiedAssertions: '已验证的断言数',
			regressionDenials: '因计数器回退而被拒绝的断言数',
			zeroCountAnomalies: '计数值异常为零的次数',
			compromisedCredentialLatches: '因泄露而被永久停用的凭据数',
			blocked: '部分断言因非零计数值未递增而被拒绝，凭据可能已被克隆。',
			compromised: '已泄露的凭据将保持停用状态。',
			zero: '部分签名计数器意外返回了零值。',
			clear: '暂无计数器异常或凭据泄露记录。',
			empty: '暂无断言活动或凭据停用记录。',
			unavailable: '暂时无法获取计数器数据。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新统计…', requested: '已请求刷新。',
			failed: '无法刷新统计数据。请您重试。'
		},
		de: {
			title: 'WebAuthn-Klonerkennung (signCount)',
			verifiedAssertions: 'Verifizierte Assertions',
			regressionDenials: 'Wegen Zählerrückgangs abgelehnte Assertions',
			zeroCountAnomalies: 'Unerwartete Nullwerte',
			compromisedCredentialLatches: 'Dauerhaft gesperrte kompromittierte Anmeldedaten',
			blocked: 'Einige Assertions wurden abgelehnt, weil ein positiver Zählerstand nicht gestiegen ist. Das kann auf Klonen hindeuten.',
			compromised: 'Kompromittierte Anmeldedaten bleiben gesperrt.',
			zero: 'Einige Signaturzähler meldeten unerwartet den Wert null.',
			clear: 'Keine Zähleranomalien oder kompromittierten Anmeldedaten gemeldet.',
			empty: 'Keine Assertions oder gesperrten Anmeldedaten gemeldet.',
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
		summary: WebauthnSignCountCloneSummary | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const counts = $derived(snapshot(summary));
	const critical = $derived(!!counts?.regressionDenials || !!counts?.compromisedCredentialLatches);
	const action = $derived(counts && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const status = $derived(counts ? [
		counts.regressionDenials && copy.blocked,
		counts.compromisedCredentialLatches && copy.compromised,
		counts.zeroCountAnomalies && copy.zero,
		!critical && !counts.zeroCountAnomalies && (counts.verifiedAssertions ? copy.clear : copy.empty),
		phase && copy[phase]
	].filter(Boolean).join($locale === "zh" ? "" : " ") : copy.unavailable);
	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	function format(n: number) {
		return numbers.format(n)
			.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '')
			.replaceAll("\u034f", "")
			.replace(/[\p{Zs}\p{Variation_Selector}\u115f\u1160\u3164\uffa0]/gu, '');
	}

	$effect.pre(() => {
		// A replacement snapshot or callback retires the previous request before DOM updates.
		phase = undefined;
		if (!action && header?.querySelector('button') === document.activeElement) heading.focus();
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

<section class="signcount-clone" lang={$locale} aria-labelledby="{uid}-title">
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
		class:warning={!counts || counts.zeroCountAnomalies > 0 || phase === 'failed'} class:critical>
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
	.signcount-clone {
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
	.signcount-clone :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		border-color: var(--border-active);
		box-shadow: none;
	}
	.signcount-clone :global(button.sj-btn:hover:not([aria-disabled='true'])) {
		border-color: var(--text-primary);
	}
	.signcount-clone :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.signcount-clone :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.signcount-clone :global(button.sj-btn[aria-disabled='true']),
		.signcount-clone :global(button.sj-btn[aria-disabled='true']:hover),
		.signcount-clone :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .signcount-clone :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.signcount-clone, .signcount-clone :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.signcount-clone, p, dt, .warning, .critical { color: CanvasText; }
		dl { border-color: CanvasText; }
		.dot { border: 1px solid CanvasText; }
		.signcount-clone :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.signcount-clone :global(button.sj-btn[aria-disabled='true']),
		.signcount-clone :global(button.sj-btn[aria-disabled='true']:hover),
		.signcount-clone :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .signcount-clone :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
