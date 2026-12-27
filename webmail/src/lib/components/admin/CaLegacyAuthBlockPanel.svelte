<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = [
		'blockedAttempts', 'activeExceptions', 'expiredExceptionEvictions', 'compromisedPolicyLatches'
	] as const;
	type Metric = (typeof metrics)[number];

	/** Authorized totals for one scope. Enforcement and exception expiry belong to the server. */
	export type CaLegacyAuthBlockReport = Readonly<Record<Metric, number>>;

	function snapshot(report: CaLegacyAuthBlockReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const rows: { key: Metric; count: number }[] = [];
			for (const key of metrics) {
				// An earlier getter can delete a later own property and expose a prototype value.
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
		title: 'Conditional access for legacy authentication',
		blockedAttempts: { label: 'Blocked attempts', status: 'Legacy sign-in attempts were blocked.' },
		activeExceptions: { label: 'Active exceptions', status: 'Some exceptions are active.' },
		expiredExceptionEvictions: { label: 'Expired exceptions removed', status: 'Expired exceptions were removed.' },
		compromisedPolicyLatches: {
			label: 'Compromised policies still locked', status: 'Compromised policies remain locked.'
		},
		clear: 'No blocked attempts, exceptions or policy locks reported.',
		unavailable: 'Legacy authentication counts are unavailable. Please try again later.',
		refresh: 'Refresh counts',
		pending: 'Refreshing counts…',
		requested: 'Refresh requested.',
		failed: 'Could not refresh counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: '旧式身份验证的条件访问',
			blockedAttempts: { label: '拦截登录尝试次数', status: '已拦截使用旧式身份验证的登录尝试。' },
			activeExceptions: { label: '生效中的例外数', status: '有例外正在生效。' },
			expiredExceptionEvictions: { label: '已移除的过期例外数', status: '已移除过期例外。' },
			compromisedPolicyLatches: { label: '仍被锁定的受损策略数', status: '受损策略仍处于锁定状态。' },
			clear: '未报告登录拦截、例外或策略锁定。',
			unavailable: '暂时无法获取旧式身份验证统计数据。请您稍后再试。',
			refresh: '刷新统计数据',
			pending: '正在刷新统计数据…',
			requested: '已请求刷新。',
			failed: '无法刷新统计数据。请您重试。'
		},
		de: {
			title: 'Bedingter Zugriff für ältere Authentifizierungsverfahren',
			blockedAttempts: { label: 'Blockierte Anmeldeversuche', status: 'Anmeldeversuche mit älteren Verfahren wurden blockiert.' },
			activeExceptions: { label: 'Aktive Ausnahmen', status: 'Es sind Ausnahmen aktiv.' },
			expiredExceptionEvictions: { label: 'Entfernte abgelaufene Ausnahmen', status: 'Abgelaufene Ausnahmen wurden entfernt.' },
			compromisedPolicyLatches: {
				label: 'Weiterhin gesperrte kompromittierte Richtlinien', status: 'Kompromittierte Richtlinien bleiben gesperrt.'
			},
			clear: 'Keine blockierten Anmeldeversuche, Ausnahmen oder Richtliniensperren gemeldet.',
			unavailable: 'Die Statistik zur älteren Authentifizierung ist nicht verfügbar. Versuchen Sie es später erneut.',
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
		/** Replace on scope or session changes. Pass null to withdraw the report and action. */
		report: CaLegacyAuthBlockReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const view = $derived(snapshot(report));

	// Late completions only update the request belonging to the old report and callback.
	class Refresh {
		phase = $state<'pending' | 'requested' | 'failed'>();
		readonly run: () => void | Promise<void>;

		constructor(run: () => void | Promise<void>) {
			this.run = run;
		}
	}
	const request = $derived.by(() => {
		if (!view) return null;
		const run = onRefresh;
		return typeof run === 'function' ? new Refresh(run) : null;
	});
	const phase = $derived(request?.phase);
	const busy = $derived(phase === 'pending');
	const findings = $derived(view?.filter(row => row.count > 0) ?? []);
	const status = $derived.by(() => {
		if (!view) return copy.unavailable;
		const parts = findings.map(({ key }) => copy[key].status);
		if (!parts.length) parts.push(copy.clear);
		if (phase) parts.push(copy[phase]);
		return parts.join($locale === "zh" ? "" : " ");
	});

	function format(n: number) {
		return numbers.format(n)
			.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '')
			.replaceAll("\u034f", "")
			.replace(/[\p{Zs}\p{Variation_Selector}\u115f\u1160\u3164\uffa0]/gu, '');
	}

	let header: HTMLElement;
	let heading: HTMLHeadingElement;
	$effect.pre(() => {
		if (!request && header?.querySelector('button') === document.activeElement) heading.focus();
	});

	async function refresh() {
		const current = request;
		if (!current || busy) return;
		current.phase = 'pending';
		try {
			const { run } = current;
			await run();
			current.phase = 'requested';
		} catch {
			current.phase = 'failed';
		}
	}
</script>

<section class="ca-legacy-auth-block" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if request}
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
	<p id="{uid}-status" role="status" aria-atomic="true">
		<span class="status-dot" class:warning={!view || findings.length > 0 || phase === 'failed'} aria-hidden="true"></span>{status}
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
	.ca-legacy-auth-block {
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
	.status-dot {
		display: inline-block;
		vertical-align: middle;
		margin-inline-end: var(--space-2);
		width: var(--space-2);
		height: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.status-dot.warning { background: var(--warning-solid); }
	dl {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(22ch, 100%), 1fr));
		gap: var(--space-3);
	}
	dl div { display: grid; grid-template-rows: 1fr auto; }
	dd {
		font-size: var(--text-lg);
		font-weight: var(--weight-semibold);
		font-variant-numeric: tabular-nums;
	}
	.refresh-spinner { display: inline-flex; }
	.ca-legacy-auth-block :global(button.sj-btn) {
		height: auto;
		min-width: var(--control-height);
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
	}
	.ca-legacy-auth-block :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.ca-legacy-auth-block :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.ca-legacy-auth-block :global(button.sj-btn) { border-color: var(--text-caption); }
		.ca-legacy-auth-block :global(button.sj-btn:hover:not(:disabled, [aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.ca-legacy-auth-block :global(button.sj-btn[aria-disabled='true']),
		.ca-legacy-auth-block :global(button.sj-btn[aria-disabled='true']:hover),
		.ca-legacy-auth-block :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .ca-legacy-auth-block :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.ca-legacy-auth-block, .ca-legacy-auth-block :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.ca-legacy-auth-block, p, dt { color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.ca-legacy-auth-block :global(button.sj-btn:hover:not(:disabled, [aria-disabled='true'])) {
			border-color: Highlight;
		}
		.ca-legacy-auth-block :global(button.sj-btn[aria-disabled='true']),
		.ca-legacy-auth-block :global(button.sj-btn[aria-disabled='true']:hover),
		.ca-legacy-auth-block :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .ca-legacy-auth-block :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
