<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const fields = [
		'permittedSignIns', 'blockedRegions', 'anonProxyDenials', 'revokedPolicyLatches'
	] as const;
	type Field = (typeof fields)[number];

	/** Server totals for one authorized scope. Policy locks can outlast the reporting window. */
	export type CaCountryGeoBlockReport = Readonly<Record<Field, number>>;

	function snapshot(report: CaCountryGeoBlockReport | null) {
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
		title: 'Conditional Access — Country and region blocking',
		permittedSignIns: 'Permitted sign-ins',
		blockedRegions: 'Blocked regions',
		anonProxyDenials: 'Anonymous proxy denials',
		revokedPolicyLatches: 'Revoked policies still locked',
		regions: 'Some regions are blocked.',
		proxies: 'Sign-ins through anonymous proxies were denied.',
		revoked: 'Revoked policies remain locked.',
		clear: 'Sign-ins were permitted. No restrictions were reported.',
		empty: 'No sign-ins or restrictions reported.',
		unavailable: 'Geo-blocking counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: '条件访问 — 国家和地区限制',
			permittedSignIns: '获准登录次数',
			blockedRegions: '已封锁的地区数',
			anonProxyDenials: '因使用匿名代理被拒绝的登录次数',
			revokedPolicyLatches: '仍被锁定的已撤销策略数',
			regions: '部分地区已被封锁。',
			proxies: '已拒绝通过匿名代理登录的请求。',
			revoked: '已撤销的策略仍处于锁定状态。',
			clear: '已有登录获准，未报告任何限制。',
			empty: '暂无登录或限制记录。',
			unavailable: '暂时无法获取地理限制统计数据。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新统计…', requested: '已请求刷新。',
			failed: '无法刷新统计数据。请您重试。'
		},
		de: {
			title: 'Bedingter Zugriff — Länder- und Regionssperren',
			permittedSignIns: 'Zugelassene Anmeldungen',
			blockedRegions: 'Gesperrte Regionen',
			anonProxyDenials: 'Abgelehnte Anmeldungen über anonyme Proxys',
			revokedPolicyLatches: 'Weiterhin gesperrte widerrufene Richtlinien',
			regions: 'Einige Regionen sind gesperrt.',
			proxies: 'Anmeldungen über anonyme Proxys wurden abgelehnt.',
			revoked: 'Widerrufene Richtlinien bleiben gesperrt.',
			clear: 'Anmeldungen wurden zugelassen. Es wurden keine Einschränkungen gemeldet.',
			empty: 'Keine Anmeldungen oder Einschränkungen gemeldet.',
			unavailable: 'Die Statistik zu geografischen Sperren ist nicht verfügbar. Versuchen Sie es später erneut.',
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
		report: CaCountryGeoBlockReport | null;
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
	const critical = $derived(!!counts?.revokedPolicyLatches);
	const warning = $derived(!critical && (
		!counts || counts.blockedRegions > 0 || counts.anonProxyDenials > 0 || phase === 'failed'
	));
	const status = $derived.by(() => {
		if (!counts) return copy.unavailable;
		const notices = [];
		if (counts.blockedRegions) notices.push(copy.regions);
		if (counts.anonProxyDenials) notices.push(copy.proxies);
		if (counts.revokedPolicyLatches) notices.push(copy.revoked);
		if (!notices.length) notices.push(counts.permittedSignIns ? copy.clear : copy.empty);
		if (phase) notices.push(copy[phase]);
		return notices.join($locale === "zh" ? "" : " ");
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

<section class="ca-country-geo-block" lang={$locale} aria-labelledby="{uid}-title">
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
	.ca-country-geo-block {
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
	.ca-country-geo-block :global(button.sj-btn) {
		height: auto;
		min-width: var(--control-height);
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		box-shadow: none;
		border-color: var(--text-caption);
	}
	.ca-country-geo-block :global(button.sj-btn:hover:not([aria-disabled='true'])) {
		border-color: var(--text-primary);
	}
	.ca-country-geo-block :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.ca-country-geo-block :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.ca-country-geo-block :global(button.sj-btn[aria-disabled='true']),
		.ca-country-geo-block :global(button.sj-btn[aria-disabled='true']:hover),
		.ca-country-geo-block :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .ca-country-geo-block :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.ca-country-geo-block, .ca-country-geo-block :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.ca-country-geo-block, p, dt, .warning, .critical { color: CanvasText; }
		dl { border-color: CanvasText; }
		.dot { border: 1px solid CanvasText; }
		.ca-country-geo-block :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.ca-country-geo-block :global(button.sj-btn[aria-disabled='true']),
		.ca-country-geo-block :global(button.sj-btn[aria-disabled='true']:hover),
		.ca-country-geo-block :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .ca-country-geo-block :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
