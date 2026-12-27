<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const fields = [
		'admittedRedirects', 'depthLimitBlocks', 'ssrfPrivateIpDenials', 'quarantinedTenantLatches'
	] as const;
	type Field = (typeof fields)[number];

	/** Aggregate counts for one authorized scope. No redirect targets or tenant identifiers. */
	export type EasAutodiRedirectCapSummary = Readonly<Record<Field, number>>;

	function snapshot(summary: EasAutodiRedirectCapSummary | null) {
		try {
			if (!summary || typeof summary !== 'object' || Array.isArray(summary)) return null;
			const rows: { field: Field; count: number }[] = [];
			for (const field of fields) {
				// An earlier getter can remove a later counter. Check ownership just before reading.
				if (!Object.hasOwn(summary, field)) return null;
				const n = summary[field];
				if (!Number.isSafeInteger(n) || n < 0) return null;
				rows.push({ field, count: n || 0 });
			}
			return rows;
		} catch {
			return null;
		}
	}

	const en = {
		title: 'ActiveSync Autodiscover redirect limits',
		admittedRedirects: { label: 'Admitted redirects' },
		depthLimitBlocks: {
			label: 'Redirects blocked by the depth limit',
			warning: 'Redirect chains reached the depth limit.'
		},
		ssrfPrivateIpDenials: {
			label: 'SSRF or private IP denials',
			warning: 'SSRF or private IP checks blocked redirects.'
		},
		quarantinedTenantLatches: {
			label: 'Active blocks on quarantined tenants',
			warning: 'Redirects remain blocked for quarantined tenants.'
		},
		empty: 'No redirect activity reported.',
		clear: 'Redirects admitted. No blocks reported.',
		unavailable: 'Redirect counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Refresh failed. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'ActiveSync 自动发现重定向限制',
			admittedRedirects: { label: '获准重定向次数' },
			depthLimitBlocks: {
				label: '因达到重定向深度上限而拦截的次数',
				warning: '重定向链已达到深度上限。'
			},
			ssrfPrivateIpDenials: {
				label: 'SSRF 或私有 IP 检查拒绝次数',
				warning: 'SSRF 或私有 IP 检查已拦截重定向。'
			},
			quarantinedTenantLatches: {
				label: '重定向仍被阻止的隔离租户数',
				warning: '已隔离租户的重定向仍被阻止。'
			},
			empty: '暂无重定向记录。',
			clear: '已有重定向获准。暂无拦截记录。',
			unavailable: '暂时无法获取重定向统计信息。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新统计信息…', requested: '已请求刷新。',
			failed: '刷新失败。请您重试。'
		},
		de: {
			title: 'Weiterleitungslimits für ActiveSync Autodiscover',
			admittedRedirects: { label: 'Zugelassene Weiterleitungen' },
			depthLimitBlocks: {
				label: 'Sperren wegen zu vieler Weiterleitungen',
				warning: 'Weiterleitungsketten haben die maximale Tiefe erreicht.'
			},
			ssrfPrivateIpDenials: {
				label: 'Ablehnungen wegen SSRF oder privater IP-Adressen',
				warning: 'Der SSRF-Schutz oder die Prüfung auf private IP-Adressen hat Weiterleitungen blockiert.'
			},
			quarantinedTenantLatches: {
				label: 'Aktive Sperren für Mandanten in Quarantäne',
				warning: 'Weiterleitungen bleiben für Mandanten in Quarantäne gesperrt.'
			},
			empty: 'Keine Weiterleitungsaktivität gemeldet.',
			clear: 'Weiterleitungen zugelassen. Keine Sperren gemeldet.',
			unavailable: 'Die Weiterleitungszahlen sind nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Zahlen aktualisieren', pending: 'Zahlen werden aktualisiert…', requested: 'Aktualisierung angefordert.',
			failed: 'Aktualisierung fehlgeschlagen. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';

	let { summary, onRefresh }: {
		/** Replace on scope changes. Null withdraws both counts and refresh. */
		summary: EasAutodiRedirectCapSummary | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived({ ...messages[$locale], numbers: new Intl.NumberFormat(localeCode()) });
	const rows = $derived(snapshot(summary));
	const action = $derived.by(() => {
		if (!rows) return null;
		const run = onRefresh;
		return typeof run === 'function' ? { run } : null;
	});
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const warnings = $derived.by(() => {
		if (!rows) return [copy.unavailable];
		const notices = [];
		for (const { field, count } of rows) {
			if (field !== 'admittedRedirects' && count > 0) notices.push(copy[field].warning);
		}
		return notices;
	});
	const status = $derived.by(() => {
		const parts = [...warnings];
		if (!parts.length) parts.push(rows?.some(row => row.count > 0) ? copy.clear : copy.empty);
		if (phase) parts.push(copy[phase]);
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
		// Retire feedback on scope or callback changes, before removing a focused action.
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
			if (current === action) phase = 'requested';
		} catch {
			if (current === action) phase = 'failed';
		}
	}
</script>

<section class="autodi-redirect-cap" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-disabled={busy} aria-busy={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					{#if busy}
						<span class="refresh-icon" aria-hidden="true"><Spinner size={16} label={copy.pending} /></span>
					{:else}
						<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />
					{/if}
				{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true" class:warning={warnings.length > 0 || phase === 'failed'}>
		<span class="status-dot" aria-hidden="true"></span>{status}
	</p>
	{#if rows}
		<dl>
			{#each rows as row (row.field)}
				<div>
					<dt>{copy[row.field].label}</dt>
					<dd><bdi dir="auto">{format(row.count)}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.autodi-redirect-cap {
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
		align-items: center;
		flex-wrap: wrap;
		justify-content: space-between;
		gap: var(--space-2);
	}
	h2, dl, dd, p { margin: 0; }
	h2 { font-size: var(--text-xl); }
	dl {
		border-block-start: 1px solid var(--border-default);
		padding-block-start: var(--space-3);
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 22ch), 1fr));
		gap: var(--space-3);
	}
	dl div { display: grid; align-content: space-between; min-width: 0; }
	dt, p { color: var(--text-secondary); }
	dd {
		font-size: var(--text-xl);
		font-weight: var(--weight-semibold);
		font-variant-numeric: tabular-nums;
	}
	.status-dot {
		display: inline-block;
		vertical-align: middle;
		margin-inline-end: var(--space-2);
		width: var(--space-2);
		height: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.warning { color: var(--text-primary); font-weight: var(--weight-medium); }
	.warning .status-dot { background: var(--warning-solid); }
	.refresh-icon { display: inline-flex; flex: none; }
	.autodi-redirect-cap :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		white-space: normal;
		overflow-wrap: anywhere;
		padding-block: var(--space-1);
	}
	.autodi-redirect-cap :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.autodi-redirect-cap :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.autodi-redirect-cap :global(button.sj-btn) { border-color: var(--border-active); }
		.autodi-redirect-cap :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.autodi-redirect-cap :global(button.sj-btn[aria-disabled='true']),
		.autodi-redirect-cap :global(button.sj-btn[aria-disabled='true']:hover),
		.autodi-redirect-cap :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .autodi-redirect-cap :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.autodi-redirect-cap, .autodi-redirect-cap :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.autodi-redirect-cap, dt, p, .warning { color: CanvasText; }
		dl { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.autodi-redirect-cap :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.autodi-redirect-cap :global(button.sj-btn[aria-disabled='true']),
		.autodi-redirect-cap :global(button.sj-btn[aria-disabled='true']:hover),
		.autodi-redirect-cap :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .autodi-redirect-cap :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
