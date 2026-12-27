<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const fields = ['verifiedHttpsHops', 'ssrfIpDenials', 'loopCapRefusals', 'wipeFencedBlocks'] as const;
	type Field = (typeof fields)[number];

	/** Aggregate redirect events for one authorized scope. */
	export type EasAutodiRedirectSummary = Readonly<Record<Field, number>>;

	function snapshot(summary: EasAutodiRedirectSummary | null) {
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
		title: 'Exchange Autodiscover redirects',
		verifiedHttpsHops: { label: 'Verified HTTPS hops' },
		ssrfIpDenials: {
			label: 'SSRF or IP denials',
			warning: 'SSRF or IP checks blocked redirects.'
		},
		loopCapRefusals: {
			label: 'Loop or hop limit refusals',
			warning: 'Autodiscover stopped a redirect loop or reached the hop limit.'
		},
		wipeFencedBlocks: {
			label: 'Redirects blocked by remote wipe',
			warning: 'A remote wipe blocked redirects.'
		},
		empty: 'No Autodiscover redirects reported.',
		clear: 'HTTPS hops verified. No redirects blocked.',
		unavailable: 'Redirect counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Refresh failed. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'Exchange 自动发现重定向',
			verifiedHttpsHops: { label: '已验证的 HTTPS 跳转次数' },
			ssrfIpDenials: {
				label: 'SSRF 或 IP 检查拒绝次数',
				warning: 'SSRF 或 IP 检查已拦截重定向。'
			},
			loopCapRefusals: {
				label: '因循环或跳转次数超限而拒绝的重定向次数',
				warning: '自动发现检测到重定向循环或已达到跳转次数上限。'
			},
			wipeFencedBlocks: {
				label: '因远程擦除而拦截的重定向次数',
				warning: '远程擦除已阻止重定向。'
			},
			empty: '暂无自动发现重定向记录。',
			clear: 'HTTPS 跳转已通过验证。没有重定向被拦截。',
			unavailable: '暂时无法获取重定向统计信息。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新统计信息…', requested: '已请求刷新。',
			failed: '刷新失败。请您重试。'
		},
		de: {
			title: 'Weiterleitungen bei Exchange Autodiscover',
			verifiedHttpsHops: { label: 'Geprüfte HTTPS-Sprünge' },
			ssrfIpDenials: {
				label: 'Ablehnungen durch SSRF- oder IP-Prüfungen',
				warning: 'SSRF- oder IP-Prüfungen haben Weiterleitungen blockiert.'
			},
			loopCapRefusals: {
				label: 'Ablehnungen wegen Schleifen oder zu vieler Sprünge',
				warning: 'Autodiscover hat eine Weiterleitungsschleife erkannt oder die Höchstzahl an Sprüngen erreicht.'
			},
			wipeFencedBlocks: {
				label: 'Durch Fernlöschung blockierte Weiterleitungen',
				warning: 'Eine Fernlöschung hat Weiterleitungen blockiert.'
			},
			empty: 'Keine Autodiscover-Weiterleitungen gemeldet.',
			clear: 'HTTPS-Sprünge geprüft. Keine Weiterleitungen blockiert.',
			unavailable: 'Die Weiterleitungszahlen sind nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Zahlen aktualisieren', pending: 'Zahlen werden aktualisiert…', requested: 'Aktualisierung angefordert.',
			failed: 'Aktualisierung fehlgeschlagen. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { summary, onRefresh }: {
		/** Replace on scope changes. Null withdraws both counts and refresh. */
		summary: EasAutodiRedirectSummary | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const rows = $derived(snapshot(summary));
	const action = $derived(rows && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const warnings = $derived.by(() => {
		if (!rows) return [copy.unavailable];
		const notices = [];
		for (const { field, count } of rows) {
			if (field !== 'verifiedHttpsHops' && count > 0) notices.push(copy[field].warning);
		}
		return notices;
	});
	const status = $derived.by(() => {
		const parts = warnings.length ? [...warnings] : [rows?.some(row => row.count > 0) ? copy.clear : copy.empty];
		if (phase) parts.push(copy[phase]);
		return parts.join($locale === "zh" ? "" : " ");
	});
	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	function format(n: number) {
		return numbers.format(n).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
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

<section class="autodi-redirect" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-disabled={busy} aria-busy={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				<span class="refresh-icon" aria-hidden="true">
					{#if busy}
						<Spinner size={16} label={copy.pending} />
					{:else}
						<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />
					{/if}
				</span>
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
	.autodi-redirect {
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
	.autodi-redirect :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		white-space: normal;
		overflow-wrap: anywhere;
		padding-block: var(--space-1);
	}
	.autodi-redirect :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.autodi-redirect :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.autodi-redirect :global(button.sj-btn) { border-color: var(--border-active); }
		.autodi-redirect :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.autodi-redirect :global(button.sj-btn[aria-disabled='true']),
		.autodi-redirect :global(button.sj-btn[aria-disabled='true']:hover),
		.autodi-redirect :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .autodi-redirect :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.autodi-redirect, .autodi-redirect :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.autodi-redirect, dt, p, .warning { color: CanvasText; }
		dl { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.autodi-redirect :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.autodi-redirect :global(button.sj-btn[aria-disabled='true']),
		.autodi-redirect :global(button.sj-btn[aria-disabled='true']:hover),
		.autodi-redirect :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .autodi-redirect :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
