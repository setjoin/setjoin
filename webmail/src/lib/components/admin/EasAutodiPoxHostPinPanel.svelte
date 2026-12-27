<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const fields = ['verifiedRedirects', 'ssrfIpDenials', 'credLeakBlocks', 'wipeFencedLatches'] as const;
	type Field = (typeof fields)[number];

	/** Aggregate POX redirect checks for one authorized scope. */
	export type EasAutodiPoxHostPinSummary = Readonly<Record<Field, number>>;

	function snapshot(summary: EasAutodiPoxHostPinSummary | null) {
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
		title: 'Exchange Autodiscover POX host pinning',
		verifiedRedirects: { label: 'Verified redirects' },
		ssrfIpDenials: {
			label: 'SSRF or IP denials',
			warning: 'SSRF or IP checks blocked redirects.'
		},
		credLeakBlocks: {
			label: 'Redirects blocked to protect credentials',
			warning: 'Autodiscover blocked redirects that could expose credentials.'
		},
		wipeFencedLatches: {
			label: 'Active remote wipe blocks',
			warning: 'Remote wipe requests still block redirects for affected devices.'
		},
		empty: 'No POX redirects or blocks reported.',
		clear: 'Redirects verified. No blocks reported.',
		unavailable: 'POX redirect counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Refresh failed. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'Exchange 自动发现（POX）重定向主机绑定',
			verifiedRedirects: { label: '已验证的重定向次数' },
			ssrfIpDenials: {
				label: 'SSRF 或 IP 检查拒绝次数',
				warning: 'SSRF 或 IP 检查已拦截重定向。'
			},
			credLeakBlocks: {
				label: '为防止凭据泄露而拦截的重定向次数',
				warning: '自动发现已拦截可能导致凭据泄露的重定向。'
			},
			wipeFencedLatches: {
				label: '仍生效的远程擦除限制数',
				warning: '因已请求远程擦除，受影响设备的重定向仍被阻止。'
			},
			empty: '暂无 POX 重定向或拦截记录。',
			clear: '重定向已通过验证。暂无拦截记录。',
			unavailable: '暂时无法获取 POX 重定向统计信息。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新统计信息…', requested: '已请求刷新。',
			failed: '刷新失败。请您重试。'
		},
		de: {
			title: 'Hostbindung für Exchange Autodiscover (POX)',
			verifiedRedirects: { label: 'Geprüfte Weiterleitungen' },
			ssrfIpDenials: {
				label: 'Ablehnungen durch SSRF- oder IP-Prüfungen',
				warning: 'SSRF- oder IP-Prüfungen haben Weiterleitungen blockiert.'
			},
			credLeakBlocks: {
				label: 'Zum Schutz von Anmeldedaten blockierte Weiterleitungen',
				warning: 'Autodiscover hat Weiterleitungen blockiert, die Anmeldedaten preisgeben könnten.'
			},
			wipeFencedLatches: {
				label: 'Aktive Sperren durch Fernlöschung',
				warning: 'Angeforderte Fernlöschungen blockieren weiterhin Weiterleitungen für betroffene Geräte.'
			},
			empty: 'Keine POX-Weiterleitungen oder Sperren gemeldet.',
			clear: 'Weiterleitungen geprüft. Keine Sperren gemeldet.',
			unavailable: 'Die Zahlen für POX-Weiterleitungen sind nicht verfügbar. Versuchen Sie es später erneut.',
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
		summary: EasAutodiPoxHostPinSummary | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const rows = $derived(snapshot(summary));
	const action = $derived.by(() => {
		if (!rows) return null;
		const run = onRefresh;
		return typeof run === 'function' ? { run } : null;
	});
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const status = $derived.by(() => {
		if (!rows) return { warning: true, text: copy.unavailable };

		const parts: string[] = [];
		let baseline = copy.empty;
		for (const { field, count } of rows) {
			if (!count) continue;
			if (field === 'verifiedRedirects') baseline = copy.clear;
			else parts.push(copy[field].warning);
		}
		const warning = parts.length > 0 || phase === 'failed';
		if (!parts.length) parts.push(baseline);
		if (phase) parts.push(copy[phase]);
		return { warning, text: parts.join($locale === "zh" ? "" : " ") };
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

<section class="autodi-pox-host-pin" lang={$locale} aria-labelledby="{uid}-title">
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
	<p id="{uid}-status" role="status" aria-atomic="true" class:warning={status.warning}>
		<span class="status-dot" aria-hidden="true"></span>{status.text}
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
	.autodi-pox-host-pin {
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
	.autodi-pox-host-pin :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		white-space: normal;
		overflow-wrap: anywhere;
		padding-block: var(--space-1);
	}
	.autodi-pox-host-pin :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.autodi-pox-host-pin :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.autodi-pox-host-pin :global(button.sj-btn) { border-color: var(--border-active); }
		.autodi-pox-host-pin :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.autodi-pox-host-pin :global(button.sj-btn[aria-disabled='true']),
		.autodi-pox-host-pin :global(button.sj-btn[aria-disabled='true']:hover),
		.autodi-pox-host-pin :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .autodi-pox-host-pin :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.autodi-pox-host-pin, .autodi-pox-host-pin :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.autodi-pox-host-pin, dt, p, .warning { color: CanvasText; }
		dl { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.autodi-pox-host-pin :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.autodi-pox-host-pin :global(button.sj-btn[aria-disabled='true']),
		.autodi-pox-host-pin :global(button.sj-btn[aria-disabled='true']:hover),
		.autodi-pox-host-pin :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .autodi-pox-host-pin :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
