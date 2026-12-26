<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	export interface MtaStsCacheEntry {
		domain: string;
		mode: 'enforce' | 'testing' | 'none';
		/** Absolute Unix time in milliseconds. Refreshes must not restart the TTL. */
		expiresAtMs: number;
		/** Historical count supplied by the server, independent of the current mode. */
		blockedDowngrades: number;
	}

	const messages = {
		en: {
			title: 'MTA-STS policy cache', domain: 'Domain', mode: 'Policy mode', ttl: 'Time left (TTL)',
			blocked: 'Blocked downgrades', expired: 'Expired', days: 'd', count: 'Cached domains',
			region: 'Cached domains',
			warning: 'TLS downgrade attempts were blocked. Review the affected domains below.',
			unavailable: 'Policy cache unavailable.', empty: 'No cached policies.',
			refresh: 'Refresh status', pending: 'Refreshing cache status…',
			failed: 'Could not refresh the status. Please try again.'
		},
		zh: {
			title: 'MTA-STS 策略缓存', domain: '域名', mode: '策略模式', ttl: '剩余时间（TTL）',
			blocked: '已阻止的降级次数', expired: '已过期', days: '天', count: '已缓存的域名数',
			region: '已缓存的域名',
			warning: '已阻止 TLS 降级尝试。请您查看下方受影响的域名。',
			unavailable: '策略缓存不可用。', empty: '暂无缓存的策略。',
			refresh: '刷新状态', pending: '正在刷新缓存状态…', failed: '无法刷新状态。请您重试。'
		},
		de: {
			title: 'MTA-STS-Richtliniencache', domain: 'Domäne', mode: 'Richtlinienmodus', ttl: 'Restlaufzeit (TTL)',
			blocked: 'Blockierte Downgrades', expired: 'Abgelaufen', days: 'Tg.', count: 'Gespeicherte Domänen',
			region: 'Gespeicherte Domänen',
			warning: 'TLS-Downgrade-Versuche wurden blockiert. Prüfen Sie die betroffenen Domänen unten.',
			unavailable: 'Der Richtliniencache ist nicht verfügbar.', empty: 'Keine Richtlinien im Cache.',
			refresh: 'Status aktualisieren', pending: 'Der Cache-Status wird aktualisiert…',
			failed: 'Der Status konnte nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, Record<string, string>>;

	function inspect(entries: readonly MtaStsCacheEntry[] | null) {
		if (!Array.isArray(entries) || entries.length > 1000) return null;
		const rows: MtaStsCacheEntry[] = [];
		for (const entry of entries) {
			if (typeof entry?.domain !== 'string' || entry.domain.length > 253) return null;
			const { domain: raw, mode, expiresAtMs, blockedDowngrades }: MtaStsCacheEntry = entry;
			const domain = raw.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').trim();
			if (!domain.includes('.') || !domain.split('.').every(label =>
				/^[\p{L}\p{N}](?:[\p{L}\p{N}\p{M}-]{0,61}[\p{L}\p{N}\p{M}])?$/u.test(label)
			)) return null;
			if (mode !== 'enforce' && mode !== 'testing' && mode !== 'none') return null;
			if (!Number.isSafeInteger(expiresAtMs) || expiresAtMs < 0 ||
				!Number.isSafeInteger(blockedDowngrades) || blockedDowngrades < 0) return null;
			rows.push({ domain, mode, expiresAtMs, blockedDowngrades });
		}
		if (new Set(rows.map(row => row.domain.toLowerCase())).size !== rows.length) return null;
		return rows;
	}

	function countdown(seconds: number, dayUnit: string) {
		const days = Math.floor(seconds / 86400);
		const clock = [Math.floor(seconds / 3600) % 24, Math.floor(seconds / 60) % 60, seconds % 60]
			.map(value => String(value).padStart(2, '0')).join(':');
		return days ? `${days} ${dayUnit} ${clock}` : clock;
	}
</script>

<script lang="ts">
	import { Button } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';

	let { entries, onRefresh }: {
		/** One authorized snapshot. Use null to withdraw it and [] for a confirmed empty cache. */
		entries: readonly MtaStsCacheEntry[] | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const text = $derived({ ...messages[$locale], number: new Intl.NumberFormat(localeCode()) });
	const rows = $derived(inspect(entries));
	const hasBlocks = $derived(rows?.some(row => row.blockedDowngrades > 0));
	let now = $state(Date.now());

	// One clock for the snapshot. Recompute from absolute time after background tab throttling.
	$effect(() => {
		if (!rows?.length) return;
		const expiries = rows.map(row => row.expiresAtMs).sort((a, b) => a - b);
		let timer: ReturnType<typeof setTimeout>;
		function update() {
			const current = Date.now();
			now = current;
			const next = expiries.find(expiry => expiry > current);
			if (next !== undefined) timer = setTimeout(update, Math.min(1000, next - current));
		}
		update();
		return () => clearTimeout(timer);
	});

	let status: HTMLParagraphElement;
	let header: HTMLElement;
	let scroller = $state<HTMLDivElement>();
	const canRefresh = $derived(rows !== null && typeof onRefresh === 'function');
	const context = $derived({ rows, onRefresh });
	let request = $state.raw<{ context: typeof context; state: 'pending' | 'failed' }>();
	const pending = $derived(request?.state === 'pending');

	$effect.pre(() => {
		if (request && request.context !== context) request = undefined;
		const losingButton = !canRefresh || pending;
		const losingTable = !rows?.length;
		const active = document.activeElement;
		if ((losingButton && header?.contains(active)) || (losingTable && active === scroller)) {
			status.focus();
		}
	});

	async function refresh() {
		if (!canRefresh || !onRefresh || pending) return;
		const current = { context, state: 'pending' } as const;
		request = current;
		try {
			await onRefresh();
			if (request === current) request = undefined;
		} catch {
			if (request === current) request = { context: current.context, state: 'failed' };
		}
	}
</script>

<section class="sts-cache" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title">{text.title}</h2>
		{#if canRefresh}
			<Button variant="secondary" disabled={pending} aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{text.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" bind:this={status} role="status" aria-atomic="true" tabindex="-1">
		{#if rows === null}{text.unavailable}
		{:else if request}{text[request.state]}
		{:else if !rows.length}{text.empty}
		{:else}{text.count} · {text.number.format(rows.length)}{/if}
	</p>
	{#if rows?.length}
		{#if hasBlocks}
			<p role="alert">{text.warning}</p>
		{/if}
		<!-- svelte-ignore a11y_no_noninteractive_tabindex (keyboard scrolling for wide tables) -->
		<div class="sts-scroll" bind:this={scroller} role="region" aria-label={text.region} tabindex="0">
			<table aria-labelledby="{uid}-title">
				<thead>
					<tr>
						<th scope="col">{text.domain}</th>
						<th scope="col">{text.mode}</th>
						<th scope="col">{text.ttl}</th>
						<th scope="col">{text.blocked}</th>
					</tr>
				</thead>
				<tbody>
					{#each rows as row (row.domain)}
						{@const seconds = Math.ceil((row.expiresAtMs - now) / 1000)}
						<tr>
							<th scope="row"><bdi dir="auto">{row.domain}</bdi></th>
							<td><code>{row.mode}</code></td>
							<td>
								{#if seconds > 0}
									<time datetime="PT{seconds}S">{countdown(seconds, text.days)}</time>
								{:else}
									<strong>{text.expired}</strong>
								{/if}
							</td>
							<td>
								<span class:sts-blocked={row.blockedDowngrades > 0}>{text.number.format(row.blockedDowngrades)}</span>
							</td>
						</tr>
					{/each}
				</tbody>
			</table>
		</div>
	{/if}
</section>

<style>
	.sts-cache {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-3);
		padding: var(--space-4);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-lg);
		background: var(--surface-card);
		color: var(--text-primary);
		overflow-wrap: anywhere;
	}
	header {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-2);
	}
	h2, p { margin: 0; }
	h2 { font-size: var(--text-xl); }
	p, thead { color: var(--text-secondary); font-size: var(--text-sm); }
	.sts-cache header :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
	}
	.sts-scroll { overflow-x: auto; }
	table { width: 100%; border-collapse: collapse; font-variant-numeric: tabular-nums; }
	th, td {
		padding: var(--space-2) var(--space-3);
		border-bottom: 1px solid var(--border-default);
		text-align: start;
		overflow-wrap: normal;
	}
	th { font-weight: var(--weight-semibold); }
	thead { background: var(--surface-sunken); }
	th[scope="row"] { min-width: calc(2 * var(--space-16)); overflow-wrap: anywhere; }
	th:last-child, td:last-child { text-align: end; }
	code, time { font-family: var(--font-mono); font-size: var(--text-sm); }
	[role="alert"], .sts-blocked {
		background: var(--warning-bg);
		color: var(--warning-fg);
		border-radius: var(--radius-sm);
	}
	[role="alert"] { padding: var(--space-3); }
	.sts-blocked { padding: var(--space-1) var(--space-2); font-weight: var(--weight-semibold); }
	.sts-blocked::before {
		content: '';
		display: inline-block;
		width: var(--space-2);
		height: var(--space-2);
		margin-inline-end: var(--space-1);
		background: currentcolor;
		border-radius: var(--radius-full);
	}

	@media (pointer: coarse), (max-width: 767px) {
		.sts-cache header :global(button.sj-btn) { min-height: var(--touch-target-min); min-width: var(--touch-target-min); }
	}

	@media (forced-colors: none) {
		p:focus, .sts-scroll:focus-visible, .sts-cache header :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.sts-cache, [role="alert"], .sts-blocked, .sts-cache header :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		p, thead, .sts-blocked { color: CanvasText; }
		.sts-blocked::before { border: 1px solid CanvasText; }
		th, td { border-color: ButtonBorder; }
		.sts-cache header :global(button.sj-btn:disabled) { color: GrayText; border-color: GrayText; }
		p:focus, .sts-scroll:focus-visible, .sts-cache header :global(button.sj-btn:focus-visible) {
			outline: 2px solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
