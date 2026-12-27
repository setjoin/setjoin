<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = [
		['pinnedDeliveries', null],
		['fallbackBanRefusals', 'blocked'],
		['sanMismatchDenials', 'mismatch'],
		['revokedConnectorLatches', 'revoked']
	] as const;

	/** Authorized outbound totals only. Connector identities and TLS evidence stay on the server. */
	export type TransportTlsRoutePinReport = Readonly<Record<(typeof metrics)[number][0], number>>;

	function snapshot(report: TransportTlsRoutePinReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const rows = [];
			for (const [key, warning] of metrics) {
				// A getter can remove a later field. Check ownership immediately before each read.
				if (!Object.hasOwn(report, key)) return null;
				const n = report[key];
				if (!Number.isSafeInteger(n) || n < 0) return null;
				rows.push({ key, count: n || 0, warning: n > 0 ? warning : null });
			}
			return rows;
		} catch {
			return null;
		}
	}

	const en = {
		title: 'Outbound connectors with pinned TLS routes',
		pinnedDeliveries: 'Pinned deliveries',
		fallbackBanRefusals: 'Fallback attempts blocked by policy',
		sanMismatchDenials: 'SAN mismatch denials',
		revokedConnectorLatches: 'Revoked connector lockouts',
		blocked: 'Policy blocked fallback attempts.',
		mismatch: 'Deliveries were denied because the certificate SAN did not match.',
		revoked: 'Revoked connectors were locked out.',
		clear: 'No fallback refusals, SAN mismatches or connector lockouts reported.',
		empty: 'No activity reported for pinned TLS routes.',
		unavailable: 'TLS route counts are unavailable. Please try again later.',
		refresh: 'Refresh counts',
		pending: 'Refreshing counts…',
		requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: '出站连接器的强制 TLS 路由固定策略',
			pinnedDeliveries: '通过固定路由投递的次数',
			fallbackBanRefusals: '策略阻止回退的次数',
			sanMismatchDenials: '因 SAN 不匹配而拒绝投递的次数',
			revokedConnectorLatches: '已撤销连接器的锁定次数',
			blocked: '策略已阻止回退尝试。',
			mismatch: '因证书 SAN 不匹配，部分投递已被拒绝。',
			revoked: '已撤销的连接器已被锁定。',
			clear: '未报告回退被拒绝、SAN 不匹配或连接器被锁定的情况。',
			empty: '暂无固定 TLS 路由的活动记录。',
			unavailable: '暂时无法获取 TLS 路由统计信息。请您稍后再试。',
			refresh: '刷新统计',
			pending: '正在刷新统计…',
			requested: '已请求刷新。',
			failed: '无法刷新统计信息。请您重试。'
		},
		de: {
			title: 'Ausgehende Konnektoren mit festen TLS-Routen',
			pinnedDeliveries: 'Zustellungen über feste TLS-Routen',
			fallbackBanRefusals: 'Durch Richtlinien blockierte Ausweichversuche',
			sanMismatchDenials: 'Ablehnungen wegen SAN-Abweichungen',
			revokedConnectorLatches: 'Sperren für widerrufene Konnektoren',
			blocked: 'Die Richtlinie hat Ausweichversuche blockiert.',
			mismatch: 'Zustellungen wurden wegen abweichender SAN-Einträge im Zertifikat abgelehnt.',
			revoked: 'Widerrufene Konnektoren wurden gesperrt.',
			clear: 'Keine blockierten Ausweichversuche, SAN-Abweichungen oder Konnektorsperren gemeldet.',
			empty: 'Keine Aktivität auf festen TLS-Routen gemeldet.',
			unavailable: 'Die Zahlen zu TLS-Routen sind nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Zahlen aktualisieren',
			pending: 'Zahlen werden aktualisiert…',
			requested: 'Aktualisierung angefordert.',
			failed: 'Die Zahlen konnten nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace the authorized report when the scope changes. Pass null to withdraw it. */
		report: TransportTlsRoutePinReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const rows = $derived(snapshot(report));
	const warnings = $derived(rows?.flatMap(row => row.warning ? [copy[row.warning]] : []) ?? []);
	// A new report or handler retires any in-flight refresh, even if the same handler returns.
	const action = $derived(rows && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const status = $derived.by(() => {
		if (!rows) return copy.unavailable;
		const separator = $locale === "zh" ? "" : " ";
		const summary = warnings.join(separator) || (rows.some(row => row.count > 0) ? copy.clear : copy.empty);
		return phase ? summary + separator + copy[phase] : summary;
	});
	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	function format(n: number) {
		return numbers.format(n)
			.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '')
			.replaceAll("\u034f", "")
			.replace(/\p{Zs}/gu, '')
			.replace(/[\u115f\u1160\u3164\uffa0]|[\ufe00-\ufe0f]|[\u{e0100}-\u{e01ef}]/gu, '');
	}

	$effect.pre(() => {
		// Move focus while the withdrawn button is still connected.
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

<section class="route-pin" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-busy={busy} aria-disabled={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					{#if busy}
						<span class="route-spinner" aria-hidden="true"><Spinner size={16} label={copy.pending} /></span>
					{:else}
						<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />
					{/if}
				{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true">
		<span class="route-dot" class:warning={!rows || warnings.length > 0 || phase === 'failed'} aria-hidden="true"></span>{status}
	</p>
	{#if rows}
		<dl>
			{#each rows as { key, count } (key)}
				<div>
					<dt>{copy[key]}</dt>
					<dd><bdi dir="auto">{format(count)}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.route-pin {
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
	.route-dot {
		display: inline-block;
		vertical-align: middle;
		margin-inline-end: var(--space-2);
		width: var(--space-2);
		height: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.route-dot.warning { background: var(--warning-solid); }
	dl {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(24ch, 100%), 1fr));
		gap: var(--space-3);
	}
	dl div { display: grid; grid-template-rows: 1fr auto; }
	dd {
		font-size: var(--text-lg);
		font-weight: var(--weight-semibold);
		font-variant-numeric: tabular-nums;
	}
	.route-spinner { display: inline-flex; }
	.route-pin :global(button.sj-btn) {
		height: auto;
		min-width: var(--control-height);
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
	}
	.route-pin :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.route-pin :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.route-pin :global(button.sj-btn) { border-color: var(--text-caption); }
		.route-pin :global(button.sj-btn:hover:not(:disabled, [aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.route-pin :global(button.sj-btn[aria-disabled='true']),
		.route-pin :global(button.sj-btn[aria-disabled='true']:hover),
		.route-pin :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .route-pin :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.route-pin, .route-pin :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.route-pin, p, dt { color: CanvasText; }
		.route-dot { border: 1px solid CanvasText; }
		.route-pin :global(button.sj-btn:hover:not(:disabled, [aria-disabled='true'])) {
			border-color: Highlight;
		}
		.route-pin :global(button.sj-btn[aria-disabled='true']),
		.route-pin :global(button.sj-btn[aria-disabled='true']:hover),
		.route-pin :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .route-pin :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
