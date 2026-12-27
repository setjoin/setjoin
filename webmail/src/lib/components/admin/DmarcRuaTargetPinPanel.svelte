<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const restrictions = ['externalAuthDenials', 'countCapBlocks', 'revokedPolicyLatches'] as const;
	const counters = ['admittedPinnedUris', ...restrictions] as const;

	/** Authorized totals across rua and ruf. Target details stay on the server. */
	export type DmarcRuaTargetPinReport = Readonly<Record<(typeof counters)[number], number>>;

	function snapshot(report: DmarcRuaTargetPinReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const rows = [];
			for (const key of counters) {
				// An earlier getter can remove an own field and expose a prototype value.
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
		title: 'DMARC report target pinning (rua/ruf)',
		admittedPinnedUris: 'Pinned URIs admitted',
		externalAuthDenials: 'External authorization denials',
		countCapBlocks: 'Blocks for exceeding the URI count limit',
		revokedPolicyLatches: 'Persistent blocks for revoked policies',
		warnings: {
			externalAuthDenials: 'External targets lacked authorization.',
			countCapBlocks: 'The combined rua/ruf URI count exceeded the limit.',
			revokedPolicyLatches: 'Revoked policies triggered persistent blocks.'
		},
		clear: 'Pinned targets were admitted without denials or blocks.',
		empty: 'No DMARC report target checks recorded.',
		unavailable: 'DMARC report target counts are unavailable. Please try again later.',
		refresh: 'Refresh counts',
		pending: 'Refreshing counts…',
		requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'DMARC 报告目标固定校验（rua/ruf）',
			admittedPinnedUris: '已放行的固定 URI 数',
			externalAuthDenials: '因外部目标未获授权而拒绝的次数',
			countCapBlocks: '因 URI 数量超限而拦截的次数',
			revokedPolicyLatches: '因策略撤销而触发持续拦截的次数',
			warnings: {
				externalAuthDenials: '外部目标未获授权。',
				countCapBlocks: 'rua 和 ruf 的 URI 总数超出上限。',
				revokedPolicyLatches: '已撤销的策略触发了持续拦截。'
			},
			clear: '已放行固定目标，未发生拒绝或拦截。',
			empty: '暂无 DMARC 报告目标校验记录。',
			unavailable: '暂时无法获取 DMARC 报告目标统计数据。请您稍后再试。',
			refresh: '刷新统计',
			pending: '正在刷新统计数据…',
			requested: '已请求刷新。',
			failed: '无法刷新统计数据。请您重试。'
		},
		de: {
			title: 'Zielbindung für DMARC-Berichte (rua/ruf)',
			admittedPinnedUris: 'Zugelassene festgelegte URIs',
			externalAuthDenials: 'Ablehnungen wegen fehlender externer Autorisierung',
			countCapBlocks: 'Sperren wegen zu vieler URIs',
			revokedPolicyLatches: 'Dauerhafte Sperren für widerrufene Richtlinien',
			warnings: {
				externalAuthDenials: 'Für externe Ziele fehlte die Autorisierung.',
				countCapBlocks: 'Die Gesamtzahl der URIs in rua und ruf überschritt den Grenzwert.',
				revokedPolicyLatches: 'Widerrufene Richtlinien lösten dauerhafte Sperren aus.'
			},
			clear: 'Festgelegte Ziele wurden ohne Ablehnungen oder Sperren zugelassen.',
			empty: 'Keine Prüfungen der DMARC-Berichtsziele erfasst.',
			unavailable: 'Die Zahlen zu DMARC-Berichtszielen sind nicht verfügbar. Versuchen Sie es später erneut.',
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
	import { locale, localeCode } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace on scope changes. Pass null to withdraw the counts and refresh action. */
		report: DmarcRuaTargetPinReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived({ ...messages[$locale], numbers: new Intl.NumberFormat(localeCode()) });
	const rows = $derived(snapshot(report));
	const warnings = $derived(rows?.flatMap(({ key, count }) =>
		key !== 'admittedPinnedUris' && count > 0 ? [copy.warnings[key]] : []
	) ?? []);

	// Each report and handler pair owns its refresh feedback, independent of locale.
	const action = $derived.by(() => {
		if (!rows) return null;
		const run = onRefresh;
		return typeof run === 'function' ? { run } : null;
	});
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const warning = $derived(!rows || warnings.length > 0 || phase === 'failed');
	const status = $derived.by(() => {
		if (!rows) return copy.unavailable;
		const separator = $locale === "zh" ? "" : " ";
		const summary = warnings.join(separator) || (rows.some(row => row.count > 0) ? copy.clear : copy.empty);
		return phase ? summary + separator + copy[phase] : summary;
	});

	function format(n: number) {
		return copy.numbers.format(n)
			.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '')
			.replaceAll("\u034f", "")
			.replace(/[\p{Zs}\p{Variation_Selector}\u115f\u1160\u3164\uffa0]/gu, '');
	}

	let header: HTMLElement | undefined;
	let heading: HTMLHeadingElement | undefined;

	$effect.pre(() => {
		phase = undefined;
		// Transfer focus before the button disconnects, only for this panel.
		if (!action && header?.contains(document.activeElement)) heading?.focus();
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

<section class="dmarc-target-pin" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-busy={busy} aria-disabled={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					{#if busy}
						<span class="dmarc-spinner" aria-hidden="true"><Spinner size={16} label={copy.pending} /></span>
					{:else}
						<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />
					{/if}
				{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true">
		<span class="dmarc-dot" class:warning aria-hidden="true"></span>{status}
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
	.dmarc-target-pin {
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
	.dmarc-dot {
		display: inline-block;
		vertical-align: middle;
		margin-inline-end: var(--space-2);
		width: var(--space-2);
		height: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.dmarc-dot.warning { background: var(--warning-solid); }
	dl {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(24ch, 100%), 1fr));
		gap: var(--space-3);
	}
	dl div { display: grid; grid-template-rows: 1fr auto; gap: var(--space-1); }
	dd {
		font-size: var(--text-lg);
		font-weight: var(--weight-semibold);
		font-variant-numeric: tabular-nums;
	}
	.dmarc-spinner { display: inline-flex; }
	.dmarc-target-pin :global(button.sj-btn) {
		height: auto;
		min-width: var(--control-height);
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		box-shadow: none;
	}
	.dmarc-target-pin :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.dmarc-target-pin :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.dmarc-target-pin :global(button.sj-btn) { border-color: var(--text-caption); }
		.dmarc-target-pin :global(button.sj-btn:hover:not(:disabled, [aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.dmarc-target-pin :global(button.sj-btn[aria-disabled='true']),
		.dmarc-target-pin :global(button.sj-btn[aria-disabled='true']:hover),
		.dmarc-target-pin :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .dmarc-target-pin :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.dmarc-target-pin, .dmarc-target-pin :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.dmarc-target-pin, p, dt { color: CanvasText; }
		.dmarc-dot { border: 1px solid CanvasText; }
		.dmarc-target-pin :global(button.sj-btn:hover:not(:disabled, [aria-disabled='true'])) {
			border-color: Highlight;
		}
		.dmarc-target-pin :global(button.sj-btn[aria-disabled='true']),
		.dmarc-target-pin :global(button.sj-btn[aria-disabled='true']:hover),
		.dmarc-target-pin :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .dmarc-target-pin :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
