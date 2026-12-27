<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = ['injectedBanners', 'dedupSkips', 'unsafeHtmlBlocks', 'bypassGrantDenials'] as const;
	type Metric = (typeof metrics)[number];
	export type ExtSenderBannerReport = Readonly<Record<Metric, number>>;

	function snapshot(report: ExtSenderBannerReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const rows: { key: Metric; count: number }[] = [];
			for (const key of metrics) {
				// An earlier getter can remove a later counter. Never fall back to its prototype.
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
		title: 'External sender warning banners',
		injectedBanners: 'Warning banners added',
		dedupSkips: 'Duplicate banners skipped',
		unsafeHtmlBlocks: 'Unsafe HTML or scripts blocked',
		bypassGrantDenials: 'Banner bypass requests denied',
		empty: 'No banner activity reported.',
		clear: 'No blocks or bypass denials reported.',
		blocked: 'Unsafe HTML or scripts were blocked.',
		denied: 'Banner bypass requests were denied.',
		unavailable: 'Banner counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: '外部发件人警告横幅',
			injectedBanners: '已添加的警告横幅数',
			dedupSkips: '已跳过的重复横幅数',
			unsafeHtmlBlocks: '拦截不安全的 HTML 或脚本的次数',
			bypassGrantDenials: '被拒绝的横幅豁免申请数',
			empty: '暂无警告横幅活动记录。',
			clear: '暂无内容拦截或豁免申请被拒的记录。',
			blocked: '横幅检查已拦截不安全的 HTML 或脚本。',
			denied: '横幅检查已拒绝豁免申请。',
			unavailable: '暂时无法获取横幅统计信息。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新统计…', requested: '已请求刷新。',
			failed: '无法刷新统计信息。请您重试。'
		},
		de: {
			title: 'Warnbanner für externe Absender',
			injectedBanners: 'Eingefügte Warnbanner',
			dedupSkips: 'Übersprungene doppelte Banner',
			unsafeHtmlBlocks: 'Blockierte unsichere HTML-Inhalte oder Skripte',
			bypassGrantDenials: 'Abgelehnte Anträge auf Ausnahmen von der Bannerpflicht',
			empty: 'Keine Banneraktivität gemeldet.',
			clear: 'Keine blockierten Inhalte oder abgelehnten Ausnahmeanträge gemeldet.',
			blocked: 'Die Bannerprüfung hat unsichere HTML-Inhalte oder Skripte blockiert.',
			denied: 'Die Bannerprüfung hat Ausnahmeanträge abgelehnt.',
			unavailable: 'Die Bannerstatistik ist nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Zahlen aktualisieren', pending: 'Zahlen werden aktualisiert…',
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
		/** Replace the authorized report on scope changes. Null withdraws counts and refresh. */
		report: ExtSenderBannerReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const rows = $derived(snapshot(report));
	const action = $derived(rows && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const blocked = $derived(rows?.some(row => row.key === 'unsafeHtmlBlocks' && row.count > 0));
	const denied = $derived(rows?.some(row => row.key === 'bypassGrantDenials' && row.count > 0));
	const status = $derived.by(() => {
		if (!rows) return copy.unavailable;
		const parts = [];
		if (blocked) parts.push(copy.blocked);
		if (denied) parts.push(copy.denied);
		if (!parts.length) parts.push(rows.some(row => row.count > 0) ? copy.clear : copy.empty);
		if (phase) parts.push(copy[phase]);
		return parts.join($locale === "zh" ? "" : " ");
	});

	function format(n: number) {
		return numbers.format(n).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
	}

	let header: HTMLElement;
	let heading: HTMLHeadingElement;
	$effect.pre(() => {
		// Retire stale feedback and move focus before the action disconnects.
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

<section class="ext-sender-banner" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" bind:this={heading} tabindex="-1">{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-disabled={busy} aria-busy={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					{#if busy}
						<span class="banner-spinner" aria-hidden="true"><Spinner size={16} label={copy.pending} /></span>
					{:else}
						<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />
					{/if}
				{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true">
		<span class="banner-dot" class:warning={!rows || blocked || denied || phase === 'failed'} aria-hidden="true"></span>{status}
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
	.ext-sender-banner {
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
	h2, p, dl, dd { margin: 0; }
	h2 { font-size: var(--text-xl); }
	p, dt { color: var(--text-secondary); }
	header, dl > div {
		display: flex;
		align-items: center;
		justify-content: space-between;
		flex-wrap: wrap;
		gap: var(--space-2);
	}
	dl > div {
		padding-block: var(--space-2);
		border-block-start: 1px solid var(--border-default);
	}
	dd {
		font-size: var(--text-lg);
		font-weight: var(--weight-semibold);
		font-variant-numeric: tabular-nums;
	}
	.banner-dot {
		display: inline-block;
		vertical-align: middle;
		width: var(--space-2);
		height: var(--space-2);
		margin-inline-end: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.banner-dot.warning { background: var(--warning-solid); }
	.banner-spinner { display: inline-flex; }
	.ext-sender-banner :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
	}
	.ext-sender-banner :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.ext-sender-banner :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.ext-sender-banner :global(button.sj-btn) { border-color: var(--text-caption); }
		.ext-sender-banner :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.ext-sender-banner :global(button.sj-btn[aria-disabled='true']),
		.ext-sender-banner :global(button.sj-btn[aria-disabled='true']:hover),
		.ext-sender-banner :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .ext-sender-banner :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.ext-sender-banner, .ext-sender-banner :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.ext-sender-banner, p, dt { color: CanvasText; }
		dl > div { border-color: ButtonBorder; }
		.banner-dot { border: 1px solid CanvasText; }
		.ext-sender-banner :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.ext-sender-banner :global(button.sj-btn[aria-disabled='true']),
		.ext-sender-banner :global(button.sj-btn[aria-disabled='true']:hover),
		.ext-sender-banner :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .ext-sender-banner :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
