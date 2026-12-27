<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const guards = ['fanoutCapDenials', 'duplicateFolderBlocks', 'legalHoldFences'] as const;
	const fields = ['admittedCopies', ...guards] as const;
	type Field = (typeof fields)[number];

	/** Aggregate policy decisions for one authorized scope, independent of delivery. */
	export type DelegateSentItemsReport = Readonly<Record<Field, number>>;

	function snapshot(report: DelegateSentItemsReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const counts: Record<Field, number> = Object.create(null);
			for (const field of fields) {
				// A preceding getter could have removed this own property.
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
		title: 'Sent Items copies for Exchange delegates',
		admittedCopies: 'Copies admitted',
		fanoutCapDenials: 'Requests denied for too many destinations',
		duplicateFolderBlocks: 'Duplicate copies blocked in the same folder',
		legalHoldFences: 'Legal hold restrictions',
		warnings: {
			fanoutCapDenials: 'Copy requests exceeded the destination limit.',
			duplicateFolderBlocks: 'Duplicate copies to the same folder were blocked.',
			legalHoldFences: 'Legal holds restricted copying.'
		},
		clear: 'No copy restrictions reported.',
		unavailable: 'Copy counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', refreshing: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Refresh failed. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'Exchange 代理发送的邮件副本',
			admittedCopies: '允许保存的副本数',
			fanoutCapDenials: '因目标数量超限而拒绝的次数',
			duplicateFolderBlocks: '拦截重复写入同一文件夹的次数',
			legalHoldFences: '因法律保留而受限的次数',
			warnings: {
				fanoutCapDenials: '部分复制请求的目标数量超出上限。',
				duplicateFolderBlocks: '已拦截向同一文件夹重复保存副本的请求。',
				legalHoldFences: '法律保留限制了复制操作。'
			},
			clear: '暂无复制受限记录。',
			unavailable: '暂时无法获取副本统计。请您稍后再试。',
			refresh: '刷新统计', refreshing: '正在刷新统计…', requested: '已请求刷新。',
			failed: '刷新失败。请您重试。'
		},
		de: {
			title: 'Exchange-Kopien für in Vertretung gesendete Nachrichten',
			admittedCopies: 'Zugelassene Kopien',
			fanoutCapDenials: 'Ablehnungen wegen zu vieler Ziele',
			duplicateFolderBlocks: 'Blockierte Mehrfachkopien im selben Ordner',
			legalHoldFences: 'Einschränkungen durch rechtliche Aufbewahrungspflichten',
			warnings: {
				fanoutCapDenials: 'Kopieranfragen überschritten die zulässige Anzahl an Zielen.',
				duplicateFolderBlocks: 'Mehrfachkopien im selben Ordner wurden blockiert.',
				legalHoldFences: 'Rechtliche Aufbewahrungspflichten schränkten das Kopieren ein.'
			},
			clear: 'Keine Einschränkungen beim Kopieren gemeldet.',
			unavailable: 'Die Kopienzahlen sind nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Zahlen aktualisieren', refreshing: 'Zahlen werden aktualisiert…',
			requested: 'Aktualisierung angefordert.',
			failed: 'Aktualisierung fehlgeschlagen. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace on scope changes. Null withdraws both counts and refresh. */
		report: DelegateSentItemsReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const view = $derived(snapshot(report));
	const action = $derived(view && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'refreshing' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'refreshing');
	const warnings = $derived(view ? guards.filter(key => view[key] > 0).map(key => copy.warnings[key]) : []);
	const status = $derived(view ? [
		...(warnings.length ? warnings : [copy.clear]),
		phase && copy[phase]
	].filter(Boolean).join($locale === "zh" ? "" : " ") : copy.unavailable);
	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	function format(n: number) {
		return numbers.format(n).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
	}

	$effect.pre(() => {
		// A new snapshot or callback retires the previous request and its feedback.
		phase = undefined;
		if (!action && header?.contains(document.activeElement)) heading.focus();
	});

	async function refresh() {
		const current = action;
		if (!current || busy) return;
		phase = 'refreshing';
		try {
			const { run } = current;
			await run();
			if (current === action) phase = 'requested';
		} catch {
			if (current === action) phase = 'failed';
		}
	}
</script>

<section class="delegate-sent-items" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-disabled={busy} aria-busy={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				<span class="refresh-icon" aria-hidden="true">
					{#if busy}
						<Spinner size={16} label={copy.refreshing} />
					{:else}
						<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />
					{/if}
				</span>
				{copy.refresh}
			</Button>
		{/if}
	</header>
	{#if view}
		<dl>
			{#each fields as field (field)}
				<div>
					<dt>{copy[field]}</dt>
					<dd><bdi dir="auto">{format(view[field])}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
	<p id="{uid}-status" role="status" aria-atomic="true"
		class:warning={!view || warnings.length > 0 || phase === 'failed'}>
		<span class="status-dot" aria-hidden="true"></span>{status}
	</p>
</section>

<style>
	.delegate-sent-items {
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
	.delegate-sent-items :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		white-space: normal;
		overflow-wrap: anywhere;
		padding-block: var(--space-1);
	}
	.delegate-sent-items :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.delegate-sent-items :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.delegate-sent-items :global(button.sj-btn) { border-color: var(--border-active); }
		.delegate-sent-items :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.delegate-sent-items :global(button.sj-btn[aria-disabled='true']),
		.delegate-sent-items :global(button.sj-btn[aria-disabled='true']:hover),
		.delegate-sent-items :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .delegate-sent-items :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.delegate-sent-items, .delegate-sent-items :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.delegate-sent-items, dt, p, .warning { color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.delegate-sent-items :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.delegate-sent-items :global(button.sj-btn[aria-disabled='true']),
		.delegate-sent-items :global(button.sj-btn[aria-disabled='true']:hover),
		.delegate-sent-items :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .delegate-sent-items :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
