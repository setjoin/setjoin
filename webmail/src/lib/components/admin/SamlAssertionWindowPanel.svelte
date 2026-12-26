<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const refusals = ['replayHits', 'notBeforeRefusals', 'notOnOrAfterRefusals', 'weakSignatureRejections'] as const;
	const cache = ['cacheEntries', 'cacheCapacity'] as const;
	const fields = [...cache, ...refusals] as const;
	type Field = (typeof fields)[number];

	/** One authorized snapshot. Cache occupancy is current, independent of historical refusals. */
	export type SamlAssertionWindowReport = Readonly<Record<Field, number>>;

	function snapshot(report: SamlAssertionWindowReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;

			// Read each allowed count once. Never enumerate or forward assertion metadata.
			const counts = {} as Record<Field, number>;
			for (const field of fields) {
				if (!Object.hasOwn(report, field)) return null;
				const n = report[field];
				if (!Number.isSafeInteger(n) || n < 0) return null;
				counts[field] = n || 0;
			}
			if (!counts.cacheCapacity || counts.cacheEntries > counts.cacheCapacity) return null;
			return counts;
		} catch {
			return null;
		}
	}

	const en = {
		title: 'SAML 2.0 assertion checks',
		cacheEntries: 'Replay cache entries', cacheCapacity: 'Cache capacity',
		full: 'The replay cache is full.', available: 'The replay cache has space.',
		refusals: 'Rejected assertions',
		replayHits: 'Assertion ID replays',
		notBeforeRefusals: 'Too early after clock skew allowance (NotBefore)',
		notOnOrAfterRefusals: 'Expired after clock skew allowance (NotOnOrAfter)',
		weakSignatureRejections: 'Weak signatures',
		unavailable: 'The assertion report is unavailable.', later: 'Please try again later.',
		refresh: 'Refresh report', pending: 'Refreshing report…', requested: 'Refresh requested.',
		failed: 'Could not refresh the report.', retry: 'Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'SAML 2.0 断言检查',
			cacheEntries: '重放缓存条目数', cacheCapacity: '缓存容量',
			full: '重放缓存已满。', available: '重放缓存仍有空间。',
			refusals: '被拒绝的断言',
			replayHits: '断言 ID 重放',
			notBeforeRefusals: '计入允许的时钟偏差后仍未生效（NotBefore）',
			notOnOrAfterRefusals: '计入允许的时钟偏差后已过期（NotOnOrAfter）',
			weakSignatureRejections: '弱签名',
			unavailable: '断言报告暂不可用。', later: '请您稍后再试。',
			refresh: '刷新报告', pending: '正在刷新报告…', requested: '已请求刷新报告。',
			failed: '无法刷新报告。', retry: '请您重试。'
		},
		de: {
			title: 'Prüfung von SAML-2.0-Assertions',
			cacheEntries: 'Einträge im Replay-Cache', cacheCapacity: 'Cache-Kapazität',
			full: 'Der Replay-Cache ist voll.', available: 'Im Replay-Cache ist Platz frei.',
			refusals: 'Abgelehnte Assertions',
			replayHits: 'Wiederverwendete Assertion-IDs',
			notBeforeRefusals: 'Trotz Zeittoleranz noch nicht gültig (NotBefore)',
			notOnOrAfterRefusals: 'Trotz Zeittoleranz abgelaufen (NotOnOrAfter)',
			weakSignatureRejections: 'Schwache Signaturen',
			unavailable: 'Der Prüfbericht ist nicht verfügbar.', later: 'Versuchen Sie es später erneut.',
			refresh: 'Bericht aktualisieren', pending: 'Bericht wird aktualisiert…',
			requested: 'Aktualisierung angefordert.',
			failed: 'Der Bericht konnte nicht aktualisiert werden.', retry: 'Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace on scope changes. Null withdraws both the report and its action. */
		report: SamlAssertionWindowReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const view = $derived(snapshot(report));
	const full = $derived(view && view.cacheEntries === view.cacheCapacity);
	const action = $derived(view && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const status = $derived.by(() => {
		const space = $locale === "zh" ? "" : " ";
		if (!view) return copy.unavailable + space + copy.later;
		const occupancy = full ? copy.full : copy.available;
		if (!phase) return occupancy;
		return occupancy + space + copy[phase] + (phase === 'failed' ? space + copy.retry : '');
	});
	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	function format(n: number) {
		return numbers.format(n).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
	}

	$effect.pre(() => {
		// A new report or callback retires the previous request before the DOM changes.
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
			if (action === current) phase = 'requested';
		} catch {
			if (action === current) phase = 'failed';
		}
	}
</script>

<section class="saml-window" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-disabled={busy} aria-busy={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					{#if busy}
						<span class="saml-spinner" aria-hidden="true"><Spinner size={16} label={copy.pending} /></span>
					{:else}
						<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />
					{/if}
				{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true">
		<span class="saml-dot" class:warning={!view || full || phase === 'failed'} aria-hidden="true"></span>
		{status}
	</p>
	{#if view}
		<dl>
			{#each cache as field (field)}
				<div><dt>{copy[field]}</dt><dd><bdi dir="auto">{format(view[field])}</bdi></dd></div>
			{/each}
		</dl>
		<h3 id="{uid}-refusals">{copy.refusals}</h3>
		<dl aria-labelledby="{uid}-refusals">
			{#each refusals as field (field)}
				<div><dt>{copy[field]}</dt><dd><bdi dir="auto">{format(view[field])}</bdi></dd></div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.saml-window {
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
	h2, h3, p, dl, dd { margin: 0; }
	h2 { font-size: var(--text-xl); }
	h3 {
		border-block-start: 1px solid var(--border-default);
		padding-block-start: var(--space-3);
		font-size: var(--text-md);
	}
	p, dt { color: var(--text-secondary); }
	.saml-dot {
		display: inline-block;
		vertical-align: middle;
		width: var(--space-2);
		height: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.saml-dot.warning { background: var(--warning-solid); }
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
	.saml-spinner { display: inline-flex; }
	.saml-window :global(button.sj-btn) {
		height: auto;
		min-width: var(--touch-target-min);
		min-height: var(--touch-target-min);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
	}
	.saml-window :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (forced-colors: none) {
		.saml-window :global(button.sj-btn) { border-color: var(--text-caption); }
		.saml-window :global(button.sj-btn:hover:not(:disabled, [aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.saml-window :global(button.sj-btn[aria-disabled='true']),
		.saml-window :global(button.sj-btn[aria-disabled='true']:hover),
		.saml-window :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
		}
		h2:focus, .saml-window :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.saml-window, .saml-window :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.saml-window, p, dt { color: CanvasText; }
		h3 { border-color: ButtonBorder; }
		.saml-dot { border: 1px solid CanvasText; }
		.saml-window :global(button.sj-btn:hover:not(:disabled, [aria-disabled='true'])) {
			border-color: Highlight;
		}
		.saml-window :global(button.sj-btn[aria-disabled='true']),
		.saml-window :global(button.sj-btn[aria-disabled='true']:hover),
		.saml-window :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .saml-window :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
