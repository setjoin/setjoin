<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = ['scheduledRenewals', 'keyReuseBlocks', 'rateBudgetDenials', 'revokedAccountLatches'] as const;
	type Metric = (typeof metrics)[number];

	/** Authorized totals only. The renewal guard owns scheduling and account revocation. */
	export type AcmeRenewCadenceReport = Readonly<Record<Metric, number>>;

	function snapshot(report: AcmeRenewCadenceReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const counts: Record<Metric, number> = Object.create(null);
			for (const key of metrics) {
				// Each getter can remove a later field. Never enumerate the rest of the report.
				if (!Object.hasOwn(report, key)) return null;
				const n = report[key];
				if (!Number.isSafeInteger(n) || n < 0) return null;
				counts[key] = n || 0;
			}
			return counts;
		} catch {
			return null;
		}
	}

	const en = {
		title: 'ACME certificate renewals',
		scheduledRenewals: 'Scheduled renewals',
		keyReuseBlocks: 'Renewals blocked for key reuse',
		rateBudgetDenials: 'Renewals denied by the rate limit',
		revokedAccountLatches: 'Revoked accounts still blocked',
		empty: 'No renewal activity reported.',
		scheduled: 'Certificate renewals are scheduled.',
		reuse: 'Key reuse blocked renewals.',
		budget: 'Renewal requests exceeded the rate limit.',
		revoked: 'Revoked accounts remain blocked.',
		unavailable: 'ACME renewal counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'ACME 证书续期',
			scheduledRenewals: '已安排的续期次数',
			keyReuseBlocks: '因重复使用密钥而被阻止的续期次数',
			rateBudgetDenials: '因超出速率限制而被拒绝的续期次数',
			revokedAccountLatches: '仍被禁用的已撤销账号数',
			empty: '暂无续期记录。',
			scheduled: '已安排证书续期。',
			reuse: '部分续期请求因重复使用密钥而被阻止。',
			budget: '续期请求超出了速率限制。',
			revoked: '已撤销的账号仍处于禁用状态。',
			unavailable: '暂时无法获取 ACME 续期统计数据。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新统计数据…', requested: '已请求刷新。',
			failed: '无法刷新统计数据。请您重试。'
		},
		de: {
			title: 'ACME-Zertifikatserneuerungen',
			scheduledRenewals: 'Geplante Erneuerungen',
			keyReuseBlocks: 'Wegen Schlüsselwiederverwendung blockierte Erneuerungen',
			rateBudgetDenials: 'Wegen zu vieler Anfragen abgelehnte Erneuerungen',
			revokedAccountLatches: 'Weiterhin gesperrte widerrufene Konten',
			empty: 'Keine Erneuerungsaktivität gemeldet.',
			scheduled: 'Zertifikatserneuerungen sind geplant.',
			reuse: 'Die Wiederverwendung von Schlüsseln hat Erneuerungen blockiert.',
			budget: 'Es gab zu viele Erneuerungsanfragen in kurzer Zeit.',
			revoked: 'Widerrufene Konten bleiben gesperrt.',
			unavailable: 'Die ACME-Erneuerungsstatistik ist nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Statistik aktualisieren', pending: 'Statistik wird aktualisiert…',
			requested: 'Aktualisierung angefordert.',
			failed: 'Die Statistik konnte nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace on scope changes. Null withdraws the counts and refresh action together. */
		report: AcmeRenewCadenceReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived({ ...messages[$locale], numbers: new Intl.NumberFormat(localeCode()) });
	const counts = $derived(snapshot(report));
	const action = $derived.by(() => {
		if (!counts) return null;
		const run = onRefresh;
		return typeof run === 'function' ? { run } : null;
	});
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const warnings = $derived(counts ? [
		counts.keyReuseBlocks > 0 && copy.reuse,
		counts.rateBudgetDenials > 0 && copy.budget,
		counts.revokedAccountLatches > 0 && copy.revoked
	].filter(Boolean) : [copy.unavailable]);
	const status = $derived.by(() => {
		const space = $locale === "zh" ? "" : " ";
		const summary = warnings.join(space) || (counts?.scheduledRenewals ? copy.scheduled : copy.empty);
		return phase ? summary + space + copy[phase] : summary;
	});

	function format(n: number) {
		return copy.numbers.format(n).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
	}

	let header: HTMLElement;
	let heading: HTMLHeadingElement;
	$effect.pre(() => {
		// Feedback belongs to one report and callback. Move focus before removing the button.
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

<section class="acme-renew" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-busy={busy} aria-disabled={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					{#if busy}
						<span class="refresh-spinner" aria-hidden="true"><Spinner size={16} label={copy.pending} /></span>
					{:else}
						<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />
					{/if}
				{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true">
		<span class="status-dot" class:warning={warnings.length > 0 || phase === 'failed'} aria-hidden="true"></span>{status}
	</p>
	{#if counts}
		<dl>
			{#each metrics as key (key)}
				<div>
					<dt>{copy[key]}</dt>
					<dd><bdi dir="auto">{format(counts[key])}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.acme-renew {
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
		border-top: 1px solid var(--border-default);
	}
	dd {
		font-size: var(--text-lg);
		font-weight: var(--weight-semibold);
		font-variant-numeric: tabular-nums;
	}
	.status-dot {
		display: inline-block;
		vertical-align: middle;
		width: var(--badge-dot-size);
		height: var(--badge-dot-size);
		margin-inline-end: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.warning { background: var(--warning-solid); }
	.refresh-spinner { display: inline-flex; }
	.acme-renew :global(button.sj-btn) {
		min-height: var(--control-height);
		height: auto;
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
	}
	.acme-renew :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.acme-renew :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.acme-renew :global(button.sj-btn) { border-color: var(--text-caption); }
		.acme-renew :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.acme-renew :global(button.sj-btn[aria-disabled='true']),
		.acme-renew :global(button.sj-btn[aria-disabled='true']:hover),
		.acme-renew :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .acme-renew :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.acme-renew, .acme-renew :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.acme-renew, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.acme-renew :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.acme-renew :global(button.sj-btn[aria-disabled='true']),
		.acme-renew :global(button.sj-btn[aria-disabled='true']:hover),
		.acme-renew :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .acme-renew :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
