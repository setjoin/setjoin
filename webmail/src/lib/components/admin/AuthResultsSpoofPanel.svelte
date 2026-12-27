<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = [
		'strippedExternalHeaders', 'forgedPassRefusals', 'duplicateAuthservIdBlocks', 'commentDepthDenials'
	] as const;
	type Metric = (typeof metrics)[number];

	/** Aggregate events in one authorized scope. A message may contribute to multiple counts. */
	export type AuthResultsSpoofReport = Readonly<Record<Metric, number>>;

	function snapshot(report: AuthResultsSpoofReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const rows: { key: Metric; count: number }[] = [];
			for (const key of metrics) {
				// A getter can remove a later field. Check ownership immediately before each read.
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
		title: 'Authentication-Results spoof protection (RFC 8601)',
		strippedExternalHeaders: {
			label: 'External headers stripped', finding: 'The server removed external Authentication-Results headers.'
		},
		forgedPassRefusals: {
			label: 'Forged pass results refused', finding: 'The server refused forged pass results.'
		},
		duplicateAuthservIdBlocks: {
			label: 'Duplicate authserv-id values blocked', finding: 'The server blocked duplicate authserv-id values.'
		},
		commentDepthDenials: {
			label: 'Rejections for excessive comment nesting', finding: 'Comments exceeded the nesting limit.'
		},
		quiet: 'No headers were stripped or rejected.',
		unavailable: 'The spoof protection report is unavailable.',
		refresh: 'Refresh report',
		pending: 'Refreshing the report…',
		requested: 'Refresh requested.',
		failed: 'Could not refresh the report.',
		retry: 'Please try again later.'
	};
	const messages = {
		en,
		zh: {
			title: 'Authentication-Results 防伪保护（RFC 8601）',
			strippedExternalHeaders: {
				label: '移除的外部标头数', finding: '服务器已移除外部 Authentication-Results 标头。'
			},
			forgedPassRefusals: {
				label: '拒绝伪造的 pass 结果的次数', finding: '服务器已拒绝伪造的 pass 结果。'
			},
			duplicateAuthservIdBlocks: {
				label: '拦截重复 authserv-id 的次数', finding: '服务器已拦截重复的 authserv-id。'
			},
			commentDepthDenials: {
				label: '因注释嵌套过深而拒绝的次数', finding: '注释嵌套深度超出限制。'
			},
			quiet: '暂无移除或拒绝标头的记录。',
			unavailable: '暂时无法获取防伪保护报告。',
			refresh: '刷新报告',
			pending: '正在刷新报告…',
			requested: '已请求刷新。',
			failed: '无法刷新报告。',
			retry: '请您稍后再试。'
		},
		de: {
			title: 'Fälschungsschutz für Authentication-Results (RFC 8601)',
			strippedExternalHeaders: {
				label: 'Entfernte externe Kopfzeilen', finding: 'Der Server hat externe Authentication-Results-Kopfzeilen entfernt.'
			},
			forgedPassRefusals: {
				label: 'Abgelehnte gefälschte Pass-Ergebnisse', finding: 'Der Server hat gefälschte Pass-Ergebnisse abgelehnt.'
			},
			duplicateAuthservIdBlocks: {
				label: 'Blockierte doppelte authserv-id-Werte', finding: 'Der Server hat doppelte authserv-id-Werte blockiert.'
			},
			commentDepthDenials: {
				label: 'Ablehnungen wegen zu tiefer Kommentarverschachtelung', finding: 'Kommentare waren zu tief verschachtelt.'
			},
			quiet: 'Es wurden keine Kopfzeilen entfernt oder abgelehnt.',
			unavailable: 'Der Bericht zum Fälschungsschutz ist nicht verfügbar.',
			refresh: 'Bericht aktualisieren',
			pending: 'Der Bericht wird aktualisiert…',
			requested: 'Aktualisierung angefordert.',
			failed: 'Der Bericht konnte nicht aktualisiert werden.',
			retry: 'Versuchen Sie es später erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';

	let { report, onRefresh }: {
		/** The parent replaces authorized totals on scope changes or withdraws them with null. */
		report: AuthResultsSpoofReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived({ ...messages[$locale], numbers: new Intl.NumberFormat(localeCode()) });
	const view = $derived(snapshot(report));
	const findings = $derived(view?.filter(row => row.count > 0).map(row => copy[row.key].finding) ?? []);
	const action = $derived(view && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const status = $derived.by(() => {
		const separator = $locale === "zh" ? "" : " ";
		if (!view) return copy.unavailable + separator + copy.retry;
		return [
			findings.join(separator) || copy.quiet,
			phase && copy[phase],
			phase === 'failed' && copy.retry
		].filter(Boolean).join(separator);
	});

	function format(n: number) {
		return copy.numbers.format(n).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
	}

	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	$effect.pre(() => {
		// Retire feedback on replacement and move focus before the button disconnects.
		phase = undefined;
		if (!action && header?.querySelector('button') === document.activeElement) heading.focus();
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

<section class="auth-results-spoof" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-busy={busy} aria-disabled={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					<span class="refresh-icon" aria-hidden="true">
						{#if busy}<Spinner size={16} label={copy.pending} />
						{:else}<Icon name="RefreshCw" size={16} strokeWidth={1.75} />{/if}
					</span>
				{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true">
		<span class="status-dot" class:warning={!view || findings.length > 0 || phase === 'failed'}
			aria-hidden="true"></span>{status}
	</p>
	{#if view}
		<dl>
			{#each view as { key, count } (key)}
				<div>
					<dt>{copy[key].label}</dt>
					<dd><bdi dir="auto">{format(count)}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.auth-results-spoof {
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
		width: var(--space-2);
		height: var(--space-2);
		margin-inline-end: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.warning { background: var(--warning-solid); }
	.refresh-icon { display: inline-flex; }
	.auth-results-spoof :global(button.sj-btn) {
		min-height: var(--control-height);
		height: auto;
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
	}
	.auth-results-spoof :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.auth-results-spoof :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.auth-results-spoof :global(button.sj-btn) { border-color: var(--text-caption); }
		.auth-results-spoof :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.auth-results-spoof :global(button.sj-btn[aria-disabled='true']),
		.auth-results-spoof :global(button.sj-btn[aria-disabled='true']:hover),
		.auth-results-spoof :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .auth-results-spoof :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.auth-results-spoof, .auth-results-spoof :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.auth-results-spoof, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.auth-results-spoof :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.auth-results-spoof :global(button.sj-btn[aria-disabled='true']),
		.auth-results-spoof :global(button.sj-btn[aria-disabled='true']:hover),
		.auth-results-spoof :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .auth-results-spoof :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
