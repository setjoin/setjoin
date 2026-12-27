<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = [
		{ key: 'verifiedChains', warning: null },
		{ key: 'excludedSubtreeDenials', warning: 'excluded' },
		{ key: 'unpermittedSanBlocks', warning: 'unpermitted' },
		{ key: 'compromisedAnchorLatches', warning: 'compromised' }
	] as const;
	type Metric = (typeof metrics)[number];

	/** Authorized totals for one scope. The verifier owns name checks and trust anchor latches. */
	export type X509NameConstraintsPinReport = Readonly<Record<Metric['key'], number>>;

	function snapshot(report: X509NameConstraintsPinReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const rows: { key: Metric['key']; count: number }[] = [];
			const warnings: NonNullable<Metric['warning']>[] = [];
			for (const { key, warning } of metrics) {
				// A getter can remove a later field. Check ownership immediately before each read.
				if (!Object.hasOwn(report, key)) return null;
				const n = report[key];
				if (!Number.isSafeInteger(n) || n < 0) return null;
				rows.push({ key, count: n || 0 });
				if (warning && n > 0) warnings.push(warning);
			}
			return { rows, warnings };
		} catch {
			return null;
		}
	}

	const en = {
		title: 'X.509 name constraints (RFC 5280)',
		description: 'An excluded subtree takes precedence over a permitted subtree.',
		verifiedChains: 'Verified certificate chains',
		excludedSubtreeDenials: 'Denials for excluded subtrees',
		unpermittedSanBlocks: 'Blocks for unpermitted subject alternative names (SANs)',
		compromisedAnchorLatches: 'Compromised trust anchors still blocked',
		excluded: 'Chains were denied because a name fell within an excluded subtree.',
		unpermitted: 'Subject alternative names outside the permitted subtrees were blocked.',
		compromised: 'Compromised trust anchors remain blocked.',
		empty: 'No chain checks or compromised trust anchors reported.',
		clear: 'No name constraint violations or compromised trust anchors reported.',
		unavailable: 'Name constraint counts are unavailable. Please try again later.',
		refresh: 'Refresh counts',
		pending: 'Refreshing counts…',
		requested: 'Refresh requested.',
		failed: 'Could not refresh counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'X.509 名称约束（RFC 5280）',
			description: '排除子树优先于允许子树。',
			verifiedChains: '已验证的证书链数',
			excludedSubtreeDenials: '因名称属于排除子树而拒绝的次数',
			unpermittedSanBlocks: '因主题备用名称（SAN）不在允许范围内而拦截的次数',
			compromisedAnchorLatches: '仍被阻止的已失陷信任锚数',
			excluded: '部分证书链因名称属于排除子树而被拒绝。',
			unpermitted: '已拦截不在允许子树范围内的主题备用名称。',
			compromised: '已失陷的信任锚仍被阻止。',
			empty: '暂无证书链检查或信任锚失陷的记录。',
			clear: '未报告违反名称约束或信任锚失陷的情况。',
			unavailable: '暂时无法获取名称约束统计数据。请您稍后再试。',
			refresh: '刷新统计数据',
			pending: '正在刷新统计数据…',
			requested: '已请求刷新。',
			failed: '无法刷新统计数据。请您重试。'
		},
		de: {
			title: 'X.509-Namensbeschränkungen (RFC 5280)',
			description: 'Ein ausgeschlossener Teilbaum hat Vorrang vor einem zulässigen Teilbaum.',
			verifiedChains: 'Verifizierte Zertifikatsketten',
			excludedSubtreeDenials: 'Ablehnungen wegen ausgeschlossener Teilbäume',
			unpermittedSanBlocks: 'Sperren wegen unzulässiger alternativer Antragstellernamen (SANs)',
			compromisedAnchorLatches: 'Weiterhin gesperrte kompromittierte Vertrauensanker',
			excluded: 'Zertifikatsketten mit Namen in ausgeschlossenen Teilbäumen wurden abgelehnt.',
			unpermitted: 'Alternative Antragstellernamen außerhalb der zulässigen Teilbäume wurden gesperrt.',
			compromised: 'Kompromittierte Vertrauensanker bleiben gesperrt.',
			empty: 'Keine Kettenprüfungen oder kompromittierten Vertrauensanker gemeldet.',
			clear: 'Keine Verstöße gegen Namensbeschränkungen oder kompromittierten Vertrauensanker gemeldet.',
			unavailable: 'Die Statistik zu Namensbeschränkungen ist nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Statistik aktualisieren',
			pending: 'Statistik wird aktualisiert…',
			requested: 'Aktualisierung angefordert.',
			failed: 'Die Statistik konnte nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace on scope or session changes. Pass null to withdraw the report and action. */
		report: X509NameConstraintsPinReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const view = $derived(snapshot(report));
	// A replaced report or handler gets fresh feedback, even if an older request settles later.
	class Refresh {
		phase = $state<'pending' | 'requested' | 'failed'>();
		readonly run: () => void | Promise<void>;

		constructor(run: () => void | Promise<void>) {
			this.run = run;
		}
	}
	const action = $derived(view && typeof onRefresh === 'function' ? new Refresh(onRefresh) : null);
	const phase = $derived(action?.phase);
	const busy = $derived(phase === 'pending');
	const status = $derived.by(() => {
		if (!view) return copy.unavailable;
		const sentences = view.warnings.map(key => copy[key]);
		if (!sentences.length) sentences.push(view.rows.some(row => row.count > 0) ? copy.clear : copy.empty);
		if (phase) sentences.push(copy[phase]);
		return sentences.join($locale === "zh" ? "" : " ");
	});
	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	function format(n: number) {
		return numbers.format(n)
			.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '')
			.replaceAll("\u034f", "")
			.replace(/[\p{Zs}\p{Variation_Selector}\u115f\u1160\u3164\uffa0]/gu, '');
	}

	$effect.pre(() => {
		// Move focus while the button is still connected so the browser delivers blur.
		if (!action && header?.querySelector('button') === document.activeElement) heading.focus();
	});

	async function refresh() {
		const current = action;
		if (!current || current.phase === 'pending') return;
		current.phase = 'pending';
		try {
			const { run } = current;
			await run();
			current.phase = 'requested';
		} catch {
			current.phase = 'failed';
		}
	}
</script>

<section class="x509-name-constraints-pin" lang={$locale} aria-labelledby="{uid}-title">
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
	<p>{copy.description}</p>
	<p id="{uid}-status" role="status" aria-atomic="true">
		<span class="status-dot" class:warning={!view || view.warnings.length > 0 || phase === 'failed'} aria-hidden="true"></span>{status}
	</p>
	{#if view}
		<dl>
			{#each view.rows as { key, count } (key)}
				<div>
					<dt>{copy[key]}</dt>
					<dd><bdi dir="auto">{format(count)}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.x509-name-constraints-pin {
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
	.status-dot {
		display: inline-block;
		vertical-align: middle;
		margin-inline-end: var(--space-2);
		width: var(--space-2);
		height: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.status-dot.warning { background: var(--warning-solid); }
	dl {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(22ch, 100%), 1fr));
		gap: var(--space-3);
	}
	dl div { display: grid; grid-template-rows: 1fr auto; }
	dd {
		font-size: var(--text-lg);
		font-weight: var(--weight-semibold);
		font-variant-numeric: tabular-nums;
	}
	.refresh-spinner { display: inline-flex; }
	.x509-name-constraints-pin :global(button.sj-btn) {
		height: auto;
		min-width: var(--control-height);
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
	}
	.x509-name-constraints-pin :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.x509-name-constraints-pin :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.x509-name-constraints-pin :global(button.sj-btn) { border-color: var(--text-caption); }
		.x509-name-constraints-pin :global(button.sj-btn:hover:not(:disabled, [aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.x509-name-constraints-pin :global(button.sj-btn[aria-disabled='true']),
		.x509-name-constraints-pin :global(button.sj-btn[aria-disabled='true']:hover),
		.x509-name-constraints-pin :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .x509-name-constraints-pin :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.x509-name-constraints-pin, .x509-name-constraints-pin :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.x509-name-constraints-pin, p, dt { color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.x509-name-constraints-pin :global(button.sj-btn:hover:not(:disabled, [aria-disabled='true'])) {
			border-color: Highlight;
		}
		.x509-name-constraints-pin :global(button.sj-btn[aria-disabled='true']),
		.x509-name-constraints-pin :global(button.sj-btn[aria-disabled='true']:hover),
		.x509-name-constraints-pin :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .x509-name-constraints-pin :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
