<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const fields = [
		'blocklistDenials', 'missingMfaTrustRefusals', 'sodAuthorizationBlocks', 'latchedTenantBlocks'
	] as const;
	type Field = (typeof fields)[number];

	/** Authorized aggregates only. The server owns trust decisions and tenant block latches. */
	export type CrossTenantB2bReport = Readonly<Record<Field, number>>;

	function snapshot(report: CrossTenantB2bReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const counts = {} as Record<Field, number>;
			for (const field of fields) {
				// A getter can remove a later field. Check ownership immediately before each read.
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
		title: 'Cross-tenant B2B trust',
		blocklistDenials: {
			label: 'Blocklist denials',
			warning: 'The blocklist denied access.'
		},
		missingMfaTrustRefusals: {
			label: 'Refusals due to missing MFA trust',
			warning: 'Requests were refused because MFA trust was missing.'
		},
		sodAuthorizationBlocks: {
			label: 'Authorization blocks due to separation of duties (SoD)',
			warning: 'Separation of duties blocked authorization.'
		},
		latchedTenantBlocks: {
			label: 'Tenant blocks still in effect',
			warning: 'Tenant blocks remain in effect.'
		},
		quiet: 'No denials or blocks reported.',
		unavailable: 'B2B trust counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: '跨租户 B2B 信任',
			blocklistDenials: {
				label: '阻止列表拒绝访问的次数',
				warning: '阻止列表已拒绝访问。'
			},
			missingMfaTrustRefusals: {
				label: '因缺少多重身份验证（MFA）信任而被拒绝的请求数',
				warning: '部分请求因缺少 MFA 信任而被拒绝。'
			},
			sodAuthorizationBlocks: {
				label: '因职责分离（SoD）而阻止授权的次数',
				warning: '职责分离规则已阻止授权。'
			},
			latchedTenantBlocks: {
				label: '仍被阻止的租户数',
				warning: '租户阻止措施仍然生效。'
			},
			quiet: '未报告拒绝或阻止事件。',
			unavailable: '暂时无法获取 B2B 信任统计数据。请您稍后再试。',
			refresh: '刷新统计数据', pending: '正在刷新统计数据…', requested: '已请求刷新。',
			failed: '无法刷新统计数据。请您重试。'
		},
		de: {
			title: 'Mandantenübergreifendes B2B-Vertrauen',
			blocklistDenials: {
				label: 'Ablehnungen durch die Sperrliste',
				warning: 'Die Sperrliste hat den Zugriff verweigert.'
			},
			missingMfaTrustRefusals: {
				label: 'Ablehnungen wegen fehlenden MFA-Vertrauens',
				warning: 'Anfragen wurden wegen fehlenden MFA-Vertrauens abgelehnt.'
			},
			sodAuthorizationBlocks: {
				label: 'Durch Funktionstrennung (SoD) blockierte Autorisierungen',
				warning: 'Die Funktionstrennung hat Autorisierungen blockiert.'
			},
			latchedTenantBlocks: {
				label: 'Weiterhin gesperrte Mandanten',
				warning: 'Mandantensperren bleiben in Kraft.'
			},
			quiet: 'Keine Ablehnungen oder Sperren gemeldet.',
			unavailable: 'Die B2B-Vertrauensstatistik ist nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Zahlen aktualisieren', pending: 'Zahlen werden aktualisiert…', requested: 'Aktualisierung angefordert.',
			failed: 'Die Aktualisierung ist fehlgeschlagen. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace on scope changes. Null withdraws both the counts and the action. */
		report: CrossTenantB2bReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const view = $derived(snapshot(report));

	// Each report and callback pair owns its feedback, including late completions.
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
	const warnings = $derived(view ? fields.filter(field => view[field] > 0) : []);
	const status = $derived([
		...warnings.map(field => copy[field].warning),
		!view && copy.unavailable,
		view && !warnings.length && copy.quiet,
		phase && copy[phase]
	].filter(Boolean).join($locale === "zh" ? "" : " "));

	function format(n: number) {
		return numbers.format(n)
			.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "")
			.replace(/[\ufe00-\ufe0f\u{e0100}-\u{e0fff}\u115f\u1160\u3164\uffa0]/gu, '');
	}

	let header: HTMLElement;
	let heading: HTMLHeadingElement;
	$effect.pre(() => {
		if (!action && header?.contains(document.activeElement)) heading.focus();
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

<section class="cross-tenant-b2b" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-disabled={busy} aria-busy={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					<span class="refresh-icon" aria-hidden="true">
						{#if busy}
							<Spinner size={16} label={copy.pending} />
						{:else}
							<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />
						{/if}
					</span>
				{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true">
		<span class="status-dot" class:warning={!view || warnings.length > 0 || phase === 'failed'}
			aria-hidden="true"></span>{status}
	</p>
	{#if view}
		<dl>
			{#each fields as field (field)}
				<div>
					<dt>{copy[field].label}</dt>
					<dd><bdi dir="auto">{format(view[field])}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.cross-tenant-b2b {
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
	.cross-tenant-b2b :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
	}
	.cross-tenant-b2b :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.cross-tenant-b2b :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.cross-tenant-b2b :global(button.sj-btn) { border-color: var(--border-active); }
		.cross-tenant-b2b :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.cross-tenant-b2b :global(button.sj-btn[aria-disabled='true']),
		.cross-tenant-b2b :global(button.sj-btn[aria-disabled='true']:hover),
		.cross-tenant-b2b :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .cross-tenant-b2b :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.cross-tenant-b2b, .cross-tenant-b2b :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.cross-tenant-b2b, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.cross-tenant-b2b :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.cross-tenant-b2b :global(button.sj-btn[aria-disabled='true']),
		.cross-tenant-b2b :global(button.sj-btn[aria-disabled='true']:hover),
		.cross-tenant-b2b :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .cross-tenant-b2b :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
