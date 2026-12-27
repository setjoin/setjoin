<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const fields = [
		'depthCapDenials', 'scopeAmplificationBlocks', 'cycleRefusals', 'latchedBrokenChainRevocations'
	] as const;
	type Field = (typeof fields)[number];

	/** Authorized aggregates only. The server owns chain checks and revocation latches. */
	export type DelegationChainCapReport = Readonly<Record<Field, number>>;

	function snapshot(report: DelegationChainCapReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const rows: { field: Field; count: number }[] = [];
			for (const field of fields) {
				// An earlier getter can delete a later field and expose an inherited value.
				if (!Object.hasOwn(report, field)) return null;
				const n = report[field];
				if (!Number.isSafeInteger(n) || n < 0) return null;
				rows.push({ field, count: n || 0 });
			}
			return rows;
		} catch {
			return null;
		}
	}

	const en = {
		title: 'OAuth and agent delegation chains',
		depthCapDenials: {
			label: 'Requests denied for exceeding the depth limit',
			warning: 'Some requests exceeded the delegation depth limit.'
		},
		scopeAmplificationBlocks: {
			label: 'Blocked attempts to expand scope',
			warning: 'Requests for broader permissions were blocked.'
		},
		cycleRefusals: {
			label: 'Refused delegation cycles',
			warning: 'Delegations that would create a cycle were refused.'
		},
		latchedBrokenChainRevocations: {
			label: 'Active revocations for broken chains',
			warning: 'Access remains revoked for broken delegation chains.'
		},
		quiet: 'No delegation blocks or active revocations reported.',
		unavailable: 'Delegation counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'OAuth 和智能体委托链',
			depthCapDenials: {
				label: '因超出深度上限而拒绝的请求数',
				warning: '部分请求超出了委托链深度上限。'
			},
			scopeAmplificationBlocks: {
				label: '被拦截的权限扩大请求数',
				warning: '扩大权限范围的请求已被拦截。'
			},
			cycleRefusals: {
				label: '因循环委托而拒绝的请求数',
				warning: '会形成循环委托的请求已被拒绝。'
			},
			latchedBrokenChainRevocations: {
				label: '委托链断裂后仍生效的撤销数',
				warning: '因委托链断裂而撤销的访问权限仍未恢复。'
			},
			quiet: '没有委托请求被拦截，也没有仍生效的撤销记录。',
			unavailable: '暂时无法获取委托统计数据。请您稍后再试。',
			refresh: '刷新统计数据', pending: '正在刷新统计数据…', requested: '已请求刷新。',
			failed: '无法刷新统计数据。请您重试。'
		},
		de: {
			title: 'Delegationsketten für OAuth und Agenten',
			depthCapDenials: {
				label: 'Ablehnungen wegen überschrittener Kettentiefe',
				warning: 'Einige Anfragen überschritten die maximale Delegationstiefe.'
			},
			scopeAmplificationBlocks: {
				label: 'Blockierte Erweiterungen von Berechtigungen',
				warning: 'Anfragen nach zusätzlichen Berechtigungen wurden blockiert.'
			},
			cycleRefusals: {
				label: 'Ablehnungen wegen zyklischer Delegation',
				warning: 'Delegationen, die zu einem Zyklus führen würden, wurden abgelehnt.'
			},
			latchedBrokenChainRevocations: {
				label: 'Weiterhin wirksame Widerrufe nach einem Kettenbruch',
				warning: 'Nach einem Bruch der Delegationskette bleibt der widerrufene Zugriff gesperrt.'
			},
			quiet: 'Keine Delegationsanfragen wurden blockiert und keine Widerrufe sind mehr wirksam.',
			unavailable: 'Die Delegationszahlen sind nicht verfügbar. Versuchen Sie es später erneut.',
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
		report: DelegationChainCapReport | null;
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
	const warnings = $derived(view?.filter(row => row.count > 0).map(row => copy[row.field].warning) ?? []);
	const status = $derived([
		...warnings,
		!view && copy.unavailable,
		view && !warnings.length && copy.quiet,
		phase && copy[phase]
	].filter(Boolean).join($locale === "zh" ? "" : " "));

	function format(n: number) {
		return numbers.format(n).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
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

<section class="delegation-chain-cap" lang={$locale} aria-labelledby="{uid}-title">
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
			{#each view as { field, count } (field)}
				<div>
					<dt>{copy[field].label}</dt>
					<dd><bdi dir="auto">{format(count)}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.delegation-chain-cap {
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
	.delegation-chain-cap :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
	}
	.delegation-chain-cap :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.delegation-chain-cap :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.delegation-chain-cap :global(button.sj-btn) { border-color: var(--border-active); }
		.delegation-chain-cap :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.delegation-chain-cap :global(button.sj-btn[aria-disabled='true']),
		.delegation-chain-cap :global(button.sj-btn[aria-disabled='true']:hover),
		.delegation-chain-cap :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .delegation-chain-cap :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.delegation-chain-cap, .delegation-chain-cap :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.delegation-chain-cap, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.delegation-chain-cap :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.delegation-chain-cap :global(button.sj-btn[aria-disabled='true']),
		.delegation-chain-cap :global(button.sj-btn[aria-disabled='true']:hover),
		.delegation-chain-cap :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .delegation-chain-cap :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
