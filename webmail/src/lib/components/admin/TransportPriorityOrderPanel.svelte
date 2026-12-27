<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = [
		['admittedRulesets', null],
		['slotCollisionDenials', 'collision'],
		['bypassOverrideBlocks', 'bypass'],
		['revokedRulesetLatches', 'revoked']
	] as const;

	export type TransportPriorityOrderReport = Readonly<Record<(typeof metrics)[number][0], number>>;

	function snapshot(report: TransportPriorityOrderReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const rows = [];
			for (const [key, warning] of metrics) {
				// A getter can delete a later field. Check ownership immediately before each read.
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
		title: 'Exchange transport rule priority order',
		admittedRulesets: 'Admitted rulesets',
		slotCollisionDenials: 'Denials due to priority slot collisions',
		bypassOverrideBlocks: 'Blocked bypass overrides',
		revokedRulesetLatches: 'Revoked rulesets locked out',
		empty: 'No transport rule priority activity reported.',
		clear: 'Rulesets were admitted without priority warnings.',
		collision: 'Rulesets were denied because priority slots were already in use.',
		bypass: 'Attempts to override bypass restrictions were blocked.',
		revoked: 'Revoked rulesets were locked out.',
		unavailable: 'The priority report is unavailable. Please try again later.',
		refresh: 'Refresh report',
		pending: 'Refreshing the report…',
		requested: 'Refresh requested.',
		failed: 'Could not refresh the report. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'Exchange 传输规则优先顺序',
			admittedRulesets: '获准使用的规则集数',
			slotCollisionDenials: '因优先级冲突被拒绝的次数',
			bypassOverrideBlocks: '已拦截的绕过限制尝试次数',
			revokedRulesetLatches: '已锁定的被撤销规则集数',
			empty: '暂无传输规则优先级活动记录。',
			clear: '规则集已获准使用，未触发优先级警告。',
			collision: '部分规则集因优先级已被占用而被拒绝。',
			bypass: '已拦截绕过限制的尝试。',
			revoked: '已锁定被撤销的规则集。',
			unavailable: '优先级报告暂不可用。请您稍后再试。',
			refresh: '刷新报告',
			pending: '正在刷新报告…',
			requested: '已请求刷新报告。',
			failed: '无法刷新报告。请您重试。'
		},
		de: {
			title: 'Prioritätsreihenfolge der Exchange-Transportregeln',
			admittedRulesets: 'Zugelassene Regelsätze',
			slotCollisionDenials: 'Ablehnungen wegen belegter Prioritäten',
			bypassOverrideBlocks: 'Blockierte Umgehungsversuche',
			revokedRulesetLatches: 'Gesperrte widerrufene Regelsätze',
			empty: 'Keine Aktivitäten zur Priorität von Transportregeln gemeldet.',
			clear: 'Regelsätze wurden ohne Prioritätswarnungen zugelassen.',
			collision: 'Regelsätze wurden wegen bereits belegter Prioritäten abgelehnt.',
			bypass: 'Versuche, die Beschränkungen zu umgehen, wurden blockiert.',
			revoked: 'Widerrufene Regelsätze wurden gesperrt.',
			unavailable: 'Der Prioritätsbericht ist nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Bericht aktualisieren',
			pending: 'Der Bericht wird aktualisiert…',
			requested: 'Aktualisierung angefordert.',
			failed: 'Der Bericht konnte nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace the authorized totals on scope changes. Null withdraws the totals and action. */
		report: TransportPriorityOrderReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const rows = $derived(snapshot(report));
	const warnings = $derived(rows?.flatMap(row => row.warning ? [copy[row.warning]] : []) ?? []);
	const action = $derived.by(() => {
		if (!rows) return null;
		const run = onRefresh;
		return typeof run === 'function' ? { run } : null;
	});
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const status = $derived.by(() => {
		if (!rows) return copy.unavailable;
		const separator = $locale === "zh" ? "" : " ";
		const summary = warnings.join(separator) || (rows.some(row => row.count > 0) ? copy.clear : copy.empty);
		return phase ? summary + separator + copy[phase] : summary;
	});

	function format(n: number) {
		return numbers.format(n)
			.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '')
			.replaceAll("\u034f", "")
			.replace(/[\p{Zs}\u115f\u1160\u3164\uffa0]|[\ufe00-\ufe0f]|[\u{e0100}-\u{e01ef}]/gu, '');
	}

	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	$effect.pre(() => {
		// Retire feedback on replacement and move focus before the button disconnects.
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

<section class="transport-priority-order" lang={$locale} aria-labelledby="{uid}-title">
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
		<span class="status-dot" class:warning={!rows || warnings.length > 0 || phase === 'failed'}
			aria-hidden="true"></span>{status}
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
	.transport-priority-order {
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
	.transport-priority-order :global(button.sj-btn) {
		min-height: var(--control-height);
		height: auto;
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
	}
	.transport-priority-order :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.transport-priority-order :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.transport-priority-order :global(button.sj-btn) { border-color: var(--text-caption); }
		.transport-priority-order :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.transport-priority-order :global(button.sj-btn[aria-disabled='true']),
		.transport-priority-order :global(button.sj-btn[aria-disabled='true']:hover),
		.transport-priority-order :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .transport-priority-order :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.transport-priority-order, .transport-priority-order :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.transport-priority-order, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.transport-priority-order :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.transport-priority-order :global(button.sj-btn[aria-disabled='true']),
		.transport-priority-order :global(button.sj-btn[aria-disabled='true']:hover),
		.transport-priority-order :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .transport-priority-order :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
