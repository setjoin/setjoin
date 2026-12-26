<svelte:options runes={true} />

<script module lang="ts">
	import { SvelteMap, SvelteSet } from 'svelte/reactivity';
	import type { Locale } from '$lib/i18n';

	export interface DlpPriorityRule {
		/** Unique within this snapshot. Smaller numbers run first. */
		priority: number;
		action: 'hardBlock' | 'allow';
		conditionCount: number;
	}

	interface BlockedOverride {
		hardBlockPriority: number;
		allowPriority: number;
		attempts: number;
	}

	export interface DlpRulePriorityReport {
		/** Complete active set (up to 200 rules). Do not supply rule text or patterns. */
		rules: readonly DlpPriorityRule[];
		ruleCap: number;
		conditionCap: number;
		/** One server-confirmed count per conflicting pair (up to 1,000 pairs). */
		blockedOverrides: readonly BlockedOverride[];
	}

	function owns(value: unknown, fields: string[]) {
		return value !== null && typeof value === 'object' && !Array.isArray(value)
			&& fields.every(field => Object.hasOwn(value, field));
	}

	function count(n: number) {
		return Number.isSafeInteger(n) && n >= 0;
	}

	function boundedList(value: unknown, limit: number) {
		return Array.isArray(value) && value.length <= limit;
	}

	function snapshot(report: DlpRulePriorityReport | null) {
		if (!report || !owns(report, ['rules', 'ruleCap', 'conditionCap', 'blockedOverrides'])) return null;
		const { rules, ruleCap, conditionCap, blockedOverrides } = report;
		// Bound rendering independently of policy limits. Never truncate the active set.
		if (!count(ruleCap) || !count(conditionCap) || !boundedList(rules, Math.min(ruleCap, 200))
			|| !boundedList(blockedOverrides, 1000)) return null;

		const actions = new SvelteMap<number, DlpPriorityRule['action']>();
		const ordered: DlpPriorityRule[] = [];
		let conditions = 0;
		for (let i = 0; i < rules.length; i++) {
			if (!Object.hasOwn(rules, i)) return null;
			const rule = rules[i];
			if (!owns(rule, ['priority', 'action', 'conditionCount'])) return null;
			const { priority, action, conditionCount } = rule;
			if (!count(priority) || actions.has(priority) || (action !== 'hardBlock' && action !== 'allow')
				|| !count(conditionCount) || conditionCount > conditionCap - conditions) return null;
			actions.set(priority, action);
			conditions += conditionCount;
			ordered.push({ priority, action, conditionCount });
		}
		ordered.sort((a, b) => a.priority - b.priority);

		const seen = new SvelteSet<string>();
		const conflicts: BlockedOverride[] = [];
		let total = 0;
		for (let i = 0; i < blockedOverrides.length; i++) {
			if (!Object.hasOwn(blockedOverrides, i)) return null;
			const pair = blockedOverrides[i];
			if (!owns(pair, ['hardBlockPriority', 'allowPriority', 'attempts'])) return null;
			const { hardBlockPriority, allowPriority, attempts } = pair;
			if (actions.get(hardBlockPriority) !== 'hardBlock' || actions.get(allowPriority) !== 'allow'
				|| hardBlockPriority >= allowPriority || !count(attempts) || attempts === 0
				|| attempts > Number.MAX_SAFE_INTEGER - total) return null;
			const key = `${hardBlockPriority}:${allowPriority}`;
			if (seen.has(key)) return null;
			seen.add(key);
			total += attempts;
			conflicts.push({ hardBlockPriority, allowPriority, attempts });
		}
		return { ordered, conflicts, total, conditions, ruleCap, conditionCap };
	}

	const en = {
		title: 'DLP rule priority', order: 'Evaluation order',
		guide: 'Rules with smaller priority numbers run first. Rule text and patterns are hidden.',
		guard: 'A lower-priority allow rule cannot override a hard block.',
		empty: 'No DLP rules are active.', unavailable: 'The DLP priority report is unavailable.',
		rules: 'Active rules', conditions: 'Active conditions', of: 'of', limit: 'Limit reached',
		priority: 'Priority', hardBlock: 'Hard block', allow: 'Allow', conditionCount: 'Conditions',
		blocked: 'Blocked override attempts', conflicts: 'Conflicting rules', attempts: 'Attempts',
		refresh: 'Refresh report', pending: 'Refreshing the report…', requested: 'Refresh requested.',
		failed: 'Could not refresh the report. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'DLP 规则优先级', order: '评估顺序',
			guide: '规则按优先级数值从小到大执行。规则文本和匹配模式已隐藏。',
			guard: '优先级较低的允许规则无法覆盖强制阻止规则。',
			empty: '没有生效的 DLP 规则。', unavailable: 'DLP 优先级报告暂不可用。',
			rules: '生效的规则', conditions: '生效的条件', of: '/', limit: '已达上限',
			priority: '优先级', hardBlock: '强制阻止', allow: '允许', conditionCount: '条件数',
			blocked: '已拦截的覆盖尝试次数', conflicts: '冲突规则', attempts: '尝试次数',
			refresh: '刷新报告', pending: '正在刷新报告…', requested: '已请求刷新。',
			failed: '无法刷新报告。请您重试。'
		},
		de: {
			title: 'Priorität der DLP-Regeln', order: 'Prüfreihenfolge',
			guide: 'Regeln mit kleineren Prioritätsnummern werden zuerst geprüft. Regeltexte und Muster bleiben verborgen.',
			guard: 'Eine Freigabe mit niedrigerer Priorität kann eine zwingende Sperre nicht aufheben.',
			empty: 'Keine DLP-Regeln sind aktiv.', unavailable: 'Der DLP-Prioritätsbericht ist nicht verfügbar.',
			rules: 'Aktive Regeln', conditions: 'Aktive Bedingungen', of: 'von', limit: 'Grenzwert erreicht',
			priority: 'Priorität', hardBlock: 'Zwingende Sperre', allow: 'Freigabe', conditionCount: 'Bedingungen',
			blocked: 'Verhinderte Aufhebungsversuche', conflicts: 'Regelkonflikte', attempts: 'Versuche',
			refresh: 'Bericht aktualisieren', pending: 'Bericht wird aktualisiert…', requested: 'Aktualisierung angefordert.',
			failed: 'Der Bericht konnte nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace the report on scope changes. Null withdraws all data and actions. */
		report: DlpRulePriorityReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const view = $derived(snapshot(report));
	const action = $derived(view && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const status = $derived(view ? [
		view.ordered.length ? copy.guard : copy.empty,
		phase && copy[phase]
	].filter(Boolean).join($locale === "zh" ? "" : " ") : copy.unavailable);
	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	$effect.pre(() => {
		// Each report and handler pair owns its feedback, even across equal-valued replacements.
		phase = undefined;
		if (!action && header?.contains(document.activeElement)) heading.focus();
	});

	async function refresh() {
		const current = action;
		if (!current || busy) return;
		phase = 'pending';
		try {
			await current.run();
			if (action === current) phase = 'requested';
		} catch {
			if (action === current) phase = 'failed';
		}
	}
</script>

{#snippet number(n: number)}
	<bdi dir="auto">{numbers.format(n || 0).replace(/[\p{Cc}\p{Cf}\u034f\u2028\u2029]/gu, '')}</bdi>
{/snippet}

{#snippet usage(label: string, used: number, cap: number)}
	<div>
		<dt>{label}</dt>
		<dd>{@render number(used)} {copy.of} {@render number(cap)}</dd>
		{#if used === cap}<dd class="dlp-limit">{copy.limit}</dd>{/if}
	</div>
{/snippet}

<section class="dlp-priority" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 bind:this={heading} id="{uid}-title" tabindex="-1">{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-disabled={busy} aria-busy={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true" class:dlp-warning={!view || phase === 'failed'}>
		<span class="dlp-dot" aria-hidden="true"></span>
		{status}
	</p>
	{#if view}
		<dl>
			{@render usage(copy.rules, view.ordered.length, view.ruleCap)}
			{@render usage(copy.conditions, view.conditions, view.conditionCap)}
			<div>
				<dt>{copy.blocked}</dt>
				<dd>{@render number(view.total)}</dd>
			</div>
		</dl>
		{#if view.ordered.length}
			<h3 id="{uid}-order">{copy.order}</h3>
			<p id="{uid}-guide">{copy.guide}</p>
			<ol aria-labelledby="{uid}-order" aria-describedby="{uid}-guide">
				{#each view.ordered as rule (rule.priority)}
					<li>
						<strong>{copy.priority} {@render number(rule.priority)}</strong>
						<span>{copy[rule.action]}</span>
						<span>{copy.conditionCount} {@render number(rule.conditionCount)}</span>
					</li>
				{/each}
			</ol>
		{/if}
		{#if view.conflicts.length}
			<h3 id="{uid}-conflicts">{copy.conflicts}</h3>
			<ul aria-labelledby="{uid}-conflicts">
				{#each view.conflicts as pair (`${pair.hardBlockPriority}:${pair.allowPriority}`)}
					<li>
						<span>{copy.hardBlock} ({copy.priority} {@render number(pair.hardBlockPriority)})</span>
						<span>{copy.allow} ({copy.priority} {@render number(pair.allowPriority)})</span>
						<strong>{copy.attempts} {@render number(pair.attempts)}</strong>
					</li>
				{/each}
			</ul>
		{/if}
	{/if}
</section>

<style>
	.dlp-priority {
		display: grid;
		min-width: 0;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-3);
		padding: var(--space-4);
		background: var(--surface-card);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		color: var(--text-primary);
		font-size: var(--text-sm);
		font-variant-numeric: tabular-nums;
		overflow-wrap: anywhere;
	}
	h2, h3, p, dl, dd, ol, ul { margin: 0; }
	h2 { font-size: var(--text-xl); }
	h3 { font-size: var(--text-md); }
	p, dt, .dlp-limit { color: var(--text-secondary); }
	header {
		display: flex;
		align-items: center;
		justify-content: space-between;
		flex-wrap: wrap;
		gap: var(--space-2);
	}
	.dlp-dot {
		display: inline-block;
		vertical-align: middle;
		width: var(--space-2);
		height: var(--space-2);
		margin-inline-end: var(--space-1);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.dlp-warning .dlp-dot { background: var(--warning-solid); }
	dl, li {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 20ch), 1fr));
		gap: var(--space-2);
	}
	dl {
		padding-block: var(--space-3);
		border-block: 1px solid var(--border-default);
	}
	dd { font-size: var(--text-xl); font-weight: var(--weight-semibold); }
	.dlp-limit { font-size: var(--text-sm); }
	ol, ul { padding: 0; }
	li { padding-block: var(--space-2); }
	li + li { border-top: 1px solid var(--border-default); }
	.dlp-priority :global(button.sj-btn) {
		min-height: var(--control-height);
		height: auto;
		max-width: 100%;
		white-space: normal;
		overflow-wrap: anywhere;
		padding-block: var(--space-1);
	}
	.dlp-priority :global(button.sj-btn[aria-disabled='true']) {
		cursor: wait;
	}

	@media (pointer: coarse), (max-width: 767px) {
		.dlp-priority :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.dlp-priority :global(button.sj-btn) { border-color: var(--border-hover); }
		.dlp-priority :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.dlp-priority :global(button.sj-btn[aria-disabled='true']),
		.dlp-priority :global(button.sj-btn[aria-disabled='true']:hover),
		.dlp-priority :global(button.sj-btn[aria-disabled='true']:active) {
			opacity: 0.5;
			background: var(--surface-card);
			border-color: var(--border-default);
		}
		h2:focus, .dlp-priority :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.dlp-priority, .dlp-priority :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.dlp-priority, p, dt, .dlp-limit { color: CanvasText; }
		dl, li + li { border-color: CanvasText; }
		.dlp-dot { border: 1px solid CanvasText; }
		.dlp-priority :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.dlp-priority :global(button.sj-btn[aria-disabled='true']),
		.dlp-priority :global(button.sj-btn[aria-disabled='true']:hover),
		.dlp-priority :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			border-color: GrayText;
			color: GrayText;
		}
		h2:focus, .dlp-priority :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
