<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const decisions = ['allow', 'block', 'quarantine'] as const;
	const states = [...decisions, 'wiped', 'revoked'] as const;

	/** One aggregate per decision and absolute Unix millisecond deadline. */
	export interface AbqOverrideGroup {
		decision: (typeof decisions)[number];
		expiresAtMs: number;
		count: number;
	}

	/** Mutually exclusive device counts after the server applies wipe and revocation precedence. */
	export interface AbqQuarantineSummary {
		allow: number;
		block: number;
		quarantine: number;
		wiped: number;
		revoked: number;
		overrides: readonly AbqOverrideGroup[];
	}

	const en = {
		title: 'ActiveSync device access', unavailable: 'ActiveSync status is unavailable.',
		allow: 'Allow', block: 'Block', quarantine: 'Quarantine', wiped: 'Wiped', revoked: 'Revoked',
		wipePriority: 'A wipe takes precedence over revocation. Overrides cannot restore access in either case.',
		revokePriority: 'Overrides cannot restore revoked access.',
		overrides: 'Time left on overrides', empty: 'No temporary overrides.',
		expired: 'Expired', stale: 'Some overrides have expired. Please check the latest counts.',
		refresh: 'Refresh status', pending: 'Refreshing status…', failed: 'Refresh failed. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'ActiveSync 设备访问权限', unavailable: '暂时无法获取 ActiveSync 状态。',
			allow: '允许', block: '阻止', quarantine: '隔离', wiped: '已擦除', revoked: '已撤销访问权限',
			wipePriority: '设备擦除优先于撤销访问权限。临时规则无法恢复这两类设备的访问权限。',
			revokePriority: '临时规则无法恢复已撤销的访问权限。',
			overrides: '临时规则剩余时间', empty: '暂无临时规则。',
			expired: '已过期', stale: '部分临时规则已过期。请您查看最新的设备数量。',
			refresh: '刷新状态', pending: '正在刷新状态…', failed: '刷新失败。请您重试。'
		},
		de: {
			title: 'ActiveSync-Gerätezugriff', unavailable: 'Der ActiveSync-Status ist nicht verfügbar.',
			allow: 'Zulassen', block: 'Blockieren', quarantine: 'Quarantäne', wiped: 'Gelöscht', revoked: 'Zugriff widerrufen',
			wipePriority: 'Die Löschung hat Vorrang vor dem Widerruf. Ausnahmen können den Zugriff in beiden Fällen nicht wiederherstellen.',
			revokePriority: 'Ausnahmen können einen widerrufenen Zugriff nicht wiederherstellen.',
			overrides: 'Restlaufzeit der Ausnahmen', empty: 'Keine befristeten Ausnahmen.',
			expired: 'Abgelaufen', stale: 'Ausnahmen sind abgelaufen. Prüfen Sie die aktuellen Gerätezahlen.',
			refresh: 'Status aktualisieren', pending: 'Status wird aktualisiert…', failed: 'Aktualisierung fehlgeschlagen. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;

	function cleanText(value: string) {
		return value.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '');
	}

	function snapshot(summary: AbqQuarantineSummary | null) {
		if (!summary || typeof summary !== 'object' || Array.isArray(summary)
			|| !Object.hasOwn(summary, 'overrides') || !Array.isArray(summary.overrides)
			|| summary.overrides.length > 256 || states.some(state => !Object.hasOwn(summary, state))) return null;
		const counts = states.map(state => ({ state, count: summary[state] }));
		if (counts.some(({ count }) => !Number.isSafeInteger(count) || count < 0)) return null;

		const groups: AbqOverrideGroup[] = [];
		for (const group of summary.overrides) {
			if (!group || typeof group !== 'object' || Array.isArray(group)
				|| !Object.hasOwn(group, 'decision') || !Object.hasOwn(group, 'expiresAtMs')
				|| !Object.hasOwn(group, 'count')) return null;
			const { decision, expiresAtMs, count }: AbqOverrideGroup = group;
			// Never turn a contaminated policy token into a valid Allow decision.
			if (typeof decision !== 'string' || decision.length > 32
				|| cleanText(decision) !== decision || !decisions.includes(decision)
				|| !Number.isSafeInteger(count) || count < 1
				|| !Number.isSafeInteger(expiresAtMs) || expiresAtMs <= 0 || expiresAtMs > 8.64e15) return null;
			groups.push({ decision, expiresAtMs, count });
		}
		groups.sort((a, b) => a.expiresAtMs - b.expiresAtMs || a.decision.localeCompare(b.decision));
		if (groups.some((group, i) => group.expiresAtMs === groups[i - 1]?.expiresAtMs
			&& group.decision === groups[i - 1].decision)) return null;
		const priority = summary.wiped ? 'wipePriority' : summary.revoked ? 'revokePriority' : null;
		return { counts, groups, priority } as const;
	}

	function durationFormatter(language: Locale) {
		const units = [['day', 86400], ['hour', 3600], ['minute', 60], ['second', 1]] as const;
		const formats = units.map(([unit, scale]) => ({
			scale, format: new Intl.NumberFormat(language, { style: 'unit', unit }).format
		}));
		return (seconds: number) => {
			const parts: string[] = [];
			for (const { scale, format } of formats) {
				const value = Math.floor(seconds / scale);
				if (value) parts.push(format(value));
				seconds %= scale;
			}
			return cleanText(parts.join(' '));
		};
	}
</script>

<script lang="ts">
	import { Button } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { summary, onRefresh }: {
		summary: AbqQuarantineSummary | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const duration = $derived(durationFormatter($locale));
	const view = $derived(snapshot(summary));
	let now = $state(Date.now());
	const expired = $derived(view?.groups.some(group => group.expiresAtMs <= now));

	$effect.pre(() => {
		if (view?.groups.length) now = Date.now();
	});

	// Deadlines have independent millisecond offsets. Wake once at the next display change.
	$effect(() => {
		const groups = view?.groups ?? [];
		if (!groups.length) return;
		let timer: ReturnType<typeof setTimeout>;
		function update() {
			const time = Date.now();
			now = time;
			let delay = Infinity;
			for (const group of groups) {
				const remaining = group.expiresAtMs - time;
				if (remaining > 0) delay = Math.min(delay, (remaining - 1) % 1000 + 1);
			}
			// Re-arm even if a short timeout fired before the wall clock advanced.
			if (delay !== Infinity) timer = setTimeout(update, delay);
		}
		update();
		return () => clearTimeout(timer);
	});

	let heading: HTMLHeadingElement;
	let header: HTMLElement;
	const context = $derived({ view, onRefresh });
	const canRefresh = $derived(view !== null && typeof onRefresh === 'function');
	let request = $state.raw<{ context: typeof context; state: 'pending' | 'failed' }>();
	const pending = $derived(request?.state === 'pending');
	const status = $derived(view ? [
		view.priority && copy[view.priority],
		expired && copy.stale,
		request && copy[request.state]
	].filter(Boolean).join(' ') : copy.unavailable);

	$effect.pre(() => {
		if (request && request.context !== context) request = undefined;
		if (!canRefresh && header?.contains(document.activeElement)) heading.focus();
	});

	async function refresh() {
		if (!canRefresh || !onRefresh || pending) return;
		const current = { context, state: 'pending' } as const;
		request = current;
		try {
			await onRefresh();
			if (request === current) request = undefined;
		} catch {
			if (request === current) request = { context: current.context, state: 'failed' };
		}
	}
</script>

<section class="abq-panel" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if canRefresh}
			<Button variant="secondary" aria-describedby="{uid}-status" aria-disabled={pending}
				aria-busy={pending} onclick={() => void refresh()}>
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true">{status}</p>
	{#if view}
		<dl class="abq-counts">
			{#each view.counts as { state, count } (state)}
				<div>
					<dt data-state={state}>{copy[state]}</dt>
					<dd><bdi dir="auto">{cleanText(numbers.format(count || 0))}</bdi></dd>
				</div>
			{/each}
		</dl>
		<h3 id="{uid}-overrides">{copy.overrides}</h3>
		{#if view.groups.length}
			<ul aria-labelledby="{uid}-overrides">
				{#each view.groups as group, index (`${group.decision}-${group.expiresAtMs}`)}
					{@const seconds = Math.ceil((group.expiresAtMs - now) / 1000)}
					<li>
						<span id="{uid}-group-{index}">
							{copy[group.decision]} × <bdi dir="auto">{cleanText(numbers.format(group.count))}</bdi>
						</span>
						{#if seconds > 0}
							<span role="timer" aria-live="off" aria-labelledby="{uid}-overrides {uid}-group-{index}">
								<bdi dir="auto">{duration(seconds)}</bdi>
							</span>
						{:else}
							<strong>{copy.expired}</strong>
						{/if}
					</li>
				{/each}
			</ul>
		{:else}
			<p>{copy.empty}</p>
		{/if}
	{/if}
</section>

<style>
	.abq-panel {
		min-width: 0;
		padding: var(--space-4);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		background: var(--surface-card);
		color: var(--text-primary);
		font-size: var(--text-md);
		overflow-wrap: anywhere;
		font-variant-numeric: tabular-nums;
	}
	header, li {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-2);
	}
	h2, h3, p, dd, ul { margin: 0; }
	h2 { font-size: var(--text-xl); }
	h3 { font-size: var(--text-md); margin-bottom: var(--space-2); }
	p, dt { color: var(--text-secondary); }
	header { margin-bottom: var(--space-3); }
	.abq-counts {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 14ch), 1fr));
		gap: var(--space-3);
		padding-block: var(--space-4);
		margin: var(--space-3) 0 var(--space-4);
		border-block: 1px solid var(--border-default);
	}
	dt { display: flex; align-items: center; gap: var(--space-2); font-size: var(--text-sm); }
	dt::before {
		content: '';
		flex: none;
		width: var(--badge-dot-size);
		height: var(--badge-dot-size);
		border-radius: var(--radius-full);
		background: var(--danger-solid);
	}
	dt[data-state="allow"]::before { background: var(--success-solid); }
	dt[data-state="quarantine"]::before { background: var(--warning-solid); }
	dd { font-size: var(--text-2xl); font-weight: var(--weight-semibold); }
	ul { padding: 0; list-style: none; }
	li { padding-block: var(--space-2); }
	li + li { border-top: 1px solid var(--border-default); }
	.abq-panel :global(button.sj-btn) {
		min-height: var(--control-height);
		height: auto;
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		border-color: var(--border-hover);
	}
	.abq-panel :global(button.sj-btn:hover:not([aria-disabled='true'])) {
		border-color: var(--border-active);
	}
	.abq-panel :global(button.sj-btn[aria-disabled='true']),
	.abq-panel :global(button.sj-btn[aria-disabled='true']:hover),
	.abq-panel :global(button.sj-btn[aria-disabled='true']:active) {
		cursor: wait;
		background: var(--surface-disabled);
		color: var(--text-secondary);
		border-color: var(--border-disabled);
	}

	@media (pointer: coarse), (max-width: 767px) {
		.abq-panel :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		h2:focus, .abq-panel :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.abq-panel, .abq-panel :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.abq-counts, li + li { border-color: CanvasText; }
		dt::before { border: 1px solid CanvasText; }
		.abq-panel :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.abq-panel :global(button.sj-btn[aria-disabled='true']),
		.abq-panel :global(button.sj-btn[aria-disabled='true']:hover),
		.abq-panel :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .abq-panel :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
