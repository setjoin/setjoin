<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const fields = [
		'activeLockedPolicies', 'monotonicExtensions', 'blockedShortenAttempts',
		'blockedUnlockAttempts', 'blockedDeleteAttempts', 'sodAuthorizationDenials'
	] as const;
	type Field = (typeof fields)[number];

	/** Server-authorized aggregates for one scope. Historical events can outlive active locks. */
	export type RetentionLockPolicyReport = Readonly<Record<Field, number>>;

	function snapshot(report: RetentionLockPolicyReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const counts = {} as Record<Field, number>;
			for (const field of fields) {
				// An earlier getter can remove a later field. Check ownership immediately before reading.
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
		title: 'WORM retention locks',
		activeLockedPolicies: 'Active locked policies',
		monotonicExtensions: 'Retention period extensions',
		blockedShortenAttempts: 'Blocked attempts to shorten retention',
		blockedUnlockAttempts: 'Blocked unlock attempts',
		blockedDeleteAttempts: 'Blocked deletion attempts',
		sodAuthorizationDenials: 'Separation of duties (SoD) denials',
		active: 'Locked retention periods can only be extended.',
		inactive: 'No policies are currently locked.',
		shorten: 'Attempts to shorten retention were blocked.',
		unlock: 'Unlock attempts were blocked.',
		remove: 'Deletion attempts were blocked.',
		denied: 'Separation of duties rules denied authorization.',
		unavailable: 'Retention lock counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'WORM 保留锁定',
			activeLockedPolicies: '当前已锁定的策略数',
			monotonicExtensions: '保留期延长次数',
			blockedShortenAttempts: '缩短保留期被阻止次数',
			blockedUnlockAttempts: '解除锁定被阻止次数',
			blockedDeleteAttempts: '删除被阻止次数',
			sodAuthorizationDenials: '因职责分离（SoD）被拒绝授权的次数',
			active: '锁定后，保留期只能延长。',
			inactive: '当前没有已锁定的策略。',
			shorten: '已阻止缩短保留期的尝试。',
			unlock: '已阻止解除锁定的尝试。',
			remove: '已阻止删除尝试。',
			denied: '职责分离规则已拒绝授权。',
			unavailable: '暂时无法获取保留锁定统计。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新统计…', requested: '已请求刷新。',
			failed: '无法刷新统计。请您重试。'
		},
		de: {
			title: 'WORM-Aufbewahrungssperren',
			activeLockedPolicies: 'Aktive gesperrte Richtlinien',
			monotonicExtensions: 'Verlängerungen der Aufbewahrungsfrist',
			blockedShortenAttempts: 'Blockierte Versuche zur Fristverkürzung',
			blockedUnlockAttempts: 'Blockierte Entsperrversuche',
			blockedDeleteAttempts: 'Blockierte Löschversuche',
			sodAuthorizationDenials: 'Ablehnungen wegen Funktionstrennung (SoD)',
			active: 'Gesperrte Aufbewahrungsfristen können nur verlängert werden.',
			inactive: 'Derzeit sind keine Richtlinien gesperrt.',
			shorten: 'Versuche, die Aufbewahrungsfrist zu verkürzen, wurden blockiert.',
			unlock: 'Entsperrversuche wurden blockiert.',
			remove: 'Löschversuche wurden blockiert.',
			denied: 'Die Regeln zur Funktionstrennung haben die Autorisierung verweigert.',
			unavailable: 'Die Zahlen zu Aufbewahrungssperren sind nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Zahlen aktualisieren', pending: 'Zahlen werden aktualisiert…',
			requested: 'Aktualisierung angefordert.',
			failed: 'Die Zahlen konnten nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace on session or scope changes. Null withdraws both counts and refresh. */
		report: RetentionLockPolicyReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const counts = $derived(snapshot(report));
	const action = $derived(counts && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const warnings = $derived(counts ? [
		counts.blockedShortenAttempts > 0 && copy.shorten,
		counts.blockedUnlockAttempts > 0 && copy.unlock,
		counts.blockedDeleteAttempts > 0 && copy.remove,
		counts.sodAuthorizationDenials > 0 && copy.denied
	].filter(Boolean) : [copy.unavailable]);
	const status = $derived([
		counts && (counts.activeLockedPolicies ? copy.active : copy.inactive),
		...warnings,
		counts && phase && copy[phase]
	].filter(Boolean).join($locale === "zh" ? "" : " "));
	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	function format(n: number) {
		return numbers.format(n)
			.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "")
			.replace(/[\ufe00-\ufe0f\u{e0100}-\u{e0fff}\u115f\u1160\u3164\uffa0]/gu, '');
	}

	$effect.pre(() => {
		// Retire feedback with its report or callback, before removing a focused action.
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

<section class="retention-lock" lang={$locale} aria-labelledby="{uid}-title">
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
	<p id="{uid}-status" role="status" aria-atomic="true" class:warning={warnings.length > 0 || phase === 'failed'}>
		<span class="status-dot" aria-hidden="true"></span>{status}
	</p>
	{#if counts}
		<dl>
			{#each fields as field (field)}
				<div>
					<dt>{copy[field]}</dt>
					<dd><bdi dir="auto">{format(counts[field])}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.retention-lock {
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
		width: var(--badge-dot-size);
		height: var(--badge-dot-size);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.warning .status-dot { background: var(--warning-solid); }
	dl {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 24ch), 1fr));
		gap: var(--space-3);
		padding-block-start: var(--space-3);
		border-block-start: 1px solid var(--border-default);
	}
	dl div { display: grid; min-width: 0; align-content: space-between; }
	dd {
		font-size: var(--text-xl);
		font-weight: var(--weight-semibold);
		font-variant-numeric: tabular-nums;
	}
	.refresh-spinner { display: inline-flex; }
	.retention-lock :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		border-color: var(--border-hover);
	}
	.retention-lock :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.retention-lock :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.retention-lock :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--border-active);
		}
		.retention-lock :global(button.sj-btn[aria-disabled='true']),
		.retention-lock :global(button.sj-btn[aria-disabled='true']:hover),
		.retention-lock :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .retention-lock :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.retention-lock, .retention-lock :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.retention-lock, p, dt { color: CanvasText; }
		dl { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.retention-lock :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.retention-lock :global(button.sj-btn[aria-disabled='true']),
		.retention-lock :global(button.sj-btn[aria-disabled='true']:hover),
		.retention-lock :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .retention-lock :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
