<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const fields = ['lockedPolicies', 'unlockRefusals', 'shortenDenials', 'legalHoldLatches'] as const;
	type Field = (typeof fields)[number];

	/** Authorized aggregates only. Refusals, denials and holds can outlast the reported locks. */
	export type ComplianceRetentionLockPinReport = Readonly<Record<Field, number>>;

	function snapshot(report: ComplianceRetentionLockPinReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const counts = Object.create(null) as Record<Field, number>;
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
		title: 'Preservation Lock (WORM)',
		lockedPolicies: 'Locked policies',
		unlockRefusals: 'Refused unlock requests',
		shortenDenials: 'Denied attempts to shorten retention',
		legalHoldLatches: 'Legal hold latches',
		active: 'You cannot unlock these policies or shorten their retention periods.',
		inactive: 'No policies are currently locked.',
		unlock: 'Unlock requests were refused.',
		shorten: 'Attempts to shorten retention were denied.',
		hold: 'Legal holds were applied.',
		unavailable: 'Preservation Lock counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: '保留锁定（WORM）',
			lockedPolicies: '已锁定的策略数',
			unlockRefusals: '解除锁定请求被拒绝的次数',
			shortenDenials: '缩短保留期被拒绝的次数',
			legalHoldLatches: '法律保留锁定次数',
			active: '策略锁定后，无法解除锁定或缩短保留期。',
			inactive: '当前没有已锁定的策略。',
			unlock: '已拒绝解除锁定的请求。',
			shorten: '已拒绝缩短保留期的尝试。',
			hold: '已实施法律保留。',
			unavailable: '暂时无法获取保留锁定统计。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新统计…', requested: '已请求刷新。',
			failed: '无法刷新统计。请您重试。'
		},
		de: {
			title: 'Aufbewahrungssperre (WORM)',
			lockedPolicies: 'Gesperrte Richtlinien',
			unlockRefusals: 'Abgelehnte Entsperranfragen',
			shortenDenials: 'Abgelehnte Versuche zur Fristverkürzung',
			legalHoldLatches: 'Verhängte rechtliche Sperren',
			active: 'Sie können diese Richtlinien weder entsperren noch ihre Aufbewahrungsfristen verkürzen.',
			inactive: 'Derzeit sind keine Richtlinien gesperrt.',
			unlock: 'Entsperranfragen wurden abgelehnt.',
			shorten: 'Versuche, die Aufbewahrungsfrist zu verkürzen, wurden abgelehnt.',
			hold: 'Rechtliche Sperren wurden verhängt.',
			unavailable: 'Die Zahlen zur Aufbewahrungssperre sind nicht verfügbar. Versuchen Sie es später erneut.',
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
		report: ComplianceRetentionLockPinReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const counts = $derived(snapshot(report));
	const action = $derived.by(() => {
		if (!counts) return null;
		const run = onRefresh;
		return typeof run === 'function' ? { run } : null;
	});
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const warnings = $derived(counts ? [
		counts.unlockRefusals > 0 && copy.unlock,
		counts.shortenDenials > 0 && copy.shorten,
		counts.legalHoldLatches > 0 && copy.hold
	].filter(Boolean) : [copy.unavailable]);
	const status = $derived([
		counts && (counts.lockedPolicies ? copy.active : copy.inactive),
		...warnings,
		counts && phase && copy[phase]
	].filter(Boolean).join($locale === "zh" ? "" : " "));
	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	function format(n: number) {
		return numbers.format(n)
			.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "")
			.replace(/[\ufe00-\ufe0f\u{e0100}-\u{e01ef}\u115f\u1160\u3164\uffa0]/gu, '');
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

<section class="compliance-retention-lock-pin" lang={$locale} aria-labelledby="{uid}-title">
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
	.compliance-retention-lock-pin {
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
	.compliance-retention-lock-pin :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		border-color: var(--border-hover);
	}
	.compliance-retention-lock-pin :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.compliance-retention-lock-pin :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.compliance-retention-lock-pin :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--border-active);
		}
		.compliance-retention-lock-pin :global(button.sj-btn[aria-disabled='true']),
		.compliance-retention-lock-pin :global(button.sj-btn[aria-disabled='true']:hover),
		.compliance-retention-lock-pin :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .compliance-retention-lock-pin :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.compliance-retention-lock-pin, .compliance-retention-lock-pin :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.compliance-retention-lock-pin, p, dt { color: CanvasText; }
		dl { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.compliance-retention-lock-pin :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.compliance-retention-lock-pin :global(button.sj-btn[aria-disabled='true']),
		.compliance-retention-lock-pin :global(button.sj-btn[aria-disabled='true']:hover),
		.compliance-retention-lock-pin :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .compliance-retention-lock-pin :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
