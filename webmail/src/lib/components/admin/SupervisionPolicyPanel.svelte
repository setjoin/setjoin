<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const fields = [
		'activePolicies', 'selfSupervisionDenials', 'sodClassRejections', 'queuedReviews', 'queueCap'
	] as const;
	type Field = (typeof fields)[number];
	// supervision_workflow::MAX_REVIEWS bounds both the shared queue and each policy cap.
	const maxReviews = 1024;

	/** One authorized tenant's aggregates. Queue depth and cap refer to the same policy.
	 * Denials and rejections count events and can outlive the policies involved. */
	export type SupervisionPolicySummary = Readonly<Record<Field, number>>;

	function snapshot(summary: SupervisionPolicySummary | null) {
		try {
			if (!summary || typeof summary !== 'object' || Array.isArray(summary)) return null;
			const counts = {} as Record<Field, number>;
			for (const key of fields) {
				// An earlier getter can remove a later field. Never fall back to the prototype.
				if (!Object.hasOwn(summary, key)) return null;
				const n = summary[key];
				if (!Number.isSafeInteger(n) || n < 0) return null;
				counts[key] = n || 0;
			}
			// A lower live cap can leave existing work above it.
			if (counts.queueCap < 1 || counts.queueCap > maxReviews || counts.queuedReviews > maxReviews) return null;
			return counts;
		} catch {
			return null;
		}
	}

	const en = {
		title: 'Supervision policies',
		activePolicies: 'Active supervision policies',
		selfSupervisionDenials: 'Self-supervision denials',
		sodClassRejections: 'Separation of duties (SoD) class rejections',
		queuedReviews: 'Queued reviews', queueCap: 'Policy queue limit',
		empty: 'No reviews are queued.', below: 'The review queue is below its limit.',
		full: 'The review queue has reached its limit.', over: 'The review queue exceeds its current limit.',
		self: 'Reviewers cannot review their own messages.',
		sod: 'The reviewer’s role class must match the required class.',
		unavailable: 'Supervision counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: '监督策略',
			activePolicies: '生效中的监督策略数',
			selfSupervisionDenials: '自行审核被拒次数',
			sodClassRejections: '因职责分离角色类别不符而被拒的次数',
			queuedReviews: '待审核邮件数', queueCap: '策略队列上限',
			empty: '暂无待审核邮件。', below: '待审核邮件数低于队列上限。',
			full: '待审核邮件数已达到队列上限。', over: '待审核邮件数已超过当前队列上限。',
			self: '审核人不能审核自己的邮件。',
			sod: '审核人的角色类别必须与要求的类别一致。',
			unavailable: '暂时无法获取监督统计。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新统计…', requested: '已请求刷新。',
			failed: '无法刷新统计。请您重试。'
		},
		de: {
			title: 'Aufsichtsrichtlinien',
			activePolicies: 'Aktive Aufsichtsrichtlinien',
			selfSupervisionDenials: 'Abgelehnte Selbstprüfungen',
			sodClassRejections: 'Ablehnungen wegen falscher Rollenklasse bei der Funktionstrennung',
			queuedReviews: 'Ausstehende Prüfungen', queueCap: 'Warteschlangenlimit der Richtlinie',
			empty: 'Keine Prüfungen ausstehend.', below: 'Die Warteschlange liegt unter dem Limit.',
			full: 'Die Warteschlange hat ihr Limit erreicht.', over: 'Die Warteschlange überschreitet das aktuelle Limit.',
			self: 'Sie dürfen Ihre eigenen Nachrichten nicht prüfen.',
			sod: 'Die Rollenklasse der prüfenden Person muss der geforderten Klasse entsprechen.',
			unavailable: 'Die Aufsichtsstatistik ist nicht verfügbar. Versuchen Sie es später erneut.',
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

	let { summary, onRefresh }: {
		/** Replace on scope change. Null withdraws the figures and refresh action. */
		summary: SupervisionPolicySummary | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const counts = $derived(snapshot(summary));
	const action = $derived(counts && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const warning = $derived(!counts || counts.queuedReviews >= counts.queueCap
		|| counts.selfSupervisionDenials > 0 || counts.sodClassRejections > 0 || phase === 'failed');
	const status = $derived.by(() => {
		if (!counts) return copy.unavailable;
		const { queuedReviews, queueCap } = counts;
		const parts = [queuedReviews === 0 ? copy.empty : queuedReviews < queueCap ? copy.below
			: queuedReviews === queueCap ? copy.full : copy.over];
		if (counts.selfSupervisionDenials) parts.push(copy.self);
		if (counts.sodClassRejections) parts.push(copy.sod);
		if (phase) parts.push(copy[phase]);
		return parts.join($locale === "zh" ? "" : " ");
	});

	function format(n: number) {
		return numbers.format(n).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
	}

	let header: HTMLElement;
	let heading: HTMLHeadingElement;
	$effect.pre(() => {
		// Retire old feedback and move focus while the departing button is still connected.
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

<section class="supervision-policy" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 bind:this={heading} id="{uid}-title" tabindex="-1">{copy.title}</h2>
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
		<span class="status-dot" class:warning aria-hidden="true"></span>{status}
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
	.supervision-policy {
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
		width: var(--space-2);
		height: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.status-dot.warning { background: var(--warning-solid); }
	dl {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 20ch), 1fr));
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
	.supervision-policy :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		border-color: var(--border-hover);
	}
	.supervision-policy :global(button.sj-btn:hover:not([aria-disabled='true'])) {
		border-color: var(--border-active);
	}
	.supervision-policy :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.supervision-policy :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.supervision-policy :global(button.sj-btn[aria-disabled='true']),
		.supervision-policy :global(button.sj-btn[aria-disabled='true']:hover),
		.supervision-policy :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .supervision-policy :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.supervision-policy, .supervision-policy :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.supervision-policy, p, dt { color: CanvasText; }
		dl { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.supervision-policy :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.supervision-policy :global(button.sj-btn[aria-disabled='true']),
		.supervision-policy :global(button.sj-btn[aria-disabled='true']:hover),
		.supervision-policy :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .supervision-policy :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
