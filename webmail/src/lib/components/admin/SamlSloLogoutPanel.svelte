<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const fields = ['completedLogouts', 'replayDenials', 'clockSkewRejections', 'terminatedSessions'] as const;
	type Field = (typeof fields)[number];

	/** Authorized totals for one scope. The server owns the termination latch for each session. */
	export type SamlSloLogoutReport = Readonly<Record<Field, number>>;

	function snapshot(report: SamlSloLogoutReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const counts = {} as Record<Field, number>;
			for (const field of fields) {
				// A getter for an earlier count can remove a later own property.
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
		title: 'SAML Single Logout (SLO)',
		completedLogouts: 'Completed logouts',
		replayDenials: 'Replayed messages denied',
		clockSkewRejections: 'Messages rejected for clock skew',
		terminatedSessions: 'Terminated sessions',
		latched: 'Terminated sessions cannot be reactivated by replaying a message.',
		empty: 'No terminated sessions.',
		unavailable: 'The logout report is unavailable. Please try again later.',
		refresh: 'Refresh report', pending: 'Refreshing report…', requested: 'Refresh requested.',
		failed: 'Could not refresh the report. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'SAML 单点登出（SLO）',
			completedLogouts: '已完成的登出次数',
			replayDenials: '因重放被拒绝的消息数',
			clockSkewRejections: '因时钟偏差被拒绝的消息数',
			terminatedSessions: '已终止的会话数',
			latched: '重放消息无法重新激活已终止的会话。',
			empty: '没有已终止的会话。',
			unavailable: '登出报告暂不可用。请您稍后再试。',
			refresh: '刷新报告', pending: '正在刷新报告…', requested: '已请求刷新报告。',
			failed: '无法刷新报告。请您重试。'
		},
		de: {
			title: 'SAML Single Logout (SLO)',
			completedLogouts: 'Abgeschlossene Abmeldungen',
			replayDenials: 'Abgewiesene Nachrichtenwiederholungen',
			clockSkewRejections: 'Wegen Zeitabweichung abgewiesene Nachrichten',
			terminatedSessions: 'Beendete Sitzungen',
			latched: 'Eine erneut gesendete Nachricht kann beendete Sitzungen nicht reaktivieren.',
			empty: 'Keine beendeten Sitzungen.',
			unavailable: 'Der Abmeldebericht ist nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Bericht aktualisieren', pending: 'Bericht wird aktualisiert…',
			requested: 'Aktualisierung angefordert.',
			failed: 'Der Bericht konnte nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace on scope changes. Pass null to withdraw the data and action. */
		report: SamlSloLogoutReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived({ ...messages[$locale], numbers: new Intl.NumberFormat(localeCode()) });
	const view = $derived(snapshot(report));
	const action = $derived(view && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const status = $derived.by(() => {
		if (!view) return copy.unavailable;
		const sessions = view.terminatedSessions > 0 ? copy.latched : copy.empty;
		return phase ? sessions + ($locale === "zh" ? "" : " ") + copy[phase] : sessions;
	});
	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	function format(n: number) {
		return copy.numbers.format(n)
			.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '')
			.replaceAll("\u034f", "")
			.replace(/[\u115f\u1160\u3164\uffa0]|[\ufe00-\ufe0f]|[\u{e0100}-\u{e0fff}]/gu, '');
	}

	$effect.pre(() => {
		// Retire feedback with its action and move focus before the button disconnects.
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

<section class="saml-slo" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-busy={busy} aria-disabled={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					{#if busy}
						<span class="slo-spinner" aria-hidden="true"><Spinner size={16} label={copy.pending} /></span>
					{:else}
						<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />
					{/if}
				{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	{#if view}
		<dl>
			{#each fields as field (field)}
				<div>
					<dt>{copy[field]}</dt>
					<dd><bdi dir="auto">{format(view[field])}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
	<p id="{uid}-status" role="status" aria-atomic="true">
		<span class="slo-dot" class:warning={!view || phase === 'failed'} aria-hidden="true"></span>
		{status}
	</p>
</section>

<style>
	.saml-slo {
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
	dl {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(22ch, 100%), 1fr));
		gap: var(--space-3);
	}
	dl div { display: grid; grid-template-rows: 1fr auto; }
	p, dt { color: var(--text-secondary); }
	dd {
		font-size: var(--text-lg);
		font-weight: var(--weight-semibold);
		font-variant-numeric: tabular-nums;
	}
	.slo-dot {
		display: inline-block;
		vertical-align: middle;
		width: var(--space-2);
		height: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.slo-dot.warning { background: var(--warning-solid); }
	.slo-spinner { display: inline-flex; }
	.saml-slo :global(button.sj-btn) {
		height: auto;
		min-width: var(--touch-target-min);
		min-height: var(--touch-target-min);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
	}
	.saml-slo :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (forced-colors: none) {
		.saml-slo :global(button.sj-btn) { border-color: var(--text-caption); }
		.saml-slo :global(button.sj-btn:hover:not(:disabled, [aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.saml-slo :global(button.sj-btn[aria-disabled='true']),
		.saml-slo :global(button.sj-btn[aria-disabled='true']:hover),
		.saml-slo :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .saml-slo :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.saml-slo, .saml-slo :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.saml-slo, p, dt { color: CanvasText; }
		.slo-dot { border: 1px solid CanvasText; }
		.saml-slo :global(button.sj-btn:hover:not(:disabled, [aria-disabled='true'])) {
			border-color: Highlight;
		}
		.saml-slo :global(button.sj-btn[aria-disabled='true']),
		.saml-slo :global(button.sj-btn[aria-disabled='true']:hover),
		.saml-slo :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .saml-slo :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
