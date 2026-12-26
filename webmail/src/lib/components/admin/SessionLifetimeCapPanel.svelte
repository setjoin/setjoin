<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const fields = [
		'idleTimeoutTerminations', 'absoluteLifetimeExpiries', 'deviceChangeRevocations', 'latchedSignOutFences'
	] as const;

	/** Authorized counts only. A sign-out fence can outlive the event that ended a session. */
	export type SessionLifetimeCapSummary = Readonly<Record<(typeof fields)[number], number>>;

	const en = {
		title: 'Conditional Access session limits',
		idleTimeoutTerminations: 'Sessions ended for inactivity',
		absoluteLifetimeExpiries: 'Sessions expired at the absolute lifetime limit',
		deviceChangeRevocations: 'Sessions revoked after a device change',
		latchedSignOutFences: 'Sessions blocked after sign-out',
		fenced: 'Signed-out sessions remain blocked. Users must sign in again to start a new session.',
		revoked: 'A device change revoked access. Affected users must sign in again.',
		expired: 'Sessions ended when they reached the idle timeout or the absolute lifetime limit.',
		empty: 'No session terminations or sign-out blocks were reported.',
		unavailable: 'Session counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: '条件访问会话限制',
			idleTimeoutTerminations: '因空闲超时而终止的会话数',
			absoluteLifetimeExpiries: '达到最长时限而过期的会话数',
			deviceChangeRevocations: '因设备变更而撤销的会话数',
			latchedSignOutFences: '退出登录后持续被阻止的会话数',
			fenced: '已退出登录的会话无法恢复。用户必须重新登录才能开始新会话。',
			revoked: '设备变更导致访问权限被撤销。受影响的用户必须重新登录。',
			expired: '会话因空闲超时或达到最长时限而结束。',
			empty: '暂无会话终止或退出登录后阻止访问的记录。',
			unavailable: '暂时无法获取会话统计信息。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新统计…', requested: '已请求刷新统计信息。',
			failed: '无法刷新统计信息。请您重试。'
		},
		de: {
			title: 'Sitzungslimits für bedingten Zugriff',
			idleTimeoutTerminations: 'Wegen Inaktivität beendete Sitzungen',
			absoluteLifetimeExpiries: 'Nach maximaler Dauer abgelaufene Sitzungen',
			deviceChangeRevocations: 'Nach Gerätewechsel widerrufene Sitzungen',
			latchedSignOutFences: 'Nach Abmeldung gesperrte Sitzungen',
			fenced: 'Abgemeldete Sitzungen bleiben gesperrt. Für eine neue Sitzung ist eine erneute Anmeldung erforderlich.',
			revoked: 'Ein Gerätewechsel hat den Zugriff widerrufen. Betroffene müssen sich erneut anmelden.',
			expired: 'Sitzungen endeten wegen Inaktivität oder nach Ablauf der maximalen Sitzungsdauer.',
			empty: 'Es wurden keine Sitzungsbeendigungen oder Sperren nach Abmeldung gemeldet.',
			unavailable: 'Die Sitzungsstatistik ist nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Zahlen aktualisieren', pending: 'Zahlen werden aktualisiert…', requested: 'Aktualisierung angefordert.',
			failed: 'Die Zahlen konnten nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;

	function snapshot(summary: SessionLifetimeCapSummary | null) {
		try {
			if (!summary || typeof summary !== 'object' || Array.isArray(summary)) return null;
			// Read each allowed property once. Never enumerate additional session data.
			const counts = {} as Record<(typeof fields)[number], number>;
			for (const key of fields) {
				if (!Object.hasOwn(summary, key)) return null;
				const n = summary[key];
				if (!Number.isSafeInteger(n) || n < 0) return null;
				counts[key] = n;
			}
			return counts;
		} catch {
			return null;
		}
	}
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';

	let { summary, onRefresh }: {
		/** Replace on scope changes. Null withdraws both counts and refresh. */
		summary: SessionLifetimeCapSummary | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived({ ...messages[$locale], numbers: new Intl.NumberFormat(localeCode()) });
	const counts = $derived(snapshot(summary));
	const notice = $derived.by(() => {
		if (!counts) return 'unavailable';
		if (counts.latchedSignOutFences) return 'fenced';
		if (counts.deviceChangeRevocations) return 'revoked';
		return counts.idleTimeoutTerminations || counts.absoluteLifetimeExpiries ? 'expired' : 'empty';
	});

	// A new summary or callback retires the previous request, including late completions.
	class Refresh {
		phase = $state<'pending' | 'requested' | 'failed'>();
	}
	const request = $derived(counts && typeof onRefresh === 'function' ? new Refresh() : null);
	const phase = $derived(request?.phase);
	const busy = $derived(phase === 'pending');
	const status = $derived([copy[notice], phase && copy[phase]].filter(Boolean).join($locale === "zh" ? "" : " "));
	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	function format(n: number) {
		return copy.numbers.format(n || 0).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
	}

	$effect.pre(() => {
		if (!request && header?.contains(document.activeElement)) heading.focus();
	});

	async function refresh() {
		const current = request;
		if (!current || busy || typeof onRefresh !== 'function') return;
		current.phase = 'pending';
		try {
			await onRefresh();
			current.phase = 'requested';
		} catch {
			current.phase = 'failed';
		}
	}
</script>

<section class="session-lifetime" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if request}
			<Button variant="secondary" aria-busy={busy} aria-disabled={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					{#if busy}
						<span class="spinner" aria-hidden="true"><Spinner size={16} label={copy.pending} /></span>
					{:else}
						<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />
					{/if}
				{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true"
		class:warning={notice === 'unavailable' || notice === 'fenced' || notice === 'revoked' || phase === 'failed'}>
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
	.session-lifetime {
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
	dt, p { color: var(--text-secondary); }
	.spinner { display: inline-flex; }
	.status-dot {
		display: inline-block;
		vertical-align: middle;
		margin-inline-end: var(--space-2);
		width: var(--space-2);
		height: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.warning { color: var(--text-primary); font-weight: var(--weight-medium); }
	.warning .status-dot { background: var(--warning-solid); }
	dl {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 20ch), 1fr));
		gap: var(--space-3);
		padding-block-start: var(--space-3);
		border-block-start: 1px solid var(--border-default);
	}
	dl div { display: grid; min-width: 0; align-content: space-between; }
	dd {
		font-variant-numeric: tabular-nums;
		font-weight: var(--weight-semibold);
		font-size: var(--text-xl);
	}
	.session-lifetime :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		border-color: var(--border-hover);
	}
	.session-lifetime :global(button.sj-btn:hover:not([aria-disabled='true'])) {
		border-color: var(--border-active);
	}
	.session-lifetime :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.session-lifetime :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.session-lifetime :global(button.sj-btn[aria-disabled='true']),
		.session-lifetime :global(button.sj-btn[aria-disabled='true']:hover),
		.session-lifetime :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
		}
		h2:focus, .session-lifetime :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.session-lifetime, .session-lifetime :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.session-lifetime, p, dt, .warning { color: CanvasText; }
		dl { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.session-lifetime :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.session-lifetime :global(button.sj-btn[aria-disabled='true']),
		.session-lifetime :global(button.sj-btn[aria-disabled='true']:hover),
		.session-lifetime :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .session-lifetime :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
