<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = ['issuedInvites', 'rateCapDenials', 'domainBlockRefusals', 'revokedGuestLatches'] as const;
	type Metric = (typeof metrics)[number];
	export type GuestInviteRateCapReport = Readonly<Record<Metric, number>>;

	function snapshot(report: GuestInviteRateCapReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const counts = {} as Record<Metric, number>;
			for (const key of metrics) {
				// An earlier getter can delete a later field and expose an inherited value.
				if (!Object.hasOwn(report, key)) return null;
				const n = report[key];
				if (!Number.isSafeInteger(n) || n < 0) return null;
				counts[key] = n;
			}
			return counts;
		} catch {
			return null;
		}
	}

	const en = {
		title: 'B2B guest invitation limits',
		issuedInvites: 'Invitations issued',
		rateCapDenials: 'Invitations denied by the rate limit',
		domainBlockRefusals: 'Invitations refused for blocked domains',
		revokedGuestLatches: 'Guests still blocked after revocation',
		quiet: 'No invitation denials or guest blocks reported.',
		limited: 'The invitation rate limit was reached.',
		blocked: 'Invitations to blocked domains were refused.',
		revoked: 'Guests with revoked access remain blocked.',
		unavailable: 'Guest invitation counts are unavailable. Please try again later.',
		refresh: 'Refresh counts',
		pending: 'Refreshing counts…',
		requested: 'Refresh requested.',
		failed: 'Could not refresh counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'B2B 访客邀请限制',
			issuedInvites: '已发出的邀请数',
			rateCapDenials: '因达到速率上限而拒绝的邀请数',
			domainBlockRefusals: '因域名被封锁而拒绝的邀请数',
			revokedGuestLatches: '访问权限撤销后仍被阻止的访客数',
			quiet: '未报告邀请被拒绝或访客被阻止的情况。',
			limited: '已达到邀请速率上限。',
			blocked: '发往已封锁域名的邀请已被拒绝。',
			revoked: '访问权限已撤销的访客仍被阻止。',
			unavailable: '暂时无法获取访客邀请统计数据。请您稍后再试。',
			refresh: '刷新统计数据',
			pending: '正在刷新统计数据…',
			requested: '已请求刷新。',
			failed: '无法刷新统计数据。请您重试。'
		},
		de: {
			title: 'Limits für B2B-Gasteinladungen',
			issuedInvites: 'Ausgestellte Einladungen',
			rateCapDenials: 'Wegen des Ratenlimits abgelehnte Einladungen',
			domainBlockRefusals: 'Abgelehnte Einladungen an gesperrte Domains',
			revokedGuestLatches: 'Nach dem Zugriffsentzug weiterhin gesperrte Gäste',
			quiet: 'Keine abgelehnten Einladungen oder gesperrten Gäste gemeldet.',
			limited: 'Das Ratenlimit für Einladungen wurde erreicht.',
			blocked: 'Einladungen an gesperrte Domains wurden abgelehnt.',
			revoked: 'Gäste mit entzogenem Zugriff bleiben gesperrt.',
			unavailable: 'Die Einladungszahlen sind nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Zahlen aktualisieren',
			pending: 'Zahlen werden aktualisiert…',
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
		/** Replace the authorized report on scope changes. Null withdraws counts and refresh. */
		report: GuestInviteRateCapReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const view = $derived(snapshot(report));
	const action = $derived(view && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const warnings = $derived(view ? [
		view.rateCapDenials > 0 && copy.limited,
		view.domainBlockRefusals > 0 && copy.blocked,
		view.revokedGuestLatches > 0 && copy.revoked
	].filter(Boolean) : [copy.unavailable]);
	const status = $derived([
		...(warnings.length ? warnings : [copy.quiet]),
		phase && copy[phase]
	].filter(Boolean).join($locale === "zh" ? "" : " "));

	function format(n: number) {
		return numbers.format(n || 0).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
	}

	let header: HTMLElement;
	let heading: HTMLHeadingElement;
	$effect.pre(() => {
		// Retire feedback on report or callback replacement, before removing a focused button.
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
			if (current === action) phase = 'requested';
		} catch {
			if (current === action) phase = 'failed';
		}
	}
</script>

<section class="guest-invite-rate" lang={$locale} aria-labelledby="{uid}-title">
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
	<p id="{uid}-status" role="status" aria-atomic="true">
		<span class="status-dot" class:warning={warnings.length > 0 || phase === 'failed'}
			aria-hidden="true"></span>{status}
	</p>
	{#if view}
		<dl>
			{#each metrics as key (key)}
				<div>
					<dt>{copy[key]}</dt>
					<dd><bdi dir="auto">{format(view[key])}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.guest-invite-rate {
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
		flex-wrap: wrap;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-2);
	}
	dl > div {
		border-block-start: 1px solid var(--border-default);
		padding-block: var(--space-2);
	}
	dd {
		margin-inline-start: auto;
		font-variant-numeric: tabular-nums;
		font-weight: var(--weight-semibold);
		font-size: var(--text-lg);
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
	.refresh-spinner { display: inline-flex; }
	.guest-invite-rate :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
	}
	.guest-invite-rate :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.guest-invite-rate :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.guest-invite-rate :global(button.sj-btn) { border-color: var(--text-caption); }
		.guest-invite-rate :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.guest-invite-rate :global(button.sj-btn[aria-disabled='true']),
		.guest-invite-rate :global(button.sj-btn[aria-disabled='true']:hover),
		.guest-invite-rate :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .guest-invite-rate :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.guest-invite-rate, .guest-invite-rate :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.guest-invite-rate, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.guest-invite-rate :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.guest-invite-rate :global(button.sj-btn[aria-disabled='true']),
		.guest-invite-rate :global(button.sj-btn[aria-disabled='true']:hover),
		.guest-invite-rate :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .guest-invite-rate :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
