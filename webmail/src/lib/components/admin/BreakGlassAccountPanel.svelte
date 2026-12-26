<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const states = ['awaitingFirstApproval', 'awaitingSecondApproval', 'dualApproved', 'active', 'expired', 'revoked'] as const;
	const events = ['selfApprovalDenials', 'lockouts'] as const;
	const fields = [...states, ...events] as const;
	type Field = (typeof fields)[number];

	/**
	 * Each request occupies one server-reported state. dualApproved awaits activation.
	 * Expiry and revocation are terminal on the server. Denials and lockouts count events.
	 */
	export type BreakGlassAccountReport = Readonly<Record<Field, number>>;

	function snapshot(report: BreakGlassAccountReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			// Read each allowed counter once. Never enumerate or spread the source.
			const counts = {} as Record<Field, number>;
			for (const key of fields) {
				if (!Object.hasOwn(report, key)) return null;
				const n = report[key];
				if (!Number.isSafeInteger(n) || n < 0) return null;
				counts[key] = n || 0;
			}
			const total = states.reduce((sum, key) => sum + counts[key], 0);
			return Number.isSafeInteger(total) ? { ...counts, total } : null;
		} catch {
			return null;
		}
	}

	const en = {
		title: 'Break-glass access',
		total: 'Emergency activation requests',
		awaitingFirstApproval: 'Awaiting first approval (0 of 2)',
		awaitingSecondApproval: 'Awaiting second approval (1 of 2)',
		dualApproved: 'Awaiting activation (2 of 2 approvals)',
		active: 'Active', expired: 'Expired', revoked: 'Revoked',
		selfApprovalDenials: 'Self-approval attempts denied', lockouts: 'Account lockouts',
		empty: 'No emergency access activity reported.',
		approvals: 'Two different administrators must approve each request.',
		approved: 'Some requests have both approvals and still await activation.',
		inUse: 'Emergency access is active.',
		terminal: 'Expired and revoked requests cannot be reactivated.',
		denied: 'You cannot approve your own request.',
		locked: 'Please review the account lockouts.',
		unavailable: 'Break-glass status is unavailable. Please try again later.',
		refresh: 'Refresh status', pending: 'Refreshing status…', requested: 'Refresh requested.',
		failed: 'Could not refresh the status. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: '应急访问',
			total: '应急激活申请总数',
			awaitingFirstApproval: '等待首人审批（0/2）',
			awaitingSecondApproval: '等待第二人审批（1/2）',
			dualApproved: '审批通过，等待激活（2/2）',
			active: '已激活', expired: '已过期', revoked: '已撤销',
			selfApprovalDenials: '自行审批被拒绝的次数', lockouts: '账号锁定次数',
			empty: '暂无应急访问记录。',
			approvals: '每项申请都需要两名不同的管理员批准。',
			approved: '部分申请已获两人批准，仍在等待激活。',
			inUse: '应急访问已激活。',
			terminal: '已过期或已撤销的申请无法重新激活。',
			denied: '您不能批准自己的申请。',
			locked: '请您查看账号锁定记录。',
			unavailable: '暂时无法获取应急访问状态。请您稍后再试。',
			refresh: '刷新状态', pending: '正在刷新状态…', requested: '已请求刷新。',
			failed: '无法刷新状态。请您重试。'
		},
		de: {
			title: 'Notfallzugriff',
			total: 'Anträge auf Notfallaktivierung',
			awaitingFirstApproval: 'Erste Genehmigung ausstehend (0 von 2)',
			awaitingSecondApproval: 'Zweite Genehmigung ausstehend (1 von 2)',
			dualApproved: 'Aktivierung ausstehend (2 von 2 Genehmigungen)',
			active: 'Aktiv', expired: 'Abgelaufen', revoked: 'Widerrufen',
			selfApprovalDenials: 'Abgelehnte Selbstgenehmigungen', lockouts: 'Kontosperrungen',
			empty: 'Keine Aktivitäten für den Notfallzugriff gemeldet.',
			approvals: 'Zwei verschiedene Administratoren müssen jeden Antrag genehmigen.',
			approved: 'Einige Anträge wurden zweimal genehmigt und warten auf Aktivierung.',
			inUse: 'Der Notfallzugriff ist aktiv.',
			terminal: 'Abgelaufene und widerrufene Anträge können nicht erneut aktiviert werden.',
			denied: 'Sie können Ihren eigenen Antrag nicht genehmigen.',
			locked: 'Prüfen Sie die Kontosperrungen.',
			unavailable: 'Der Status des Notfallzugriffs ist nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Status aktualisieren', pending: 'Status wird aktualisiert…', requested: 'Aktualisierung angefordert.',
			failed: 'Der Status konnte nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace the authorized report on scope changes. Null withdraws the data and action. */
		report: BreakGlassAccountReport | null;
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
		const notices = [
			view.lockouts && copy.locked,
			view.selfApprovalDenials && copy.denied,
			view.active && copy.inUse,
			(view.expired || view.revoked) && copy.terminal,
			(view.awaitingFirstApproval || view.awaitingSecondApproval) && copy.approvals,
			view.dualApproved && copy.approved
		].filter(Boolean);
		if (!notices.length) notices.push(copy.empty);
		if (phase) notices.push(copy[phase]);
		return notices.join($locale === "zh" ? "" : " ");
	});

	function format(n: number) {
		return copy.numbers.format(n).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
	}

	let header: HTMLElement;
	let heading: HTMLHeadingElement;
	$effect.pre(() => {
		// A new report or refresh handler retires all feedback from the previous pair.
		phase = undefined;
		if (!action && header?.contains(document.activeElement)) heading.focus();
	});

	async function refresh() {
		const current = action;
		if (!current || busy) return;
		phase = 'pending';
		try {
			await current.run();
			if (current === action) phase = 'requested';
		} catch {
			if (current === action) phase = 'failed';
		}
	}
</script>

<section class="break-glass" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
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
	<p id="{uid}-status" role="status" aria-atomic="true">
		<span class="dot" aria-hidden="true"
			class:warning={!view || view.lockouts > 0 || view.selfApprovalDenials > 0 || phase === 'failed'}></span>{status}
	</p>
	{#if view}
		<dl>
			<div class="total">
				<dt>{copy.total}</dt>
				<dd><bdi dir="auto">{format(view.total)}</bdi></dd>
			</div>
			{#each fields as key (key)}
				<div>
					<dt>{copy[key]}</dt>
					<dd><bdi dir="auto">{format(view[key])}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.break-glass {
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
	.total, dd { font-size: var(--text-md); font-weight: var(--weight-semibold); }
	dd { font-variant-numeric: tabular-nums; }
	.dot {
		display: inline-block;
		vertical-align: middle;
		width: var(--space-2);
		height: var(--space-2);
		margin-inline-end: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.warning { background: var(--warning-solid); }
	.spinner { display: inline-flex; }
	.break-glass :global(button.sj-btn) {
		min-height: var(--control-height);
		height: auto;
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
	}
	.break-glass :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.break-glass :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.break-glass :global(button.sj-btn) { border-color: var(--text-caption); }
		.break-glass :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.break-glass :global(button.sj-btn[aria-disabled='true']),
		.break-glass :global(button.sj-btn[aria-disabled='true']:hover),
		.break-glass :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .break-glass :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.break-glass, .break-glass :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.break-glass, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.dot { border: 1px solid CanvasText; }
		.break-glass :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.break-glass :global(button.sj-btn[aria-disabled='true']),
		.break-glass :global(button.sj-btn[aria-disabled='true']:hover),
		.break-glass :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .break-glass :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
