<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const fields = [
		'pendingDualApprovals', 'deniedDualApprovals', 'confirmedMalwareBlocks',
		'selfApprovalRejections', 'expiredReleaseTickets'
	] as const;

	/** Authorized aggregate counts for one scope. Attempts and tickets can overlap. */
	export type QuarantineReleaseSodSummary = Readonly<Record<(typeof fields)[number], number>>;

	function snapshot(summary: QuarantineReleaseSodSummary | null) {
		try {
			if (!summary || typeof summary !== 'object' || Array.isArray(summary)
				|| !fields.every(field => Object.hasOwn(summary, field))) return null;

			// Read each approved field once, without enumerating any message metadata.
			const { pendingDualApprovals, deniedDualApprovals, confirmedMalwareBlocks,
				selfApprovalRejections, expiredReleaseTickets } = summary;
			const counts = { pendingDualApprovals, deniedDualApprovals, confirmedMalwareBlocks,
				selfApprovalRejections, expiredReleaseTickets };
			return fields.every(field => Number.isSafeInteger(counts[field]) && counts[field] >= 0)
				? counts : null;
		} catch {
			return null;
		}
	}

	const en = {
		title: 'Quarantine release',
		pendingDualApprovals: 'Awaiting dual approval',
		deniedDualApprovals: 'Denied during dual approval',
		confirmedMalwareBlocks: 'Releases blocked for confirmed malware',
		selfApprovalRejections: 'Self-approval attempts rejected',
		expiredReleaseTickets: 'Expired release tickets',
		blocked: 'Messages with confirmed malware cannot be released, even with dual approval.',
		self: 'Requesters cannot approve their own release requests.',
		expired: 'Expired tickets cannot be used to release messages.',
		waiting: 'Two different reviewers must approve each release.',
		denied: 'Denied requests cannot be used to release messages.',
		empty: 'No release requests, blocked attempts or expired tickets were reported.',
		unavailable: 'Quarantine release counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: '隔离邮件放行',
			pendingDualApprovals: '待双人审批的申请数',
			deniedDualApprovals: '双人审批未通过的申请数',
			confirmedMalwareBlocks: '因确认含有恶意软件而禁止放行的次数',
			selfApprovalRejections: '自行审批被拒次数',
			expiredReleaseTickets: '已过期的放行凭证数',
			blocked: '已确认含有恶意软件的邮件即使通过双人审批也不能放行。',
			self: '申请人不能审批自己的放行申请。',
			expired: '已过期的凭证不能用于放行邮件。',
			waiting: '每次放行均须由两名不同的审批人批准。',
			denied: '已被拒绝的申请不能用于放行邮件。',
			empty: '暂无放行申请、被拦截的操作或过期凭证记录。',
			unavailable: '暂时无法获取隔离邮件放行统计。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新统计…', requested: '已请求刷新。',
			failed: '无法刷新统计。请您重试。'
		},
		de: {
			title: 'Freigabe aus der Quarantäne',
			pendingDualApprovals: 'Offene Anträge im Vier-Augen-Verfahren',
			deniedDualApprovals: 'Abgelehnte Anträge im Vier-Augen-Verfahren',
			confirmedMalwareBlocks: 'Wegen bestätigter Schadsoftware blockierte Freigaben',
			selfApprovalRejections: 'Abgewiesene Selbstgenehmigungen',
			expiredReleaseTickets: 'Abgelaufene Freigabetickets',
			blocked: 'Nachrichten mit bestätigter Schadsoftware bleiben auch nach doppelter Genehmigung gesperrt.',
			self: 'Sie können Ihre eigenen Freigabeanträge nicht genehmigen.',
			expired: 'Mit abgelaufenen Tickets können Sie keine Nachrichten freigeben.',
			waiting: 'Zwei verschiedene Personen müssen jede Freigabe genehmigen.',
			denied: 'Mit abgelehnten Anträgen können Sie keine Nachrichten freigeben.',
			empty: 'Es wurden keine Freigabeanträge, blockierten Versuche oder abgelaufenen Tickets gemeldet.',
			unavailable: 'Die Freigabestatistik ist nicht verfügbar. Versuchen Sie es später erneut.',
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
		/** Replace on scope changes. Null withdraws both counts and refresh. */
		summary: QuarantineReleaseSodSummary | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const counts = $derived(snapshot(summary));
	const action = $derived(counts && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const notice = $derived.by(() => {
		if (!counts) return 'unavailable';
		if (counts.confirmedMalwareBlocks) return 'blocked';
		if (counts.selfApprovalRejections) return 'self';
		if (counts.expiredReleaseTickets) return 'expired';
		if (counts.pendingDualApprovals) return 'waiting';
		return counts.deniedDualApprovals ? 'denied' : 'empty';
	});
	const status = $derived([copy[notice], phase && copy[phase]].filter(Boolean).join($locale === "zh" ? "" : " "));
	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	function format(n: number) {
		return numbers.format(n || 0).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
	}

	$effect.pre(() => {
		// Retire feedback with its input pair and move focus before removing the action.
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

<section class="release-sod" lang={$locale} aria-labelledby="{uid}-title">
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
		<span class="status-dot" aria-hidden="true"
			class:warning={phase === 'failed' || (notice !== 'waiting' && notice !== 'empty')}></span>{status}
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
	.release-sod {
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
	.release-sod :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		border-color: var(--border-hover);
	}
	.release-sod :global(button.sj-btn:hover:not([aria-disabled='true'])) {
		border-color: var(--border-active);
	}
	.release-sod :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.release-sod :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.release-sod :global(button.sj-btn[aria-disabled='true']),
		.release-sod :global(button.sj-btn[aria-disabled='true']:hover),
		.release-sod :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
		}
		h2:focus, .release-sod :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.release-sod, .release-sod :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.release-sod, p, dt { color: CanvasText; }
		dl { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.release-sod :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.release-sod :global(button.sj-btn[aria-disabled='true']),
		.release-sod :global(button.sj-btn[aria-disabled='true']:hover),
		.release-sod :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .release-sod :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
