<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const groups = [
		{ title: 'requests', fields: ['pendingDualApprovals', 'adminAccountBlocks'], note: 'approvalRule' },
		{ title: 'exemptions', fields: ['expiringExemptions', 'latchedRevocations'], note: 'revocationRule' }
	] as const;
	type Field = (typeof groups)[number]['fields'][number];

	/** One authorized scope. The server owns the expiry window and terminal revocation state. */
	export type MfaExemptionPolicyReport = Readonly<Record<Field, number>>;

	function snapshot(report: MfaExemptionPolicyReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			// Read each allowed count once, without enumerating any individual records.
			const counts = {} as Record<Field, number>;
			for (const { fields } of groups) {
				for (const key of fields) {
					if (!Object.hasOwn(report, key)) return null;
					const n = report[key];
					if (!Number.isSafeInteger(n) || n < 0) return null;
					counts[key] = n || 0;
				}
			}
			return counts;
		} catch {
			return null;
		}
	}

	const en = {
		title: 'MFA exemption policy', requests: 'Requests', exemptions: 'Exemptions',
		pendingDualApprovals: 'Awaiting dual approval', adminAccountBlocks: 'Blocked requests for admin accounts',
		expiringExemptions: 'Expiring soon', latchedRevocations: 'Permanently revoked',
		approvalRule: 'Two different reviewers must approve each request. Admin accounts are never eligible.',
		revocationRule: 'Once revoked, an exemption cannot be reinstated.',
		review: 'Requests are awaiting approval.', expiry: 'Exemptions are expiring soon.',
		clear: 'No requests await approval and no exemptions are expiring soon.',
		unavailable: 'MFA exemption data is unavailable. Please try again later.',
		refresh: 'Refresh status', pending: 'Refreshing status…', requested: 'Refresh requested.',
		failed: 'Could not refresh the status. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'MFA 豁免策略', requests: '豁免申请', exemptions: '豁免状态',
			pendingDualApprovals: '等待双人审批的申请数', adminAccountBlocks: '已阻止的管理员账户申请数',
			expiringExemptions: '即将到期的豁免数', latchedRevocations: '已永久撤销的豁免数',
			approvalRule: '每项申请均须由两名不同的审批人批准。管理员账户一律不得豁免。',
			revocationRule: '豁免一经撤销便无法恢复。',
			review: '有豁免申请等待审批。', expiry: '有豁免即将到期。',
			clear: '没有待审批的申请，也没有即将到期的豁免。',
			unavailable: '暂时无法获取 MFA 豁免数据。请您稍后再试。',
			refresh: '刷新状态', pending: '正在刷新状态…', requested: '已请求刷新状态。',
			failed: '无法刷新状态。请您重试。'
		},
		de: {
			title: 'Richtlinie für MFA-Ausnahmen', requests: 'Anträge', exemptions: 'Ausnahmen',
			pendingDualApprovals: 'Anträge in der Vier-Augen-Prüfung',
			adminAccountBlocks: 'Blockierte Anträge für Administratorkonten',
			expiringExemptions: 'Bald ablaufende Ausnahmen', latchedRevocations: 'Dauerhaft widerrufen',
			approvalRule: 'Zwei verschiedene Personen müssen jeden Antrag genehmigen. Für Administratorkonten sind Ausnahmen ausgeschlossen.',
			revocationRule: 'Widerrufene Ausnahmen lassen sich nicht wiederherstellen.',
			review: 'Anträge warten auf Genehmigung.', expiry: 'Ausnahmen laufen bald ab.',
			clear: 'Keine Anträge warten auf Genehmigung und keine Ausnahmen laufen bald ab.',
			unavailable: 'Die Daten zu MFA-Ausnahmen sind nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Status aktualisieren', pending: 'Status wird aktualisiert…', requested: 'Aktualisierung angefordert.',
			failed: 'Der Status konnte nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace the report on session or scope changes. Null withdraws data and refresh. */
		report: MfaExemptionPolicyReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const view = $derived(snapshot(report));
	const action = $derived(view && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const needsReview = $derived(view && (view.pendingDualApprovals > 0 || view.expiringExemptions > 0));
	const status = $derived(view ? [
		view.pendingDualApprovals > 0 && copy.review,
		view.expiringExemptions > 0 && copy.expiry,
		!needsReview && copy.clear,
		phase && copy[phase]
	].filter(Boolean).join($locale === "zh" ? "" : " ") : copy.unavailable);
	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	function format(n: number) {
		return numbers.format(n).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
	}

	$effect.pre(() => {
		// Retire feedback with its report or callback, before removing a focused button.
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

<section class="mfa-exemptions" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-busy={busy} aria-disabled={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					{#if busy}
						<span class="mfa-spinner" aria-hidden="true"><Spinner size={16} label={copy.pending} /></span>
					{:else}
						<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />
					{/if}
				{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true">
		<span class="mfa-dot" class:warning={!view || needsReview || phase === 'failed'} aria-hidden="true"></span>{status}
	</p>
	{#if view}
		<div class="mfa-groups">
			{#each groups as group (group.title)}
				<div>
					<h3 id="{uid}-{group.title}">{copy[group.title]}</h3>
					<dl aria-labelledby="{uid}-{group.title}" aria-describedby="{uid}-{group.note}">
						{#each group.fields as key (key)}
							<div>
								<dt>{copy[key]}</dt>
								<dd><bdi dir="auto">{format(view[key])}</bdi></dd>
							</div>
						{/each}
					</dl>
					<p id="{uid}-{group.note}">{copy[group.note]}</p>
				</div>
			{/each}
		</div>
	{/if}
</section>

<style>
	.mfa-exemptions {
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
	header, dl > div {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-1) var(--space-3);
	}
	h2, h3, p, dl, dd { margin: 0; }
	h2 { font-size: var(--text-xl); }
	h3, dd { font-size: var(--text-md); font-weight: var(--weight-semibold); }
	p { color: var(--text-secondary); }
	dd { font-variant-numeric: tabular-nums; }
	.mfa-groups {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 34ch), 1fr));
		gap: var(--space-4);
	}
	.mfa-groups > div {
		border-block-start: 1px solid var(--border-default);
		padding-block-start: var(--space-3);
	}
	dl > div, dl + p { margin-block-start: var(--space-2); }
	.mfa-dot {
		display: inline-block;
		vertical-align: middle;
		margin-inline-end: var(--space-2);
		width: var(--badge-dot-size);
		height: var(--badge-dot-size);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.mfa-dot.warning { background: var(--warning-solid); }
	.mfa-spinner { display: inline-flex; }
	.mfa-exemptions :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		border-color: var(--border-hover);
	}
	.mfa-exemptions :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.mfa-exemptions :global(button.sj-btn) {
			min-height: var(--touch-target-min);
			min-width: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.mfa-exemptions :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--border-active);
		}
		.mfa-exemptions :global(button.sj-btn[aria-disabled='true']),
		.mfa-exemptions :global(button.sj-btn[aria-disabled='true']:hover),
		.mfa-exemptions :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
		}
		h2:focus, .mfa-exemptions :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.mfa-exemptions, .mfa-exemptions :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.mfa-exemptions, p { color: CanvasText; }
		.mfa-groups > div { border-color: CanvasText; }
		.mfa-dot { border: 1px solid CanvasText; }
		.mfa-exemptions :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.mfa-exemptions :global(button.sj-btn[aria-disabled='true']),
		.mfa-exemptions :global(button.sj-btn[aria-disabled='true']:hover),
		.mfa-exemptions :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .mfa-exemptions :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
