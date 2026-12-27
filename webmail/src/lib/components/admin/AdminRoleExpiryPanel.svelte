<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const fields = [
		'activeElevations', 'pendingDualApprovals', 'selfApprovalDenials', 'expiredGrants', 'revokedGrants'
	] as const;
	type Field = (typeof fields)[number];

	/** Authorized JIT counts for one scope. The server latches expiry and revocation per grant. */
	export type AdminRoleExpiryReport = Readonly<Record<Field, number>>;

	function snapshot(report: AdminRoleExpiryReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const counts = {} as Record<Field, number>;
			for (const field of fields) {
				// An earlier getter may have removed this field. Never read a prototype fallback.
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
		title: 'Temporary admin access',
		activeElevations: 'Active temporary elevations',
		pendingDualApprovals: 'Requests awaiting dual approval',
		selfApprovalDenials: 'Self-approval attempts denied',
		expiredGrants: 'Expired grants',
		revokedGrants: 'Revoked grants',
		empty: 'No temporary admin activity reported.',
		active: 'Temporary admin access is active.',
		approval: 'Two different administrators must approve each pending request.',
		denied: 'You cannot approve your own request.',
		terminal: 'Expired and revoked grants cannot be reactivated.',
		unavailable: 'Temporary admin access status is unavailable. Please try again later.',
		refresh: 'Refresh status', refreshing: 'Refreshing status…', requested: 'Refresh requested.',
		failed: 'Could not refresh the status. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: '临时管理员权限',
			activeElevations: '生效中的临时提权数',
			pendingDualApprovals: '待双人审批的申请数',
			selfApprovalDenials: '自行审批被拒次数',
			expiredGrants: '已过期的授权数',
			revokedGrants: '已撤销的授权数',
			empty: '暂无临时管理员权限活动记录。',
			active: '临时管理员权限已生效。',
			approval: '每项待审批的申请均须由两名不同的管理员批准。',
			denied: '您不能批准自己的申请。',
			terminal: '已过期或已撤销的授权无法重新激活。',
			unavailable: '暂时无法获取临时管理员权限状态。请您稍后再试。',
			refresh: '刷新状态', refreshing: '正在刷新状态…', requested: '已请求刷新。',
			failed: '无法刷新状态。请您重试。'
		},
		de: {
			title: 'Befristete Administratorrechte',
			activeElevations: 'Aktive befristete Rechteerweiterungen',
			pendingDualApprovals: 'Offene Anträge im Vier-Augen-Verfahren',
			selfApprovalDenials: 'Abgewiesene Selbstgenehmigungen',
			expiredGrants: 'Abgelaufene Berechtigungen',
			revokedGrants: 'Widerrufene Berechtigungen',
			empty: 'Keine Aktivitäten für befristete Administratorrechte gemeldet.',
			active: 'Befristete Administratorrechte sind aktiv.',
			approval: 'Zwei verschiedene Administratoren müssen jeden offenen Antrag genehmigen.',
			denied: 'Sie können Ihren eigenen Antrag nicht genehmigen.',
			terminal: 'Abgelaufene und widerrufene Berechtigungen können nicht erneut aktiviert werden.',
			unavailable: 'Der Status der befristeten Administratorrechte ist nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Status aktualisieren', refreshing: 'Status wird aktualisiert…',
			requested: 'Aktualisierung angefordert.',
			failed: 'Der Status konnte nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace on scope changes. Null withdraws both counts and refresh. */
		report: AdminRoleExpiryReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const view = $derived(snapshot(report));
	const action = $derived(view && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'refreshing' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'refreshing');
	const status = $derived.by(() => {
		if (!view) return copy.unavailable;
		const notices: string[] = [];
		if (view.activeElevations) notices.push(copy.active);
		if (view.pendingDualApprovals) notices.push(copy.approval);
		if (view.selfApprovalDenials) notices.push(copy.denied);
		if (view.expiredGrants || view.revokedGrants) notices.push(copy.terminal);
		if (!notices.length) notices.push(copy.empty);
		if (phase) notices.push(copy[phase]);
		return notices.join($locale === "zh" ? "" : " ");
	});

	function format(n: number) {
		return numbers.format(n).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
	}

	let header: HTMLElement;
	let heading: HTMLHeadingElement;
	$effect.pre(() => {
		// Retire feedback with its report and callback. Transfer focus before removing the button.
		phase = undefined;
		if (!action && header?.contains(document.activeElement)) heading.focus();
	});

	async function refresh() {
		const current = action;
		if (!current || busy) return;
		phase = 'refreshing';
		try {
			const { run } = current;
			await run();
			if (current === action) phase = 'requested';
		} catch {
			if (current === action) phase = 'failed';
		}
	}
</script>

<section class="role-expiry" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-busy={busy} aria-disabled={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					{#if busy}
						<span class="spinner" aria-hidden="true"><Spinner size={16} label={copy.refreshing} /></span>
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
			class:warning={!view || view.selfApprovalDenials > 0 || phase === 'failed'}></span>{status}
	</p>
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
</section>

<style>
	.role-expiry {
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
	dd {
		font-size: var(--text-md);
		font-weight: var(--weight-semibold);
		font-variant-numeric: tabular-nums;
	}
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
	.role-expiry :global(button.sj-btn) {
		min-height: var(--control-height);
		height: auto;
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
	}
	.role-expiry :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.role-expiry :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.role-expiry :global(button.sj-btn) { border-color: var(--text-caption); }
		.role-expiry :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.role-expiry :global(button.sj-btn[aria-disabled='true']),
		.role-expiry :global(button.sj-btn[aria-disabled='true']:hover),
		.role-expiry :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .role-expiry :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.role-expiry, .role-expiry :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.role-expiry, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.dot { border: 1px solid CanvasText; }
		.role-expiry :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.role-expiry :global(button.sj-btn[aria-disabled='true']),
		.role-expiry :global(button.sj-btn[aria-disabled='true']:hover),
		.role-expiry :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .role-expiry :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
