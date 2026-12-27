<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const fields = [
		'dueForReverification', 'overdueSuspensions', 'inactiveSponsorSuspensions',
		'selfAttestationDenials', 'latchedRevocations'
	] as const;
	type Field = (typeof fields)[number];

	/** Server-scoped counts. Denials count attempts. Re-verification cannot undo a latched revocation. */
	export type GuestReverifyCadenceReport = Readonly<Record<Field, number>>;

	function snapshot(report: GuestReverifyCadenceReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const counts = {} as Record<Field, number>;
			for (const field of fields) {
				// An earlier getter can remove a later field. Never enumerate guest metadata.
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
		title: 'Guest re-verification',
		dueForReverification: 'Guest accounts due for re-verification',
		overdueSuspensions: 'Suspended for overdue re-verification',
		inactiveSponsorSuspensions: 'Suspended because the sponsor is inactive',
		selfAttestationDenials: 'Self-attestation attempts denied',
		latchedRevocations: 'Accounts with permanently revoked access',
		due: 'Ask sponsors to confirm that guests still need access.',
		overdue: 'Guest access was suspended after the review deadline.',
		inactive: 'Review suspended accounts with inactive sponsors.',
		denied: 'Guests cannot confirm their own access.',
		revoked: 'Re-verification cannot restore revoked access.',
		empty: 'No guest reviews are due. No suspensions, denials or revocations reported.',
		unavailable: 'Guest re-verification counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: '访客访问权限复核',
			dueForReverification: '待复核的访客账号数',
			overdueSuspensions: '因复核逾期而暂停的账号数',
			inactiveSponsorSuspensions: '因担保人账号停用而暂停的账号数',
			selfAttestationDenials: '访客自行确认权限被拒绝的次数',
			latchedRevocations: '访问权限已永久撤销的账号数',
			due: '请您联系担保人，确认访客是否仍需访问权限。',
			overdue: '因复核逾期，访客的访问权限已暂停。',
			inactive: '请您检查因担保人账号停用而暂停的访客账号。',
			denied: '访客不能自行确认访问权限。',
			revoked: '复核无法恢复已撤销的访问权限。',
			empty: '暂无待复核的访客账号，也没有暂停、拒绝或撤销记录。',
			unavailable: '暂时无法获取访客复核统计数据。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新统计数据…', requested: '已请求刷新。',
			failed: '无法刷新统计数据。请您重试。'
		},
		de: {
			title: 'Erneute Prüfung von Gastzugängen',
			dueForReverification: 'Gastkonten mit fälliger Prüfung',
			overdueSuspensions: 'Wegen überfälliger Prüfung gesperrt',
			inactiveSponsorSuspensions: 'Wegen inaktiver Sponsoren gesperrt',
			selfAttestationDenials: 'Abgelehnte Versuche zur Selbstbestätigung',
			latchedRevocations: 'Konten mit dauerhaft entzogenem Zugriff',
			due: 'Bitten Sie die Sponsoren zu bestätigen, dass die Gäste weiterhin Zugriff benötigen.',
			overdue: 'Nach Ablauf der Prüffrist wurde der Gastzugriff gesperrt.',
			inactive: 'Prüfen Sie die gesperrten Gastkonten mit inaktiven Sponsoren.',
			denied: 'Gäste können ihren eigenen Zugriff nicht bestätigen.',
			revoked: 'Eine erneute Prüfung kann entzogene Zugriffsrechte nicht wiederherstellen.',
			empty: 'Keine Gastprüfung fällig. Keine Sperren, Ablehnungen oder Widerrufe gemeldet.',
			unavailable: 'Die Statistik zur Gastprüfung ist nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Statistik aktualisieren', pending: 'Statistik wird aktualisiert…',
			requested: 'Aktualisierung angefordert.',
			failed: 'Die Statistik konnte nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace the report on scope changes. Null withdraws both counts and refresh. */
		report: GuestReverifyCadenceReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const counts = $derived(snapshot(report));
	const notice = $derived.by(() => {
		if (!counts) return 'unavailable';
		if (counts.latchedRevocations) return 'revoked';
		if (counts.inactiveSponsorSuspensions) return 'inactive';
		if (counts.overdueSuspensions) return 'overdue';
		if (counts.selfAttestationDenials) return 'denied';
		return counts.dueForReverification ? 'due' : 'empty';
	});
	const action = $derived.by(() => {
		if (!counts) return null;
		const run = onRefresh;
		return typeof run === 'function' ? { run } : null;
	});
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const status = $derived([copy[notice], phase && copy[phase]].filter(Boolean).join($locale === "zh" ? "" : " "));
	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	function format(n: number) {
		return numbers.format(n).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
	}

	$effect.pre(() => {
		// Retire feedback for the previous report and handler before removing a focused button.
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

<section class="guest-reverify" lang={$locale} aria-labelledby="{uid}-title">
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
		<span class="dot" aria-hidden="true" class:warning={notice !== 'empty' || phase === 'failed'}
			class:critical={notice === 'revoked'}></span>{status}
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
	.guest-reverify {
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
	.dot.warning { background: var(--warning-solid); }
	.dot.critical { background: var(--danger-solid); }
	.spinner { display: inline-flex; }
	.guest-reverify :global(button.sj-btn) {
		height: auto;
		min-height: var(--touch-target-min);
		min-width: var(--touch-target-min);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
	}
	.guest-reverify :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (forced-colors: none) {
		.guest-reverify :global(button.sj-btn) { border-color: var(--text-caption); }
		.guest-reverify :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.guest-reverify :global(button.sj-btn[aria-disabled='true']),
		.guest-reverify :global(button.sj-btn[aria-disabled='true']:hover),
		.guest-reverify :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .guest-reverify :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.guest-reverify, .guest-reverify :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.guest-reverify, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.dot { border: 1px solid CanvasText; }
		.guest-reverify :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.guest-reverify :global(button.sj-btn[aria-disabled='true']),
		.guest-reverify :global(button.sj-btn[aria-disabled='true']:hover),
		.guest-reverify :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .guest-reverify :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
