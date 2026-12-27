<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const fields = [
		'activeAttestedGuests', 'selfSponsorBlocks', 'overdueSuspensions', 'compromisedGuestLatches'
	] as const;
	type Field = (typeof fields)[number];

	/** Aggregate totals for one authorized scope. The server enforces attestation expiry and account locks. */
	export type GuestSponsorAttestTtlReport = Readonly<Record<Field, number>>;

	function snapshot(report: GuestSponsorAttestTtlReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;

			const counts: Record<Field, number> = Object.create(null);
			for (const field of fields) {
				// A getter can remove a later field. Check ownership immediately before each read.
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
		title: 'B2B guest sponsor attestation',
		policy: 'Sponsors must confirm guest access again before the configured time limit (TTL) expires.',
		activeAttestedGuests: 'Active guests with valid attestation',
		selfSponsorBlocks: 'Blocked self-sponsorship attempts',
		overdueSuspensions: 'Suspensions for overdue attestation',
		compromisedGuestLatches: 'Compromised guest accounts still locked',
		blocked: 'Guests were blocked from sponsoring themselves.',
		overdue: 'Guest access was suspended for overdue attestation.',
		compromised: 'Compromised guest accounts remain locked.',
		clear: 'No self-sponsorship blocks, suspensions or locks reported.',
		empty: 'No guest attestation activity reported.',
		unavailable: 'Guest attestation counts are unavailable. Please try again later.',
		refresh: 'Refresh counts',
		pending: 'Refreshing counts…',
		requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'B2B 访客担保人确认',
			policy: '担保人须在设定的有效期（TTL）结束前重新确认访客的访问权限。',
			activeAttestedGuests: '担保确认仍有效的活跃访客数',
			selfSponsorBlocks: '访客自行担保被拦截的次数',
			overdueSuspensions: '因确认逾期而暂停访问的次数',
			compromisedGuestLatches: '仍被锁定的失陷访客账号数',
			blocked: '已阻止访客为自己担保。',
			overdue: '部分访客因担保人未按时确认而被暂停访问。',
			compromised: '已失陷的访客账号仍处于锁定状态。',
			clear: '暂无自行担保被拦截、访问暂停或账号锁定的记录。',
			empty: '暂无访客担保确认记录。',
			unavailable: '暂时无法获取访客担保确认统计数据。请您稍后再试。',
			refresh: '刷新统计',
			pending: '正在刷新统计…',
			requested: '已请求刷新。',
			failed: '无法刷新统计数据。请您重试。'
		},
		de: {
			title: 'Sponsorbestätigung für B2B-Gäste',
			policy: 'Sponsoren müssen den Gastzugriff vor Ablauf der festgelegten Gültigkeitsdauer (TTL) erneut bestätigen.',
			activeAttestedGuests: 'Aktive Gäste mit gültiger Bestätigung',
			selfSponsorBlocks: 'Blockierte Versuche, sich selbst als Sponsor einzutragen',
			overdueSuspensions: 'Sperren wegen überfälliger Bestätigung',
			compromisedGuestLatches: 'Weiterhin gesperrte kompromittierte Gastkonten',
			blocked: 'Gäste konnten sich nicht selbst als Sponsor eintragen.',
			overdue: 'Der Gastzugriff wurde wegen überfälliger Bestätigung gesperrt.',
			compromised: 'Kompromittierte Gastkonten bleiben gesperrt.',
			clear: 'Keine blockierten Versuche oder Sperren gemeldet.',
			empty: 'Keine Aktivitäten zur Sponsorbestätigung gemeldet.',
			unavailable: 'Die Statistik zur Sponsorbestätigung ist nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Statistik aktualisieren',
			pending: 'Statistik wird aktualisiert…',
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
		/** Replace when the session or scope changes. Null withdraws the counts and action. */
		report: GuestSponsorAttestTtlReport | null;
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
	const critical = $derived(!!counts?.compromisedGuestLatches);
	const warning = $derived(!critical && (
		!counts || counts.selfSponsorBlocks > 0 || counts.overdueSuspensions > 0 || phase === 'failed'
	));
	const status = $derived.by(() => {
		if (!counts) return copy.unavailable;
		const notices = [];
		if (counts.selfSponsorBlocks) notices.push(copy.blocked);
		if (counts.overdueSuspensions) notices.push(copy.overdue);
		if (counts.compromisedGuestLatches) notices.push(copy.compromised);
		if (!notices.length) notices.push(counts.activeAttestedGuests ? copy.clear : copy.empty);
		if (phase) notices.push(copy[phase]);
		return notices.join($locale === "zh" ? "" : " ");
	});
	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	function format(n: number) {
		return numbers.format(n)
			.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '')
			.replaceAll("\u034f", "")
			.replace(/[\p{Zs}\p{Variation_Selector}\u115f\u1160\u3164\uffa0]/gu, '');
	}

	$effect.pre(() => {
		// Retire feedback on report or handler replacement, before a focused button disappears.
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

<section class="guest-attestation" lang={$locale} aria-labelledby="{uid}-title">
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
	{#if counts}
		<p>{copy.policy}</p>
	{/if}
	<p id="{uid}-status" role="status" aria-atomic="true" class:warning class:critical>
		<span class="dot" aria-hidden="true"></span>{status}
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
	.guest-attestation {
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
	.spinner { display: inline-flex; }
	.dot {
		display: inline-block;
		vertical-align: middle;
		width: var(--space-2);
		height: var(--space-2);
		margin-inline-end: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.warning, .critical { color: var(--text-primary); font-weight: var(--weight-medium); }
	.warning .dot { background: var(--warning-solid); }
	.critical .dot { background: var(--danger-solid); }
	dl {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 19ch), 1fr));
		gap: var(--space-3);
		padding-block-start: var(--space-3);
		border-block-start: 1px solid var(--border-default);
	}
	dl div { display: grid; min-width: 0; align-content: space-between; gap: var(--space-1); }
	dd {
		font-variant-numeric: tabular-nums;
		font-weight: var(--weight-semibold);
		font-size: var(--text-xl);
	}
	.guest-attestation :global(button.sj-btn) {
		height: auto;
		min-width: var(--control-height);
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		border-color: var(--text-caption);
	}
	.guest-attestation :global(button.sj-btn:hover:not([aria-disabled='true'])) {
		border-color: var(--text-primary);
	}
	.guest-attestation :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.guest-attestation :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.guest-attestation :global(button.sj-btn[aria-disabled='true']),
		.guest-attestation :global(button.sj-btn[aria-disabled='true']:hover),
		.guest-attestation :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .guest-attestation :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.guest-attestation, .guest-attestation :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.guest-attestation, p, dt, .warning, .critical { color: CanvasText; }
		dl { border-color: CanvasText; }
		.dot { border: 1px solid CanvasText; }
		.guest-attestation :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.guest-attestation :global(button.sj-btn[aria-disabled='true']),
		.guest-attestation :global(button.sj-btn[aria-disabled='true']:hover),
		.guest-attestation :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .guest-attestation :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
