<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const fields = [
		'verifiedStepUps', 'downgradeDenials', 'staleAuthTimeRefusals', 'compromisedSessionLatches'
	] as const;
	type Field = (typeof fields)[number];

	/** Aggregate totals for one authorized scope. Only the server evaluates assurance. */
	export type AuthzStepupAcrFloorReport = Readonly<Record<Field, number>>;

	function snapshot(report: AuthzStepupAcrFloorReport | null) {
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
		title: 'Step-up assurance floor',
		policy: 'The assurance level (ACR) and authentication methods (AMR) must both meet policy requirements.',
		verifiedStepUps: 'Verified step-ups',
		downgradeDenials: 'Downgrade denials',
		staleAuthTimeRefusals: 'Refusals for stale authentication',
		compromisedSessionLatches: 'Compromised sessions still blocked',
		downgrade: 'Attempts to lower the assurance level were denied.',
		stale: 'Some step-ups were refused because the last authentication was too long ago.',
		compromised: 'Compromised sessions remain blocked.',
		clear: 'No step-up refusals or compromised sessions reported.',
		empty: 'No step-up activity reported.',
		unavailable: 'Step-up counts are unavailable. Please try again later.',
		refresh: 'Refresh counts',
		pending: 'Refreshing counts…',
		requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: '加强验证的最低保障要求',
			policy: '身份验证保障级别（ACR）和验证方式（AMR）均须符合策略要求。',
			verifiedStepUps: '加强验证通过次数',
			downgradeDenials: '保障级别降级拦截次数',
			staleAuthTimeRefusals: '因上次验证超时而被拒绝的次数',
			compromisedSessionLatches: '仍被锁定的受损会话数',
			downgrade: '已拒绝降低身份验证保障级别的请求。',
			stale: '部分加强验证请求因上次验证已超时而被拒绝。',
			compromised: '受损会话仍处于锁定状态。',
			clear: '暂无加强验证被拒绝或会话受损的记录。',
			empty: '暂无加强验证记录。',
			unavailable: '暂时无法获取加强验证统计数据。请您稍后再试。',
			refresh: '刷新统计',
			pending: '正在刷新统计…',
			requested: '已请求刷新。',
			failed: '无法刷新统计数据。请您重试。'
		},
		de: {
			title: 'Mindestniveau für die Step-up-Authentifizierung',
			policy: 'Sowohl das Vertrauensniveau (ACR) als auch die Anmeldeverfahren (AMR) müssen die Richtlinie erfüllen.',
			verifiedStepUps: 'Erfolgreiche Step-up-Authentifizierungen',
			downgradeDenials: 'Abgelehnte Herabstufungen',
			staleAuthTimeRefusals: 'Ablehnungen wegen zu lange zurückliegender Anmeldung',
			compromisedSessionLatches: 'Weiterhin gesperrte kompromittierte Sitzungen',
			downgrade: 'Versuche, das Vertrauensniveau zu senken, wurden abgelehnt.',
			stale: 'Einige Anfragen wurden abgelehnt, weil die letzte Anmeldung zu lange zurücklag.',
			compromised: 'Kompromittierte Sitzungen bleiben gesperrt.',
			clear: 'Keine Ablehnungen oder kompromittierten Sitzungen gemeldet.',
			empty: 'Keine Step-up-Aktivität gemeldet.',
			unavailable: 'Die Step-up-Statistik ist nicht verfügbar. Versuchen Sie es später erneut.',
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
		report: AuthzStepupAcrFloorReport | null;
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
	const critical = $derived(!!counts?.compromisedSessionLatches);
	const warning = $derived(!critical && (
		!counts || counts.downgradeDenials > 0 || counts.staleAuthTimeRefusals > 0 || phase === 'failed'
	));
	const status = $derived.by(() => {
		if (!counts) return copy.unavailable;
		const notices = [];
		if (counts.downgradeDenials) notices.push(copy.downgrade);
		if (counts.staleAuthTimeRefusals) notices.push(copy.stale);
		if (counts.compromisedSessionLatches) notices.push(copy.compromised);
		if (!notices.length) notices.push(counts.verifiedStepUps ? copy.clear : copy.empty);
		if (phase) notices.push(copy[phase]);
		return notices.join($locale === "zh" ? "" : " ");
	});
	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	function format(n: number) {
		return numbers.format(n)
			.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '')
			.replaceAll("\u034f", "")
			.replace(/\p{White_Space}|[\u115f\u1160\u3164\uffa0]|[\ufe00-\ufe0f]|[\u{e0100}-\u{e01ef}]/gu, '');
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

<section class="acr-floor" lang={$locale} aria-labelledby="{uid}-title">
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
	.acr-floor {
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
	.acr-floor :global(button.sj-btn) {
		height: auto;
		min-width: var(--control-height);
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		border-color: var(--text-caption);
	}
	.acr-floor :global(button.sj-btn:hover:not([aria-disabled='true'])) {
		border-color: var(--text-primary);
	}
	.acr-floor :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.acr-floor :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.acr-floor :global(button.sj-btn[aria-disabled='true']),
		.acr-floor :global(button.sj-btn[aria-disabled='true']:hover),
		.acr-floor :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .acr-floor :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.acr-floor, .acr-floor :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.acr-floor, p, dt, .warning, .critical { color: CanvasText; }
		dl { border-color: CanvasText; }
		.dot { border: 1px solid CanvasText; }
		.acr-floor :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.acr-floor :global(button.sj-btn[aria-disabled='true']),
		.acr-floor :global(button.sj-btn[aria-disabled='true']:hover),
		.acr-floor :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .acr-floor :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
