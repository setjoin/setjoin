<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const fields = [
		'phishingResistantCompletions', 'weakAmrRefusals', 'staleAuthAgeDenials', 'latchedSessionRevocations'
	] as const;
	type Field = (typeof fields)[number];

	/** Server totals for one authorized scope. Revocations count sessions, not attempts. */
	export type StepUpAmrFloorReport = Readonly<Record<Field, number>>;

	function snapshot(report: StepUpAmrFloorReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;

			const counts = {} as Record<Field, number>;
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
		title: 'Phishing-resistant step-up',
		policy: 'Both the sign-in method (AMR) and assurance level (ACR) must meet policy. One-time codes sent by SMS or email are blocked.',
		phishingResistantCompletions: 'Completed step-ups',
		weakAmrRefusals: 'Refusals for weak methods',
		staleAuthAgeDenials: 'Denials for stale authentication',
		latchedSessionRevocations: 'Permanently revoked sessions',
		revoked: 'Revoked sessions stay blocked even after a new authentication attempt.',
		denied: 'Some sign-ins were too old or used a weak method.',
		clear: 'No denials or session revocations reported.',
		empty: 'No step-up activity reported.',
		unavailable: 'Step-up counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: '防钓鱼加强验证',
			policy: '登录方式（AMR）和身份验证保障级别（ACR）均须符合策略要求。系统会拒绝通过短信或电子邮件发送的一次性验证码。',
			phishingResistantCompletions: '已完成的加强验证次数',
			weakAmrRefusals: '因验证方式强度不足而被拒绝的次数',
			staleAuthAgeDenials: '因上次验证已超时而被拒绝的次数',
			latchedSessionRevocations: '已永久撤销的会话数',
			revoked: '即使重新验证身份，已撤销的会话也无法恢复。',
			denied: '部分请求因验证方式不符合要求或上次验证已超时而被拒绝。',
			clear: '暂无验证被拒绝或会话被撤销的记录。',
			empty: '暂无加强验证记录。',
			unavailable: '暂时无法获取加强验证统计数据。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新统计…', requested: '已请求刷新。',
			failed: '无法刷新统计数据。请您重试。'
		},
		de: {
			title: 'Phishingresistente Step-up-Authentifizierung',
			policy: 'Anmeldeverfahren (AMR) und Vertrauensniveau (ACR) müssen der Richtlinie entsprechen. Einmalcodes per SMS oder E-Mail sind gesperrt.',
			phishingResistantCompletions: 'Erfolgreiche Step-up-Authentifizierungen',
			weakAmrRefusals: 'Ablehnungen wegen zu schwacher Verfahren',
			staleAuthAgeDenials: 'Ablehnungen wegen zu lange zurückliegender Anmeldung',
			latchedSessionRevocations: 'Dauerhaft widerrufene Sitzungen',
			revoked: 'Widerrufene Sitzungen bleiben auch nach erneuter Anmeldung gesperrt.',
			denied: 'Bei einigen Versuchen war das Verfahren zu schwach oder die Anmeldung lag zu lange zurück.',
			clear: 'Keine Ablehnungen oder Sitzungswiderrufe gemeldet.',
			empty: 'Keine Step-up-Aktivität gemeldet.',
			unavailable: 'Die Step-up-Statistik ist nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Statistik aktualisieren', pending: 'Statistik wird aktualisiert…', requested: 'Aktualisierung angefordert.',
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
		report: StepUpAmrFloorReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const counts = $derived(snapshot(report));
	const notice = $derived.by(() => {
		if (!counts) return 'unavailable';
		if (counts.latchedSessionRevocations) return 'revoked';
		if (counts.weakAmrRefusals || counts.staleAuthAgeDenials) return 'denied';
		return counts.phishingResistantCompletions ? 'clear' : 'empty';
	});
	const action = $derived(counts && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const status = $derived([copy[notice], phase && copy[phase]].filter(Boolean).join($locale === "zh" ? "" : " "));
	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	function format(n: number) {
		return numbers.format(n).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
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

<section class="step-up" lang={$locale} aria-labelledby="{uid}-title">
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
	<p id="{uid}-status" role="status" aria-atomic="true"
		class:warning={notice === 'unavailable' || notice === 'denied' || phase === 'failed'}
		class:critical={notice === 'revoked'}>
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
	.step-up {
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
	.step-up :global(button.sj-btn) {
		height: auto;
		min-width: var(--touch-target-min);
		min-height: var(--touch-target-min);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		border-color: var(--text-caption);
	}
	.step-up :global(button.sj-btn:hover:not([aria-disabled='true'])) {
		border-color: var(--text-primary);
	}
	.step-up :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (forced-colors: none) {
		.step-up :global(button.sj-btn[aria-disabled='true']),
		.step-up :global(button.sj-btn[aria-disabled='true']:hover),
		.step-up :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .step-up :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.step-up, .step-up :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.step-up, p, dt, .warning, .critical { color: CanvasText; }
		dl { border-color: CanvasText; }
		.dot { border: 1px solid CanvasText; }
		.step-up :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.step-up :global(button.sj-btn[aria-disabled='true']),
		.step-up :global(button.sj-btn[aria-disabled='true']:hover),
		.step-up :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .step-up :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
