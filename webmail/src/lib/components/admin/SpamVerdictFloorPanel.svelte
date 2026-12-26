<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const refusals = ['refusedMalware', 'refusedHighConfidencePhish', 'refusedDmarcReject'] as const;
	const numericFields = ['sclFloor', 'auditedAdminOverrides', ...refusals] as const;

	/** One authorized aggregate snapshot. SCL -1 means bypass, not an active floor. */
	export type SpamVerdictFloorReport = Readonly<{
		spamFloor: 'junk' | 'quarantine' | 'reject';
	} & Record<(typeof numericFields)[number], number>>;

	function snapshot(report: SpamVerdictFloorReport | null) {
		if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
		if (!Object.hasOwn(report, 'spamFloor')) return null;
		const { spamFloor } = report;
		if (spamFloor !== 'junk' && spamFloor !== 'quarantine' && spamFloor !== 'reject') return null;

		// Read only the approved fields, once each. Never forward message metadata.
		const values = {} as Record<(typeof numericFields)[number], number>;
		for (const field of numericFields) {
			if (!Object.hasOwn(report, field)) return null;
			const n = report[field];
			if (!Number.isSafeInteger(n) || n < 0 || (field === 'sclFloor' && n > 9)) return null;
			values[field] = n || 0;
		}
		return { spamFloor, ...values };
	}

	const en = {
		title: 'Spam verdict floors',
		spamFloor: 'Minimum spam action', junk: 'Move to junk', quarantine: 'Quarantine', reject: 'Reject',
		sclFloor: 'Minimum spam confidence level (SCL)', auditedAdminOverrides: 'Audited admin overrides',
		refusals: 'Refused safe sender bypass attempts',
		refusedMalware: 'Malware', refusedHighConfidencePhish: 'High-confidence phishing',
		refusedDmarcReject: 'DMARC reject',
		policy: 'Users cannot override these verdicts with a safe sender list.',
		unavailable: 'The spam verdict report is unavailable.', later: 'Please try again later.',
		refresh: 'Refresh report', pending: 'Refreshing report…', requested: 'Refresh requested.',
		failed: 'Could not refresh the report.', retry: 'Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: '垃圾邮件判定下限',
			spamFloor: '最低处理措施', junk: '移至垃圾邮件文件夹', quarantine: '隔离', reject: '拒收',
			sclFloor: '最低垃圾邮件置信度级别（SCL）', auditedAdminOverrides: '已审计的管理员例外处理次数',
			refusals: '通过安全发件人列表绕过检测被拒的次数',
			refusedMalware: '恶意软件', refusedHighConfidencePhish: '高置信度网络钓鱼',
			refusedDmarcReject: 'DMARC 拒收',
			policy: '用户无法通过安全发件人列表更改以下判定。',
			unavailable: '垃圾邮件判定报告暂不可用。', later: '请您稍后再试。',
			refresh: '刷新报告', pending: '正在刷新报告…', requested: '已请求刷新。',
			failed: '无法刷新报告。', retry: '请您重试。'
		},
		de: {
			title: 'Untergrenzen für die Spambewertung',
			spamFloor: 'Mindestmaßnahme bei Spam', junk: 'In den Spamordner verschieben',
			quarantine: 'In Quarantäne verschieben', reject: 'Ablehnen',
			sclFloor: 'Mindestwert für die Spamwahrscheinlichkeit (SCL)',
			auditedAdminOverrides: 'Protokollierte Ausnahmen durch Administratoren',
			refusals: 'Abgewiesene Umgehungsversuche über sichere Absender',
			refusedMalware: 'Schadsoftware', refusedHighConfidencePhish: 'Phishing mit hoher Konfidenz',
			refusedDmarcReject: 'DMARC-Ablehnung',
			policy: 'Benutzer können diese Einstufungen über ihre Liste sicherer Absender nicht ändern.',
			unavailable: 'Der Spambericht ist nicht verfügbar.', later: 'Versuchen Sie es später erneut.',
			refresh: 'Bericht aktualisieren', pending: 'Bericht wird aktualisiert…',
			requested: 'Aktualisierung angefordert.',
			failed: 'Der Bericht konnte nicht aktualisiert werden.', retry: 'Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace on scope changes. Null withdraws the report and its action. */
		report: SpamVerdictFloorReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const space = $derived($locale === "zh" ? "" : " ");
	const numbers = $derived(new Intl.NumberFormat($locale));
	const view = $derived(snapshot(report));
	const action = $derived(view && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	function format(n: number) {
		return numbers.format(n).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '');
	}

	$effect.pre(() => {
		// Each new report or handler retires feedback from the previous refresh.
		phase = undefined;
		if (!action && header?.contains(document.activeElement)) heading.focus();
	});

	async function refresh() {
		const started = action;
		if (!started || busy) return;
		phase = 'pending';
		try {
			const { run } = started;
			await run();
			if (started === action) phase = 'requested';
		} catch {
			if (started === action) phase = 'failed';
		}
	}
</script>

<section class="spam-floor" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" bind:this={heading} tabindex="-1">{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-disabled={busy} aria-busy={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true" class:spam-floor-warning={!view || phase === 'failed'}>
		<span class="spam-floor-dot" aria-hidden="true"></span>
		{#if !view}{copy.unavailable}{space}{copy.later}
		{:else if phase === 'failed'}{copy.failed}{space}{copy.retry}
		{:else if phase}{copy[phase]}
		{:else}{copy.policy}{/if}
	</p>
	{#if view}
		<dl>
			<div><dt>{copy.spamFloor}</dt><dd>{copy[view.spamFloor]}</dd></div>
			<div><dt>{copy.sclFloor}</dt><dd><bdi dir="auto">{format(view.sclFloor)}</bdi></dd></div>
			<div><dt>{copy.auditedAdminOverrides}</dt><dd><bdi dir="auto">{format(view.auditedAdminOverrides)}</bdi></dd></div>
		</dl>
		<h3 id="{uid}-refusals">{copy.refusals}</h3>
		<dl aria-labelledby="{uid}-refusals">
			{#each refusals as field (field)}
				<div><dt>{copy[field]}</dt><dd><bdi dir="auto">{format(view[field])}</bdi></dd></div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.spam-floor {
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
	h2, h3, p, dl, dd { margin: 0; }
	h2 { font-size: var(--text-xl); }
	h3 {
		border-block-start: 1px solid var(--border-default);
		padding-block-start: var(--space-3);
		font-size: var(--text-md);
	}
	p, dt { color: var(--text-secondary); }
	.spam-floor-dot {
		display: inline-block;
		vertical-align: middle;
		width: var(--space-2);
		height: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.spam-floor-warning .spam-floor-dot { background: var(--warning-solid); }
	dl {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(22ch, 100%), 1fr));
		gap: var(--space-3);
	}
	dd {
		font-size: var(--text-lg);
		font-weight: var(--weight-semibold);
		font-variant-numeric: tabular-nums;
	}
	.spam-floor :global(button.sj-btn) {
		min-height: var(--control-height);
		height: auto;
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
	}
	.spam-floor :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.spam-floor :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.spam-floor :global(button.sj-btn) { border-color: var(--text-caption); }
		.spam-floor :global(button.sj-btn:hover:not(:disabled, [aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.spam-floor :global(button.sj-btn[aria-disabled='true']),
		.spam-floor :global(button.sj-btn[aria-disabled='true']:hover),
		.spam-floor :global(button.sj-btn[aria-disabled='true']:active) {
			opacity: 0.5;
			background: var(--surface-card);
			border-color: var(--border-default);
		}
		h2:focus, .spam-floor :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.spam-floor, .spam-floor :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.spam-floor, p, dt { color: CanvasText; }
		h3 { border-color: ButtonBorder; }
		.spam-floor-dot { border: 1px solid CanvasText; }
		.spam-floor :global(button.sj-btn:hover:not(:disabled, [aria-disabled='true'])) {
			border-color: Highlight;
		}
		.spam-floor :global(button.sj-btn[aria-disabled='true']),
		.spam-floor :global(button.sj-btn[aria-disabled='true']:hover),
		.spam-floor :global(button.sj-btn[aria-disabled='true']:active) {
			opacity: 1;
			background: ButtonFace;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .spam-floor :global(button.sj-btn:focus-visible) {
			outline: 2px solid Highlight;
			outline-offset: 2px;
			box-shadow: none;
		}
	}
</style>
