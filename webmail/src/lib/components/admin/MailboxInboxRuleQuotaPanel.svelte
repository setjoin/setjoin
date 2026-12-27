<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = [
		{ key: 'admittedRuleWrites', warning: null },
		{ key: 'quotaDenials', warning: 'denied' },
		{ key: 'externalRedirectBlocks', warning: 'blocked' },
		{ key: 'legalHoldLatches', warning: 'held' }
	] as const;
	type Metric = (typeof metrics)[number];

	/** Independent event counts for a single authorized scope. No mailbox or rule data. */
	export type MailboxInboxRuleQuotaReport = Readonly<Record<Metric['key'], number>>;

	function snapshot(report: MailboxInboxRuleQuotaReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const rows: { key: Metric['key']; count: number }[] = [];
			const warnings: NonNullable<Metric['warning']>[] = [];
			for (const { key, warning } of metrics) {
				// A getter can remove a later field. Check ownership immediately before each read.
				if (!Object.hasOwn(report, key)) return null;
				const n = report[key];
				if (!Number.isSafeInteger(n) || n < 0) return null;
				rows.push({ key, count: n || 0 });
				if (warning && n > 0) warnings.push(warning);
			}
			return { rows, warnings };
		} catch {
			return null;
		}
	}

	const en = {
		title: 'Inbox rule quota',
		admittedRuleWrites: 'Admitted rule writes',
		quotaDenials: 'Quota denials',
		externalRedirectBlocks: 'Blocked external redirects',
		legalHoldLatches: 'Legal hold latches',
		denied: 'The quota blocked some rule writes.',
		blocked: 'External redirects were blocked.',
		held: 'Legal hold protection was triggered.',
		clear: 'No quota denials, blocked redirects or legal holds reported.',
		unavailable: 'Inbox rule counts are unavailable. Please try again later.',
		refresh: 'Refresh counts',
		pending: 'Refreshing counts…',
		requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: '收件箱规则配额',
			admittedRuleWrites: '允许写入规则的次数',
			quotaDenials: '因超出配额而拒绝写入的次数',
			externalRedirectBlocks: '拦截外部重定向的次数',
			legalHoldLatches: '触发法律保留锁定的次数',
			denied: '部分规则因超出配额而无法写入。',
			blocked: '已拦截外部重定向。',
			held: '已触发法律保留锁定。',
			clear: '未报告配额超限、外部重定向拦截或法律保留锁定事件。',
			unavailable: '暂时无法获取收件箱规则统计信息。请您稍后再试。',
			refresh: '刷新统计',
			pending: '正在刷新统计…',
			requested: '已请求刷新统计信息。',
			failed: '无法刷新统计信息。请您重试。'
		},
		de: {
			title: 'Kontingent für Posteingangsregeln',
			admittedRuleWrites: 'Zugelassene Schreibvorgänge',
			quotaDenials: 'Ablehnungen wegen Kontingentüberschreitung',
			externalRedirectBlocks: 'Blockierte externe Umleitungen',
			legalHoldLatches: 'Ausgelöste Sperren zur Beweissicherung',
			denied: 'Einige Regeländerungen wurden wegen des Kontingents abgelehnt.',
			blocked: 'Externe Umleitungen wurden blockiert.',
			held: 'Die Sperre zur Beweissicherung wurde ausgelöst.',
			clear: 'Keine Kontingentüberschreitungen, blockierten Umleitungen oder Sperren zur Beweissicherung gemeldet.',
			unavailable: 'Die Statistik zu Posteingangsregeln ist nicht verfügbar. Versuchen Sie es später erneut.',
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
	import { locale, localeCode } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace on scope or session changes. Pass null to withdraw the report and action. */
		report: MailboxInboxRuleQuotaReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived({ ...messages[$locale], numbers: new Intl.NumberFormat(localeCode()) });
	const view = $derived(snapshot(report));
	const action = $derived.by(() => {
		if (!view) return null;
		const run = onRefresh;
		return typeof run === 'function' ? { run } : null;
	});
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const status = $derived.by(() => {
		if (!view) return copy.unavailable;
		const sentences = view.warnings.map(key => copy[key]);
		if (!sentences.length) sentences.push(copy.clear);
		if (phase) sentences.push(copy[phase]);
		return sentences.join($locale === "zh" ? "" : " ");
	});
	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	function format(n: number) {
		return copy.numbers
			.format(n)
			.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '')
			.replaceAll("\u034f", "")
			.replace(/[\p{Zs}\p{Variation_Selector}\u115f\u1160\u3164\uffa0]/gu, '');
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
			if (current === action) phase = 'requested';
		} catch {
			if (current === action) phase = 'failed';
		}
	}
</script>

<section class="inbox-rule-quota" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-busy={busy} aria-disabled={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					{#if busy}
						<span class="quota-spinner" aria-hidden="true"><Spinner size={16} label={copy.pending} /></span>
					{:else}
						<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />
					{/if}
				{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true">
		<span class="quota-dot" class:warning={!view || view.warnings.length > 0 || phase === 'failed'} aria-hidden="true"></span>{status}
	</p>
	{#if view}
		<dl>
			{#each view.rows as { key, count } (key)}
				<div>
					<dt>{copy[key]}</dt>
					<dd><bdi dir="auto">{format(count)}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.inbox-rule-quota {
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
	dt { flex: 1 1 20ch; }
	header, dl > div {
		display: flex;
		align-items: center;
		justify-content: space-between;
		flex-wrap: wrap;
		gap: var(--space-2);
	}
	dl > div {
		padding-block: var(--space-2);
		border-block-start: 1px solid var(--border-default);
	}
	dd {
		font-size: var(--text-lg);
		font-weight: var(--weight-semibold);
		font-variant-numeric: tabular-nums;
	}
	.quota-dot {
		display: inline-block;
		vertical-align: middle;
		margin-inline-end: var(--space-2);
		width: var(--space-2);
		height: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.quota-dot.warning { background: var(--warning-solid); }
	.quota-spinner { display: inline-flex; }
	.inbox-rule-quota :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		border-color: var(--border-active);
	}
	.inbox-rule-quota :global(button.sj-btn:hover:not([aria-disabled='true'])) {
		border-color: var(--text-primary);
	}
	.inbox-rule-quota :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.inbox-rule-quota :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.inbox-rule-quota :global(button.sj-btn[aria-disabled='true']),
		.inbox-rule-quota :global(button.sj-btn[aria-disabled='true']:hover),
		.inbox-rule-quota :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .inbox-rule-quota :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.inbox-rule-quota, .inbox-rule-quota :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.inbox-rule-quota, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.quota-dot { border: 1px solid CanvasText; }
		.inbox-rule-quota :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.inbox-rule-quota :global(button.sj-btn[aria-disabled='true']),
		.inbox-rule-quota :global(button.sj-btn[aria-disabled='true']:hover),
		.inbox-rule-quota :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .inbox-rule-quota :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
