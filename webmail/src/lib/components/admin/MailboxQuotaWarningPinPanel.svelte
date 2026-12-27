<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = [
		{ key: 'admittedUpdates', warning: null },
		{ key: 'orderingDenials', warning: 'denied' },
		{ key: 'unlimitedBypassBlocks', warning: 'blocked' },
		{ key: 'legalHoldLatches', warning: 'held' }
	] as const;
	type Metric = (typeof metrics)[number];

	/** Independent event counts for a single authorized scope. No mailbox, user or actor details. */
	export type MailboxQuotaWarningPinReport = Readonly<Record<Metric['key'], number>>;

	function snapshot(report: MailboxQuotaWarningPinReport | null) {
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
		title: 'Mailbox quota thresholds',
		admittedUpdates: 'Admitted updates',
		orderingDenials: 'Updates denied for incorrect threshold order',
		unlimitedBypassBlocks: 'Blocked attempts to bypass limits with unlimited quotas',
		legalHoldLatches: 'Legal hold latches',
		denied: 'Quota thresholds were out of order. The updates were denied.',
		blocked: 'The guard blocked attempts to bypass limits with unlimited quotas.',
		held: 'Legal holds triggered locks.',
		clear: 'No ordering denials, blocked bypasses or legal hold locks reported.',
		unavailable: 'Mailbox quota counts are unavailable. Please try again later.',
		refresh: 'Refresh counts',
		pending: 'Refreshing counts…',
		requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: '邮箱配额阈值',
			admittedUpdates: '获准更新次数',
			orderingDenials: '因阈值顺序错误而拒绝更新的次数',
			unlimitedBypassBlocks: '拦截通过无限配额绕过限制的次数',
			legalHoldLatches: '触发法律保留锁定的次数',
			denied: '部分更新因配额阈值顺序错误而被拒绝。',
			blocked: '已拦截通过设置无限配额绕过限制的尝试。',
			held: '已触发法律保留锁定。',
			clear: '未报告阈值顺序错误、配额绕过拦截或法律保留锁定事件。',
			unavailable: '暂时无法获取邮箱配额统计信息。请您稍后再试。',
			refresh: '刷新统计',
			pending: '正在刷新统计…',
			requested: '已请求刷新统计信息。',
			failed: '无法刷新统计信息。请您重试。'
		},
		de: {
			title: 'Schwellenwerte für Postfachkontingente',
			admittedUpdates: 'Zugelassene Änderungen',
			orderingDenials: 'Ablehnungen wegen falscher Reihenfolge der Schwellenwerte',
			unlimitedBypassBlocks: 'Blockierte Umgehungsversuche mit unbegrenztem Kontingent',
			legalHoldLatches: 'Ausgelöste Sperren zur Beweissicherung',
			denied: 'Änderungen wurden wegen einer falschen Reihenfolge der Schwellenwerte abgelehnt.',
			blocked: 'Versuche, die Grenzen mit einem unbegrenzten Kontingent zu umgehen, wurden blockiert.',
			held: 'Die Sperre zur Beweissicherung wurde ausgelöst.',
			clear: 'Keine Fehler bei der Reihenfolge, blockierten Umgehungsversuche oder Sperren zur Beweissicherung gemeldet.',
			unavailable: 'Die Statistik zu Postfachkontingenten ist nicht verfügbar. Versuchen Sie es später erneut.',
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
		report: MailboxQuotaWarningPinReport | null;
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

<section class="mailbox-quota-warning-pin" lang={$locale} aria-labelledby="{uid}-title">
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
	.mailbox-quota-warning-pin {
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
		width: var(--badge-dot-size);
		height: var(--badge-dot-size);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.quota-dot.warning { background: var(--warning-solid); }
	.quota-spinner { display: inline-flex; }
	.mailbox-quota-warning-pin :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		border-color: var(--border-active);
	}
	.mailbox-quota-warning-pin :global(button.sj-btn:hover:not([aria-disabled='true'])) {
		border-color: var(--text-primary);
	}
	.mailbox-quota-warning-pin :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.mailbox-quota-warning-pin :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.mailbox-quota-warning-pin :global(button.sj-btn[aria-disabled='true']),
		.mailbox-quota-warning-pin :global(button.sj-btn[aria-disabled='true']:hover),
		.mailbox-quota-warning-pin :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .mailbox-quota-warning-pin :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.mailbox-quota-warning-pin, .mailbox-quota-warning-pin :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.mailbox-quota-warning-pin, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.quota-dot { border: 1px solid CanvasText; }
		.mailbox-quota-warning-pin :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.mailbox-quota-warning-pin :global(button.sj-btn[aria-disabled='true']),
		.mailbox-quota-warning-pin :global(button.sj-btn[aria-disabled='true']:hover),
		.mailbox-quota-warning-pin :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .mailbox-quota-warning-pin :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
