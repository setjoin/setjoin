<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = ['admittedReplies', 'externalBanBlocks', 'loopCapRefusals', 'legalHoldLatches'] as const;
	type Metric = (typeof metrics)[number];
	export type MailboxOofExternalBanReport = Readonly<Record<Metric, number>>;

	function snapshot(report: MailboxOofExternalBanReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			// Never enumerate message or mailbox metadata. A getter can remove a later own property.
			const counts = Object.create(null) as Record<Metric, number>;
			for (const key of metrics) {
				if (!Object.hasOwn(report, key)) return null;
				const n = report[key];
				if (!Number.isSafeInteger(n) || n < 0) return null;
				counts[key] = n;
			}
			return counts;
		} catch {
			return null;
		}
	}

	const en = {
		title: 'Out-of-office replies to external senders',
		admittedReplies: 'Replies admitted',
		externalBanBlocks: 'Replies blocked by the external reply ban',
		loopCapRefusals: 'Replies refused at the loop limit',
		legalHoldLatches: 'Legal hold latches',
		empty: 'No out-of-office reply activity reported.',
		quiet: 'No blocks, loop refusals or legal holds were reported.',
		banned: 'The ban blocked replies to external senders.',
		loops: 'The loop limit prevented further replies.',
		held: 'Legal hold protection was triggered.',
		unavailable: 'Reply counts are unavailable. Please try again later.',
		refresh: 'Refresh counts',
		pending: 'Refreshing counts…',
		requested: 'Refresh requested.',
		failed: 'Could not refresh counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: '发给外部发件人的外出自动回复',
			admittedReplies: '允许的回复数',
			externalBanBlocks: '因禁止对外回复而拦截的回复数',
			loopCapRefusals: '因达到循环上限而拒绝的回复数',
			legalHoldLatches: '法律保留锁定次数',
			empty: '暂无外出自动回复记录。',
			quiet: '回复均已获准。',
			banned: '对外回复禁令已拦截回复。',
			loops: '达到循环上限后已停止回复。',
			held: '已触发法律保留锁定。',
			unavailable: '暂时无法获取回复统计数据。请您稍后再试。',
			refresh: '刷新统计数据',
			pending: '正在刷新统计数据…',
			requested: '已请求刷新。',
			failed: '无法刷新统计数据。请您重试。'
		},
		de: {
			title: 'Abwesenheitsantworten an externe Absender',
			admittedReplies: 'Zugelassene Antworten',
			externalBanBlocks: 'Durch das Verbot externer Antworten blockierte Antworten',
			loopCapRefusals: 'Wegen des Schleifenlimits abgelehnte Antworten',
			legalHoldLatches: 'Sperren zur Beweissicherung',
			empty: 'Keine Aktivität bei Abwesenheitsantworten gemeldet.',
			quiet: 'Alle Antworten wurden zugelassen.',
			banned: 'Das Verbot hat Antworten an externe Absender blockiert.',
			loops: 'Das Schleifenlimit hat weitere Antworten verhindert.',
			held: 'Die Sperre zur Beweissicherung wurde ausgelöst.',
			unavailable: 'Die Antwortzahlen sind nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Zahlen aktualisieren',
			pending: 'Zahlen werden aktualisiert…',
			requested: 'Aktualisierung angefordert.',
			failed: 'Die Zahlen konnten nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace the authorized totals on scope changes. Null withdraws both counts and refresh. */
		report: MailboxOofExternalBanReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const view = $derived(snapshot(report));
	const action = $derived.by(() => {
		if (!view) return null;
		const run = onRefresh;
		return typeof run === 'function' ? { run } : null;
	});
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');

	const status = $derived.by(() => {
		if (!view) return { warning: true, text: copy.unavailable };
		const lines: string[] = [];
		if (view.externalBanBlocks) lines.push(copy.banned);
		if (view.loopCapRefusals) lines.push(copy.loops);
		if (view.legalHoldLatches) lines.push(copy.held);
		const warning = lines.length > 0 || phase === 'failed';
		if (!lines.length) lines.push(view.admittedReplies ? copy.quiet : copy.empty);
		if (phase) lines.push(copy[phase]);
		return { warning, text: lines.join($locale === "zh" ? "" : " ") };
	});

	function format(n: number) {
		return numbers.format(n || 0).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
	}

	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	$effect.pre(() => {
		// Retire feedback on replacement and move focus before the button disconnects.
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

<section class="mailbox-oof-external-ban" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-busy={busy} aria-disabled={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					<span class="refresh-icon" aria-hidden="true">
						{#if busy}<Spinner size={16} label={copy.pending} />
						{:else}<Icon name="RefreshCw" size={16} strokeWidth={1.75} />{/if}
					</span>
				{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true">
		<span class="status-dot" class:warning={status.warning}
			aria-hidden="true"></span>{status.text}
	</p>
	{#if view}
		<dl>
			{#each metrics as key (key)}
				<div>
					<dt>{copy[key]}</dt>
					<dd><bdi dir="auto">{format(view[key])}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.mailbox-oof-external-ban {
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
		margin-inline-start: auto;
		font-size: var(--text-lg);
		font-weight: var(--weight-semibold);
		font-variant-numeric: tabular-nums;
	}
	.status-dot {
		display: inline-block;
		vertical-align: middle;
		width: var(--space-2);
		height: var(--space-2);
		margin-inline-end: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.warning { background: var(--warning-solid); }
	.refresh-icon { display: inline-flex; }
	.mailbox-oof-external-ban :global(button.sj-btn) {
		min-height: var(--control-height);
		height: auto;
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
	}
	.mailbox-oof-external-ban :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.mailbox-oof-external-ban :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.mailbox-oof-external-ban :global(button.sj-btn) { border-color: var(--text-caption); }
		.mailbox-oof-external-ban :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.mailbox-oof-external-ban :global(button.sj-btn[aria-disabled='true']),
		.mailbox-oof-external-ban :global(button.sj-btn[aria-disabled='true']:hover),
		.mailbox-oof-external-ban :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .mailbox-oof-external-ban :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.mailbox-oof-external-ban, .mailbox-oof-external-ban :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.mailbox-oof-external-ban, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.mailbox-oof-external-ban :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.mailbox-oof-external-ban :global(button.sj-btn[aria-disabled='true']),
		.mailbox-oof-external-ban :global(button.sj-btn[aria-disabled='true']:hover),
		.mailbox-oof-external-ban :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .mailbox-oof-external-ban :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
