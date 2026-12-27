<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = ['activeEpochs', 'overlapCapDenials', 'weakOrZeroKeyRefusals', 'latchedRetiredEpochs'] as const;
	type Metric = (typeof metrics)[number];

	/** Authorized aggregate counts only. The server owns retirement latches across rotations. */
	export type TlsSessionTicketKeyReport = Readonly<Record<Metric, number>>;

	function snapshot(report: TlsSessionTicketKeyReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const counts = {} as Record<Metric, number>;
			for (const key of metrics) {
				// An earlier getter can remove a later field. Never fall back to the prototype.
				if (!Object.hasOwn(report, key)) return null;
				const n = report[key];
				if (!Number.isSafeInteger(n) || n < 0) return null;
				counts[key] = n || 0;
			}
			return counts;
		} catch {
			return null;
		}
	}

	const en = {
		title: 'TLS session ticket keys',
		activeEpochs: 'Active key epochs',
		overlapCapDenials: 'Rotations denied by the epoch overlap limit',
		weakOrZeroKeyRefusals: 'Weak or all-zero keys refused',
		latchedRetiredEpochs: 'Retired epochs permanently blocked',
		inactive: 'No active key epochs reported.',
		overlap: 'Check the rotation schedule for overlapping epochs.',
		weak: 'Check how new ticket keys are generated.',
		retired: 'Retired epochs cannot be reactivated.',
		clear: 'No rotation denials or key refusals reported.',
		unavailable: 'TLS session ticket counts are unavailable.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh counts.', retry: 'Please try again later.'
	};
	const messages = {
		en,
		zh: {
			title: 'TLS 会话票据密钥',
			activeEpochs: '当前有效的密钥代数',
			overlapCapDenials: '因同时有效的密钥代数超限而被拒绝的轮换次数',
			weakOrZeroKeyRefusals: '被拒绝的弱密钥或全零密钥数',
			latchedRetiredEpochs: '永久禁用的已退役密钥代数',
			inactive: '未报告有效的密钥代。',
			overlap: '请您检查密钥轮换计划中各代密钥的有效期是否重叠。',
			weak: '请您检查新票据密钥的生成方式。',
			retired: '已退役的密钥代无法重新启用。',
			clear: '暂无轮换或密钥被拒绝的记录。',
			unavailable: '暂时无法获取 TLS 会话票据统计。',
			refresh: '刷新统计', pending: '正在刷新统计…', requested: '已请求刷新。',
			failed: '无法刷新统计。', retry: '请您稍后再试。'
		},
		de: {
			title: 'Schlüssel für TLS-Sitzungstickets',
			activeEpochs: 'Aktive Schlüsselepochen',
			overlapCapDenials: 'Abgelehnte Rotationen wegen zu vieler überlappender Epochen',
			weakOrZeroKeyRefusals: 'Abgelehnte schwache oder ausschließlich aus Nullen bestehende Schlüssel',
			latchedRetiredEpochs: 'Dauerhaft gesperrte stillgelegte Epochen',
			inactive: 'Keine aktiven Schlüsselepochen gemeldet.',
			overlap: 'Prüfen Sie den Rotationsplan auf überlappende Epochen.',
			weak: 'Prüfen Sie, wie neue Ticketschlüssel erzeugt werden.',
			retired: 'Stillgelegte Epochen können nicht reaktiviert werden.',
			clear: 'Keine abgelehnten Rotationen oder Schlüssel gemeldet.',
			unavailable: 'Die Statistik für TLS-Sitzungstickets ist nicht verfügbar.',
			refresh: 'Statistik aktualisieren', pending: 'Statistik wird aktualisiert…', requested: 'Aktualisierung angefordert.',
			failed: 'Die Statistik konnte nicht aktualisiert werden.', retry: 'Versuchen Sie es später erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace on scope changes. Null withdraws the data and action together. */
		report: TlsSessionTicketKeyReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const counts = $derived(snapshot(report));
	const action = $derived(counts && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const warning = $derived(!counts || !counts.activeEpochs || counts.overlapCapDenials > 0 || counts.weakOrZeroKeyRefusals > 0);
	const status = $derived.by(() => {
		const space = $locale === "zh" ? "" : " ";
		if (!counts) return copy.unavailable + space + copy.retry;
		return [
			!counts.activeEpochs && copy.inactive,
			counts.overlapCapDenials > 0 && copy.overlap,
			counts.weakOrZeroKeyRefusals > 0 && copy.weak,
			counts.latchedRetiredEpochs > 0 && copy.retired,
			!warning && !counts.latchedRetiredEpochs && copy.clear,
			phase && copy[phase],
			phase === 'failed' && copy.retry
		].filter(Boolean).join(space);
	});

	function format(n: number) {
		return numbers.format(n).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
	}

	let header: HTMLElement;
	let heading: HTMLHeadingElement;
	$effect.pre(() => {
		// Feedback belongs to one report and callback. Move focus before removing the button.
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

<section class="tls-session-ticket" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-busy={busy} aria-disabled={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					{#if busy}
						<span class="refresh-spinner" aria-hidden="true"><Spinner size={16} label={copy.pending} /></span>
					{:else}
						<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />
					{/if}
				{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true">
		<span class="status-dot" class:warning={warning || phase === 'failed'} aria-hidden="true"></span>{status}
	</p>
	{#if counts}
		<dl>
			{#each metrics as key (key)}
				<div>
					<dt>{copy[key]}</dt>
					<dd><bdi dir="auto">{format(counts[key])}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.tls-session-ticket {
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
		font-size: var(--text-lg);
		font-weight: var(--weight-semibold);
		font-variant-numeric: tabular-nums;
	}
	.status-dot {
		display: inline-block;
		vertical-align: middle;
		width: var(--badge-dot-size);
		height: var(--badge-dot-size);
		margin-inline-end: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.warning { background: var(--warning-solid); }
	.refresh-spinner { display: inline-flex; }
	.tls-session-ticket :global(button.sj-btn) {
		min-height: var(--control-height);
		height: auto;
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
	}
	.tls-session-ticket :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.tls-session-ticket :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.tls-session-ticket :global(button.sj-btn) { border-color: var(--text-caption); }
		.tls-session-ticket :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.tls-session-ticket :global(button.sj-btn[aria-disabled='true']),
		.tls-session-ticket :global(button.sj-btn[aria-disabled='true']:hover),
		.tls-session-ticket :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .tls-session-ticket :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.tls-session-ticket, .tls-session-ticket :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.tls-session-ticket, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.tls-session-ticket :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.tls-session-ticket :global(button.sj-btn[aria-disabled='true']),
		.tls-session-ticket :global(button.sj-btn[aria-disabled='true']:hover),
		.tls-session-ticket :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .tls-session-ticket :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
