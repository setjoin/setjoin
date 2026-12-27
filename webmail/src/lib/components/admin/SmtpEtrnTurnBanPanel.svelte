<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = ['blockedCommands', 'preAuthDenials', 'rateLimitDrops', 'revokedListenerLatches'] as const;
	type Metric = (typeof metrics)[number];

	/** Authorized totals can overlap. Latches count revocation events, not current listener state. */
	export type SmtpEtrnTurnBanReport = Readonly<Record<Metric, number>>;

	function snapshot(report: SmtpEtrnTurnBanReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const rows: { key: Metric; count: number }[] = [];
			for (const key of metrics) {
				// An earlier getter can remove a later own field. Never fall back to the prototype.
				if (!Object.hasOwn(report, key)) return null;
				const n = report[key];
				if (!Number.isSafeInteger(n) || n < 0) return null;
				rows.push({ key, count: n || 0 });
			}
			return rows;
		} catch {
			return null;
		}
	}

	const en = {
		title: 'SMTP bans on ETRN (RFC 1985), TURN and ATRN',
		blockedCommands: { label: 'Blocked commands', warning: 'The server blocked commands.' },
		preAuthDenials: { label: 'Denials before authentication', warning: 'The server denied commands before authentication.' },
		rateLimitDrops: { label: 'Rate-limit drops', warning: 'The server dropped commands that exceeded the rate limit.' },
		revokedListenerLatches: { label: 'Locks triggered by listener revocation', warning: 'The server locked revoked listeners.' },
		quiet: 'No blocks, denials, rate-limit drops or listener locks reported.',
		unavailable: 'SMTP ETRN/TURN/ATRN counts are unavailable. Please try again later.',
		refresh: 'Refresh counts',
		pending: 'Refreshing counts…',
		requested: 'Refresh requested.',
		failed: 'Could not refresh counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'SMTP ETRN（RFC 1985）、TURN 和 ATRN 命令禁用情况',
			blockedCommands: { label: '已拦截的命令数', warning: '服务器已拦截命令。' },
			preAuthDenials: { label: '身份验证前拒绝的命令数', warning: '服务器在身份验证前拒绝了命令。' },
			rateLimitDrops: { label: '因限速丢弃的命令数', warning: '服务器已丢弃超出速率限制的命令。' },
			revokedListenerLatches: { label: '吊销监听器时触发的锁定次数', warning: '服务器已锁定被吊销的监听器。' },
			quiet: '未报告命令拦截、验证前拒绝、限速丢弃或监听器锁定事件。',
			unavailable: '暂时无法获取 SMTP ETRN/TURN/ATRN 统计。请您稍后再试。',
			refresh: '刷新统计',
			pending: '正在刷新统计…',
			requested: '已请求刷新。',
			failed: '无法刷新统计。请您重试。'
		},
		de: {
			title: 'SMTP-Sperren für ETRN (RFC 1985), TURN und ATRN',
			blockedCommands: { label: 'Blockierte Befehle', warning: 'Der Server hat Befehle blockiert.' },
			preAuthDenials: {
				label: 'Ablehnungen vor der Authentifizierung',
				warning: 'Der Server hat Befehle vor der Authentifizierung abgelehnt.'
			},
			rateLimitDrops: {
				label: 'Wegen des Ratenlimits verworfene Befehle',
				warning: 'Der Server hat Befehle über dem Ratenlimit verworfen.'
			},
			revokedListenerLatches: {
				label: 'Sperren nach Widerruf eines Listeners',
				warning: 'Der Server hat widerrufene Listener gesperrt.'
			},
			quiet: 'Keine Blockierungen, Ablehnungen, Verwerfungen wegen des Ratenlimits oder Listener-Sperren gemeldet.',
			unavailable: 'Die SMTP-Statistik für ETRN, TURN und ATRN ist nicht verfügbar. Versuchen Sie es später erneut.',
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
		/** Replace on scope changes. Null withdraws both the counts and the action. */
		report: SmtpEtrnTurnBanReport | null;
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

	const findings = $derived(view?.filter(row => row.count > 0)
		.map(row => copy[row.key].warning) ?? []);
	const warning = $derived(!view || findings.length > 0 || phase === 'failed');
	const status = $derived.by(() => {
		if (!view) return copy.unavailable;
		const separator = $locale === "zh" ? "" : " ";
		return [findings.join(separator) || copy.quiet, phase && copy[phase]].filter(Boolean).join(separator);
	});

	function format(n: number) {
		return copy.numbers
			.format(n)
			.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '')
			.replaceAll("\u034f", "")
			.replace(/[\p{Zs}\p{Variation_Selector}\u115f\u1160\u3164\uffa0]/gu, '');
	}

	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	$effect.pre(() => {
		// Retire feedback with its report or callback before a focused button disappears.
		phase = undefined;
		if (!action && header?.querySelector('button') === document.activeElement) heading.focus();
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

<section class="smtp-etrn-turn-ban" lang={$locale} aria-labelledby="{uid}-title">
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
		<span class="status-dot" class:warning aria-hidden="true"></span>{status}
	</p>
	{#if view}
		<dl>
			{#each view as { key, count } (key)}
				<div>
					<dt>{copy[key].label}</dt>
					<dd><bdi dir="auto">{format(count)}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.smtp-etrn-turn-ban {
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
	.smtp-etrn-turn-ban :global(button.sj-btn) {
		min-width: var(--control-height);
		min-height: var(--control-height);
		height: auto;
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
	}
	.smtp-etrn-turn-ban :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.smtp-etrn-turn-ban :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.smtp-etrn-turn-ban :global(button.sj-btn) { border-color: var(--text-caption); }
		.smtp-etrn-turn-ban :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.smtp-etrn-turn-ban :global(button.sj-btn[aria-disabled='true']),
		.smtp-etrn-turn-ban :global(button.sj-btn[aria-disabled='true']:hover),
		.smtp-etrn-turn-ban :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .smtp-etrn-turn-ban :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.smtp-etrn-turn-ban, .smtp-etrn-turn-ban :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.smtp-etrn-turn-ban, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.smtp-etrn-turn-ban :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.smtp-etrn-turn-ban :global(button.sj-btn[aria-disabled='true']),
		.smtp-etrn-turn-ban :global(button.sj-btn[aria-disabled='true']:hover),
		.smtp-etrn-turn-ban :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .smtp-etrn-turn-ban :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
