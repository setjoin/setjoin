<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = [
		'upgradedSessions', 'downgradeBlocks', 'missingCertDenials', 'relayQuarantineLatches'
	] as const;
	type Metric = (typeof metrics)[number];
	/** Authorized totals for one reporting window. Latches count relay quarantine events. */
	export type SmtpStarttlsStripBanReport = Readonly<Record<Metric, number>>;

	function snapshot(report: SmtpStarttlsStripBanReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const rows: { key: Metric; count: number }[] = [];
			for (const key of metrics) {
				// An earlier getter can delete a later field and expose its prototype value.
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
		title: 'SMTP STARTTLS downgrade protection',
		upgradedSessions: 'Sessions upgraded to TLS',
		downgradeBlocks: 'Downgrade attempts blocked',
		missingCertDenials: 'Connections denied for missing certificates',
		relayQuarantineLatches: 'Relay quarantine triggers',
		warnings: {
			downgradeBlocks: 'The server blocked STARTTLS downgrade attempts.',
			missingCertDenials: 'The server denied connections because certificates were missing.',
			relayQuarantineLatches: 'The server placed relays in quarantine.'
		},
		clear: 'Sessions upgraded to TLS without reported blocks, denials or quarantines.',
		empty: 'No STARTTLS activity reported.',
		unavailable: 'SMTP STARTTLS counts are unavailable. Please try again later.',
		refresh: 'Refresh counts',
		pending: 'Refreshing counts…',
		requested: 'Refresh requested.',
		failed: 'Could not refresh counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'SMTP STARTTLS 降级防护',
			upgradedSessions: '已升级到 TLS 的会话数',
			downgradeBlocks: '拦截降级尝试的次数',
			missingCertDenials: '因缺少证书而拒绝的连接数',
			relayQuarantineLatches: '触发中继隔离的次数',
			warnings: {
				downgradeBlocks: '服务器已拦截 STARTTLS 降级尝试。',
				missingCertDenials: '服务器已拒绝缺少证书的连接。',
				relayQuarantineLatches: '服务器已隔离中继。'
			},
			clear: '会话已升级到 TLS，暂无拦截、拒绝或隔离记录。',
			empty: '暂无 STARTTLS 活动记录。',
			unavailable: '暂时无法获取 SMTP STARTTLS 统计。请您稍后再试。',
			refresh: '刷新统计',
			pending: '正在刷新统计…',
			requested: '已请求刷新。',
			failed: '无法刷新统计。请您重试。'
		},
		de: {
			title: 'Schutz vor STARTTLS-Downgrades bei SMTP',
			upgradedSessions: 'Auf TLS umgestellte Sitzungen',
			downgradeBlocks: 'Blockierte Downgrade-Versuche',
			missingCertDenials: 'Wegen fehlender Zertifikate abgelehnte Verbindungen',
			relayQuarantineLatches: 'Auslösungen der Relay-Quarantäne',
			warnings: {
				downgradeBlocks: 'Der Server hat STARTTLS-Downgrades blockiert.',
				missingCertDenials: 'Der Server hat Verbindungen wegen fehlender Zertifikate abgelehnt.',
				relayQuarantineLatches: 'Der Server hat Relays unter Quarantäne gestellt.'
			},
			clear: 'Sitzungen wurden auf TLS umgestellt. Keine Blockierungen, Ablehnungen oder Quarantänefälle gemeldet.',
			empty: 'Keine STARTTLS-Aktivität gemeldet.',
			unavailable: 'Die SMTP-Statistik zu STARTTLS ist nicht verfügbar. Versuchen Sie es später erneut.',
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
		/** Replace the authorized totals on scope changes or withdraw them with null. */
		report: SmtpStarttlsStripBanReport | null;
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

	const findings = $derived(view?.flatMap(({ key, count }) =>
		key !== 'upgradedSessions' && count > 0 ? [copy.warnings[key]] : []
	) ?? []);
	const warning = $derived(!view || findings.length > 0 || phase === 'failed');
	const status = $derived.by(() => {
		if (!view) return copy.unavailable;
		const separator = $locale === "zh" ? "" : " ";
		const summary = findings.join(separator) || (view.some(row => row.count > 0) ? copy.clear : copy.empty);
		return phase ? summary + separator + copy[phase] : summary;
	});

	function format(n: number) {
		return numbers.format(n)
			.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '')
			.replaceAll("\u034f", "")
			.replace(/[\p{Zs}\p{Variation_Selector}\u115f\u1160\u3164\uffa0]/gu, '');
	}

	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	$effect.pre(() => {
		// Retire feedback on replacement and move focus before the button disconnects.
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

<section class="smtp-starttls-strip-ban" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-busy={busy} aria-disabled={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					<span class="refresh-icon" aria-hidden="true">
						{#if busy}
							<Spinner size={16} label={copy.pending} />
						{:else}
							<Icon name="RefreshCw" size={16} strokeWidth={1.75} />
						{/if}
					</span>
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
					<dt>{copy[key]}</dt>
					<dd><bdi dir="auto">{format(count)}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.smtp-starttls-strip-ban {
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
		width: var(--badge-dot-size);
		height: var(--badge-dot-size);
		margin-inline-end: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.warning { background: var(--warning-solid); }
	.refresh-icon { display: inline-flex; }
	.smtp-starttls-strip-ban :global(button.sj-btn) {
		min-height: var(--control-height);
		height: auto;
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
	}
	.smtp-starttls-strip-ban :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.smtp-starttls-strip-ban :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.smtp-starttls-strip-ban :global(button.sj-btn) { border-color: var(--text-caption); }
		.smtp-starttls-strip-ban :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.smtp-starttls-strip-ban :global(button.sj-btn[aria-disabled='true']),
		.smtp-starttls-strip-ban :global(button.sj-btn[aria-disabled='true']:hover),
		.smtp-starttls-strip-ban :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .smtp-starttls-strip-ban :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.smtp-starttls-strip-ban, .smtp-starttls-strip-ban :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.smtp-starttls-strip-ban, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.smtp-starttls-strip-ban :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.smtp-starttls-strip-ban :global(button.sj-btn[aria-disabled='true']),
		.smtp-starttls-strip-ban :global(button.sj-btn[aria-disabled='true']:hover),
		.smtp-starttls-strip-ban :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .smtp-starttls-strip-ban :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
