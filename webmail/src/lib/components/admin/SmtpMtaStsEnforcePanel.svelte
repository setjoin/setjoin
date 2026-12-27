<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = [
		'verifiedDeliveries', 'downgradeDenials', 'mxMismatchBlocks', 'revokedListenerLatches'
	] as const;
	type Metric = (typeof metrics)[number];
	/** Authorized RFC 8461 totals. Latches count revocation events during the reporting window. */
	export type SmtpMtaStsEnforceReport = Readonly<Record<Metric, number>>;

	function snapshot(report: SmtpMtaStsEnforceReport | null) {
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
		title: 'SMTP MTA-STS enforcement (RFC 8461)',
		verifiedDeliveries: 'Verified deliveries',
		downgradeDenials: 'Downgrade denials',
		mxMismatchBlocks: 'Deliveries blocked by MX mismatches',
		revokedListenerLatches: 'Locks triggered by listener revocation',
		warnings: {
			downgradeDenials: 'MTA-STS denied downgrade attempts.',
			mxMismatchBlocks: 'MX mismatches blocked deliveries.',
			revokedListenerLatches: 'The server locked revoked listeners.'
		},
		clear: 'No downgrade denials, MX mismatches or listener locks reported.',
		empty: 'No MTA-STS activity reported.',
		unavailable: 'SMTP MTA-STS counts are unavailable. Please try again later.',
		refresh: 'Refresh counts',
		pending: 'Refreshing counts…',
		requested: 'Refresh requested.',
		failed: 'Could not refresh counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'SMTP MTA-STS 强制执行情况（RFC 8461）',
			verifiedDeliveries: '已验证的投递次数',
			downgradeDenials: '拒绝降级的次数',
			mxMismatchBlocks: '因 MX 不匹配而阻止投递的次数',
			revokedListenerLatches: '吊销监听器时触发的锁定次数',
			warnings: {
				downgradeDenials: 'MTA-STS 已拒绝降级尝试。',
				mxMismatchBlocks: '因 MX 不匹配，投递已被阻止。',
				revokedListenerLatches: '服务器已锁定被吊销的监听器。'
			},
			clear: '未报告拒绝降级、MX 不匹配或锁定监听器的情况。',
			empty: '暂无 MTA-STS 活动记录。',
			unavailable: '暂时无法获取 SMTP MTA-STS 统计。请您稍后再试。',
			refresh: '刷新统计',
			pending: '正在刷新统计…',
			requested: '已请求刷新。',
			failed: '无法刷新统计。请您重试。'
		},
		de: {
			title: 'Durchsetzung von MTA-STS bei SMTP (RFC 8461)',
			verifiedDeliveries: 'Verifizierte Zustellungen',
			downgradeDenials: 'Abgelehnte Downgrades',
			mxMismatchBlocks: 'Wegen MX-Abweichungen blockierte Zustellungen',
			revokedListenerLatches: 'Sperren nach Widerruf eines Listeners',
			warnings: {
				downgradeDenials: 'MTA-STS hat Downgrade-Versuche abgelehnt.',
				mxMismatchBlocks: 'MX-Abweichungen haben Zustellungen blockiert.',
				revokedListenerLatches: 'Der Server hat widerrufene Listener gesperrt.'
			},
			clear: 'Keine abgelehnten Downgrades, MX-Abweichungen oder Listener-Sperren gemeldet.',
			empty: 'Keine MTA-STS-Aktivität gemeldet.',
			unavailable: 'Die SMTP-Statistik zu MTA-STS ist nicht verfügbar. Versuchen Sie es später erneut.',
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
		/** Replace the authorized totals on scope changes or withdraw them with null. */
		report: SmtpMtaStsEnforceReport | null;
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

	const findings = $derived(view?.flatMap(({ key, count }) =>
		key !== 'verifiedDeliveries' && count > 0 ? [copy.warnings[key]] : []
	) ?? []);
	const warning = $derived(!view || findings.length > 0 || phase === 'failed');
	const status = $derived.by(() => {
		if (!view) return copy.unavailable;
		const separator = $locale === "zh" ? "" : " ";
		const summary = findings.join(separator) || (view.some(row => row.count > 0) ? copy.clear : copy.empty);
		return phase ? summary + separator + copy[phase] : summary;
	});

	function format(n: number) {
		return copy.numbers.format(n)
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

<section class="smtp-mta-sts-enforce" lang={$locale} aria-labelledby="{uid}-title">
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
	.smtp-mta-sts-enforce {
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
	.smtp-mta-sts-enforce :global(button.sj-btn) {
		min-height: var(--control-height);
		height: auto;
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
	}
	.smtp-mta-sts-enforce :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.smtp-mta-sts-enforce :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.smtp-mta-sts-enforce :global(button.sj-btn) { border-color: var(--text-caption); }
		.smtp-mta-sts-enforce :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.smtp-mta-sts-enforce :global(button.sj-btn[aria-disabled='true']),
		.smtp-mta-sts-enforce :global(button.sj-btn[aria-disabled='true']:hover),
		.smtp-mta-sts-enforce :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .smtp-mta-sts-enforce :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.smtp-mta-sts-enforce, .smtp-mta-sts-enforce :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.smtp-mta-sts-enforce, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.smtp-mta-sts-enforce :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.smtp-mta-sts-enforce :global(button.sj-btn[aria-disabled='true']),
		.smtp-mta-sts-enforce :global(button.sj-btn[aria-disabled='true']:hover),
		.smtp-mta-sts-enforce :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .smtp-mta-sts-enforce :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
