<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = [
		'acceptedHellos', 'bareHostDenials', 'selfSpoofBlocks', 'revokedListenerLatches'
	] as const;
	type Metric = (typeof metrics)[number];
	/** Aggregate EHLO and HELO outcomes for one authorized reporting window. */
	export type SmtpEhloFqdnStrictReport = Readonly<Record<Metric, number>>;

	const en = {
		title: 'Strict FQDN checks for SMTP EHLO/HELO',
		acceptedHellos: 'Accepted greetings',
		bareHostDenials: 'Rejected bare hostnames',
		selfSpoofBlocks: 'Blocked attempts to impersonate the server',
		revokedListenerLatches: 'Locks triggered by listener revocation',
		quiet: 'No bare hostnames, impersonation attempts or listener locks reported.',
		warnings: {
			bareHostDenials: 'The server rejected greetings with unqualified hostnames.',
			selfSpoofBlocks: 'The server blocked greetings that used its own name.',
			revokedListenerLatches: 'The server locked revoked listeners.',
		},
		unavailable: 'The SMTP EHLO/HELO FQDN report is unavailable.',
		refresh: 'Refresh report',
		pending: 'Refreshing the report…',
		requested: 'Refresh requested.',
		failed: 'Could not refresh the report.',
		retry: 'Please try again later.'
	};
	const messages = {
		en,
		zh: {
			title: 'SMTP EHLO/HELO 严格 FQDN 检查',
			acceptedHellos: '已接受的问候次数',
			bareHostDenials: '因主机名缺少域名而拒绝的次数',
			selfSpoofBlocks: '拦截冒充本服务器的次数',
			revokedListenerLatches: '吊销监听器时触发的锁定次数',
			quiet: '未报告主机名缺少域名、冒充本服务器或监听器锁定的情况。',
			warnings: {
				bareHostDenials: '服务器已拒绝主机名缺少域名的问候。',
				selfSpoofBlocks: '服务器已拦截冒充本服务器的问候。',
				revokedListenerLatches: '服务器已锁定被吊销的监听器。'
			},
			unavailable: '暂时无法获取 SMTP EHLO/HELO FQDN 报告。',
			refresh: '刷新报告',
			pending: '正在刷新报告…',
			requested: '已请求刷新。',
			failed: '无法刷新报告。',
			retry: '请您稍后再试。'
		},
		de: {
			title: 'Strenge FQDN-Prüfung für SMTP EHLO/HELO',
			acceptedHellos: 'Akzeptierte Begrüßungen',
			bareHostDenials: 'Abgelehnte Hostnamen ohne Domain',
			selfSpoofBlocks: 'Blockierte Versuche, sich als Server auszugeben',
			revokedListenerLatches: 'Sperren nach Widerruf eines Listeners',
			quiet: 'Keine Hostnamen ohne Domain, Täuschungsversuche oder Listener-Sperren gemeldet.',
			warnings: {
				bareHostDenials: 'Der Server hat Begrüßungen mit Hostnamen ohne Domain abgelehnt.',
				selfSpoofBlocks: 'Der Server hat Begrüßungen mit seinem eigenen Namen blockiert.',
				revokedListenerLatches: 'Der Server hat widerrufene Listener gesperrt.',
			},
			unavailable: 'Der Bericht zu SMTP EHLO/HELO FQDN ist nicht verfügbar.',
			refresh: 'Bericht aktualisieren',
			pending: 'Bericht wird aktualisiert…',
			requested: 'Aktualisierung angefordert.',
			failed: 'Der Bericht konnte nicht aktualisiert werden.',
			retry: 'Versuchen Sie es später erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { report: input, onRefresh }: {
		/** Replace the authorized totals on scope changes or withdraw them with null. */
		report: SmtpEhloFqdnStrictReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	function snapshot() {
		try {
			const report = input;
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

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const view = $derived.by(snapshot);
	// Each report or callback replacement retires the previous request, even if its callback returns.
	const action = $derived.by(() => {
		if (!view) return null;
		const run = onRefresh;
		return typeof run === 'function' ? { run } : null;
	});
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const status = $derived.by(() => {
		const separator = $locale === "zh" ? "" : " ";
		if (!view) return { warning: true, text: copy.unavailable + separator + copy.retry };

		const sentences = view.flatMap(({ key, count }) =>
			count > 0 && key !== 'acceptedHellos' ? [copy.warnings[key]] : []
		);
		const warning = sentences.length > 0 || phase === 'failed';
		if (!sentences.length) sentences.push(copy.quiet);
		if (phase) sentences.push(copy[phase]);
		if (phase === 'failed') sentences.push(copy.retry);
		return { warning, text: sentences.join(separator) };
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

<section class="smtp-ehlo-fqdn-strict" lang={$locale} aria-labelledby="{uid}-title">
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
		<span class="status-dot" class:warning={status.warning} aria-hidden="true"></span>{status.text}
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
	.smtp-ehlo-fqdn-strict {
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
	.smtp-ehlo-fqdn-strict :global(button.sj-btn) {
		min-height: var(--control-height);
		height: auto;
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
	}
	.smtp-ehlo-fqdn-strict :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.smtp-ehlo-fqdn-strict :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.smtp-ehlo-fqdn-strict :global(button.sj-btn) { border-color: var(--text-caption); }
		.smtp-ehlo-fqdn-strict :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.smtp-ehlo-fqdn-strict :global(button.sj-btn[aria-disabled='true']),
		.smtp-ehlo-fqdn-strict :global(button.sj-btn[aria-disabled='true']:hover),
		.smtp-ehlo-fqdn-strict :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .smtp-ehlo-fqdn-strict :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.smtp-ehlo-fqdn-strict, .smtp-ehlo-fqdn-strict :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.smtp-ehlo-fqdn-strict, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.smtp-ehlo-fqdn-strict :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.smtp-ehlo-fqdn-strict :global(button.sj-btn[aria-disabled='true']),
		.smtp-ehlo-fqdn-strict :global(button.sj-btn[aria-disabled='true']:hover),
		.smtp-ehlo-fqdn-strict :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .smtp-ehlo-fqdn-strict :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
