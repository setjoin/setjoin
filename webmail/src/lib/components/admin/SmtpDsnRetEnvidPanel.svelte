<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = [
		{ key: 'admittedDsnRequests', warning: null },
		{ key: 'retFullDenials', warning: 'denied' },
		{ key: 'xtextSanitizeBlocks', warning: 'blocked' },
		{ key: 'abortedConnectionLatches', warning: 'aborted' }
	] as const;
	type Metric = (typeof metrics)[number];

	/** RFC 3461 backscatter guard totals for one authorized scope. Count each abort latch once. */
	export type SmtpDsnRetEnvidReport = Readonly<Record<Metric['key'], number>>;

	function snapshot(report: SmtpDsnRetEnvidReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const rows = [];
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
		title: 'SMTP DSN backscatter protection for RET and ENVID (RFC 3461)',
		admittedDsnRequests: 'DSN requests admitted',
		retFullDenials: 'RET=FULL requests denied',
		xtextSanitizeBlocks: 'Requests blocked by xtext checks',
		abortedConnectionLatches: 'Connections blocked after an abort',
		denied: 'The server denied requests to return the full message (RET=FULL).',
		blocked: 'The server blocked requests with unsafe xtext values.',
		aborted: 'The server blocked further DSN requests on aborted connections.',
		clear: 'No RET=FULL denials, xtext blocks or aborted connections reported.',
		unavailable: 'SMTP DSN counts are unavailable. Please try again later.',
		refresh: 'Refresh counts',
		pending: 'Refreshing counts…',
		requested: 'Refresh requested.',
		failed: 'Could not refresh counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'SMTP DSN 的 RET 和 ENVID 退信攻击防护（RFC 3461）',
			admittedDsnRequests: '已接受的 DSN 请求数',
			retFullDenials: '被拒绝的 RET=FULL 请求数',
			xtextSanitizeBlocks: '被 xtext 检查拦截的请求数',
			abortedConnectionLatches: '中止后仍被阻止的连接数',
			denied: '服务器拒绝了返回完整邮件的请求（RET=FULL）。',
			blocked: '服务器拦截了包含不安全 xtext 值的请求。',
			aborted: '服务器已阻止中止的连接继续发出 DSN 请求。',
			clear: '未报告 RET=FULL 请求被拒绝、xtext 检查拦截或连接中止的情况。',
			unavailable: '暂时无法获取 SMTP DSN 统计。请您稍后再试。',
			refresh: '刷新统计',
			pending: '正在刷新统计…',
			requested: '已请求刷新统计。',
			failed: '无法刷新统计。请您重试。'
		},
		de: {
			title: 'SMTP-DSN-Schutz vor Backscatter bei RET und ENVID (RFC 3461)',
			admittedDsnRequests: 'Zugelassene DSN-Anfragen',
			retFullDenials: 'Abgelehnte RET=FULL-Anfragen',
			xtextSanitizeBlocks: 'Bei der xtext-Prüfung gesperrte Anfragen',
			abortedConnectionLatches: 'Nach einem Abbruch gesperrte Verbindungen',
			denied: 'Der Server hat Anfragen zur Rückgabe der vollständigen Nachricht (RET=FULL) abgelehnt.',
			blocked: 'Der Server hat Anfragen mit unsicheren xtext-Werten gesperrt.',
			aborted: 'Der Server hat weitere DSN-Anfragen auf abgebrochenen Verbindungen gesperrt.',
			clear: 'Keine RET=FULL-Ablehnungen, xtext-Sperren oder Verbindungsabbrüche gemeldet.',
			unavailable: 'Die SMTP-DSN-Statistik ist nicht verfügbar. Versuchen Sie es später erneut.',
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
		report: SmtpDsnRetEnvidReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived({ ...messages[$locale], numbers: new Intl.NumberFormat(localeCode()) });
	const view = $derived(snapshot(report));
	const action = $derived(view && typeof onRefresh === 'function' ? { run: onRefresh } : null);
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
		return copy.numbers.format(n)
			.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '')
			.replaceAll("\u034f", "")
			.replace(/[\p{Zs}\u115f\u1160\u3164\uffa0]|[\ufe00-\ufe0f]|[\u{e0100}-\u{e01ef}]/gu, '');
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

<section class="smtp-dsn-ret-envid" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-busy={busy} aria-disabled={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					{#if busy}
						<span class="dsn-spinner" aria-hidden="true"><Spinner size={16} label={copy.pending} /></span>
					{:else}
						<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />
					{/if}
				{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true">
		<span class="dsn-dot" class:dsn-warning={!view || view.warnings.length > 0 || phase === 'failed'} aria-hidden="true"></span>{status}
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
	.smtp-dsn-ret-envid {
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
	.dsn-dot {
		display: inline-block;
		vertical-align: middle;
		width: var(--badge-dot-size);
		height: var(--badge-dot-size);
		margin-inline-end: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.dsn-warning { background: var(--warning-solid); }
	.dsn-spinner { display: inline-flex; }
	.smtp-dsn-ret-envid :global(button.sj-btn) {
		min-width: var(--control-height);
		min-height: var(--control-height);
		height: auto;
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		box-shadow: none;
		overflow-wrap: anywhere;
	}
	.smtp-dsn-ret-envid :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.smtp-dsn-ret-envid :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.smtp-dsn-ret-envid :global(button.sj-btn) { border-color: var(--text-caption); }
		.smtp-dsn-ret-envid :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.smtp-dsn-ret-envid :global(button.sj-btn[aria-disabled='true']),
		.smtp-dsn-ret-envid :global(button.sj-btn[aria-disabled='true']:hover),
		.smtp-dsn-ret-envid :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .smtp-dsn-ret-envid :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.smtp-dsn-ret-envid, .smtp-dsn-ret-envid :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.smtp-dsn-ret-envid, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.dsn-dot { border: 1px solid CanvasText; }
		.smtp-dsn-ret-envid :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.smtp-dsn-ret-envid :global(button.sj-btn[aria-disabled='true']),
		.smtp-dsn-ret-envid :global(button.sj-btn[aria-disabled='true']:hover),
		.smtp-dsn-ret-envid :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .smtp-dsn-ret-envid :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
