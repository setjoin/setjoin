<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = ['verifiedFlows', 'plainDowngradeDenials', 'codeReplayRefusals', 'revokedClientLatches'] as const;

	/** Aggregate counters for one authorized scope. The issuer owns PKCE checks and revocation. */
	export type OidcPkceDowngradeReport = Readonly<Record<(typeof metrics)[number], number>>;

	function snapshot(report: OidcPkceDowngradeReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const rows = [];
			for (const key of metrics) {
				// An earlier getter can remove a later field and expose an inherited value.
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
		title: 'OAuth and OIDC PKCE checks (RFC 7636)',
		verifiedFlows: 'Flows verified with S256',
		plainDowngradeDenials: 'Denied downgrades to plain',
		codeReplayRefusals: 'Rejected authorization code replays',
		revokedClientLatches: 'Locks on revoked clients',
		quiet: 'No PKCE denials or client locks reported.',
		warnings: {
			plainDowngradeDenials: 'Downgrades to plain were denied.',
			codeReplayRefusals: 'Replayed authorization codes were rejected.',
			revokedClientLatches: 'Revoked clients remain locked out.'
		},
		unavailable: 'PKCE counts are unavailable.',
		refresh: 'Refresh counts',
		pending: 'Refreshing counts…',
		requested: 'Refresh requested.',
		failed: 'Could not refresh counts.',
		retry: 'Please try again later.'
	};
	const messages = {
		en,
		zh: {
			title: 'OAuth 和 OIDC 的 PKCE 检查（RFC 7636）',
			verifiedFlows: '通过 S256 验证的流程数',
			plainDowngradeDenials: '拒绝降级为 plain 的次数',
			codeReplayRefusals: '拒绝授权码重放的次数',
			revokedClientLatches: '已撤销且仍被锁定的客户端数',
			quiet: '未报告 PKCE 拒绝事件或客户端锁定事件。',
			warnings: {
				plainDowngradeDenials: '已拒绝降级为 plain。',
				codeReplayRefusals: '已拒绝重放的授权码。',
				revokedClientLatches: '已撤销的客户端仍处于锁定状态。'
			},
			unavailable: '暂时无法获取 PKCE 统计数据。',
			refresh: '刷新统计数据',
			pending: '正在刷新统计数据…',
			requested: '已请求刷新。',
			failed: '无法刷新统计数据。',
			retry: '请您稍后再试。'
		},
		de: {
			title: 'PKCE-Prüfungen für OAuth und OIDC (RFC 7636)',
			verifiedFlows: 'Mit S256 verifizierte Vorgänge',
			plainDowngradeDenials: 'Abgelehnte Wechsel zu plain',
			codeReplayRefusals: 'Abgelehnte Wiederverwendungen von Autorisierungscodes',
			revokedClientLatches: 'Sperren für widerrufene Clients',
			quiet: 'Keine PKCE-Ablehnungen oder Client-Sperren gemeldet.',
			warnings: {
				plainDowngradeDenials: 'Wechsel zu plain wurden abgelehnt.',
				codeReplayRefusals: 'Erneut verwendete Autorisierungscodes wurden abgelehnt.',
				revokedClientLatches: 'Widerrufene Clients bleiben gesperrt.'
			},
			unavailable: 'Die PKCE-Zählerstände sind nicht verfügbar.',
			refresh: 'Zählerstände aktualisieren',
			pending: 'Zählerstände werden aktualisiert…',
			requested: 'Aktualisierung angefordert.',
			failed: 'Die Zählerstände konnten nicht aktualisiert werden.',
			retry: 'Versuchen Sie es später erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	type Refresh = () => void | Promise<void>;
	let { report, onRefresh }: {
		/** Replace on scope changes. Null withdraws the counts and refresh action. */
		report: OidcPkceDowngradeReport | null;
		onRefresh?: Refresh;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const rows = $derived(snapshot(report));
	const warnings = $derived(rows?.flatMap(({ key, count }) =>
		key !== 'verifiedFlows' && count > 0 ? [copy.warnings[key]] : []
	) ?? []);

	// Each report/callback pair has its own state, so late settlements cannot update a new scope.
	class RefreshAction {
		phase = $state<'pending' | 'requested' | 'failed'>();
		readonly run: Refresh;
		constructor(run: Refresh) {
			this.run = run;
		}
	}
	const action = $derived(rows && typeof onRefresh === 'function' ? new RefreshAction(onRefresh) : null);
	const phase = $derived(action?.phase);
	const busy = $derived(phase === 'pending');
	const status = $derived.by(() => {
		const separator = $locale === "zh" ? "" : " ";
		if (!rows) return copy.unavailable + separator + copy.retry;
		const lines = warnings.length ? [...warnings] : [copy.quiet];
		if (phase) lines.push(copy[phase]);
		if (phase === 'failed') lines.push(copy.retry);
		return lines.join(separator);
	});

	function format(n: number) {
		return numbers.format(n).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
	}

	let header: HTMLElement;
	let heading: HTMLHeadingElement;
	$effect.pre(() => {
		if (!action && header?.contains(document.activeElement)) heading.focus();
	});

	async function refresh() {
		const current = action;
		if (!current || current.phase === 'pending') return;
		current.phase = 'pending';
		try {
			const { run } = current;
			await run();
			current.phase = 'requested';
		} catch {
			current.phase = 'failed';
		}
	}
</script>

<section class="oidc-pkce-downgrade" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-busy={busy} aria-disabled={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					{#if busy}
						<span class="pkce-spinner" aria-hidden="true"><Spinner size={16} label={copy.pending} /></span>
					{:else}
						<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />
					{/if}
				{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p role="status" id="{uid}-status" aria-atomic="true">
		<span class="pkce-dot" class:pkce-warning={!rows || warnings.length > 0 || phase === 'failed'}
			aria-hidden="true"></span>{status}
	</p>
	{#if rows}
		<dl>
			{#each rows as { key, count } (key)}
				<div>
					<dt>{copy[key]}</dt>
					<dd><bdi dir="auto">{format(count)}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.oidc-pkce-downgrade {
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
	.pkce-dot {
		display: inline-block;
		vertical-align: middle;
		width: var(--space-2);
		height: var(--space-2);
		margin-inline-end: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.pkce-warning { background: var(--warning-solid); }
	.pkce-spinner { display: inline-flex; }
	.oidc-pkce-downgrade :global(button.sj-btn) {
		min-width: var(--control-height);
		min-height: var(--control-height);
		height: auto;
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
	}
	.oidc-pkce-downgrade :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.oidc-pkce-downgrade :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.oidc-pkce-downgrade :global(button.sj-btn) { border-color: var(--text-caption); }
		.oidc-pkce-downgrade :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.oidc-pkce-downgrade :global(button.sj-btn[aria-disabled='true']),
		.oidc-pkce-downgrade :global(button.sj-btn[aria-disabled='true']:hover),
		.oidc-pkce-downgrade :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .oidc-pkce-downgrade :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.oidc-pkce-downgrade, .oidc-pkce-downgrade :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.oidc-pkce-downgrade, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.pkce-dot { border: 1px solid CanvasText; }
		.oidc-pkce-downgrade :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.oidc-pkce-downgrade :global(button.sj-btn[aria-disabled='true']),
		.oidc-pkce-downgrade :global(button.sj-btn[aria-disabled='true']:hover),
		.oidc-pkce-downgrade :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .oidc-pkce-downgrade :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
