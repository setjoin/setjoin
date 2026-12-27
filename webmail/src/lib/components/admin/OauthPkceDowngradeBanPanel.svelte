<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = [
		'verifiedS256Exchanges', 'plainMethodRejections', 'missingChallengeBlocks', 'revokedClientLatches'
	] as const;

	/** Aggregate counters for one authorized scope. The issuer owns PKCE checks and revocation. */
	export type OauthPkceDowngradeBanReport = Readonly<Record<(typeof metrics)[number], number>>;

	function snapshot(report: OauthPkceDowngradeBanReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const rows: { key: keyof OauthPkceDowngradeBanReport; count: number }[] = [];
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
		title: 'OAuth 2.1 PKCE (S256 only)',
		verifiedS256Exchanges: 'Exchanges verified with S256',
		plainMethodRejections: 'Rejected requests using plain',
		missingChallengeBlocks: 'Blocked requests without a challenge',
		revokedClientLatches: 'Revoked clients locked out',
		quiet: 'No PKCE rejections or client locks reported.',
		warnings: {
			plainMethodRejections: 'Requests using the plain method were rejected.',
			missingChallengeBlocks: 'Requests without a PKCE challenge were blocked.',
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
			title: 'OAuth 2.1 PKCE（仅限 S256）',
			verifiedS256Exchanges: '通过 S256 验证的兑换次数',
			plainMethodRejections: '因使用 plain 方法而拒绝的请求数',
			missingChallengeBlocks: '因缺少质询码而阻止的请求数',
			revokedClientLatches: '已撤销且仍被锁定的客户端数',
			quiet: '未报告 PKCE 拒绝事件或客户端锁定事件。',
			warnings: {
				plainMethodRejections: '已拒绝使用 plain 方法的请求。',
				missingChallengeBlocks: '已阻止缺少 PKCE 质询码的请求。',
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
			title: 'PKCE für OAuth 2.1 (nur S256)',
			verifiedS256Exchanges: 'Mit S256 verifizierte Einlösungen',
			plainMethodRejections: 'Abgelehnte Anfragen mit der Methode plain',
			missingChallengeBlocks: 'Blockierte Anfragen ohne PKCE-Challenge',
			revokedClientLatches: 'Gesperrte widerrufene Clients',
			quiet: 'Keine PKCE-Ablehnungen oder Client-Sperren gemeldet.',
			warnings: {
				plainMethodRejections: 'Anfragen mit der Methode plain wurden abgelehnt.',
				missingChallengeBlocks: 'Anfragen ohne PKCE-Challenge wurden blockiert.',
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
		/** Replace on session or scope changes. Null withdraws the counts and refresh action. */
		report: OauthPkceDowngradeBanReport | null;
		onRefresh?: Refresh;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const rows = $derived(snapshot(report));
	const warnings = $derived(rows?.flatMap(({ key, count }) =>
		key !== 'verifiedS256Exchanges' && count > 0 ? [copy.warnings[key]] : []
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
		return numbers.format(n)
			.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '')
			.replaceAll("\u034f", "")
			.replace(/[\p{Zs}\p{Variation_Selector}\u115f\u1160\u3164\uffa0]/gu, '');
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

<section class="oauth-pkce-downgrade-ban" lang={$locale} aria-labelledby="{uid}-title">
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
	.oauth-pkce-downgrade-ban {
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
	.oauth-pkce-downgrade-ban :global(button.sj-btn) {
		min-width: var(--control-height);
		min-height: var(--control-height);
		height: auto;
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
	}
	.oauth-pkce-downgrade-ban :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.oauth-pkce-downgrade-ban :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.oauth-pkce-downgrade-ban :global(button.sj-btn) { border-color: var(--text-caption); }
		.oauth-pkce-downgrade-ban :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.oauth-pkce-downgrade-ban :global(button.sj-btn[aria-disabled='true']),
		.oauth-pkce-downgrade-ban :global(button.sj-btn[aria-disabled='true']:hover),
		.oauth-pkce-downgrade-ban :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .oauth-pkce-downgrade-ban :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.oauth-pkce-downgrade-ban, .oauth-pkce-downgrade-ban :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.oauth-pkce-downgrade-ban, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.pkce-dot { border: 1px solid CanvasText; }
		.oauth-pkce-downgrade-ban :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.oauth-pkce-downgrade-ban :global(button.sj-btn[aria-disabled='true']),
		.oauth-pkce-downgrade-ban :global(button.sj-btn[aria-disabled='true']:hover),
		.oauth-pkce-downgrade-ban :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .oauth-pkce-downgrade-ban :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
