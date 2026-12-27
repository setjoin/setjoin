<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = ['verifiedLogins', 'nonceMismatchDenials', 'replayBlocks', 'amrFloorRefusals'] as const;

	/** Aggregate counters for one authorized scope. The server owns binding checks. */
	export type OidcNonceBindingReport = Readonly<Record<(typeof metrics)[number], number>>;

	function snapshot(report: OidcNonceBindingReport | null) {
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
		title: 'Nonce and hash binding for OIDC ID tokens',
		verifiedLogins: 'Verified logins',
		nonceMismatchDenials: 'Denials for nonce mismatches',
		replayBlocks: 'Blocked replay attempts',
		amrFloorRefusals: 'Logins refused by the AMR policy',
		quiet: 'No login denials reported.',
		warnings: {
			nonceMismatchDenials: 'Logins were denied because the nonce did not match.',
			replayBlocks: 'Replay attempts were blocked.',
			amrFloorRefusals: 'Logins were refused because the authentication method fell below the AMR minimum.'
		},
		unavailable: 'OIDC login counts are unavailable.',
		refresh: 'Refresh counts',
		pending: 'Refreshing counts…',
		requested: 'Refresh requested.',
		failed: 'Could not refresh counts.',
		retry: 'Please try again later.'
	};
	const messages = {
		en,
		zh: {
			title: 'OIDC ID 令牌的随机数与哈希绑定',
			verifiedLogins: '验证通过的登录次数',
			nonceMismatchDenials: '因随机数不匹配而拒绝的登录次数',
			replayBlocks: '阻止重放攻击的次数',
			amrFloorRefusals: '因验证方式（AMR）未达最低要求而拒绝的登录次数',
			quiet: '未报告登录被拒绝的情况。',
			warnings: {
				nonceMismatchDenials: '已拒绝随机数不匹配的登录请求。',
				replayBlocks: '已阻止重放攻击。',
				amrFloorRefusals: '已拒绝验证方式（AMR）未达最低要求的登录请求。'
			},
			unavailable: '暂时无法获取 OIDC 登录统计数据。',
			refresh: '刷新统计数据',
			pending: '正在刷新统计数据…',
			requested: '已请求刷新。',
			failed: '无法刷新统计数据。',
			retry: '请您稍后再试。'
		},
		de: {
			title: 'Nonce- und Hash-Bindung für OIDC-ID-Token',
			verifiedLogins: 'Verifizierte Anmeldungen',
			nonceMismatchDenials: 'Ablehnungen wegen abweichender Nonce',
			replayBlocks: 'Blockierte Replay-Versuche',
			amrFloorRefusals: 'Ablehnungen wegen zu schwacher Anmeldeverfahren (AMR)',
			quiet: 'Keine abgelehnten Anmeldungen gemeldet.',
			warnings: {
				nonceMismatchDenials: 'Anmeldungen mit abweichender Nonce wurden abgelehnt.',
				replayBlocks: 'Replay-Versuche wurden blockiert.',
				amrFloorRefusals: 'Anmeldungen wurden abgelehnt, weil das Verfahren die AMR-Mindestanforderungen nicht erfüllte.'
			},
			unavailable: 'Die OIDC-Anmeldezahlen sind nicht verfügbar.',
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
		report: OidcNonceBindingReport | null;
		onRefresh?: Refresh;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const rows = $derived(snapshot(report));
	const warnings = $derived(rows?.flatMap(({ key, count }) =>
		key !== 'verifiedLogins' && count > 0 ? [copy.warnings[key]] : []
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

<section class="oidc-nonce" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-busy={busy} aria-disabled={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					{#if busy}
						<span class="nonce-spinner" aria-hidden="true"><Spinner size={16} label={copy.pending} /></span>
					{:else}
						<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />
					{/if}
				{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p role="status" id="{uid}-status" aria-atomic="true">
		<span class="nonce-dot" class:nonce-warning={!rows || warnings.length > 0 || phase === 'failed'}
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
	.oidc-nonce {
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
	.nonce-dot {
		display: inline-block;
		vertical-align: middle;
		width: var(--space-2);
		height: var(--space-2);
		margin-inline-end: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.nonce-warning { background: var(--warning-solid); }
	.nonce-spinner { display: inline-flex; }
	.oidc-nonce :global(button.sj-btn) {
		min-width: var(--control-height);
		min-height: var(--control-height);
		height: auto;
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
	}
	.oidc-nonce :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.oidc-nonce :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.oidc-nonce :global(button.sj-btn) { border-color: var(--text-caption); }
		.oidc-nonce :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.oidc-nonce :global(button.sj-btn[aria-disabled='true']),
		.oidc-nonce :global(button.sj-btn[aria-disabled='true']:hover),
		.oidc-nonce :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .oidc-nonce :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.oidc-nonce, .oidc-nonce :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.oidc-nonce, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.nonce-dot { border: 1px solid CanvasText; }
		.oidc-nonce :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.oidc-nonce :global(button.sj-btn[aria-disabled='true']),
		.oidc-nonce :global(button.sj-btn[aria-disabled='true']:hover),
		.oidc-nonce :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .oidc-nonce :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
