<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const denials = [
		'plainDowngradeBlocks', 'malformedVerifierDenials', 'malformedChallengeDenials',
		'latchedReplayRejections'
	] as const;
	const metrics = ['s256Verifications', ...denials] as const;
	type Metric = (typeof metrics)[number];

	/** Authorized aggregate counts only. Replay enforcement belongs to the issuer. */
	export type OidcPkceChallengeReport = Readonly<Record<Metric, number>>;

	function snapshot(report: OidcPkceChallengeReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const counts = {} as Record<Metric, number>;
			for (const key of metrics) {
				// An earlier getter can remove a later field. Never fall back to its prototype.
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
		title: 'OIDC PKCE checks (RFC 7636)',
		s256Verifications: 'S256 verifications',
		plainDowngradeBlocks: 'Blocked downgrades to plain',
		malformedVerifierDenials: 'Rejected malformed verifiers',
		malformedChallengeDenials: 'Rejected malformed challenges',
		latchedReplayRejections: 'Rejections after replay lockout',
		quiet: 'No PKCE rejections reported.',
		warnings: {
			plainDowngradeBlocks: 'Downgrades to plain were blocked.',
			malformedVerifierDenials: 'Malformed verifiers were rejected.',
			malformedChallengeDenials: 'Malformed challenges were rejected.',
			latchedReplayRejections: 'A replay lockout blocked further attempts.'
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
			title: 'OIDC PKCE 检查（RFC 7636）',
			s256Verifications: 'S256 验证次数',
			plainDowngradeBlocks: '阻止降级为 plain 的次数',
			malformedVerifierDenials: '因验证码格式错误而拒绝的次数',
			malformedChallengeDenials: '因质询码格式错误而拒绝的次数',
			latchedReplayRejections: '重放锁定后拒绝的次数',
			quiet: '未报告因 PKCE 检查而被拒绝的请求。',
			warnings: {
				plainDowngradeBlocks: '已阻止降级为 plain。',
				malformedVerifierDenials: '已拒绝格式错误的验证码。',
				malformedChallengeDenials: '已拒绝格式错误的质询码。',
				latchedReplayRejections: '重放锁定已阻止后续尝试。'
			},
			unavailable: '暂时无法获取 PKCE 统计数据。',
			refresh: '刷新统计数据',
			pending: '正在刷新统计数据…',
			requested: '已请求刷新。',
			failed: '无法刷新统计数据。',
			retry: '请您稍后再试。'
		},
		de: {
			title: 'PKCE-Prüfungen für OIDC (RFC 7636)',
			s256Verifications: 'S256-Prüfungen',
			plainDowngradeBlocks: 'Blockierte Wechsel zu plain',
			malformedVerifierDenials: 'Abgelehnte fehlerhafte Verifier',
			malformedChallengeDenials: 'Abgelehnte fehlerhafte Challenges',
			latchedReplayRejections: 'Ablehnungen nach einer Replay-Sperre',
			quiet: 'Keine PKCE-Ablehnungen gemeldet.',
			warnings: {
				plainDowngradeBlocks: 'Wechsel zu plain wurden blockiert.',
				malformedVerifierDenials: 'Fehlerhafte Verifier wurden abgelehnt.',
				malformedChallengeDenials: 'Fehlerhafte Challenges wurden abgelehnt.',
				latchedReplayRejections: 'Eine Replay-Sperre hat weitere Versuche blockiert.'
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
		report: OidcPkceChallengeReport | null;
		onRefresh?: Refresh;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const view = $derived(snapshot(report));
	const warnings = $derived(denials.filter(key => view?.[key]).map(key => copy.warnings[key]));

	// Each report/callback pair has its own state, so late settlements cannot update a new scope.
	class RefreshAction {
		phase = $state<'pending' | 'requested' | 'failed'>();
		readonly run: Refresh;
		constructor(run: Refresh) {
			this.run = run;
		}
	}
	const action = $derived(view && typeof onRefresh === 'function' ? new RefreshAction(onRefresh) : null);
	const phase = $derived(action?.phase);
	const busy = $derived(phase === 'pending');
	const status = $derived.by(() => {
		const separator = $locale === "zh" ? "" : " ";
		if (!view) return copy.unavailable + separator + copy.retry;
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
		if (!current || busy) return;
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

<section class="oidc-pkce" lang={$locale} aria-labelledby="{uid}-title">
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
		<span class="pkce-dot" class:pkce-warning={!view || warnings.length > 0 || phase === 'failed'}
			aria-hidden="true"></span>{status}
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
	.oidc-pkce {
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
	.oidc-pkce :global(button.sj-btn) {
		min-width: var(--control-height);
		min-height: var(--control-height);
		height: auto;
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
	}
	.oidc-pkce :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.oidc-pkce :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.oidc-pkce :global(button.sj-btn) { border-color: var(--text-caption); }
		.oidc-pkce :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.oidc-pkce :global(button.sj-btn[aria-disabled='true']),
		.oidc-pkce :global(button.sj-btn[aria-disabled='true']:hover),
		.oidc-pkce :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .oidc-pkce :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.oidc-pkce, .oidc-pkce :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.oidc-pkce, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.pkce-dot { border: 1px solid CanvasText; }
		.oidc-pkce :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.oidc-pkce :global(button.sj-btn[aria-disabled='true']),
		.oidc-pkce :global(button.sj-btn[aria-disabled='true']:hover),
		.oidc-pkce :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .oidc-pkce :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
