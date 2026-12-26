<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = [
		'plainDowngradeRejections', 's256MismatchRefusals', 'redirectUriMismatches', 'authCodeReplayLatches'
	] as const;

	/** Authorized counts only. The server owns single-use enforcement and replay latches. */
	export type OauthPkceBindingReport = Readonly<Record<(typeof metrics)[number], number>>;

	const en = {
		title: 'OAuth 2.1 PKCE checks',
		plainDowngradeRejections: 'Rejected downgrades to plain',
		s256MismatchRefusals: 'Exchanges refused for S256 mismatches',
		redirectUriMismatches: 'Redirect URI mismatches (redirect_uri)',
		authCodeReplayLatches: 'Authorization codes blocked after replay',
		quiet: 'No rejections or mismatches reported.',
		rejected: 'Some requests failed PKCE or redirect URI checks.',
		replay: 'Authorization codes are single-use. Replayed codes remain blocked.',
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
			title: 'OAuth 2.1 PKCE 检查',
			plainDowngradeRejections: '拒绝降级为 plain 的次数',
			s256MismatchRefusals: '因 S256 不匹配而拒绝兑换的次数',
			redirectUriMismatches: '重定向 URI（redirect_uri）不匹配次数',
			authCodeReplayLatches: '因重放而被阻止使用的授权码数',
			quiet: '未报告拒绝或不匹配的情况。',
			rejected: '部分请求未通过 PKCE 或重定向 URI 检查。',
			replay: '授权码只能使用一次。重放的授权码仍不可用。',
			unavailable: '暂时无法获取 PKCE 统计数据。',
			refresh: '刷新统计数据',
			pending: '正在刷新统计数据…',
			requested: '已请求刷新。',
			failed: '无法刷新统计数据。',
			retry: '请您稍后再试。'
		},
		de: {
			title: 'PKCE-Prüfungen für OAuth 2.1',
			plainDowngradeRejections: 'Abgelehnte Wechsel zu plain',
			s256MismatchRefusals: 'Wegen S256-Abweichungen abgelehnte Einlösungen',
			redirectUriMismatches: 'Abweichungen bei der Weiterleitungs-URI (redirect_uri)',
			authCodeReplayLatches: 'Nach Wiederverwendung gesperrte Autorisierungscodes',
			quiet: 'Keine Ablehnungen oder Abweichungen gemeldet.',
			rejected: 'Einige Anfragen scheiterten an der Prüfung von PKCE oder Weiterleitungs-URI.',
			replay: 'Autorisierungscodes gelten nur einmal. Erneut verwendete Codes bleiben gesperrt.',
			unavailable: 'Die PKCE-Zählerstände sind nicht verfügbar.',
			refresh: 'Zählerstände aktualisieren',
			pending: 'Zählerstände werden aktualisiert…',
			requested: 'Aktualisierung angefordert.',
			failed: 'Die Zählerstände konnten nicht aktualisiert werden.',
			retry: 'Versuchen Sie es später erneut.'
		}
	} satisfies Record<Locale, typeof en>;

	function snapshot(report: OauthPkceBindingReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			// Read each allowed field once, without enumerating any OAuth request data.
			if (!metrics.every(key => Object.hasOwn(report, key))) return null;
			const { plainDowngradeRejections, s256MismatchRefusals, redirectUriMismatches, authCodeReplayLatches } = report;
			const counts = { plainDowngradeRejections, s256MismatchRefusals, redirectUriMismatches, authCodeReplayLatches };
			return metrics.every(key => Number.isSafeInteger(counts[key]) && counts[key] >= 0)
				? counts : null;
		} catch {
			return null;
		}
	}
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace on scope changes. Null withdraws both the report and its refresh action. */
		report: OauthPkceBindingReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const view = $derived(snapshot(report));
	const rejected = $derived(Boolean(
		view?.plainDowngradeRejections || view?.s256MismatchRefusals || view?.redirectUriMismatches
	));
	const replay = $derived(Boolean(view?.authCodeReplayLatches));

	// Replacing either input retires the previous request, even if its callback is later restored.
	class Refresh {
		phase = $state<'pending' | 'requested' | 'failed'>();
	}
	const request = $derived(view && typeof onRefresh === 'function' ? new Refresh() : null);
	const phase = $derived(request?.phase);
	const busy = $derived(phase === 'pending');
	const status = $derived.by(() => {
		const separator = $locale === "zh" ? "" : " ";
		if (!view) return copy.unavailable + separator + copy.retry;
		return [
			!rejected && !replay && copy.quiet,
			rejected && copy.rejected,
			replay && copy.replay,
			phase && copy[phase],
			phase === 'failed' && copy.retry
		].filter(Boolean).join(separator);
	});

	function format(n: number) {
		return numbers.format(n || 0).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
	}

	let header: HTMLElement;
	let heading: HTMLHeadingElement;
	$effect.pre(() => {
		if (!request && header?.contains(document.activeElement)) heading.focus();
	});

	async function refresh() {
		const current = request;
		if (!current || busy || typeof onRefresh !== 'function') return;
		current.phase = 'pending';
		try {
			await onRefresh();
			current.phase = 'requested';
		} catch {
			current.phase = 'failed';
		}
	}
</script>

<section class="oauth-pkce" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if request}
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
		<span class="pkce-dot" class:pkce-warning={!view || rejected || replay || phase === 'failed'}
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
	.oauth-pkce {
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
	.oauth-pkce :global(button.sj-btn) {
		min-height: var(--control-height);
		height: auto;
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
	}
	.oauth-pkce :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.oauth-pkce :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.oauth-pkce :global(button.sj-btn) { border-color: var(--text-caption); }
		.oauth-pkce :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.oauth-pkce :global(button.sj-btn[aria-disabled='true']),
		.oauth-pkce :global(button.sj-btn[aria-disabled='true']:hover),
		.oauth-pkce :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .oauth-pkce :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.oauth-pkce, .oauth-pkce :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.oauth-pkce, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.pkce-dot { border: 1px solid CanvasText; }
		.oauth-pkce :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.oauth-pkce :global(button.sj-btn[aria-disabled='true']),
		.oauth-pkce :global(button.sj-btn[aria-disabled='true']:hover),
		.oauth-pkce :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .oauth-pkce :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
