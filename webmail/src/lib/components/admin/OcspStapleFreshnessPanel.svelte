<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = [
		'freshStaples', 'expiredStaples', 'futureThisUpdateRefusals', 'missingMustStapleBlocks', 'latchedRevocations'
	] as const;

	/** Authorized aggregates. The verifier owns the freshness clock and per-certificate revocation latches. */
	export type OcspStapleFreshnessReport = Readonly<Record<(typeof metrics)[number], number>>;

	function snapshot(report: OcspStapleFreshnessReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)
				|| !metrics.every(key => Object.hasOwn(report, key))) return null;
			// Read each counter once. Do not enumerate certificate or responder metadata.
			const { freshStaples, expiredStaples, futureThisUpdateRefusals, missingMustStapleBlocks, latchedRevocations } = report;
			const counts = { freshStaples, expiredStaples, futureThisUpdateRefusals, missingMustStapleBlocks, latchedRevocations };
			return metrics.every(key => Number.isSafeInteger(counts[key]) && counts[key] >= 0) ? counts : null;
		} catch {
			return null;
		}
	}

	const en = {
		title: 'OCSP staple freshness',
		window: 'The freshness window starts at thisUpdate. The staple expires at nextUpdate.',
		freshStaples: 'Fresh staples',
		expiredStaples: 'Expired staples',
		futureThisUpdateRefusals: 'Staples refused because thisUpdate is in the future',
		missingMustStapleBlocks: 'Connections blocked by Must-Staple because the staple was missing',
		latchedRevocations: 'Revoked certificates still blocked',
		revoked: 'Revoked certificates stay blocked even after a fresh response.',
		missing: 'Must-Staple requires a stapled response. Please check the server configuration.',
		future: 'Please check the clock before retrying responses dated in the future.',
		expired: 'Please renew expired staples.',
		fresh: 'Freshness alone does not establish certificate validity.',
		empty: 'No OCSP activity reported.',
		unavailable: 'OCSP status is unavailable.',
		refresh: 'Refresh status', pending: 'Refreshing status…', requested: 'Refresh requested.',
		failed: 'Could not refresh the status.', retry: 'Please try again later.'
	};
	const messages = {
		en,
		zh: {
			title: 'OCSP 装订响应时效',
			window: '装订响应从 thisUpdate 起生效，到 nextUpdate 时即过期。',
			freshStaples: '时效窗口内的装订响应数',
			expiredStaples: '已过期的装订响应数',
			futureThisUpdateRefusals: '因 thisUpdate 晚于当前时间而被拒绝的响应数',
			missingMustStapleBlocks: '因缺少装订响应而被 Must-Staple 阻止的连接数',
			latchedRevocations: '持续被阻止的已吊销证书数',
			revoked: '即使收到仍在有效期内的新响应，已吊销的证书也会继续被阻止。',
			missing: 'Must-Staple 要求提供装订响应。请您检查服务器配置。',
			future: '响应时间晚于当前时间，请您先检查时钟再重试。',
			expired: '请您更新已过期的装订响应。',
			fresh: '响应在时效窗口内并不能证明证书有效。',
			empty: '暂无 OCSP 活动记录。',
			unavailable: '暂时无法获取 OCSP 状态。',
			refresh: '刷新状态', pending: '正在刷新状态…', requested: '已请求刷新。',
			failed: '无法刷新状态。', retry: '请您稍后再试。'
		},
		de: {
			title: 'Aktualität der OCSP-Staples',
			window: 'Eine angeheftete Antwort ist ab thisUpdate aktuell und läuft mit Erreichen von nextUpdate ab.',
			freshStaples: 'Aktuelle OCSP-Staples',
			expiredStaples: 'Abgelaufene OCSP-Staples',
			futureThisUpdateRefusals: 'Abgelehnte Antworten mit thisUpdate in der Zukunft',
			missingMustStapleBlocks: 'Durch Must-Staple wegen fehlender Antwort blockierte Verbindungen',
			latchedRevocations: 'Dauerhaft gesperrte widerrufene Zertifikate',
			revoked: 'Widerrufene Zertifikate bleiben auch nach einer aktuellen Antwort gesperrt.',
			missing: 'Must-Staple erfordert eine angeheftete Antwort. Prüfen Sie die Serverkonfiguration.',
			future: 'Prüfen Sie die Uhrzeit, bevor Sie Antworten mit einem zukünftigen Zeitstempel erneut prüfen.',
			expired: 'Erneuern Sie abgelaufene OCSP-Staples.',
			fresh: 'Eine aktuelle Antwort allein belegt die Gültigkeit des Zertifikats nicht.',
			empty: 'Keine OCSP-Aktivität gemeldet.',
			unavailable: 'Der OCSP-Status ist nicht verfügbar.',
			refresh: 'Status aktualisieren', pending: 'Status wird aktualisiert…', requested: 'Aktualisierung angefordert.',
			failed: 'Der Status konnte nicht aktualisiert werden.', retry: 'Versuchen Sie es später erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace on scope change. Null withdraws the counts and refresh action together. */
		report: OcspStapleFreshnessReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived({ ...messages[$locale], numbers: new Intl.NumberFormat(localeCode()) });
	const counts = $derived(snapshot(report));
	const action = $derived(counts && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const warning = $derived(counts && (
		(counts.latchedRevocations && copy.revoked) ||
		(counts.missingMustStapleBlocks && copy.missing) ||
		(counts.futureThisUpdateRefusals && copy.future) ||
		(counts.expiredStaples && copy.expired)
	));
	const status = $derived.by(() => {
		const space = $locale === "zh" ? "" : " ";
		if (!counts) return copy.unavailable + space + copy.retry;
		const summary = warning || (counts.freshStaples ? copy.fresh : copy.empty);
		return [summary, phase && copy[phase], phase === 'failed' && copy.retry].filter(Boolean).join(space);
	});

	function format(n: number) {
		return copy.numbers.format(n || 0).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
	}

	let header: HTMLElement;
	let heading: HTMLHeadingElement;
	$effect.pre(() => {
		// Retire old requests and move focus before the action leaves the DOM.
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
			if (action === current) phase = 'requested';
		} catch {
			if (action === current) phase = 'failed';
		}
	}
</script>

<section class="ocsp-staple" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 bind:this={heading} id="{uid}-title" tabindex="-1">{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-busy={busy} aria-disabled={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					{#if busy}
						<span class="ocsp-spinner" aria-hidden="true"><Spinner size={16} label={copy.pending} /></span>
					{:else}
						<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />
					{/if}
				{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true">
		<span class="ocsp-dot" class:warning={!counts || !!warning || phase === 'failed'}
			aria-hidden="true"></span>{status}
	</p>
	{#if counts}
		<p>{copy.window}</p>
		<dl>
			{#each metrics as key (key)}
				<div>
					<dt>{copy[key]}</dt>
					<dd><bdi dir="auto">{format(counts[key])}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.ocsp-staple {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		min-width: 0;
		gap: var(--space-3);
		padding: var(--space-4);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		background: var(--surface-card);
		color: var(--text-primary);
		font-size: var(--text-sm);
		overflow-wrap: anywhere;
	}
	header, dl div {
		display: flex;
		align-items: center;
		justify-content: space-between;
		flex-wrap: wrap;
		gap: var(--space-2);
	}
	h2, p, dl, dd { margin: 0; }
	h2 { font-size: var(--text-xl); }
	p, dt { color: var(--text-secondary); }
	[role="status"] { color: var(--text-primary); }
	.ocsp-dot {
		display: inline-block;
		vertical-align: middle;
		width: var(--badge-dot-size);
		height: var(--badge-dot-size);
		margin-inline-end: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.ocsp-dot.warning { background: var(--warning-solid); }
	dl div {
		align-items: baseline;
		padding-block: var(--space-2);
		border-block-start: 1px solid var(--border-default);
	}
	dd {
		margin-inline-start: auto;
		font-size: var(--text-lg);
		font-weight: var(--weight-semibold);
		font-variant-numeric: tabular-nums;
	}
	.ocsp-spinner { display: inline-flex; }
	.ocsp-staple :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
	}
	.ocsp-staple :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.ocsp-staple :global(button.sj-btn) {
			min-height: var(--touch-target-min);
			min-width: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.ocsp-staple :global(button.sj-btn) { border-color: var(--text-caption); }
		.ocsp-staple :global(button.sj-btn:hover:not([aria-disabled='true'])) { border-color: var(--text-primary); }
		.ocsp-staple :global(button.sj-btn[aria-disabled='true']),
		.ocsp-staple :global(button.sj-btn[aria-disabled='true']:hover),
		.ocsp-staple :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
		}
		h2:focus, .ocsp-staple :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.ocsp-staple, .ocsp-staple :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.ocsp-staple, p, dt, [role="status"] { color: CanvasText; }
		dl div { border-color: ButtonBorder; }
		.ocsp-dot { border: 1px solid CanvasText; }
		.ocsp-staple :global(button.sj-btn:hover:not([aria-disabled='true'])) { border-color: Highlight; }
		.ocsp-staple :global(button.sj-btn[aria-disabled='true']),
		.ocsp-staple :global(button.sj-btn[aria-disabled='true']:hover),
		.ocsp-staple :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .ocsp-staple :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
