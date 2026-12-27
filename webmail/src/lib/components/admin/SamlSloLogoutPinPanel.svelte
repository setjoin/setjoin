<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = [
		{ key: 'verifiedLogouts', warning: null },
		{ key: 'crossSpDenials', warning: 'crossSp' },
		{ key: 'replayIdRefusals', warning: 'replay' },
		{ key: 'revokedSessionLatches', warning: 'latched' }
	] as const;
	type Metric = (typeof metrics)[number];

	/** Authorized SLO totals for one scope. The server owns session revocation. */
	export type SamlSloLogoutPinReport = Readonly<Record<Metric['key'], number>>;

	function snapshot(report: SamlSloLogoutPinReport | null) {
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
		title: 'SAML 2.0 Single Logout (SLO)',
		verifiedLogouts: 'Verified logouts',
		crossSpDenials: 'Cross-SP logouts denied',
		replayIdRefusals: 'Replayed message IDs refused',
		revokedSessionLatches: 'Revoked sessions still blocked',
		crossSp: 'Logout attempts across service providers were denied.',
		replay: 'Messages with reused IDs were refused.',
		latched: 'Revoked sessions remain blocked.',
		clear: 'No cross-SP denials, replay refusals or revoked sessions reported.',
		unavailable: 'The logout report is unavailable. Please try again later.',
		refresh: 'Refresh report', pending: 'Refreshing report…', requested: 'Refresh requested.',
		failed: 'Could not refresh the report. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'SAML 2.0 单点登出（SLO）',
			verifiedLogouts: '已验证的登出次数',
			crossSpDenials: '被拒绝的跨服务提供商登出次数',
			replayIdRefusals: '因消息 ID 重复而被拒绝的次数',
			revokedSessionLatches: '仍被阻止的已撤销会话数',
			crossSp: '已拒绝跨服务提供商的登出请求。',
			replay: '已拒绝使用重复 ID 的消息。',
			latched: '已撤销的会话仍被阻止。',
			clear: '未报告跨服务提供商登出被拒绝、消息重放被拒绝或会话被撤销的情况。',
			unavailable: '登出报告暂不可用。请您稍后再试。',
			refresh: '刷新报告', pending: '正在刷新报告…', requested: '已请求刷新报告。',
			failed: '无法刷新报告。请您重试。'
		},
		de: {
			title: 'SAML 2.0 Single Logout (SLO)',
			verifiedLogouts: 'Verifizierte Abmeldungen',
			crossSpDenials: 'Abgelehnte anbieterübergreifende Abmeldungen',
			replayIdRefusals: 'Abgelehnte Nachrichten mit mehrfach verwendeten IDs',
			revokedSessionLatches: 'Weiterhin gesperrte widerrufene Sitzungen',
			crossSp: 'Anbieterübergreifende Abmeldungen wurden abgelehnt.',
			replay: 'Nachrichten mit erneut verwendeten IDs wurden abgewiesen.',
			latched: 'Widerrufene Sitzungen bleiben gesperrt.',
			clear: 'Keine abgelehnten anbieterübergreifenden Abmeldungen, abgewiesenen Wiederholungen oder widerrufenen Sitzungen gemeldet.',
			unavailable: 'Der Abmeldebericht ist nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Bericht aktualisieren', pending: 'Bericht wird aktualisiert…',
			requested: 'Aktualisierung angefordert.',
			failed: 'Der Bericht konnte nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace on scope or session changes. Pass null to withdraw the report and action. */
		report: SamlSloLogoutPinReport | null;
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
			.replace(/[\p{Zs}\u115f\u1160\u3164\uffa0]|[\ufe00-\ufe0f]|[\u{e0100}-\u{e0fff}]/gu, '');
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

<section class="saml-slo-pin" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-busy={busy} aria-disabled={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					{#if busy}
						<span class="slo-pin-spinner" aria-hidden="true"><Spinner size={16} label={copy.pending} /></span>
					{:else}
						<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />
					{/if}
				{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true">
		<span class="slo-pin-dot" class:warning={!view || view.warnings.length > 0 || phase === 'failed'} aria-hidden="true"></span>{status}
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
	.saml-slo-pin {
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
	header {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-2);
	}
	h2, p, dl, dd { margin: 0; }
	h2 { font-size: var(--text-xl); }
	p, dt { color: var(--text-secondary); }
	.slo-pin-dot {
		display: inline-block;
		vertical-align: middle;
		margin-inline-end: var(--space-2);
		width: var(--space-2);
		height: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.slo-pin-dot.warning { background: var(--warning-solid); }
	dl {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(22ch, 100%), 1fr));
		gap: var(--space-3);
	}
	dl div { display: grid; grid-template-rows: 1fr auto; }
	dd {
		font-size: var(--text-lg);
		font-weight: var(--weight-semibold);
		font-variant-numeric: tabular-nums;
	}
	.slo-pin-spinner { display: inline-flex; }
	.saml-slo-pin :global(button.sj-btn) {
		height: auto;
		min-width: var(--control-height);
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
	}
	.saml-slo-pin :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.saml-slo-pin :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.saml-slo-pin :global(button.sj-btn) { border-color: var(--text-caption); }
		.saml-slo-pin :global(button.sj-btn:hover:not(:disabled, [aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.saml-slo-pin :global(button.sj-btn[aria-disabled='true']),
		.saml-slo-pin :global(button.sj-btn[aria-disabled='true']:hover),
		.saml-slo-pin :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .saml-slo-pin :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.saml-slo-pin, .saml-slo-pin :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.saml-slo-pin, p, dt { color: CanvasText; }
		.slo-pin-dot { border: 1px solid CanvasText; }
		.saml-slo-pin :global(button.sj-btn:hover:not(:disabled, [aria-disabled='true'])) {
			border-color: Highlight;
		}
		.saml-slo-pin :global(button.sj-btn[aria-disabled='true']),
		.saml-slo-pin :global(button.sj-btn[aria-disabled='true']:hover),
		.saml-slo-pin :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .saml-slo-pin :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
