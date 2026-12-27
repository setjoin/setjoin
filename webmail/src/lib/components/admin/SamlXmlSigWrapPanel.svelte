<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const fields = [
		'verifiedAssertions', 'duplicateIdDenials', 'replayBlocks', 'revokedIdpLatches'
	] as const;
	type Field = (typeof fields)[number];

	/** Authorized aggregate counts for one scope. The server enforces IdP revocation. */
	export type SamlXmlSigWrapReport = Readonly<Record<Field, number>>;

	function snapshot(report: SamlXmlSigWrapReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const counts: Record<Field, number> = Object.create(null);
			for (const field of fields) {
				// An earlier getter may have removed a later field. Never read inherited data.
				if (!Object.hasOwn(report, field)) return null;
				const n = report[field];
				if (!Number.isSafeInteger(n) || n < 0) return null;
				counts[field] = n || 0;
			}
			return counts;
		} catch {
			return null;
		}
	}

	const en = {
		title: 'SAML 2.0 XML Signature Wrapping (XSW) protection',
		verifiedAssertions: 'Verified assertions',
		duplicateIdDenials: 'Denials for duplicate XML IDs',
		replayBlocks: 'Blocked replays',
		revokedIdpLatches: 'Revoked identity providers (IdPs) still blocked',
		clear: 'No duplicate IDs, replays or revoked identity providers reported.',
		duplicate: 'Messages with duplicate XML IDs were rejected.',
		replay: 'Replayed assertions were blocked.',
		revoked: 'Revoked identity providers remain blocked.',
		unavailable: 'The XSW report is unavailable. Please try again later.',
		refresh: 'Refresh report', pending: 'Refreshing report…', requested: 'Refresh requested.',
		failed: 'Could not refresh the report. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'SAML 2.0 XML 签名包装攻击（XSW）防护',
			verifiedAssertions: '已验证的断言数',
			duplicateIdDenials: '因 XML ID 重复而拒绝的次数',
			replayBlocks: '已拦截的重放次数',
			revokedIdpLatches: '仍被阻止的已撤销身份提供方（IdP）数量',
			clear: '未报告 XML ID 重复、断言重放或身份提供方被撤销的情况。',
			duplicate: '已拒绝包含重复 XML ID 的消息。',
			replay: '已拦截重放的断言。',
			revoked: '已撤销的身份提供方仍被阻止。',
			unavailable: 'XSW 报告暂不可用。请您稍后再试。',
			refresh: '刷新报告', pending: '正在刷新报告…', requested: '已请求刷新报告。',
			failed: '无法刷新报告。请您重试。'
		},
		de: {
			title: 'SAML 2.0 – Schutz vor XML Signature Wrapping (XSW)',
			verifiedAssertions: 'Verifizierte Assertions',
			duplicateIdDenials: 'Ablehnungen wegen doppelter XML-IDs',
			replayBlocks: 'Blockierte Wiederholungen',
			revokedIdpLatches: 'Weiterhin gesperrte Identitätsanbieter (IdPs) nach Widerruf',
			clear: 'Keine doppelten XML-IDs, Wiederholungen oder gesperrten Identitätsanbieter gemeldet.',
			duplicate: 'Nachrichten mit doppelten XML-IDs wurden abgewiesen.',
			replay: 'Erneut übermittelte Assertions wurden blockiert.',
			revoked: 'Identitätsanbieter bleiben nach dem Widerruf gesperrt.',
			unavailable: 'Der XSW-Bericht ist nicht verfügbar. Versuchen Sie es später erneut.',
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
		/** Replace on scope changes. Null withdraws both the report and its action. */
		report: SamlXmlSigWrapReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived({ ...messages[$locale], numbers: new Intl.NumberFormat(localeCode()) });
	const view = $derived(snapshot(report));
	const action = $derived(view && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const warnings = $derived(view ? [
		view.duplicateIdDenials > 0 && copy.duplicate,
		view.replayBlocks > 0 && copy.replay,
		view.revokedIdpLatches > 0 && copy.revoked
	].filter(Boolean) : [copy.unavailable]);
	const status = $derived([
		...(warnings.length ? warnings : [copy.clear]),
		phase && copy[phase]
	].filter(Boolean).join($locale === "zh" ? "" : " "));
	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	function format(n: number) {
		return copy.numbers.format(n)
			.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '')
			.replaceAll("\u034f", "")
			.replace(/[\u115f\u1160\u3164\uffa0]|[\ufe00-\ufe0f]|[\u{e0100}-\u{e01ef}]/gu, '');
	}

	$effect.pre(() => {
		// A new report or callback retires the previous request before the DOM changes.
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

<section class="saml-xsw" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-disabled={busy} aria-busy={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					{#if busy}
						<span class="xsw-spinner" aria-hidden="true"><Spinner size={16} label={copy.pending} /></span>
					{:else}
						<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />
					{/if}
				{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true">
		<span class="xsw-dot" aria-hidden="true"
			class:warning={warnings.length > 0 || phase === 'failed'}></span>{status}
	</p>
	{#if view}
		<dl>
			{#each fields as field (field)}
				<div><dt>{copy[field]}</dt><dd><bdi dir="auto">{format(view[field])}</bdi></dd></div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.saml-xsw {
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
	.xsw-dot {
		display: inline-block;
		vertical-align: middle;
		margin-inline-end: var(--space-2);
		width: var(--space-2);
		height: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.xsw-dot.warning { background: var(--warning-solid); }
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
	.xsw-spinner { display: inline-flex; }
	.saml-xsw :global(button.sj-btn) {
		height: auto;
		min-width: var(--control-height);
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
	}
	.saml-xsw :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.saml-xsw :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.saml-xsw :global(button.sj-btn) { border-color: var(--text-caption); }
		.saml-xsw :global(button.sj-btn:hover:not(:disabled, [aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.saml-xsw :global(button.sj-btn[aria-disabled='true']),
		.saml-xsw :global(button.sj-btn[aria-disabled='true']:hover),
		.saml-xsw :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .saml-xsw :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.saml-xsw, .saml-xsw :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.saml-xsw, p, dt { color: CanvasText; }
		.xsw-dot { border: 1px solid CanvasText; }
		.saml-xsw :global(button.sj-btn:hover:not(:disabled, [aria-disabled='true'])) {
			border-color: Highlight;
		}
		.saml-xsw :global(button.sj-btn[aria-disabled='true']),
		.saml-xsw :global(button.sj-btn[aria-disabled='true']:hover),
		.saml-xsw :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .saml-xsw :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
