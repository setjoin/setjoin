<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const fields = [
		'recipientPinMatches', 'inResponseToMismatches', 'clockSkewDenials', 'latchedAssertionReplays'
	] as const;
	type Field = (typeof fields)[number];

	/** Authorized aggregate counts for one scope. The server owns the assertion replay latches. */
	export type SamlRecipientPinReport = Readonly<Record<Field, number>>;

	function snapshot(report: SamlRecipientPinReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const counts = {} as Record<Field, number>;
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
		title: 'SAML 2.0 recipient checks (SubjectConfirmationData)',
		recipientPinMatches: 'Recipient pin matches',
		inResponseToMismatches: 'InResponseTo mismatches',
		clockSkewDenials: 'Assertions denied for clock skew',
		latchedAssertionReplays: 'Replayed assertions that remain blocked',
		clear: 'No mismatches, clock skew denials or replays reported.',
		mismatch: 'Some InResponseTo values did not match the request.',
		skew: 'Some assertions were denied for clock skew.',
		replay: 'Replayed assertions remain blocked.',
		unavailable: 'The recipient report is unavailable. Please try again later.',
		refresh: 'Refresh report', pending: 'Refreshing report…', requested: 'Refresh requested.',
		failed: 'Could not refresh the report. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'SAML 2.0 接收方检查（SubjectConfirmationData）',
			recipientPinMatches: '接收方与预设值匹配的次数',
			inResponseToMismatches: 'InResponseTo 不匹配次数',
			clockSkewDenials: '因时钟偏差被拒绝的断言数',
			latchedAssertionReplays: '仍被阻止的重放断言数',
			clear: '未报告请求不匹配、因时钟偏差被拒绝或断言重放的情况。',
			mismatch: '部分 InResponseTo 值与请求不匹配。',
			skew: '部分断言因时钟偏差被拒绝。',
			replay: '重放的断言仍被阻止。',
			unavailable: '接收方报告暂不可用。请您稍后再试。',
			refresh: '刷新报告', pending: '正在刷新报告…', requested: '已请求刷新报告。',
			failed: '无法刷新报告。请您重试。'
		},
		de: {
			title: 'SAML 2.0 – Empfängerprüfung (SubjectConfirmationData)',
			recipientPinMatches: 'Übereinstimmungen mit dem festgelegten Empfänger',
			inResponseToMismatches: 'Abweichungen bei InResponseTo',
			clockSkewDenials: 'Wegen Zeitabweichung abgewiesene Assertions',
			latchedAssertionReplays: 'Weiterhin gesperrte, erneut verwendete Assertions',
			clear: 'Keine Abweichungen bei InResponseTo, Ablehnungen wegen Zeitabweichung oder Wiederholungen gemeldet.',
			mismatch: 'Einige InResponseTo-Werte passten nicht zur Anfrage.',
			skew: 'Einige Assertions wurden wegen Zeitabweichung abgewiesen.',
			replay: 'Erneut verwendete Assertions bleiben gesperrt.',
			unavailable: 'Der Empfängerbericht ist nicht verfügbar. Versuchen Sie es später erneut.',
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
		report: SamlRecipientPinReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived({ ...messages[$locale], numbers: new Intl.NumberFormat(localeCode()) });
	const view = $derived(snapshot(report));
	const action = $derived(view && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const warnings = $derived(view ? [
		view.inResponseToMismatches > 0 && copy.mismatch,
		view.clockSkewDenials > 0 && copy.skew,
		view.latchedAssertionReplays > 0 && copy.replay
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
			.replace(/[\u115f\u1160\u3164\uffa0]|[\ufe00-\ufe0f]|[\u{e0100}-\u{e0fff}]/gu, '');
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

<section class="saml-recipient" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-disabled={busy} aria-busy={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					{#if busy}
						<span class="recipient-spinner" aria-hidden="true"><Spinner size={16} label={copy.pending} /></span>
					{:else}
						<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />
					{/if}
				{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true">
		<span class="recipient-dot" aria-hidden="true"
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
	.saml-recipient {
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
	.recipient-dot {
		display: inline-block;
		vertical-align: middle;
		margin-inline-end: var(--space-2);
		width: var(--space-2);
		height: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.recipient-dot.warning { background: var(--warning-solid); }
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
	.recipient-spinner { display: inline-flex; }
	.saml-recipient :global(button.sj-btn) {
		height: auto;
		min-width: var(--control-height);
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
	}
	.saml-recipient :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.saml-recipient :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.saml-recipient :global(button.sj-btn) { border-color: var(--text-caption); }
		.saml-recipient :global(button.sj-btn:hover:not(:disabled, [aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.saml-recipient :global(button.sj-btn[aria-disabled='true']),
		.saml-recipient :global(button.sj-btn[aria-disabled='true']:hover),
		.saml-recipient :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .saml-recipient :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.saml-recipient, .saml-recipient :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.saml-recipient, p, dt { color: CanvasText; }
		.recipient-dot { border: 1px solid CanvasText; }
		.saml-recipient :global(button.sj-btn:hover:not(:disabled, [aria-disabled='true'])) {
			border-color: Highlight;
		}
		.saml-recipient :global(button.sj-btn[aria-disabled='true']),
		.saml-recipient :global(button.sj-btn[aria-disabled='true']:hover),
		.saml-recipient :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .saml-recipient :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
