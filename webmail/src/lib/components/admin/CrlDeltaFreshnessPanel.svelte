<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const lists = ['baseFreshness', 'deltaFreshness'] as const;
	const counters = ['crlNumberRollbackBlocks', 'expiredNextUpdateRefusals', 'latchedRevokedSerials'] as const;
	const states = ['fresh', 'expired', 'missing'] as const;

	/** Authorized server snapshot. Only the verifier evaluates freshness and latches revocations. */
	export type CrlDeltaFreshnessReport = Readonly<
		Record<(typeof lists)[number], (typeof states)[number]> &
		Record<(typeof counters)[number], number>
	>;

	function snapshot(report: CrlDeltaFreshnessReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			// Read each allowed field once. Never enumerate issuer or certificate metadata.
			if (![...lists, ...counters].every(key => Object.hasOwn(report, key))) return null;
			const { baseFreshness, deltaFreshness, crlNumberRollbackBlocks,
				expiredNextUpdateRefusals, latchedRevokedSerials } = report;
			const view = { baseFreshness, deltaFreshness, crlNumberRollbackBlocks,
				expiredNextUpdateRefusals, latchedRevokedSerials };
			if (!lists.every(key => states.includes(view[key]))) return null;
			return counters.every(key => Number.isSafeInteger(view[key]) && view[key] >= 0) ? view : null;
		} catch {
			return null;
		}
	}

	const en = {
		title: 'Certificate revocation lists (CRLs)',
		baseFreshness: 'Base CRL', deltaFreshness: 'Delta CRL',
		fresh: 'Fresh', expired: 'Expired', missing: 'Missing',
		crlNumberRollbackBlocks: 'Blocked crlNumber rollbacks',
		expiredNextUpdateRefusals: 'Refusals at or after nextUpdate',
		latchedRevokedSerials: 'Permanently revoked serial numbers',
		current: 'Both lists were fresh at the last check.',
		incomplete: 'At least one list was missing or expired at the last check.',
		revoked: 'Revoked serial numbers stay blocked even after a fresh update.',
		unavailable: 'CRL status is unavailable.', retry: 'Please try again later.',
		refresh: 'Refresh status', pending: 'Refreshing CRL status…',
		requested: 'Refresh requested.', failed: 'Could not refresh CRL status.'
	};
	const messages = {
		en,
		zh: {
			title: '证书吊销列表（CRL）',
			baseFreshness: '基础 CRL', deltaFreshness: '增量 CRL',
			fresh: '未过期', expired: '已过期', missing: '缺失',
			crlNumberRollbackBlocks: '已阻止的 crlNumber 回退次数',
			expiredNextUpdateRefusals: '达到或超过 nextUpdate 后的拒绝次数',
			latchedRevokedSerials: '已永久吊销的证书序列号数量',
			current: '上次检查时，两个列表均未过期。',
			incomplete: '上次检查时，至少有一个列表缺失或已过期。',
			revoked: '即使列表已更新，已吊销的证书序列号仍会被阻止。',
			unavailable: '暂时无法获取 CRL 状态。', retry: '请您稍后再试。',
			refresh: '刷新状态', pending: '正在刷新 CRL 状态…',
			requested: '已请求刷新。', failed: '无法刷新 CRL 状态。'
		},
		de: {
			title: 'Zertifikatssperrlisten (CRLs)',
			baseFreshness: 'Basis-CRL', deltaFreshness: 'Delta-CRL',
			fresh: 'Aktuell', expired: 'Abgelaufen', missing: 'Fehlt',
			crlNumberRollbackBlocks: 'Blockierte Rücksetzungen der crlNumber',
			expiredNextUpdateRefusals: 'Ablehnungen ab dem Zeitpunkt nextUpdate',
			latchedRevokedSerials: 'Dauerhaft gesperrte Seriennummern',
			current: 'Bei der letzten Prüfung waren beide Listen aktuell.',
			incomplete: 'Bei der letzten Prüfung fehlte mindestens eine Liste oder war abgelaufen.',
			revoked: 'Gesperrte Seriennummern bleiben auch nach einer Aktualisierung gesperrt.',
			unavailable: 'Der CRL-Status ist nicht verfügbar.', retry: 'Versuchen Sie es später erneut.',
			refresh: 'Status aktualisieren', pending: 'CRL-Status wird aktualisiert…',
			requested: 'Aktualisierung angefordert.', failed: 'Der CRL-Status konnte nicht aktualisiert werden.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace on scope changes. Null withdraws both the report and its action. */
		report: CrlDeltaFreshnessReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const view = $derived(snapshot(report));
	const fresh = $derived(view && lists.every(key => view[key] === 'fresh'));
	const action = $derived(view && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const status = $derived.by(() => {
		const separator = $locale === "zh" ? "" : " ";
		if (!view) return copy.unavailable + separator + copy.retry;
		return [
			fresh ? copy.current : copy.incomplete,
			view.latchedRevokedSerials > 0 && copy.revoked,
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
		// Feedback belongs to one report and callback, across locale switches.
		phase = undefined;
		if (!action && header?.contains(document.activeElement)) heading.focus();
	});

	async function refresh() {
		const current = action;
		if (!current || busy) return;
		phase = 'pending';
		try {
			await current.run();
			if (action === current) phase = 'requested';
		} catch {
			if (action === current) phase = 'failed';
		}
	}
</script>

<section class="crl-delta" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 bind:this={heading} id="{uid}-title" tabindex="-1">{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-busy={busy} aria-disabled={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					{#if busy}
						<span class="crl-spinner" aria-hidden="true"><Spinner size={16} label={copy.pending} /></span>
					{:else}
						<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />
					{/if}
				{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true">
		<span class="crl-dot" class:crl-warning={!fresh || view?.latchedRevokedSerials || phase === 'failed'}
			aria-hidden="true"></span>{status}
	</p>
	{#if view}
		<dl>
			{#each lists as key (key)}
				<div>
					<dt>{copy[key]}</dt>
					<dd>{copy[view[key]]}</dd>
				</div>
			{/each}
			{#each counters as key (key)}
				<div>
					<dt>{copy[key]}</dt>
					<dd><bdi dir="auto">{format(view[key])}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.crl-delta {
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
	.crl-spinner { display: inline-flex; }
	.crl-dot {
		display: inline-block;
		vertical-align: middle;
		width: var(--space-2);
		height: var(--space-2);
		margin-inline-end: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.crl-warning { background: var(--warning-solid); }
	.crl-delta :global(button.sj-btn) {
		min-height: var(--control-height);
		height: auto;
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
	}
	.crl-delta :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.crl-delta :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.crl-delta :global(button.sj-btn) { border-color: var(--text-caption); }
		.crl-delta :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.crl-delta :global(button.sj-btn[aria-disabled='true']),
		.crl-delta :global(button.sj-btn[aria-disabled='true']:hover),
		.crl-delta :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .crl-delta :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.crl-delta, .crl-delta :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.crl-delta, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.crl-dot { border: 1px solid CanvasText; }
		.crl-delta :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.crl-delta :global(button.sj-btn[aria-disabled='true']),
		.crl-delta :global(button.sj-btn[aria-disabled='true']:hover),
		.crl-delta :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .crl-delta :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
