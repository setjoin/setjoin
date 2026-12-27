<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const refusals = ['missingStapleRefusals', 'staleResponseBlocks', 'clockSkewDenials'] as const;
	const fields = [...refusals, 'latchedRevokedCertificates'] as const;
	type Field = (typeof fields)[number];

	/** Authorized totals for one scope. Only the server tracks revocation by certificate. */
	export type OcspMustStapleReport = Readonly<Record<Field, number>>;

	function snapshot(report: OcspMustStapleReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const counts = Object.create(null) as Record<Field, number>;
			for (const field of fields) {
				// An earlier getter can remove a later field. Never fall back to the prototype.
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
		title: 'OCSP Must-Staple (RFC 7633)',
		missingStapleRefusals: 'Refusals for missing OCSP staples',
		staleResponseBlocks: 'Blocks for stale responses',
		clockSkewDenials: 'Denials for clock skew',
		latchedRevokedCertificates: 'Revoked certificates still blocked',
		revoked: 'Revoked certificates remain blocked even if a later OCSP response reports a good status.',
		blocked: 'OCSP checks blocked some attempts.',
		empty: 'No refusals or revoked certificates reported.',
		unavailable: 'The OCSP report is unavailable.', later: 'Please try again later.',
		refresh: 'Refresh report', pending: 'Refreshing report…', requested: 'Refresh requested.',
		failed: 'Could not refresh the report.', retry: 'Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'OCSP 强制装订（RFC 7633）',
			missingStapleRefusals: '因缺少 OCSP 装订响应而拒绝的次数',
			staleResponseBlocks: '因响应过期而拦截的次数',
			clockSkewDenials: '因时钟偏差而拒绝的次数',
			latchedRevokedCertificates: '仍被阻止使用的已吊销证书数',
			revoked: '即使后续 OCSP 响应显示状态正常，已吊销的证书仍不可使用。',
			blocked: 'OCSP 检查已拒绝部分请求。',
			empty: '未报告拒绝记录或已吊销的证书。',
			unavailable: 'OCSP 报告暂不可用。', later: '请您稍后再试。',
			refresh: '刷新报告', pending: '正在刷新报告…', requested: '已请求刷新报告。',
			failed: '无法刷新报告。', retry: '请您重试。'
		},
		de: {
			title: 'OCSP Must-Staple (RFC 7633)',
			missingStapleRefusals: 'Ablehnungen wegen fehlender OCSP-Staples',
			staleResponseBlocks: 'Blockierungen wegen veralteter Antworten',
			clockSkewDenials: 'Ablehnungen wegen Zeitabweichungen',
			latchedRevokedCertificates: 'Weiterhin gesperrte widerrufene Zertifikate',
			revoked: 'Widerrufene Zertifikate bleiben gesperrt, auch wenn eine spätere OCSP-Antwort einen gültigen Status meldet.',
			blocked: 'Die OCSP-Prüfung hat einige Anfragen abgelehnt.',
			empty: 'Keine Ablehnungen oder widerrufenen Zertifikate gemeldet.',
			unavailable: 'Der OCSP-Bericht ist nicht verfügbar.', later: 'Versuchen Sie es später erneut.',
			refresh: 'Bericht aktualisieren', pending: 'Bericht wird aktualisiert…',
			requested: 'Aktualisierung angefordert.',
			failed: 'Der Bericht konnte nicht aktualisiert werden.', retry: 'Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace on scope or session changes. Null withdraws the report and refresh action. */
		report: OcspMustStapleReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const view = $derived(snapshot(report));
	const action = $derived(view && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const blocked = $derived(view && refusals.some(field => view[field] > 0));
	const status = $derived.by(() => {
		const space = $locale === "zh" ? "" : " ";
		if (!view) return copy.unavailable + space + copy.later;
		const summary = view.latchedRevokedCertificates ? copy.revoked : blocked ? copy.blocked : copy.empty;
		if (!phase) return summary;
		return summary + space + copy[phase] + (phase === 'failed' ? space + copy.retry : '');
	});
	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	function format(n: number) {
		return numbers.format(n).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
	}

	$effect.pre(() => {
		// Retire feedback on report or callback replacement, before removing a focused button.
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

<section class="ocsp-panel" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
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
		<span class="ocsp-dot" aria-hidden="true"
			class:warning={!view || blocked || phase === 'failed'}
			class:revoked={view && view.latchedRevokedCertificates > 0}></span>
		{status}
	</p>
	{#if view}
		<dl>
			{#each fields as field (field)}
				<div>
					<dt>{copy[field]}</dt>
					<dd><bdi dir="auto">{format(view[field])}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.ocsp-panel {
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
	.ocsp-dot {
		display: inline-block;
		vertical-align: middle;
		width: var(--badge-dot-size);
		height: var(--badge-dot-size);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.ocsp-dot.warning { background: var(--warning-solid); }
	.ocsp-dot.revoked { background: var(--danger-solid); }
	dl {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(22ch, 100%), 1fr));
		gap: var(--space-3);
		border-block-start: 1px solid var(--border-default);
		padding-block-start: var(--space-3);
	}
	dl div { display: grid; grid-template-rows: 1fr auto; gap: var(--space-1); }
	dd {
		font-size: var(--text-lg);
		font-weight: var(--weight-semibold);
		font-variant-numeric: tabular-nums;
	}
	.ocsp-spinner { display: inline-flex; }
	.ocsp-panel :global(button.sj-btn) {
		height: auto;
		min-width: var(--touch-target-min);
		min-height: var(--touch-target-min);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
	}
	.ocsp-panel :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (forced-colors: none) {
		.ocsp-panel :global(button.sj-btn) { border-color: var(--text-caption); }
		.ocsp-panel :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.ocsp-panel :global(button.sj-btn[aria-disabled='true']),
		.ocsp-panel :global(button.sj-btn[aria-disabled='true']:hover),
		.ocsp-panel :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .ocsp-panel :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.ocsp-panel, .ocsp-panel :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.ocsp-panel, p, dt { color: CanvasText; }
		dl { border-color: ButtonBorder; }
		.ocsp-dot { border: 1px solid CanvasText; }
		.ocsp-panel :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.ocsp-panel :global(button.sj-btn[aria-disabled='true']),
		.ocsp-panel :global(button.sj-btn[aria-disabled='true']:hover),
		.ocsp-panel :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .ocsp-panel :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
