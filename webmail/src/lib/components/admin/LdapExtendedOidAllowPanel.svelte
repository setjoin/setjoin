<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const warningFields = ['unknownOidBlocks', 'rateCapDenials', 'revokedBindLatches'] as const;
	const fields = ['allowedOps', ...warningFields] as const;
	type Field = (typeof fields)[number];

	/** Authorized totals for one reporting window. Identifiers and bind details stay with the caller. */
	export type LdapExtendedOidAllowReport = Readonly<Record<Field, number>>;

	function snapshot(report: LdapExtendedOidAllowReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const counts = Object.create(null) as Record<Field, number>;
			for (const key of fields) {
				// A getter can remove a later own field. Never fall back to inherited data.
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
		title: 'LDAP extended operation OID allowlist',
		allowedOps: 'Allowed operations',
		unknownOidBlocks: 'Operations blocked for unknown OIDs',
		rateCapDenials: 'Operations denied by the rate limit',
		revokedBindLatches: 'Revoked binds still blocked',
		warnings: {
			unknownOidBlocks: 'Operations with unknown OIDs were blocked.',
			rateCapDenials: 'The rate limit blocked further operations.',
			revokedBindLatches: 'Revoked binds remain blocked.'
		},
		clear: 'Operations were allowed. No blocks or denials were reported.',
		empty: 'No operations or revoked binds were reported.',
		unavailable: 'LDAP extended operation counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'LDAP 扩展操作 OID 允许列表',
			allowedOps: '允许的操作次数',
			unknownOidBlocks: '因 OID 未知而被阻止的操作次数',
			rateCapDenials: '因达到速率上限而被拒绝的操作次数',
			revokedBindLatches: '仍被阻止的已撤销绑定数',
			warnings: {
				unknownOidBlocks: '已阻止使用未知 OID 的操作。',
				rateCapDenials: '已拒绝超出速率上限的操作。',
				revokedBindLatches: '已撤销的绑定仍被阻止。'
			},
			clear: '已有操作获准，暂无阻止或拒绝记录。',
			empty: '暂无扩展操作或绑定撤销记录。',
			unavailable: '暂时无法获取 LDAP 扩展操作统计数据。请您稍后再试。',
			refresh: '刷新统计数据', pending: '正在刷新统计数据…', requested: '已请求刷新。',
			failed: '无法刷新统计数据。请您重试。'
		},
		de: {
			title: 'OID-Zulassungsliste für erweiterte LDAP-Operationen',
			allowedOps: 'Zugelassene Operationen',
			unknownOidBlocks: 'Wegen unbekannter OIDs blockierte Operationen',
			rateCapDenials: 'Wegen des Ratenlimits abgelehnte Operationen',
			revokedBindLatches: 'Weiterhin gesperrte widerrufene Bindungen',
			warnings: {
				unknownOidBlocks: 'Operationen mit unbekannten OIDs wurden blockiert.',
				rateCapDenials: 'Das Ratenlimit hat weitere Operationen verhindert.',
				revokedBindLatches: 'Widerrufene Bindungen bleiben gesperrt.'
			},
			clear: 'Operationen wurden zugelassen. Es wurden keine Sperren oder Ablehnungen gemeldet.',
			empty: 'Keine Operationen oder widerrufenen Bindungen gemeldet.',
			unavailable: 'Die Statistik zu erweiterten LDAP-Operationen ist nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Zahlen aktualisieren', pending: 'Zahlen werden aktualisiert…', requested: 'Aktualisierung angefordert.',
			failed: 'Die Zahlen konnten nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace on scope or session change. Null withdraws both counts and refresh. */
		report: LdapExtendedOidAllowReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const counts = $derived(snapshot(report));
	const action = $derived.by(() => {
		if (!counts) return null;
		const run = onRefresh;
		return typeof run === 'function' ? { run } : null;
	});
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const warnings = $derived(warningFields.filter(key => counts?.[key]).map(key => copy.warnings[key]));
	const warning = $derived(!counts || warnings.length > 0 || phase === 'failed');
	const status = $derived.by(() => {
		if (!counts) return copy.unavailable;
		const notices = warnings.length ? warnings : [counts.allowedOps ? copy.clear : copy.empty];
		return (phase ? [...notices, copy[phase]] : notices).join($locale === "zh" ? "" : " ");
	});
	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	function format(n: number) {
		return numbers.format(n)
			.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "")
			.replace(/[\p{Zs}\p{Variation_Selector}\u115f\u1160\u3164\uffa0]/gu, '');
	}

	$effect.pre(() => {
		// Retire feedback with its inputs and move focus before removing the button.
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

<section class="ldap-extended-oid" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 bind:this={heading} id="{uid}-title" tabindex="-1">{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-busy={busy} aria-disabled={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					{#if busy}
						<span class="refresh-spinner" aria-hidden="true"><Spinner size={16} label={copy.pending} /></span>
					{:else}
						<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />
					{/if}
				{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true" class:warning>
		<span class="status-dot" aria-hidden="true"></span>{status}
	</p>
	{#if counts}
		<dl>
			{#each fields as key (key)}
				<div>
					<dt>{copy[key]}</dt>
					<dd><bdi dir="auto">{format(counts[key])}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.ldap-extended-oid {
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
	header, dl > div {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-1) var(--space-3);
	}
	h2, p, dl, dd { margin: 0; }
	h2 { font-size: var(--text-xl); }
	dt, p { color: var(--text-secondary); }
	dl {
		display: grid;
		gap: var(--space-2);
		padding-block-start: var(--space-3);
		border-block-start: 1px solid var(--border-default);
	}
	dd {
		margin-inline-start: auto;
		font-size: var(--text-lg);
		font-weight: var(--weight-semibold);
		font-variant-numeric: tabular-nums;
	}
	.status-dot {
		display: inline-block;
		vertical-align: middle;
		margin-inline-end: var(--space-2);
		width: var(--badge-dot-size);
		height: var(--badge-dot-size);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.warning .status-dot { background: var(--warning-solid); }
	.refresh-spinner { display: inline-flex; }
	.ldap-extended-oid :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		border-color: var(--border-active);
	}
	.ldap-extended-oid :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.ldap-extended-oid :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.ldap-extended-oid :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.ldap-extended-oid :global(button.sj-btn[aria-disabled='true']),
		.ldap-extended-oid :global(button.sj-btn[aria-disabled='true']:hover),
		.ldap-extended-oid :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .ldap-extended-oid :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.ldap-extended-oid, .ldap-extended-oid :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.ldap-extended-oid, dt, p { color: CanvasText; }
		dl { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.ldap-extended-oid :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.ldap-extended-oid :global(button.sj-btn[aria-disabled='true']),
		.ldap-extended-oid :global(button.sj-btn[aria-disabled='true']:hover),
		.ldap-extended-oid :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .ldap-extended-oid :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
