<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const restrictions = ['scopeEscalationDenials', 'rotationBlocks', 'revokedKeyLatches'] as const;
	const fields = ['activeKeys', ...restrictions] as const;
	type Field = (typeof fields)[number];

	/** Authorized aggregate counts only. The server enforces scope limits and revocation. */
	export type AdminApiKeyScopeCapReport = Readonly<Record<Field, number>>;

	function snapshot(report: AdminApiKeyScopeCapReport | null) {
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
		title: 'Admin API key scope limits',
		activeKeys: 'Active keys',
		scopeEscalationDenials: 'Scope escalations denied',
		rotationBlocks: 'Rotations blocked',
		revokedKeyLatches: 'Revoked keys kept blocked',
		warnings: {
			scopeEscalationDenials: 'Requests for broader permissions were denied.',
			rotationBlocks: 'Key rotation was blocked.',
			revokedKeyLatches: 'Revoked keys remain blocked.'
		},
		clear: 'Active keys were reported with no denials or blocks.',
		empty: 'No active keys, denials or blocks were reported.',
		unavailable: 'Admin API key counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: '管理员 API 密钥权限范围限制',
			activeKeys: '有效密钥数',
			scopeEscalationDenials: '被拒绝的权限扩大请求数',
			rotationBlocks: '被阻止的密钥轮换次数',
			revokedKeyLatches: '持续停用的已撤销密钥数',
			warnings: {
				scopeEscalationDenials: '扩大权限范围的请求已被拒绝。',
				rotationBlocks: '密钥轮换已被阻止。',
				revokedKeyLatches: '已撤销的密钥仍无法使用。'
			},
			clear: '当前存在有效密钥，未报告拒绝或阻止记录。',
			empty: '暂无有效密钥，也没有拒绝或阻止记录。',
			unavailable: '暂时无法获取管理员 API 密钥统计数据。请您稍后再试。',
			refresh: '刷新统计数据', pending: '正在刷新统计数据…', requested: '已请求刷新。',
			failed: '无法刷新统计数据。请您重试。'
		},
		de: {
			title: 'Berechtigungsgrenzen für Admin-API-Schlüssel',
			activeKeys: 'Aktive Schlüssel',
			scopeEscalationDenials: 'Abgelehnte Rechteerweiterungen',
			rotationBlocks: 'Blockierte Schlüsselrotationen',
			revokedKeyLatches: 'Weiterhin gesperrte widerrufene Schlüssel',
			warnings: {
				scopeEscalationDenials: 'Anfragen nach erweiterten Berechtigungen wurden abgelehnt.',
				rotationBlocks: 'Die Schlüsselrotation wurde blockiert.',
				revokedKeyLatches: 'Widerrufene Schlüssel bleiben gesperrt.'
			},
			clear: 'Es wurden aktive Schlüssel ohne Ablehnungen oder Sperren gemeldet.',
			empty: 'Es wurden keine aktiven Schlüssel, Ablehnungen oder Sperren gemeldet.',
			unavailable: 'Die Statistik zu Admin-API-Schlüsseln ist nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Zahlen aktualisieren', pending: 'Zahlen werden aktualisiert…', requested: 'Aktualisierung angefordert.',
			failed: 'Die Zahlen konnten nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace on scope or session change. Null withdraws both counts and refresh. */
		report: AdminApiKeyScopeCapReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived({ ...messages[$locale], numbers: new Intl.NumberFormat(localeCode()) });
	const counts = $derived(snapshot(report));
	const action = $derived(counts && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const warnings = $derived(restrictions.filter(key => counts?.[key]).map(key => copy.warnings[key]));
	const warning = $derived(!counts || warnings.length > 0 || phase === 'failed');
	const status = $derived.by(() => {
		if (!counts) return copy.unavailable;
		const notices = warnings.length ? warnings : [counts.activeKeys ? copy.clear : copy.empty];
		return (phase ? [...notices, copy[phase]] : notices).join($locale === "zh" ? "" : " ");
	});
	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	function format(n: number) {
		return copy.numbers.format(n)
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

<section class="admin-api-key-scope-cap" lang={$locale} aria-labelledby="{uid}-title">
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
	.admin-api-key-scope-cap {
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
		font-size: var(--text-md);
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
	.admin-api-key-scope-cap :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		border-color: var(--border-active);
	}
	.admin-api-key-scope-cap :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.admin-api-key-scope-cap :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.admin-api-key-scope-cap :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.admin-api-key-scope-cap :global(button.sj-btn[aria-disabled='true']),
		.admin-api-key-scope-cap :global(button.sj-btn[aria-disabled='true']:hover),
		.admin-api-key-scope-cap :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .admin-api-key-scope-cap :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.admin-api-key-scope-cap, .admin-api-key-scope-cap :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.admin-api-key-scope-cap, dt, p { color: CanvasText; }
		dl { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.admin-api-key-scope-cap :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.admin-api-key-scope-cap :global(button.sj-btn[aria-disabled='true']),
		.admin-api-key-scope-cap :global(button.sj-btn[aria-disabled='true']:hover),
		.admin-api-key-scope-cap :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .admin-api-key-scope-cap :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
