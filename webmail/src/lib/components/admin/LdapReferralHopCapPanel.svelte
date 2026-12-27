<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = [
		['followedLdapsHops', null],
		['plaintextDowngradeBlocks', 'downgrade'],
		['ssrfHostDenials', 'ssrf'],
		['revokedBindLatches', 'revoked']
	] as const;

	/** Authorized referral totals only. Never include referral URLs, hosts or distinguished names. */
	export type LdapReferralHopCapReport = Readonly<Record<(typeof metrics)[number][0], number>>;

	function snapshot(report: LdapReferralHopCapReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const rows = [];
			for (const [key, warning] of metrics) {
				// A getter can remove a later field. Check ownership immediately before each read.
				if (!Object.hasOwn(report, key)) return null;
				const n = report[key];
				if (!Number.isSafeInteger(n) || n < 0) return null;
				rows.push({ key, count: n || 0, warning: n > 0 ? warning : null });
			}
			return rows;
		} catch {
			return null;
		}
	}

	const en = {
		title: 'LDAP referral hop limit',
		followedLdapsHops: 'LDAPS hops followed',
		plaintextDowngradeBlocks: 'Downgrades to plaintext blocked',
		ssrfHostDenials: 'Hosts denied by SSRF protection',
		revokedBindLatches: 'Revoked binds still blocked',
		downgrade: 'Downgrades to plaintext were blocked.',
		ssrf: 'SSRF protection denied referral hosts.',
		revoked: 'Revoked binds remain blocked.',
		clear: 'LDAPS referrals were followed without blocks or denials.',
		empty: 'No LDAP referral activity reported.',
		unavailable: 'LDAP referral counts are unavailable. Please try again later.',
		refresh: 'Refresh counts',
		pending: 'Refreshing counts…',
		requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'LDAP 转介跳数限制',
			followedLdapsHops: '已跟随的 LDAPS 转介跳数',
			plaintextDowngradeBlocks: '已阻止的明文降级次数',
			ssrfHostDenials: 'SSRF 防护拒绝访问目标主机的次数',
			revokedBindLatches: '仍被阻止的已撤销绑定数',
			downgrade: '已阻止降级为明文连接。',
			ssrf: 'SSRF 防护已拒绝访问转介目标主机。',
			revoked: '已撤销的绑定仍被阻止。',
			clear: '已跟随 LDAPS 转介，未报告阻止或拒绝事件。',
			empty: '暂无 LDAP 转介活动记录。',
			unavailable: '暂时无法获取 LDAP 转介统计信息。请您稍后再试。',
			refresh: '刷新统计',
			pending: '正在刷新统计…',
			requested: '已请求刷新。',
			failed: '无法刷新统计信息。请您重试。'
		},
		de: {
			title: 'Hop-Limit für LDAP-Verweise',
			followedLdapsHops: 'Ausgeführte LDAPS-Hops',
			plaintextDowngradeBlocks: 'Blockierte Wechsel zu Klartext',
			ssrfHostDenials: 'Durch SSRF-Schutz abgelehnte Hosts',
			revokedBindLatches: 'Weiterhin gesperrte widerrufene Bindungen',
			downgrade: 'Wechsel zu Klartext wurden blockiert.',
			ssrf: 'Der SSRF-Schutz hat Verweisziele abgelehnt.',
			revoked: 'Widerrufene Bindungen bleiben gesperrt.',
			clear: 'LDAPS-Verweise wurden ohne Sperren oder Ablehnungen verfolgt.',
			empty: 'Keine Aktivität für LDAP-Verweise gemeldet.',
			unavailable: 'Die Zahlen zu LDAP-Verweisen sind nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Zahlen aktualisieren',
			pending: 'Zahlen werden aktualisiert…',
			requested: 'Aktualisierung angefordert.',
			failed: 'Die Zahlen konnten nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace on scope or session changes. Pass null to withdraw counts and refresh. */
		report: LdapReferralHopCapReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const rows = $derived(snapshot(report));
	const warnings = $derived(rows?.flatMap(row => row.warning ? [copy[row.warning]] : []) ?? []);
	// A new report or handler retires any in-flight refresh, even if the same handler returns.
	const action = $derived.by(() => {
		if (!rows) return null;
		const run = onRefresh;
		return typeof run === 'function' ? { run } : null;
	});
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const status = $derived.by(() => {
		if (!rows) return copy.unavailable;
		const separator = $locale === "zh" ? "" : " ";
		const summary = warnings.join(separator) || (rows.some(row => row.count > 0) ? copy.clear : copy.empty);
		return phase ? summary + separator + copy[phase] : summary;
	});
	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	function format(n: number) {
		return numbers.format(n)
			.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '')
			.replaceAll("\u034f", "")
			.replace(/[\p{Zs}\p{Variation_Selector}\u115f\u1160\u3164\uffa0]/gu, '');
	}

	$effect.pre(() => {
		// Move focus while the withdrawn button is still connected.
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

<section class="ldap-referral-hop-cap" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-busy={busy} aria-disabled={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					{#if busy}
						<span class="refresh-icon" aria-hidden="true"><Spinner size={16} label={copy.pending} /></span>
					{:else}
						<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />
					{/if}
				{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true">
		<span class="status-dot" class:warning={!rows || warnings.length > 0 || phase === 'failed'} aria-hidden="true"></span>{status}
	</p>
	{#if rows}
		<dl>
			{#each rows as { key, count } (key)}
				<div>
					<dt>{copy[key]}</dt>
					<dd><bdi dir="auto">{format(count)}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.ldap-referral-hop-cap {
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
	.status-dot {
		display: inline-block;
		vertical-align: middle;
		margin-inline-end: var(--space-2);
		width: var(--space-2);
		height: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.status-dot.warning { background: var(--warning-solid); }
	dl {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(24ch, 100%), 1fr));
		gap: var(--space-3);
	}
	dl div { display: grid; grid-template-rows: 1fr auto; }
	dd {
		font-size: var(--text-lg);
		font-weight: var(--weight-semibold);
		font-variant-numeric: tabular-nums;
	}
	.refresh-icon { display: inline-flex; }
	.ldap-referral-hop-cap :global(button.sj-btn) {
		height: auto;
		min-width: var(--control-height);
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		box-shadow: none;
	}
	.ldap-referral-hop-cap :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.ldap-referral-hop-cap :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.ldap-referral-hop-cap :global(button.sj-btn) { border-color: var(--text-caption); }
		.ldap-referral-hop-cap :global(button.sj-btn:hover:not(:disabled, [aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.ldap-referral-hop-cap :global(button.sj-btn[aria-disabled='true']),
		.ldap-referral-hop-cap :global(button.sj-btn[aria-disabled='true']:hover),
		.ldap-referral-hop-cap :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .ldap-referral-hop-cap :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.ldap-referral-hop-cap, .ldap-referral-hop-cap :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.ldap-referral-hop-cap, p, dt { color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.ldap-referral-hop-cap :global(button.sj-btn:hover:not(:disabled, [aria-disabled='true'])) {
			border-color: Highlight;
		}
		.ldap-referral-hop-cap :global(button.sj-btn[aria-disabled='true']),
		.ldap-referral-hop-cap :global(button.sj-btn[aria-disabled='true']:hover),
		.ldap-referral-hop-cap :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .ldap-referral-hop-cap :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
