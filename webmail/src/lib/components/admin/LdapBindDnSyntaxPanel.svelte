<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = [
		{ key: 'admittedBinds', warning: null },
		{ key: 'anonymousBindDenials', warning: 'anonymous' },
		{ key: 'escapeInjectionRefusals', warning: 'injection' },
		{ key: 'revokedConnectionLatches', warning: 'latched' }
	] as const;
	type Metric = (typeof metrics)[number];

	/** Authorized totals for one reporting window. No per-connection data. */
	export type LdapBindDnSyntaxReport = Readonly<Record<Metric['key'], number>>;

	function snapshot(report: LdapBindDnSyntaxReport | null) {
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
		title: 'LDAP bind DN syntax (RFC 4514)',
		admittedBinds: 'Admitted binds',
		anonymousBindDenials: 'Anonymous binds denied',
		escapeInjectionRefusals: 'Escape injection attempts refused',
		revokedConnectionLatches: 'Revoked connections still blocked',
		anonymous: 'Anonymous binds were denied.',
		injection: 'DN escape injection attempts were blocked.',
		latched: 'Revoked connections remain blocked.',
		clear: 'No bind denials, injection attempts or revoked connections reported.',
		unavailable: 'Bind counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'LDAP 绑定 DN 语法（RFC 4514）',
			admittedBinds: '已接受的绑定次数',
			anonymousBindDenials: '拒绝匿名绑定的次数',
			escapeInjectionRefusals: '阻止转义注入尝试的次数',
			revokedConnectionLatches: '仍被阻止的已撤销连接数',
			anonymous: '已拒绝匿名绑定。',
			injection: '已阻止 DN 转义注入尝试。',
			latched: '已撤销的连接仍被阻止。',
			clear: '未报告绑定被拒绝、注入尝试或连接被撤销的情况。',
			unavailable: '暂时无法获取绑定统计信息。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新统计…', requested: '已请求刷新统计信息。',
			failed: '无法刷新统计信息。请您重试。'
		},
		de: {
			title: 'Syntax des LDAP-Bind-DN (RFC 4514)',
			admittedBinds: 'Zugelassene Bindungen',
			anonymousBindDenials: 'Abgelehnte anonyme Bindungen',
			escapeInjectionRefusals: 'Blockierte Injektionsversuche über Escape-Sequenzen',
			revokedConnectionLatches: 'Weiterhin gesperrte widerrufene Verbindungen',
			anonymous: 'Anonyme Bindungen wurden abgelehnt.',
			injection: 'Injektionsversuche über DN-Escape-Sequenzen wurden blockiert.',
			latched: 'Widerrufene Verbindungen bleiben gesperrt.',
			clear: 'Keine abgelehnten Bindungen, Injektionsversuche oder widerrufenen Verbindungen gemeldet.',
			unavailable: 'Die LDAP-Bindungsstatistik ist nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Statistik aktualisieren', pending: 'Statistik wird aktualisiert…', requested: 'Aktualisierung angefordert.',
			failed: 'Die Statistik konnte nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace on scope or session changes. Pass null to withdraw the report and action. */
		report: LdapBindDnSyntaxReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived({ ...messages[$locale], numbers: new Intl.NumberFormat(localeCode()) });
	const view = $derived(snapshot(report));
	const action = $derived.by(() => {
		if (!view) return null;
		const run = onRefresh;
		return typeof run === 'function' ? { run } : null;
	});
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
		return copy.numbers.format(n).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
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

<section class="ldap-bind-dn" lang={$locale} aria-labelledby="{uid}-title">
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
		<span class="status-dot" class:warning={!view || view.warnings.length > 0 || phase === 'failed'} aria-hidden="true"></span>{status}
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
	.ldap-bind-dn {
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
		width: var(--space-2);
		height: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.status-dot.warning { background: var(--warning-solid); }
	.refresh-icon { display: inline-flex; }
	.ldap-bind-dn :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
	}
	.ldap-bind-dn :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.ldap-bind-dn :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.ldap-bind-dn :global(button.sj-btn) { border-color: var(--border-active); }
		.ldap-bind-dn :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.ldap-bind-dn :global(button.sj-btn[aria-disabled='true']),
		.ldap-bind-dn :global(button.sj-btn[aria-disabled='true']:hover),
		.ldap-bind-dn :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .ldap-bind-dn :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.ldap-bind-dn, .ldap-bind-dn :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.ldap-bind-dn, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.ldap-bind-dn :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.ldap-bind-dn :global(button.sj-btn[aria-disabled='true']),
		.ldap-bind-dn :global(button.sj-btn[aria-disabled='true']:hover),
		.ldap-bind-dn :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .ldap-bind-dn :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
