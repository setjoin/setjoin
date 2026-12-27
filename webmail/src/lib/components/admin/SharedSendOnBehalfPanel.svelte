<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const guards = ['silentUpgradeDenials', 'crossTenantRefusals', 'legalHoldFences'] as const;
	const fields = ['attributedSends', ...guards] as const;
	type Field = (typeof fields)[number];

	/** Aggregate counts for one authorized scope. Counts are independent. */
	export type SharedSendOnBehalfReport = Readonly<Record<Field, number>>;

	function snapshot(report: SharedSendOnBehalfReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const counts: Record<Field, number> = Object.create(null);
			for (const field of fields) {
				// A preceding getter could have removed this own property.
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
		title: 'Delegated sending for shared mailboxes',
		attributedSends: 'Sends attributed to a delegate',
		silentUpgradeDenials: 'Silent upgrades to Send As denied',
		crossTenantRefusals: 'Cross-tenant sends refused',
		legalHoldFences: 'Legal hold restrictions',
		warnings: {
			silentUpgradeDenials: 'Automatic upgrades from Send on Behalf to Send As were blocked.',
			crossTenantRefusals: 'Sends across tenant boundaries were refused.',
			legalHoldFences: 'Legal holds restricted delegated sending.'
		},
		clear: 'No sending restrictions reported.',
		unavailable: 'Delegated sending counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', refreshing: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Refresh failed. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: '共享邮箱代理发送',
			attributedSends: '注明代理发件人的发送次数',
			silentUpgradeDenials: '拒绝自动提升为“以共享邮箱身份发送”的次数',
			crossTenantRefusals: '拒绝跨租户发送的次数',
			legalHoldFences: '因法律保留而受限的次数',
			warnings: {
				silentUpgradeDenials: '已阻止将“代表共享邮箱发送”权限自动提升为“以共享邮箱身份发送”权限。',
				crossTenantRefusals: '已拒绝跨租户发送请求。',
				legalHoldFences: '法律保留限制了代理发送。'
			},
			clear: '暂无发送受限记录。',
			unavailable: '暂时无法获取代理发送统计。请您稍后再试。',
			refresh: '刷新统计', refreshing: '正在刷新统计…', requested: '已请求刷新。',
			failed: '刷新失败。请您重试。'
		},
		de: {
			title: 'Senden in Vertretung für freigegebene Postfächer',
			attributedSends: 'Nachrichten mit ausgewiesener Vertretung',
			silentUpgradeDenials: 'Abgelehnte automatische Erweiterungen auf „Senden als“',
			crossTenantRefusals: 'Abgelehnte mandantenübergreifende Sendeversuche',
			legalHoldFences: 'Einschränkungen durch rechtliche Aufbewahrungspflichten',
			warnings: {
				silentUpgradeDenials: 'Automatische Erweiterungen von „Senden im Auftrag“ auf „Senden als“ wurden blockiert.',
				crossTenantRefusals: 'Mandantenübergreifende Sendeversuche wurden abgelehnt.',
				legalHoldFences: 'Rechtliche Aufbewahrungspflichten schränkten das Senden in Vertretung ein.'
			},
			clear: 'Keine Sendebeschränkungen gemeldet.',
			unavailable: 'Die Versandzahlen sind nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Zahlen aktualisieren', refreshing: 'Zahlen werden aktualisiert…',
			requested: 'Aktualisierung angefordert.',
			failed: 'Aktualisierung fehlgeschlagen. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace on scope changes. Null withdraws both counts and refresh. */
		report: SharedSendOnBehalfReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const { copy, numbers } = $derived({
		copy: messages[$locale],
		numbers: new Intl.NumberFormat(localeCode())
	});
	const view = $derived(snapshot(report));
	const action = $derived(view && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'refreshing' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'refreshing');
	const warnings = $derived(view ? guards.filter(key => view[key] > 0).map(key => copy.warnings[key]) : []);
	const status = $derived(view ? [
		...(warnings.length ? warnings : [copy.clear]),
		phase && copy[phase]
	].filter(Boolean).join($locale === "zh" ? "" : " ") : copy.unavailable);
	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	function format(n: number) {
		return numbers.format(n).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
	}

	$effect.pre(() => {
		// A new snapshot or callback retires the previous request and its feedback.
		phase = undefined;
		if (!action && header?.contains(document.activeElement)) heading.focus();
	});

	async function refresh() {
		const current = action;
		if (!current || busy) return;
		phase = 'refreshing';
		try {
			const { run } = current;
			await run();
			if (current === action) phase = 'requested';
		} catch {
			if (current === action) phase = 'failed';
		}
	}
</script>

<section class="shared-send-on-behalf" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-disabled={busy} aria-busy={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				<span class="refresh-icon" aria-hidden="true">
					{#if busy}
						<Spinner size={16} label={copy.refreshing} />
					{:else}
						<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />
					{/if}
				</span>
				{copy.refresh}
			</Button>
		{/if}
	</header>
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
	<p id="{uid}-status" role="status" aria-atomic="true"
		class:warning={!view || warnings.length > 0 || phase === 'failed'}>
		<span class="status-dot" aria-hidden="true"></span>{status}
	</p>
</section>

<style>
	.shared-send-on-behalf {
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
		align-items: center;
		flex-wrap: wrap;
		justify-content: space-between;
		gap: var(--space-2);
	}
	h2, dl, dd, p { margin: 0; }
	h2 { font-size: var(--text-xl); }
	dl {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 22ch), 1fr));
		gap: var(--space-3);
	}
	dl div { display: grid; align-content: space-between; min-width: 0; }
	dt, p { color: var(--text-secondary); }
	dd {
		font-size: var(--text-xl);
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
	.warning { color: var(--text-primary); font-weight: var(--weight-medium); }
	.warning .status-dot { background: var(--warning-solid); }
	.refresh-icon { display: inline-flex; flex: none; }
	.shared-send-on-behalf :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		white-space: normal;
		overflow-wrap: anywhere;
		padding-block: var(--space-1);
	}
	.shared-send-on-behalf :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.shared-send-on-behalf :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.shared-send-on-behalf :global(button.sj-btn) { border-color: var(--border-active); }
		.shared-send-on-behalf :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.shared-send-on-behalf :global(button.sj-btn[aria-disabled='true']),
		.shared-send-on-behalf :global(button.sj-btn[aria-disabled='true']:hover),
		.shared-send-on-behalf :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .shared-send-on-behalf :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.shared-send-on-behalf, .shared-send-on-behalf :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.shared-send-on-behalf, dt, p, .warning { color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.shared-send-on-behalf :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.shared-send-on-behalf :global(button.sj-btn[aria-disabled='true']),
		.shared-send-on-behalf :global(button.sj-btn[aria-disabled='true']:hover),
		.shared-send-on-behalf :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .shared-send-on-behalf :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
