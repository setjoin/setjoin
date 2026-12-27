<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = [
		{ key: 'verifiedLogouts', warning: null },
		{ key: 'uriMismatchDenials', warning: 'mismatch' },
		{ key: 'hintBindingBlocks', warning: 'binding' },
		{ key: 'revokedClientLatches', warning: 'latched' }
	] as const;
	type Metric = (typeof metrics)[number];

	/** Authorized aggregate counts only. The server owns URI pinning and client revocation. */
	export type OidcLogoutUriPinReport = Readonly<Record<Metric['key'], number>>;

	function snapshot(report: OidcLogoutUriPinReport | null) {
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
		title: 'OIDC RP-Initiated Logout URI pinning',
		verifiedLogouts: 'Verified logouts',
		uriMismatchDenials: 'Denials for mismatched redirect URIs',
		hintBindingBlocks: 'Blocks for invalid logout hint bindings',
		revokedClientLatches: 'Locks on revoked clients',
		mismatch: 'Redirect URIs did not match the registered values.',
		binding: 'Logout hint binding checks blocked requests.',
		latched: 'Revoked clients remain blocked.',
		clear: 'No redirect URI mismatches, hint binding blocks or client locks reported.',
		unavailable: 'The logout report is unavailable. Please try again later.',
		refresh: 'Refresh report', pending: 'Refreshing report…', requested: 'Refresh requested.',
		failed: 'Could not refresh the report. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'OIDC 依赖方发起的登出 URI 校验',
			verifiedLogouts: '已验证的登出次数',
			uriMismatchDenials: '因重定向 URI 不匹配而拒绝的次数',
			hintBindingBlocks: '因登出提示绑定无效而阻止的次数',
			revokedClientLatches: '已撤销且仍被锁定的客户端数',
			mismatch: '重定向 URI 与注册值不匹配。',
			binding: '登出提示绑定检查已阻止部分请求。',
			latched: '已撤销的客户端仍处于锁定状态。',
			clear: '未报告重定向 URI 不匹配、登出提示绑定检查失败或客户端锁定事件。',
			unavailable: '登出报告暂不可用。请您稍后再试。',
			refresh: '刷新报告', pending: '正在刷新报告…', requested: '已请求刷新报告。',
			failed: '无法刷新报告。请您重试。'
		},
		de: {
			title: 'URI-Prüfung bei der OIDC-Abmeldung durch die Anwendung',
			verifiedLogouts: 'Verifizierte Abmeldungen',
			uriMismatchDenials: 'Ablehnungen wegen abweichender Weiterleitungs-URIs',
			hintBindingBlocks: 'Blockierungen wegen ungültiger Bindung des Abmeldehinweises',
			revokedClientLatches: 'Sperren für widerrufene Clients',
			mismatch: 'Weiterleitungs-URIs wichen von den registrierten Werten ab.',
			binding: 'Die Bindungsprüfung der Abmeldehinweise hat Anfragen blockiert.',
			latched: 'Widerrufene Clients bleiben gesperrt.',
			clear: 'Keine abweichenden Weiterleitungs-URIs, ungültigen Bindungen oder Client-Sperren gemeldet.',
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
		report: OidcLogoutUriPinReport | null;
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
		return copy.numbers.format(n)
			.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '')
			.replaceAll("\u034f", "")
			.replace(/[\p{Zs}\p{Variation_Selector}\u115f\u1160\u3164\uffa0]/gu, '');
	}

	$effect.pre(() => {
		// Retire feedback with its report or callback, before removing a focused button.
		phase = undefined;
		if (!action && header?.querySelector('button') === document.activeElement) heading.focus();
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

<section class="oidc-logout-uri-pin" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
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
	.oidc-logout-uri-pin {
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
		grid-template-columns: repeat(auto-fit, minmax(min(22ch, 100%), 1fr));
		gap: var(--space-3);
	}
	dl div { display: grid; grid-template-rows: 1fr auto; }
	dd {
		font-size: var(--text-lg);
		font-weight: var(--weight-semibold);
		font-variant-numeric: tabular-nums;
	}
	.refresh-spinner { display: inline-flex; }
	.oidc-logout-uri-pin :global(button.sj-btn) {
		height: auto;
		min-width: var(--control-height);
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		box-shadow: none;
	}
	.oidc-logout-uri-pin :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.oidc-logout-uri-pin :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.oidc-logout-uri-pin :global(button.sj-btn) { border-color: var(--text-caption); }
		.oidc-logout-uri-pin :global(button.sj-btn:hover:not(:disabled, [aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.oidc-logout-uri-pin :global(button.sj-btn[aria-disabled='true']),
		.oidc-logout-uri-pin :global(button.sj-btn[aria-disabled='true']:hover),
		.oidc-logout-uri-pin :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .oidc-logout-uri-pin :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.oidc-logout-uri-pin, .oidc-logout-uri-pin :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.oidc-logout-uri-pin, p, dt { color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.oidc-logout-uri-pin :global(button.sj-btn:hover:not(:disabled, [aria-disabled='true'])) {
			border-color: Highlight;
		}
		.oidc-logout-uri-pin :global(button.sj-btn[aria-disabled='true']),
		.oidc-logout-uri-pin :global(button.sj-btn[aria-disabled='true']:hover),
		.oidc-logout-uri-pin :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .oidc-logout-uri-pin :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
