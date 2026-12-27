<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = [
		'verifiedChains', 'weakKeyDenials', 'revocMissingRefusals', 'wipeFencedLatches'
	] as const;
	type Metric = (typeof metrics)[number];
	/** Server aggregates for one authorized scope. The server owns the wipe latches. */
	export type EasValidateCertCapSummary = Readonly<Record<Metric, number>>;

	function snapshot(summary: EasValidateCertCapSummary | null) {
		try {
			if (!summary || typeof summary !== 'object' || Array.isArray(summary)) return null;
			const rows: { key: Metric; count: number }[] = [];
			for (const key of metrics) {
				// An earlier getter may have removed a later own property.
				if (!Object.hasOwn(summary, key)) return null;
				const n = summary[key];
				if (!Number.isSafeInteger(n) || n < 0) return null;
				rows.push({ key, count: n || 0 });
			}
			return rows;
		} catch {
			return null;
		}
	}

	const en = {
		title: 'ActiveSync ValidateCert',
		verifiedChains: 'Verified certificate chains',
		weakKeyDenials: 'Denials for weak keys',
		revocMissingRefusals: 'Refusals for missing revocation data',
		wipeFencedLatches: 'Active remote wipe blocks',
		quiet: 'No certificate refusals or remote wipe blocks reported.',
		warnings: {
			weakKeyDenials: 'ValidateCert rejected certificates with weak keys.',
			revocMissingRefusals: 'ValidateCert refused requests because revocation data was missing.',
			wipeFencedLatches: 'Remote wipe blocks remain in effect.'
		},
		unavailable: 'ValidateCert counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Refresh failed. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'ActiveSync ValidateCert',
			verifiedChains: '通过验证的证书链数',
			weakKeyDenials: '因密钥强度不足而拒绝的请求数',
			revocMissingRefusals: '因缺少吊销信息而拒绝的请求数',
			wipeFencedLatches: '仍生效的远程擦除访问限制数',
			quiet: '暂无证书验证请求被拒绝的记录，也没有生效的远程擦除访问限制。',
			warnings: {
				weakKeyDenials: 'ValidateCert 已拒绝密钥强度不足的证书。',
				revocMissingRefusals: 'ValidateCert 因缺少证书吊销信息而拒绝了请求。',
				wipeFencedLatches: '远程擦除访问限制仍然生效。'
			},
			unavailable: '暂时无法获取 ValidateCert 统计信息。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新统计信息…', requested: '已请求刷新。',
			failed: '刷新失败。请您重试。'
		},
		de: {
			title: 'ActiveSync ValidateCert',
			verifiedChains: 'Verifizierte Zertifikatsketten',
			weakKeyDenials: 'Ablehnungen wegen schwacher Schlüssel',
			revocMissingRefusals: 'Ablehnungen wegen fehlender Sperrinformationen',
			wipeFencedLatches: 'Aktive Sperren durch Fernlöschung',
			quiet: 'Keine abgelehnten Zertifikate oder Sperren durch Fernlöschung gemeldet.',
			warnings: {
				weakKeyDenials: 'ValidateCert hat Zertifikate mit schwachen Schlüsseln abgelehnt.',
				revocMissingRefusals: 'ValidateCert hat Anfragen wegen fehlender Sperrinformationen abgelehnt.',
				wipeFencedLatches: 'Sperren durch Fernlöschung bleiben aktiv.'
			},
			unavailable: 'Die ValidateCert-Zahlen sind nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Zahlen aktualisieren', pending: 'Zahlen werden aktualisiert…', requested: 'Aktualisierung angefordert.',
			failed: 'Aktualisierung fehlgeschlagen. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';

	let { summary, onRefresh }: {
		/** Replace the authorized summary on scope changes. Null withdraws counts and refresh. */
		summary: EasValidateCertCapSummary | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const { copy, numbers } = $derived({
		copy: messages[$locale],
		numbers: new Intl.NumberFormat(localeCode())
	});
	const rows = $derived(snapshot(summary));
	const action = $derived.by(() => {
		if (!rows) return null;
		const run = onRefresh;
		return typeof run === 'function' ? { run } : null;
	});
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const warnings = $derived(rows?.flatMap(({ key, count }) =>
		key !== 'verifiedChains' && count > 0 ? [copy.warnings[key]] : []
	) ?? []);
	const status = $derived(rows ? [
		...(warnings.length ? warnings : [copy.quiet]),
		phase && copy[phase]
	].filter(Boolean).join($locale === "zh" ? "" : " ") : copy.unavailable);

	function format(n: number) {
		return numbers.format(n).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
	}

	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	$effect.pre(() => {
		// A new summary or callback retires the previous request before the button changes.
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

<section class="eas-validate-cert" lang={$locale} aria-labelledby="{uid}-title">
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
	<p id="{uid}-status" role="status" aria-atomic="true"
		class:warning={!rows || warnings.length > 0 || phase === 'failed'}>
		<span class="status-dot" aria-hidden="true"></span>{status}
	</p>
	{#if rows}
		<dl>
			{#each rows as row (row.key)}
				<div>
					<dt>{copy[row.key]}</dt>
					<dd><bdi dir="auto">{format(row.count)}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.eas-validate-cert {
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
		border-block-start: 1px solid var(--border-default);
		padding-block-start: var(--space-3);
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
	.refresh-spinner { display: inline-flex; flex: none; }
	.eas-validate-cert :global(button.sj-btn) {
		box-shadow: none;
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		white-space: normal;
		overflow-wrap: anywhere;
		padding-block: var(--space-1);
	}
	.eas-validate-cert :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.eas-validate-cert :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.eas-validate-cert :global(button.sj-btn) { border-color: var(--border-active); }
		.eas-validate-cert :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.eas-validate-cert :global(button.sj-btn[aria-disabled='true']),
		.eas-validate-cert :global(button.sj-btn[aria-disabled='true']:hover),
		.eas-validate-cert :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .eas-validate-cert :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.eas-validate-cert, .eas-validate-cert :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.eas-validate-cert, dt, p, .warning { color: CanvasText; }
		dl { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.eas-validate-cert :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.eas-validate-cert :global(button.sj-btn[aria-disabled='true']),
		.eas-validate-cert :global(button.sj-btn[aria-disabled='true']:hover),
		.eas-validate-cert :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .eas-validate-cert :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
