<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const fields = ['confirmedEnrollments', 'entropyFloorRefusals', 'stepUpDenials', 'revokedSeedLatches'] as const;
	type Field = (typeof fields)[number];

	/** Aggregate counts for one authorized scope. Revocation latches count permanently blocked seeds. */
	export type TotpSeedProvisionReport = Readonly<Record<Field, number>>;

	function snapshot(report: TotpSeedProvisionReport | null): TotpSeedProvisionReport | null {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const counts: Record<Field, number> = Object.create(null);
			for (const field of fields) {
				// An earlier getter can delete a later field and expose a prototype value.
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
		title: 'TOTP seed provisioning',
		confirmedEnrollments: 'Confirmed enrollments',
		entropyFloorRefusals: 'Refusals for insufficient entropy',
		stepUpDenials: 'Step-up denials',
		revokedSeedLatches: 'Permanently revoked seeds',
		entropy: 'Some seeds were rejected for insufficient entropy.',
		denied: 'Step-up verification blocked some enrollments.',
		revoked: 'Revoked seeds remain permanently blocked.',
		clear: 'No refusals, denials or revoked seeds reported.',
		empty: 'No TOTP enrollment activity reported.',
		unavailable: 'TOTP enrollment counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'TOTP 密钥配置',
			confirmedEnrollments: '已确认的注册次数',
			entropyFloorRefusals: '因熵不足而拒绝的次数',
			stepUpDenials: '加强验证拒绝次数',
			revokedSeedLatches: '永久撤销的密钥数',
			entropy: '部分密钥因未达到最低熵要求而被拒绝。',
			denied: '部分注册请求未通过加强验证。',
			revoked: '已撤销的密钥永久停用。',
			clear: '暂无拒绝注册或撤销密钥的记录。',
			empty: '暂无 TOTP 注册记录。',
			unavailable: '暂时无法获取 TOTP 注册统计数据。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新统计…', requested: '已请求刷新。',
			failed: '无法刷新统计数据。请您重试。'
		},
		de: {
			title: 'Bereitstellung von TOTP-Schlüsseln',
			confirmedEnrollments: 'Bestätigte Registrierungen',
			entropyFloorRefusals: 'Ablehnungen wegen zu geringer Entropie',
			stepUpDenials: 'Ablehnungen bei der Step-up-Authentifizierung',
			revokedSeedLatches: 'Dauerhaft widerrufene Schlüssel',
			entropy: 'Einige Schlüssel wurden wegen zu geringer Entropie abgelehnt.',
			denied: 'Die Step-up-Authentifizierung hat einige Registrierungen blockiert.',
			revoked: 'Widerrufene Schlüssel bleiben dauerhaft gesperrt.',
			clear: 'Keine Ablehnungen oder widerrufenen Schlüssel gemeldet.',
			empty: 'Keine Aktivität bei der TOTP-Registrierung gemeldet.',
			unavailable: 'Die TOTP-Registrierungsstatistik ist nicht verfügbar. Versuchen Sie es später erneut.',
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
		/** Replace on scope or session changes. Null withdraws both counts and refresh. */
		report: TotpSeedProvisionReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived({ ...messages[$locale], numbers: new Intl.NumberFormat(localeCode()) });
	const counts = $derived(snapshot(report));
	const action = $derived(counts && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const warnings = $derived.by(() => {
		if (!counts) return [copy.unavailable];
		const notices: string[] = [];
		if (counts.entropyFloorRefusals) notices.push(copy.entropy);
		if (counts.stepUpDenials) notices.push(copy.denied);
		if (counts.revokedSeedLatches) notices.push(copy.revoked);
		return notices;
	});
	const status = $derived.by(() => {
		const parts = warnings.length ? [...warnings] : [counts?.confirmedEnrollments ? copy.clear : copy.empty];
		if (phase && counts) parts.push(copy[phase]);
		return parts.join($locale === "zh" ? "" : " ");
	});

	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	function format(n: number) {
		return copy.numbers.format(n).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
	}

	$effect.pre(() => {
		// Retire feedback on report or handler replacement, before a focused button disappears.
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

<section class="totp-seed" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-busy={busy} aria-disabled={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					{#if busy}
						<span class="spinner" aria-hidden="true"><Spinner size={16} label={copy.pending} /></span>
					{:else}
						<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />
					{/if}
				{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true"
		class:warning={warnings.length > 0 || phase === 'failed'}>
		<span class="dot" aria-hidden="true"></span>{status}
	</p>
	{#if counts}
		<dl>
			{#each fields as field (field)}
				<div>
					<dt>{copy[field]}</dt>
					<dd><bdi dir="auto">{format(counts[field])}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.totp-seed {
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
	.spinner { display: inline-flex; }
	.dot {
		display: inline-block;
		vertical-align: middle;
		width: var(--space-2);
		height: var(--space-2);
		margin-inline-end: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.warning { color: var(--text-primary); font-weight: var(--weight-medium); }
	.warning .dot { background: var(--warning-solid); }
	dl {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 19ch), 1fr));
		gap: var(--space-3);
		padding-block-start: var(--space-3);
		border-block-start: 1px solid var(--border-default);
	}
	dl div { display: grid; min-width: 0; align-content: space-between; gap: var(--space-1); }
	dd {
		font-variant-numeric: tabular-nums;
		font-weight: var(--weight-semibold);
		font-size: var(--text-xl);
	}
	.totp-seed :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		border-color: var(--text-caption);
	}
	.totp-seed :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.totp-seed :global(button.sj-btn) {
			min-height: var(--touch-target-min);
			min-width: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.totp-seed :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.totp-seed :global(button.sj-btn[aria-disabled='true']),
		.totp-seed :global(button.sj-btn[aria-disabled='true']:hover),
		.totp-seed :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .totp-seed :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.totp-seed, .totp-seed :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.totp-seed, p, dt, .warning { color: CanvasText; }
		dl { border-color: CanvasText; }
		.dot { border: 1px solid CanvasText; }
		.totp-seed :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.totp-seed :global(button.sj-btn[aria-disabled='true']),
		.totp-seed :global(button.sj-btn[aria-disabled='true']:hover),
		.totp-seed :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .totp-seed :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
