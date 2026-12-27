<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const fields = [
		'verifiedAssertions', 'uvMissingDenials', 'syncedKeyBlocks', 'compromisedUserLatches'
	] as const;
	type Field = (typeof fields)[number];

	/** Totals for one authorized scope. The first three measure attempts, the last measures accounts. */
	export type PasskeyUvRequiredSummary = Readonly<Record<Field, number>>;

	function snapshot(summary: PasskeyUvRequiredSummary | null) {
		try {
			if (!summary || typeof summary !== 'object' || Array.isArray(summary)) return null;
			const counts: Record<Field, number> = Object.create(null);
			for (const field of fields) {
				// Reading one getter can delete a later field and expose an inherited value.
				if (!Object.hasOwn(summary, field)) return null;
				const n = summary[field];
				if (!Number.isSafeInteger(n) || n < 0) return null;
				counts[field] = n || 0;
			}
			return counts;
		} catch {
			return null;
		}
	}

	const en = {
		title: 'Passkey checks (UP/UV)',
		verifiedAssertions: 'Verified assertions with user presence (UP) and user verification (UV)',
		uvMissingDenials: 'Assertions denied for missing UV',
		syncedKeyBlocks: 'Blocked sign-ins with synced passkeys',
		compromisedUserLatches: 'Accounts flagged as compromised',
		empty: 'No passkey activity or compromised accounts reported.',
		clear: 'No denials, blocked sign-ins or compromised accounts reported.',
		missing: 'Some assertions lacked user verification and were denied.',
		synced: 'Sign-ins with synced passkeys were blocked.',
		compromised: 'Passkey sign-in remains blocked for compromised accounts.',
		unavailable: 'Passkey counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: '通行密钥检查（UP/UV）',
			verifiedAssertions: '通过用户在场（UP）和用户验证（UV）检查的断言数',
			uvMissingDenials: '因缺少用户验证而被拒绝的断言数',
			syncedKeyBlocks: '使用同步通行密钥登录被拦截的次数',
			compromisedUserLatches: '标记为已失陷的账户数',
			empty: '暂无通行密钥活动或账户失陷记录。',
			clear: '暂无断言被拒绝、登录被拦截或账户失陷的记录。',
			missing: '部分断言因缺少用户验证而被拒绝。',
			synced: '使用同步通行密钥的登录请求已被拦截。',
			compromised: '已失陷的账户仍无法使用通行密钥登录。',
			unavailable: '暂时无法获取通行密钥统计数据。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新统计…', requested: '已请求刷新。',
			failed: '无法刷新统计数据。请您重试。'
		},
		de: {
			title: 'Passkey-Prüfungen (UP/UV)',
			verifiedAssertions: 'Assertions mit bestätigter Benutzeranwesenheit (UP) und Benutzerverifizierung (UV)',
			uvMissingDenials: 'Wegen fehlender Benutzerverifizierung abgelehnte Assertions',
			syncedKeyBlocks: 'Blockierte Anmeldungen mit synchronisierten Passkeys',
			compromisedUserLatches: 'Als kompromittiert markierte Konten',
			empty: 'Keine Passkey-Aktivitäten oder kompromittierten Konten gemeldet.',
			clear: 'Keine Ablehnungen, blockierten Anmeldungen oder kompromittierten Konten gemeldet.',
			missing: 'Einige Assertions wurden wegen fehlender Benutzerverifizierung abgelehnt.',
			synced: 'Anmeldungen mit synchronisierten Passkeys wurden blockiert.',
			compromised: 'Für kompromittierte Konten bleibt die Anmeldung mit Passkeys gesperrt.',
			unavailable: 'Die Passkey-Statistik ist nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Statistik aktualisieren', pending: 'Statistik wird aktualisiert…',
			requested: 'Aktualisierung angefordert.',
			failed: 'Die Statistik konnte nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';

	let { summary, onRefresh }: {
		/** Replace on scope or session changes. Null withdraws counts and refresh together. */
		summary: PasskeyUvRequiredSummary | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived({ ...messages[$locale], numbers: new Intl.NumberFormat(localeCode()) });
	const counts = $derived(snapshot(summary));
	const action = $derived.by(() => {
		if (!counts) return null;
		const run = onRefresh;
		return typeof run === 'function' ? { run } : null;
	});
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const findings = $derived(counts ? [
		counts.compromisedUserLatches && copy.compromised,
		counts.uvMissingDenials && copy.missing,
		counts.syncedKeyBlocks && copy.synced
	].filter(Boolean) : [copy.unavailable]);
	const critical = $derived(!!counts?.compromisedUserLatches);
	const status = $derived.by(() => {
		const separator = $locale === "zh" ? "" : " ";
		const message = findings.join(separator) || (counts?.verifiedAssertions ? copy.clear : copy.empty);
		return counts && phase ? message + separator + copy[phase] : message;
	});

	function format(n: number) {
		return copy.numbers.format(n)
			.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '')
			.replaceAll("\u034f", "")
			.replace(/[\p{Zs}\p{Variation_Selector}\u115f\u1160\u3164\uffa0]/gu, '');
	}

	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	$effect.pre(() => {
		// Retire feedback with the action and move focus before the button disconnects.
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
			if (action === current) phase = 'requested';
		} catch {
			if (action === current) phase = 'failed';
		}
	}
</script>

<section class="passkey-uv-required" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-busy={busy} aria-disabled={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					<span class="refresh-icon" aria-hidden="true">
						{#if busy}<Spinner size={16} label={copy.pending} />
						{:else}<Icon name="RefreshCw" size={16} strokeWidth={1.75} />{/if}
					</span>
				{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true">
		<span class="status-dot" aria-hidden="true" class:critical
			class:warning={!critical && (findings.length > 0 || phase === 'failed')}></span>{status}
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
	.passkey-uv-required {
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
	.status-dot {
		display: inline-block;
		vertical-align: middle;
		width: var(--space-2);
		height: var(--space-2);
		margin-inline-end: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.warning { background: var(--warning-solid); }
	.critical { background: var(--danger-solid); }
	.refresh-icon { display: inline-flex; }
	.passkey-uv-required :global(button.sj-btn) {
		min-height: var(--control-height);
		height: auto;
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		box-shadow: none;
	}
	.passkey-uv-required :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.passkey-uv-required :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.passkey-uv-required :global(button.sj-btn) { border-color: var(--text-caption); }
		.passkey-uv-required :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.passkey-uv-required :global(button.sj-btn[aria-disabled='true']),
		.passkey-uv-required :global(button.sj-btn[aria-disabled='true']:hover),
		.passkey-uv-required :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .passkey-uv-required :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.passkey-uv-required, .passkey-uv-required :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.passkey-uv-required, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.passkey-uv-required :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.passkey-uv-required :global(button.sj-btn[aria-disabled='true']),
		.passkey-uv-required :global(button.sj-btn[aria-disabled='true']:hover),
		.passkey-uv-required :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .passkey-uv-required :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
