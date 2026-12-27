<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const fields = [
		'verifiedAttestations', 'formatDenials', 'modelPinBlocks', 'compromisedUserLatches'
	] as const;
	type Field = (typeof fields)[number];

	/** Aggregate totals for one authorized scope. The final field counts affected accounts. */
	export type Fido2AttestationFmtReport = Readonly<Record<Field, number>>;

	function snapshot(report: Fido2AttestationFmtReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;

			const counts: Record<Field, number> = Object.create(null);
			for (const field of fields) {
				// A getter can remove a later field. Check ownership immediately before each read.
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
		title: 'FIDO2 attestation formats (WebAuthn)',
		scope: 'A model pin limits registration to a specific authenticator model.',
		verifiedAttestations: 'Verified attestations',
		formatDenials: 'Format denials',
		modelPinBlocks: 'Model pin blocks',
		compromisedUserLatches: 'Accounts flagged as compromised',
		denied: 'The policy rejected some attestation formats.',
		mismatch: 'Registrations were blocked because the authenticator model did not match the pinned model.',
		latched: 'Compromised accounts remain blocked from registration.',
		clear: 'No format denials, model mismatches or compromised accounts reported.',
		empty: 'No attestation activity reported.',
		unavailable: 'Attestation counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'FIDO2 证明格式（WebAuthn）',
			scope: '指定验证器型号后，只有该型号的验证器可以注册。',
			verifiedAttestations: '验证通过的证明数',
			formatDenials: '因证明格式被拒绝的次数',
			modelPinBlocks: '因验证器型号不符被拦截的次数',
			compromisedUserLatches: '标记为已失陷的账户数',
			denied: '策略已拒绝部分证明格式。',
			mismatch: '验证器型号与指定型号不符，相关注册请求已被拦截。',
			latched: '已失陷的账户仍无法注册验证器。',
			clear: '未报告证明格式被拒绝、验证器型号不符或账户失陷的情况。',
			empty: '暂无证明验证记录。',
			unavailable: '暂时无法获取证明统计数据。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新统计…', requested: '已请求刷新。',
			failed: '无法刷新统计数据。请您重试。'
		},
		de: {
			title: 'FIDO2-Attestierungsformate (WebAuthn)',
			scope: 'Bei einer Modellvorgabe kann nur das festgelegte Authentifikatormodell registriert werden.',
			verifiedAttestations: 'Verifizierte Attestierungen',
			formatDenials: 'Ablehnungen wegen des Formats',
			modelPinBlocks: 'Sperren bei abweichendem Modell',
			compromisedUserLatches: 'Als kompromittiert markierte Konten',
			denied: 'Die Richtlinie hat bestimmte Attestierungsformate abgelehnt.',
			mismatch: 'Registrierungen wurden blockiert, weil das Modell des Authentifikators von der Vorgabe abwich.',
			latched: 'Für kompromittierte Konten bleibt die Registrierung gesperrt.',
			clear: 'Keine Formatablehnungen, abweichenden Modelle oder kompromittierten Konten gemeldet.',
			empty: 'Keine Attestierungen gemeldet.',
			unavailable: 'Die Attestierungsstatistik ist nicht verfügbar. Versuchen Sie es später erneut.',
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
		/** Replace when the session or scope changes. Null withdraws the counts and action. */
		report: Fido2AttestationFmtReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived({ ...messages[$locale], numbers: new Intl.NumberFormat(localeCode()) });
	const counts = $derived(snapshot(report));
	const action = $derived.by(() => {
		if (!counts) return null;
		const run = onRefresh;
		return typeof run === 'function' ? { run } : null;
	});
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const warnings = $derived.by(() => {
		if (!counts) return [copy.unavailable];
		const notices: string[] = [];
		if (counts.formatDenials) notices.push(copy.denied);
		if (counts.modelPinBlocks) notices.push(copy.mismatch);
		if (counts.compromisedUserLatches) notices.push(copy.latched);
		return notices;
	});
	const status = $derived.by(() => {
		const parts = warnings.length ? [...warnings] : [counts?.verifiedAttestations ? copy.clear : copy.empty];
		if (phase && counts) parts.push(copy[phase]);
		return parts.join($locale === "zh" ? "" : " ");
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
		// Retire feedback on report or handler replacement, before a focused button disappears.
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

<section class="fido2-attestation" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<div>
			<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
			<p>{copy.scope}</p>
		</div>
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
	.fido2-attestation {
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
	.fido2-attestation :global(button.sj-btn) {
		height: auto;
		min-width: var(--control-height);
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		border-color: var(--text-caption);
	}
	.fido2-attestation :global(button.sj-btn:hover:not([aria-disabled='true'])) {
		border-color: var(--text-primary);
	}
	.fido2-attestation :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.fido2-attestation :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.fido2-attestation :global(button.sj-btn[aria-disabled='true']),
		.fido2-attestation :global(button.sj-btn[aria-disabled='true']:hover),
		.fido2-attestation :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .fido2-attestation :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.fido2-attestation, .fido2-attestation :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.fido2-attestation, p, dt, .warning { color: CanvasText; }
		dl { border-color: CanvasText; }
		.dot { border: 1px solid CanvasText; }
		.fido2-attestation :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.fido2-attestation :global(button.sj-btn[aria-disabled='true']),
		.fido2-attestation :global(button.sj-btn[aria-disabled='true']:hover),
		.fido2-attestation :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .fido2-attestation :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
