<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const fields = ['enrolledPasskeys', 'capLimitDenials', 'uvRefusalBlocks', 'compromisedKeyLatches'] as const;
	type Field = (typeof fields)[number];

	/** One authorized scope. Denials and UV blocks count attempts, compromise latches count keys. */
	export type PasskeyResidentCapSummary = Readonly<Record<Field, number>>;

	function snapshot(summary: PasskeyResidentCapSummary | null) {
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
		title: 'Passkey enrollment (FIDO2/WebAuthn)',
		enrolledPasskeys: 'Enrolled passkeys (resident keys)',
		capLimitDenials: 'Enrollments denied at the passkey limit',
		uvRefusalBlocks: 'Enrollments blocked after user verification (UV) was refused',
		compromisedKeyLatches: 'Compromised passkeys permanently blocked',
		empty: 'No passkeys or blocked enrollments reported.',
		clear: 'No blocked enrollments or compromised passkeys reported.',
		limit: 'The passkey limit prevented further enrollments.',
		refusal: 'Enrollments were blocked because user verification was refused.',
		compromised: 'Compromised passkeys remain permanently blocked.',
		unavailable: 'Passkey counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: '通行密钥注册（FIDO2/WebAuthn）',
			enrolledPasskeys: '已注册的通行密钥（驻留密钥）数',
			capLimitDenials: '因达到通行密钥上限而被拒绝的注册次数',
			uvRefusalBlocks: '因拒绝用户验证（UV）而被拦截的注册次数',
			compromisedKeyLatches: '因泄露而被永久停用的通行密钥数',
			empty: '暂无通行密钥或注册被拦截的记录。',
			clear: '暂无注册被拦截或通行密钥泄露的记录。',
			limit: '通行密钥数量已达上限，部分注册请求被拒绝。',
			refusal: '因用户验证遭拒，部分注册请求被拦截。',
			compromised: '泄露的通行密钥已被永久停用。',
			unavailable: '暂时无法获取通行密钥统计数据。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新统计…', requested: '已请求刷新。',
			failed: '无法刷新统计数据。请您重试。'
		},
		de: {
			title: 'Passkey-Registrierung (FIDO2/WebAuthn)',
			enrolledPasskeys: 'Registrierte Passkeys (residente Schlüssel)',
			capLimitDenials: 'Ablehnungen wegen erreichter Passkey-Obergrenze',
			uvRefusalBlocks: 'Blockierte Registrierungen wegen verweigerter Benutzerverifizierung (UV)',
			compromisedKeyLatches: 'Dauerhaft gesperrte kompromittierte Passkeys',
			empty: 'Keine Passkeys oder blockierten Registrierungen gemeldet.',
			clear: 'Keine blockierten Registrierungen oder kompromittierten Passkeys gemeldet.',
			limit: 'Die Passkey-Obergrenze hat weitere Registrierungen verhindert.',
			refusal: 'Registrierungen wurden wegen verweigerter Benutzerverifizierung blockiert.',
			compromised: 'Kompromittierte Passkeys bleiben dauerhaft gesperrt.',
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
		summary: PasskeyResidentCapSummary | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived({ ...messages[$locale], numbers: new Intl.NumberFormat(localeCode()) });
	const counts = $derived(snapshot(summary));
	const action = $derived(counts && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const findings = $derived(counts ? [
		counts.compromisedKeyLatches && copy.compromised,
		counts.capLimitDenials && copy.limit,
		counts.uvRefusalBlocks && copy.refusal
	].filter(Boolean) : [copy.unavailable]);
	const critical = $derived(!!counts?.compromisedKeyLatches);
	const status = $derived.by(() => {
		const separator = $locale === "zh" ? "" : " ";
		const message = findings.join(separator) || (counts?.enrolledPasskeys ? copy.clear : copy.empty);
		return counts && phase ? message + separator + copy[phase] : message;
	});

	function format(n: number) {
		return copy.numbers.format(n)
			.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '')
			.replaceAll("\u034f", "")
			.replace(/[\u115f\u1160\u3164\uffa0]|[\ufe00-\ufe0f]|[\u{e0100}-\u{e01ef}]/gu, '');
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

<section class="passkey-resident" lang={$locale} aria-labelledby="{uid}-title">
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
	.passkey-resident {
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
	.passkey-resident :global(button.sj-btn) {
		min-height: var(--control-height);
		height: auto;
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		box-shadow: none;
	}
	.passkey-resident :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.passkey-resident :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.passkey-resident :global(button.sj-btn) { border-color: var(--text-caption); }
		.passkey-resident :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.passkey-resident :global(button.sj-btn[aria-disabled='true']),
		.passkey-resident :global(button.sj-btn[aria-disabled='true']:hover),
		.passkey-resident :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .passkey-resident :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.passkey-resident, .passkey-resident :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.passkey-resident, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.passkey-resident :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.passkey-resident :global(button.sj-btn[aria-disabled='true']),
		.passkey-resident :global(button.sj-btn[aria-disabled='true']:hover),
		.passkey-resident :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .passkey-resident :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
