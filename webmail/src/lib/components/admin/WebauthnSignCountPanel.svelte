<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const fields = [
		'cloneLatches', 'rpIdMismatches', 'originMismatches', 'uvRequiredBlocks', 'expiredChallenges'
	] as const;

	/** The server counts permanently blocked passkeys separately from rejected sign-in attempts. */
	export type WebauthnSignCountSummary = Readonly<Record<(typeof fields)[number], number>>;

	const en = {
		title: 'Passkey security (WebAuthn)',
		cloneLatches: 'Passkeys blocked for suspected cloning',
		rpIdMismatches: 'RP ID mismatches',
		originMismatches: 'Origin mismatches',
		uvRequiredBlocks: 'Required user verification (UV) missing',
		expiredChallenges: 'Expired challenges rejected',
		clone: 'The signature counter (signCount) indicates possible cloning. Affected passkeys remain permanently blocked.',
		mismatch: 'Sign-ins were rejected because the RP ID or origin did not match.',
		uv: 'Sign-ins were blocked because the authenticator did not verify the user.',
		expired: 'Sign-ins were rejected because the challenges had expired.',
		empty: 'No clone alerts or rejected sign-ins reported.',
		unavailable: 'Passkey counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: '通行密钥安全性（WebAuthn）',
			cloneLatches: '因疑似克隆而被停用的通行密钥数',
			rpIdMismatches: '依赖方标识（RP ID）不匹配次数',
			originMismatches: '来源不匹配次数',
			uvRequiredBlocks: '未完成必要的用户验证（UV）而被拦截的次数',
			expiredChallenges: '因质询过期而被拒绝的次数',
			clone: '签名计数器（signCount）异常，通行密钥可能已被克隆。相关通行密钥已永久停用。',
			mismatch: '因依赖方标识（RP ID）或来源不匹配，登录请求已被拒绝。',
			uv: '因验证器未验证用户身份，登录请求已被拦截。',
			expired: '因质询已过期，登录请求已被拒绝。',
			empty: '暂无克隆警报或登录被拒绝的记录。',
			unavailable: '暂时无法获取通行密钥统计数据。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新统计…', requested: '已请求刷新。',
			failed: '无法刷新统计数据。请您重试。'
		},
		de: {
			title: 'Passkey-Sicherheit (WebAuthn)',
			cloneLatches: 'Wegen Klonverdachts gesperrte Passkeys',
			rpIdMismatches: 'Abweichende RP-ID',
			originMismatches: 'Abweichender Ursprung',
			uvRequiredBlocks: 'Erforderliche Benutzerverifizierung (UV) fehlt',
			expiredChallenges: 'Ablehnungen wegen abgelaufener Challenges',
			clone: 'Der Signaturzähler (signCount) deutet auf mögliche Klone hin. Betroffene Passkeys bleiben dauerhaft gesperrt.',
			mismatch: 'Anmeldungen wurden wegen einer abweichenden RP-ID oder eines abweichenden Ursprungs abgelehnt.',
			uv: 'Anmeldungen wurden blockiert, weil der Authentifikator die Identität nicht bestätigt hat.',
			expired: 'Anmeldungen wurden wegen abgelaufener Challenges abgelehnt.',
			empty: 'Es wurden keine Klonwarnungen oder abgelehnten Anmeldungen gemeldet.',
			unavailable: 'Die Passkey-Statistik ist nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Statistik aktualisieren', pending: 'Statistik wird aktualisiert…', requested: 'Aktualisierung angefordert.',
			failed: 'Die Statistik konnte nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;

	function snapshot(summary: WebauthnSignCountSummary | null) {
		// Read each aggregate once. Never enumerate, retain or coerce other fields.
		try {
			if (!summary || typeof summary !== 'object' || Array.isArray(summary)
				|| !fields.every(field => Object.hasOwn(summary, field))) return null;
			const { cloneLatches, rpIdMismatches, originMismatches, uvRequiredBlocks, expiredChallenges } = summary;
			const counts = { cloneLatches, rpIdMismatches, originMismatches, uvRequiredBlocks, expiredChallenges };
			return fields.every(field => Number.isSafeInteger(counts[field]) && counts[field] >= 0) ? counts : null;
		} catch {
			return null;
		}
	}
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { summary, onRefresh }: {
		/** Replace on scope changes. Null withdraws the counts and refresh action. */
		summary: WebauthnSignCountSummary | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const counts = $derived(snapshot(summary));
	const notice = $derived.by(() => {
		if (!counts) return 'unavailable';
		if (counts.cloneLatches) return 'clone';
		if (counts.rpIdMismatches || counts.originMismatches) return 'mismatch';
		if (counts.uvRequiredBlocks) return 'uv';
		return counts.expiredChallenges ? 'expired' : 'empty';
	});
	const action = $derived(counts && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const status = $derived([copy[notice], phase && copy[phase]].filter(Boolean).join($locale === "zh" ? "" : " "));
	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	function format(n: number) {
		return numbers.format(n || 0).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
	}

	$effect.pre(() => {
		// A replacement snapshot or callback retires the previous request before DOM updates.
		phase = undefined;
		if (!action && header?.contains(document.activeElement)) heading.focus();
	});

	async function refresh() {
		const current = action;
		if (!current || busy) return;
		phase = 'pending';
		try {
			await current.run();
			if (action === current) phase = 'requested';
		} catch {
			if (action === current) phase = 'failed';
		}
	}
</script>

<section class="webauthn-panel" lang={$locale} aria-labelledby="{uid}-title">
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
		class:warning={notice !== 'empty' || phase === 'failed'} class:critical={notice === 'clone'}>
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
	.webauthn-panel {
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
	.critical .dot { background: var(--danger-solid); }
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
	.webauthn-panel :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		border-color: var(--border-hover);
	}
	.webauthn-panel :global(button.sj-btn:hover:not([aria-disabled='true'])) {
		border-color: var(--border-active);
	}
	.webauthn-panel :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.webauthn-panel :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.webauthn-panel :global(button.sj-btn[aria-disabled='true']),
		.webauthn-panel :global(button.sj-btn[aria-disabled='true']:hover),
		.webauthn-panel :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
		}
		h2:focus, .webauthn-panel :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.webauthn-panel, .webauthn-panel :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.webauthn-panel, p, dt, .warning { color: CanvasText; }
		dl { border-color: CanvasText; }
		.dot { border: 1px solid CanvasText; }
		.webauthn-panel :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.webauthn-panel :global(button.sj-btn[aria-disabled='true']),
		.webauthn-panel :global(button.sj-btn[aria-disabled='true']:hover),
		.webauthn-panel :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .webauthn-panel :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
