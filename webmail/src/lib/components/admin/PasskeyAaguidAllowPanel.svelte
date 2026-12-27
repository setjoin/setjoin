<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const groups = [
		{ title: 'enrollments', fields: ['allowedEnrollments', 'blockedEnrollments'] },
		{ title: 'denials', fields: ['uvMissingDenials', 'attestationRejections'] },
		{ title: 'permanent', fields: ['cloneLatches', 'revocationLatches'] }
	] as const;
	type Field = (typeof groups)[number]['fields'][number];

	/** Server totals for one authorized scope. Permanent blocks count credentials, not attempts. */
	export type PasskeyAaguidAllowSummary = Readonly<Record<Field, number>>;

	function snapshot(summary: PasskeyAaguidAllowSummary | null) {
		try {
			if (!summary || typeof summary !== 'object' || Array.isArray(summary)) return null;
			const counts: Record<Field, number> = Object.create(null);
			for (const { fields } of groups) {
				for (const field of fields) {
					// An earlier getter can remove a later field. Never fall back to the prototype.
					if (!Object.hasOwn(summary, field)) return null;
					const n = summary[field];
					if (!Number.isSafeInteger(n) || n < 0) return null;
					counts[field] = n || 0;
				}
			}
			return counts;
		} catch {
			return null;
		}
	}

	const en = {
		title: 'Passkey policy (WebAuthn)',
		enrollments: 'Enrollments by authenticator model (AAGUID)',
		allowedEnrollments: 'Allowed by the AAGUID list',
		blockedEnrollments: 'Blocked by the AAGUID list',
		denials: 'Other policy denials',
		uvMissingDenials: 'Missing user verification (UV)',
		attestationRejections: 'Attestation below the required level',
		permanent: 'Permanently blocked passkeys',
		cloneLatches: 'Suspected cloning',
		revocationLatches: 'Revoked',
		clone: 'Passkeys suspected of cloning remain permanently blocked.',
		revoked: 'Revoked passkeys cannot be used again.',
		denied: 'The policy blocked some attempts.',
		allowed: 'No denials or permanently blocked passkeys reported.',
		empty: 'No enrollments, denials or blocked passkeys reported.',
		unavailable: 'Passkey counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: '通行密钥策略（WebAuthn）',
			enrollments: '按验证器型号（AAGUID）统计的注册次数',
			allowedEnrollments: 'AAGUID 允许列表放行',
			blockedEnrollments: 'AAGUID 允许列表拦截',
			denials: '其他策略拒绝次数',
			uvMissingDenials: '未完成用户验证（UV）',
			attestationRejections: '证明等级低于最低要求',
			permanent: '永久停用的通行密钥数',
			cloneLatches: '疑似克隆',
			revocationLatches: '已撤销',
			clone: '疑似被克隆的通行密钥已永久停用。',
			revoked: '已撤销的通行密钥无法再次使用。',
			denied: '策略已拦截部分请求。',
			allowed: '暂无请求被拒绝或通行密钥被永久停用的记录。',
			empty: '暂无注册、请求被拒绝或通行密钥被停用的记录。',
			unavailable: '暂时无法获取通行密钥统计数据。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新统计…', requested: '已请求刷新。',
			failed: '无法刷新统计数据。请您重试。'
		},
		de: {
			title: 'Passkey-Richtlinie (WebAuthn)',
			enrollments: 'Registrierungen nach Authentifikatormodell (AAGUID)',
			allowedEnrollments: 'Durch die AAGUID-Liste zugelassen',
			blockedEnrollments: 'Durch die AAGUID-Liste blockiert',
			denials: 'Weitere Ablehnungen durch die Richtlinie',
			uvMissingDenials: 'Fehlende Benutzerverifizierung (UV)',
			attestationRejections: 'Attestierung unter dem Mindestniveau',
			permanent: 'Dauerhaft gesperrte Passkeys',
			cloneLatches: 'Klonverdacht',
			revocationLatches: 'Widerrufen',
			clone: 'Passkeys mit Klonverdacht bleiben dauerhaft gesperrt.',
			revoked: 'Widerrufene Passkeys können nicht erneut verwendet werden.',
			denied: 'Die Richtlinie hat einige Versuche blockiert.',
			allowed: 'Keine Ablehnungen oder dauerhaft gesperrten Passkeys gemeldet.',
			empty: 'Keine Registrierungen, Ablehnungen oder gesperrten Passkeys gemeldet.',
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
		summary: PasskeyAaguidAllowSummary | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived({ ...messages[$locale], numbers: new Intl.NumberFormat(localeCode()) });
	const counts = $derived(snapshot(summary));
	const blocked = $derived(counts && (counts.cloneLatches || counts.revocationLatches));
	const denied = $derived(counts && (counts.blockedEnrollments || counts.uvMissingDenials || counts.attestationRejections));
	const action = $derived(counts && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const status = $derived.by(() => {
		if (!counts) return copy.unavailable;
		return [
			counts.cloneLatches && copy.clone,
			counts.revocationLatches && copy.revoked,
			denied && copy.denied,
			!blocked && !denied && (counts.allowedEnrollments ? copy.allowed : copy.empty),
			phase && copy[phase]
		].filter(Boolean).join($locale === "zh" ? "" : " ");
	});
	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	function format(n: number) {
		return copy.numbers.format(n).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
	}

	$effect.pre(() => {
		// Retire feedback and move focus before a withdrawn button leaves the DOM.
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

<section class="passkey-panel" lang={$locale} aria-labelledby="{uid}-title">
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
	<p id="{uid}-status" role="status" aria-atomic="true">
		<span class="dot" class:warning={!counts || denied || phase === 'failed'} class:critical={blocked}
			aria-hidden="true"></span>{status}
	</p>
	{#if counts}
		{#each groups as group (group.title)}
			<h3 id="{uid}-{group.title}">{copy[group.title]}</h3>
			<dl aria-labelledby="{uid}-{group.title}">
				{#each group.fields as field (field)}
					<div>
						<dt>{copy[field]}</dt>
						<dd><bdi dir="auto">{format(counts[field])}</bdi></dd>
					</div>
				{/each}
			</dl>
		{/each}
	{/if}
</section>

<style>
	.passkey-panel {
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
	h2, h3, p, dl, dd { margin: 0; }
	h2 { font-size: var(--text-xl); }
	h3 {
		border-block-start: 1px solid var(--border-default);
		padding-block-start: var(--space-3);
		font-size: var(--text-md);
	}
	p, dt { color: var(--text-secondary); }
	.dot {
		display: inline-block;
		vertical-align: middle;
		width: var(--space-2);
		height: var(--space-2);
		margin-inline-end: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.dot.warning { background: var(--warning-solid); }
	.dot.critical { background: var(--danger-solid); }
	dl {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 24ch), 1fr));
		gap: var(--space-3);
	}
	dl div { display: grid; grid-template-rows: 1fr auto; gap: var(--space-1); }
	dd {
		font-size: var(--text-lg);
		font-weight: var(--weight-semibold);
		font-variant-numeric: tabular-nums;
	}
	.spinner { display: inline-flex; }
	.passkey-panel :global(button.sj-btn) {
		height: auto;
		min-width: var(--touch-target-min);
		min-height: var(--touch-target-min);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
	}
	.passkey-panel :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (forced-colors: none) {
		.passkey-panel :global(button.sj-btn) { border-color: var(--border-active); }
		.passkey-panel :global(button.sj-btn:hover:not([aria-disabled='true'])) { border-color: var(--text-primary); }
		.passkey-panel :global(button.sj-btn[aria-disabled='true']),
		.passkey-panel :global(button.sj-btn[aria-disabled='true']:hover),
		.passkey-panel :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .passkey-panel :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.passkey-panel, .passkey-panel :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.passkey-panel, p, dt { color: CanvasText; }
		h3 { border-color: ButtonBorder; }
		.dot { border: 1px solid CanvasText; }
		.passkey-panel :global(button.sj-btn:hover:not([aria-disabled='true'])) { border-color: Highlight; }
		.passkey-panel :global(button.sj-btn[aria-disabled='true']),
		.passkey-panel :global(button.sj-btn[aria-disabled='true']:hover),
		.passkey-panel :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .passkey-panel :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
