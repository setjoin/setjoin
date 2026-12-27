<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const protocols = ['basicImapBlocks', 'basicSmtpBlocks', 'basicPop3Blocks', 'ntlmBlocks', 'easV12Blocks'] as const;
	const policy = ['activeScopedExceptions', 'adminHardBlocks', 'latchedRevocations'] as const;
	const groups = [
		{ title: 'protocols', metrics: protocols },
		{ title: 'policy', metrics: policy }
	] as const;
	const fields = [...protocols, ...policy] as const;
	type Field = (typeof fields)[number];

	/** Authorized aggregates only. The server enforces exceptions, hard blocks and revocations. */
	export type LegacyAuthBlockReport = Readonly<Record<Field, number>>;

	function snapshot(report: LegacyAuthBlockReport | null) {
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
		title: 'Legacy authentication blocks',
		protocols: 'Blocked sign-ins by protocol',
		basicImapBlocks: 'Basic (IMAP)', basicSmtpBlocks: 'Basic (SMTP)', basicPop3Blocks: 'Basic (POP3)',
		ntlmBlocks: 'NTLM', easV12Blocks: 'Exchange ActiveSync (EAS v12)',
		policy: 'Exceptions and restrictions',
		activeScopedExceptions: 'Active scoped exceptions',
		adminHardBlocks: 'Admin sign-ins blocked without exception',
		latchedRevocations: 'Exceptions permanently revoked',
		blocked: 'Legacy sign-ins were blocked.',
		quiet: 'No blocked sign-ins reported.',
		scoped: 'Active exceptions apply only within their approved scope.',
		revoked: 'Revoked exceptions remain blocked.',
		unavailable: 'Legacy authentication counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: '旧式身份验证拦截情况',
			protocols: '各协议的登录拦截次数',
			basicImapBlocks: '基本身份验证（IMAP）', basicSmtpBlocks: '基本身份验证（SMTP）',
			basicPop3Blocks: '基本身份验证（POP3）', ntlmBlocks: 'NTLM', easV12Blocks: 'Exchange ActiveSync（EAS v12）',
			policy: '例外与限制',
			activeScopedExceptions: '当前生效的限定范围例外数',
			adminHardBlocks: '强制拦截管理员登录的次数',
			latchedRevocations: '已永久撤销的例外数',
			blocked: '已拦截使用旧式身份验证的登录请求。',
			quiet: '暂无登录拦截记录。',
			scoped: '生效中的例外仅适用于获批范围。',
			revoked: '已撤销的例外仍不可用。',
			unavailable: '暂时无法获取旧式身份验证统计数据。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新统计数据…', requested: '已请求刷新。',
			failed: '无法刷新统计数据。请您重试。'
		},
		de: {
			title: 'Sperren für ältere Authentifizierungsverfahren',
			protocols: 'Blockierte Anmeldungen nach Protokoll',
			basicImapBlocks: 'Basic (IMAP)', basicSmtpBlocks: 'Basic (SMTP)', basicPop3Blocks: 'Basic (POP3)',
			ntlmBlocks: 'NTLM', easV12Blocks: 'Exchange ActiveSync (EAS v12)',
			policy: 'Ausnahmen und Einschränkungen',
			activeScopedExceptions: 'Aktive Ausnahmen mit begrenztem Geltungsbereich',
			adminHardBlocks: 'Ausnahmslos blockierte Administratoranmeldungen',
			latchedRevocations: 'Dauerhaft widerrufene Ausnahmen',
			blocked: 'Anmeldungen mit älteren Verfahren wurden blockiert.',
			quiet: 'Keine blockierten Anmeldungen gemeldet.',
			scoped: 'Aktive Ausnahmen gelten nur im genehmigten Bereich.',
			revoked: 'Widerrufene Ausnahmen bleiben gesperrt.',
			unavailable: 'Die Statistik ist nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Statistik aktualisieren', pending: 'Statistik wird aktualisiert…',
			requested: 'Aktualisierung angefordert.',
			failed: 'Die Statistik konnte nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace the report on scope changes. Null withdraws counts and refresh together. */
		report: LegacyAuthBlockReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const view = $derived(snapshot(report));
	const action = $derived(view && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const blocked = $derived(view && (view.adminHardBlocks > 0 || protocols.some(field => view[field] > 0)));
	const status = $derived(view ? [
		blocked ? copy.blocked : copy.quiet,
		view.activeScopedExceptions > 0 && copy.scoped,
		view.latchedRevocations > 0 && copy.revoked,
		phase && copy[phase]
	].filter(Boolean).join($locale === "zh" ? "" : " ") : copy.unavailable);

	function format(n: number) {
		return numbers.format(n).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
	}

	let header: HTMLElement;
	let heading: HTMLHeadingElement;
	$effect.pre(() => {
		// Retire old feedback and move focus before a withdrawn action leaves the DOM.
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

<section class="legacy-auth" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-disabled={busy} aria-busy={busy}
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
		<span class="status-dot" class:warning={!view || blocked || view.latchedRevocations > 0 || phase === 'failed'}
			aria-hidden="true"></span>{status}
	</p>
	{#if view}
		{#each groups as group (group.title)}
			<h3 id="{uid}-{group.title}">{copy[group.title]}</h3>
			<dl aria-labelledby="{uid}-{group.title}">
				{#each group.metrics as field (field)}
					<div>
						<dt>{copy[field]}</dt>
						<dd><bdi dir="auto">{format(view[field])}</bdi></dd>
					</div>
				{/each}
			</dl>
		{/each}
	{/if}
</section>

<style>
	.legacy-auth {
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
	h2, h3, p, dl, dd { margin: 0; }
	h2 { font-size: var(--text-xl); }
	h3 {
		border-block-start: 1px solid var(--border-default);
		padding-block-start: var(--space-3);
		font-size: var(--text-md);
	}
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
		grid-template-columns: repeat(auto-fit, minmax(min(20ch, 100%), 1fr));
		gap: var(--space-3);
	}
	dl div { display: grid; grid-template-rows: 1fr auto; }
	dd {
		font-size: var(--text-lg);
		font-weight: var(--weight-semibold);
		font-variant-numeric: tabular-nums;
	}
	.refresh-spinner { display: inline-flex; }
	.legacy-auth :global(button.sj-btn) {
		height: auto;
		min-width: var(--touch-target-min);
		min-height: var(--touch-target-min);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		box-shadow: none;
	}
	.legacy-auth :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (forced-colors: none) {
		.legacy-auth :global(button.sj-btn) { border-color: var(--text-caption); }
		.legacy-auth :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.legacy-auth :global(button.sj-btn[aria-disabled='true']),
		.legacy-auth :global(button.sj-btn[aria-disabled='true']:hover),
		.legacy-auth :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .legacy-auth :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.legacy-auth, .legacy-auth :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.legacy-auth, p, dt { color: CanvasText; }
		h3 { border-color: ButtonBorder; }
		.status-dot { border: 1px solid CanvasText; }
		.legacy-auth :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.legacy-auth :global(button.sj-btn[aria-disabled='true']),
		.legacy-auth :global(button.sj-btn[aria-disabled='true']:hover),
		.legacy-auth :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .legacy-auth :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
