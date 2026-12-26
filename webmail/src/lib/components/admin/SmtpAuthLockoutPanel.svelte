<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = [
		'failureBursts', 'activeIpLockouts', 'activeAccountLockouts', 'tarpitDelays', 'constantTimeVerifyRejections'
	] as const;
	/** Lockouts are current counts. The other counts cover the parent's reporting window. */
	export type SmtpAuthLockoutReport = Readonly<Record<(typeof metrics)[number], number>>;

	const en = {
		title: 'SMTP AUTH lockouts',
		failureBursts: 'Bursts of failed sign-ins',
		activeIpLockouts: 'Active IP lockouts',
		activeAccountLockouts: 'Active account lockouts',
		tarpitDelays: 'Responses delayed by the tarpit',
		constantTimeVerifyRejections: 'Sign-ins rejected by constant-time verification',
		locked: 'IP and account lockouts are active.',
		ipLocked: 'IP lockouts are active.',
		accountLocked: 'Account lockouts are active.',
		activity: 'Sign-in activity reported. No active lockouts.',
		quiet: 'No failure bursts, lockouts, delays or rejections reported.',
		unavailable: 'SMTP AUTH counts are unavailable.',
		refresh: 'Refresh counts',
		pending: 'Refreshing counts…',
		requested: 'Refresh requested.',
		failed: 'Could not refresh the counts.',
		retry: 'Please try again later.'
	};
	const messages = {
		en,
		zh: {
			title: 'SMTP AUTH 锁定情况',
			failureBursts: '短时间内连续登录失败的事件数',
			activeIpLockouts: '当前锁定的 IP 地址数',
			activeAccountLockouts: '当前锁定的账户数',
			tarpitDelays: '因防暴力破解而延迟响应的次数',
			constantTimeVerifyRejections: '恒定时间验证拒绝的登录次数',
			locked: '当前有 IP 地址和账户被锁定。',
			ipLocked: '当前有 IP 地址被锁定。',
			accountLocked: '当前有账户被锁定。',
			activity: '已记录登录活动。当前没有锁定。',
			quiet: '未报告连续登录失败、锁定、响应延迟或登录被拒绝的情况。',
			unavailable: '暂时无法获取 SMTP AUTH 统计数据。',
			refresh: '刷新统计',
			pending: '正在刷新统计数据…',
			requested: '已请求刷新。',
			failed: '无法刷新统计数据。',
			retry: '请您稍后再试。'
		},
		de: {
			title: 'Sperren bei SMTP AUTH',
			failureBursts: 'Serien fehlgeschlagener Anmeldungen',
			activeIpLockouts: 'Aktive IP-Sperren',
			activeAccountLockouts: 'Aktive Kontosperren',
			tarpitDelays: 'Durch Tarpitting verzögerte Antworten',
			constantTimeVerifyRejections: 'Bei der Prüfung in konstanter Zeit abgelehnte Anmeldungen',
			locked: 'IP- und Kontosperren sind aktiv.',
			ipLocked: 'IP-Sperren sind aktiv.',
			accountLocked: 'Kontosperren sind aktiv.',
			activity: 'Anmeldeversuche wurden gemeldet. Keine aktiven Sperren.',
			quiet: 'Keine Fehlerserien, Sperren, Verzögerungen oder Ablehnungen gemeldet.',
			unavailable: 'Die Statistiken für SMTP AUTH sind nicht verfügbar.',
			refresh: 'Statistik aktualisieren',
			pending: 'Statistik wird aktualisiert…',
			requested: 'Aktualisierung angefordert.',
			failed: 'Die Statistik konnte nicht aktualisiert werden.',
			retry: 'Versuchen Sie es später erneut.'
		}
	} satisfies Record<Locale, typeof en>;

	function snapshot(report: SmtpAuthLockoutReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)
				|| !metrics.every(key => Object.hasOwn(report, key))) return null;
			// Read each counter once. Never enumerate, retain or render per-attempt fields.
			const { failureBursts, activeIpLockouts, activeAccountLockouts, tarpitDelays, constantTimeVerifyRejections } = report;
			const counts = { failureBursts, activeIpLockouts, activeAccountLockouts, tarpitDelays, constantTimeVerifyRejections };
			return metrics.every(key => Number.isSafeInteger(counts[key]) && counts[key] >= 0) ? counts : null;
		} catch {
			return null;
		}
	}
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace the authorized report on scope changes. Null withdraws the counts and action. */
		report: SmtpAuthLockoutReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const view = $derived(snapshot(report));
	const action = $derived(view && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const summary = $derived.by(() => {
		if (!view) return copy.unavailable;
		if (view.activeIpLockouts) return view.activeAccountLockouts ? copy.locked : copy.ipLocked;
		if (view.activeAccountLockouts) return copy.accountLocked;
		return view.failureBursts || view.tarpitDelays || view.constantTimeVerifyRejections ? copy.activity : copy.quiet;
	});
	const status = $derived([
		summary, phase && copy[phase], (!view || phase === 'failed') && copy.retry
	].filter(Boolean).join($locale === "zh" ? "" : " "));
	const warning = $derived(!view || view.activeIpLockouts > 0 || view.activeAccountLockouts > 0 || phase === 'failed');

	function format(n: number) {
		return numbers.format(n || 0).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
	}

	let header: HTMLElement;
	let heading: HTMLHeadingElement;
	$effect.pre(() => {
		// Retire feedback before a new report or callback takes over the same button.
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

<section class="smtp-lockouts" lang={$locale} aria-labelledby="{uid}-title">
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
		<span class="status-dot" class:warning aria-hidden="true"></span>{status}
	</p>
	{#if view}
		<dl>
			{#each metrics as key (key)}
				<div>
					<dt>{copy[key]}</dt>
					<dd><bdi dir="auto">{format(view[key])}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.smtp-lockouts {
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
	.refresh-spinner { display: inline-flex; }
	.smtp-lockouts :global(button.sj-btn) {
		min-height: var(--control-height);
		height: auto;
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		box-shadow: none;
	}
	.smtp-lockouts :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.smtp-lockouts :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.smtp-lockouts :global(button.sj-btn) { border-color: var(--text-caption); }
		.smtp-lockouts :global(button.sj-btn:hover:not([aria-disabled='true'])) { border-color: var(--text-primary); }
		.smtp-lockouts :global(button.sj-btn[aria-disabled='true']),
		.smtp-lockouts :global(button.sj-btn[aria-disabled='true']:hover),
		.smtp-lockouts :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .smtp-lockouts :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.smtp-lockouts, .smtp-lockouts :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.smtp-lockouts, p, dt { color: CanvasText; }
		dl > div { border-color: ButtonBorder; }
		.status-dot { border: 1px solid CanvasText; }
		.smtp-lockouts :global(button.sj-btn:hover:not([aria-disabled='true'])) { border-color: Highlight; }
		.smtp-lockouts :global(button.sj-btn[aria-disabled='true']),
		.smtp-lockouts :global(button.sj-btn[aria-disabled='true']:hover),
		.smtp-lockouts :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .smtp-lockouts :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
