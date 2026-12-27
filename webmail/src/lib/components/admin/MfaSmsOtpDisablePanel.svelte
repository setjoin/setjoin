<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const fields = [
		'migratedUsers', 'smsBlockedAttempts', 'graceWindowAdmits', 'compromisedAccountLatches'
	] as const;
	type Field = (typeof fields)[number];

	/** Aggregate counts for one authorized scope. Never include phone numbers, codes or identities. */
	export type MfaSmsOtpDisableReport = Readonly<Record<Field, number>>;

	function snapshot(report: MfaSmsOtpDisableReport | null) {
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
		title: 'SMS OTP phaseout for MFA',
		migratedUsers: 'Users migrated from SMS OTP',
		smsBlockedAttempts: 'Blocked SMS OTP attempts',
		graceWindowAdmits: 'Attempts allowed during the grace period',
		compromisedAccountLatches: 'Compromised accounts with SMS OTP blocked',
		compromised: 'SMS OTP remains blocked for compromised accounts.',
		blocked: 'SMS OTP attempts were blocked.',
		grace: 'The grace period allowed some SMS OTP attempts.',
		migrated: 'Users switched to other authentication methods.',
		empty: 'No SMS OTP phaseout activity reported.',
		unavailable: 'SMS OTP counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: '多因素认证逐步停用短信验证码',
			migratedUsers: '已从短信验证迁移的用户数',
			smsBlockedAttempts: '短信验证被拦截次数',
			graceWindowAdmits: '宽限期内允许的短信验证次数',
			compromisedAccountLatches: '已停用短信验证的受侵账户数',
			compromised: '受侵账户仍无法使用短信验证。',
			blocked: '已拦截短信验证请求。',
			grace: '宽限期内允许了部分短信验证请求。',
			migrated: '已有用户改用其他验证方式。',
			empty: '暂无停用短信验证码的相关记录。',
			unavailable: '暂时无法获取短信验证统计数据。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新统计…', requested: '已请求刷新。',
			failed: '无法刷新统计数据。请您重试。'
		},
		de: {
			title: 'Abschaltung von SMS-Einmalpasswörtern für die MFA',
			migratedUsers: 'Von SMS auf andere Verfahren umgestiegene Nutzer',
			smsBlockedAttempts: 'Blockierte Anmeldeversuche per SMS',
			graceWindowAdmits: 'In der Übergangsfrist zugelassene Versuche',
			compromisedAccountLatches: 'Kompromittierte Konten mit SMS-Sperre',
			compromised: 'Für kompromittierte Konten bleiben SMS-Einmalpasswörter gesperrt.',
			blocked: 'Anmeldeversuche per SMS wurden blockiert.',
			grace: 'Während der Übergangsfrist wurden einige Anmeldeversuche per SMS zugelassen.',
			migrated: 'Nutzer sind auf andere Anmeldeverfahren umgestiegen.',
			empty: 'Keine Aktivitäten zur SMS-Abschaltung gemeldet.',
			unavailable: 'Die SMS-Statistik ist nicht verfügbar. Versuchen Sie es später erneut.',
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
		/** Replace when the session or scope changes. Null withdraws the counts and action. */
		report: MfaSmsOtpDisableReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const counts = $derived(snapshot(report));
	const action = $derived.by(() => {
		if (!counts) return null;
		const run = onRefresh;
		return typeof run === 'function' ? { run } : null;
	});
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const critical = $derived(!!counts?.compromisedAccountLatches);
	const warning = $derived(
		!counts || !!counts.smsBlockedAttempts || !!counts.graceWindowAdmits || phase === 'failed'
	);
	const status = $derived.by(() => {
		if (!counts) return copy.unavailable;
		const parts: string[] = [];
		if (critical) parts.push(copy.compromised);
		if (counts.smsBlockedAttempts) parts.push(copy.blocked);
		if (counts.graceWindowAdmits) parts.push(copy.grace);
		if (counts.migratedUsers) parts.push(copy.migrated);
		if (!parts.length) parts.push(copy.empty);
		if (phase) parts.push(copy[phase]);
		return parts.join($locale === "zh" ? "" : " ");
	});

	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	function format(n: number) {
		return numbers.format(n)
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

<section class="mfa-sms-otp-disable" lang={$locale} aria-labelledby="{uid}-title">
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
		class:warning class:critical>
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
	.mfa-sms-otp-disable {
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
	.warning, .critical { color: var(--text-primary); font-weight: var(--weight-medium); }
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
	.mfa-sms-otp-disable :global(button.sj-btn) {
		height: auto;
		min-width: var(--control-height);
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		border-color: var(--border-active);
		box-shadow: none;
	}
	.mfa-sms-otp-disable :global(button.sj-btn:hover:not([aria-disabled='true'])) {
		border-color: var(--text-primary);
	}
	.mfa-sms-otp-disable :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.mfa-sms-otp-disable :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.mfa-sms-otp-disable :global(button.sj-btn[aria-disabled='true']),
		.mfa-sms-otp-disable :global(button.sj-btn[aria-disabled='true']:hover),
		.mfa-sms-otp-disable :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .mfa-sms-otp-disable :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.mfa-sms-otp-disable, .mfa-sms-otp-disable :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.mfa-sms-otp-disable, p, dt, .warning, .critical { color: CanvasText; }
		dl { border-color: CanvasText; }
		.dot { border: 1px solid CanvasText; }
		.mfa-sms-otp-disable :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.mfa-sms-otp-disable :global(button.sj-btn[aria-disabled='true']),
		.mfa-sms-otp-disable :global(button.sj-btn[aria-disabled='true']:hover),
		.mfa-sms-otp-disable :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .mfa-sms-otp-disable :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
