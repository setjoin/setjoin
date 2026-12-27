<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const fields = [
		'deviceBoundAdmits', 'syncedKeyDenials', 'floorRollbackBlocks', 'compromisedUserLatches'
	] as const;
	type Field = (typeof fields)[number];

	/** Totals for one authorized scope. The first three count events, the last counts accounts. */
	export type MfaFidoBackupFloorReport = Readonly<Record<Field, number>>;

	function snapshot(report: MfaFidoBackupFloorReport | null) {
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
		title: 'FIDO2 backup flag checks',
		deviceBoundAdmits: 'Allowed sign-ins with device-bound keys',
		syncedKeyDenials: 'Denied sign-ins with synced keys',
		floorRollbackBlocks: 'Blocked policy rollbacks',
		compromisedUserLatches: 'Accounts still flagged as compromised',
		synced: 'Sign-ins with synced keys were denied.',
		rollback: 'Attempts to relax the backup flag requirement were blocked.',
		compromised: 'FIDO2 sign-in remains blocked for compromised accounts.',
		clear: 'No denials, blocked rollbacks or compromised accounts reported.',
		empty: 'No FIDO2 backup flag activity reported.',
		unavailable: 'FIDO2 backup flag counts are unavailable. Please try again later.',
		refresh: 'Refresh counts',
		pending: 'Refreshing counts…',
		requested: 'Refresh requested.',
		failed: 'Could not refresh counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'FIDO2 备份标志检查',
			deviceBoundAdmits: '使用设备绑定密钥获准登录的次数',
			syncedKeyDenials: '使用同步密钥被拒绝登录的次数',
			floorRollbackBlocks: '策略回退被拦截的次数',
			compromisedUserLatches: '仍标记为已失陷的账户数',
			synced: '已拒绝使用同步密钥的登录请求。',
			rollback: '已拦截降低备份标志要求的尝试。',
			compromised: '已失陷的账户仍无法使用 FIDO2 登录。',
			clear: '未报告登录被拒、策略回退被拦截或账户失陷的情况。',
			empty: '暂无 FIDO2 备份标志检查记录。',
			unavailable: '暂时无法获取 FIDO2 备份标志统计数据。请您稍后再试。',
			refresh: '刷新统计数据',
			pending: '正在刷新统计数据…',
			requested: '已请求刷新。',
			failed: '无法刷新统计数据。请您重试。'
		},
		de: {
			title: 'Prüfung der FIDO2-Backup-Flags',
			deviceBoundAdmits: 'Zugelassene Anmeldungen mit gerätegebundenen Schlüsseln',
			syncedKeyDenials: 'Abgelehnte Anmeldungen mit synchronisierten Schlüsseln',
			floorRollbackBlocks: 'Blockierte Richtlinienrücknahmen',
			compromisedUserLatches: 'Weiterhin als kompromittiert markierte Konten',
			synced: 'Anmeldungen mit synchronisierten Schlüsseln wurden abgelehnt.',
			rollback: 'Versuche, die Vorgaben für Backup-Flags zu lockern, wurden blockiert.',
			compromised: 'Für kompromittierte Konten bleibt die FIDO2-Anmeldung gesperrt.',
			clear: 'Keine Ablehnungen, blockierten Lockerungen oder kompromittierten Konten gemeldet.',
			empty: 'Keine Prüfungen der FIDO2-Backup-Flags gemeldet.',
			unavailable: 'Die Statistik zu FIDO2-Backup-Flags ist nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Statistik aktualisieren',
			pending: 'Statistik wird aktualisiert…',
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
		report: MfaFidoBackupFloorReport | null;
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
	const critical = $derived(!!counts?.compromisedUserLatches);
	const warning = $derived(!critical && (
		!counts || counts.syncedKeyDenials > 0 || counts.floorRollbackBlocks > 0 || phase === 'failed'
	));
	const status = $derived.by(() => {
		if (!counts) return copy.unavailable;
		const notices = [];
		if (counts.syncedKeyDenials) notices.push(copy.synced);
		if (counts.floorRollbackBlocks) notices.push(copy.rollback);
		if (counts.compromisedUserLatches) notices.push(copy.compromised);
		if (!notices.length) notices.push(counts.deviceBoundAdmits ? copy.clear : copy.empty);
		if (phase) notices.push(copy[phase]);
		return notices.join($locale === "zh" ? "" : " ");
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

<section class="mfa-fido-backup-floor" lang={$locale} aria-labelledby="{uid}-title">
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
	<p id="{uid}-status" role="status" aria-atomic="true" class:warning class:critical>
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
	.mfa-fido-backup-floor {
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
	.mfa-fido-backup-floor :global(button.sj-btn) {
		height: auto;
		min-width: var(--control-height);
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		box-shadow: none;
	}
	.mfa-fido-backup-floor :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.mfa-fido-backup-floor :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.mfa-fido-backup-floor :global(button.sj-btn) { border-color: var(--text-caption); }
		.mfa-fido-backup-floor :global(button.sj-btn:hover:not(:disabled, [aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.mfa-fido-backup-floor :global(button.sj-btn[aria-disabled='true']),
		.mfa-fido-backup-floor :global(button.sj-btn[aria-disabled='true']:hover),
		.mfa-fido-backup-floor :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .mfa-fido-backup-floor :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.mfa-fido-backup-floor, .mfa-fido-backup-floor :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.mfa-fido-backup-floor, p, dt, .warning, .critical { color: CanvasText; }
		dl { border-color: CanvasText; }
		.dot { border: 1px solid CanvasText; }
		.mfa-fido-backup-floor :global(button.sj-btn:hover:not(:disabled, [aria-disabled='true'])) {
			border-color: Highlight;
		}
		.mfa-fido-backup-floor :global(button.sj-btn[aria-disabled='true']),
		.mfa-fido-backup-floor :global(button.sj-btn[aria-disabled='true']:hover),
		.mfa-fido-backup-floor :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .mfa-fido-backup-floor :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
