<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const restrictions = ['brokenInheritanceDenials', 'crossTenantBlocks', 'legalHoldLatches'] as const;
	const fields = ['admittedUpdates', ...restrictions] as const;
	type Field = (typeof fields)[number];

	/** Authorized totals for one scope. An admitted update may still be pending. */
	export type MailboxFolderAclInheritReport = Readonly<Record<Field, number>>;

	function snapshot(report: MailboxFolderAclInheritReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const counts = Object.create(null) as Record<Field, number>;
			for (const key of fields) {
				// A getter can remove a later own field. Never fall back to inherited data.
				if (!Object.hasOwn(report, key)) return null;
				const n = report[key];
				if (!Number.isSafeInteger(n) || n < 0) return null;
				counts[key] = n || 0;
			}
			return counts;
		} catch {
			return null;
		}
	}

	const en = {
		title: 'Mailbox folder ACL inheritance',
		description: 'Subfolders can inherit permissions from the parent folder’s access control list (ACL).',
		admittedUpdates: 'Admitted updates',
		brokenInheritanceDenials: 'Denials for broken inheritance',
		crossTenantBlocks: 'Cross-tenant blocks',
		legalHoldLatches: 'Legal hold latches',
		warnings: {
			brokenInheritanceDenials: 'Broken permission inheritance caused updates to be denied.',
			crossTenantBlocks: 'Cross-tenant updates were blocked.',
			legalHoldLatches: 'Legal hold protection was triggered.'
		},
		clear: 'Updates were admitted. No denials, blocks or legal holds were reported.',
		empty: 'No folder ACL activity was reported.',
		unavailable: 'Folder ACL counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: '邮箱文件夹访问控制列表继承',
			description: '子文件夹可以继承父文件夹访问控制列表（ACL）中的权限。',
			admittedUpdates: '获准的更新次数',
			brokenInheritanceDenials: '因权限继承中断被拒的更新次数',
			crossTenantBlocks: '跨租户更新拦截次数',
			legalHoldLatches: '法律保留锁定次数',
			warnings: {
				brokenInheritanceDenials: '部分更新因权限继承中断而被拒绝。',
				crossTenantBlocks: '已拦截跨租户更新。',
				legalHoldLatches: '已触发法律保留锁定。'
			},
			clear: '已有更新获准，未报告拒绝、拦截或法律保留锁定。',
			empty: '暂无文件夹访问控制列表活动记录。',
			unavailable: '暂时无法获取文件夹权限统计数据。请您稍后再试。',
			refresh: '刷新统计数据', pending: '正在刷新统计数据…', requested: '已请求刷新。',
			failed: '无法刷新统计数据。请您重试。'
		},
		de: {
			title: 'ACL-Vererbung für Postfachordner',
			description: 'Unterordner können Berechtigungen aus der Zugriffssteuerungsliste (ACL) des übergeordneten Ordners erben.',
			admittedUpdates: 'Zugelassene Änderungen',
			brokenInheritanceDenials: 'Ablehnungen wegen unterbrochener Vererbung',
			crossTenantBlocks: 'Blockierte mandantenübergreifende Änderungen',
			legalHoldLatches: 'Sperren zur Beweissicherung',
			warnings: {
				brokenInheritanceDenials: 'Änderungen wurden wegen unterbrochener Rechtevererbung abgelehnt.',
				crossTenantBlocks: 'Mandantenübergreifende Änderungen wurden blockiert.',
				legalHoldLatches: 'Die Sperre zur Beweissicherung wurde ausgelöst.'
			},
			clear: 'Änderungen wurden zugelassen. Es wurden keine Ablehnungen oder Sperren gemeldet.',
			empty: 'Es wurden keine Aktivitäten zu Ordnerberechtigungen gemeldet.',
			unavailable: 'Die Statistik zu Ordnerberechtigungen ist nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Zahlen aktualisieren', pending: 'Zahlen werden aktualisiert…', requested: 'Aktualisierung angefordert.',
			failed: 'Die Zahlen konnten nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace on scope or session change. Null withdraws both counts and refresh. */
		report: MailboxFolderAclInheritReport | null;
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
	const warnings = $derived(restrictions.filter(key => counts?.[key]).map(key => copy.warnings[key]));
	const warning = $derived(!counts || warnings.length > 0 || phase === 'failed');
	const status = $derived.by(() => {
		if (!counts) return copy.unavailable;
		const notices = warnings.length ? warnings : [counts.admittedUpdates ? copy.clear : copy.empty];
		return (phase ? [...notices, copy[phase]] : notices).join($locale === "zh" ? "" : " ");
	});
	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	function format(n: number) {
		return copy.numbers.format(n)
			.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "")
			.replace(/[\p{Zs}\p{Variation_Selector}\u115f\u1160\u3164\uffa0]/gu, '');
	}

	$effect.pre(() => {
		// Retire feedback with its inputs and move focus before removing the button.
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

<section class="mailbox-folder-acl-inherit" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 bind:this={heading} id="{uid}-title" tabindex="-1">{copy.title}</h2>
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
	<p>{copy.description}</p>
	<p id="{uid}-status" role="status" aria-atomic="true" class:warning>
		<span class="status-dot" aria-hidden="true"></span>{status}
	</p>
	{#if counts}
		<dl>
			{#each fields as key (key)}
				<div>
					<dt>{copy[key]}</dt>
					<dd><bdi dir="auto">{format(counts[key])}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.mailbox-folder-acl-inherit {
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
	header, dl > div {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-1) var(--space-3);
	}
	h2, p, dl, dd { margin: 0; }
	h2 { font-size: var(--text-xl); }
	dt, p { color: var(--text-secondary); }
	dl {
		display: grid;
		gap: var(--space-2);
		padding-block-start: var(--space-3);
		border-block-start: 1px solid var(--border-default);
	}
	dd {
		font-size: var(--text-md);
		font-weight: var(--weight-semibold);
		font-variant-numeric: tabular-nums;
	}
	.status-dot {
		display: inline-block;
		vertical-align: middle;
		margin-inline-end: var(--space-2);
		width: var(--badge-dot-size);
		height: var(--badge-dot-size);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.warning .status-dot { background: var(--warning-solid); }
	.refresh-spinner { display: inline-flex; }
	.mailbox-folder-acl-inherit :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		border-color: var(--border-active);
	}
	.mailbox-folder-acl-inherit :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.mailbox-folder-acl-inherit :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.mailbox-folder-acl-inherit :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.mailbox-folder-acl-inherit :global(button.sj-btn[aria-disabled='true']),
		.mailbox-folder-acl-inherit :global(button.sj-btn[aria-disabled='true']:hover),
		.mailbox-folder-acl-inherit :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .mailbox-folder-acl-inherit :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.mailbox-folder-acl-inherit, .mailbox-folder-acl-inherit :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.mailbox-folder-acl-inherit, dt, p { color: CanvasText; }
		dl { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.mailbox-folder-acl-inherit :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.mailbox-folder-acl-inherit :global(button.sj-btn[aria-disabled='true']),
		.mailbox-folder-acl-inherit :global(button.sj-btn[aria-disabled='true']:hover),
		.mailbox-folder-acl-inherit :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .mailbox-folder-acl-inherit :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
