<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const guards = ['unauthorizedDenials', 'expiredGrantBlocks', 'legalHoldLatches'] as const;
	const fields = ['admittedSends', ...guards] as const;
	type Field = (typeof fields)[number];

	/** Independent Send on Behalf counts for one authorized scope. Admission does not imply delivery. */
	export type MailboxSharedSobReport = Readonly<Record<Field, number>>;

	function snapshot(report: MailboxSharedSobReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const counts: Record<Field, number> = Object.create(null);
			for (const field of fields) {
				// A preceding getter could have removed this own property.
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
		title: 'Send on Behalf for shared mailboxes',
		admittedSends: 'Admitted sends',
		unauthorizedDenials: 'Unauthorized sends denied',
		expiredGrantBlocks: 'Sends blocked by expired grants',
		legalHoldLatches: 'Legal hold latches',
		warnings: {
			unauthorizedDenials: 'Unauthorized send requests were denied.',
			expiredGrantBlocks: 'Expired grants blocked sending.',
			legalHoldLatches: 'Legal hold restrictions took effect.'
		},
		clear: 'No denials, blocks or legal hold latches reported.',
		unavailable: 'Send on Behalf counts are unavailable. Please try again later.',
		refresh: 'Refresh counts',
		refreshing: 'Refreshing counts…',
		requested: 'Refresh requested.',
		failed: 'Refresh failed. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: '代表共享邮箱发送',
			admittedSends: '允许发送次数',
			unauthorizedDenials: '因未获授权而拒绝发送的次数',
			expiredGrantBlocks: '因授权过期而拦截发送的次数',
			legalHoldLatches: '法律保留锁定次数',
			warnings: {
				unauthorizedDenials: '已拒绝未经授权的发送请求。',
				expiredGrantBlocks: '部分发送请求因授权过期而被拦截。',
				legalHoldLatches: '法律保留限制已生效。'
			},
			clear: '暂无拒绝、拦截或法律保留锁定记录。',
			unavailable: '暂时无法获取代表共享邮箱发送的统计数据。请您稍后再试。',
			refresh: '刷新统计',
			refreshing: '正在刷新统计…',
			requested: '已请求刷新。',
			failed: '刷新失败。请您重试。'
		},
		de: {
			title: 'Senden im Auftrag freigegebener Postfächer',
			admittedSends: 'Zugelassene Sendevorgänge',
			unauthorizedDenials: 'Abgelehnte Sendeversuche ohne Berechtigung',
			expiredGrantBlocks: 'Blockierte Sendeversuche wegen abgelaufener Berechtigungen',
			legalHoldLatches: 'Gesetzliche Aufbewahrungssperren',
			warnings: {
				unauthorizedDenials: 'Sendeversuche ohne Berechtigung wurden abgelehnt.',
				expiredGrantBlocks: 'Abgelaufene Berechtigungen haben den Versand blockiert.',
				legalHoldLatches: 'Gesetzliche Aufbewahrungssperren sind in Kraft getreten.'
			},
			clear: 'Keine Ablehnungen, Blockierungen oder Aufbewahrungssperren gemeldet.',
			unavailable: 'Die Statistik für „Senden im Auftrag“ ist nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Zahlen aktualisieren',
			refreshing: 'Zahlen werden aktualisiert…',
			requested: 'Aktualisierung angefordert.',
			failed: 'Aktualisierung fehlgeschlagen. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace on session or scope changes. Null withdraws both counts and refresh. */
		report: MailboxSharedSobReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const view = $derived(snapshot(report));
	const action = $derived.by(() => {
		if (!view) return null;
		const run = onRefresh;
		return typeof run === 'function' ? { run } : null;
	});
	let phase = $state<'refreshing' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'refreshing');
	const warnings = $derived(view
		? guards.filter(key => view[key] > 0).map(key => copy.warnings[key])
		: []);
	const status = $derived.by(() => {
		if (!view) return copy.unavailable;
		const parts = warnings.length ? [...warnings] : [copy.clear];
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
		// A new snapshot or callback retires the previous request and its feedback.
		phase = undefined;
		if (!action && header?.contains(document.activeElement)) heading.focus();
	});

	async function refresh() {
		const current = action;
		if (!current || busy) return;
		phase = 'refreshing';
		try {
			const { run } = current;
			await run();
			if (current === action) phase = 'requested';
		} catch {
			if (current === action) phase = 'failed';
		}
	}
</script>

<section class="mailbox-shared-sob" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-disabled={busy} aria-busy={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				<span class="refresh-icon" aria-hidden="true">
					{#if busy}
						<Spinner size={16} label={copy.refreshing} />
					{:else}
						<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />
					{/if}
				</span>
				{copy.refresh}
			</Button>
		{/if}
	</header>
	{#if view}
		<dl>
			{#each fields as field (field)}
				<div>
					<dt>{copy[field]}</dt>
					<dd><bdi dir="auto">{format(view[field])}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
	<p id="{uid}-status" role="status" aria-atomic="true"
		class:warning={!view || warnings.length > 0 || phase === 'failed'}>
		<span class="status-dot" aria-hidden="true"></span>{status}
	</p>
</section>

<style>
	.mailbox-shared-sob {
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
		align-items: center;
		flex-wrap: wrap;
		justify-content: space-between;
		gap: var(--space-2);
	}
	h2, dl, dd, p { margin: 0; }
	h2 { font-size: var(--text-xl); }
	dl {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 22ch), 1fr));
		gap: var(--space-3);
	}
	dl div { display: grid; align-content: space-between; min-width: 0; }
	dt, p { color: var(--text-secondary); }
	dd {
		font-size: var(--text-xl);
		font-weight: var(--weight-semibold);
		font-variant-numeric: tabular-nums;
	}
	.status-dot {
		display: inline-block;
		vertical-align: middle;
		margin-inline-end: var(--space-2);
		width: var(--space-2);
		height: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.warning { color: var(--text-primary); font-weight: var(--weight-medium); }
	.warning .status-dot { background: var(--warning-solid); }
	.refresh-icon { display: inline-flex; flex: none; }
	.mailbox-shared-sob :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		white-space: normal;
		overflow-wrap: anywhere;
		padding-block: var(--space-1);
	}
	.mailbox-shared-sob :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.mailbox-shared-sob :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.mailbox-shared-sob :global(button.sj-btn) { border-color: var(--border-active); }
		.mailbox-shared-sob :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.mailbox-shared-sob :global(button.sj-btn[aria-disabled='true']),
		.mailbox-shared-sob :global(button.sj-btn[aria-disabled='true']:hover),
		.mailbox-shared-sob :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .mailbox-shared-sob :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.mailbox-shared-sob, .mailbox-shared-sob :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.mailbox-shared-sob, dt, p, .warning { color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.mailbox-shared-sob :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.mailbox-shared-sob :global(button.sj-btn[aria-disabled='true']),
		.mailbox-shared-sob :global(button.sj-btn[aria-disabled='true']:hover),
		.mailbox-shared-sob :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .mailbox-shared-sob :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
