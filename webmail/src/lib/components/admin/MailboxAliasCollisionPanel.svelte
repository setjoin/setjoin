<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = [
		'admittedAliases', 'collisionDenials', 'primaryUniquenessBlocks', 'legalHoldLatches'
	] as const;
	type Metric = (typeof metrics)[number];

	/** Aggregate proxy-address events for one authorized scope. Replace on scope or
	 * session change. Pass null to withdraw both the counts and refresh action. */
	export type MailboxAliasCollisionReport = Readonly<Record<Metric, number>>;

	function snapshot(report: MailboxAliasCollisionReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const counts = {} as Record<Metric, number>;
			for (const key of metrics) {
				// A getter can delete the next field. Check ownership at each read.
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
		title: 'Mailbox alias collisions',
		admittedAliases: 'Aliases admitted',
		collisionDenials: 'Aliases denied due to collisions',
		primaryUniquenessBlocks: 'Duplicate primary addresses blocked',
		legalHoldLatches: 'Persistent legal holds applied',
		collision: 'Address collisions prevented alias additions.',
		primary: 'Duplicate primary addresses were blocked.',
		hold: 'Legal holds took effect.',
		quiet: 'No collisions, duplicate primary addresses or legal holds reported.',
		unavailable: 'Alias counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: '邮箱别名冲突',
			admittedAliases: '获准添加的别名数',
			collisionDenials: '因地址冲突被拒绝的别名数',
			primaryUniquenessBlocks: '拦截重复主地址的次数',
			legalHoldLatches: '持续法律保留生效次数',
			collision: '因地址冲突，部分别名未能添加。',
			primary: '已拦截重复的主地址。',
			hold: '法律保留已生效。',
			quiet: '未报告地址冲突、重复主地址或法律保留。',
			unavailable: '暂时无法获取别名统计信息。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新统计信息…', requested: '已请求刷新统计信息。',
			failed: '无法刷新统计信息。请您重试。'
		},
		de: {
			title: 'Konflikte bei Postfachaliasen',
			admittedAliases: 'Zugelassene Aliase',
			collisionDenials: 'Wegen Adresskonflikten abgelehnte Aliase',
			primaryUniquenessBlocks: 'Blockierte doppelte Primäradressen',
			legalHoldLatches: 'Aktivierte dauerhafte Aufbewahrungspflichten',
			collision: 'Adresskonflikte verhinderten das Hinzufügen von Aliasen.',
			primary: 'Doppelte Primäradressen wurden blockiert.',
			hold: 'Gesetzliche Aufbewahrungspflichten traten in Kraft.',
			quiet: 'Keine Adresskonflikte, doppelten Primäradressen oder Aufbewahrungspflichten gemeldet.',
			unavailable: 'Die Aliasstatistik ist nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Zahlen aktualisieren', pending: 'Zahlen werden aktualisiert…',
			requested: 'Aktualisierung angefordert.',
			failed: 'Die Zahlen konnten nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';

	let { report, onRefresh }: {
		report: MailboxAliasCollisionReport | null;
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
	const separator = $derived($locale === "zh" ? "" : " ");
	const findings = $derived(counts && [
		counts.collisionDenials && copy.collision,
		counts.primaryUniquenessBlocks && copy.primary,
		counts.legalHoldLatches && copy.hold
	].filter(Boolean).join(separator));
	const status = $derived(counts
		? [findings || copy.quiet, phase && copy[phase]].filter(Boolean).join(separator)
		: copy.unavailable);

	function format(n: number) {
		return copy.numbers.format(n).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
	}

	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	$effect.pre(() => {
		// Retire old feedback and move focus while the disappearing button is still connected.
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

<section class="mailbox-alias-collision" lang={$locale} aria-labelledby="{uid}-title">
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
	<p id="{uid}-status" role="status" aria-atomic="true"
		class:warning={!counts || !!findings || phase === 'failed'}>
		<span class="status-dot" aria-hidden="true"></span>{status}
	</p>
	{#if counts}
		<dl>
			{#each metrics as key (key)}
				<div>
					<dt>{copy[key]}</dt>
					<dd><bdi dir="auto">{format(counts[key])}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.mailbox-alias-collision {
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
	h2, p, dl, dd { margin: 0; }
	h2 { font-size: var(--text-xl); }
	header {
		display: flex;
		align-items: center;
		justify-content: space-between;
		flex-wrap: wrap;
		gap: var(--space-2);
	}
	dl {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 24ch), 1fr));
		gap: var(--space-3);
	}
	dl > div {
		display: grid;
		align-content: space-between;
		gap: var(--space-1);
		padding-block-start: var(--space-3);
		border-block-start: 1px solid var(--border-default);
	}
	dt, p { color: var(--text-secondary); }
	dd {
		font-size: var(--text-lg);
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
	.warning .status-dot { background: var(--warning-solid); }
	.refresh-spinner { display: inline-flex; }
	.mailbox-alias-collision :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		border-color: var(--border-hover);
	}
	.mailbox-alias-collision :global(button.sj-btn:hover:not([aria-disabled='true'])) {
		border-color: var(--border-active);
	}
	.mailbox-alias-collision :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.mailbox-alias-collision :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.mailbox-alias-collision :global(button.sj-btn[aria-disabled='true']),
		.mailbox-alias-collision :global(button.sj-btn[aria-disabled='true']:hover),
		.mailbox-alias-collision :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .mailbox-alias-collision :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.mailbox-alias-collision, .mailbox-alias-collision :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.mailbox-alias-collision, dt, p { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.mailbox-alias-collision :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.mailbox-alias-collision :global(button.sj-btn[aria-disabled='true']),
		.mailbox-alias-collision :global(button.sj-btn[aria-disabled='true']:hover),
		.mailbox-alias-collision :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .mailbox-alias-collision :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
