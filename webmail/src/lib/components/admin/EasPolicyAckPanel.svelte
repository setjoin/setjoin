<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const fields = ['acknowledged', 'expiredRefusals', 'replayBlocks', 'wipeFencedDevices'] as const;
	/** The first three counts are Provision events. The last counts devices in a terminal state. */
	export type EasPolicyAckSummary = Readonly<Record<(typeof fields)[number], number>>;

	const en = {
		title: 'ActiveSync Provision',
		acknowledged: 'PolicyKey acknowledgments',
		expiredRefusals: 'Expired challenges refused',
		replayBlocks: 'Replays blocked',
		wipeFencedDevices: 'Devices blocked by remote wipe',
		fenced: 'A remote wipe permanently blocks the affected enrollments. A new PolicyKey cannot restore access.',
		refused: 'Devices need a fresh challenge after an expired or replayed request.',
		received: 'A PolicyKey acknowledgment alone does not grant access.',
		empty: 'No acknowledgments, refusals, replays or wipe blocks were reported.',
		unavailable: 'Provision status is unavailable. Please try again later.',
		refresh: 'Refresh status', pending: 'Refreshing status…', requested: 'Refresh requested.',
		failed: 'Could not refresh the status. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'ActiveSync Provision',
			acknowledged: 'PolicyKey 确认次数',
			expiredRefusals: '因质询过期而拒绝的请求数',
			replayBlocks: '已拦截的重放请求数',
			wipeFencedDevices: '因远程擦除而被阻止访问的设备数',
			fenced: '远程擦除会永久阻止设备通过原有注册信息访问。新的 PolicyKey 也无法恢复访问权限。',
			refused: '请求因质询过期或重放而被拒绝后，设备需要获取新的质询。',
			received: '仅确认 PolicyKey 不会授予访问权限。',
			empty: '暂无确认、拒绝、重放或远程擦除阻止访问的记录。',
			unavailable: '暂时无法获取 Provision 状态。请您稍后再试。',
			refresh: '刷新状态', pending: '正在刷新状态…', requested: '已请求刷新。',
			failed: '无法刷新状态。请您重试。'
		},
		de: {
			title: 'ActiveSync Provision',
			acknowledged: 'PolicyKey-Bestätigungen',
			expiredRefusals: 'Ablehnungen wegen abgelaufener Challenges',
			replayBlocks: 'Blockierte Replay-Versuche',
			wipeFencedDevices: 'Durch Fernlöschung gesperrte Geräte',
			fenced: 'Eine Fernlöschung sperrt die betroffenen Geräteregistrierungen dauerhaft. Ein neuer PolicyKey kann den Zugriff nicht wiederherstellen.',
			refused: 'Nach Ablauf oder erneuter Verwendung einer Challenge benötigt das Gerät eine neue Challenge.',
			received: 'Eine PolicyKey-Bestätigung allein gewährt keinen Zugriff.',
			empty: 'Es wurden keine Bestätigungen, Ablehnungen, Replay-Versuche oder Sperren durch Fernlöschung gemeldet.',
			unavailable: 'Der Provision-Status ist nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Status aktualisieren', pending: 'Status wird aktualisiert…', requested: 'Aktualisierung angefordert.',
			failed: 'Der Status konnte nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;

	function snapshot(summary: EasPolicyAckSummary | null) {
		if (!summary || typeof summary !== 'object' || Array.isArray(summary)) return null;
		// Read only the four aggregates. Never copy or enumerate per-device data.
		if (!fields.every(field => Object.hasOwn(summary, field))) return null;
		const { acknowledged, expiredRefusals, replayBlocks, wipeFencedDevices } = summary;
		const counts = { acknowledged, expiredRefusals, replayBlocks, wipeFencedDevices };
		return fields.every(field => Number.isSafeInteger(counts[field]) && counts[field] >= 0) ? counts : null;
	}
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';

	let { summary, onRefresh }: {
		/** Replace on scope changes. Null withdraws the snapshot and its action. */
		summary: EasPolicyAckSummary | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived({ ...messages[$locale], numbers: new Intl.NumberFormat(localeCode()) });
	const counts = $derived(snapshot(summary));
	const action = $derived(counts && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const notice = $derived.by(() => {
		if (!counts) return 'unavailable';
		if (counts.wipeFencedDevices) return 'fenced';
		if (counts.expiredRefusals || counts.replayBlocks) return 'refused';
		return counts.acknowledged ? 'received' : 'empty';
	});
	const status = $derived([copy[notice], phase && copy[phase]].filter(Boolean).join($locale === "zh" ? "" : " "));
	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	function format(n: number) {
		return copy.numbers.format(n || 0).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
	}

	$effect.pre(() => {
		// Each snapshot and callback pair owns its feedback, independently of locale.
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

<section class="eas-ack" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-busy={busy} aria-disabled={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					{#if busy}
						<span aria-hidden="true"><Spinner size={16} label={copy.pending} /></span>
					{:else}
						<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />
					{/if}
				{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true"
		class:eas-warning={!counts || notice === 'refused' || notice === 'fenced' || phase === 'failed'}>
		<span class="eas-dot" aria-hidden="true"></span>{status}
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
	.eas-ack {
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
	h2, p, dl, dd { margin: 0; }
	h2 { font-size: var(--text-xl); }
	dt, p { color: var(--text-secondary); }
	.eas-dot {
		display: inline-block;
		vertical-align: middle;
		margin-inline-end: var(--space-2);
		width: var(--space-2);
		height: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.eas-warning { color: var(--text-primary); font-weight: var(--weight-medium); }
	.eas-warning .eas-dot { background: var(--warning-solid); }
	dl {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 20ch), 1fr));
		gap: var(--space-3);
		padding-block-start: var(--space-3);
		border-block-start: 1px solid var(--border-default);
	}
	dl div { display: grid; min-width: 0; align-content: space-between; }
	dd {
		font-variant-numeric: tabular-nums;
		font-weight: var(--weight-semibold);
		font-size: var(--text-xl);
	}
	.eas-ack :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		border-color: var(--border-hover);
	}
	.eas-ack :global(button.sj-btn:hover:not([aria-disabled='true'])) {
		border-color: var(--border-active);
	}
	.eas-ack :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.eas-ack :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.eas-ack :global(button.sj-btn[aria-disabled='true']),
		.eas-ack :global(button.sj-btn[aria-disabled='true']:hover),
		.eas-ack :global(button.sj-btn[aria-disabled='true']:active) {
			opacity: 0.5;
			background: var(--surface-card);
			border-color: var(--border-default);
		}
		h2:focus, .eas-ack :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.eas-ack, .eas-ack :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.eas-ack, p, dt, .eas-warning { color: CanvasText; }
		dl { border-color: CanvasText; }
		.eas-dot { border: 1px solid CanvasText; }
		.eas-ack :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.eas-ack :global(button.sj-btn[aria-disabled='true']),
		.eas-ack :global(button.sj-btn[aria-disabled='true']:hover),
		.eas-ack :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .eas-ack :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
