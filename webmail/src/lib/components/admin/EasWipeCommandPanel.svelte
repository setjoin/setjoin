<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const commands = ['pending', 'acknowledged', 'executed'] as const;
	const safeguards = ['dualApprovalBlocks', 'latchedWipeFences', 'staleCommandRefusals'] as const;
	const fields = [...commands, ...safeguards] as const;
	type Field = (typeof fields)[number];

	/** Authorized server aggregates. Only the server tracks fences across device bindings. */
	export type EasWipeCommandReport = Readonly<Record<Field, number>>;

	function snapshot(report: EasWipeCommandReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const counts = {} as Record<Field, number>;
			for (const field of fields) {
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
		title: 'ActiveSync remote wipe',
		pending: 'Pending', acknowledged: 'Acknowledged', executed: 'Executed',
		receipt: 'Acknowledgment confirms receipt only. Neither receipt nor execution restores access.',
		protection: 'Approval and access controls',
		dualApprovalBlocks: 'Blocked for missing dual approval',
		latchedWipeFences: 'Latched wipe fences', staleCommandRefusals: 'Stale commands refused',
		fenced: 'Access remains blocked for fenced devices.',
		approval: 'Two different administrators must approve each wipe.',
		stale: 'Stale commands cannot be reused.',
		unavailable: 'Remote wipe status is unavailable. Please try again later.',
		refresh: 'Refresh status', refreshing: 'Refreshing status…', requested: 'Refresh requested.',
		failed: 'Refresh failed. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'ActiveSync 远程擦除',
			pending: '待处理', acknowledged: '已确认收到', executed: '已执行',
			receipt: '确认收到只表示设备已收到命令。收到或执行命令均不会恢复访问权限。',
			protection: '审批与访问控制',
			dualApprovalBlocks: '因缺少双人审批而被阻止的命令',
			latchedWipeFences: '持续生效的擦除访问限制', staleCommandRefusals: '已拒绝的过期命令',
			fenced: '受擦除限制的设备仍无法访问。',
			approval: '每次擦除都须由两名不同的管理员批准。',
			stale: '过期命令无法重复使用。',
			unavailable: '暂时无法获取远程擦除状态。请您稍后再试。',
			refresh: '刷新状态', refreshing: '正在刷新状态…', requested: '已请求刷新。',
			failed: '刷新失败。请您重试。'
		},
		de: {
			title: 'ActiveSync-Fernlöschung',
			pending: 'Ausstehend', acknowledged: 'Empfang bestätigt', executed: 'Ausgeführt',
			receipt: 'Die Bestätigung belegt nur den Empfang. Weder Empfang noch Ausführung stellen den Zugriff wieder her.',
			protection: 'Freigaben und Zugriffsschutz',
			dualApprovalBlocks: 'Wegen fehlender zweiter Freigabe blockiert',
			latchedWipeFences: 'Fortbestehende Zugriffssperren nach Löschbefehl',
			staleCommandRefusals: 'Abgewiesene veraltete Befehle',
			fenced: 'Der Zugriff bleibt für gesperrte Geräte blockiert.',
			approval: 'Zwei verschiedene Administratoren müssen jede Löschung freigeben.',
			stale: 'Veraltete Befehle können nicht erneut verwendet werden.',
			unavailable: 'Der Status der Fernlöschung ist nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Status aktualisieren', refreshing: 'Status wird aktualisiert…',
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
		/** Replace on scope changes. Null withdraws both counts and refresh. */
		report: EasWipeCommandReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const view = $derived(snapshot(report));
	const action = $derived(view && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'refreshing' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'refreshing');
	const status = $derived(view ? [
		view.latchedWipeFences > 0 && copy.fenced,
		copy.approval,
		view.staleCommandRefusals > 0 && copy.stale,
		phase && copy[phase]
	].filter(Boolean).join($locale === "zh" ? "" : " ") : copy.unavailable);
	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	function format(n: number) {
		return numbers.format(n).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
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

<section class="eas-wipe" lang={$locale} aria-labelledby="{uid}-title">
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
		{#snippet metrics(keys: readonly Field[])}
			<dl>
				{#each keys as key (key)}
					<div>
						<dt>{copy[key]}</dt>
						<dd><bdi dir="auto">{format(view[key])}</bdi></dd>
					</div>
				{/each}
			</dl>
		{/snippet}
		{@render metrics(commands)}
		<p>{copy.receipt}</p>
		<h3>{copy.protection}</h3>
		{@render metrics(safeguards)}
	{/if}
	<p id="{uid}-status" role="status" aria-atomic="true"
		class:warning={!view || view.dualApprovalBlocks > 0 || view.latchedWipeFences > 0 || view.staleCommandRefusals > 0 || phase === 'failed'}>
		<span class="status-dot" aria-hidden="true"></span>{status}
	</p>
</section>

<style>
	.eas-wipe {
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
	h2, h3, dl, dd, p { margin: 0; }
	h2 { font-size: var(--text-xl); }
	h3 {
		font-size: var(--text-md);
		border-block-start: 1px solid var(--border-default);
		padding-block-start: var(--space-3);
	}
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
	.eas-wipe :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		white-space: normal;
		overflow-wrap: anywhere;
		padding-block: var(--space-1);
	}
	.eas-wipe :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.eas-wipe :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.eas-wipe :global(button.sj-btn) { border-color: var(--border-active); }
		.eas-wipe :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.eas-wipe :global(button.sj-btn[aria-disabled='true']),
		.eas-wipe :global(button.sj-btn[aria-disabled='true']:hover),
		.eas-wipe :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
		}
		h2:focus, .eas-wipe :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.eas-wipe, .eas-wipe :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.eas-wipe, dt, p, .warning { color: CanvasText; }
		h3 { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.eas-wipe :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.eas-wipe :global(button.sj-btn[aria-disabled='true']),
		.eas-wipe :global(button.sj-btn[aria-disabled='true']:hover),
		.eas-wipe :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .eas-wipe :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
