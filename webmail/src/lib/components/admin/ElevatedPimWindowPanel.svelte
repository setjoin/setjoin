<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const fields = [
		'activeWindows', 'stepUpOrQuorumDenials', 'sodConflictRefusals', 'revokedActivationLatches'
	] as const;
	type Field = (typeof fields)[number];

	/** Server totals for one authorized scope. Each revoked activation counts once, regardless of retries. */
	export type ElevatedPimWindowReport = Readonly<Record<Field, number>>;

	function snapshot(report: ElevatedPimWindowReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const counts = {} as Record<Field, number>;
			for (const field of fields) {
				// An earlier getter may have removed this field. Never read a prototype fallback.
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
		title: 'Just-in-time role elevation (PIM)',
		activeWindows: 'Active elevation windows',
		stepUpOrQuorumDenials: 'Step-up or approval quorum denials',
		sodConflictRefusals: 'Separation of duties (SoD) refusals',
		revokedActivationLatches: 'Permanently revoked activations',
		empty: 'No role elevation activity reported.',
		active: 'Temporary role access is active.',
		denied: 'Some requests lacked step-up verification or enough approvals.',
		conflict: 'Conflicting duties blocked role activation.',
		revoked: 'Revoked activations remain blocked.',
		unavailable: 'Role elevation counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', refreshing: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: '角色即时提权（PIM）',
			activeWindows: '生效中的提权窗口数',
			stepUpOrQuorumDenials: '因未通过加强验证或审批人数不足而被拒绝的次数',
			sodConflictRefusals: '因职责分离（SoD）冲突而被拒绝的次数',
			revokedActivationLatches: '已永久撤销的角色激活数',
			empty: '暂无角色提权记录。',
			active: '临时角色权限已生效。',
			denied: '部分申请未通过加强验证或未获得足够的审批。',
			conflict: '职责冲突导致角色无法激活。',
			revoked: '已撤销的角色激活无法恢复。',
			unavailable: '暂时无法获取角色提权统计数据。请您稍后再试。',
			refresh: '刷新统计', refreshing: '正在刷新统计…', requested: '已请求刷新。',
			failed: '无法刷新统计数据。请您重试。'
		},
		de: {
			title: 'Befristete Rollenaktivierung (PIM)',
			activeWindows: 'Aktive Zeitfenster für erhöhte Rechte',
			stepUpOrQuorumDenials: 'Ablehnungen wegen fehlender Zusatzprüfung oder Freigaben',
			sodConflictRefusals: 'Ablehnungen wegen Verstößen gegen die Funktionstrennung (SoD)',
			revokedActivationLatches: 'Dauerhaft widerrufene Aktivierungen',
			empty: 'Keine Rollenaktivierungen oder Ablehnungen gemeldet.',
			active: 'Befristete Rollenrechte sind aktiv.',
			denied: 'Bei einigen Anträgen fehlte die zusätzliche Identitätsprüfung oder die nötige Anzahl an Freigaben.',
			conflict: 'Unvereinbare Aufgaben verhinderten die Rollenaktivierung.',
			revoked: 'Widerrufene Aktivierungen bleiben gesperrt.',
			unavailable: 'Die Rollenstatistik ist nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Statistik aktualisieren', refreshing: 'Statistik wird aktualisiert…',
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
		/** Replace on scope or session changes. Null withdraws both counts and refresh. */
		report: ElevatedPimWindowReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const view = $derived(snapshot(report));
	const action = $derived(view && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'refreshing' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'refreshing');
	const status = $derived.by(() => {
		if (!view) return { text: copy.unavailable, warning: true };
		const notices: string[] = [];
		if (view.stepUpOrQuorumDenials) notices.push(copy.denied);
		if (view.sodConflictRefusals) notices.push(copy.conflict);
		if (view.revokedActivationLatches) notices.push(copy.revoked);
		const warning = notices.length > 0 || phase === 'failed';
		if (view.activeWindows) notices.unshift(copy.active);
		if (!notices.length) notices.push(copy.empty);
		if (phase) notices.push(copy[phase]);
		return { text: notices.join($locale === "zh" ? "" : " "), warning };
	});

	function format(n: number) {
		return numbers.format(n).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
	}

	let header: HTMLElement;
	let heading: HTMLHeadingElement;
	$effect.pre(() => {
		// Retire feedback with its report and callback. Transfer focus before removing the button.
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

<section class="pim-window" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-busy={busy} aria-disabled={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					{#if busy}
						<span class="spinner" aria-hidden="true"><Spinner size={16} label={copy.refreshing} /></span>
					{:else}
						<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />
					{/if}
				{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true">
		<span class="dot" aria-hidden="true" class:warning={status.warning}></span>{status.text}
	</p>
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
</section>

<style>
	.pim-window {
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
		font-size: var(--text-md);
		font-weight: var(--weight-semibold);
		font-variant-numeric: tabular-nums;
	}
	.dot {
		display: inline-block;
		vertical-align: middle;
		width: var(--space-2);
		height: var(--space-2);
		margin-inline-end: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.warning { background: var(--warning-solid); }
	.spinner { display: inline-flex; }
	.pim-window :global(button.sj-btn) {
		min-height: var(--control-height);
		height: auto;
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
	}
	.pim-window :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.pim-window :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.pim-window :global(button.sj-btn) { border-color: var(--text-caption); }
		.pim-window :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.pim-window :global(button.sj-btn[aria-disabled='true']),
		.pim-window :global(button.sj-btn[aria-disabled='true']:hover),
		.pim-window :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .pim-window :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.pim-window, .pim-window :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.pim-window, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.dot { border: 1px solid CanvasText; }
		.pim-window :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.pim-window :global(button.sj-btn[aria-disabled='true']),
		.pim-window :global(button.sj-btn[aria-disabled='true']:hover),
		.pim-window :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .pim-window :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
