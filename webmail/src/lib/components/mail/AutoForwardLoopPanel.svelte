<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';
	import { forwardingGuard, MAX_FORWARD_HOPS, type AutoForwardLoopReport as Report, type ForwardingCheck } from '$lib/mail/autoForwardLoop';
	export type { AutoForwardLoopReport } from '$lib/mail/autoForwardLoop';

	const loopVariants = {
		unknown: 'warning', detected: 'danger', clear: 'success', blockedLoops: 'warning', noneReported: 'info'
	} as const;

	const en = {
		title: 'Automatic forwarding',
		off: 'Automatic forwarding is disabled for all domains.',
		internal: 'Only internal forwarding is allowed. External forwarding is blocked.',
		allowlist: 'External forwarding is limited to approved domains.',
		on: 'The policy allows forwarding to all external domains.',
		maxHops: 'Maximum hops', externalRefusals: 'External forwards blocked by policy',
		hopLimitRefusals: 'Forwards blocked at the hop limit', cycleRefusals: 'Forwards blocked by cycle detection',
		adminOverrides: 'Admin overrides',
		precedence: 'Admin policy took precedence over user forwarding rules.',
		review: 'Please review the affected rules.',
		unavailable: 'Forwarding status is unavailable. Please try again later.',
		defaultBlock: 'External forwarding is blocked by default. Your organization must approve it.',
		ceiling: 'Mail can be forwarded at most {limit} hops. Your organization can set a lower limit.',
		unknown: 'Loop check unavailable', detected: 'Loop detected', clear: 'No loop detected',
		blockedLoops: 'Loops blocked', noneReported: 'No loops reported',
		hops: 'Proposed hops', overLimit: 'This change exceeds the hop limit.',
		approved: 'Your organization approved this external destination.',
		blocked: 'External forwarding is blocked for this destination.',
		confirmExternal: 'I confirm that mail may be forwarded outside my organization.',
		confirmInternal: 'I confirm forwarding within my organization.',
		saved: 'Forwarding changes saved.', saveFailed: 'Save could not be confirmed. Check the forwarding settings before retrying.',
		refresh: 'Refresh status', pending: 'Refreshing status…',
		failed: 'Could not refresh the status. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: '自动转发',
			off: '已禁止向所有域自动转发邮件。',
			internal: '仅允许内部转发，禁止向外部域转发邮件。',
			allowlist: '仅允许向已批准的外部域转发邮件。',
			on: '策略允许向所有外部域转发邮件。',
			maxHops: '最大跳数', externalRefusals: '策略拦截的外部转发次数',
			hopLimitRefusals: '达到跳数上限而拦截的转发次数', cycleRefusals: '检测到循环而拦截的转发次数',
			adminOverrides: '管理员策略覆盖次数',
			precedence: '管理员策略已优先于用户转发规则生效。',
			review: '请您检查受影响的规则。',
			unavailable: '暂时无法获取转发状态。请您稍后再试。',
			defaultBlock: '默认禁止向外部转发邮件，须经您的组织批准。',
			ceiling: '邮件最多可转发 {limit} 跳。您的组织可以设置更低的上限。',
			unknown: '循环检测状态未知', detected: '检测到转发循环', clear: '未检测到转发循环',
			blockedLoops: '已拦截转发循环', noneReported: '没有循环报告',
			hops: '更改后的跳数', overLimit: '此更改会超出跳数上限。',
			approved: '您的组织已批准向此外部地址转发邮件。',
			blocked: '禁止向此外部地址转发邮件。',
			confirmExternal: '我确认允许将邮件转发到组织外部。',
			confirmInternal: '我确认允许在组织内部转发邮件。',
			saved: '已保存转发更改。', saveFailed: '无法确认是否已保存。请您先检查转发设置再重试。',
			refresh: '刷新状态', pending: '正在刷新状态…',
			failed: '无法刷新转发状态。请您重试。'
		},
		de: {
			title: 'Automatische Weiterleitung',
			off: 'Die automatische Weiterleitung ist für alle Domänen deaktiviert.',
			internal: 'Nur interne Weiterleitungen sind erlaubt. Externe Weiterleitungen sind gesperrt.',
			allowlist: 'Externe Weiterleitungen sind nur an genehmigte Domänen erlaubt.',
			on: 'Die Richtlinie erlaubt Weiterleitungen an alle externen Domänen.',
			maxHops: 'Maximale Anzahl der Weiterleitungsschritte',
			externalRefusals: 'Durch die Richtlinie blockierte externe Weiterleitungen',
			hopLimitRefusals: 'Wegen des Schrittlimits blockierte Weiterleitungen',
			cycleRefusals: 'Wegen einer Schleife blockierte Weiterleitungen',
			adminOverrides: 'Eingriffe durch die Administratorrichtlinie',
			precedence: 'Die Administratorrichtlinie hatte Vorrang vor den Weiterleitungsregeln der Benutzer.',
			review: 'Prüfen Sie die betroffenen Regeln.',
			unavailable: 'Der Weiterleitungsstatus ist nicht verfügbar. Versuchen Sie es später erneut.',
			defaultBlock: 'Externe Weiterleitungen sind standardmäßig gesperrt. Ihre Organisation muss sie genehmigen.',
			ceiling: 'Höchstens {limit} Weiterleitungsschritte sind möglich. Ihre Organisation kann das Limit senken.',
			unknown: 'Schleifenprüfung nicht verfügbar', detected: 'Schleife erkannt', clear: 'Keine Schleife erkannt',
			blockedLoops: 'Schleifen blockiert', noneReported: 'Keine Schleifen gemeldet',
			hops: 'Geplante Schritte', overLimit: 'Diese Änderung überschreitet das Schrittlimit.',
			approved: 'Ihre Organisation hat dieses externe Ziel genehmigt.',
			blocked: 'Die externe Weiterleitung an dieses Ziel ist gesperrt.',
			confirmExternal: 'Ich bestätige die Weiterleitung von Nachrichten außerhalb meiner Organisation.',
			confirmInternal: 'Ich bestätige die Weiterleitung innerhalb meiner Organisation.',
			saved: 'Änderungen gespeichert.', saveFailed: 'Speichern nicht bestätigt. Prüfen Sie vor einem erneuten Versuch die Einstellungen.',
			refresh: 'Status aktualisieren', pending: 'Status wird aktualisiert…',
			failed: 'Der Status konnte nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Badge, Button, Checkbox } from '$lib/components/ui';
	import { formatNumber, locale, t } from '$lib/i18n';

	let { report, check, onSave, onRefresh }: {
		/** Replace the snapshot on scope changes. Null withdraws both data and actions. */
		report: Report | null;
		check?: ForwardingCheck;
		/** Bound to the checked change. Return true only for a confirmed commit. */
		onSave?: () => Promise<boolean>;
		/** Publish a new report on success and reject on failure. */
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const separator = $derived($locale === 'zh' ? '' : ' ');
	let guard = $derived(forwardingGuard(report, check));
	const view = $derived(guard.view);
	const rows = $derived(view?.rows.map(({ key, n }) => ({
		key, label: copy[key], value: formatNumber(n || 0).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '')
	})));
	const action = $derived(view && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'failed' | null>(null);
	const review = $derived(guard.canReview && typeof onSave === 'function' ? { run: onSave } : null);
	let confirmed = $state.raw<typeof review>(null);
	let savePhase = $state<'saving' | 'saved' | 'saveFailed' | null>(null);
	const busy = $derived(phase === 'pending' || savePhase === 'saving');
	const canSave = $derived(review !== null && confirmed === review && !phase && !busy && savePhase !== 'saved');
	let header: HTMLElement;
	let heading: HTMLHeadingElement;
	let controls = $state<HTMLDivElement>();

	let previousReview: typeof review | undefined;
	$effect.pre(() => {
		// Approval belongs to one report, preflight and callback, even if counts match.
		if (previousReview === review) return;
		previousReview = review;
		confirmed = null;
		savePhase = null;
		if (!review && controls?.contains(document.activeElement)) heading.focus();
	});

	async function save() {
		const current = review;
		if (!current || !canSave) return;
		confirmed = null;
		const fresh = forwardingGuard(report, check);
		if (!fresh.canReview || fresh.external !== guard.external || fresh.hops !== guard.hops
			|| fresh.view?.tier !== view?.tier || fresh.view?.maxHops !== view?.maxHops) {
			guard = fresh;
			return;
		}
		savePhase = 'saving';
		try {
			const saved = await current.run();
			if (review === current) savePhase = saved === true ? 'saved' : 'saveFailed';
		} catch {
			if (review === current) savePhase = 'saveFailed';
		}
	}

	let previousAction: typeof action | undefined;
	$effect.pre(() => {
		// A replacement report or callback retires the previous request, even for equal counts.
		if (previousAction === action) return;
		previousAction = action;
		phase = null;
		if (!action && header?.contains(document.activeElement)) heading.focus();
	});

	async function refresh() {
		const current = action;
		if (!current || busy) return;
		confirmed = null;
		phase = 'pending';
		try {
			await current.run();
			if (action === current) phase = null;
		} catch {
			if (action === current) phase = 'failed';
		}
	}
</script>

<section class="auto-forward" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 bind:this={heading} id="{uid}-title" tabindex="-1">{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-disabled={busy} aria-busy={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p role="status" aria-atomic="true" id="{uid}-status" class:auto-forward-warning={!view || phase === 'failed'}>
		{view ? copy[view.tier] : copy.unavailable}{phase ? separator + copy[phase] : ''}
	</p>
	{#if !view}
		<p>{copy.ceiling.replace('{limit}', String(MAX_FORWARD_HOPS))}</p>
	{/if}
	{#if !view || (guard.hops === null && (view.tier === 'allowlist' || view.tier === 'on'))}
		<p>{copy.defaultBlock}</p>
	{/if}
	<div class="guard" aria-live="polite" aria-atomic="true">
		<Badge dot label={copy[guard.loop]} variant={loopVariants[guard.loop]} />
		{#if view && guard.hops !== null}
			<span>{copy.hops} <bdi>{guard.hops} / {view.maxHops}</bdi></span>
			{#if guard.overLimit}<strong>{copy.overLimit}</strong>{/if}
			{#if guard.external}<span>{guard.externalApproved ? copy.approved : copy.blocked}</span>{/if}
		{/if}
	</div>
	{#if view && rows}
		{#if view.overridden}
			<p role="alert">{copy.precedence}{separator}{copy.review}</p>
		{/if}
		<dl>
			{#each rows as row (row.key)}
				<div>
					<dt>{row.label}</dt>
					<dd><bdi dir="auto">{row.value}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
	{#if review}
		<div class="review" bind:this={controls}>
			<Checkbox label={guard.external ? copy.confirmExternal : copy.confirmInternal}
				disabled={!!phase || busy || savePhase === 'saved'} checked={confirmed === review}
				onchange={event => { confirmed = event.currentTarget.checked ? review : null; }} />
			<Button aria-disabled={!canSave} aria-busy={savePhase === 'saving'} aria-describedby="{uid}-receipt"
				onclick={() => void save()}>
				{savePhase === 'saving' ? t('common.saving') : t('common.save')}
			</Button>
			<p id="{uid}-receipt" aria-live="polite" aria-atomic="true">
				{#if savePhase === 'saved' || savePhase === 'saveFailed'}{copy[savePhase]}{/if}
			</p>
		</div>
	{/if}
</section>

<style>
	.auto-forward {
		display: grid;
		min-width: 0;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-3);
		padding: var(--space-4);
		background: var(--surface-card);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		color: var(--text-primary);
		font-size: var(--text-sm);
		overflow-wrap: anywhere;
	}
	header {
		display: flex;
		align-items: center;
		justify-content: space-between;
		flex-wrap: wrap;
		gap: var(--space-2);
	}
	h2, p, dl, dd { margin: 0; }
	h2 { font-size: var(--text-lg); }
	.guard, .review {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-2) var(--space-3);
	}
	.guard :global(.badge) {
		max-width: 100%;
		white-space: normal;
		height: auto;
		padding-block: var(--space-1);
		font-size: var(--text-sm);
	}
	.guard strong { color: var(--danger-fg); }
	.review {
		border-block-start: 1px solid var(--border-default);
		padding-block-start: var(--space-3);
	}
	.review :global(.sj-check) { min-height: var(--touch-target-min); }
	.review :global(button.sj-btn[aria-disabled='true'][aria-busy='false']) { cursor: not-allowed; }
	.review p:not(:empty) { flex-basis: 100%; }
	[role='status']::before {
		content: '';
		display: inline-block;
		vertical-align: middle;
		width: var(--badge-dot-size);
		height: var(--badge-dot-size);
		border-radius: var(--radius-full);
		margin-inline-end: var(--space-2);
		background: var(--info-solid);
	}
	.auto-forward-warning::before { background: var(--warning-solid); }
	[role='alert'] {
		padding-inline-start: var(--space-3);
		border-inline-start: var(--space-1) solid var(--warning-solid);
		font-weight: var(--weight-medium);
	}
	dl {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 22ch), 1fr));
		gap: var(--space-3);
		padding-block-start: var(--space-3);
		border-block-start: 1px solid var(--border-default);
	}
	dl > div {
		display: flex;
		flex-direction: column;
		justify-content: space-between;
		gap: var(--space-1);
		min-width: 0;
	}
	dt { color: var(--text-secondary); }
	dd {
		font-size: var(--text-xl);
		font-weight: var(--weight-semibold);
		font-variant-numeric: tabular-nums;
	}
	.auto-forward :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
	}
	.auto-forward :global(button.sj-btn[aria-disabled='true']) {
		cursor: wait;
	}

	@media (pointer: coarse), (max-width: 767px) {
		.auto-forward :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.auto-forward :global(button.sj-btn) { border-color: var(--text-caption); }
		.auto-forward :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.auto-forward :global(button.sj-btn[aria-disabled='true']),
		.auto-forward :global(button.sj-btn[aria-disabled='true']:hover),
		.auto-forward :global(button.sj-btn[aria-disabled='true']:active) {
			opacity: 0.5;
			color: var(--text-primary);
			background: var(--surface-card);
			border-color: var(--border-default);
		}
		h2:focus, .auto-forward :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.auto-forward, .auto-forward :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.auto-forward, dt { color: CanvasText; }
		dl, [role='alert'] { border-color: CanvasText; }
		[role='status']::before { border: 1px solid CanvasText; }
		.auto-forward :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.auto-forward :global(button.sj-btn[aria-disabled='true']),
		.auto-forward :global(button.sj-btn[aria-disabled='true']:hover),
		.auto-forward :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			border-color: GrayText;
			color: GrayText;
		}
		h2:focus, .auto-forward :global(button.sj-btn:focus-visible) {
			outline: 2px solid Highlight;
			outline-offset: 2px;
			box-shadow: none;
		}
	}
</style>
