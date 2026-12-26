<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const groups = [
		{ title: 'grants', fields: ['activeGrants', 'activeGrantCap', 'expiredGrants', 'latchedRevocations'] },
		{ title: 'denials', fields: ['nestedDenials', 'selfDenials', 'adminTargetDenials'] }
	] as const;
	type Field = (typeof groups)[number]['fields'][number];

	/** One authorized scope. The server owns terminal grant states and the active grant limit. */
	export type ImpersonationGrantReport = Readonly<Record<Field, number>>;

	function snapshot(report: ImpersonationGrantReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			// Read each allowlisted count once, without enumerating sensitive grant records.
			const counts = {} as Record<Field, number>;
			for (const { fields } of groups) {
				for (const key of fields) {
					if (!Object.hasOwn(report, key)) return null;
					const n = report[key];
					if (!Number.isSafeInteger(n) || n < 0) return null;
					counts[key] = n || 0;
				}
			}
			if (!counts.activeGrantCap || counts.activeGrants > counts.activeGrantCap) return null;
			return counts;
		} catch {
			return null;
		}
	}

	const en = {
		title: 'Impersonation grants', grants: 'Grant status', denials: 'Denied attempts',
		activeGrants: 'Active grants', activeGrantCap: 'Active grant limit',
		expiredGrants: 'Expired grants', latchedRevocations: 'Revoked grants',
		nestedDenials: 'Nested impersonation', selfDenials: 'Self-impersonation',
		adminTargetDenials: 'Impersonation of an administrator',
		full: 'The active grant limit has been reached.', active: 'Impersonation grants are active.',
		empty: 'No active impersonation grants.', revoked: 'Revoked grants stay blocked.',
		unavailable: 'Grant status is unavailable. Please try again later.',
		refresh: 'Refresh status', pending: 'Refreshing status…', requested: 'Refresh requested.',
		failed: 'Could not refresh the status. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: '身份模拟授权', grants: '授权状态', denials: '被拒绝的请求',
			activeGrants: '生效中的授权数', activeGrantCap: '生效授权数上限',
			expiredGrants: '已过期的授权数', latchedRevocations: '已撤销的授权数',
			nestedDenials: '嵌套模拟身份', selfDenials: '模拟本人身份', adminTargetDenials: '模拟管理员身份',
			full: '生效授权数已达上限。', active: '当前有生效中的身份模拟授权。',
			empty: '当前没有生效中的身份模拟授权。', revoked: '已撤销的授权无法再次使用。',
			unavailable: '暂时无法获取授权状态。请您稍后再试。',
			refresh: '刷新状态', pending: '正在刷新状态…', requested: '已请求刷新状态。',
			failed: '无法刷新状态。请您重试。'
		},
		de: {
			title: 'Berechtigungen zur Identitätsübernahme', grants: 'Berechtigungsstatus', denials: 'Abgelehnte Versuche',
			activeGrants: 'Aktive Berechtigungen', activeGrantCap: 'Obergrenze für aktive Berechtigungen',
			expiredGrants: 'Abgelaufene Berechtigungen', latchedRevocations: 'Widerrufene Berechtigungen',
			nestedDenials: 'Verschachtelte Identitätsübernahme', selfDenials: 'Übernahme der eigenen Identität',
			adminTargetDenials: 'Übernahme eines Administratorkontos',
			full: 'Die Obergrenze für aktive Berechtigungen ist erreicht.', active: 'Berechtigungen zur Identitätsübernahme sind aktiv.',
			empty: 'Keine aktiven Berechtigungen zur Identitätsübernahme.', revoked: 'Widerrufene Berechtigungen bleiben gesperrt.',
			unavailable: 'Der Berechtigungsstatus ist nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Status aktualisieren', pending: 'Status wird aktualisiert…', requested: 'Aktualisierung angefordert.',
			failed: 'Der Status konnte nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace on scope or session changes. Pass null to withdraw data and refresh. */
		report: ImpersonationGrantReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived({ ...messages[$locale], numbers: new Intl.NumberFormat(localeCode()) });
	const view = $derived(snapshot(report));
	const action = $derived(view && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const full = $derived(view && view.activeGrants === view.activeGrantCap);
	const status = $derived(view ? [
		full ? copy.full : view.activeGrants ? copy.active : copy.empty,
		view.latchedRevocations > 0 && copy.revoked,
		phase && copy[phase]
	].filter(Boolean).join($locale === "zh" ? "" : " ") : copy.unavailable);
	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	function format(n: number) {
		return copy.numbers.format(n)
			.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "")
			.replace(/[\ufe00-\ufe0f\u{e0100}-\u{e0fff}\u115f\u1160\u3164\uffa0]/gu, '');
	}

	$effect.pre(() => {
		// Retire feedback with its report or handler, before removing a focused control.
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

<section class="impersonation-grants" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-busy={busy} aria-disabled={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					{#if busy}
						<span class="grant-spinner" aria-hidden="true"><Spinner size={16} label={copy.pending} /></span>
					{:else}
						<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />
					{/if}
				{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true"
		class:warning={!view || full || view.latchedRevocations > 0 || phase === 'failed'}>
		<span class="grant-dot" aria-hidden="true"></span>{status}
	</p>
	{#if view}
		<div class="grant-groups">
			{#each groups as group (group.title)}
				<div>
					<h3 id="{uid}-{group.title}">{copy[group.title]}</h3>
					<dl aria-labelledby="{uid}-{group.title}">
						{#each group.fields as key (key)}
							<div>
								<dt>{copy[key]}</dt>
								<dd><bdi dir="auto">{format(view[key])}</bdi></dd>
							</div>
						{/each}
					</dl>
				</div>
			{/each}
		</div>
	{/if}
</section>

<style>
	.impersonation-grants {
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
	h2, h3, p, dl, dd { margin: 0; }
	h2 { font-size: var(--text-xl); }
	h3, dd { font-size: var(--text-md); font-weight: var(--weight-semibold); }
	dt, p { color: var(--text-secondary); }
	dd { font-variant-numeric: tabular-nums; }
	.grant-groups {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 34ch), 1fr));
		gap: var(--space-4);
	}
	h3 {
		border-block-start: 1px solid var(--border-default);
		padding-block-start: var(--space-3);
	}
	dl > div { margin-block-start: var(--space-2); }
	.grant-dot {
		display: inline-block;
		vertical-align: middle;
		margin-inline-end: var(--space-2);
		width: var(--badge-dot-size);
		height: var(--badge-dot-size);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.warning .grant-dot { background: var(--warning-solid); }
	.grant-spinner { display: inline-flex; }
	.impersonation-grants :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		border-color: var(--border-hover);
	}
	.impersonation-grants :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.impersonation-grants :global(button.sj-btn) {
			min-height: var(--touch-target-min);
			min-width: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.impersonation-grants :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--border-active);
		}
		.impersonation-grants :global(button.sj-btn[aria-disabled='true']),
		.impersonation-grants :global(button.sj-btn[aria-disabled='true']:hover),
		.impersonation-grants :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
		}
		h2:focus, .impersonation-grants :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.impersonation-grants, .impersonation-grants :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.impersonation-grants, dt, p { color: CanvasText; }
		h3 { border-color: CanvasText; }
		.grant-dot { border: 1px solid CanvasText; }
		.impersonation-grants :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.impersonation-grants :global(button.sj-btn[aria-disabled='true']),
		.impersonation-grants :global(button.sj-btn[aria-disabled='true']:hover),
		.impersonation-grants :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .impersonation-grants :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
