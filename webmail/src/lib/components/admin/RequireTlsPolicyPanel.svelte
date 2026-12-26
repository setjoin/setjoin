<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	/** Server-reported aggregates only. Enforcement is independent of the two backing checks. */
	export interface RequireTlsPolicy {
		enforced: boolean;
		mtaStsBacked: boolean;
		daneBacked: boolean;
		/** Refusals where REQUIRETLS conflicted with TLS-Required: No. */
		refusedConflicts: number;
	}

	const messages = {
		en: {
			title: 'REQUIRETLS policy (RFC 8689)',
			description: 'Messages marked REQUIRETLS require TLS at every SMTP hop.',
			enforced: 'Enforced', off: 'Not enforced',
			mtaSts: 'MTA-STS backing', dane: 'DANE backing',
			backed: 'Active', inactive: 'Inactive',
			conflicts: 'Refused conflicts with TLS-Required: No',
			unavailable: 'Policy status unavailable. Please check the policy source.',
			refresh: 'Refresh status', pending: 'Refreshing policy status…',
			requested: 'Refresh requested.', failed: 'Refresh failed. Please try again.'
		},
		zh: {
			title: 'REQUIRETLS 策略（RFC 8689）',
			description: '标记为 REQUIRETLS 的邮件在每一跳 SMTP 传输中都必须使用 TLS。',
			enforced: '已强制执行', off: '未强制执行',
			mtaSts: 'MTA-STS 保护', dane: 'DANE 保护',
			backed: '已生效', inactive: '未生效',
			conflicts: '因与 TLS-Required: No 冲突而拒绝的邮件数',
			unavailable: '策略状态暂不可用。请您检查策略来源。',
			refresh: '刷新状态', pending: '正在刷新策略状态…',
			requested: '已请求刷新。', failed: '刷新失败。请您重试。'
		},
		de: {
			title: 'REQUIRETLS-Richtlinie (RFC 8689)',
			description: 'Bei Nachrichten mit REQUIRETLS muss jede SMTP-Verbindung TLS verwenden.',
			enforced: 'Erzwungen', off: 'Nicht erzwungen',
			mtaSts: 'Absicherung durch MTA-STS', dane: 'Absicherung durch DANE',
			backed: 'Aktiv', inactive: 'Inaktiv',
			conflicts: 'Ablehnungen wegen Konflikten mit TLS-Required: No',
			unavailable: 'Richtlinienstatus nicht verfügbar. Prüfen Sie die Richtlinienquelle.',
			refresh: 'Status aktualisieren', pending: 'Richtlinienstatus wird aktualisiert…',
			requested: 'Aktualisierung angefordert.', failed: 'Aktualisierung fehlgeschlagen. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, Record<string, string>>;

	function snapshot(policy: RequireTlsPolicy | null) {
		if (!policy || typeof policy !== 'object' || Array.isArray(policy)) return null;
		if (!Object.hasOwn(policy, 'enforced') || !Object.hasOwn(policy, 'mtaStsBacked')
			|| !Object.hasOwn(policy, 'daneBacked') || !Object.hasOwn(policy, 'refusedConflicts')) return null;
		const { enforced, mtaStsBacked, daneBacked, refusedConflicts } = policy;
		if (typeof enforced !== 'boolean' || typeof mtaStsBacked !== 'boolean'
			|| typeof daneBacked !== 'boolean' || !Number.isSafeInteger(refusedConflicts)
			|| refusedConflicts < 0) return null;
		return { enforced, mtaStsBacked, daneBacked, refusedConflicts };
	}
</script>

<script lang="ts">
	import { Button } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { policy, busy = false, onRefresh }: {
		policy: RequireTlsPolicy | null;
		busy?: boolean;
		/** The parent replaces the snapshot. A resolved callback cannot confirm policy status. */
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const view = $derived(snapshot(policy));
	const count = $derived(view && new Intl.NumberFormat($locale, { signDisplay: 'never' })
		.format(view.refusedConflicts).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, ''));
	// A new snapshot or callback gets fresh feedback, even if a previous request is still pending.
	class RefreshRequest {
		state = $state<'pending' | 'requested' | 'failed'>();
	}
	const request = $derived(view && typeof onRefresh === 'function' ? new RefreshRequest() : null);
	const result = $derived(busy !== false ? 'pending' : request?.state);
	const disabled = $derived(result === 'pending');
	let panel: HTMLElement;
	let heading: HTMLHeadingElement;

	$effect.pre(() => {
		if (request && !disabled) return;
		const active = document.activeElement;
		if (active instanceof HTMLButtonElement && panel?.contains(active)) heading.focus();
	});

	async function refresh() {
		const current = request;
		if (!current || disabled || typeof onRefresh !== 'function') return;
		current.state = 'pending';
		try {
			await onRefresh();
			current.state = 'requested';
		} catch {
			current.state = 'failed';
		}
	}
</script>

{#snippet indicator(active: boolean, label: string)}
	<dd class="requiretls-state" class:requiretls-active={active}>{label}</dd>
{/snippet}

<section class="requiretls-panel" lang={$locale} aria-labelledby="{uid}-title" bind:this={panel}>
	<header>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if request}
			<Button variant="secondary" {disabled} onclick={() => void refresh()}>{copy.refresh}</Button>
		{/if}
	</header>
	<p>{copy.description}</p>
	<div>
		{#if view}
			<dl>
				<div>
					<dt>REQUIRETLS</dt>
					{@render indicator(view.enforced, view.enforced ? copy.enforced : copy.off)}
				</div>
				<div>
					<dt>{copy.mtaSts}</dt>
					{@render indicator(view.mtaStsBacked, view.mtaStsBacked ? copy.backed : copy.inactive)}
				</div>
				<div>
					<dt>{copy.dane}</dt>
					{@render indicator(view.daneBacked, view.daneBacked ? copy.backed : copy.inactive)}
				</div>
				<div>
					<dt>{copy.conflicts}</dt>
					<dd><bdi dir="auto">{count}</bdi></dd>
				</div>
			</dl>
		{/if}
		<div role="status" aria-atomic="true">
			{#if !view}
				{copy.unavailable}
			{:else if result}
				{copy[result]}
			{/if}
		</div>
	</div>
</section>

<style>
	.requiretls-panel {
		display: grid;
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
	p, [role='status'] { color: var(--text-secondary); }
	header, dl > div {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-2);
	}
	dl > div {
		padding-block: var(--space-2);
		border-top: 1px solid var(--border-default);
	}
	dd {
		font-weight: var(--weight-semibold);
		font-variant-numeric: tabular-nums;
	}
	.requiretls-state {
		display: flex;
		align-items: center;
		gap: var(--space-2);
	}
	.requiretls-state::before {
		content: '';
		flex: none;
		width: var(--badge-dot-size);
		height: var(--badge-dot-size);
		border-radius: var(--radius-full);
		background: var(--warning-solid);
	}
	.requiretls-active::before { background: var(--success-solid); }
	.requiretls-panel :global(button.sj-btn) {
		padding-block: var(--space-1);
		min-height: var(--control-height);
		height: auto;
		max-width: 100%;
		white-space: normal;
	}

	@media (pointer: coarse), (max-width: 767px) {
		.requiretls-panel :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		h2:focus, .requiretls-panel :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.requiretls-panel, .requiretls-panel :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		dl > div { border-color: CanvasText; }
		.requiretls-state::before { border: 1px solid CanvasText; }
		.requiretls-panel :global(button.sj-btn:disabled) {
			border-color: GrayText;
			color: GrayText;
			opacity: 1;
		}
		h2:focus, .requiretls-panel :global(button.sj-btn:focus-visible) {
			outline: 2px solid Highlight;
			outline-offset: 2px;
			box-shadow: none;
		}
	}
</style>
