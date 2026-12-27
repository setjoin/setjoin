<svelte:options runes={true} />

<script module lang="ts">
	/** Display-only snapshot. The caller owns authorization and delivery data. */
	export interface ChatWebhookSecurityState {
		readonly replayProtection: 'enforced' | 'disabled';
		readonly replayWindowSeconds: number;
		readonly replayRejections: number;
		readonly hmacRotation: 'current' | 'rotating' | 'overdue' | 'failed';
		readonly nonceCacheUsed: number;
		readonly nonceCacheCapacity: number;
		readonly tenantRateRejections: readonly { readonly tenant: string; readonly rejected: number }[];
	}

	const labels = {
		en: {
			title: 'Chat webhook security',
			unavailable: 'Webhook security status is unavailable. Please check again later.',
			enforced: 'Replay protection enabled', disabled: 'Replay protection disabled',
			window: 'Replay window', replays: 'Replays rejected', cache: 'Nonce cache usage', full: 'Full',
			rotation: 'HMAC key rotation',
			phases: { current: 'Up to date', rotating: 'In progress', overdue: 'Overdue', failed: 'Failed' },
			rates: 'Deliveries rejected by tenant rate limits', empty: 'No tenant data reported.',
			refresh: 'Refresh status', pending: 'Refreshing status…',
			failure: 'Could not refresh the status. Please try again.',
		},
		zh: {
			title: '聊天 Webhook 安全',
			unavailable: '暂时无法获取 Webhook 安全状态。请您稍后再查看。',
			enforced: '已启用重放防护', disabled: '已停用重放防护',
			window: '重放时间窗口', replays: '已拒绝的重放次数', cache: 'Nonce 缓存用量', full: '已满',
			rotation: 'HMAC 密钥轮换',
			phases: { current: '无需轮换', rotating: '轮换中', overdue: '已逾期', failed: '轮换失败' },
			rates: '各租户因限流被拒绝的投递次数', empty: '暂无租户数据。',
			refresh: '刷新状态', pending: '正在刷新状态…',
			failure: '无法刷新状态。请您重试。',
		},
		de: {
			title: 'Sicherheit von Chat-Webhooks',
			unavailable: 'Der Sicherheitsstatus der Webhooks ist nicht verfügbar. Prüfen Sie ihn später erneut.',
			enforced: 'Replay-Schutz aktiviert', disabled: 'Replay-Schutz deaktiviert',
			window: 'Replay-Zeitfenster', replays: 'Abgewiesene Wiederholungen', cache: 'Nonce-Cache-Belegung', full: 'Voll',
			rotation: 'HMAC-Schlüsselrotation',
			phases: { current: 'Aktuell', rotating: 'Läuft', overdue: 'Überfällig', failed: 'Fehlgeschlagen' },
			rates: 'Durch Ratenlimits abgewiesene Zustellungen je Mandant', empty: 'Keine Mandantendaten gemeldet.',
			refresh: 'Status aktualisieren', pending: 'Status wird aktualisiert…',
			failure: 'Der Status konnte nicht aktualisiert werden. Versuchen Sie es erneut.',
		},
	};

	function isCount(value: number): boolean {
		return Number.isSafeInteger(value) && value >= 0;
	}

	function project(state: ChatWebhookSecurityState | null) {
		if (!state) return null;
		const { replayProtection, replayWindowSeconds, replayRejections, hmacRotation,
			nonceCacheUsed, nonceCacheCapacity, tenantRateRejections } = state;
		if (replayProtection !== 'enforced' && replayProtection !== 'disabled') return null;
		if (!isCount(replayWindowSeconds) || (replayProtection === 'enforced' && replayWindowSeconds === 0)
			|| !isCount(replayRejections) || !isCount(nonceCacheUsed) || !isCount(nonceCacheCapacity)
			|| nonceCacheCapacity === 0 || nonceCacheUsed > nonceCacheCapacity) return null;
		if (typeof hmacRotation !== 'string' || !Object.hasOwn(labels.en.phases, hmacRotation)) return null;
		if (!Array.isArray(tenantRateRejections) || tenantRateRejections.length > 256) return null;

		const tenants: { name: string; rejected: number }[] = [];
		for (const row of tenantRateRejections) {
			if (typeof row?.tenant !== 'string' || row.tenant.length > 253 || !isCount(row.rejected)) return null;
			const name = row.tenant.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').trim();
			// Never merge or misattribute counts when stripping controls collapses two labels.
			if (!name || tenants.some(entry => entry.name === name)) return null;
			tenants.push({ name, rejected: row.rejected || 0 });
		}
		// Intl.NumberFormat preserves the sign of zero. Normalize only after validation.
		return {
			replayProtection, hmacRotation, nonceCacheCapacity, tenants,
			replayWindowSeconds: replayWindowSeconds || 0,
			replayRejections: replayRejections || 0,
			nonceCacheUsed: nonceCacheUsed || 0,
		};
	}
</script>

<script lang="ts">
	import { Button } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';

	let { state: snapshot, onRefresh }: {
		state: ChatWebhookSecurityState | null;
		/** Replace state with a verified snapshot, or null if access is lost. */
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const id = $props.id();
	const view = $derived(project(snapshot));
	const copy = $derived({
		...labels[$locale],
		count: new Intl.NumberFormat(localeCode()),
		seconds: new Intl.NumberFormat(localeCode(), { style: 'unit', unit: 'second', unitDisplay: 'long' }),
	});
	const action = $derived(view && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'idle' | 'pending' | 'failed'>('idle');
	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	// A replacement snapshot or callback owns its own refresh lifecycle.
	$effect.pre(() => {
		if (action) phase = 'idle';
	});

	$effect.pre(() => {
		if ((!action || phase === 'pending') && header?.contains(document.activeElement)) {
			heading.focus({ preventScroll: true });
		}
	});

	async function refresh() {
		const target = action;
		if (!target || phase === 'pending') return;
		phase = 'pending';
		try {
			await target.run();
			if (action === target) phase = 'idle';
		} catch {
			if (action === target) phase = 'failed';
		}
	}
</script>

<section aria-labelledby={id} lang={$locale}>
	<header bind:this={header}>
		<h2 id={id} tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" disabled={phase === 'pending'} aria-disabled={phase === 'pending'}
				onclick={() => void refresh()}>
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<div role="status" aria-atomic="true">
		{#if view}
			<strong class:webhook-enforced={view.replayProtection === 'enforced'}>{copy[view.replayProtection]}</strong>
			{#if action && phase === 'pending'}{copy.pending}{/if}
		{:else}
			{copy.unavailable}
		{/if}
	</div>
	{#if view}
		{#if action && phase === 'failed'}<p role="alert">{copy.failure}</p>{/if}
		<dl>
			<dt>{copy.window}</dt><dd>{copy.seconds.format(view.replayWindowSeconds)}</dd>
			<dt>{copy.replays}</dt><dd>{copy.count.format(view.replayRejections)}</dd>
			<dt>{copy.rotation}</dt>
			<dd class:webhook-warning={view.hmacRotation === 'failed' || view.hmacRotation === 'overdue'}>
				{copy.phases[view.hmacRotation]}
			</dd>
			<dt>{copy.cache}</dt>
			<dd>
				{copy.count.format(view.nonceCacheUsed)} / {copy.count.format(view.nonceCacheCapacity)}
				{#if view.nonceCacheUsed === view.nonceCacheCapacity}<span class="webhook-warning">{copy.full}</span>{/if}
			</dd>
		</dl>
		<h3>{copy.rates}</h3>
		{#if view.tenants.length}
			<dl>
				{#each view.tenants as tenant (tenant.name)}
					<dt><bdi dir="auto">{tenant.name}</bdi></dt>
					<dd>{copy.count.format(tenant.rejected)}</dd>
				{/each}
			</dl>
		{:else}
			<p>{copy.empty}</p>
		{/if}
	{/if}
</section>

<style>
	section {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-3);
		padding: var(--space-4);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		background: var(--surface-card);
		color: var(--text-primary);
		font-size: var(--text-sm);
		line-height: var(--leading-normal);
		overflow-wrap: anywhere;
	}
	header, [role='status'], strong {
		display: flex;
		align-items: center;
		gap: var(--space-2);
	}
	header, [role='status'] { flex-wrap: wrap; }
	header { justify-content: space-between; }
	h2, h3, dl, dd, p { margin: 0; }
	h2 { font-size: var(--text-lg); }
	h3 {
		padding-block-start: var(--space-3);
		border-block-start: 1px solid var(--border-default);
		font-size: var(--text-md);
	}
	strong::before {
		content: '';
		flex: none;
		width: var(--space-2);
		height: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--danger-solid);
	}
	.webhook-enforced::before { background: var(--success-solid); }
	dl {
		display: grid;
		grid-template-columns: minmax(0, 1fr) fit-content(50%);
		gap: var(--space-2) var(--space-3);
	}
	dt, p { color: var(--text-secondary); }
	dd { text-align: end; font-weight: var(--weight-medium); font-variant-numeric: tabular-nums; }
	.webhook-warning, [role='alert'] { color: var(--danger-fg); }
	header :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
	}
	header :global(button.sj-btn[aria-disabled='true']),
	header :global(button.sj-btn[aria-disabled='true']:hover) {
		background: var(--surface-sunken);
		border-color: var(--text-caption);
		color: var(--text-secondary);
	}

	@media (pointer: coarse), (max-width: 767px) {
		header :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		h2:focus-visible, header :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		section, h3, header :global(button.sj-btn) { border-color: ButtonBorder; box-shadow: none; }
		section, dt, p, .webhook-warning, [role='alert'] { color: CanvasText; }
		strong::before { border: 1px solid CanvasText; }
		header :global(button.sj-btn[aria-disabled='true']),
		header :global(button.sj-btn[aria-disabled='true']:hover) {
			background: ButtonFace;
			color: GrayText;
			border-color: GrayText;
			opacity: 1;
		}
		h2:focus-visible, header :global(button.sj-btn:focus-visible) {
			outline: 2px solid Highlight;
			outline-offset: 2px;
			box-shadow: none;
		}
	}
</style>
