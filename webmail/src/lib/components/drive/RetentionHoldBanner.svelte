<svelte:options runes={true} />

<script lang="ts">
	import { Badge, Button, Drawer } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	// The caller supplies the effective policy for this item, including inherited holds.
	let {
		nodeId,
		retentionLabel,
		retainUntil,
		legalHold,
		wormState,
		caseReference,
		isCustodian = false,
	}: {
		nodeId: number;
		retentionLabel: string | null;
		/** ISO 8601 timestamp with an explicit offset. Preserve the server's precision. */
		retainUntil: string | null;
		legalHold: boolean;
		wormState: 'locked' | 'pending' | 'none';
		caseReference?: string | null;
		isCustodian?: boolean;
	} = $props();

	const messages = {
		en: {
			policy: 'Retention policy', label: 'Retention label', unlabelled: 'No retention label',
			until: 'Retain until', fixed: 'This retention deadline is immutable.', unavailable: 'Unavailable',
			held: 'Legal hold active', clear: 'No legal hold', reference: 'Case reference ID',
			custodian: 'Custodian · Read-only', open: 'View details', details: 'Retention details',
			lock: 'WORM Object Lock', locked: 'Locked', pending: 'Pending', none: 'None',
			holdBlock: 'A legal hold blocks deletion.',
			lockBlock: 'Deletion is blocked by WORM Object Lock.',
			bothBlock: 'A legal hold and WORM Object Lock both block deletion.',
			waiting: 'Storage has not yet confirmed the object lock.',
		},
		zh: {
			policy: '保留策略', label: '保留标签', unlabelled: '无保留标签',
			until: '保留至', fixed: '此保留期限不可更改。', unavailable: '不可用',
			held: '法律保留生效中', clear: '无法律保留', reference: '案件编号',
			custodian: '保管人 · 只读', open: '查看详情', details: '保留详情',
			lock: 'WORM 对象锁定', locked: '已锁定', pending: '等待确认', none: '无',
			holdBlock: '因法律保留，无法删除。',
			lockBlock: '因 WORM 对象锁定，无法删除。',
			bothBlock: '因法律保留和 WORM 对象锁定，无法删除。',
			waiting: '存储系统尚未确认对象锁定。',
		},
		de: {
			policy: 'Aufbewahrungsrichtlinie', label: 'Aufbewahrungsbezeichnung', unlabelled: 'Keine Bezeichnung',
			until: 'Aufbewahren bis', fixed: 'Diese Frist ist unveränderlich.', unavailable: 'Nicht verfügbar',
			held: 'Rechtliche Sperre aktiv', clear: 'Keine rechtliche Sperre', reference: 'Aktenzeichen',
			custodian: 'Verwahrer · Nur Lesen', open: 'Details anzeigen', details: 'Aufbewahrungsdetails',
			lock: 'WORM-Objektsperre', locked: 'Gesperrt', pending: 'Ausstehend', none: 'Keine',
			holdBlock: 'Eine rechtliche Sperre verhindert das Löschen.',
			lockBlock: 'Die WORM-Objektsperre verhindert das Löschen.',
			bothBlock: 'Eine rechtliche Sperre und die WORM-Objektsperre verhindern das Löschen.',
			waiting: 'Der Speicher hat die Objektsperre noch nicht bestätigt.',
		},
	};

	const detailsId = $props.id();
	let openNodeId = $state<number | null>(null);
	let detailsOpen = $derived(openNodeId === nodeId);
	let copy = $derived(messages[$locale]);
	let label = $derived(retentionLabel?.trim() || copy.unlabelled);
	let deadline = $derived.by(() => {
		const value = retainUntil?.trim();
		if (!value || !/(?:Z|[+-]\d\d:\d\d)$/.test(value) || !Number.isFinite(Date.parse(value))) return null;
		return value;
	});
	let locked = $derived(wormState === 'locked');
	let blockedReason = $derived.by(() => {
		if (legalHold && locked) return copy.bothBlock;
		if (legalHold) return copy.holdBlock;
		return locked ? copy.lockBlock : null;
	});

	$effect(() => {
		// A file selection change must not carry an open case view to the next file.
		if (openNodeId !== null && openNodeId !== nodeId) openNodeId = null;
	});
</script>

{#snippet timestamp()}
	{#if deadline}
		<time datetime={deadline}>{deadline.replace('T', ' ').replace(/Z$/, ' UTC')}</time>
	{:else}
		{copy.unavailable}
	{/if}
{/snippet}

<section class="banner" aria-label={copy.policy}>
	<div class="summary" role="status" aria-live="polite" aria-atomic="true">
		<div class="row">
			<strong><bdi>{label}</bdi></strong>
			{#if isCustodian}<Badge label={copy.custodian} variant="info" />{/if}
		</div>
		{#if retainUntil !== null}
			<p>{copy.until} {@render timestamp()}</p>
		{/if}
		<div class="row">
			<span class="hold" class:active={legalHold}>
				{#if legalHold}
					<svg aria-hidden="true" width="16" height="16" viewBox="0 0 24 24" fill="none"
						stroke="currentColor" stroke-width="1.75" stroke-linecap="round">
						<rect x="5" y="10" width="14" height="11" rx="2" />
						<path d="M8 10V7a4 4 0 0 1 8 0v3M12 15v2" />
					</svg>
				{/if}
				{legalHold ? copy.held : copy.clear}
			</span>
			<span class="worm" class:locked class:pending={wormState === 'pending'}>
				{copy.lock} · {copy[wormState]}
			</span>
		</div>
		{#if blockedReason}<p class="reason">{blockedReason}</p>{/if}
	</div>
	<Button
		variant="secondary"
		aria-haspopup="dialog"
		aria-expanded={detailsOpen}
		aria-controls={detailsOpen ? detailsId : undefined}
		onclick={(event) => {
			event.currentTarget.focus();
			openNodeId = nodeId;
		}}
	>
		{copy.open}
	</Button>
</section>

<Drawer open={detailsOpen} mode="overlay" title={copy.details} onClose={() => (openNodeId = null)}>
	<section class="details" id={detailsId} aria-label={copy.policy}>
		<dl>
			<dt>{copy.label}</dt>
			<dd><bdi>{label}</bdi></dd>
			{#if retainUntil !== null}
				<dt>{copy.until}</dt>
				<dd>{@render timestamp()}{#if deadline}<p>{copy.fixed}</p>{/if}</dd>
			{/if}
			<dt>{copy.lock}</dt>
			<dd>
				{copy[wormState]}
				{#if wormState === 'pending'}<p>{copy.waiting}</p>{/if}
			</dd>
			{#if legalHold}
				<dt>{copy.reference}</dt>
				<dd><code><bdi>{caseReference?.trim() || copy.unavailable}</bdi></code></dd>
			{/if}
		</dl>
		<p>{legalHold ? copy.held : copy.clear}</p>
		{#if isCustodian}<Badge label={copy.custodian} variant="info" />{/if}
		{#if blockedReason}<p class="reason">{blockedReason}</p>{/if}
	</section>
</Drawer>

<style>
	.banner, .row, .hold, .worm {
		display: flex;
		align-items: center;
		gap: var(--space-1);
	}
	.banner, .row {
		flex-wrap: wrap;
		column-gap: var(--space-3);
	}
	.banner, .details {
		color: var(--text-primary);
		font-size: var(--text-sm);
		overflow-wrap: anywhere;
	}
	.banner {
		background: var(--surface-card);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		padding: var(--space-3);
		align-items: flex-start;
		row-gap: var(--space-2);
	}
	.summary {
		flex: 1 1 32ch;
		min-width: 0;
		display: grid;
		gap: var(--space-1);
	}
	.details {
		display: grid;
		justify-items: start;
		gap: var(--space-3);
	}
	p, dl, dd { margin: 0; }
	dt, dd p { color: var(--text-secondary); }
	dd + dt { margin-top: var(--space-3); }
	time { font-variant-numeric: tabular-nums; }
	code { font-family: var(--font-mono); }
	.active, .reason { font-weight: var(--weight-semibold); }
	.active svg { color: var(--warning-fg); }
	.worm::before {
		content: '';
		flex: none;
		width: var(--space-2);
		height: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--border-strong);
	}
	.locked::before { background: var(--info-solid); }
	.pending::before { background: var(--warning-solid); }

	@media (forced-colors: active) {
		.banner { border-color: ButtonBorder; }
		.worm::before { border: 1px solid CanvasText; }
	}
</style>
