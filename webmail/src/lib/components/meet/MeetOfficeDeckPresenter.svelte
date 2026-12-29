<svelte:options runes={true} />

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Badge, Button, Dialog, IconButton } from '$lib/components/ui';
	import { locale, t } from '$lib/i18n';
	import { MAX_PAGE_INDEX } from '$lib/meet/presentation';
	import type { PresentationCheckpoint } from '$lib/meet/presentationCheckpoint';
	import type { PresentationStore } from '$lib/meet/presentationStore.svelte';
	import { eligibleHandoffTargets } from './handoffTargets';

	interface Props {
		presentation: Pick<PresentationStore,
			| 'enabled' | 'checkpoint' | 'pageCount' | 'pageState' | 'resyncing'
			| 'pendingGrant' | 'handoffReason' | 'assertiveMessage'
			| 'changePage' | 'grantPresenter' | 'end'
		>;
		/** The authorized grant retained by the host. Pass null for viewers. */
		presenterEpoch: Pick<PresentationCheckpoint, 'presentationId' | 'presenterGeneration'> | null;
		/** Immediate eviction, including while a replacement checkpoint is in flight. */
		revoked?: boolean;
		handoffTargets?: readonly { participantId: number; displayName: string }[];
		/** Last acknowledged semantic cue, independent of the meeting's video recording. */
		recordingCue?: 'off' | 'pending' | 'unavailable' | Pick<PresentationCheckpoint, 'presentationId' | 'checkpointSeq'>;
	}

	let {
		presentation, presenterEpoch, revoked = false, handoffTargets = [], recordingCue = 'off',
	}: Props = $props();

	const copy = $derived({
		en: {
			mode: 'Native deck · Low bandwidth',
			off: 'Recording sync off',
			pending: 'Syncing recording cues',
			synced: 'Recording cues synced',
			unavailable: 'Recording sync unavailable',
		},
		zh: {
			mode: '原生演示文稿 · 低带宽',
			off: '录制同步已关闭',
			pending: '正在同步录制标记',
			synced: '录制标记已同步',
			unavailable: '录制同步不可用',
		},
		de: {
			mode: 'Native Präsentation · Geringe Bandbreite',
			off: 'Aufnahmesynchronisierung aus',
			pending: 'Aufnahmemarken werden synchronisiert',
			synced: 'Aufnahmemarken synchronisiert',
			unavailable: 'Aufnahmesynchronisierung nicht verfügbar',
		},
	}[$locale]);

	function positiveId(value: number | null): boolean {
		return value !== null && Number.isSafeInteger(value) && value > 0;
	}

	const cp = $derived(presentation.checkpoint);
	const evicted = $derived(revoked || cp?.status === 'REVOKED');
	const live = $derived(!evicted && (cp?.status === 'ACTIVE' || cp?.status === 'DEGRADED'));
	const total = $derived(presentation.pageCount);
	const index = $derived(cp?.pageIndex ?? -1);
	const validPage = $derived(Number.isInteger(total) && total <= MAX_PAGE_INDEX + 1 &&
		Number.isInteger(index) && index >= 0 && index < total);
	const current = $derived(live && cp?.status === 'ACTIVE' && positiveId(cp.presentationId) && validPage &&
		presentation.pageState === 'current' && !presentation.resyncing &&
		Number.isSafeInteger(cp.checkpointSeq) && cp.checkpointSeq >= 0);
	const cue = $derived.by(() => {
		if (recordingCue === 'off' || recordingCue === 'pending' || recordingCue === 'unavailable') return recordingCue;
		if (!current || !cp || !recordingCue || recordingCue.presentationId !== cp.presentationId) return 'unavailable';
		if (!Number.isSafeInteger(recordingCue.checkpointSeq) || recordingCue.checkpointSeq < 0) return 'unavailable';
		return recordingCue.checkpointSeq === cp.checkpointSeq ? 'synced' : 'pending';
	});

	// Generation alone can repeat across decks. The store sends the actual
	// generation and checkpoint fences and owns all committed page changes.
	const authorized = $derived(presentation.enabled && live && cp?.amPresenter === true &&
		positiveId(cp.myParticipantId) && cp.myParticipantId === cp.presenterParticipantId &&
		positiveId(cp.presentationId) && positiveId(cp.presenterGeneration) &&
		presenterEpoch?.presentationId === cp.presentationId &&
		presenterEpoch.presenterGeneration === cp.presenterGeneration);
	const epoch = $derived(authorized && cp ? `${cp.presentationId}/${cp.presenterGeneration}` : null);
	const targets = $derived(eligibleHandoffTargets(handoffTargets, cp?.myParticipantId));
	let choosingFor = $state<string | null>(null);
	let pendingFor = $state<string | null>(null);
	let failedFor = $state<string | null>(null);
	const ready = $derived(current && epoch !== null && pendingFor !== epoch && presentation.pendingGrant === null);

	$effect(() => {
		if (!ready || choosingFor !== epoch) choosingFor = null;
		if (failedFor !== epoch) failedFor = null;
	});

	async function run(action: () => Promise<void>) {
		if (!ready || !epoch) return;
		const started = epoch;
		pendingFor = started;
		failedFor = null;
		try {
			await action();
		} catch {
			if (pendingFor === started && epoch === started) failedFor = started;
		} finally {
			if (pendingFor === started) pendingFor = null;
		}
	}

	function go(page: number) {
		if (page < 0 || page >= total || page === index) return;
		void run(() => presentation.changePage(page));
	}

	function navigate(event: KeyboardEvent) {
		if (!ready || event.defaultPrevented || event.isComposing ||
			event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
		let page: number;
		switch (event.key) {
			case 'ArrowLeft': case 'PageUp': page = index - 1; break;
			case 'ArrowRight': case 'PageDown': page = index + 1; break;
			case 'Home': page = 0; break;
			case 'End': page = total - 1; break;
			default: return;
		}
		event.preventDefault();
		go(page);
	}

	function handoff(id: number) {
		if (choosingFor !== epoch || !targets.some((target) => target.participantId === id)) return;
		choosingFor = null;
		void run(() => presentation.grantPresenter(id));
	}
</script>

{#if presentation.enabled}
	<div role="alert" aria-atomic="true">
		{#if evicted}
			<div class="notice">{t('meet.presentation.failureAccessRevoked')}</div>
		{:else if !cp && presentation.assertiveMessage}
			<div class="notice">{presentation.assertiveMessage}</div>
		{:else if live && presenterEpoch && !authorized}
			<div class="notice">{t('meet.presentation.failureStaleGeneration')}</div>
		{:else if authorized && presentation.handoffReason}
			<div class="notice">{presentation.handoffReason}</div>
		{:else if authorized && failedFor === epoch}
			<div class="notice">{t('meet.presentation.failureGeneric')}</div>
		{/if}
	</div>
	{#if live}
		<section aria-label={t('meet.presentation.a11y.controlsLabel')}>
			<div class="pages">
				{#if authorized}
					<IconButton label={t('meet.presentation.stage.prev')} shortcut="←"
						aria-disabled={!ready || index === 0} onkeydown={navigate} onclick={() => go(index - 1)}>
						<Icon name="ChevronLeft" size={16} />
					</IconButton>
				{/if}
				<span role="status" aria-live="polite" aria-atomic="true">
					{#if validPage}
						{t('meet.presentation.stage.pageOf', { n: index + 1, total })}
					{:else}
						{presentation.pageState === 'loading' ? t('meet.presentation.stage.loading') : t('meet.presentation.failureGeneric')}
					{/if}
				</span>
				{#if authorized}
					<IconButton label={t('meet.presentation.stage.next')} shortcut="→"
						aria-disabled={!ready || index === total - 1} onkeydown={navigate} onclick={() => go(index + 1)}>
						<Icon name="ChevronRight" size={16} />
					</IconButton>
				{/if}
			</div>
			<span class="mode">{copy.mode}</span>
			<span role="status" aria-live="polite" aria-atomic="true" class="cue">
				<Badge dot label={copy[cue]} variant={cue === 'synced' ? 'success' : cue === 'unavailable' ? 'warning' : 'info'} />
			</span>
			{#if authorized}
				<div class="actions">
					<Button variant="secondary" disabled={!ready} aria-haspopup="dialog" onclick={() => (choosingFor = epoch)}>
						{presentation.pendingGrant !== null ? t('meet.presentation.stage.handoffPending') : t('meet.presentation.stage.handoff')}
					</Button>
					<Button variant="secondary" disabled={!ready} onclick={() => void run(() => presentation.end())}>
						{t('meet.presentation.stage.end')}
					</Button>
				</div>
			{/if}
			{#if presentation.pageState === 'stale' || presentation.resyncing}
				<span role="status">{t('meet.presentation.stage.stale')}</span>
			{:else if cp?.status === 'DEGRADED'}
				<span role="status">{t('meet.presentation.stage.degraded')}</span>
			{/if}
		</section>
	{/if}
	{#if ready && choosingFor === epoch}
		<Dialog open title={t('meet.presentation.stage.handoffTitle')} onClose={() => (choosingFor = null)}>
			<div class="targets">
				{#each targets as target (target.participantId)}
					<Button variant="secondary" onclick={() => handoff(target.participantId)}>
						{target.displayName.trim() || target.participantId}
					</Button>
				{:else}
					<span>{t('meet.presentation.stage.handoffEmpty')}</span>
				{/each}
			</div>
		</Dialog>
	{/if}
{/if}

<style>
	section, .pages, .actions {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-2);
	}
	section, .notice {
		font-size: var(--text-sm);
		padding: var(--space-2) var(--space-3);
		overflow-wrap: anywhere;
	}
	section {
		background: var(--surface-card);
		color: var(--text-primary);
		border-block: 1px solid var(--border-subtle);
	}
	.pages {
		font-variant-numeric: tabular-nums;
		font-weight: var(--weight-semibold);
		gap: var(--space-1);
	}
	.pages :global(button.sj-iconbtn[aria-disabled='true']) {
		background: transparent;
		color: var(--text-disabled);
		cursor: not-allowed;
	}
	.mode { color: var(--text-secondary); }
	.actions { margin-inline-start: auto; }
	.notice {
		background: var(--warning-bg);
		color: var(--warning-fg);
	}
	.targets {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-2);
	}
	.targets :global(button), .cue :global(.badge) {
		white-space: normal;
		overflow-wrap: anywhere;
		font-size: var(--text-sm);
		height: auto;
		padding-block: var(--space-1);
	}
	.targets :global(button) { min-height: var(--control-height); }

	@media (pointer: coarse), (max-width: 767px) {
		.targets :global(button) { min-height: var(--touch-target-min); }
	}

	@media (forced-colors: active) {
		section, .notice { border: 1px solid CanvasText; }
		.pages :global(button.sj-iconbtn[aria-disabled='true']) {
			background: ButtonFace;
			color: GrayText;
			border-color: GrayText;
		}
	}
</style>
