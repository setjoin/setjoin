<svelte:options runes={true} />

<script lang="ts">
	import { goto } from '$app/navigation';
	import Icon from '$lib/components/Icon.svelte';
	import PdfSetPageRail from '$lib/components/pdf/PdfSetPageRail.svelte';
	import PdfSetToolbar from '$lib/components/pdf/PdfSetToolbar.svelte';
	import { Badge, Button, ListSkeleton } from '$lib/components/ui';
	import { locale } from '$lib/i18n';
	import { visibleSuiteApps } from '$lib/nav/suiteApps';
	import { pdfLabels } from '$lib/pdf/labels';
	import { applyCommand, createHistory } from '$lib/pdf/operations';
	import type { PdfCommand, PdfPageRef } from '$lib/pdf/types';
	import { authGeneration, user } from '$lib/stores/auth';
	import { discoveryRevision, firstEnabledApp, jmapSession, sessionResolved } from '$lib/stores/session';
	import { pageLabels, pdfPageState, type PdfAction, type PdfPageContext } from './pdfPage';

	let { data }: { data?: { pdf?: PdfPageContext } } = $props();
	const copy = $derived(pageLabels[$locale]);
	const actions: PdfAction[] = ['exportCopy', 'commitCopy', 'overwrite', 'deleteVersion'];

	// PDF is not yet in the shell's AppId list. Require an explicit member grant.
	const guest = $derived($user?.accountType === 'guest' || $jmapSession?.isGuest === true);
	const hasAppGrant = $derived($sessionResolved && !guest && $user?.email && $jmapSession &&
		$jmapSession.username === $user.email &&
		visibleSuiteApps($jmapSession.effectiveCapabilities?.apps).some(app => app.id === 'pdf'));
	const viewer = $derived(pdfPageState(hasAppGrant ? $jmapSession?.effectiveCapabilities?.features : undefined, {
		userId: $user?.userId, authGeneration: $authGeneration, discoveryRevision: $discoveryRevision
	}, data?.pdf));

	function request(action: PdfAction) {
		if (viewer.kind !== 'document') return;
		const handler = viewer.requests[action];
		if (typeof handler === 'function') handler();
	}

	$effect(() => {
		// The parent layout already redirects authenticated guest accounts.
		if ($user && $user.accountType !== 'guest' && $sessionResolved && !hasAppGrant) {
			void goto(guest ? '/apps' : $firstEnabledApp, { replaceState: true });
		}
	});

	// Phase A exercises page references only. No document bytes or audit receipts.
	const sample = Array.from({ length: 4 }, (_, sourceIndex): PdfPageRef => ({
		id: `sample-${sourceIndex}`, sourceIndex, rotationDeg: 0, deleted: false
	}));
	let history = $state.raw(createHistory(sample));
	let selectedId = $state(sample[0].id);
	const index = $derived(history.present.findIndex(page => page.id === selectedId));
	const selected = $derived(history.present[index]);
	const labels = $derived(pdfLabels[$locale]);

	function run(command: PdfCommand, target = index) {
		if (!hasAppGrant || data?.pdf) return;
		selectedId = history.present[target].id;
		history = applyCommand(history, command, target);
	}
</script>

{#if !$sessionResolved}
	<h1 class="sr-only">PdfSet</h1>
	<ListSkeleton rows={4} />
{:else if hasAppGrant}
	<div class="pdf-set">
		{#if data?.pdf}
			<section class="summary">
				<h1>PdfSet / <span lang="zh">版集</span></h1>
				{#if viewer.kind === 'document'}
					<div class="checks" role="status">
						<h2>{copy.summary}</h2>
						{#if viewer.readOnly}<Badge dot variant="info" label={copy.readOnly} />{/if}
						{#if viewer.protectedVersion}
							<Badge dot variant="warning" label={copy.protectedVersion} />
						{/if}
						{#if viewer.signed}
							<Badge dot variant="info" label={copy.signed} />
							<span>{viewer.envelopeVerified ? copy.verifiedEnvelope : copy.unknownEnvelope}</span>
						{/if}
					</div>
					<div class="checks" role="status" data-redaction-status={viewer.redaction}>
						<span>{labels.verification}</span>
						<Badge dot label={labels[viewer.redaction]}
							variant={viewer.redaction === 'verified_zero_text' ? 'success'
								: viewer.redaction === 'rejected_faux_overlay' ? 'danger' : 'warning'} />
					</div>
					{#if viewer.redaction !== 'verified_zero_text' && !viewer.readOnly}
						<p>
							<Icon name="ShieldAlert" size={18} strokeWidth={1.75} aria-hidden="true" />
							{copy.blocked}
						</p>
					{/if}
					<div class="actions">
						{#each actions as action (action)}
							<Button variant="secondary" disabled={typeof viewer.requests[action] !== 'function'}
								onclick={() => request(action)}>{copy[action]}</Button>
						{/each}
					</div>
				{:else}
					{@render notice(copy[viewer.kind])}
				{/if}
			</section>
		{:else}
			{@render notice(viewer.kind === 'disabled' ? copy.disabled : copy.empty)}
			{@render samples()}
		{/if}
	</div>
{/if}

{#snippet notice(message: string)}
	<div class="notice" aria-live="polite">
		<Icon name="ShieldAlert" size={18} strokeWidth={1.75} aria-hidden="true" />
		{message}
	</div>
{/snippet}

{#snippet samples()}
	<div class="samples">
		<PdfSetToolbar {history} {index} onCommand={run} />
		<div class="workspace">
			<PdfSetPageRail
				pages={history.present}
				{selectedId}
				onSelect={(id) => selectedId = id}
				onCommand={run}
			/>
			<section class="summary">
				<div aria-live="polite" aria-atomic="true">
					<h2>
						{labels.page} {selected.sourceIndex + 1}
						{#if selected.deleted}<span>{labels.deleted}</span>{/if}
					</h2>
					<dl>
						<div>
							<dt>{labels.position}</dt>
							<dd>{index + 1} / {history.present.length}</dd>
						</div>
						<div>
							<dt>{labels.rotation}</dt>
							<dd>{selected.rotationDeg}°</dd>
						</div>
					</dl>
				</div>
				<p>
					<Icon name="ShieldAlert" size={18} strokeWidth={1.75} aria-hidden="true" />
					{labels.safety}
				</p>
			</section>
		</div>
	</div>
{/snippet}

<style>
	.pdf-set, .samples {
		display: flex;
		flex-direction: column;
		flex: 1;
	}

	.pdf-set {
		min-height: 100%;
		background: var(--surface-page);
		color: var(--text-primary);
	}

	.workspace {
		display: grid;
		grid-template-columns: var(--sidebar-width) minmax(0, 1fr);
		flex: 1;
	}

	.summary { padding: var(--space-6); }

	h1 {
		font-size: var(--text-xl);
		margin: 0 0 var(--space-4);
	}

	.notice, .checks, .actions {
		display: flex;
		align-items: center;
		flex-wrap: wrap;
		gap: var(--space-2);
		font-size: var(--text-sm);
	}

	.notice {
		padding: var(--space-4);
		background: var(--warning-bg);
		color: var(--warning-fg);
		border-bottom: 1px solid var(--border-default);
	}

	.checks { margin-block: var(--space-3); }
	.checks h2 { font-size: var(--text-lg); }
	.actions { margin-top: var(--space-4); }

	@media (forced-colors: active) {
		.notice { border: 1px solid CanvasText; }
	}

	h2 {
		display: flex;
		align-items: center;
		flex-wrap: wrap;
		gap: var(--space-3);
		font-size: var(--text-xl);
		margin: 0;
	}

	h2 span {
		font-size: var(--text-sm);
		color: var(--danger-fg);
	}

	dl {
		display: flex;
		flex-wrap: wrap;
		gap: var(--space-6);
		margin: var(--space-4) 0;
	}

	dt, p {
		font-size: var(--text-sm);
		color: var(--text-secondary);
	}

	dd {
		margin: var(--space-1) 0 0;
		font-variant-numeric: tabular-nums;
		font-size: var(--text-lg);
	}

	p {
		display: grid;
		grid-template-columns: auto 1fr;
		gap: var(--space-2);
		max-width: 65ch;
		border-top: 1px solid var(--border-default);
		margin: 0;
		padding-top: var(--space-4);
	}

	@media (max-width: 767px) {
		.workspace { grid-template-columns: minmax(0, 1fr); }
		.summary { padding: var(--space-4); }
	}
</style>
