<svelte:options runes={true} />

<script lang="ts">
	import { goto } from '$app/navigation';
	import Icon from '$lib/components/Icon.svelte';
	import PdfSetPageRail from '$lib/components/pdf/PdfSetPageRail.svelte';
	import PdfSetToolbar from '$lib/components/pdf/PdfSetToolbar.svelte';
	import { ListSkeleton } from '$lib/components/ui';
	import { locale } from '$lib/i18n';
	import { visibleSuiteApps } from '$lib/nav/suiteApps';
	import { pdfLabels } from '$lib/pdf/labels';
	import { applyCommand, createHistory } from '$lib/pdf/operations';
	import type { PdfCommand, PdfPageRef } from '$lib/pdf/types';
	import { user } from '$lib/stores/auth';
	import { firstEnabledApp, jmapSession, sessionResolved } from '$lib/stores/session';

	// PDF is not yet in the shell's AppId list. Require an explicit member grant.
	const guest = $derived($user?.accountType === 'guest' || $jmapSession?.isGuest === true);
	const enabled = $derived(!guest && $user && $jmapSession && $jmapSession.username === $user.email &&
		visibleSuiteApps($jmapSession.effectiveCapabilities?.apps).some(app => app.id === 'pdf'));

	$effect(() => {
		// The parent layout already redirects authenticated guest accounts.
		if ($user && $user.accountType !== 'guest' && $sessionResolved && !enabled) {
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
		selectedId = history.present[target].id;
		history = applyCommand(history, command, target);
	}
</script>

{#if enabled}
	<div class="pdf-set">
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
{:else if !$sessionResolved}
	<ListSkeleton rows={4} />
{/if}

<style>
	.pdf-set {
		display: flex;
		flex-direction: column;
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
