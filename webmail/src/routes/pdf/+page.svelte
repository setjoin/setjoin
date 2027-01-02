<svelte:options runes={true} />

<script lang="ts">
	import { SvelteMap, SvelteSet } from 'svelte/reactivity';
	import { goto } from '$app/navigation';
	import Icon from '$lib/components/Icon.svelte';
	import PdfSetPageRail from '$lib/components/pdf/PdfSetPageRail.svelte';
	import PdfSetToolbar from '$lib/components/pdf/PdfSetToolbar.svelte';
	import PdfEnvelopeStatus from '$lib/components/pdfset/envelope-status/PdfEnvelopeStatus.svelte';
	import PdfRedactionAuditGate from '$lib/components/pdfset/redaction-audit/PdfRedactionAuditGate.svelte';
	import type { RedactionAudit } from '$lib/components/pdfset/redaction-audit/redactionAuditModel';
	import PdfWasmViewport from '$lib/components/pdfset/wasm-viewport/PdfWasmViewport.svelte';
	import type { ViewportProps } from '$lib/components/pdfset/wasm-viewport/viewportModel';
	import { createWasmHostAdapter, type WasmHostOptions } from '$lib/components/pdfset/wasm-viewport/wasmHostAdapter';
	import { renderWorkerTile, type WasmQualification } from '$lib/components/pdfset/wasm-viewport/wasmWorker';
	import { Badge, Button, ListSkeleton } from '$lib/components/ui';
	import { locale, t } from '$lib/i18n';
	import { visibleSuiteApps } from '$lib/nav/suiteApps';
	import { pdfLabels } from '$lib/pdf/labels';
	import { applyCommand, createHistory } from '$lib/pdf/operations';
	import type { PdfCommand, PdfPageRef } from '$lib/pdf/types';
	import { authGeneration, user } from '$lib/stores/auth';
	import { discoveryRevision, firstEnabledApp, jmapSession, sessionResolved } from '$lib/stores/session';
	import { pageLabels, pdfPageState, type PdfAction, type PdfPageContext } from './pdfPage';

	interface PdfPageData {
		pdfPhaseAEnabled?: boolean;
		pdfWasmEnabled?: boolean;
		pdf?: PdfPageContext & {
			wasm?: Omit<WasmHostOptions, 'enabled' | 'document'> & {
				pageCount: number;
				qualification?: WasmQualification;
			};
		};
	}

	let { data }: { data?: PdfPageData } = $props();
	function hostEnabled(key: 'pdfPhaseAEnabled' | 'pdfWasmEnabled') {
		if (!data) return false;
		const flag = Object.getOwnPropertyDescriptor(data, key);
		return !!flag && 'value' in flag && data[key] === true;
	}
	const phaseAEnabled = $derived(hostEnabled('pdfPhaseAEnabled'));
	const wasmEnabled = $derived(hostEnabled('pdfWasmEnabled'));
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

	const currentRevision = $derived(viewer.kind === 'document' ? data?.pdf?.version.copySha256 ?? '' : '');
	// Identical copies can belong to different Drive versions or sessions.
	const versionKey = $derived.by(() => {
		if (viewer.kind !== 'document' || !data?.pdf) return '';
		const { userId, authGeneration, discoveryRevision, tenantId, versionId } = data.pdf;
		return [userId, authGeneration, discoveryRevision, tenantId, versionId].join(':');
	});
	function requestKey(action: PdfAction) {
		return [action, versionKey, action === 'deleteVersion' ? '' : currentRevision].join(':');
	}
	const pending = new SvelteSet<string>();
	const failures = new SvelteMap<PdfAction, string>();
	const savingCopy = $derived(pending.has(requestKey('commitCopy')));
	const saveFailed = $derived({
		en: 'Could not save the copy. Try again.',
		zh: '无法保存副本，请重试。',
		de: 'Die Kopie konnte nicht gespeichert werden. Versuchen Sie es erneut.'
	}[$locale]);
	const requestFailed = $derived({
		en: 'The request failed.',
		zh: '请求失败。',
		de: 'Die Anfrage ist fehlgeschlagen.'
	}[$locale]);

	async function request(action: PdfAction, revision = currentRevision) {
		if (viewer.kind !== 'document' ||
			(action === 'commitCopy' && (!revision || revision !== currentRevision))) return;
		const handler = viewer.requests[action];
		const key = requestKey(action);
		if (typeof handler !== 'function' || pending.has(key)) return;
		// Both buttons can fire before the disabled state reaches the DOM.
		pending.add(key);
		failures.delete(action);
		try {
			await handler();
		} catch {
			if (key === requestKey(action)) failures.set(action, key);
		} finally {
			pending.delete(key);
		}
	}

	// The gate enables its button on a passing receipt. Only forward one for an admitted save.
	function saveAudit(version: PdfPageContext['version']): RedactionAudit | undefined {
		const { redaction } = version;
		if (viewer.kind !== 'document' || typeof viewer.requests.commitCopy !== 'function' ||
			!redaction?.audit) return;
		return {
			...redaction.audit, revision: redaction.audit.copySha256, status: 'completed',
			method: redaction.method, visualOnly: redaction.visualOnly
		};
	}

	function saveRedactedCopy(revision: string) {
		if (phaseAEnabled) return request('commitCopy', revision);
	}

	const previewUnavailable = $derived({
		en: 'PDF preview unavailable.',
		zh: 'PDF 预览不可用。',
		de: 'PDF-Vorschau nicht verfügbar.'
	}[$locale]);
	let viewport = $state.raw<'loading' | ViewportProps>();
	$effect.pre(() => {
		if (!wasmEnabled || viewer.kind !== 'document' || !data?.pdf?.wasm) return;
		const { version, wasm } = data.pdf;
		const { protection, redaction } = version;
		const { wasmPath, integrity, tile, textLayer, rendererCsp, budget, pageCount } = wasm;
		const preview = { wasmPath, integrity, tile, textLayer };
		let host: ReturnType<typeof createWasmHostAdapter>;
		try {
			host = createWasmHostAdapter({
				...preview, enabled: true, rendererCsp, budget,
				document: {
					...version, pageCount,
					deleteProtected: protection.deleteProtected || protection.effectiveDeleteProtected,
					legalHold: protection.legalHoldActive, worm: protection.wormActive
				}
			});
		} catch {
			// Missing isolation or invalid host inputs leave the viewport unavailable.
			return;
		}
		const props: ViewportProps = {
			...preview,
			redaction: viewer.redaction === 'verified_zero_text' && redaction?.audit ? {
				true_burn: redaction.method === 'true_burn',
				faux_redaction_count: redaction.audit.fauxRedactionCount,
				recoverable_text_count: redaction.audit.recoverableTextCount
			} : undefined
		};
		// The projection without a worker still exercises the static DOM shell.
		// A worker-backed preview publishes text and pixels together for this
		// page only, even if a previous host resolved just before navigation.
		let retired = false;
		if (wasm.qualification === undefined) {
			viewport = props;
		} else {
			viewport = 'loading';
			const unavailable = () => {
				if (retired) return;
				retired = true;
				host.close();
				viewport = undefined;
			};
			void renderWorkerTile(host, wasm.qualification).then(pixels => {
				if (!retired) viewport = { ...props, pixels, onPaintError: unavailable };
			}).catch(unavailable);
		}
		return () => {
			retired = true;
			host.close();
			viewport = undefined;
		};
	});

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
		if (!hasAppGrant || data?.pdf || !Number.isSafeInteger(target)) return;
		const page = history.present[target];
		if (!page) return;
		try {
			history = applyCommand(history, command, target);
		} catch (error) {
			// A queued move can reach the boundary before the toolbar disables it.
			if (error instanceof RangeError) return;
			throw error;
		}
		selectedId = page.id;
	}
</script>

{#if !$sessionResolved}
	<h1 class="sr-only">PdfSet</h1>
	<ListSkeleton rows={4} />
{:else if hasAppGrant}
	<div class="pdf-set">
		{#if data?.pdf}
			<section class="summary">
				<h1>PdfSet / <span lang="zh">{t('suite.app.pdf.formal')}</span></h1>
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
							<Button variant="secondary"
								disabled={typeof viewer.requests[action] !== 'function' || pending.has(requestKey(action))}
								onclick={() => void request(action)}>{copy[action]}</Button>
						{/each}
					</div>
					{#each actions as action (action)}
						{#if failures.get(action) === requestKey(action) && typeof viewer.requests[action] === 'function'}
							{@render notice(action === 'commitCopy' ? saveFailed : `${copy[action]} — ${requestFailed}`)}
						{/if}
					{/each}
					{#if phaseAEnabled || wasmEnabled}
						<div class="pdf-tools">
							{#if phaseAEnabled}
								{#if viewer.signed}
									<PdfEnvelopeStatus featureEnabled={phaseAEnabled}
										evidence={viewer.envelopeEvidence} />
								{/if}
								<fieldset disabled={savingCopy} aria-label={copy.commitCopy}>
									{#key requestKey('commitCopy')}
										<PdfRedactionAuditGate
											{currentRevision}
											audit={saveAudit(data.pdf.version)}
											onSave={saveRedactedCopy}
										/>
									{/key}
								</fieldset>
							{/if}
							{#if wasmEnabled}
								{#if viewport === 'loading'}
									<ListSkeleton rows={1} />
								{:else if viewport}
									{#key viewport}
										<PdfWasmViewport {...viewport} enabled={wasmEnabled} />
									{/key}
								{:else}
									{@render notice(previewUnavailable)}
								{/if}
							{/if}
						</div>
					{/if}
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

	.pdf-tools fieldset {
		min-inline-size: 0;
		margin: 0;
		padding: 0;
		border: 0;
	}

	.pdf-tools {
		display: flex;
		flex-direction: column;
		gap: var(--space-3);
		margin-top: var(--space-4);
	}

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
