<svelte:options runes={true} />

<script lang="ts">
	import { onDestroy, tick } from 'svelte';
	import { SvelteSet } from 'svelte/reactivity';
	import * as api from '$lib/drive/api';
	import type { DriveACLGrant, DriveACLSubject, DriveCapability, DriveNode, DriveNodeAccess, DrivePreset } from '$lib/drive/api';
	import { user } from '$lib/stores/auth';
	import { Badge, Button, ConfirmDestructive, IconButton, Input, Spinner } from '$lib/components/ui';
	import Icon from '$lib/components/Icon.svelte';
	import { driveErrorMessage } from '$lib/drive/errors';
	import { focusTrap } from '$lib/actions/focusTrap';
	import { t } from '$lib/i18n';

	const CAPABILITY_ORDER: DriveCapability[] = [
		'traverse', 'list_children', 'read_metadata', 'preview', 'download',
		'create_child', 'modify_content', 'rename', 'move', 'delete',
		'manage_acl', 'view_audit',
	];

	let { node, onClose, onChanged }: {
		node: DriveNode;
		onClose: () => void;
		onChanged?: () => void;
	} = $props();

	let access = $state<DriveNodeAccess | null>(null);
	let loading = $state(true);
	let error = $state('');
	let addOpen = $state(false);
	let query = $state('');
	let subjects = $state<DriveACLSubject[]>([]);
	let selected = $state<DriveACLSubject | null>(null);
	let searching = $state(false);
	let searchError = $state('');
	let searchHasRun = $state(false);
	let searchGeneration = 0;
	let accessRequestSeq = 0;
	let nodeGen = 0;
	const nodeId = $derived(node.id);
	let lastNodeId: number | null = null;
	let addPanelEl = $state<HTMLDivElement | null>(null);
	let addTriggerWrapEl = $state<HTMLDivElement | null>(null);
	let preset = $state<DrivePreset>('viewer');
	let scope = $state<'self' | 'subtree'>('subtree');
	// Each draft edit or access reload produces a new snapshot. Keep its
	// identity through preview and confirmation, even if an edit is undone.
	const grantDraft = $derived.by(() => {
		if (!selected || !access?.canManage || !access.writesEnabled || access.nodeId !== String(nodeId)
			|| !access.presets.includes(preset)) return null;
		return {
			nodeId, spaceId: access.spaceId, expectedEpoch: access.epoch,
			body: { subjectKind: selected.kind, subjectId: selected.id, preset, scope },
		};
	});
	let reviewedGrant = $state.raw<typeof grantDraft>(null);
	const grantReady = $derived(reviewedGrant !== null && reviewedGrant === grantDraft);
	let saving = $state(false);
	let mutationError = $state('');
	let announce = $state('');
	let explainOpen = $state(false);
	let revokeTarget = $state<DriveACLGrant | null>(null);
	let revokeBusy = $state(false);
	let inheritancePreview = $state<api.DriveInheritancePreview | null>(null);
	let inheritancePreviewRequestedBreak = $state<boolean | null>(null);
	let inheritanceBusy = $state(false);
	let inheritanceError = $state('');
	let requestOpen = $state(false);
	let requestReason = $state('');
	let requesting = $state(false);

	const direct = $derived(access?.grants.filter((g) => g.relation === 'direct') ?? []);
	const inherited = $derived(access?.grants.filter((g) => g.relation === 'inherited') ?? []);
	// D7: Self-permission subtitle is driven ONLY by access.capabilities[] and
	// access.sources[], never inferred from grants[0] or mapped to a user preset.
	const yourAccessSummary = $derived.by(() => {
		if (!access || !Array.isArray(access.capabilities) || access.capabilities.length === 0) {
			return null;
		}
		const caps = new SvelteSet(access.capabilities);
		const sourceByCap: Partial<Record<DriveCapability, string[]>> = {};
		for (const src of access.sources ?? []) {
			const list = sourceByCap[src.capability] ?? [];
			const label = t(`drive.access.source.${src.sourceKind}`);
			if (!list.includes(label)) list.push(label);
			sourceByCap[src.capability] = list;
		}
		const parts = CAPABILITY_ORDER
			.filter((cap) => caps.has(cap))
			.map((cap) => {
				const capLabel = t(`drive.access.capability.${cap}`);
				const sources = sourceByCap[cap];
				return sources && sources.length > 0 ? `${capLabel} (${sources.join(', ')})` : capLabel;
			});
		return parts.length > 0 ? parts.join(', ') : null;
	});
	const trimmedRequestReason = $derived(requestReason.trim());
	const reasonValid = $derived([...trimmedRequestReason].length >= 8);
	const showRequestTooShort = $derived(requestReason.length > 0 && !reasonValid);
	const searchTrimmedLen = $derived([...query.trim()].length);

	/** The drawer is non-modal on wide screens, but becomes an overlay below
	 * 1280px. Activate modal semantics and the shared focus trap only there. */
	function responsiveDrawer(nodeElement: HTMLElement) {
		if (typeof window.matchMedia !== 'function') return {};
		const query = window.matchMedia('(max-width: 1279px)');
		let trap: ReturnType<typeof focusTrap> | null = null;
		function sync() {
			if (query.matches && !trap) {
				nodeElement.setAttribute('aria-modal', 'true');
				trap = focusTrap(nodeElement, { onEscape: onClose });
			} else if (!query.matches && trap) {
				trap.destroy();
				trap = null;
				nodeElement.removeAttribute('aria-modal');
			}
		}
		sync();
		query.addEventListener('change', sync);
		return { destroy() { query.removeEventListener('change', sync); trap?.destroy(); } };
	}

	function resetAllForNodeSwitch() {
		nodeGen += 1;
		accessRequestSeq += 1;
		access = null;
		loading = true;
		error = '';
		addOpen = false;
		explainOpen = false;
		announce = '';
		revokeTarget = null;
		revokeBusy = false;
		inheritancePreview = null;
		inheritancePreviewRequestedBreak = null;
		inheritanceBusy = false;
		inheritanceError = '';
		requestOpen = false;
		requestReason = '';
		requesting = false;
		saving = false;
		resetGrant();
	}

	async function load(conflict?: 'grant' | 'revoke' | 'inheritance') {
		const targetNodeId = node.id;
		const reqId = ++accessRequestSeq;
		const currentNodeGen = nodeGen;
		if (conflict !== 'inheritance') {
			inheritancePreview = null;
			inheritancePreviewRequestedBreak = null;
			inheritanceError = '';
		}
		loading = true;
		error = '';
		try {
			const nextAccess = await api.getNodeAccess(targetNodeId);
			if (reqId !== accessRequestSeq || currentNodeGen !== nodeGen || node.id !== targetNodeId) return;
			if (nextAccess.nodeId !== String(targetNodeId) ||
				nextAccess.grants.some(grant => grant.relation === 'direct' && grant.anchorNodeId !== nextAccess.nodeId)) {
				throw new Error(t('drive.access.changedWhileEditing'));
			}
			const target = revokeTarget;
			if (target && (!nextAccess.canManage || !nextAccess.writesEnabled || nextAccess.spaceId !== access?.spaceId ||
				!nextAccess.grants.some(grant => grant.relation === 'direct' && grant.anchorNodeId === nextAccess.nodeId &&
					grant.grantId === target.grantId && grant.subjectKind === target.subjectKind &&
					grant.subjectId === target.subjectId && grant.subjectLabel === target.subjectLabel &&
					grant.preset === target.preset && grant.propagation === target.propagation))) {
				revokeTarget = null;
				announce = t('drive.access.changedWhileEditing');
			}
			access = nextAccess;
			if (!nextAccess.governanceEnabled) {
				requestOpen = false;
				requestReason = '';
			}
			if (!conflict) resetGrant();
		} catch (e) {
			if (reqId !== accessRequestSeq || currentNodeGen !== nodeGen || node.id !== targetNodeId) return;
			access = null;
			revokeTarget = null;
			error = driveErrorMessage(e);
		} finally {
			if (reqId === accessRequestSeq && currentNodeGen === nodeGen) loading = false;
		}
	}

	$effect(() => {
		if (lastNodeId === nodeId) return;
		if (lastNodeId !== null) resetAllForNodeSwitch();
		lastNodeId = nodeId;
		void load();
	});
	onDestroy(() => { nodeGen += 1; });

	function resetGrant() {
		searchGeneration += 1;
		query = '';
		subjects = [];
		selected = null;
		searching = false;
		searchError = '';
		searchHasRun = false;
		preset = 'viewer';
		scope = 'subtree';
		reviewedGrant = null;
		mutationError = '';
	}

	function focusAddTrigger() {
		const btn = addTriggerWrapEl?.querySelector('button');
		btn?.focus();
	}

	async function toggleAddPeople() {
		if (addOpen) {
			addOpen = false;
			resetGrant();
			await tick();
			focusAddTrigger();
			return;
		}
		addOpen = true;
		await tick();
		const input = addPanelEl?.querySelector('input');
		input?.focus();
	}

	function handleAddPanelKeydown(e: KeyboardEvent) {
		if (e.key === 'Escape' && addOpen) {
			e.stopPropagation();
			addOpen = false;
			resetGrant();
			focusAddTrigger();
		}
	}

	function escapeClose(el: HTMLElement) {
		el.addEventListener('keydown', handleAddPanelKeydown);
		return {
			destroy() {
				el.removeEventListener('keydown', handleAddPanelKeydown);
			},
		};
	}

	async function search() {
		selected = null;
		subjects = [];
		const targetNodeId = node.id;
		const currentNodeGen = nodeGen;
		const generation = ++searchGeneration;
		const value = query.trim();
		if (searchTrimmedLen < 2) {
			searching = false;
			searchError = '';
			searchHasRun = false;
			return;
		}
		searching = true;
		searchError = '';
		searchHasRun = false;
		try {
			const found = await api.searchACLSubjects(targetNodeId, value);
			if (generation !== searchGeneration || currentNodeGen !== nodeGen || node.id !== targetNodeId) return;
			subjects = found;
			searchHasRun = true;
		} catch {
			if (generation !== searchGeneration || currentNodeGen !== nodeGen || node.id !== targetNodeId) return;
			subjects = [];
			searchHasRun = false;
			searchError = t('drive.access.searchFailed');
		} finally {
			if (generation === searchGeneration && currentNodeGen === nodeGen) searching = false;
		}
	}

	function pickSubject(subject: DriveACLSubject) {
		searchGeneration += 1;
		selected = subject;
		query = '';
		subjects = [];
		searchError = '';
		searchHasRun = false;
	}

	async function reviewGrant() {
		const draft = grantDraft;
		if (!draft || saving) return;
		const { nodeId: targetNodeId, body } = draft;
		const currentNodeGen = nodeGen;
		saving = true;
		reviewedGrant = null;
		mutationError = '';
		try {
			const preview = await api.previewNodeGrant(targetNodeId, { ...body });
			if (currentNodeGen !== nodeGen || node.id !== targetNodeId) return;
			if (draft !== grantDraft || preview.nodeId !== String(targetNodeId) || preview.spaceId !== draft.spaceId ||
				preview.subjectKind !== body.subjectKind ||
				preview.subjectUserId !== (body.subjectKind === 'user' ? body.subjectId : null) ||
				preview.subjectGroupId !== (body.subjectKind === 'group' ? body.subjectId : null) ||
				preview.preset !== body.preset || preview.propagation !== body.scope ||
				preview.startsAt !== null || preview.expiresAt !== null || preview.maxUses !== null) {
				mutationError = t('drive.access.changedWhileEditing');
				return;
			}
			reviewedGrant = draft;
		} catch (e) {
			if (currentNodeGen !== nodeGen || node.id !== targetNodeId) return;
			mutationError = driveErrorMessage(e);
		} finally {
			if (currentNodeGen === nodeGen) saving = false;
		}
	}

	async function submitGrant() {
		const draft = reviewedGrant;
		if (!draft || draft !== grantDraft || saving) return;
		const { nodeId: targetNodeId, body, expectedEpoch } = draft;
		const currentNodeGen = nodeGen;
		const selectedLabel = selected?.label ?? '';
		saving = true;
		mutationError = '';
		try {
			await api.grantNodeAccess(targetNodeId, {
				...body, expectedEpoch, idempotencyKey: crypto.randomUUID(),
			});
			if (currentNodeGen !== nodeGen || node.id !== targetNodeId) return;
			announce = t('drive.access.grantSuccess', { name: selectedLabel });
			addOpen = false;
			await load();
			if (currentNodeGen === nodeGen && node.id === targetNodeId) onChanged?.();
		} catch (e) {
			if (currentNodeGen !== nodeGen || node.id !== targetNodeId) return;
			const message = driveErrorMessage(e);
			if (e instanceof api.DriveError && e.status === 409) {
				await load('grant');
				if (currentNodeGen !== nodeGen || node.id !== targetNodeId) return;
				reviewedGrant = null;
				mutationError = t('drive.access.changedWhileEditing');
			} else mutationError = message;
		} finally {
			if (currentNodeGen === nodeGen) saving = false;
		}
	}

	async function revoke() {
		const target = revokeTarget;
		if (!target || revokeBusy || loading || !access?.canManage || !access.writesEnabled) return;
		const targetNodeId = node.id;
		const currentNodeGen = nodeGen;
		const expectedEpoch = access.epoch;
		revokeBusy = true;
		mutationError = '';
		try {
			await api.revokeNodeGrant(target.grantId, expectedEpoch, t('drive.access.revokeReason'));
			if (currentNodeGen !== nodeGen || node.id !== targetNodeId) return;
			announce = t('drive.access.revokeSuccess', { name: target.subjectLabel });
			revokeTarget = null;
			await load();
			if (currentNodeGen === nodeGen && node.id === targetNodeId) onChanged?.();
		} catch (e) {
			if (currentNodeGen !== nodeGen || node.id !== targetNodeId) return;
			if (e instanceof api.DriveError && e.status === 409) {
				await load('revoke');
				if (currentNodeGen !== nodeGen || node.id !== targetNodeId) return;
				mutationError = t('drive.access.changedWhileEditing');
			} else mutationError = driveErrorMessage(e);
		} finally {
			if (currentNodeGen === nodeGen) revokeBusy = false;
		}
	}

	async function checkedPreview(id: number, requestedBreak: boolean) {
		const preview = await api.previewNodeInheritance(id, requestedBreak);
		if (!access?.canManage || !access.writesEnabled || preview.nodeId !== String(id) || preview.spaceId !== access.spaceId ||
			preview.epoch !== access.epoch || preview.requestedBreak !== requestedBreak ||
			preview.currentBreak !== access.inheritanceBroken || requestedBreak === access.inheritanceBroken ||
			preview.changed !== true || typeof preview.mayRemoveOfflineContent !== 'boolean' ||
			![preview.affectedNodeCount, preview.affectedPrincipalCount]
				.every(count => Number.isSafeInteger(count) && count >= 0)) {
			throw new Error(t('drive.access.changedWhileEditing'));
		}
		return preview;
	}

	async function previewInheritance(value: boolean) {
		const targetNodeId = node.id;
		const currentNodeGen = nodeGen;
		const accessRead = accessRequestSeq;
		inheritanceBusy = true;
		inheritanceError = '';
		inheritancePreview = null;
		inheritancePreviewRequestedBreak = value;
		try {
			const preview = await checkedPreview(targetNodeId, value);
			if (currentNodeGen !== nodeGen || node.id !== targetNodeId || accessRead !== accessRequestSeq) return;
			inheritancePreview = preview;
		} catch (e) {
			if (currentNodeGen !== nodeGen || node.id !== targetNodeId || accessRead !== accessRequestSeq) return;
			inheritancePreview = null;
			inheritanceError = driveErrorMessage(e, 'drive.access.inheritancePreviewFailed');
		} finally {
			if (currentNodeGen === nodeGen) inheritanceBusy = false;
		}
	}

	async function applyInheritance() {
		const preview = inheritancePreview;
		if (!preview || inheritanceBusy || loading || !access?.canManage || !access.writesEnabled) return;
		const targetNodeId = node.id;
		const currentNodeGen = nodeGen;
		inheritanceBusy = true;
		inheritanceError = '';
		try {
			await api.setNodeInheritance(targetNodeId, preview.requestedBreak, preview.epoch);
			if (currentNodeGen !== nodeGen || node.id !== targetNodeId) return;
			announce = preview.requestedBreak
				? t('drive.access.inheritanceStopped') : t('drive.access.inheritanceResumed');
			inheritancePreview = null;
			inheritancePreviewRequestedBreak = null;
			await load();
			if (currentNodeGen === nodeGen && node.id === targetNodeId) onChanged?.();
		} catch (e) {
			if (currentNodeGen !== nodeGen || node.id !== targetNodeId) return;
			if (e instanceof api.DriveError && e.status === 409) {
				const requestedBreak = preview.requestedBreak;
				await load('inheritance');
				if (currentNodeGen !== nodeGen || node.id !== targetNodeId || inheritancePreview !== preview) return;
				if (!access?.canManage || !access.writesEnabled) {
					inheritancePreview = null;
					announce = t('drive.access.changedWhileEditing');
					return;
				}
				try {
					const refreshed = await checkedPreview(targetNodeId, requestedBreak);
					if (currentNodeGen !== nodeGen || node.id !== targetNodeId || inheritancePreview !== preview) return;
					inheritancePreview = refreshed;
				} catch {
					if (currentNodeGen !== nodeGen || node.id !== targetNodeId || inheritancePreview !== preview) return;
					inheritancePreview = null;
				}
				inheritanceError = t('drive.access.changedWhileEditing');
			} else inheritanceError = driveErrorMessage(e);
		} finally {
			if (currentNodeGen === nodeGen) inheritanceBusy = false;
		}
	}

	async function submitRequest() {
		if (!access?.governanceEnabled || loading || !$user?.userId || requesting || !reasonValid) return;
		const targetNodeId = node.id;
		const currentNodeGen = nodeGen;
		const accessRead = accessRequestSeq;
		const reason = trimmedRequestReason;
		const userId = String($user.userId);
		requesting = true;
		mutationError = '';
		try {
			const body: api.DriveAccessRequestInput = {
				subjectKind: 'user', subjectId: userId,
				capabilities: ['download'], propagation: 'self', durationMinutes: 60,
				reason,
			};
			const preview = await api.previewDriveAccessRequest(targetNodeId, body);
			if (currentNodeGen !== nodeGen || node.id !== targetNodeId || String($user?.userId) !== userId ||
				accessRead !== accessRequestSeq) return;
			if (preview.requestable !== true) throw new Error(t('drive.access.notRequestable'));
			await api.createDriveAccessRequest(targetNodeId, { ...body, idempotencyKey: crypto.randomUUID() });
			if (currentNodeGen !== nodeGen || node.id !== targetNodeId) return;
			requestOpen = false;
			requestReason = '';
			announce = t('drive.access.requestSubmitted');
		} catch (e) {
			if (currentNodeGen !== nodeGen || node.id !== targetNodeId) return;
			mutationError = driveErrorMessage(e);
		} finally {
			if (currentNodeGen === nodeGen) requesting = false;
		}
	}
</script>

<div class="nad" role="dialog" tabindex="-1" aria-label={t('drive.access.title')} use:responsiveDrawer>
	<header class="nad__header">
		<Icon name="Lock" size={18} />
		<div class="nad__heading">
			<strong>{node.name}</strong>
			<span>{yourAccessSummary ? t('drive.access.yourAccess', { items: yourAccessSummary }) : t('drive.access.effectiveSummary')}</span>
		</div>
		<IconButton label={t('common.close')} onclick={onClose}><Icon name="X" size={16} /></IconButton>
	</header>

	<div class="nad__announce" aria-live="polite">{announce}</div>
	{#if loading}
		<div class="nad__loading"><Spinner /></div>
	{:else if error}
		<div class="nad__error" role="alert"><p>{error}</p><Button variant="secondary" onclick={() => load()}>{t('common.retry')}</Button></div>
	{:else if access}
		<div class="nad__scroll">
			<section class="nad__section">
				<div class="nad__section-head"><h3>{t('drive.access.people')}</h3><Badge variant={access.inheritanceBroken ? 'warning' : 'neutral'} dot label={access.inheritanceBroken ? t('drive.access.notInheriting') : t('drive.access.inheriting')} /></div>
				{#if access.grants.length === 0}
					<p class="nad__empty">{t('drive.access.noCustom')}</p>
				{:else}
					{#if direct.length > 0}<h4>{t('drive.access.direct')}</h4>{/if}
					{#each direct as grant (grant.grantId)}
						<div class="nad-grant">
							<Icon name="Users" size={16} />
							<div><strong>{grant.subjectLabel}</strong><span>{t(`drive.access.preset.${grant.preset}.label`)} · {t(`drive.access.scope.${grant.propagation}`)}</span></div>
							{#if access.canManage && access.writesEnabled}<IconButton label={t('drive.access.remove')} size="sm" onclick={() => { mutationError = ''; revokeTarget = grant; }}><Icon name="UserMinus" size={14} /></IconButton>{/if}
						</div>
					{/each}
					{#if inherited.length > 0}<h4>{t('drive.access.inheritedCount', { n: String(inherited.length) })}</h4>{/if}
					{#each inherited as grant (grant.grantId)}
						<div class="nad-grant nad-grant--inherited">
							<Icon name="Link" size={16} />
							<div><strong>{grant.subjectLabel}</strong><span>{t(`drive.access.source.${grant.source}`)} · {grant.anchorName} · {t(`drive.access.preset.${grant.preset}.label`)}</span></div>
						</div>
					{/each}
				{/if}
			</section>

			{#if access.canManage && access.writesEnabled}
				<section class="nad__section">
					<div bind:this={addTriggerWrapEl}>
						<Button variant="secondary" aria-expanded={addOpen} aria-controls="drive-access-add-panel" onclick={() => void toggleAddPeople()}><Icon name="UserPlus" size={14} />{t('drive.access.addPeople')}</Button>
					</div>
					{#if addOpen}
						<div id="drive-access-add-panel" class="nad-form" role="region" aria-label={t('drive.access.addPeople')} tabindex="-1" bind:this={addPanelEl} use:escapeClose>
							{#if selected}
								<div class="nad-selection"><span><strong>{selected.label}</strong><small>{selected.secondary ?? t(`drive.access.subject.${selected.kind}`)}</small></span><Button variant="ghost" size="sm" onclick={() => { selected = null; }}>{t('drive.members.change')}</Button></div>
							{:else}
								<Input label={t('drive.access.person')} hint={t('drive.access.searchHint')} placeholder={t('drive.access.searchPlaceholder')} autocomplete="off" bind:value={query} oninput={() => void search()} role="combobox" aria-expanded={subjects.length > 0} aria-controls="drive-access-subjects" />
								<div class="nad__status" aria-live="polite">
									{#if searching}
										{t('drive.members.searching')}
									{:else if searchError}
										<span class="nad__error-text" role="alert">{searchError}</span>
										<Button variant="ghost" size="sm" onclick={() => void search()}>{t('common.retry')}</Button>
									{:else if searchTrimmedLen > 0 && searchTrimmedLen < 2}
										{t('drive.access.searchHint')}
									{:else if searchHasRun && subjects.length === 0}
										{t('drive.access.searchEmpty')}
									{/if}
								</div>
								{#if subjects.length > 0}<ul id="drive-access-subjects" class="nad-results" role="listbox">{#each subjects as subject (subject.kind + subject.id)}<li role="option" aria-selected="false"><button type="button" onclick={() => pickSubject(subject)}><strong>{subject.label}</strong><small>{subject.secondary ?? t(`drive.access.subject.${subject.kind}`)}</small></button></li>{/each}</ul>{/if}
							{/if}

							<fieldset><legend>{t('drive.access.permission')}</legend>{#each access.presets as option (option)}<label class="nad-choice"><input type="radio" name="drive-preset" value={option} checked={preset === option} onchange={() => { preset = option; }} /><span><strong>{t(`drive.access.preset.${option}.label`)}</strong><small>{t(`drive.access.preset.${option}.description`)}</small></span></label>{/each}</fieldset>
							<fieldset><legend>{t('drive.access.scopeLabel')}</legend>{#each ['self','subtree'] as option (option)}<label class="nad-choice"><input type="radio" name="drive-scope" value={option} checked={scope === option} onchange={() => { scope = option as 'self' | 'subtree'; }} /><span><strong>{t(`drive.access.scope.${option}`)}</strong></span></label>{/each}</fieldset>
							{#if grantReady && selected}<p class="nad-review" role="status">{t('drive.access.reviewSentence', { name: selected.label, preset: t(`drive.access.preset.${preset}.label`), scope: t(`drive.access.scope.${scope}`) })}</p>{/if}
							{#if mutationError}<p class="nad__error-text" role="alert">{mutationError}</p>{/if}
							<div class="nad__buttons">
								{#if !grantReady}
									<Button variant="primary" disabled={!grantDraft || saving} onclick={reviewGrant}>{saving ? t('common.loading') : t('drive.access.reviewGrant')}</Button>
								{:else}
									<Button variant="primary" disabled={saving} onclick={submitGrant}>{saving ? t('common.loading') : t('drive.access.grant')}</Button>
									<Button variant="secondary" disabled={saving} onclick={() => (reviewedGrant = null)}>{t('common.back')}</Button>
								{/if}
							</div>
						</div>
					{/if}
				</section>
			{/if}

			<section class="nad__section nad__actions">
				<Button variant="ghost" onclick={() => (explainOpen = !explainOpen)}><Icon name="Info" size={14} />{t('drive.access.why')}</Button>
				{#if access.canManage && access.writesEnabled}<Button variant="ghost" disabled={inheritanceBusy} onclick={() => previewInheritance(!(access?.inheritanceBroken ?? false))}><Icon name={access.inheritanceBroken ? 'ShieldCheck' : 'Shield'} size={14} />{access.inheritanceBroken ? t('drive.access.resumeInheritance') : t('drive.access.stopInheritance')}</Button>{/if}
				{#if access.governanceEnabled && $user?.userId != null}<Button variant="ghost" disabled={requesting} onclick={() => { requestOpen = !requestOpen; mutationError = ''; }}><Icon name="Inbox" size={14} />{t('drive.access.request')}</Button>{/if}
				{#if inheritanceError && inheritancePreview === null}
					<div class="nad__inline-error" role="alert">
						<p class="nad__error-text">{inheritanceError}</p>
						<Button variant="secondary" size="sm" disabled={inheritanceBusy} onclick={() => previewInheritance(inheritancePreviewRequestedBreak ?? !(access?.inheritanceBroken ?? false))}>{t('common.retry')}</Button>
					</div>
				{/if}
				{#if explainOpen}<div class="nad-explain">{#if access.sources.length === 0}<p>{t('drive.access.noSource')}</p>{:else}<ul>{#each access.sources as source, i (`${source.capability}-${source.sourceKind}-${i}`)}<li><strong>{t(`drive.access.capability.${source.capability}`)}</strong><span>{t(`drive.access.source.${source.sourceKind}`)}</span></li>{/each}</ul>{/if}</div>{/if}
				{#if requestOpen}<div class="nad-form"><p class="nad__request-summary">{t('drive.access.requestSummary', { name: node.name })}</p><Input label={t('drive.access.requestReason')} bind:value={requestReason} disabled={requesting} minlength={8} maxlength={1000} />{#if showRequestTooShort}<p class="nad__status" role="status">{t('drive.access.requestReasonTooShort')}</p>{/if}{#if mutationError}<p class="nad__error-text" role="alert">{mutationError}</p>{/if}<Button variant="primary" disabled={requesting || !reasonValid} onclick={submitRequest}>{requesting ? t('common.loading') : t('drive.access.submitRequest')}</Button></div>{/if}
			</section>
		</div>
	{/if}
</div>

<ConfirmDestructive open={revokeTarget !== null} title={t('drive.access.remove')} message={revokeTarget ? t('drive.access.revokeConfirmWithObject', { name: revokeTarget.subjectLabel, object: node.name }) : ''} confirmWord={revokeTarget?.subjectLabel ?? ''} confirmLabel={t('drive.access.remove')} busy={revokeBusy} error={mutationError} onConfirm={revoke} onCancel={() => { revokeTarget = null; mutationError = ''; }} />
<ConfirmDestructive open={inheritancePreview !== null} title={inheritancePreview?.requestedBreak ? t('drive.access.stopInheritance') : t('drive.access.resumeInheritance')} message={inheritancePreview ? `${node.name} — ${t('drive.access.inheritanceImpact', { nodes: String(inheritancePreview.affectedNodeCount), people: String(inheritancePreview.affectedPrincipalCount), offline: inheritancePreview.mayRemoveOfflineContent ? t('drive.access.offlineRemoval') : '' })}` : ''} confirmWord={node.name} confirmLabel={inheritancePreview?.requestedBreak ? t('drive.access.stopInheritance') : t('drive.access.resumeInheritance')} busy={inheritanceBusy} error={inheritanceError} onConfirm={applyInheritance} onCancel={() => { inheritancePreview = null; inheritanceError = ''; }} />

<style>
	.nad { width: 384px; flex: 0 0 384px; min-width: 0; border-left: 1px solid var(--border-default); background: var(--surface-card); display: flex; flex-direction: column; height: 100%; }
	.nad__header { display: flex; align-items: center; gap: var(--space-2); padding: var(--space-3); border-bottom: 1px solid var(--border-subtle); }
	.nad__heading { min-width: 0; flex: 1; display: flex; flex-direction: column; }
	.nad__heading strong { font-size: var(--text-sm); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
	.nad__heading span,.nad-grant span,.nad-selection small,.nad-results small,.nad-choice small { display: block; font-size: var(--text-xs); color: var(--text-caption); overflow-wrap: anywhere; }
	.nad__announce { min-height: 0; font-size: var(--text-xs); color: var(--text-secondary); padding: 0 var(--space-3); }
	.nad__loading,.nad__error { padding: var(--space-6); text-align: center; }
	.nad__scroll { overflow-y: auto; }
	.nad__section { padding: var(--space-3); border-bottom: 1px solid var(--border-subtle); }
	.nad__section h3,.nad__section h4 { margin: 0; font-size: var(--text-sm); }
	.nad__section h4 { margin-top: var(--space-3); color: var(--text-secondary); }
	.nad__section-head { display: flex; justify-content: space-between; align-items: center; gap: var(--space-2); }
	.nad__empty,.nad__status,.nad__error-text,.nad__request-summary { font-size: var(--text-sm); color: var(--text-caption); overflow-wrap: anywhere; }
	.nad__request-summary { margin: 0; color: var(--text-secondary); }
	.nad__error-text { color: var(--danger-fg); }
	.nad__inline-error { width: 100%; display: flex; flex-direction: column; align-items: flex-start; gap: var(--space-2); }
	.nad__inline-error p { margin: 0; }
	.nad-grant { display: flex; align-items: center; gap: var(--space-2); padding: var(--space-2) 0; }
	.nad-grant > div { flex: 1; min-width: 0; }
	.nad-grant strong { display: block; font-size: var(--text-sm); overflow-wrap: anywhere; }
	.nad-grant--inherited { color: var(--text-secondary); }
	.nad-form { display: flex; flex-direction: column; gap: var(--space-3); margin-top: var(--space-3); width: 100%; }
	.nad-selection { display: flex; align-items: center; justify-content: space-between; gap: var(--space-2); padding: var(--space-2); border: 1px solid var(--border-default); border-radius: var(--radius-sm); }
	.nad-selection > span { min-width: 0; }
	.nad-results { list-style: none; padding: 0; margin: 0; border: 1px solid var(--border-default); border-radius: var(--radius-sm); max-height: 180px; overflow-y: auto; }
	.nad-results button { width: 100%; border: 0; background: transparent; text-align: left; padding: var(--space-2); color: var(--text-primary); }
	.nad-results button:hover,.nad-results button:focus-visible { background: var(--surface-hover); }
	.nad fieldset { border: 0; padding: 0; margin: 0; }
	.nad legend { font-size: var(--text-sm); font-weight: 600; margin-bottom: var(--space-2); }
	.nad-choice { display: flex; align-items: flex-start; gap: var(--space-2); padding: var(--space-2); border: 1px solid var(--border-subtle); border-radius: var(--radius-sm); margin-bottom: var(--space-1); }
	.nad-choice:has(input:checked) { border-color: var(--accent); background: var(--surface-selected); }
	.nad-review { font-size: var(--text-sm); color: var(--text-primary); padding: var(--space-2); border-left: 3px solid var(--accent); background: var(--surface-selected); overflow-wrap: anywhere; }
	.nad__buttons,.nad__actions { display: flex; flex-wrap: wrap; gap: var(--space-2); }
	.nad-explain { width: 100%; font-size: var(--text-sm); }
	.nad-explain ul { list-style: none; margin: 0; padding: 0; }
	.nad-explain li { display: flex; justify-content: space-between; gap: var(--space-2); padding: var(--space-1) 0; }
	.nad-explain span { color: var(--text-caption); }

	@media (max-width: 1279px) { .nad { position: absolute; z-index: 12; inset: 0 0 0 auto; width: 360px; max-width: 100%; box-shadow: var(--shadow-lg); } }

	@media (max-width: 767px) { .nad { position: fixed; z-index: 30; inset: 0; width: 100%; height: 100dvh; } .nad__header { min-height: 44px; } .nad button,.nad input { min-height: 44px; } }
</style>
