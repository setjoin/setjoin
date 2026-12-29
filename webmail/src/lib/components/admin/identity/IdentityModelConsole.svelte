<svelte:options runes={true} />

<script lang="ts">
	import { SvelteDate } from 'svelte/reactivity';
	import { onMount, tick, untrack } from 'svelte';
	import {
		adminIdentitySources,
		adminIdentityPeople,
		adminIdentityConflicts,
		adminIdentityTransitions,
		adminIdentityEvents,
		adminIdentitySourceDetail,
		adminIdentitySourcePlan,
		adminIdentitySourceApply,
		adminIdentitySourceDryRun,
		adminIdentitySourceActivate,
		adminIdentitySourcePause,
		adminIdentitySourceResume,
		adminIdentitySourceRetire,
		adminIdentitySourceSecret,
		adminIdentityPersonDetail,
		adminIdentityConflictDetail,
		adminIdentityConflictDecide,
		adminIdentityUpgradeStatus,
		adminIdentityTransitionPreview,
		adminIdentityTransitionDetail,
		adminIdentityTransitionChallenge,
		adminIdentityTransitionChallengeComplete,
		adminIdentityTransitionRequest,
		adminIdentityTransitionApprove,
		adminIdentityTransitionDeny,
		adminIdentityTransitionExecute,
		adminIdentityTransitionCancel,
		adminIdentityTransitionRetry,
		adminIdentityTransitionRollbackPreview,
		adminIdentityTransitionRollback,
		adminIdentityTransitionReport,
		type IdentityV2Source,
		type IdentityV2Person,
		type IdentityV2Conflict,
		type IdentityV2Transition,
		type IdentityV2Event,
		type IdentitySourceDocument,
		type IdentitySourceDetail,
		type IdentitySourcePlan,
		type IdentityPersonDetail,
		type IdentityConflictDetail,
		type IdentityUpgradeStatus,
		type IdentityTransitionPreview,
		type IdentityTransitionDetail,
		type IdentityTransitionChallenge,
		type IdentityTransitionElevation,
	} from '$lib/admin/client';
	import { parseError } from '$lib/errors';
	import { localeCode, t } from '$lib/i18n';
	import { adminPermissions, hasPermission } from '$lib/stores/auth';
	import {
		Badge, Button, Card, Dialog, EmptyState, Input, Spinner, Textarea, showToast,
	} from '$lib/components/ui';

	import { identitySections, type Section } from './sections';
	type OverviewSection = 'sources' | 'people' | 'conflicts' | 'transitions' | 'events';
	type TransitionAction = 'request' | 'approve' | 'deny' | 'execute' | 'rollback';
	type OverviewLoadState = { loading: boolean; loaded: boolean; error: string };
	type ConflictDecisionState = 'idle' | 'deciding' | 'decision_failed' | 'refresh_failed';
	type RetireTarget = { sourceKey: string; displayName: string; state: string; generation: string };
	type StepUpTarget = { transitionId: string; previewDigest: string; transitionGeneration?: string };
	type StepUpContext = {
		action: TransitionAction;
		actionLabel: string;
		transitionId: string;
		transitionType: string;
		targetLinkId: string | null;
		personId: string;
		personLabel: string;
		sourceLabel: string;
		reason: string;
		impact: string;
		previewDigest: string;
	};
	type SourceValidationDescriptor = {
		key:
			| 'identity.console.planMismatch'
			| 'identity.console.sourceDocumentInvalidJson'
			| 'identity.console.sourceDocumentMustObject'
			| 'identity.console.sourceDocumentMissingFields';
		rawParams?: Record<string, string | number>;
		location?: { line: number; column: number } | null;
	};
	type SourcePlanError = SourceValidationDescriptor | { message: string };
	type SourceActionError =
		| { kind: 'retire_refresh_failed'; message: string; mismatch?: boolean }
		| { kind: 'action_refresh_failed'; action: 'dry-run' | 'activate' | 'pause' | 'resume'; message: string; mismatch?: boolean }
		| { kind: 'secret_refresh_failed'; rotate: boolean; message: string; mismatch?: boolean }
		| { kind: 'mismatch' }
		| { message: string };
	type LocalizedError =
		| { key: 'admin.identity.unconfirmed_person' | 'admin.identity.unconfirmed_conflict' }
		| { message: string };
	type TransitionPersonInfo = Pick<IdentityV2Person, 'userId' | 'email' | 'displayName' | 'sourceKey'>;

	let {
		initialSection = 'overview',
		selectedId = '',
		sourceSetup = false,
		headingLevel = 1,
	}: {
		initialSection?: Section;
		selectedId?: string;
		sourceSetup?: boolean;
		/** The dedicated identity subpages own the page title; the legacy root console sits under its own H1. */
		headingLevel?: 1 | 2;
	} = $props();

	const sections = $derived(identitySections());

	let loading = $state(true);
	let sectionError = $state('');
	let statusError = $state('');
	let statusLoading = $state(false);
	let status = $state<IdentityUpgradeStatus | null>(null);
	let sources = $state<IdentityV2Source[]>([]);
	let people = $state<IdentityV2Person[]>([]);
	let conflicts = $state<IdentityV2Conflict[]>([]);
	let transitions = $state<IdentityV2Transition[]>([]);
	let events = $state<IdentityV2Event[]>([]);
	let sourceDetail = $state<IdentitySourceDetail | null>(null);
	let personDetail = $state<IdentityPersonDetail | null>(null);
	let conflictDetail = $state<IdentityConflictDetail | null>(null);
	let transitionDetail = $state<IdentityTransitionDetail | null>(null);
	let filter = $state('');
	let appliedFilter = $state('');
	let detailError = $state<LocalizedError | null>(null);
	let detailLoading = $state(false);
	let decisionError = $state<LocalizedError | null>(null);
	let decisionRecheckError = $state<LocalizedError | null>(null);
	let decisionState = $state<ConflictDecisionState>('idle');
	let busy = $state(false);
	let reason = $state('');
	// Per-secret values keyed by secret name — a single shared field let a value
	// typed for one secret be submitted to a different secret's row (the
	// cross-row mistake-proofing gap). Each row's input owns its own entry.
	let secretValues = $state<Record<string, string>>({});
	let sourcePlan = $state<IdentitySourcePlan | null>(null);
	// The planned document snapshot and the input revision it was produced from.
	// A plan may only be applied while the editor still holds exactly that input.
	let sourcePlanDocument = $state<IdentitySourceDocument | null>(null);
	let sourcePlanRevision = $state(-1);
	let sourceInputRevision = $state(0);
	let sourcePlanRequestId = 0;
	let sourcePlanBusy = $state(false);
	let sourcePlanError = $state<SourcePlanError | null>(null);
	let sourceActionError = $state<SourceActionError | null>(null);
	let transitionRefreshSeq = 0;
	let sourceDetailStale = $state(false);
	let retireTarget = $state<RetireTarget | null>(null);
	let retireError = $state('');
	let sourceDocumentText = $state(JSON.stringify({
		apiVersion: 'setjoin.io/v1',
		kind: 'IdentitySource',
		metadata: { sourceKey: 'corp-ldap', displayName: 'Corporate LDAP' },
		spec: {
			type: 'ldap',
			capabilities: { provisionLifecycle: true, immutableSubject: true },
			endpoint: { host: 'ldap.example.test', port: 636, tls: 'ldaps' },
			subjectAttribute: 'entryUUID',
			baseDN: 'dc=example,dc=test',
			bindDN: 'cn=setjoin,dc=example,dc=test',
			userFilter: '(objectClass=person)',
			groupFilter: '(objectClass=groupOfNames)',
			mapping: { email: 'mail', displayName: 'displayName' },
			deletionPolicy: 'disable',
		},
	}, null, 2));

	let transitionUserId = $state('');
	let transitionReason = $state('');
	let transitionTargetLinkId = $state('');
	let transitionPreview = $state<IdentityTransitionPreview | null>(null);
	let transitionChallenge = $state<IdentityTransitionChallenge | null>(null);
	let transitionAction = $state<TransitionAction>('request');
	let rollbackApprovalId = $state('');
	let transitionPeople = $state<IdentityV2Person[]>([]);
	let transitionSelectedPerson = $state<TransitionPersonInfo | null>(null);
	let transitionPersonSearch = $state('');
	let transitionPeopleBusy = $state(false);
	let transitionPeopleSearched = $state(false);
	let transitionPeopleError = $state('');
	let transitionPeopleRequestId = 0;
	let transitionInputRevision = 0;
	let transitionPreviewRequestId = 0;
	let challengeRequestId = 0;
	let transitionPreviewBusy = $state(false);
	let challengeBusy = $state(false);
	let reportBusy = $state(false);
	let reportRequestId = 0;
	let transitionError = $state('');
	let stepUpError = $state('');
	let stepUpHalted = $state(false);
	let stepUpContext = $state<StepUpContext | null>(null);
	let verificationHint = $state<'' | 'opened' | 'blocked'>('');
	let auditPerson = $state('');
	let auditSource = $state('');
	let auditTransition = $state('');
	let auditActor = $state('');
	let auditOutcome = $state('');
	let auditFrom = $state('');
	let auditTo = $state('');
	let appliedAuditFilter = $state('');
	let tabStop = $state<Section>('overview');
	let overviewState = $state<Record<OverviewSection, OverviewLoadState>>({
		sources: { loading: false, loaded: false, error: '' },
		people: { loading: false, loaded: false, error: '' },
		conflicts: { loading: false, loaded: false, error: '' },
		transitions: { loading: false, loaded: false, error: '' },
		events: { loading: false, loaded: false, error: '' },
	});

	const canWrite = $derived(hasPermission($adminPermissions, 'identity.write'));
	const flagsKnownOff = $derived(
		status !== null &&
		!status.masterEnabled &&
		!status.normalizedReadsEnabled &&
		!status.transitionsEnabled
	);
	const unresolvedReviewCount = $derived(
		conflicts.length + transitions.filter((item) =>
			['awaiting_approval', 'failed_precommit', 'failed_recoverable', 'effects_pending'].
				includes(item.state)
		).length
	);
	const filteredEvents = $derived.by(() => events.filter((event) => {
		const includes = (actual: string | null | undefined, wanted: string) =>
			!wanted.trim() || (actual ?? '').toLocaleLowerCase().includes(wanted.trim().toLocaleLowerCase());
		const eventDate = event.occurredAt.slice(0, 10);
		return includes(event.userId, auditPerson) &&
			includes(event.sourceKey, auditSource) &&
			includes(event.transitionId, auditTransition) &&
			includes(eventActor(event), auditActor) &&
			includes(event.action, auditOutcome) &&
			(!auditFrom || eventDate >= auditFrom) &&
			(!auditTo || eventDate <= auditTo);
	}));
	const auditLocalFilterCount = $derived(
		[auditPerson, auditSource, auditTransition, auditActor, auditOutcome, auditFrom, auditTo]
			.filter((value) => value.trim()).length
	);
	const auditServerFilterPending = $derived(filter.trim() !== appliedAuditFilter);

	let readGeneration = 0;
	let statusGeneration = 0;
	let mutationGeneration = 0;

	onMount(() => {
		const frame = requestAnimationFrame(() => revealSection(initialSection));
		return () => cancelAnimationFrame(frame);
	});

	// SvelteKit can keep the page mounted when only the selected record changes.
	// Draft typing is not a query. A new route invalidates the previous response.
	$effect(() => {
		const section = initialSection;
		const selection = selectedId;
		untrack(() => {
			// Any action still in flight belongs to the previous route/object. It must
			// neither write its result nor keep the next object's controls disabled.
			mutationGeneration++;
			busy = false;
			tabStop = section;
			reason = '';
			sourcePlan = null;
			sourcePlanDocument = null;
			sourcePlanRevision = -1;
			sourceInputRevision++;
			sourcePlanRequestId++;
			sourcePlanBusy = false;
			sourcePlanError = null;
			sourceActionError = null;
			sourceDetailStale = false;
			retireTarget = null;
			retireError = '';
			secretValues = {};
			transitionPreview = null;
			transitionChallenge = null;
			transitionPreviewBusy = false;
			challengeBusy = false;
			challengeRequestId++;
			transitionPreviewRequestId++;
			reportRequestId++;
			reportBusy = false;
			transitionInputRevision++;
			transitionError = '';
			transitionReason = '';
			transitionUserId = '';
			transitionTargetLinkId = '';
			rollbackApprovalId = '';
			transitionAction = 'request';
			transitionPeople = [];
			transitionSelectedPerson = null;
			transitionPersonSearch = '';
			transitionPeopleError = '';
			transitionPeopleBusy = false;
			transitionPeopleSearched = false;
			transitionPeopleRequestId++;
			stepUpError = '';
			stepUpHalted = false;
			stepUpContext = null;
			verificationHint = '';
			sourceDetail = null;
			personDetail = null;
			conflictDetail = null;
			transitionDetail = null;
			detailError = null;
			detailLoading = false;
			decisionError = null;
			decisionRecheckError = null;
			decisionState = 'idle';
			appliedFilter = '';
			appliedAuditFilter = '';
			void readSection(section, selection);
		});
		return () => {
			readGeneration++;
			statusGeneration++;
		};
	});

	function sectionTabId(section: Section): string {
		return `identity-section-${section}`;
	}

	function revealSection(section: Section, focus = false) {
		tabStop = section;
		const element = document.getElementById(sectionTabId(section));
		element?.scrollIntoView?.({ block: 'nearest', inline: 'nearest' });
		if (focus) element?.focus();
	}

	function onSectionKeydown(event: KeyboardEvent, index: number) {
		let next = index;
		if (event.key === 'ArrowRight' || event.key === 'ArrowDown') {
			next = (index + 1) % sections.length;
		} else if (event.key === 'ArrowLeft' || event.key === 'ArrowUp') {
			next = (index - 1 + sections.length) % sections.length;
		} else if (event.key === 'Home') {
			next = 0;
		} else if (event.key === 'End') {
			next = sections.length - 1;
		} else {
			return;
		}
		event.preventDefault();
		revealSection(sections[next].id, true);
	}

	function closeStepUp() {
		if (busy) return;
		transitionChallenge = null;
		stepUpError = '';
		stepUpHalted = false;
		stepUpContext = null;
		verificationHint = '';
	}

	async function loadStatus() {
		const generation = ++statusGeneration;
		statusLoading = true;
		try {
			const next = await adminIdentityUpgradeStatus();
			if (generation !== statusGeneration) return;
			status = next;
			statusError = '';
		} catch (error) {
			if (generation === statusGeneration) statusError = parseError(error).message;
		} finally {
			if (generation === statusGeneration) statusLoading = false;
		}
	}

	function setOverviewState(section: OverviewSection, patch: Partial<OverviewLoadState>) {
		overviewState = {
			...overviewState,
			[section]: { ...overviewState[section], ...patch },
		};
	}

	async function loadOverviewSection(section: OverviewSection) {
		const currentGeneration = readGeneration;
		setOverviewState(section, { loading: true, error: '' });
		try {
			switch (section) {
				case 'sources': {
					const nextSources = await adminIdentitySources();
					if (currentGeneration !== readGeneration) return;
					sources = nextSources;
					break;
				}
				case 'people': {
					const nextPeople = await adminIdentityPeople();
					if (currentGeneration !== readGeneration) return;
					people = nextPeople;
					break;
				}
				case 'conflicts': {
					const nextConflicts = await adminIdentityConflicts();
					if (currentGeneration !== readGeneration) return;
					conflicts = nextConflicts;
					break;
				}
				case 'transitions': {
					const nextTransitions = await adminIdentityTransitions();
					if (currentGeneration !== readGeneration) return;
					transitions = nextTransitions;
					break;
				}
				case 'events': {
					const nextEvents = await adminIdentityEvents();
					if (currentGeneration !== readGeneration) return;
					events = nextEvents;
					break;
				}
			}
			setOverviewState(section, { loaded: true, error: '' });
		} catch (error) {
			if (currentGeneration === readGeneration) setOverviewState(section, { error: parseError(error).message });
		} finally {
			if (currentGeneration === readGeneration) setOverviewState(section, { loading: false });
		}
	}

	function load() {
		return readSection(initialSection, selectedId);
	}

	async function readSection(section: Section, selection: string) {
		const generation = ++readGeneration;
		const applied = filter.trim();
		const current = () => generation === readGeneration && section === initialSection && selection === selectedId;
		loading = true;
		sectionError = '';
		detailError = null;
		detailLoading = false;
		decisionError = null;
		decisionRecheckError = null;
		decisionState = 'idle';
		await loadStatus();
		if (!current()) return;
		try {
			if (section === 'overview') {
				loading = false;
				await Promise.all([
					loadOverviewSection('sources'),
					loadOverviewSection('people'),
					loadOverviewSection('conflicts'),
					loadOverviewSection('transitions'),
					loadOverviewSection('events'),
				]);
				return;
			}
			if (section === 'sources') {
				const rows = await adminIdentitySources(applied);
				if (!current()) return;
				const detail = selection ? await adminIdentitySourceDetail(selection) : null;
				if (!current()) return;
				if (detail && detail.sourceKey !== selection) {
					throw new Error(t('identity.console.sourceDetailMismatch'));
				}
				sources = rows;
				appliedFilter = applied;
				sourceDetail = detail;
				sourceDetailStale = false;
			} else if (section === 'people') {
				const rows = await adminIdentityPeople(applied);
				if (!current()) return;
				people = rows;
				appliedFilter = applied;
				await loadSelectedDetail(section, selection, current);
			} else if (section === 'conflicts') {
				const rows = await adminIdentityConflicts(applied);
				if (!current()) return;
				conflicts = rows;
				appliedFilter = applied;
				await loadSelectedDetail(section, selection, current);
			} else if (section === 'transitions') {
				const rows = await adminIdentityTransitions(applied);
				if (!current()) return;
				const detail = selection ? await adminIdentityTransitionDetail(selection) : null;
				if (!current()) return;
				if (detail && detail.transitionId !== selection) {
					throw new Error(t('identity.console.transitionDetailMismatchRefresh'));
				}
				transitions = rows;
				transitionDetail = detail;
			} else {
				const rows = await adminIdentityEvents(applied);
				if (current()) {
					events = rows;
					appliedAuditFilter = applied;
				}
			}
		} catch (error) {
			if (current()) sectionError = parseError(error).message;
		} finally {
			if (current()) loading = false;
		}
	}

	function localizedErrorText(error: LocalizedError): string {
		return 'key' in error ? t(error.key) : error.message;
	}

	async function loadSelectedDetail(
		section: Section,
		selection: string,
		current: () => boolean,
	) {
		if (!selection || (section !== 'people' && section !== 'conflicts')) return;
		detailError = null;
		detailLoading = true;
		if (section === 'people') personDetail = null;
		else conflictDetail = null;
		try {
			if (section === 'people') {
				const detail = await adminIdentityPersonDetail(selection);
				if (!current()) return;
				if (detail.userId !== selection) {
					detailError = { key: 'admin.identity.unconfirmed_person' };
					return;
				}
				personDetail = detail;
			} else if (section === 'conflicts') {
				const detail = await adminIdentityConflictDetail(selection);
				if (!current()) return;
				if (detail.id !== selection) {
					detailError = { key: 'admin.identity.unconfirmed_conflict' };
					return;
				}
				conflictDetail = detail;
			}
		} catch (error) {
			if (current()) detailError = { message: parseError(error).message };
		} finally {
			if (current()) detailLoading = false;
		}
	}

	async function retryDetail() {
		const section = initialSection;
		const selection = selectedId;
		if (!selection || section === 'overview' || section === 'audit') return;
		const generation = ++readGeneration;
		const current = () => generation === readGeneration && section === initialSection && selection === selectedId;
		await loadSelectedDetail(section, selection, current);
	}

	function clearFilter() {
		filter = '';
		void load();
	}

	function clearAuditFilters() {
		const needsReload = filter.trim() !== appliedAuditFilter || appliedAuditFilter !== '';
		auditPerson = '';
		auditSource = '';
		auditTransition = '';
		auditActor = '';
		auditOutcome = '';
		auditFrom = '';
		auditTo = '';
		filter = '';
		if (needsReload) void load();
	}

	function beginMutation(): number {
		const token = ++mutationGeneration;
		busy = true;
		return token;
	}

	function endMutation(token: number) {
		if (token === mutationGeneration) busy = false;
	}

	function statusVariant(value: string): 'neutral' | 'success' | 'info' | 'warning' | 'danger' {
		if (['active', 'completed', 'rolled_back'].includes(value)) return 'success';
		if (['error', 'failed_precommit', 'failed_recoverable'].includes(value)) return 'danger';
		if (['paused', 'awaiting_approval', 'effects_pending', 'deferred'].includes(value)) return 'warning';
		if (['canary', 'normalized', 'executing', 'authorized'].includes(value)) return 'info';
		return 'neutral';
	}

	function formatWhen(value?: string | null): string {
		if (!value) return t('identity.console.notRecorded');
		const date = new SvelteDate(value);
		return Number.isNaN(date.valueOf()) ? value : date.toLocaleString(localeCode());
	}

	function stateLabel(value: string): string {
		const key = `identity.console.state_${value}`;
		const label = t(key);
		return label === key ? value : label;
	}

	function decisionLabel(value: string): string {
		const key = `identity.console.decision_${value}`;
		const label = t(key);
		return label === key ? value : label;
	}

	function kindLabel(value: string): string {
		const key = `identity.console.kind_${value}`;
		const label = t(key);
		return label === key ? `${value.charAt(0).toUpperCase()}${value.slice(1)}` : label;
	}

	function sourceActionLabel(action: 'dry-run' | 'activate' | 'pause' | 'resume'): string {
		switch (action) {
			case 'dry-run': return t('identity.console.runDryRun');
			case 'activate': return t('identity.console.activate');
			case 'pause': return t('identity.console.pause');
			case 'resume': return t('identity.console.resume');
		}
	}

	// Transition kinds are "from_to_to" identifiers. Render the two endpoints
	// explicitly so the connector "to" can never read as a third stage.
	function formatTransitionKind(kind: string): string {
		const [from, to, ...rest] = kind.split('_to_');
		if (rest.length > 0 || !from || !to) return kind.replaceAll('_', ' ');
		return `${kindLabel(from)} → ${kindLabel(to)}`;
	}

	function canRetireSource(state: string): boolean {
		return state === 'draft' || state === 'validated' || state === 'paused';
	}

	function eventActor(event: IdentityV2Event): string {
		const metadata = event.metadata ?? {};
		for (const key of ['actor', 'actorId', 'actorUserId', 'actor_user_id']) {
			const value = metadata[key];
			if (typeof value === 'string' || typeof value === 'number') return String(value);
		}
		return '';
	}

	function csvCell(value: unknown): string {
		let text = value == null ? '' : String(value);
		if (/^[=+\-@]/.test(text)) text = `'${text}`;
		return `"${text.replaceAll('"', '""')}"`;
	}

	function exportAudit() {
		const header = ['when', 'action', 'person_id', 'source_key', 'transition_id', 'actor_id', 'reason', 'correlation_id'];
		const lines = filteredEvents.map((event) => [
			event.occurredAt,
			event.action,
			event.userId ?? '',
			event.sourceKey ?? '',
			event.transitionId ?? '',
			eventActor(event),
			event.reason,
			event.correlationId,
		].map(csvCell).join(','));
		const blob = new Blob([[[...header.map(csvCell)].join(','), ...lines].join('\n')], {
			type: 'text/csv;charset=utf-8',
		});
		const url = URL.createObjectURL(blob);
		const anchor = document.createElement('a');
		anchor.href = url;
		anchor.download = 'identity-audit-redacted.csv';
		document.body.append(anchor);
		anchor.click();
		anchor.remove();
		URL.revokeObjectURL(url);
		showToast(t('identity.console.exportToast', {
			count: filteredEvents.length,
			total: events.length,
			filter: appliedAuditFilter || t('identity.console.noneLower'),
		}));
	}

	function sourceJsonLocation(message: string, source: string): { line: number; column: number } | null {
		const lineColumn = /line (\d+) column (\d+)/i.exec(message);
		if (lineColumn) return { line: Number(lineColumn[1]), column: Number(lineColumn[2]) };
		const position = /position (\d+)/i.exec(message);
		if (!position) return null;
		const offset = Math.min(Number(position[1]), source.length);
		const before = source.slice(0, offset);
		const line = before.split('\n').length;
		const column = offset - before.lastIndexOf('\n');
		return { line, column };
	}

	function sourcePlanErrorText(error: SourcePlanError): string {
		if (!('key' in error)) return error.message;
		const params: Record<string, string | number> = { ...(error.rawParams ?? {}) };
		params.location = error.location
			? t('identity.console.sourceJsonLocation', {
				line: error.location.line,
				column: error.location.column,
			})
			: '';
		return t(error.key, params);
	}

	function parseSourceDocument(text: string): { document: IdentitySourceDocument } | { error: SourceValidationDescriptor } {
		let parsed: unknown;
		try {
			parsed = JSON.parse(text);
		} catch (error) {
			const raw = error instanceof Error ? error.message : String(error);
			return {
				error: {
					key: 'identity.console.sourceDocumentInvalidJson',
					rawParams: { message: raw },
					location: sourceJsonLocation(raw, text),
				},
			};
		}
		if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
			return { error: { key: 'identity.console.sourceDocumentMustObject' } };
		}
		const value = parsed as Partial<IdentitySourceDocument>;
		const missing: string[] = [];
		if (value.apiVersion !== 'setjoin.io/v1') missing.push('apiVersion');
		if (value.kind !== 'IdentitySource') missing.push('kind');
		if (typeof value.metadata?.sourceKey !== 'string' || !value.metadata.sourceKey) missing.push('metadata.sourceKey');
		if (typeof value.metadata?.displayName !== 'string' || !value.metadata.displayName) missing.push('metadata.displayName');
		if (typeof value.spec?.type !== 'string' || !value.spec.type) missing.push('spec.type');
		if (missing.length > 0) {
			return {
				error: {
					key: 'identity.console.sourceDocumentMissingFields',
					rawParams: { fields: missing.join(', ') },
				},
			};
		}
		return { document: value as IdentitySourceDocument };
	}

	// The server can reorder JSON object keys. Array order and every field matter.
	function sameJson(left: unknown, right: unknown): boolean {
		if (left === right) return true;
		if (!left || !right || typeof left !== 'object' || typeof right !== 'object') return false;
		if (Array.isArray(left) !== Array.isArray(right)) return false;
		const keys = Object.keys(left);
		return keys.length === Object.keys(right).length && keys.every((key) =>
			Object.hasOwn(right, key) && sameJson(Reflect.get(left, key), Reflect.get(right, key))
		);
	}

	function invalidateSourcePlan() {
		// Plan/preview invalidation is scoped to the plan request. It must never
		// reset write busy or bump the write mutation token: an in-flight apply
		// still owns its fencing and must be allowed to land or report its error.
		if (busy) return;
		sourceInputRevision++;
		sourcePlanRequestId++;
		sourcePlanBusy = false;
		sourcePlan = null;
		sourcePlanDocument = null;
		sourcePlanRevision = -1;
		sourcePlanError = null;
	}

	async function planSource() {
		if (!canWrite || busy || sourcePlanBusy) return;
		sourcePlanError = null;
		const parsed = parseSourceDocument(sourceDocumentText);
		if ('error' in parsed) {
			sourcePlanError = parsed.error;
			return;
		}
		const document = parsed.document;
		const generation = readGeneration;
		const revision = sourceInputRevision;
		const requestId = ++sourcePlanRequestId;
		sourcePlanBusy = true;
		sourcePlan = null;
		sourcePlanDocument = null;
		sourcePlanRevision = -1;
		try {
			const next = await adminIdentitySourcePlan(document);
			if (
				generation !== readGeneration ||
				revision !== sourceInputRevision || requestId !== sourcePlanRequestId
			) return;
			if (next.sourceKey !== document.metadata.sourceKey || !sameJson(document, next.desired) ||
				typeof next.changed !== 'boolean' || typeof next.create !== 'boolean' ||
				(next.create
					? next.currentGeneration !== undefined
					: typeof next.currentGeneration !== 'string' || !/^[1-9][0-9]*$/.test(next.currentGeneration))) {
				sourcePlanError = { key: 'identity.console.planMismatch' };
				return;
			}
			sourcePlan = next;
			sourcePlanDocument = document;
			sourcePlanRevision = revision;
		} catch (error) {
			if (
				generation === readGeneration &&
				revision === sourceInputRevision && requestId === sourcePlanRequestId
			) {
				sourcePlanError = { message: parseError(error).message };
			}
		} finally {
			if (requestId === sourcePlanRequestId) sourcePlanBusy = false;
		}
	}

	async function applySource() {
		const plan = sourcePlan;
		const document = sourcePlanDocument;
		if (
			!canWrite || busy || !plan?.changed || !document || !reason.trim() ||
			sourcePlanRevision !== sourceInputRevision || plan.sourceKey !== document.metadata.sourceKey
		) return;
		const generation = readGeneration;
		const revision = sourceInputRevision;
		const token = beginMutation();
		sourcePlanError = null;
		try {
			const result = await adminIdentitySourceApply(
				document,
				reason.trim(),
				crypto.randomUUID(),
				plan.currentGeneration,
			);
			if (token !== mutationGeneration || generation !== readGeneration || revision !== sourceInputRevision) return;
			showToast(t('identity.console.sourceSavedDraft', { generation: result.generation }));
			sourcePlan = null;
			sourcePlanDocument = null;
			sourcePlanRevision = -1;
			await load();
		} catch (error) {
			if (token === mutationGeneration && generation === readGeneration && revision === sourceInputRevision) {
				sourcePlanError = { message: parseError(error).message };
			}
		} finally {
			endMutation(token);
		}
	}

	function openRetireConfirm() {
		const detail = sourceDetail;
		if (!detail || !canWrite || !reason.trim() || sourceDetailStale || !canRetireSource(detail.state)) return;
		retireError = '';
		retireTarget = {
			sourceKey: detail.sourceKey,
			displayName: detail.displayName,
			state: detail.state,
			generation: detail.generation,
		};
	}

	function closeRetireConfirm() {
		if (busy) return;
		retireError = '';
		retireTarget = null;
	}

	function sourceActionErrorText(err: SourceActionError): string {
		if (!('kind' in err)) return err.message;
		if (err.kind === 'mismatch') return t('identity.console.sourceDetailMismatch');
		const message = err.mismatch ? t('identity.console.sourceDetailMismatch') : err.message;
		if (err.kind === 'retire_refresh_failed') {
			return t('identity.console.retirementAcceptedRefreshFailed', { message });
		}
		if (err.kind === 'action_refresh_failed') {
			return t('identity.console.sourceActionAcceptedRefreshFailed', {
				action: sourceActionLabel(err.action),
				message,
			});
		}
		return t('identity.console.secretAcceptedRefreshFailed', {
			kind: err.rotate ? t('identity.console.secretRotation') : t('identity.console.secretSetup'),
			message,
		});
	}

	async function confirmRetireSource() {
		const target = retireTarget;
		if (!target || !canWrite || sourceDetailStale || !reason.trim() || !canRetireSource(target.state)) return;
		const generation = readGeneration;
		const token = beginMutation();
		const current = () =>
			token === mutationGeneration && generation === readGeneration &&
			initialSection === 'sources' && selectedId === target.sourceKey;
		retireError = '';
		sourceActionError = null;
		let accepted = false;
		try {
			const result = await adminIdentitySourceRetire(
				target.sourceKey, target.generation, reason.trim(), crypto.randomUUID(),
			);
			if (!current()) return;
			accepted = true;
			showToast(t('identity.console.sourceRetireAccepted', { generation: result.generation }));
			retireTarget = null;
			void tick().then(() => document.getElementById('source-detail-heading')?.focus());
			const refreshed = await adminIdentitySourceDetail(target.sourceKey);
			if (!current()) return;
			if (refreshed.sourceKey !== target.sourceKey) {
				sourceDetailStale = true;
				sourceActionError = { kind: 'retire_refresh_failed', message: '', mismatch: true };
				return;
			}
			sourceDetail = refreshed;
			sourceDetailStale = false;
			sourceActionError = null;
		} catch (error) {
			if (!current()) return;
			const message = parseError(error).message;
			if (accepted) {
				sourceDetailStale = true;
				sourceActionError = { kind: 'retire_refresh_failed', message };
			} else {
				retireError = message;
			}
		} finally {
			endMutation(token);
		}
	}

	async function sourceAction(action: 'dry-run' | 'activate' | 'pause' | 'resume') {
		const detail = sourceDetail;
		if (!canWrite || !detail || !reason.trim() || sourceDetailStale) return;
		if (action === 'activate' && detail.state !== 'validated') return;
		const generation = readGeneration;
		const token = beginMutation();
		const current = () =>
			token === mutationGeneration && generation === readGeneration &&
			initialSection === 'sources' && selectedId === detail.sourceKey;
		sourceActionError = null;
		let accepted = false;
		try {
			const args = [
				detail.sourceKey,
				detail.generation,
				reason.trim(),
				crypto.randomUUID(),
			] as const;
			const result = action === 'dry-run'
				? await adminIdentitySourceDryRun(...args)
				: action === 'activate'
					? await adminIdentitySourceActivate(...args)
					: action === 'pause'
						? await adminIdentitySourcePause(...args)
						: await adminIdentitySourceResume(...args);
			if (!current()) return;
			accepted = true;
			if (action === 'dry-run') {
				showToast(result.valid
					? t('identity.console.dryRunPassed', { count: result.personWrites ?? 0 })
					: t('identity.console.dryRunBlocked', { blockers: (result.blockers ?? []).join(', ') }));
			} else {
				showToast(t('identity.console.sourceActionAccepted', {
					action: sourceActionLabel(action),
					generation: result.generation,
				}));
			}
			const refreshed = await adminIdentitySourceDetail(detail.sourceKey);
			if (!current()) return;
			if (refreshed.sourceKey !== detail.sourceKey) {
				sourceDetailStale = true;
				sourceActionError = { kind: 'action_refresh_failed', action, message: '', mismatch: true };
				return;
			}
			sourceDetail = refreshed;
			sourceDetailStale = false;
		} catch (error) {
			if (current()) {
				const message = parseError(error).message;
				if (accepted) {
					sourceDetailStale = true;
					sourceActionError = { kind: 'action_refresh_failed', action, message };
				} else {
					sourceActionError = { message };
				}
			}
		} finally {
			endMutation(token);
		}
	}

	async function saveSecret(name: string, rotate: boolean) {
		const detail = sourceDetail;
		const secret = secretValues[name] ?? '';
		if (!canWrite || !detail || !secret || !reason.trim() || sourceDetailStale) return;
		const generation = readGeneration;
		const token = beginMutation();
		const current = () =>
			token === mutationGeneration && generation === readGeneration &&
			initialSection === 'sources' && selectedId === detail.sourceKey;
		sourceActionError = null;
		let accepted = false;
		try {
			const result = await adminIdentitySourceSecret(
				detail.sourceKey, name, secret, detail.generation,
				reason.trim(), crypto.randomUUID(), rotate,
			);
			if (!current()) return;
			accepted = true;
			delete secretValues[name];
			showToast(t('identity.console.secretAccepted', {
				kind: rotate ? t('identity.console.secretRotation') : t('identity.console.secretSetup'),
				generation: result.generation,
			}));
			const refreshed = await adminIdentitySourceDetail(detail.sourceKey);
			if (!current()) return;
			if (refreshed.sourceKey !== detail.sourceKey) {
				sourceDetailStale = true;
				sourceActionError = { kind: 'secret_refresh_failed', rotate, message: '', mismatch: true };
				return;
			}
			sourceDetail = refreshed;
			sourceDetailStale = false;
		} catch (error) {
			if (current()) {
				const message = parseError(error).message;
				if (accepted) {
					sourceDetailStale = true;
					sourceActionError = { kind: 'secret_refresh_failed', rotate, message };
				} else {
					sourceActionError = { message };
				}
			}
		} finally {
			endMutation(token);
		}
	}

	async function recheckSource() {
		const detail = sourceDetail;
		if (!detail || initialSection !== 'sources' || selectedId !== detail.sourceKey) return;
		const generation = readGeneration;
		const token = beginMutation();
		const current = () =>
			token === mutationGeneration && generation === readGeneration &&
			initialSection === 'sources' && selectedId === detail.sourceKey;
		sourceActionError = null;
		try {
			const refreshed = await adminIdentitySourceDetail(detail.sourceKey);
			if (!current()) return;
			if (refreshed.sourceKey !== detail.sourceKey) {
				sourceDetailStale = true;
				sourceActionError = { kind: 'mismatch' };
				return;
			}
			sourceDetail = refreshed;
			sourceDetailStale = false;
		} catch (error) {
			if (current()) {
				sourceDetailStale = true;
				sourceActionError = { message: parseError(error).message };
			}
		} finally {
			endMutation(token);
		}
	}

	async function decideConflict(decision: 'link' | 'create' | 'reject' | 'defer') {
		const current = conflictDetail;
		if (!canWrite || !current || current.id !== selectedId || busy || decisionState !== 'idle' || !reason.trim()) return;
		const generation = readGeneration;
		let recorded = false;
		const token = beginMutation();
		decisionState = 'deciding';
		decisionError = null;
		decisionRecheckError = null;
		try {
			await adminIdentityConflictDecide(
				current,
				decision,
				reason.trim(),
				crypto.randomUUID(),
				decision === 'link' ? current.candidatePerson?.userId : undefined,
			);
			recorded = true;
			if (generation !== readGeneration || selectedId !== current.id) return;
			showToast(t('identity.console.conflictDecisionRecorded', { decision: decisionLabel(decision) }));
			const updated = await adminIdentityConflictDetail(current.id);
			if (generation !== readGeneration || selectedId !== current.id) return;
			if (updated.id !== current.id) {
				decisionState = 'refresh_failed';
				decisionError = { key: 'admin.identity.unconfirmed_conflict' };
				return;
			}
			conflictDetail = updated;
			decisionState = 'idle';
			decisionError = null;
			decisionRecheckError = null;
		} catch (error) {
			// A rejected decision or a failed post-decision refresh must not replace
			// the evidence, reason and history with the top-level section error. A
			// recorded decision whose refresh failed is not a failed decision: only
			// rechecking the current object clears the block and permits another try.
			if (generation === readGeneration && selectedId === current.id) {
				decisionState = recorded ? 'refresh_failed' : 'decision_failed';
				decisionError = { message: parseError(error).message };
			}
		} finally {
			endMutation(token);
		}
	}

	async function recheckConflict() {
		const current = conflictDetail;
		if (!current || current.id !== selectedId || busy) return;
		if (decisionState !== 'decision_failed' && decisionState !== 'refresh_failed') return;
		const failureState = decisionState;
		const generation = readGeneration;
		const token = beginMutation();
		decisionRecheckError = null;
		try {
			const updated = await adminIdentityConflictDetail(current.id);
			if (generation !== readGeneration || selectedId !== current.id) return;
			if (updated.id !== current.id) {
				decisionState = failureState;
				decisionRecheckError = { key: 'admin.identity.unconfirmed_conflict' };
				return;
			}
			conflictDetail = updated;
			decisionState = 'idle';
			decisionError = null;
			decisionRecheckError = null;
		} catch (error) {
			if (generation === readGeneration && selectedId === current.id) {
				decisionState = failureState;
				decisionRecheckError = { message: parseError(error).message };
			}
		} finally {
			endMutation(token);
		}
	}

	function snapshotTransitionPerson(person: TransitionPersonInfo): TransitionPersonInfo {
		return {
			userId: person.userId,
			email: person.email,
			displayName: person.displayName ?? null,
			sourceKey: person.sourceKey ?? null,
		};
	}

	function findTransitionPerson(userId: string): TransitionPersonInfo | null {
		if (!userId) return null;
		if (transitionSelectedPerson?.userId === userId) return transitionSelectedPerson;
		return transitionPeople.find((person) => person.userId === userId) ??
			people.find((person) => person.userId === userId) ?? null;
	}

	function transitionPersonLabel(userId: string): string {
		const person = findTransitionPerson(userId);
		if (!person) return userId || t('identity.console.notSelected');
		const name = person.displayName?.trim() || person.email;
		return `${name} (${person.email})`;
	}

	function transitionSourceLabel(transitionId: string, personId: string): string {
		const row = transitions.find((item) => item.id === transitionId && item.userId === personId);
		if (row?.sourceKey) return row.sourceKey;
		const person = findTransitionPerson(personId);
		if (person?.sourceKey) return person.sourceKey;
		if (transitionPreview?.transitionId === transitionId && transitionPreview.preview?.oldSourceId) {
			return transitionPreview.preview.oldSourceId;
		}
		if (person) return t('identity.console.setjoinLocal');
		return t('identity.console.notReported');
	}

	function previewModeText(preview: IdentityTransitionPreview): string {
		if (preview.preview?.type === 'source_to_source') {
			return `${formatTransitionKind('source_to_source')}${preview.preview.targetLinkId
				? t('identity.console.previewTargetLinkSuffix', { id: preview.preview.targetLinkId })
				: ''}`;
		}
		return `${formatTransitionKind('directory_to_local')}${t('identity.console.previewDirectoryLocalSuffix')}`;
	}

	function stepUpActionLabel(action: TransitionAction): string {
		switch (action) {
			case 'request': return t('identity.console.stepUpActionRequest');
			case 'approve': return t('identity.console.stepUpActionApprove');
			case 'deny': return t('identity.console.stepUpActionDeny');
			case 'execute': return t('identity.console.stepUpActionExecute');
			case 'rollback': return t('identity.console.stepUpActionRollback');
		}
	}

	function stepUpImpact(action: TransitionAction): string {
		if (action === 'request' && transitionPreview) {
			return t('identity.console.stepUpImpact', {
				mode: previewModeText(transitionPreview),
				recovery: transitionPreview.recoveryReady ? t('identity.console.recoveryStateReady') : t('identity.console.recoveryStateBlocked'),
				protection: transitionPreview.protected ? t('identity.console.protectedYes') : t('identity.console.protectedNo'),
				sourceGen: transitionPreview.sourceGeneration,
				lifecycleGen: transitionPreview.lifecycleGeneration,
				target: transitionPreview.preview?.targetLinkId
					? t('identity.console.targetLinkComma', { id: transitionPreview.preview.targetLinkId })
					: '',
				expires: formatWhen(transitionPreview.previewExpiresAt),
			});
		}
		if (transitionDetail) {
			return t('identity.console.stepUpImpactDetail', {
				state: stateLabel(transitionDetail.state),
				generation: transitionDetail.transitionGeneration,
				approval: transitionDetail.approvalRequestId ?? t('identity.console.notRequired'),
				boundary: transitionDetail.rollback.boundary,
				count: transitionDetail.effects.length,
			});
		}
		return '';
	}

	function transitionStageSummary(detail: IdentityTransitionDetail): string {
		const steps = [...(detail.steps ?? [])].sort((a, b) => a.ordinal - b.ordinal);
		const last = steps.at(-1);
		return last
			? t('identity.console.latestStep', {
				ordinal: last.ordinal,
				stage: last.stage,
				state: stateLabel(last.state),
			})
			: t('identity.console.generationPlain', { generation: detail.transitionGeneration });
	}

	function transitionNextResponsible(detail: IdentityTransitionDetail): string {
		switch (detail.state) {
			case 'awaiting_approval':
				if (!detail.approvalRequestId) return t('identity.console.nextIndependentApproverUnknown');
				return detail.approvedBy
					? t('identity.console.nextIndependentApproverWithRecorded', {
						id: detail.approvalRequestId,
						actor: detail.approvedBy,
					})
					: t('identity.console.nextIndependentApprover', { id: detail.approvalRequestId });
			case 'authorized':
				return detail.approvalRequestId
					? t('identity.console.nextCurrentAdminExecuteWithApproval', { id: detail.approvalRequestId })
					: t('identity.console.nextCurrentAdminExecute');
			case 'executing':
			case 'effects_pending':
				return t('identity.console.nextWorkerDrains');
			case 'failed_recoverable':
				return t('identity.console.nextOperatorRetry');
			case 'failed_precommit':
				return t('identity.console.nextCurrentAdminNoAuthority');
			case 'previewed':
			case 'draft':
				return t('identity.console.nextRequesterStart');
			case 'rollback_previewed':
				return t('identity.console.nextRollbackApprover');
			case 'completed':
			case 'rolled_back':
			case 'cancelled':
			case 'denied':
				return t('identity.console.nextNoAction');
			default:
				return t('identity.console.nextNotDetermined');
		}
	}

	function transitionAvailableActions(detail: IdentityTransitionDetail): string {
		const actions: string[] = [];
		if (canWrite) {
			if (detail.state === 'awaiting_approval') actions.push(t('identity.console.stepUpApprove'), t('identity.console.stepUpDeny'));
			if (detail.state === 'authorized') actions.push(t('identity.console.stepUpExecute'));
			if (['draft', 'previewed', 'awaiting_approval', 'authorized', 'failed_precommit'].includes(detail.state)) {
				actions.push(t('identity.console.cancelPrecommit'));
			}
			if (detail.state === 'failed_recoverable' && !detail.rollback.previewDigest) {
				actions.push(t('identity.console.previewRollbackBoundary'));
			}
			if (detail.state === 'rollback_previewed' && detail.rollback.previewDigest) actions.push(t('identity.console.stepUpRollback'));
			if (detail.effects.some((effect) => effect.state === 'failed')) actions.push(t('identity.console.retryThisEffect'));
		}
		actions.push(t('identity.console.refresh'), t('identity.console.downloadReport'));
		return actions.join(' · ');
	}

	function buildStepUpContext(action: TransitionAction, target: StepUpTarget): StepUpContext | null {
		const reasonSnapshot = transitionReason.trim();
		const personId = action === 'request' ? transitionUserId.trim() : (transitionDetail?.personId ?? '');
		const reviewed = action === 'request' ? transitionPreview?.preview : transitionDetail;
		if (!reasonSnapshot || !personId || !reviewed?.type) return null;
		return {
			action,
			actionLabel: stepUpActionLabel(action),
			transitionId: target.transitionId,
			transitionType: reviewed.type,
			targetLinkId: reviewed.targetLinkId ?? null,
			personId,
			personLabel: transitionPersonLabel(personId),
			sourceLabel: transitionSourceLabel(target.transitionId, personId),
			reason: reasonSnapshot,
			impact: stepUpImpact(action),
			previewDigest: target.previewDigest,
		};
	}

	async function findTransitionPeople() {
		if (transitionPeopleBusy) return;
		transitionPeopleBusy = true;
		transitionPeopleError = '';
		transitionPeopleSearched = false;
		transitionPeople = [];
		const requestId = ++transitionPeopleRequestId;
		try {
			const rows = await adminIdentityPeople(transitionPersonSearch.trim() || undefined);
			if (requestId !== transitionPeopleRequestId) return;
			transitionPeople = rows;
			transitionPeopleSearched = true;
		} catch (error) {
			if (requestId === transitionPeopleRequestId) {
				transitionPeople = [];
				transitionPeopleSearched = false;
				transitionPeopleError = parseError(error).message;
			}
		} finally {
			if (requestId === transitionPeopleRequestId) transitionPeopleBusy = false;
		}
	}

	function invalidateTransitionPreview() {
		clearTransitionPreview(false);
	}

	function invalidateTransitionPreviewKeepingDetail() {
		clearTransitionPreview(true);
	}

	function clearTransitionPreview(preserveDetail: boolean) {
		// Preview invalidation cancels only preview lookups. It must not release a
		// destructive write's busy lock or bump its mutation token, otherwise an
		// input event would unlock controls and discard an in-flight write result.
		transitionPreviewRequestId++;
		transitionRefreshSeq++;
		transitionPreview = null;
		transitionPreviewBusy = false;
		if (transitionSelectedPerson && transitionSelectedPerson.userId !== transitionUserId.trim()) {
			transitionSelectedPerson = null;
		}
		if (!busy) {
			transitionInputRevision++;
			transitionError = '';
			transitionChallenge = null;
			stepUpError = '';
			stepUpHalted = false;
			stepUpContext = null;
			verificationHint = '';
		}
		if (!preserveDetail && (initialSection !== 'transitions' || !selectedId)) transitionDetail = null;
	}

	function invalidateTransitionPersonLookup() {
		transitionPeople = [];
		transitionPeopleError = '';
		transitionPeopleSearched = false;
		transitionPeopleRequestId++;
		transitionPeopleBusy = false;
	}

	function selectTransitionPerson(person: IdentityV2Person) {
		if (busy) return;
		transitionSelectedPerson = snapshotTransitionPerson(person);
		transitionUserId = person.userId;
		invalidateTransitionPreview();
	}

	async function previewTransition(personId?: string) {
		const userId = (personId ?? transitionUserId).trim();
		const reasonText = transitionReason.trim();
		const targetLinkId = transitionTargetLinkId.trim();
		if (!canWrite || !userId || !reasonText) return;
		if (personId !== undefined) transitionUserId = userId;
		const knownPerson = findTransitionPerson(userId);
		transitionSelectedPerson = knownPerson ? snapshotTransitionPerson(knownPerson) : null;
		const generation = readGeneration;
		const revision = ++transitionInputRevision;
		const requestId = ++transitionPreviewRequestId;
		transitionPreview = null;
		transitionDetail = null;
		transitionChallenge = null;
		transitionError = '';
		stepUpError = '';
		stepUpHalted = false;
		stepUpContext = null;
		verificationHint = '';
		transitionPreviewBusy = true;
		try {
			const preview = await adminIdentityTransitionPreview(
				userId, reasonText, crypto.randomUUID(), targetLinkId || undefined,
			);
			if (
				requestId !== transitionPreviewRequestId || revision !== transitionInputRevision ||
				generation !== readGeneration
			) return;
			const snapshot = preview.preview;
			if (preview.state !== 'previewed' || snapshot?.personId !== userId ||
				snapshot.type !== (targetLinkId ? 'source_to_source' : 'directory_to_local') ||
				(snapshot.targetLinkId ?? '') !== targetLinkId ||
				!preview.transitionId?.trim() || !preview.previewDigest?.trim() ||
				!preview.transitionGeneration?.trim() || !isUnexpired(preview.previewExpiresAt)) {
				throw new Error(t('identity.console.previewMismatch'));
			}
			transitionPreview = preview;
		} catch (error) {
			if (
				requestId === transitionPreviewRequestId && revision === transitionInputRevision &&
				generation === readGeneration
			) {
				transitionError = parseError(error).message;
			}
		} finally {
			if (requestId === transitionPreviewRequestId) transitionPreviewBusy = false;
		}
	}

	function isUnexpired(value: string): boolean {
		if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/.test(value)) return false;
		// Round-trip the wall time before applying the offset to catch calendar rollover.
		const wallTime = value.slice(0, 19);
		const date = new SvelteDate(wallTime + 'Z');
		return Number.isFinite(date.getTime()) && date.toISOString().slice(0, 19) === wallTime &&
			Date.parse(value) > Date.now();
	}

	function challengeTarget(action: TransitionAction): StepUpTarget | null {
		if (action === 'request') {
			if (!transitionPreview) return null;
			return {
				transitionId: transitionPreview.transitionId,
				previewDigest: transitionPreview.previewDigest,
				transitionGeneration: transitionPreview.transitionGeneration,
			};
		}
		if (!transitionDetail) return null;
		if (action === 'rollback' && transitionDetail.rollback.previewDigest) {
			return {
				transitionId: transitionDetail.transitionId,
				previewDigest: transitionDetail.rollback.previewDigest,
				transitionGeneration: transitionDetail.transitionGeneration,
			};
		}
		return {
			transitionId: transitionDetail.transitionId,
			previewDigest: transitionDetail.previewDigest,
			transitionGeneration: transitionDetail.transitionGeneration,
		};
	}

	async function beginStepUp(action: TransitionAction) {
		const target = challengeTarget(action);
		if (!target || !canWrite || busy || challengeBusy) return;
		if (action === 'request' && transitionPreview &&
			!isUnexpired(transitionPreview.previewExpiresAt)) {
			transitionPreview = null;
			transitionError = t('identity.console.previewMismatch');
			return;
		}
		const context = buildStepUpContext(action, target);
		if (!context) return;
		const generation = readGeneration;
		const revision = transitionInputRevision;
		const requestId = ++challengeRequestId;
		challengeBusy = true;
		transitionError = '';
		stepUpError = '';
		stepUpHalted = false;
		verificationHint = '';
		try {
			const challenge = await adminIdentityTransitionChallenge(target, crypto.randomUUID());
			if (
				requestId !== challengeRequestId ||
				generation !== readGeneration ||
				revision !== transitionInputRevision
			) return;
			if (challenge.transitionId !== target.transitionId || challenge.previewDigest !== target.previewDigest) {
				throw new Error(t('identity.console.challengeMismatch'));
			}
			if (
				target.transitionGeneration !== undefined &&
				challenge.transitionGeneration !== target.transitionGeneration
			) {
				throw new Error(t('identity.console.challengeGenerationMismatch'));
			}
			transitionAction = action;
			stepUpContext = context;
			transitionChallenge = challenge;
		} catch (error) {
			if (
				requestId === challengeRequestId &&
				generation === readGeneration &&
				revision === transitionInputRevision
			) {
				stepUpContext = null;
				transitionError = parseError(error).message;
			}
		} finally {
			if (requestId === challengeRequestId) challengeBusy = false;
		}
	}

	function challengeBlockReason(challenge: IdentityTransitionChallenge | null): string {
		if (!challenge) return '';
		if (challenge.invalidated) return t('identity.console.challengeBlockedInvalidated');
		if (challenge.completed) return t('identity.console.challengeBlockedCompleted');
		if (!isUnexpired(challenge.expiresAt)) return t('identity.console.challengeBlockedExpired');
		return '';
	}

	function challengeStateLabel(challenge: IdentityTransitionChallenge): string {
		if (challenge.invalidated) return t('identity.console.challengeStateInvalidated');
		if (challenge.completed) return t('identity.console.challengeStateAlreadyCompleted');
		if (!isUnexpired(challenge.expiresAt)) return t('identity.console.challengeStateExpired');
		return t('identity.console.challengeStateAwaiting');
	}

	function verifyElevation(
		elevation: IdentityTransitionElevation,
		challenge: IdentityTransitionChallenge,
		target: StepUpTarget,
	): string {
		if (!elevation.elevationId?.trim()) {
			return t('identity.console.elevationUnusable');
		}
		if (elevation.challengeId !== challenge.challengeId) {
			return t('identity.console.elevationMismatchChallenge');
		}
		if (elevation.transitionId !== target.transitionId) {
			return t('identity.console.elevationMismatchTransition');
		}
		if (elevation.invalidated !== false || elevation.consumed !== false || elevation.replayed !== false) {
			return t('identity.console.elevationUnusable');
		}
		if (!isUnexpired(elevation.expiresAt)) {
			return t('identity.console.elevationExpired');
		}
		if (
			target.transitionGeneration !== undefined &&
			elevation.transitionGeneration !== target.transitionGeneration
		) {
			return t('identity.console.elevationMismatchGeneration');
		}
		return '';
	}

	function openVerification() {
		verificationHint = '';
		let opened: Window | null = null;
		try {
			// Keep the return value so a blocked popup is detectable. Detach the
			// opener immediately instead of passing noopener (which always yields null).
			// The app has no /login route: `+layout.svelte` treats the root route
			// (`/`) as the authentication entry.
			opened = window.open('/', '_blank');
			if (opened) {
				try { opened.opener = null; } catch { /* already detached or cross-origin */ }
			}
		} catch {
			opened = null;
		}
		verificationHint = opened ? 'opened' : 'blocked';
	}

	async function completeStepUp() {
		const challenge = transitionChallenge;
		const context = stepUpContext;
		if (!challenge || !context || !canWrite || busy || challengeBusy || stepUpHalted) return;
		const action = context.action;
		const target = challengeTarget(action);
		if (!target) return;
		const blocked = challengeBlockReason(challenge);
		if (blocked) {
			stepUpError = `${blocked}${t('identity.console.blockedCloseSuffix')}`;
			stepUpHalted = true;
			return;
		}
		const currentReason = transitionReason.trim();
		const currentPersonId = action === 'request'
			? transitionUserId.trim()
			: (transitionDetail?.personId ?? '');
		if (context.reason !== currentReason || context.personId !== currentPersonId) {
			stepUpError = t('identity.console.reviewedInputChanged');
			stepUpHalted = true;
			return;
		}
		const rollbackApproval = action === 'rollback'
			? (rollbackApprovalId || transitionDetail?.rollback.approvalRequestId || '').trim()
			: '';
		if (action === 'rollback' && !/^[1-9][0-9]*$/.test(rollbackApproval)) {
			// Validate the independent approval ID before requesting the one-use MFA
			// elevation. Otherwise a missing approval would consume the elevation and
			// force the operator through a fresh challenge.
			stepUpError = t('identity.console.rollbackRequiresApproval');
			return;
		}
		const generation = readGeneration;
		const token = beginMutation();
		const current = () => token === mutationGeneration && generation === readGeneration;
		stepUpError = '';
		let elevated = false;
		try {
			const elevation = await adminIdentityTransitionChallengeComplete(
				target, challenge.challengeId, crypto.randomUUID(),
			);
			if (!current()) return;
			const elevationError = verifyElevation(elevation, challenge, target);
			if (elevationError) {
				stepUpError = `${elevationError}${t('identity.console.blockedCloseSuffix')}`;
				stepUpHalted = true;
				return;
			}
			elevated = true;
			// A fresh elevation is not permission to act on a stale object. Re-read
			// the owning detail and require the reviewed id, digest, person, generation,
			// and state to still match before issuing the sensitive command.
			const live = await adminIdentityTransitionDetail(target.transitionId);
			if (!current()) return;
			if (!canWrite || stepUpContext !== context || transitionChallenge !== challenge) return;
			const recheckError = verifyElevation(elevation, challenge, target);
			if (recheckError) throw new Error(recheckError);
			if (live.transitionId !== target.transitionId) {
				throw new Error(t('identity.console.refreshedTransitionMismatch'));
			}
			if (live.personId !== context.personId) {
				throw new Error(t('identity.console.transitionPersonChanged'));
			}
			if (live.transitionGeneration !== challenge.transitionGeneration) {
				throw new Error(t('identity.console.transitionGenerationChanged'));
			}
			const digestMatches = action === 'rollback'
				? live.rollback.previewDigest === target.previewDigest
				: live.previewDigest === target.previewDigest;
			if (!digestMatches || live.type !== context.transitionType ||
				(live.targetLinkId ?? null) !== context.targetLinkId) {
				throw new Error(t('identity.console.transitionChanged'));
			}
			const reasonText = context.reason;
			let updated: IdentityTransitionDetail;
			if (action === 'request') {
				if (live.state !== 'previewed') {
					throw new Error(t('identity.console.transitionNoLongerRequest', { state: stateLabel(live.state) }));
				}
				if (!transitionPreview || transitionPreview.previewDigest !== target.previewDigest ||
					!isUnexpired(transitionPreview.previewExpiresAt) || !isUnexpired(live.previewExpiresAt)) {
					throw new Error(t('identity.console.reviewedPreviewChanged'));
				}
				updated = await adminIdentityTransitionRequest(
					transitionPreview, elevation.elevationId, reasonText, crypto.randomUUID(),
				);
			} else if (action === 'approve') {
				if (live.state !== 'awaiting_approval') {
					throw new Error(t('identity.console.transitionNoLongerAwaiting', { state: stateLabel(live.state) }));
				}
				updated = await adminIdentityTransitionApprove(
					live, elevation.elevationId, reasonText, crypto.randomUUID(),
				);
			} else if (action === 'deny') {
				if (live.state !== 'awaiting_approval') {
					throw new Error(t('identity.console.transitionNoLongerAwaiting', { state: stateLabel(live.state) }));
				}
				updated = await adminIdentityTransitionDeny(
					live, elevation.elevationId, reasonText, crypto.randomUUID(),
				);
			} else if (action === 'execute') {
				if (live.state !== 'authorized') {
					throw new Error(t('identity.console.transitionNoLongerAuthorized', { state: stateLabel(live.state) }));
				}
				updated = await adminIdentityTransitionExecute(
					live, elevation.elevationId, reasonText, crypto.randomUUID(),
					live.approvalRequestId ?? undefined,
				);
			} else {
				if (live.state !== 'rollback_previewed') {
					throw new Error(t('identity.console.transitionNoLongerRollback', { state: stateLabel(live.state) }));
				}
				const approval = rollbackApproval || (live.rollback.approvalRequestId || '').trim();
				if (!/^[1-9][0-9]*$/.test(approval)) {
					throw new Error(t('identity.console.rollbackRequiresApproval'));
				}
				updated = await adminIdentityTransitionRollback(
					live, elevation.elevationId, reasonText, crypto.randomUUID(), approval,
				);
			}
			if (!current()) return;
			if (updated.transitionId !== target.transitionId) {
				throw new Error(t('identity.console.transitionDetailMismatch'));
			}
			if (updated.personId !== context.personId) {
				throw new Error(t('identity.console.transitionPersonChanged'));
			}
			transitionDetail = updated;
			transitionPreview = null;
			transitionChallenge = null;
			stepUpContext = null;
			stepUpError = '';
			stepUpHalted = false;
			verificationHint = '';
			void tick().then(() => document.getElementById(
				initialSection === 'overview' ? 'overview-durable-transition' : 'transition-detail-heading'
			)?.focus());
			showToast(t('identity.console.transitionAcceptedRefresh'));
			await refreshTransition();
		} catch (error) {
			if (!current()) return;
			const message = parseError(error).message;
			if (elevated) {
				// The elevation may already be consumed; never invite a blind retry.
				stepUpError = t('identity.console.refreshAndRecheckSuffix', { message });
				stepUpHalted = true;
			} else {
				stepUpError = message;
			}
		} finally {
			endMutation(token);
		}
	}

	function matchesTransitionTarget(id: string): boolean {
		return selectedId === id
			|| (initialSection === 'transitions' && !selectedId && transitionDetail?.transitionId === id);
	}

	async function refreshTransition() {
		const id = transitionDetail?.transitionId ?? transitionPreview?.transitionId;
		if (!id) return;
		const generation = readGeneration;
		const refreshSeq = ++transitionRefreshSeq;
		const token = beginMutation();
		const current = () =>
			token === mutationGeneration &&
			generation === readGeneration &&
			refreshSeq === transitionRefreshSeq &&
			(initialSection === 'overview' || matchesTransitionTarget(id));
		transitionError = '';
		try {
			const live = await adminIdentityTransitionDetail(id);
			if (!current()) return;
			if (live.transitionId !== id) {
				throw new Error(t('identity.console.transitionDetailMismatch'));
			}
			transitionDetail = live;
		} catch (error) {
			if (current()) transitionError = parseError(error).message;
		} finally {
			endMutation(token);
		}
	}

	async function cancelTransition() {
		const detail = transitionDetail;
		if (!detail || !transitionReason.trim() || !canWrite) return;
		const generation = readGeneration;
		const token = beginMutation();
		const current = () =>
			token === mutationGeneration && generation === readGeneration &&
			matchesTransitionTarget(detail.transitionId);
		transitionError = '';
		try {
			const updated = await adminIdentityTransitionCancel(
				detail, transitionReason.trim(), crypto.randomUUID(),
			);
			if (!current()) return;
			if (updated.transitionId !== detail.transitionId) {
				throw new Error(t('identity.console.transitionDetailMismatch'));
			}
			transitionDetail = updated;
			showToast(t('identity.console.transitionDraftCancelled'));
		} catch (error) {
			if (current()) transitionError = parseError(error).message;
		} finally {
			endMutation(token);
		}
	}

	async function retryEffect(effectId: string) {
		const detail = transitionDetail;
		if (!detail || !transitionReason.trim() || !canWrite) return;
		const generation = readGeneration;
		const token = beginMutation();
		const current = () =>
			token === mutationGeneration && generation === readGeneration &&
			matchesTransitionTarget(detail.transitionId);
		transitionError = '';
		try {
			const updated = await adminIdentityTransitionRetry(
				detail, effectId, transitionReason.trim(), crypto.randomUUID(),
			);
			if (!current()) return;
			if (updated.transitionId !== detail.transitionId) {
				throw new Error(t('identity.console.transitionDetailMismatch'));
			}
			transitionDetail = updated;
			showToast(t('identity.console.effectRetryAccepted'));
		} catch (error) {
			if (current()) transitionError = parseError(error).message;
		} finally {
			endMutation(token);
		}
	}

	async function previewRollback() {
		const detail = transitionDetail;
		if (!detail || !transitionReason.trim() || !canWrite) return;
		const generation = readGeneration;
		const token = beginMutation();
		const current = () =>
			token === mutationGeneration && generation === readGeneration &&
			matchesTransitionTarget(detail.transitionId);
		transitionError = '';
		try {
			const updated = await adminIdentityTransitionRollbackPreview(
				detail, transitionReason.trim(), crypto.randomUUID(),
			);
			if (!current()) return;
			if (updated.transitionId !== detail.transitionId) {
				throw new Error(t('identity.console.transitionDetailMismatch'));
			}
			transitionDetail = updated;
			showToast(t('identity.console.rollbackPreviewCreated'));
		} catch (error) {
			if (current()) transitionError = parseError(error).message;
		} finally {
			endMutation(token);
		}
	}

	async function downloadReport(id: string) {
		if (reportBusy) return;
		const generation = readGeneration;
		const requestId = ++reportRequestId;
		reportBusy = true;
		try {
			const blob = await adminIdentityTransitionReport(id);
			if (requestId !== reportRequestId || generation !== readGeneration || !matchesTransitionTarget(id)) return;
			const url = URL.createObjectURL(blob);
			const anchor = document.createElement('a');
			anchor.href = url;
			anchor.download = `identity-transition-${id}.json`;
			anchor.click();
			URL.revokeObjectURL(url);
		} catch (error) {
			if (requestId === reportRequestId && generation === readGeneration && matchesTransitionTarget(id)) {
				transitionError = parseError(error).message;
			}
		} finally {
			if (requestId === reportRequestId) reportBusy = false;
		}
	}
</script>

<section class="identity-console" aria-labelledby="identity-console-title">
	{#snippet overviewFeedback(section: OverviewSection, label: string)}
		{#if overviewState[section].loading}
			<div class="stable-loading section-feedback" role="status">
				<Spinner size={16} /> {t('identity.console.loadingStatus', { label })}
			</div>
		{/if}
		{#if overviewState[section].error}
			<div class="inline-error section-feedback" role="alert">
				<span>{t('identity.console.unavailableStatus', { label, error: overviewState[section].error })}</span>
				<Button variant="secondary" size="sm" onclick={() => loadOverviewSection(section)}>
					{t('identity.console.retryLabel', { label })}
				</Button>
			</div>
		{/if}
	{/snippet}

	{#snippet transitionPeopleLookup()}
		<div class="transition-people-lookup">
			<div class="form-grid">
				<Input
					label={t('identity.console.findTransitionPerson')}
					id="transition-person-search"
					bind:value={transitionPersonSearch}
					placeholder={t('identity.console.transitionPersonPlaceholder')}
					oninput={invalidateTransitionPersonLookup}
				/>
				<div class="lookup-action">
					<Button variant="secondary" onclick={findTransitionPeople} disabled={transitionPeopleBusy}>{transitionPeopleBusy ? t('identity.console.findingPeople') : t('identity.console.findPeople')}</Button>
				</div>
			</div>
			{#if transitionPeopleError}
				<div class="inline-error" role="alert">{transitionPeopleError}</div>
			{/if}
			{#if transitionPeopleBusy}
				<div class="stable-loading" role="status"><Spinner size={16} /> {t('identity.console.loadingTransitionPeople')}</div>
			{:else if transitionPeopleSearched && transitionPeople.length === 0}
				<div class="inline-info" role="status">
					{#if transitionPersonSearch.trim()}
						<span>{t('identity.console.noPeopleMatch')}: <strong>{transitionPersonSearch.trim()}</strong></span>
					{:else}
						<span>{t('identity.console.noPeopleMatch')}</span>
					{/if}
				</div>
			{:else if transitionPeople.length > 0}
				<ul class="record-list transition-people" aria-label={t('identity.console.peopleAvailableForTransition')}>
					{#each transitionPeople as person (person.userId)}
						<li>
							<div class="transition-person-meta">
								<strong>{person.displayName ?? person.email}</strong>
								<span>{person.email} · {t('identity.console.idLabel')} <code>{person.userId}</code> · {person.sourceKey ?? t('identity.console.setjoinLocal')}</span>
							</div>
							<Button variant="secondary" size="sm" disabled={busy} onclick={() => selectTransitionPerson(person)}>
								{t('identity.console.selectPerson', { name: person.displayName ?? person.email })}
							</Button>
						</li>
					{/each}
				</ul>
			{/if}
		</div>
	{/snippet}

	{#snippet transitionPreviewDetails()}
		{#if transitionPreview}
			{@const previewUserId = transitionUserId.trim()}
			<div class="preview-panel" role="region" aria-labelledby="transition-preview-heading">
				<h3 id="transition-preview-heading">{t('identity.console.transitionPreviewHeading', { person: transitionPersonLabel(previewUserId) })}</h3>
				<dl>
					<div><dt>{t('identity.console.personLabel')}</dt><dd>{transitionPersonLabel(previewUserId)} · <code>{previewUserId}</code></dd></div>
					<div><dt>{t('identity.console.sourceLabel')}</dt><dd>{transitionSourceLabel(transitionPreview.transitionId, previewUserId)} · {t('identity.console.sourceGeneration', { generation: transitionPreview.sourceGeneration })} · {t('identity.console.lifecycleGeneration', { generation: transitionPreview.lifecycleGeneration })} · {t('identity.console.linkGeneration', { generation: transitionPreview.linkGeneration })}</dd></div>
					<div><dt>{t('identity.console.reasonLabel')}</dt><dd>{transitionReason.trim()}</dd></div>
					<div><dt>{t('identity.console.modeLabel')}</dt><dd>{previewModeText(transitionPreview)}</dd></div>
					<div><dt>{t('identity.console.impactLabel')}</dt><dd>{t('identity.console.previewImpactLine', {
						recovery: transitionPreview.recoveryReady ? t('identity.console.recoveryStateReady') : t('identity.console.recoveryStateBlocked'),
						protection: transitionPreview.protected ? t('identity.console.protectedYes') : t('identity.console.protectedNo'),
						expires: formatWhen(transitionPreview.previewExpiresAt),
						target: transitionPreview.preview?.targetLinkId
							? t('identity.console.targetLinkComma', { id: transitionPreview.preview.targetLinkId })
							: '',
					})}</dd></div>
					<div><dt>{t('identity.console.transitionIdLabel')}</dt><dd><code dir="ltr">{transitionPreview.transitionId}</code></dd></div>
					<div><dt>{t('identity.console.digestLabel')}</dt><dd><code dir="ltr">{transitionPreview.previewDigest}</code></dd></div>
				</dl>
				<div class="action-row">
					<Button variant="primary" onclick={() => beginStepUp('request')} disabled={busy || challengeBusy || transitionPreviewBusy || !canWrite || !transitionPreview.recoveryReady}>{t('identity.console.authorizeExactPreview')}</Button>
				</div>
			</div>
		{/if}
	{/snippet}

	<header class="identity-heading">
		<div>
			<svelte:element this={headingLevel === 1 ? 'h1' : 'h2'} id="identity-console-title">{t('identity.console.continuity')}</svelte:element>
			<p>{t('identity.console.subtitle')}</p>
		</div>
		{#if flagsKnownOff}
			<Badge variant="neutral" label={t('identity.console.productionOff')} />
		{:else if status}
			<Badge variant="warning" label={t('identity.console.reviewFeature')} />
		{:else}
			<Badge variant="warning" label={t('identity.console.featureUnavailable')} />
		{/if}
	</header>

	<div class="identity-tabs" class:embedded={headingLevel === 2} role="tablist" aria-label={t('identity.console.sections')}>
		{#each sections as item, index (item.id)}
			<a
				id={sectionTabId(item.id)}
				href={item.href}
				class:active={item.id === initialSection}
				role="tab"
				aria-selected={item.id === initialSection}
				aria-current={item.id === initialSection ? 'page' : undefined}
				tabindex={item.id === tabStop ? 0 : -1}
				onkeydown={(event) => onSectionKeydown(event, index)}
			>{item.label}</a>
		{/each}
	</div>

	{#if status}
		<div class="flag-strip" role="status" aria-label={t('identity.console.status')}>
			<div><span>{t('identity.console.identityModel')}</span><Badge variant={status.masterEnabled ? 'warning' : 'neutral'} label={status.masterEnabled ? t('identity.console.on') : t('identity.console.off')} /></div>
			<div><span>{t('identity.console.normalizedReads')}</span><Badge variant={status.normalizedReadsEnabled ? 'warning' : 'neutral'} label={status.normalizedReadsEnabled ? t('identity.console.on') : t('identity.console.off')} /></div>
			<div><span>{t('identity.console.transitions')}</span><Badge variant={status.transitionsEnabled ? 'warning' : 'neutral'} label={status.transitionsEnabled ? t('identity.console.on') : t('identity.console.off')} /></div>
			<div><span>{t('identity.console.sourceModes')}</span><strong>{t('identity.console.sourceModesSummary', { shadow: status.sources.shadow, canary: status.sources.canary, normalized: status.sources.normalized })}</strong></div>
		</div>
		{#if statusError}
			<div class="inline-warning" role="alert">
				{t('identity.console.featureUnverified', { error: statusError })}
				<Button variant="secondary" size="sm" onclick={loadStatus} disabled={statusLoading}>{t('identity.console.retryStatus')}</Button>
			</div>
		{/if}
	{:else if statusError}
		<div class="inline-warning" role="alert">
			{t('identity.console.featureUnverified', { error: statusError })}
			<Button variant="secondary" size="sm" onclick={loadStatus} disabled={statusLoading}>{t('identity.console.retryStatus')}</Button>
		</div>
	{/if}

	{#if sectionError}
		<div class="inline-error" role="alert">
			{sectionError}
			<Button variant="secondary" size="sm" onclick={load}>{t('identity.console.retrySection')}</Button>
		</div>
	{:else if loading}
		<div class="stable-loading" role="status"><Spinner size={16} /> {t('identity.console.loadingIdentityData')}</div>
	{:else if initialSection === 'overview'}
		<div class="overview-grid">
			<Card title={t('identity.console.reviewQueue')}>
				{#snippet children()}
					{@render overviewFeedback('conflicts', t('identity.console.labelConflicts'))}
					{@render overviewFeedback('transitions', t('identity.console.labelTransitions'))}
					{#if overviewState.conflicts.loaded || overviewState.transitions.loaded}
						<p class="signal-number">{unresolvedReviewCount}</p>
						<p>
							{t('identity.console.reviewQueueDescription')}
							{#if !overviewState.conflicts.loaded || !overviewState.transitions.loaded}
								{t('identity.console.availableInventoriesOnly')}
							{/if}
						</p>
					{/if}
					<div class="action-row">
						<a class="text-link" href="/admin/identity/conflicts">{t('identity.console.reviewConflicts')}</a>
						<a class="text-link" href="/admin/identity/transitions">{t('identity.console.reviewTransitions')}</a>
					</div>
				{/snippet}
			</Card>
			<Card title={t('identity.console.sourceHealth')}>
				{#snippet children()}
					{@render overviewFeedback('sources', t('identity.console.labelSources'))}
					{#if overviewState.sources.loaded}
						<p class="signal-number">{sources.filter((source) => source.state === 'active').length} / {sources.length}</p>
						<p>{t('identity.console.activeSourcesSummary', { count: sources.reduce((sum, source) => sum + source.attentionCount, 0) })}</p>
					{/if}
					<a class="text-link" href="/admin/identity/sources">{t('identity.console.openSources')}</a>
				{/snippet}
			</Card>
			<Card title={t('identity.console.shadowGate')}>
				{#snippet children()}
					<p class="signal-number">{status?.blockers.criticalDivergences ?? '—'}</p>
					<p>{t('identity.console.shadowGateDescription')}</p>
				{/snippet}
			</Card>
		</div>

		<Card title={t('identity.console.peopleGlance')} flush={true}>
			{@render overviewFeedback('people', t('identity.console.labelPeople'))}
			{#if overviewState.people.loaded && people.length === 0}
				<EmptyState title={t('identity.console.noNormalizedPeople')} />
			{:else if overviewState.people.loaded}
				<div class="table-wrap">
					<table>
						<caption>{t('identity.console.normalizedPeopleCaption')}</caption>
						<thead><tr><th scope="col">{t('identity.console.colPerson')}</th><th scope="col">{t('identity.console.colLifecycle')}</th><th scope="col">{t('identity.console.colLinks')}</th><th scope="col">{t('identity.console.colAction')}</th></tr></thead>
						<tbody>
							{#each people.slice(0, 10) as person (person.userId)}
								<tr>
									<td data-label={t('identity.console.colPerson')}><strong>{person.displayName ?? person.email}</strong><small>{person.email} · {t('identity.console.idLabel')} {person.userId}</small></td>
									<td data-label={t('identity.console.colLifecycle')}><Badge variant={person.lifecycleAuthority === 'local' ? 'neutral' : 'info'} label={stateLabel(person.lifecycleAuthority)} /> {person.sourceKey ?? t('identity.console.setjoinLocal')}</td>
									<td data-label={t('identity.console.colLinks')}>{t('identity.console.activeLinksSummary', { active: person.activeLinks, detached: person.detachedLinks })}</td>
									<td data-label={t('identity.console.colAction')}><a class="text-link" href={`/admin/identity/people/${person.userId}`}>{t('identity.console.inspect')}</a></td>
								</tr>
							{/each}
						</tbody>
					</table>
				</div>
			{/if}
		</Card>

		<div class="overview-lists">
			<Card title={t('identity.console.conflictsProof')}>
				{#snippet children()}
					{@render overviewFeedback('conflicts', t('identity.console.labelConflicts'))}
					{#if overviewState.conflicts.loaded && conflicts.length === 0}
						<EmptyState title={t('identity.console.noUnresolvedConflicts')} />
					{:else if overviewState.conflicts.loaded}
						<ul class="record-list">
							{#each conflicts.slice(0, 6) as conflict (conflict.id)}
								<li><Badge variant="warning" label={stateLabel(conflict.evidenceClass)} /><a href={`/admin/identity/conflicts/${conflict.id}`}>{conflict.sourceKey}</a><span>{conflict.explanation}</span></li>
							{/each}
						</ul>
					{/if}
				{/snippet}
			</Card>
			<Card title={t('identity.console.recentAudit')}>
				{#snippet children()}
					{@render overviewFeedback('events', t('identity.console.labelAuditEvents'))}
					{#if overviewState.events.loaded && events.length === 0}
						<EmptyState title={t('identity.console.noIdentityEvents')} />
					{:else if overviewState.events.loaded}
						<ul class="record-list">
							{#each events.slice(0, 6) as event, i (`${event.occurredAt}-${event.correlationId}-${i}`)}
								<li><Badge variant="neutral" label={event.action} /><span>{event.reason}</span><small>{formatWhen(event.occurredAt)}</small></li>
							{/each}
						</ul>
					{/if}
				{/snippet}
			</Card>
		</div>

		<Card title={t('identity.console.directoryLocal')}>
			{#snippet children()}
				<div class="wizard-progress" aria-label={t('identity.console.transitionStepsAria')}>
					<span class="current">{t('identity.console.wizardStep1')}</span><span>{t('identity.console.wizardStep2')}</span><span>{t('identity.console.wizardStep3')}</span><span>{t('identity.console.wizardStep4')}</span>
				</div>
				<p class="mobile-step">{t('identity.console.mobileStep1')}</p>
				<p>{t('identity.console.durableIdHint')}</p>
				<p class="software-hint">{t('identity.console.abbreviationsHelp')}</p>
				{@render transitionPeopleLookup()}
				<div class="form-grid">
					<Input label={t('identity.console.userIdLabel')} id="identity-transition-user" bind:value={transitionUserId} oninput={invalidateTransitionPreview} placeholder={t('identity.console.userIdPlaceholder')} disabled={!canWrite || busy} />
					<Input label={t('identity.console.targetLinkLabel')} id="identity-transition-target-link" bind:value={transitionTargetLinkId} oninput={invalidateTransitionPreview} placeholder={t('identity.console.targetLinkPlaceholder')} disabled={!canWrite || busy} />
					<Input label={t('identity.console.auditedReason')} id="identity-transition-reason" bind:value={transitionReason} maxlength={1024} oninput={invalidateTransitionPreview} placeholder={t('identity.console.auditedReasonPlaceholder')} disabled={!canWrite || busy} />
				</div>
				<div class="action-row">
					<Button variant="secondary" onclick={() => previewTransition()} disabled={busy || transitionPreviewBusy || !transitionUserId.trim() || !transitionReason.trim() || !canWrite}>{transitionPreviewBusy ? t('identity.console.previewing') : t('identity.console.preview')}</Button>
				</div>
				{#if transitionError}
					<div class="inline-error" role="alert">{transitionError}</div>
				{/if}
				{@render transitionPreviewDetails()}
				{#if transitionDetail}
					{@const detail = transitionDetail}
					<div class="preview-panel" aria-live="polite">
						<h2 id="overview-durable-transition" tabindex="-1">{t('identity.console.durableTransitionState')}</h2>
						<p><Badge variant={statusVariant(detail.state)} label={stateLabel(detail.state)} /> {t('identity.console.generationLabel', { generation: detail.transitionGeneration })}</p>
						{#if detail.approvalRequestId}<p>{t('identity.console.approvalRequestHint', { id: detail.approvalRequestId })}</p>{/if}
						<div class="action-row">
							{#if detail.state === 'authorized'}
								<Button variant="danger" onclick={() => beginStepUp('execute')} disabled={busy || challengeBusy || !canWrite}>{t('identity.console.completeFinalStepUpExecute')}</Button>
							{:else if detail.state === 'awaiting_approval'}
								<Button variant="secondary" onclick={refreshTransition} disabled={busy}>{t('identity.console.refreshApprovalStatus')}</Button>
							{/if}
							<a class="text-link" href={`/admin/identity/transitions/${detail.transitionId}`}>{t('identity.console.openDurableDetail')}</a>
						</div>
					</div>
				{/if}
			{/snippet}
		</Card>

	{:else if initialSection === 'sources'}
		{#if sourceSetup}
			<Card title={t('identity.console.addIdentitySource')}>
				{#snippet children()}
					{#if !canWrite}
						<div class="inline-info" role="status">
							{t('identity.console.readOnlySourceSetup')}
						</div>
					{/if}
					<p>{t('identity.console.sourcePlanHint')}</p>
					<Textarea
						label={t('identity.console.sourceDocument')}
						bind:value={sourceDocumentText}
						rows={18}
						disabled={!canWrite || busy}
						oninput={invalidateSourcePlan}
					/>
					<Input label={t('identity.console.auditedReason')} id="source-setup-reason" bind:value={reason} maxlength={1024} placeholder={t('identity.console.sourceReasonPlaceholder')} disabled={!canWrite || busy} />
					<div class="action-row">
						<Button variant="secondary" onclick={planSource} disabled={busy || sourcePlanBusy || !canWrite}>{t('identity.console.planSource')}</Button>
						{#if sourcePlan && sourcePlanRevision === sourceInputRevision}
							<Button variant="primary" onclick={applySource} disabled={busy || !reason.trim() || !sourcePlan.changed || !canWrite}>{t('identity.console.saveDraft')}</Button>
						{/if}
					</div>
					{#if sourcePlanError}
						<div class="inline-error" role="alert">{sourcePlanErrorText(sourcePlanError)}</div>
					{/if}
					{#if sourcePlan && sourcePlanRevision === sourceInputRevision}
						<div class="preview-panel" role="status">
							<h2>{sourcePlan.create ? t('identity.console.createDraft') : sourcePlan.changed ? t('identity.console.updateDraft') : t('identity.console.noChanges')}</h2>
							<p>{t('identity.console.sourceKeyLabel')} <code>{sourcePlan.sourceKey}</code></p>
							<p>{t('identity.console.operationsValue', { operations: sourcePlan.operations.join(', ') || t('identity.console.noneLower') })}</p>
							<p>{t('identity.console.activationNotPart')}</p>
						</div>
					{/if}
				{/snippet}
			</Card>
		{:else if sourceDetail}
			{@const detail = sourceDetail}
			<div class="detail-head">
				<div><a class="text-link" href="/admin/identity/sources">{t('identity.console.backToSources')}</a><h2 id="source-detail-heading" tabindex="-1">{detail.displayName}</h2><p><code>{detail.sourceKey}</code></p></div>
				<Badge variant={statusVariant(detail.state)} label={stateLabel(detail.state)} />
			</div>
			<div class="detail-grid">
				<Card title={t('identity.console.sourceAuthority')}>
					{#snippet children()}
						<dl>
							<div><dt>{t('identity.console.typeLabel')}</dt><dd>{detail.kind.toUpperCase()}</dd></div>
							<div><dt>{t('identity.console.generation')}</dt><dd>{detail.generation}</dd></div>
							<div><dt>{t('identity.console.mappingVersion')}</dt><dd>{detail.mappingVersion ?? '—'}</dd></div>
							<div><dt>{t('identity.console.lastSuccess')}</dt><dd>{formatWhen(detail.lastSuccessAt)}</dd></div>
							<div><dt>{t('identity.console.lastFailure')}</dt><dd>{formatWhen(detail.lastFailureAt)}</dd></div>
							<div><dt>{t('identity.console.errorCode')}</dt><dd>{detail.lastErrorCode ?? t('identity.console.none')}</dd></div>
						</dl>
					{/snippet}
				</Card>
				<Card title={t('identity.console.secretsTitle')}>
					{#snippet children()}
						{#if Object.keys(detail.secretConfigured).length === 0}
							<p>{t('identity.console.noExternalSecret')}</p>
						{:else}
							{#each Object.entries(detail.secretConfigured) as [name, configured] (name)}
								<div class="secret-row">
									<span><code>{name}</code> <Badge variant={configured ? 'success' : 'warning'} label={stateLabel(configured ? 'configured' : 'missing')} /></span>
									<Input
										label={t('identity.console.secretValueLabel', { name })}
										id={`secret-${name}`}
										type="password"
										value={secretValues[name] ?? ''}
										oninput={(e) => (secretValues[name] = (e.currentTarget as HTMLInputElement).value)}
										autocomplete="new-password"
										disabled={!canWrite || sourceDetailStale || busy}
									/>
									<div class="action-row">
										<Button variant="secondary" onclick={() => saveSecret(name, configured)} disabled={busy || !secretValues[name] || !reason.trim() || !canWrite || sourceDetailStale}>{configured ? t('identity.console.rotateSecret') : t('identity.console.setSecret')}</Button>
									</div>
								</div>
							{/each}
						{/if}
					{/snippet}
				</Card>
			</div>
			<Card title={t('identity.console.safeSourceOperations')}>
				{#snippet children()}
					{#if !canWrite}
						<div class="inline-info" role="status">{t('identity.console.readOnlySourceActions')}</div>
					{/if}
					<Input label={t('identity.console.auditedReason')} id="source-action-reason" bind:value={reason} maxlength={1024} disabled={!canWrite || sourceDetailStale || busy} />
					<div class="action-row">
						<Button variant="secondary" onclick={() => sourceAction('dry-run')} disabled={busy || !reason.trim() || !canWrite || sourceDetailStale}>{t('identity.console.runDryRun')}</Button>
						{#if detail.state === 'validated'}<Button variant="primary" onclick={() => sourceAction('activate')} disabled={busy || !reason.trim() || !canWrite || sourceDetailStale}>{t('identity.console.activate')}</Button>{/if}
						{#if detail.state === 'active'}<Button variant="secondary" onclick={() => sourceAction('pause')} disabled={busy || !reason.trim() || !canWrite || sourceDetailStale}>{t('identity.console.pause')}</Button>{/if}
						{#if detail.state === 'paused'}<Button variant="secondary" onclick={() => sourceAction('resume')} disabled={busy || !reason.trim() || !canWrite || sourceDetailStale}>{t('identity.console.resume')}</Button>{/if}
						{#if canRetireSource(detail.state)}<Button variant="danger" onclick={openRetireConfirm} disabled={busy || !reason.trim() || !canWrite || sourceDetailStale}>{t('identity.console.retirePermanently')}</Button>{/if}
					</div>
					{#if sourceActionError}
						<div class="inline-error" role="alert">
							<span>{sourceActionErrorText(sourceActionError)}</span>
							{#if sourceDetailStale}<Button variant="secondary" size="sm" onclick={recheckSource} disabled={busy}>{t('identity.console.recheckSource')}</Button>{/if}
						</div>
					{/if}
					{#if detail.state === 'active'}<p>{t('identity.console.sourceMustPause')}</p>{/if}
					<p>{t('identity.console.sourceMutationHint')}</p>
				{/snippet}
			</Card>
			<Card title={t('identity.console.canonicalConfig')}>
				{#snippet children()}<pre>{JSON.stringify(detail.document, null, 2)}</pre>{/snippet}
			</Card>
		{:else}
			<div class="section-toolbar">
				<div><h2>{t('identity.console.sourcesTitle')}</h2><p>{t('identity.console.sourcesDescription')}</p></div>
				{#if canWrite}
					<a class="primary-link" href="/admin/identity/sources/new">{t('identity.console.addSource')}</a>
				{:else}
					<div class="inline-info" role="status">{t('identity.console.readOnlySourcesList')}</div>
				{/if}
			</div>
			<Input label={t('identity.console.searchSources')} id="identity-source-filter" bind:value={filter} />
			<div class="action-row"><Button variant="secondary" onclick={load}>{t('identity.console.search')}</Button></div>
			{#if sources.length === 0}
				{#if appliedFilter.trim()}
					<div class="inline-info" role="status">
						<span>{t('identity.console.noSourcesMatch')}: <strong>{appliedFilter}</strong></span>
						<Button variant="secondary" size="sm" onclick={clearFilter}>{t('identity.console.clearFilter')}</Button>
					</div>
				{:else}
					<EmptyState title={t('identity.console.noSourcesGuide')} />
				{/if}
			{:else}
				<div class="table-wrap">
					<table>
						<caption>{t('identity.console.sourcesTableCaption')}</caption>
						<thead><tr><th scope="col">{t('identity.console.colSource')}</th><th scope="col">{t('identity.console.colCapabilities')}</th><th scope="col">{t('identity.console.colState')}</th><th scope="col">{t('identity.console.colGeneration')}</th><th scope="col">{t('identity.console.colHealth')}</th></tr></thead>
						<tbody>
							{#each sources as source (source.sourceKey)}
								{@const capabilities = Object.entries(source.capabilities ?? {})}
								<tr>
									<td data-label={t('identity.console.colSource')}><a href={`/admin/identity/sources/${encodeURIComponent(source.sourceKey)}`}><strong>{source.displayName}</strong></a><small><code>{source.sourceKey}</code> · {source.kind}</small></td>
									<td data-label={t('identity.console.colCapabilities')}>
										{#if capabilities.length === 0}
											{t('identity.console.notDeclared')}
										{:else}
											<details class="capability-details">
												<summary>{t('identity.console.capabilitiesCount', { count: capabilities.length })}</summary>
												<ul>
													{#each capabilities as [name, value] (name)}
														<li><code>{name}</code> <span>{typeof value === 'string' ? value : JSON.stringify(value)}</span></li>
													{/each}
												</ul>
											</details>
										{/if}
									</td>
									<td data-label={t('identity.console.colState')}><Badge variant={statusVariant(source.state)} label={stateLabel(source.state)} /></td>
									<td data-label={t('identity.console.colGeneration')}>{source.generation}</td>
									<td data-label={t('identity.console.colHealth')}>{t('identity.console.attentionSummary', { count: source.attentionCount, when: formatWhen(source.lastSuccessAt) })}</td>
								</tr>
							{/each}
						</tbody>
					</table>
				</div>
			{/if}
		{/if}

	{:else if initialSection === 'people'}
		{#if personDetail}
			{@const detail = personDetail}
			<div class="split-detail">
				<aside class="desktop-master" aria-label={t('identity.console.peopleTitle')}>
					<div class="master-list">
						{#each people as person (person.userId)}
							<a href={`/admin/identity/people/${person.userId}`} aria-current={person.userId === detail.userId ? 'page' : undefined}>
								<strong>{person.displayName ?? person.email}</strong>
								<span>{person.email} · {t('identity.console.idLabel')} {person.userId}</span>
							</a>
						{/each}
					</div>
				</aside>
				<div class="split-detail-main">
			<div class="detail-head">
				<div><a class="text-link" href="/admin/identity/people">{t('admin.identity.back_people')}</a><h2>{detail.displayName ?? detail.email}</h2><p>{detail.email} · {t('identity.console.personIdPrefix')} <code>{detail.userId}</code></p></div>
				<div><Badge variant={detail.enabled ? 'success' : 'danger'} label={stateLabel(detail.enabled ? 'enabled' : 'disabled')} /> {#if detail.protected}<Badge variant="warning" label={stateLabel('protected')} />{/if}</div>
			</div>
			<div class="detail-grid">
				<Card title={t('identity.console.lifecycleAndRecovery')}>
					{#snippet children()}
						<dl>
							<div><dt>{t('identity.console.relationship')}</dt><dd>{detail.relationship}</dd></div>
							<div><dt>{t('identity.console.lifecycleOwner')}</dt><dd>{detail.lifecycleAuthority.sourceKey ?? stateLabel(detail.lifecycleAuthority.kind)}</dd></div>
							<div><dt>{t('identity.console.authorityGeneration')}</dt><dd>{detail.lifecycleAuthority.generation}</dd></div>
							<div><dt>{t('identity.console.localPassword')}</dt><dd>{detail.recovery.hasLocalPassword ? t('identity.console.verifiedPosturePresent') : t('identity.console.notPresent')}</dd></div>
							<div><dt>{t('identity.console.passkeys')}</dt><dd>{detail.recovery.passkeyCount}</dd></div>
							<div><dt>{t('identity.console.activeAuthLinks')}</dt><dd>{detail.recovery.activeAuthenticationLinks}</dd></div>
						</dl>
					{/snippet}
				</Card>
				<Card title={t('identity.console.authenticationLinks')}>
					{#snippet children()}
						{#if detail.links.length === 0}<EmptyState title={t('identity.console.noIdentityLinks')} />{:else}
							<ul class="record-list auth-links">{#each detail.links as link, i (`${link.sourceKey}-${link.subjectFingerprint}-${i}`)}<li><Badge variant={statusVariant(link.state)} label={stateLabel(link.state)} /><strong>{link.sourceKey}</strong><span>{link.purposes.join(', ')} · {t('identity.console.generationInline', { generation: link.generation })}</span><small>{t('identity.console.subjectFingerprint')} <code>{link.subjectFingerprint}</code></small></li>{/each}</ul>
						{/if}
					{/snippet}
				</Card>
			</div>
			<Card title={t('identity.console.fieldAuthority')}>
				{#snippet children()}
					{#if detail.fieldAuthority.length === 0}<EmptyState title={t('identity.console.noFieldAuthority')} />{:else}
						<div class="table-wrap">
							<table>
								<caption>{t('identity.console.fieldOwnershipCaption')}</caption>
								<thead><tr><th scope="col">{t('identity.console.colField')}</th><th scope="col">{t('identity.console.colAuthority')}</th><th scope="col">{t('identity.console.colSource')}</th><th scope="col">{t('identity.console.colGeneration')}</th><th scope="col">{t('identity.console.colOverride')}</th></tr></thead>
								<tbody>
									{#each detail.fieldAuthority as row (row.field)}
										<tr>
											<td data-label={t('identity.console.colField')}>{row.field}</td>
											<td data-label={t('identity.console.colAuthority')}>{stateLabel(row.authorityKind)}</td>
											<td data-label={t('identity.console.colSource')}>{row.sourceKey ?? t('identity.console.local')}</td>
											<td data-label={t('identity.console.colGeneration')}>{row.generation}</td>
											<td data-label={t('identity.console.colOverride')}>{stateLabel(row.localOverrideState)}</td>
										</tr>
									{/each}
								</tbody>
							</table>
						</div>
					{/if}
				{/snippet}
			</Card>
			<Card title={t('identity.console.entitlementProvenance')}>
				{#snippet children()}
					{#if detail.entitlementProvenance.length === 0}<EmptyState title={t('identity.console.noEntitlementGrants')} />{:else}
						<ul class="record-list">{#each detail.entitlementProvenance as grant, i (`${grant.entitlementKind}-${grant.entitlementId}-${i}`)}<li><Badge variant="neutral" label={stateLabel(grant.provenanceKind)} /><strong>{grant.entitlementKind} {grant.entitlementId}</strong><span>{grant.sourceKey ?? t('identity.console.manual')} · {t('identity.console.generationInline', { generation: grant.sourceGeneration })}</span></li>{/each}</ul>
					{/if}
				{/snippet}
			</Card>
			<Card title={t('identity.console.transitionAndLinkHistory')}>
				{#snippet children()}
					{#if detail.transitionHistory.length === 0 && detail.linkHistory.length === 0}
						<EmptyState title={t('identity.console.noTransitionOrLinkHistory')} />
					{:else}
						<ul class="record-list">{#each detail.transitionHistory as item (item.id)}<li><Badge variant={statusVariant(item.state)} label={stateLabel(item.state)} /><a href={`/admin/identity/transitions/${item.id}`}>{formatTransitionKind(item.kind)}</a><small>{formatWhen(item.updatedAt)}</small></li>{/each}{#each detail.linkHistory as item, i (`${item.occurredAt}-${item.correlationId}-${i}`)}<li><Badge variant="neutral" label={item.action} /><span>{item.reason}</span><small>{formatWhen(item.occurredAt)} · {item.correlationId}</small></li>{/each}</ul>
					{/if}
				{/snippet}
			</Card>
				</div>
			</div>
		{:else if selectedId && detailLoading}
			<div class="split-detail-main">
				<div class="detail-head">
					<div><a class="text-link" href="/admin/identity/people">{t('admin.identity.back_people')}</a><h3>{t('identity.console.personDetailTitle')}</h3><p>{t('identity.console.personIdPrefix')} <code>{selectedId}</code></p></div>
				</div>
				<div class="stable-loading" role="status"><Spinner size={16} /> {t('identity.console.loadingPersonDetail')}</div>
			</div>
		{:else}
			<div class="section-toolbar">
				<div><h2>{t('identity.console.peopleTitle')}</h2><p>{t('identity.console.peopleDescription')}</p></div>
				{#if selectedId}<a class="text-link" href="/admin/identity/people">{t('admin.identity.back_people')}</a>{/if}
			</div>
			{#if selectedId && detailError}
				<div class="inline-error" role="alert">
					<span>{localizedErrorText(detailError)}</span>
					<Button variant="secondary" size="sm" onclick={retryDetail} disabled={detailLoading}>{t('identity.console.retryPersonDetail')}</Button>
				</div>
			{/if}
			<Input label={t('identity.console.searchPeople')} id="identity-people-filter" bind:value={filter} />
			<div class="action-row"><Button variant="secondary" onclick={load}>{t('identity.console.search')}</Button></div>
			{#if people.length === 0}
				{#if appliedFilter.trim()}
					<div class="inline-info" role="status">
						<span>{t('identity.console.noPeopleMatch')}: <strong>{appliedFilter}</strong></span>
						<Button variant="secondary" size="sm" onclick={clearFilter}>{t('identity.console.clearFilter')}</Button>
					</div>
				{:else}
					<EmptyState title={t('identity.console.noPeopleGuide')} />
				{/if}
			{:else}
				<div class="master-list">{#each people as person (person.userId)}<a href={`/admin/identity/people/${person.userId}`}><strong>{person.displayName ?? person.email}</strong><span>{person.email} · {t('identity.console.idLabel')} {person.userId}</span><span><Badge variant={person.lifecycleAuthority === 'local' ? 'neutral' : 'info'} label={stateLabel(person.lifecycleAuthority)} /> {person.sourceKey ?? t('identity.console.setjoinLocal')} · {t('identity.console.activeLinksCount', { count: person.activeLinks })}</span></a>{/each}</div>
			{/if}
		{/if}

	{:else if initialSection === 'conflicts'}
		{#if conflictDetail || selectedId}
			{@const detail = conflictDetail}
			<div class="split-detail">
				<aside class="desktop-master" aria-label={t('identity.console.conflictsTitle')}>
					<div class="master-list">
						{#each conflicts as conflict (conflict.id)}
							<a href={`/admin/identity/conflicts/${conflict.id}`} aria-current={conflict.id === (detail?.id ?? selectedId) ? 'page' : undefined}>
								<strong>{conflict.sourceKey}</strong>
								<span><Badge variant="warning" label={stateLabel(conflict.evidenceClass)} /> {stateLabel(conflict.state)}</span>
								<small>{conflict.explanation}</small>
							</a>
						{/each}
					</div>
				</aside>
				<div class="split-detail-main">
					{#if detail}
			<div class="detail-head">
				<div><a class="text-link" href="/admin/identity/conflicts">{t('admin.identity.back_conflicts')}</a><h2>{t('identity.console.conflictEvidence')}</h2><p>{t('identity.console.conflictIdPrefix')} <code>{detail.id}</code> · {t('identity.console.generationInline', { generation: detail.generation })}</p></div>
				<Badge variant={statusVariant(detail.state)} label={stateLabel(detail.state)} />
			</div>
			{#if detail.candidatePerson?.protected}<div class="inline-warning" role="alert">{t('identity.console.protectedCandidateWarning')}</div>{/if}
			{#if decisionError || decisionRecheckError}
				<div class="inline-error" role="alert">
					{#if decisionError}
						<span>
							{#if decisionState === 'refresh_failed'}
								{t('identity.console.decisionRecordedRefreshFailed', { error: localizedErrorText(decisionError) })}
							{:else}
								{t('identity.console.decisionNotRecorded', { error: localizedErrorText(decisionError) })}
							{/if}
						</span>
					{/if}
					{#if decisionRecheckError}
						<span>{localizedErrorText(decisionRecheckError)}</span>
					{/if}
					<Button variant="secondary" size="sm" onclick={recheckConflict} disabled={busy}>{t('identity.console.recheckConflict')}</Button>
				</div>
			{/if}
			<div class="compare-grid">
				<Card title={t('identity.console.sourceObject')}>
					{#snippet children()}
						<dl><div><dt>{t('identity.console.sourceLabel')}</dt><dd>{detail.source.displayName} · <code>{detail.source.sourceKey}</code></dd></div><div><dt>{t('identity.console.immutableSubjectFingerprint')}</dt><dd><code>{detail.subjectFingerprint}</code></dd></div><div><dt>{t('identity.console.evidenceClass')}</dt><dd><Badge variant={detail.evidenceClass === 'soft' ? 'warning' : 'info'} label={stateLabel(detail.evidenceClass)} /></dd></div><div><dt>{t('identity.console.evidenceDigest')}</dt><dd><code dir="ltr">{detail.evidenceDigest}</code></dd></div><div><dt>{t('identity.console.expires')}</dt><dd>{formatWhen(detail.expiresAt)}</dd></div></dl>
						<p>{detail.explanation}</p>
						{#if detail.evidenceClass === 'soft'}<p class="soft-warning">{t('identity.console.softWarning')}</p>{/if}
					{/snippet}
				</Card>
				<Card title={t('identity.console.candidatePerson')}>
					{#snippet children()}
						{#if detail.candidatePerson}
							<dl><div><dt>{t('identity.console.personLabel')}</dt><dd>{detail.candidatePerson.displayName ?? detail.candidatePerson.email}</dd></div><div><dt>{t('identity.console.emailEvidence')}</dt><dd>{detail.candidatePerson.email}</dd></div><div><dt>{t('identity.console.stableId')}</dt><dd><code>{detail.candidatePerson.userId}</code></dd></div><div><dt>{t('identity.console.account')}</dt><dd>{stateLabel(detail.candidatePerson.enabled ? 'enabled' : 'disabled')}{detail.candidatePerson.protected ? ` · ${stateLabel('protected')}` : ''}</dd></div></dl>
						{:else}<EmptyState title={t('identity.console.noCandidatePerson')} />{/if}
					{/snippet}
				</Card>
			</div>
			<Card title={t('identity.console.recordOneDecision')}>
				{#snippet children()}
					<p>{t('identity.console.decisionBoundary')}</p>
					<Input label={t('identity.console.auditedReason')} id="conflict-reason" bind:value={reason} maxlength={1024} disabled={!canWrite || busy} />
					<div class="action-row">
						{#each detail.allowedDecisions as decision (decision)}
							<Button variant={decision === 'reject' ? 'danger' : decision === 'link' ? 'primary' : 'secondary'} onclick={() => decideConflict(decision)} disabled={busy || decisionState !== 'idle' || !reason.trim() || !canWrite}>{decision === 'link' ? t('identity.console.linkEvidencedPerson') : decision === 'create' ? t('identity.console.createNewPerson') : decision === 'reject' ? t('identity.console.rejectCandidate') : t('identity.console.deferReview')}</Button>
						{/each}
					</div>
				{/snippet}
			</Card>
			<Card title={t('identity.console.decisionHistory')}>
				{#snippet children()}
					{#if detail.decisionHistory.length === 0}<EmptyState title={t('identity.console.noPriorDecisions')} />{:else}<ul class="record-list">{#each detail.decisionHistory as item, i (`${item.decision}-${item.occurredAt}-${i}`)}<li><Badge variant="neutral" label={decisionLabel(item.decision)} /><span>{item.reason}</span><small>{formatWhen(item.occurredAt)} · {t('identity.console.actorPrefix', { actor: item.decidedBy })}</small></li>{/each}</ul>{/if}
				{/snippet}
			</Card>
					{:else if detailError}
						<div class="detail-head">
							<div><a class="text-link" href="/admin/identity/conflicts">{t('admin.identity.back_conflicts')}</a><h3>{t('identity.console.conflictEvidence')}</h3><p>{t('identity.console.conflictIdPrefix')} <code>{selectedId}</code></p></div>
						</div>
						<div class="inline-error" role="alert">
							<span>{localizedErrorText(detailError)}</span>
							<Button variant="secondary" size="sm" onclick={retryDetail} disabled={detailLoading}>{t('identity.console.retryConflictDetail')}</Button>
						</div>
					{:else}
						<div class="stable-loading" role="status"><Spinner size={16} /> {t('identity.console.loadingIdentityData')}</div>
					{/if}
				</div>
			</div>
		{:else}
			<div class="section-toolbar"><div><h2>{t('identity.console.conflictsTitle')}</h2><p>{t('identity.console.conflictsDescription')}</p></div></div>
			<Input label={t('identity.console.searchConflicts')} id="identity-conflict-filter" bind:value={filter} />
			<div class="action-row"><Button variant="secondary" onclick={load}>{t('identity.console.search')}</Button></div>
			{#if conflicts.length === 0}
				{#if appliedFilter.trim()}
					<div class="inline-info" role="status">
						<span>{t('identity.console.noConflictsMatch')}: <strong>{appliedFilter}</strong></span>
						<Button variant="secondary" size="sm" onclick={clearFilter}>{t('identity.console.clearFilter')}</Button>
					</div>
				{:else}
					<EmptyState title={t('identity.console.noUnresolvedConflicts')} />
				{/if}
			{:else}
				<div class="master-list">{#each conflicts as conflict (conflict.id)}<a href={`/admin/identity/conflicts/${conflict.id}`}><strong>{conflict.sourceKey}</strong><span><Badge variant="warning" label={stateLabel(conflict.evidenceClass)} /> {stateLabel(conflict.state)} · {t('identity.console.generationInline', { generation: conflict.generation })}</span><span>{conflict.explanation}</span><small>{t('identity.console.expires')} {formatWhen(conflict.expiresAt)}</small></a>{/each}</div>
			{/if}
		{/if}

	{:else if initialSection === 'transitions'}
		{#if transitionDetail}
			{@const detail = transitionDetail}
			<div class="detail-head">
				<div><a class="text-link" href="/admin/identity/transitions">{t('identity.console.backToTransitions')}</a><h2 id="transition-detail-heading" tabindex="-1">{formatTransitionKind(detail.type)}</h2><p>{t('identity.console.transitionLabel')} <code dir="ltr">{detail.transitionId}</code></p></div>
				<Badge variant={statusVariant(detail.state)} label={stateLabel(detail.state)} />
			</div>
			<div class="inline-info" role="status">
				<strong>{t('identity.console.durableBoundary')}</strong> {detail.rollback.boundary}. {t('identity.console.durableBoundaryBody')}
			</div>
			<div class="detail-grid">
				<Card title={t('identity.console.authorization')}>
					{#snippet children()}
						{@const personLabel = transitionPersonLabel(detail.personId)}
						<dl><div><dt>{t('identity.console.personLabel')}</dt><dd>{#if personLabel !== detail.personId}{personLabel} · {/if}<code>{detail.personId}</code></dd></div><div><dt>{t('identity.console.currentStage')}</dt><dd><Badge variant={statusVariant(detail.state)} label={stateLabel(detail.state)} /> · {transitionStageSummary(detail)}</dd></div><div><dt>{t('identity.console.nextResponsible')}</dt><dd>{transitionNextResponsible(detail)}</dd></div><div><dt>{t('identity.console.availableActions')}</dt><dd>{transitionAvailableActions(detail)}</dd></div><div><dt>{t('identity.console.generation')}</dt><dd>{detail.transitionGeneration}</dd></div><div><dt>{t('identity.console.previewDigest')}</dt><dd><code dir="ltr">{detail.previewDigest}</code></dd></div><div><dt>{t('identity.console.requestedBy')}</dt><dd>{detail.requestedBy ?? '—'} · {formatWhen(detail.requestedAt)}</dd></div><div><dt>{t('identity.console.approval')}</dt><dd>{detail.approvalRequestId ?? t('identity.console.notRequired')}{detail.approvedBy ? t('identity.console.approvedBySuffix', { actor: detail.approvedBy }) : ''}</dd></div><div><dt>{t('identity.console.correlationId')}</dt><dd><code>{detail.correlationId}</code></dd></div></dl>
					{/snippet}
				</Card>
				<Card title={t('identity.console.recoveryPosture')}>
					{#snippet children()}
						<dl><div><dt>{t('identity.console.rollbackBoundary')}</dt><dd>{detail.rollback.boundary}</dd></div><div><dt>{t('identity.console.rollbackPreview')}</dt><dd>{detail.rollback.previewDigest ? t('identity.console.available') : t('identity.console.notCreated')}</dd></div><div><dt>{t('identity.console.failureCode')}</dt><dd>{detail.failureCode ?? t('identity.console.none')}</dd></div><div><dt>{t('identity.console.committed')}</dt><dd>{formatWhen(detail.committedAt)}</dd></div><div><dt>{t('identity.console.completed')}</dt><dd>{formatWhen(detail.completedAt)}</dd></div></dl>
					{/snippet}
				</Card>
			</div>
			<Card title={t('identity.console.progressTimeline')}>
				{#snippet children()}
					<div class="timeline" role="region" aria-label={t('identity.console.transitionProgressAria')}>
						{#each detail.steps ?? [] as step (`${step.ordinal}-${step.stage}`)}<div><Badge variant={statusVariant(step.state)} label={stateLabel(step.state)} /><strong>{t('identity.console.stepLine', { ordinal: step.ordinal, stage: step.stage })}</strong><span>{t('identity.console.attempt', { count: step.attemptCount })}{step.errorCode ? ` · ${step.errorCode}` : ''}</span></div>{/each}
					</div>
				{/snippet}
			</Card>
			<Card title={t('identity.console.externalEffects')}>
				{#snippet children()}
					{#if detail.effects.length === 0}<EmptyState title={t('identity.console.noExternalEffects')} />{:else}
						<div class="table-wrap">
							<table>
								<caption>{t('identity.console.durableExternalEffects')}</caption>
								<thead><tr><th scope="col">{t('identity.console.colEffect')}</th><th scope="col">{t('identity.console.colState')}</th><th scope="col">{t('identity.console.colAttempts')}</th><th scope="col">{t('identity.console.colNextAttempt')}</th><th scope="col">{t('identity.console.colRecovery')}</th></tr></thead>
								<tbody>
									{#each detail.effects as effect (effect.effectId)}
										<tr>
											<td data-label={t('identity.console.colEffect')}>{effect.kind}<small><code>{effect.effectId}</code></small></td>
											<td data-label={t('identity.console.colState')}><Badge variant={statusVariant(effect.state)} label={stateLabel(effect.state)} />{effect.lastErrorCode ? ` ${effect.lastErrorCode}` : ''}</td>
											<td data-label={t('identity.console.colAttempts')}>{effect.attemptCount}</td>
											<td data-label={t('identity.console.colNextAttempt')}>{formatWhen(effect.nextAttemptAt)}</td>
											<td data-label={t('identity.console.colRecovery')}>{#if effect.state === 'failed'}<Button variant="secondary" size="sm" onclick={() => retryEffect(effect.effectId)} disabled={busy || !transitionReason.trim() || !canWrite}>{t('identity.console.retryThisEffect')}</Button>{:else}<span>{t('identity.console.workerOwned')}</span>{/if}</td>
										</tr>
									{/each}
								</tbody>
							</table>
						</div>
					{/if}
				{/snippet}
			</Card>
			<Card title={t('identity.console.protectedCommands')}>
				{#snippet children()}
					<Input label={t('identity.console.auditedReason')} id="transition-detail-reason" bind:value={transitionReason} maxlength={1024} oninput={invalidateTransitionPreviewKeepingDetail} disabled={!canWrite || busy} />
					{#if detail.state === 'rollback_previewed' && detail.rollback.previewDigest}
						<Input label={t('identity.console.rollbackApprovalId')} id="rollback-approval-id" bind:value={rollbackApprovalId} oninput={invalidateTransitionPreviewKeepingDetail} placeholder={detail.rollback.approvalRequestId ?? ''} disabled={!canWrite || busy} />
					{/if}
					<div class="action-row">
						<Button variant="secondary" onclick={refreshTransition} disabled={busy}>{t('identity.console.refresh')}</Button>
						{#if detail.state === 'awaiting_approval'}
							<Button variant="primary" onclick={() => beginStepUp('approve')} disabled={busy || challengeBusy || !transitionReason.trim() || !canWrite}>{t('identity.console.stepUpApprove')}</Button>
							<Button variant="danger" onclick={() => beginStepUp('deny')} disabled={busy || challengeBusy || !transitionReason.trim() || !canWrite}>{t('identity.console.stepUpDeny')}</Button>
						{/if}
						{#if detail.state === 'authorized'}
							<Button variant="danger" onclick={() => beginStepUp('execute')} disabled={busy || challengeBusy || !transitionReason.trim() || !canWrite}>{t('identity.console.stepUpExecute')}</Button>
						{/if}
						{#if ['draft', 'previewed', 'awaiting_approval', 'authorized', 'failed_precommit'].includes(detail.state)}
							<Button variant="secondary" onclick={cancelTransition} disabled={busy || !transitionReason.trim() || !canWrite}>{t('identity.console.cancelPrecommit')}</Button>
						{/if}
						{#if detail.state === 'failed_recoverable' && !detail.rollback.previewDigest}
							<Button variant="secondary" onclick={previewRollback} disabled={busy || !transitionReason.trim() || !canWrite}>{t('identity.console.previewRollbackBoundary')}</Button>
						{/if}
						{#if detail.state === 'rollback_previewed' && detail.rollback.previewDigest}
							<Button variant="danger" onclick={() => beginStepUp('rollback')} disabled={busy || challengeBusy || !transitionReason.trim() || !canWrite}>{t('identity.console.stepUpRollback')}</Button>
						{/if}
						<Button variant="secondary" onclick={() => downloadReport(detail.transitionId)} disabled={reportBusy || busy}>{t('identity.console.downloadReport')}</Button>
					</div>
					{#if transitionError}
						<div class="inline-error" role="alert">{transitionError}</div>
					{/if}
				{/snippet}
			</Card>
		{:else}
			<div class="section-toolbar"><div><h2>{t('identity.console.transitionsTitle')}</h2><p>{t('identity.console.transitionsDescription')}</p></div></div>
			{@render transitionPeopleLookup()}
			<div class="form-grid"><Input label={t('identity.console.personIdNewPreview')} id="transition-list-person" bind:value={transitionUserId} oninput={invalidateTransitionPreview} disabled={!canWrite || busy} /><Input label={t('identity.console.auditedReason')} id="transition-list-reason" bind:value={transitionReason} maxlength={1024} oninput={invalidateTransitionPreview} disabled={!canWrite || busy} /></div>
			<div class="action-row"><Button variant="secondary" onclick={() => previewTransition()} disabled={busy || transitionPreviewBusy || !transitionUserId.trim() || !transitionReason.trim() || !canWrite}>{transitionPreviewBusy ? t('identity.console.previewing') : t('identity.console.preview')}</Button></div>
			{#if transitionError}
				<div class="inline-error" role="alert">{transitionError}</div>
			{/if}
			{@render transitionPreviewDetails()}
			{#if transitions.length === 0}<EmptyState title={t('identity.console.noTransitions')} />{:else}
				<div class="master-list">{#each transitions as item (item.id)}<a href={`/admin/identity/transitions/${item.id}`}><strong>{formatTransitionKind(item.kind)}</strong><span><Badge variant={statusVariant(item.state)} label={stateLabel(item.state)} /> {t('identity.console.transitionListPerson', { userId: item.userId, sourceKey: item.sourceKey })}</span><span>{t('identity.console.pendingEffects', { count: item.pendingEffects })}{item.failureCode ? ` · ${item.failureCode}` : ''}</span><small>{formatWhen(item.updatedAt)}</small></a>{/each}</div>
			{/if}
		{/if}

	{:else}
		<div class="section-toolbar"><div><h2>{t('identity.console.auditInventory')}</h2><p>{t('identity.console.auditDescription')}</p></div></div>
		<div class="audit-filters" role="search" aria-label={t('identity.console.auditFilters')}>
			<Input label={t('identity.console.personId')} id="identity-audit-person" bind:value={auditPerson} maxlength={64} />
			<Input label={t('identity.console.sourceKey')} id="identity-audit-source" bind:value={auditSource} maxlength={256} />
			<Input label={t('identity.console.transitionId')} id="identity-audit-transition" bind:value={auditTransition} maxlength={64} />
			<Input label={t('identity.console.actorId')} id="identity-audit-actor" bind:value={auditActor} maxlength={64} />
			<Input label={t('identity.console.action')} id="identity-audit-outcome" bind:value={auditOutcome} maxlength={128} />
			<Input label={t('identity.console.fromDate')} id="identity-audit-from" type="date" bind:value={auditFrom} />
			<Input label={t('identity.console.toDate')} id="identity-audit-to" type="date" bind:value={auditTo} />
			<Input label={t('identity.console.serverFilter')} id="identity-audit-filter" bind:value={filter} maxlength={256} placeholder={t('identity.console.actionOrSourcePlaceholder')} />
		</div>
		<div class="action-row">
			<Button variant="secondary" onclick={load}>{t('identity.console.refreshInventory')}</Button>
			<Button variant="secondary" onclick={exportAudit} disabled={filteredEvents.length === 0}>{t('identity.console.exportCsv')}</Button>
			<Button variant="secondary" onclick={clearAuditFilters} disabled={auditLocalFilterCount === 0 && filter === '' && appliedAuditFilter === ''}>{t('identity.console.clearAuditFilters')}</Button>
		</div>
		<p class="filter-summary" role="status">{t('identity.console.auditMatchSummary', { filtered: filteredEvents.length, total: events.length })}</p>
		<p class="filter-summary">
			{t('identity.console.auditServerApplied', { filter: appliedAuditFilter || t('identity.console.noneLower') })}
			{#if auditServerFilterPending}
				{t('identity.console.auditServerPending', { filter })}
			{/if}
			{t('identity.console.auditLocalSummary', { count: auditLocalFilterCount })}
		</p>
		{#if filteredEvents.length === 0}<EmptyState title={t('identity.console.noAuditMatches')} />{:else}
			<div class="table-wrap">
				<table>
					<caption>{t('identity.console.auditTableCaption')}</caption>
					<thead><tr><th scope="col">{t('identity.console.colWhen')}</th><th scope="col">{t('identity.console.action')}</th><th scope="col">{t('identity.console.colScope')}</th><th scope="col">{t('identity.console.colActor')}</th><th scope="col">{t('identity.console.colReason')}</th><th scope="col">{t('identity.console.colCorrelation')}</th></tr></thead>
					<tbody>
						{#each filteredEvents as event, i (`${event.occurredAt}-${event.correlationId}-${i}`)}
							<tr>
								<td data-label={t('identity.console.colWhen')}>{formatWhen(event.occurredAt)}</td>
								<td data-label={t('identity.console.action')}><Badge variant="neutral" label={event.action} /></td>
								<td data-label={t('identity.console.colScope')}>{event.sourceKey ?? t('identity.console.local')}{event.userId ? t('identity.console.scopePerson', { id: event.userId }) : ''}{event.transitionId ? t('identity.console.scopeTransition', { id: event.transitionId }) : ''}</td>
								<td data-label={t('identity.console.colActor')}>{eventActor(event) || t('identity.console.notRecorded')}</td>
								<td data-label={t('identity.console.colReason')}>{event.reason}</td>
								<td data-label={t('identity.console.colCorrelation')}><code dir="ltr">{event.correlationId}</code></td>
							</tr>
						{/each}
					</tbody>
				</table>
			</div>
		{/if}
	{/if}

	{#if transitionChallenge}
		{@const challenge = transitionChallenge}
		{@const blocked = challengeBlockReason(challenge)}
		<Dialog
			open={true}
			title={t('identity.console.stepUpTitle')}
			onClose={busy ? undefined : closeStepUp}
		>
			{#snippet children()}
				<div class="step-up-dialog" aria-live="polite">
					<p>{t('identity.console.verificationCode')} <code>{challenge.displayCode}</code></p>
					<p><strong>{t('identity.console.challengeState')}</strong> {challengeStateLabel(challenge)}</p>
					<p>
						{t('identity.console.mfaBefore', { expires: formatWhen(challenge.expiresAt) })}
					</p>
					{#if stepUpContext}
						{@const context = stepUpContext}
						<dl class="step-up-summary">
							<div><dt>{t('identity.console.actionLabel')}</dt><dd>{context.actionLabel}</dd></div>
							<div><dt>{t('identity.console.personLabel')}</dt><dd>{context.personLabel} · <code>{context.personId}</code></dd></div>
							<div><dt>{t('identity.console.sourceLabel')}</dt><dd>{context.sourceLabel}</dd></div>
							<div><dt>{t('identity.console.reasonLabel')}</dt><dd>{context.reason}</dd></div>
							<div><dt>{t('identity.console.impactLabel')}</dt><dd>{context.impact}</dd></div>
							<div><dt>{t('identity.console.transitionLabel')}</dt><dd><code dir="ltr">{context.transitionId}</code></dd></div>
							<div><dt>{t('identity.console.digestLabel')}</dt><dd><code dir="ltr">{context.previewDigest}</code></dd></div>
						</dl>
					{/if}
					{#if blocked}
						<div class="inline-error" role="alert">{blocked}{t('identity.console.blockedCloseSuffix')}</div>
					{/if}
					{#if stepUpError}
						<div class="inline-error" role="alert">{stepUpError}</div>
					{/if}
					{#if transitionAction === 'approve' || transitionAction === 'deny'}
						<p>{t('identity.console.requesterCannotReview')}</p>
					{/if}
					<div class="verification-handoff">
						<p>{t('identity.console.handoffInstruction')}</p>
						<div class="action-row">
							<Button variant="secondary" onclick={openVerification} disabled={busy}>{t('identity.console.openVerification')}</Button>
							<a class="text-link" href="/" target="_blank" rel="noopener noreferrer">{t('identity.console.openVerificationNewTab')}</a>
						</div>
						<p class="verification-guidance">{t('identity.console.popupGuidance')}</p>
						{#if verificationHint === 'blocked'}
							<div class="inline-error" role="alert">{t('identity.console.popupBlocked')}</div>
						{:else if verificationHint === 'opened'}
							<p role="status">{t('identity.console.verificationOpened')}</p>
						{/if}
					</div>
					<div class="action-row">
						<Button variant="primary" onclick={completeStepUp} disabled={busy || stepUpHalted || blocked !== ''}>{t('identity.console.completedMfa')}</Button>
					</div>
				</div>
			{/snippet}
		</Dialog>
	{/if}

	{#if retireTarget}
		{@const target = retireTarget}
		<Dialog
			open={true}
			title={t('identity.console.retireTitle')}
			onClose={busy ? undefined : closeRetireConfirm}
		>
			{#snippet children()}
				<div class="retire-dialog">
					<p><strong>{t('identity.console.sourceLabelBold')}</strong> {target.displayName} · <code>{target.sourceKey}</code></p>
					<p><strong>{t('identity.console.currentState')}</strong> {t('identity.console.stateGeneration', { state: stateLabel(target.state), generation: target.generation })}</p>
					<p>
						<strong>{t('identity.console.knownImpact')}</strong> {t('identity.console.retireImpactBody')}
					</p>
					<p>
						<strong>{t('identity.console.recoveryLabel')}</strong> {t('identity.console.retireRecoveryBody')}
					</p>
					<p>{t('identity.console.retireTargetScope', { sourceKey: target.sourceKey, generation: target.generation })}</p>
					{#if retireError}
						<div class="inline-error" role="alert">{retireError}</div>
					{/if}
					<div class="action-row">
						<Button variant="secondary" onclick={closeRetireConfirm} disabled={busy}>{t('identity.console.cancel')}</Button>
						<Button variant="danger" onclick={confirmRetireSource} disabled={busy}>
							{busy ? t('identity.console.retiring') : t('identity.console.retireSource')}
						</Button>
					</div>
				</div>
			{/snippet}
		</Dialog>
	{/if}
</section>

<style>
	.identity-console { display: grid; grid-template-columns: minmax(0, 1fr); overflow-wrap: anywhere; gap: var(--space-4); min-width: 0; }
	.identity-heading, .detail-head, .section-toolbar { display: flex; align-items: flex-start; justify-content: space-between; gap: var(--space-4); }
	.identity-heading h1, .identity-heading h2, .detail-head h2, .section-toolbar h2 { margin: 0; font-size: var(--text-xl); }
	.identity-heading p, .detail-head p, .section-toolbar p { margin: var(--space-1) 0 0; color: var(--text-secondary); }
	.detail-head > * { min-width: 0; }
	.detail-head h3, .detail-head p { overflow-wrap: anywhere; }
	.identity-tabs { display: flex; gap: var(--space-1); overflow-x: auto; border-bottom: 1px solid var(--border-default); scrollbar-width: thin; }
	.identity-tabs a { min-height: 44px; display: inline-flex; align-items: center; padding: 0 var(--space-3); color: var(--text-secondary); text-decoration: none; white-space: nowrap; border-bottom: 2px solid transparent; }
	.identity-tabs a.active { color: var(--text-primary); border-bottom-color: var(--link); font-weight: var(--weight-medium); }
	.identity-tabs a:focus-visible, .text-link:focus-visible, .primary-link:focus-visible, .master-list a:focus-visible { outline: 2px solid var(--link); outline-offset: -2px; }
	.flag-strip { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: var(--space-3); padding: var(--space-3); border: 1px solid var(--border-default); border-radius: var(--radius-md); background: var(--surface-card); }
	.flag-strip > div { display: grid; gap: var(--space-1); }
	.flag-strip span { color: var(--text-caption); font-size: var(--text-sm); }
	.inline-error, .inline-warning, .inline-info, .stable-loading { display: flex; flex-wrap: wrap; align-items: center; gap: var(--space-3); min-width: 0; padding: var(--space-3); overflow-wrap: anywhere; border: 1px solid var(--danger-solid); background: var(--danger-bg); color: var(--danger-fg); border-radius: var(--radius-md); font-size: var(--text-sm); }
	.section-feedback { margin-bottom: var(--space-2); }
	.inline-warning { border-color: var(--warning-solid); background: var(--warning-bg); color: var(--warning-fg); }
	.inline-info, .stable-loading { border-color: var(--info-solid); background: var(--info-bg); color: var(--info-fg); }
	.overview-grid { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: var(--space-3); }
	.overview-lists, .detail-grid, .compare-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: var(--space-3); }
	.signal-number { margin: 0; font-size: var(--text-3xl); font-weight: var(--weight-semibold); }
	.action-row { display: flex; flex-wrap: wrap; align-items: center; gap: var(--space-2); margin-top: var(--space-3); }
	.text-link { color: var(--link); }

	@media (pointer: coarse), (max-width: 767px) {
		.text-link { display: inline-flex; align-items: center; min-width: var(--touch-target-min); min-height: var(--touch-target-min); padding-inline: var(--space-2); max-width: 100%; overflow-wrap: anywhere; }
	}

	@media (forced-colors: active) {
		.text-link:focus-visible { outline: 2px solid Highlight; outline-offset: 2px; }
	}
	.primary-link { display: inline-flex; min-height: 44px; align-items: center; padding: 0 var(--space-3); background: var(--indigo-600); color: var(--text-inverse); border-radius: var(--radius-md); text-decoration: none; }
	.form-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: var(--space-3); }
	.audit-filters { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: var(--space-3); }
	.filter-summary { margin: 0; color: var(--text-caption); font-size: var(--text-sm); }
	.table-wrap { overflow-x: auto; }
	table { width: 100%; border-collapse: collapse; font-size: var(--text-sm); }
	.capability-details summary { min-height: var(--space-8); display: flex; align-items: center; cursor: pointer; color: var(--link); }
	.capability-details ul { margin: var(--space-1) 0 0; padding-left: var(--space-4); }
	.capability-details li { overflow-wrap: anywhere; }
	td::before { display: none; }
	caption { text-align: left; color: var(--text-caption); padding: var(--space-2) var(--space-3); }
	th, td { text-align: left; vertical-align: top; padding: var(--space-3); border-bottom: 1px solid var(--border-default); }
	th { color: var(--text-caption); font-weight: var(--weight-medium); }
	td small, .record-list small, .master-list span, .master-list small { display: block; margin-top: var(--space-1); color: var(--text-caption); }
	code, pre { font-family: var(--font-mono); overflow-wrap: anywhere; }
	pre { white-space: pre-wrap; margin: 0; padding: var(--space-3); max-height: 420px; overflow: auto; background: var(--surface-sunken); border: 1px solid var(--border-default); border-radius: var(--radius-sm); font-size: var(--text-sm); }
	.record-list { list-style: none; padding: 0; margin: 0; display: grid; gap: var(--space-3); }
	.record-list li { display: grid; grid-template-columns: max-content 1fr; gap: var(--space-1) var(--space-2); align-items: start; }
	.record-list li small { grid-column: 2; }
	.auth-links li { grid-template-columns: auto minmax(0, 1fr); user-select: text; }
	.auth-links li span { grid-column: 2; }
	.master-list { display: grid; border: 1px solid var(--border-default); border-radius: var(--radius-md); overflow: hidden; }
	.master-list > a { display: grid; gap: var(--space-1); min-height: 64px; padding: var(--space-3); color: var(--text-primary); text-decoration: none; border-bottom: 1px solid var(--border-default); }
	.master-list > a:last-child { border-bottom: 0; }
	.master-list > a:hover { background: var(--surface-hover); }
	.master-list > a[aria-current="page"] { background: var(--surface-selected); box-shadow: inset 3px 0 0 var(--link); }
	.split-detail { display: grid; grid-template-columns: minmax(240px, 300px) minmax(0, 1fr); gap: var(--space-4); align-items: start; }
	.split-detail-main { min-width: 0; display: grid; gap: var(--space-4); }
	.desktop-master { position: sticky; top: var(--space-4); min-width: 0; max-height: calc(100vh - var(--space-8)); overflow: auto; }
	dl { margin: 0; display: grid; gap: var(--space-2); }
	dl > div { display: grid; grid-template-columns: minmax(120px, .7fr) 1fr; gap: var(--space-3); }
	dt { color: var(--text-caption); }
	dd { margin: 0; min-width: 0; overflow-wrap: anywhere; }
	.preview-panel { margin-top: var(--space-3); padding: var(--space-3); border: 1px solid var(--border-default); border-radius: var(--radius-md); background: var(--surface-sunken); }
	.preview-panel h2 { margin: 0 0 var(--space-2); font-size: var(--text-md); }
	.preview-panel p, .step-up-dialog p { margin: var(--space-2) 0; }
	.retire-dialog { display: grid; gap: var(--space-2); }
	.retire-dialog p { margin: 0; }
	.step-up-summary { margin: var(--space-2) 0; }
	.step-up-summary dd { min-width: 0; }
	.verification-handoff { margin: var(--space-3) 0; padding: var(--space-3); border: 1px solid var(--border-default); border-radius: var(--radius-md); background: var(--surface-sunken); }
	.verification-guidance { color: var(--text-secondary); font-size: var(--text-sm); }
	.transition-people-lookup { margin-bottom: var(--space-3); }
	.lookup-action { display: flex; align-items: end; }
	.transition-people { margin-top: var(--space-2); }
	.transition-people li { grid-template-columns: minmax(0, 1fr) auto; align-items: center; }
	.transition-person-meta { display: grid; gap: var(--space-1); min-width: 0; }
	.transition-person-meta span { overflow-wrap: anywhere; }
	.wizard-progress { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: var(--space-2); margin-bottom: var(--space-3); }
	.wizard-progress span { padding: var(--space-2); border-bottom: 2px solid var(--border-default); color: var(--text-caption); }
	.wizard-progress .current { border-bottom-color: var(--link); color: var(--text-primary); font-weight: var(--weight-medium); }
	.mobile-step { display: none; }
	.soft-warning { color: var(--warning-fg); font-weight: var(--weight-medium); }
	.secret-row { display: grid; gap: var(--space-2); padding-block: var(--space-2); border-bottom: 1px solid var(--border-default); }
	.secret-row:last-child { border-bottom: 0; }
	.timeline { display: grid; gap: var(--space-2); }
	.timeline > div { display: grid; grid-template-columns: max-content 1fr max-content; gap: var(--space-2); align-items: center; padding: var(--space-2); border-left: 2px solid var(--border-default); }

	@media (max-width: 960px) {
		.flag-strip, .overview-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
		.detail-grid, .compare-grid { grid-template-columns: 1fr; }
		.audit-filters { grid-template-columns: repeat(2, minmax(0, 1fr)); }
		.split-detail { grid-template-columns: 1fr; }
		.desktop-master { display: none; }
		.table-wrap table, .table-wrap thead, .table-wrap tbody, .table-wrap tr, .table-wrap th, .table-wrap td { display: block; }
		.table-wrap thead { position: absolute; width: 1px; height: 1px; overflow: hidden; clip-path: inset(50%); }
		.table-wrap tr { margin: var(--space-2); padding: var(--space-2); border: 1px solid var(--border-default); border-radius: var(--radius-md); }
		.table-wrap td { border: 0; padding: var(--space-2); min-width: 0; overflow-wrap: anywhere; }
		.table-wrap td::before { content: attr(data-label); display: block; margin-bottom: var(--space-1); color: var(--text-caption); font-size: var(--text-xs); font-weight: var(--weight-medium); }
	}

	@media (max-width: 680px) {
		.identity-heading, .detail-head, .section-toolbar { display: grid; }
		.identity-tabs.embedded { display: none; }
		.auth-links li { grid-template-columns: minmax(0, 1fr); justify-items: start; }
		.auth-links li span, .auth-links li small { grid-column: 1; }
		.identity-tabs { flex-wrap: wrap; overflow-x: visible; scroll-snap-type: none; }
		.flag-strip, .overview-grid, .overview-lists, .form-grid, .audit-filters { grid-template-columns: 1fr; }
		.wizard-progress { display: none; }
		.mobile-step { display: block; font-weight: var(--weight-medium); }
		.timeline > div { grid-template-columns: max-content 1fr; }
		.timeline > div span:last-child { grid-column: 2; }
	}

	@media (forced-colors: active) {
		.identity-tabs a.active, .wizard-progress .current { border-color: Highlight; }

		.identity-tabs a.active {
			background: Highlight;
			color: HighlightText;
			text-decoration: underline;
			text-underline-offset: var(--space-1);
		}

		.identity-tabs a:focus-visible {
			outline: 2px solid CanvasText;
			outline-offset: -2px;
		}

		.identity-tabs a.active:focus-visible { outline-color: HighlightText; }
		.master-list > a[aria-current="page"]:focus-visible { outline: 2px solid HighlightText; outline-offset: -2px; }
	}

	@media (prefers-reduced-motion: reduce) {
		.identity-tabs { scroll-behavior: auto; }
	}
</style>
