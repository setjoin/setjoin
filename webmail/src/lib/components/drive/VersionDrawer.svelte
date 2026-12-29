<svelte:options runes={true} />

<script lang="ts">
	import { hasActiveEscapeLayer } from '$lib/actions/focusTrap';
	import type { VersionStatus } from '$lib/drive/versionSave.svelte';
	import { onDestroy, tick, untrack } from 'svelte';
	import type { DriveNode, DriveVersion, DriveBranch } from '$lib/drive/api';
	import * as api from '$lib/drive/api';
	import { contentUrl } from '$lib/drive/api';
	import { driveLocks } from '$lib/drive/locks.svelte';
	import { driveWatches } from '$lib/drive/watches.svelte';
	import { formatBytes } from '$lib/utils/display';
	import { formatDateTime } from '$lib/i18n';
	import Icon from '$lib/components/Icon.svelte';
	import { Badge, Button, Dialog, Drawer, IconButton, Spinner, Tabs, Tooltip, type DrawerMode } from '$lib/components/ui';
	import { t } from '$lib/i18n';
	import { editorErrorKey, isUnauthorizedError, isAccessLostError } from '$lib/drive/errors';
	import { versionProtection } from '$lib/drive/versionProtection';
	import VersionProtection from './VersionProtection.svelte';
	import CompareView from './CompareView.svelte';
	import ExportRequestButton from './ExportRequestButton.svelte';
	import ErrorFallback from '$lib/components/ErrorFallback.svelte';
	import { getNative, hasCapability } from '$lib/native';

	let {
		node,
		versionStatus,
		spaceId = 0,
		versions,
		versionsError = '',
		loading,
		classification,
		canWrite,
		open = true,
		mode = 'responsive',
		onClose,
		onOpenBranches,
		onRestoreAsNew,
		onUploadNewVersion,
		onView,
		onLabelsChanged,
		onRetryVersions,
		onSessionExpired,
		onAccessLost,
	}: {
		node: DriveNode;
		versionStatus?: VersionStatus;
		spaceId?: number;
		versions: DriveVersion[];
		versionsError?: string;
		loading: boolean;
		classification: 'regular' | 'secure' | 'gxp';
		canWrite: boolean;
		open?: boolean;
		mode?: DrawerMode;
		onClose: () => void;
		onOpenBranches?: () => void;
		onRestoreAsNew: (version: DriveVersion) => void;
		onUploadNewVersion: (file: File) => void;
		/** Opens the in-app SecureViewer (P3) for a secure/gxp version — regular
		 *  spaces keep the plain download link instead (spec §8.1). */
		onView: (version: DriveVersion) => void;
		/** Refresh version metadata after label or protection changes. */
		onLabelsChanged?: () => void;
		/** Retry callback when loading the version list failed. */
		onRetryVersions?: () => void;
		onSessionExpired?: () => void;
		onAccessLost?: (error: unknown) => void;
	} = $props();

	let fileInput = $state<HTMLInputElement | null>(null);
	let officeChoices = $state<api.OfficeChoice[]>([]);
	let localOfficeChoices = $state<Array<{ id: 'microsoft-office' | 'wps-office' | 'libreoffice' | 'collabora-office'; label: string }>>([]);
	let officeLoading = $state(false);
	const uid = $props.id();
	const fileId = $derived(node.id);
	const family = $derived(node.name.match(/\.(docx|xlsx|pptx)$/i)?.[1].toLowerCase());
	const context = $derived(family ? t(`drive.office.${family}`) + ' · ' + node.name : node.name);
	// A save belongs to the version controls. Other failures describe only
	// the action that failed, even when several editors are offered.
	let notice = $state<VersionStatus & { action?: string }>();
	// Opening an editor cannot settle a save or dismiss its conflict warning.
	let launchError = $state<{ action: string; message: string }>();
	const message = $derived(notice ? t(notice.message) : '');
	$effect(() => {
		void fileId;
		notice = versionStatus;
		launchError = undefined;
	});

	// Overlay focus and Escape belong to the shared trap. Wide drawers are non-modal.
	function enterDrawer(heading: HTMLElement) {
		const pane = heading.closest<HTMLElement>('[data-drawer-mode="inline"]');
		if (!pane) return;
		heading.focus();
		function handleKey(event: KeyboardEvent) {
			if (!pane?.contains(document.activeElement)) return;
			if (event.key !== 'Escape' || event.defaultPrevented || hasActiveEscapeLayer()) return;
			event.preventDefault();
			onClose();
		}
		document.addEventListener('keydown', handleKey);
		return { destroy: () => document.removeEventListener('keydown', handleKey) };
	}

	function reject(action: string, error: unknown, fallback?: string) {
		notice = { action, message: editorErrorKey(error, fallback), urgent: true };
	}

	function description(action: string, hint?: string) {
		return [
			uid,
			hint && uid + '-' + hint,
			node.lock && uid + '-presence',
			notice && (notice.action ?? 'save') === action && uid + '-notice',
			launchError?.action === action && uid + '-launch-error',
		].filter(Boolean).join(' ');
	}
	let officeRequestSeq = 0;
	let previousOfficeKey: string | undefined;
	onDestroy(() => { officeRequestSeq++; });

	$effect(() => {
		const nodeId = fileId;
		const key = JSON.stringify([spaceId, nodeId, open, canWrite]);
		if (previousOfficeKey === key) return;
		previousOfficeKey = key;
		const reqId = ++officeRequestSeq;
		officeChoices = [];
		localOfficeChoices = [];
		officeLoading = false;
		launchError = undefined;
		if (!open || !canWrite) return;
		const native = hasCapability('driveMirror') && getNative().driveMirror?.version === 3;
		void api.officeChoices(nodeId, native ? 'electron' : 'web').then(async (result) => {
			if (reqId !== officeRequestSeq || node?.id !== nodeId) return;
			officeChoices = result.choices.filter((choice) => choice.available);
			if (native && result.localOpenAllowed) {
				const local = await getNative().driveMirror?.officeChoices() ?? [];
				if (reqId !== officeRequestSeq || node?.id !== nodeId) return;
				localOfficeChoices = local;
			}
		}).catch(() => {
			// Provider discovery is progressive enhancement: OFF/older servers keep
			// the existing preview/download/version actions without a warning.
		});
	});

	async function openOnline(choice: api.OfficeChoice): Promise<void> {
		if (!open || !canWrite || !node.headVersionId || officeLoading) return;
		officeLoading = true;
		const request = { seq: officeRequestSeq, baseVersionId: node.headVersionId };
		try {
			const launch = await api.officeLaunch(node.id, {
				baseVersionId: request.baseVersionId,
				providerId: choice.providerId,
				deviceId: crypto.randomUUID(),
				cohortKey: `file-${node.id}`,
			});
			if (request.seq !== officeRequestSeq || request.baseVersionId !== node.headVersionId || !open || !canWrite) return;
			const form = document.createElement('form');
			form.method = 'POST';
			form.action = launch.editorUrl;
			form.target = '_blank';
			for (const [name, value] of [
				['access_token', launch.accessToken],
				['access_token_ttl', String(Date.parse(launch.expiresAt))],
			] as const) {
				const input = document.createElement('input');
				input.type = 'hidden'; input.name = name; input.value = value; form.append(input);
			}
			document.body.append(form);
			try {
				form.submit();
				launchError = undefined;
			} finally {
				form.remove();
			}
		} catch (e) {
			if (request.seq === officeRequestSeq && request.baseVersionId === node.headVersionId) {
				launchError = { action: 'online-' + choice.providerId, message: editorErrorKey(e) };
			}
		} finally {
			if (request.seq === officeRequestSeq) officeLoading = false;
		}
	}

	async function openLocal(appId: 'microsoft-office' | 'wps-office' | 'libreoffice' | 'collabora-office'): Promise<void> {
		if (!open || !canWrite || officeLoading) return;
		const request = officeRequestSeq;
		officeLoading = true;
		try {
			const mirror = getNative().driveMirror;
			if (spaceId <= 0 || !mirror) throw new Error();
			await mirror.openOffice(spaceId, node.id, appId);
			if (request === officeRequestSeq) launchError = undefined;
		} catch (e) {
			if (request === officeRequestSeq) {
				launchError = { action: 'local-' + appId, message: editorErrorKey(e, 'drive.office.open_failed') };
			}
		} finally {
			if (request === officeRequestSeq) officeLoading = false;
		}
	}

	function pickFile(trigger: HTMLButtonElement) {
		if (versionStatus?.saving) return;
		// The native picker and any subsequent note/branch dialog must
		// return to the visible button, including on picker cancellation.
		trigger.focus();
		fileInput?.click();
	}

	function handleFileChange(e: Event) {
		const file = (e.target as HTMLInputElement).files?.[0];
		if (file && !versionStatus?.saving) onUploadNewVersion(file);
		(e.target as HTMLInputElement).value = '';
	}

	// ── P4: branch lanes ─────────────────────────────────────────────────────
	// Versions are grouped by branchId — the Main lane (branchId null) plus one
	// section per branch, named from the branch list this drawer self-fetches
	// (DriveTree/BranchPanel precedent: each panel owns its own read). Lane
	// grouping only needs branchId (already on DriveVersion); names come from
	// this fetch. ponytail: no fork/merge annotation line ("merged from X") —
	// the P1 versionOut wire shape (content.go) doesn't carry
	// mergedFromVersionId, so that lineage isn't reachable from this read yet.
	let branches = $state<DriveBranch[]>([]);
	let branchesRequestSeq = 0;
	function loadBranches(nodeId: number) {
		const reqId = ++branchesRequestSeq;
		branches = [];
		api
			.listBranches(nodeId, { all: true })
			.then((b) => {
				if (reqId !== branchesRequestSeq || node?.id !== nodeId) return;
				branches = b;
			})
			.catch(() => {
				if (reqId !== branchesRequestSeq || node?.id !== nodeId) return;
				branches = [];
			});
	}

	interface Lane {
		branchId: number | null;
		label: string;
		status?: DriveBranch['status'];
		versions: DriveVersion[];
	}

	let lanes = $derived.by((): Lane[] => {
		const byBranch = new Map<number | null, DriveVersion[]>();
		for (const v of versions) {
			const key = v.branchId;
			const list = byBranch.get(key);
			if (list) list.push(v);
			else byBranch.set(key, [v]);
		}
		const result: Lane[] = [];
		const main = byBranch.get(null);
		if (main) result.push({ branchId: null, label: t('drive.branch.lane.main'), versions: main });
		for (const [branchId, vs] of byBranch) {
			if (branchId === null) continue;
			const b = branches.find((x) => x.id === branchId);
			result.push({ branchId, label: b?.name ?? t('drive.history.branch', { id: branchId }), status: b?.status, versions: vs });
		}
		return result;
	});

	// ── P4: version labels ───────────────────────────────────────────────────
	let addingLabelFor = $state<number | null>(null);
	let labelValue = $state('');
	let labelBusy = $state(false);
	let labelGeneration = 0;
	let previousLabelKey: string | undefined;
	$effect(() => {
		const key = JSON.stringify([fileId, open, canWrite]);
		if (previousLabelKey === key) return;
		previousLabelKey = key;
		labelGeneration++;
		addingLabelFor = null;
		labelValue = '';
		labelBusy = false;
	});
	$effect(() => () => { labelGeneration++; });

	// ── H0: normalized file history ──────────────────────────────────────────
	// History is deliberately additive.  The existing version/branch actions
	// remain available while an older server is rolling forward or when the
	// history endpoint is unavailable.
	type HistoryStatus = 'idle' | 'loading' | 'ready' | 'not-found' | 'error';
	type HistoryTab = 'current' | 'timeline' | 'details';

	const HISTORY_LIMIT = 50;
	let historyStatus = $state<HistoryStatus>('idle');
	let historyTab = $state<HistoryTab>('current');
	let historyItems = $state<api.DriveHistoryItem[]>([]);
	let historyCoverage = $state<api.DriveHistoryCoverage | null>(null);
	let historyGeneratedAt = $state<string | null>(null);
	let historyHasMore = $state(false);
	let historyNextCursor = $state<string | null>(null);
	let historyError = $state('');
	let historyLoadingMore = $state(false);
	let historyRequestId = 0;

	const historyTabs = $derived([
		{ id: 'current', label: t('drive.history.tab.current') },
		{ id: 'timeline', label: t('drive.history.tab.timeline') },
		{ id: 'details', label: t('drive.history.tab.details') },
	]);

	function isHistoryNotFound(e: unknown): boolean {
		const error = e as { status?: number; code?: string; detail?: string } | null;
		if (error?.status !== 404 || error.code) return false;
		const detail = error.detail?.trim();
		return !detail || detail.toLowerCase() === 'not found'
			|| detail === t('errors.request_failed_status', { status: 404 });
	}

	function historyKey(item: api.DriveHistoryItem): string {
		return `${item.sourceRank}:${item.source}:${String(item.sourceId)}`;
	}

	function historySourceLabel(source: string): string {
		switch (source.toLowerCase()) {
			case 'version':
			case 'versions':
				return t('drive.history.source.version');
			case 'branch':
			case 'branches':
				return t('drive.history.source.branch');
			case 'activity':
				return t('drive.history.source.activity');
			case 'office':
				return t('drive.history.source.office');
			case 'audit':
				return t('drive.history.source.audit');
			case 'change':
			case 'changes':
				return t('drive.history.source.change');
			default:
				return source;
		}
	}

	function historyKindLabel(kind: string): string {
		const key = 'drive.history.kind.' + kind;
		const label = t(key);
		return label === key ? kind : label;
	}

	function historyActor(item: api.DriveHistoryItem): string {
		const details = item.details;
		const name = item.source === 'audit' ? details?.actorName
			: item.kind === 'branch.created' ? details?.createdByName
			: item.kind === 'branch.resolved' ? details?.resolvedByName
			: details?.authorName;
		return name?.trim() || t('drive.history.unknownAuthor');
	}

	function historyDetailsSummary(details: Record<string, unknown> | null): string {
		if (!details) return '';
		for (const key of ['summary', 'message', 'label', 'name', 'note', 'reason']) {
			const value = details[key];
			if (typeof value === 'string' && value.trim()) return value;
		}
		return '';
	}

	function historyDetailsJson(details: Record<string, unknown> | null): string {
		if (!details || Object.keys(details).length === 0) return t('drive.history.details.none');
		try {
			return JSON.stringify(details, null, 2);
		} catch {
			return t('drive.history.details.unavailable');
		}
	}

	function freshnessLevel(seconds: number | null | undefined): 'fresh' | 'warning' | 'stale' | 'unknown' {
		if (seconds == null || !Number.isFinite(seconds)) return 'unknown';
		if (seconds > 60) return 'stale';
		if (seconds >= 30) return 'warning';
		return 'fresh';
	}

	function historyFreshnessLabel(): string {
		if (!historyCoverage) return '';
		const level = freshnessLevel(historyCoverage.freshnessSeconds);
		if (level === 'fresh') return t('drive.history.coverage.fresh');
		if (level === 'warning') return t('drive.history.coverage.warning', { seconds: String(Math.round(historyCoverage.freshnessSeconds ?? 0)) });
		if (level === 'stale') return t('drive.history.coverage.stale', { seconds: String(Math.round(historyCoverage.freshnessSeconds ?? 0)) });
		return t('drive.history.coverage.unknown');
	}

	function historyCoverageLabel(): string {
		if (!historyCoverage) return '';
		if (historyCoverage.omissions.length === 0) return t('drive.history.coverage.complete');
		return t('drive.history.coverage.omissions', { sources: historyCoverage.omissions.join(', ') });
	}

	async function loadHistory(reset = true): Promise<void> {
		const id = fileId;
		const requestId = ++historyRequestId;
		if (reset) {
			historyStatus = 'loading';
			historyError = '';
			historyItems = [];
			historyCoverage = null;
			historyGeneratedAt = null;
			historyHasMore = false;
			historyNextCursor = null;
		} else {
			historyLoadingMore = true;
			historyError = '';
		}
		try {
			const result = await api.history(id, {
				limit: HISTORY_LIMIT,
				cursor: reset ? null : historyNextCursor,
			});
			if (requestId !== historyRequestId || id !== node?.id) return;
			historyItems = reset ? result.items : [...historyItems, ...result.items];
			historyHasMore = result.hasMore;
			historyNextCursor = result.nextCursor;
			historyCoverage = result.coverage;
			historyGeneratedAt = result.generatedAt;
			historyStatus = 'ready';
		} catch (e) {
			if (requestId !== historyRequestId || id !== node?.id) return;
			if (isHistoryNotFound(e)) {
				historyStatus = 'not-found';
				historyError = '';
			} else if (isUnauthorizedError(e) || isAccessLostError(e)) {
				historyStatus = 'error';
				historyItems = [];
				historyError = t(editorErrorKey(e));
				if (isUnauthorizedError(e)) onSessionExpired?.();
				else onAccessLost?.(e);
			} else {
				const status = (e as { status?: number } | null)?.status;
				if (reset || (status != null && status >= 400 && status < 500)) historyStatus = 'error';
				historyError = t(editorErrorKey(e, 'drive.history.loadFailed'));
			}
		} finally {
			if (requestId === historyRequestId) historyLoadingMore = false;
		}
	}

	function retryHistory(): void {
		void loadHistory(true);
	}

	function loadMoreHistory(): void {
		if (!historyHasMore || !historyNextCursor || historyLoadingMore) return;
		void loadHistory(false);
	}

	const readKey = $derived(open && !loading ? { spaceId, fileId, versions } : null);
	let prevKey: typeof readKey | undefined;
	$effect(() => {
		if (prevKey === readKey) return;
		prevKey = readKey;
		if (!readKey) return;
		loadBranches(readKey.fileId);
		void loadHistory(true);
		return () => {
			branchesRequestSeq++;
			historyRequestId += 1;
		};
	});

	function focusInput(input: HTMLInputElement) {
		input.focus();
	}

	async function finishLabel() {
		const group = document.activeElement?.matches('.vd__label-input') ? document.activeElement.closest('.vd__labels') : null;
		addingLabelFor = null;
		labelValue = '';
		await tick();
		group?.querySelector<HTMLButtonElement>('.vd__add button')?.focus();
	}

	let protectionBusy = $state<number | null>(null);
	let protectionRequest: symbol | undefined;
	// Keep the request alive across list refreshes for the same open file.
	const protectionFileId = $derived(open ? fileId : null);
	$effect(() => {
		void protectionFileId;
		protectionBusy = null;
		return () => { protectionRequest = undefined; };
	});
	type ProtectionReceipt = Awaited<ReturnType<typeof api.setVersionDeleteProtection>>;
	type ProtectionUpdate = { receipt?: ProtectionReceipt; uncertain?: boolean };
	let protectionUpdates = $state<Partial<Record<number, ProtectionUpdate>>>({});
	$effect(() => {
		void versions;
		void fileId;
		protectionUpdates = {};
	});

	function protectionFor(version: DriveVersion) {
		const update = protectionUpdates[version.id];
		return versionProtection(version, update?.receipt, !!versionsError || update?.uncertain);
	}

	async function toggleProtection(version: DriveVersion) {
		const target = fileId;
		const snapshot = versions;
		const state = protectionFor(version);
		if (!open || loading || !state.canToggle || protectionBusy !== null || !snapshot.includes(version)) return;
		const desired = !state.tagged;
		const request = Symbol();
		protectionRequest = request;
		protectionBusy = version.id;
		try {
			const receipt = await api.setVersionDeleteProtection(version.id, desired);
			if (target !== fileId || request !== protectionRequest) return;
			if (versions !== snapshot || receipt?.versionId !== version.id || receipt.deleteProtected !== desired
				|| !versionProtection(version, receipt).canToggle) {
				protectionUpdates[version.id] = { ...protectionUpdates[version.id], uncertain: true };
				reject('protection-' + version.id, null, 'drive.protection.changeUnconfirmed');
			} else {
				protectionUpdates[version.id] = { receipt };
				notice = { action: 'protection-' + version.id, message: 'drive.protection.saved' };
			}
			onLabelsChanged?.();
		} catch (error) {
			if (target !== fileId || request !== protectionRequest) return;
			protectionUpdates[version.id] = { ...protectionUpdates[version.id], uncertain: true };
			reject('protection-' + version.id, error, 'drive.protection.changeUnconfirmed');
			if (isUnauthorizedError(error)) onSessionExpired?.();
			else if (isAccessLostError(error)) onAccessLost?.(error);
			else onLabelsChanged?.();
		} finally {
			if (request === protectionRequest) {
				protectionRequest = undefined;
				protectionBusy = null;
			}
		}
	}

	async function submitLabel(versionId: number): Promise<void> {
		const generation = labelGeneration;
		const label = labelValue.trim();
		if (!label || labelBusy) return;
		labelBusy = true;
		try {
			await api.setLabel(versionId, label);
			if (generation !== labelGeneration) return;
			if (addingLabelFor === versionId) await finishLabel();
			if (generation !== labelGeneration) return;
			notice = { action: 'label', message: 'drive.office.labelSaved' };
			onLabelsChanged?.();
		} catch (e) {
			if (generation === labelGeneration) reject('label-' + versionId, e);
		} finally {
			if (generation === labelGeneration) labelBusy = false;
		}
	}

	async function removeVersionLabel(versionId: number, label: string, trigger: HTMLButtonElement): Promise<void> {
		if (labelBusy) return;
		const generation = labelGeneration;
		labelBusy = true;
		try {
			await api.removeLabel(versionId, label);
			if (generation !== labelGeneration) return;
			if (document.activeElement === trigger) {
				trigger.closest('.vd__labels')?.querySelector<HTMLButtonElement>('.vd__add button')?.focus();
			}
			notice = { action: 'label', message: 'drive.office.labelRemoved' };
			onLabelsChanged?.();
		} catch (e) {
			if (generation === labelGeneration) reject('label-' + versionId, e);
		} finally {
			if (generation === labelGeneration) labelBusy = false;
		}
	}

	// ── P4: compare (Task 13) ────────────────────────────────────────────────
	let currentVersion = $derived(versions.find((v) => v.id === node.headVersionId));
	let compareTargetId = $state<number | null>(null);
	const compareTarget = $derived(open && currentVersion && compareTargetId !== null && compareTargetId !== currentVersion.id
		? versions.find((v) => v.id === compareTargetId) : undefined);
	let previousHistoryKey: string | undefined;
	$effect.pre(() => {
		const key = JSON.stringify([spaceId, fileId, open]);
		const invalidComparison = compareTargetId !== null && !compareTarget;
		if (previousHistoryKey !== key) {
			previousHistoryKey = key;
			historyTab = 'current';
			compareTargetId = null;
		} else if (invalidComparison) {
			compareTargetId = null;
		}
	});

	// ── P4 Task 14: soft auto-checkout on edit-open + explicit check-out ────
	// Opening this drawer for an office-edit file type (with write access) IS
	// this app's "edit-open" moment — the webmail has no in-place office
	// editor, so version management here (upload-new-version / restore /
	// resolve) is the closest analog to "the user is working on this file".
	// Escalating to a hard lock is always an explicit "Check out" click.
	// untrack: openForEdit/close read+write driveLocks' OWN $state (nodeId/
	// mode/presence) — without untrack, those reads register as dependencies
	// of THIS effect (any $state read reachable synchronously from an effect
	// counts, even through a called function), so the effect's own write
	// re-triggers itself → effect_update_depth_exceeded. This effect must
	// depend only on node/canWrite, never on driveLocks' internals.
	// Keep the checkout through listing and head refreshes of the same file.
	const checkoutId = $derived(open && canWrite ? fileId : null);
	let checkoutBusy = $state(false);
	let lockRequestSeq = 0;
	$effect(() => {
		const id = checkoutId;
		lockRequestSeq++;
		checkoutBusy = false;
		if (id === null) return;
		untrack(() => void acquireLock(id, false));
		return () => {
			lockRequestSeq++;
			untrack(() => driveLocks.close());
		};
	});

	async function acquireLock(id: number, hard: boolean) {
		if (checkoutBusy) return;
		// The same file can be reopened while a previous request settles.
		const req = ++lockRequestSeq;
		const current = () => req === lockRequestSeq && id === checkoutId;
		checkoutBusy = true;
		try {
			// Check-in releases the store's file identity as well as the lock.
			if (hard && driveLocks.nodeId !== null) await driveLocks.checkOut();
			else await driveLocks.openForEdit(id, {
				name: node.name, versionId: node.headVersionId ?? null, branchId: null,
				...(hard && { hardRequired: true }),
			});
			if (!current()) return;
			if (hard && driveLocks.presence) notice = { action: 'lock', message: 'drive.errors.BZ145', urgent: true };
			else if (notice?.action === 'lock') notice = undefined;
		} catch (error) {
			if (current()) reject('lock', error);
		} finally {
			if (current()) checkoutBusy = false;
		}
	}

	// ── P4 Task 14 / P6 Task 12 / Task 13: watch toggle ───────────────────────
	// `watching` reads the shared driveWatches store (§5.6) so a toggle from
	// this drawer, the FileList quick-toggle, or the SubscriptionsSheet all
	// stay in sync — no more private per-component cache.
	let watching = $derived(driveWatches.isWatched(node.id));
	let watchRequestSeq = 0;
	let previousWatchKey: string | undefined;
	$effect(() => {
		const key = JSON.stringify([spaceId, fileId, open]);
		if (previousWatchKey === key) return;
		previousWatchKey = key;
		watchRequestSeq++;
	});
	$effect(() => {
		void driveWatches.load();
	});
	async function toggleWatch() {
		const request = ++watchRequestSeq;
		try {
			await driveWatches.toggle(node.id);
		} catch (e) {
			if (request === watchRequestSeq) reject('watch', e);
		}
	}
</script>

<Drawer
	{open}
	{mode}
	title={node.name}
	class="version-drawer"
	ariaLabel={family ? t('drive.version.timeline') + ' · ' + context : t('drive.version.timeline')}
	size="compact"
	{onClose}
>
	{#snippet headerActions()}
		{#if canWrite}
			<Button
				variant="ghost" size="sm"
				aria-disabled={checkoutBusy}
				aria-describedby={description('lock')}
				onclick={() => {
					if (checkoutBusy) return;
					if (driveLocks.mode === 'hard') driveLocks.close();
					else void acquireLock(fileId, true);
				}}
			>{t(driveLocks.mode === 'hard' ? 'drive.lock.checkIn' : 'drive.lock.checkOut')}</Button>
		{/if}
		{#if onOpenBranches}
			<IconButton label={t('drive.branch.panel')} size="sm" onclick={onOpenBranches}>
				<Icon name="GitBranch" size={16} />
			</IconButton>
		{/if}
		<IconButton
			label={watching ? t('drive.watch.watching') : t('drive.watch.watch')}
			size="sm"
			active={watching}
			aria-pressed={watching}
			aria-describedby={description('watch')}
			onclick={toggleWatch}
		>
			<Icon name={watching ? 'BellRing' : 'Bell'} size={16} />
		</IconButton>
	{/snippet}

	{#key node.id}
		<h2 class="vd__context" tabindex="-1" use:enterDrawer id={uid} aria-describedby={family ? uid + '-hint' : undefined}>{context}</h2>
	{/key}
	{#if family}
		<p class="vd__hint" id={uid + '-hint'}>
			{#if !canWrite}{t('drive.history.current.viewOnly')} · {/if}
			{t('drive.office.keyboard')}
		</p>
	{/if}
	{#if node.lock}
		<span class="vd__presence" id={uid + '-presence'}>
			<Icon name="Lock" size={12} />
			{t('drive.lock.editingSince', { name: node.lock.holderName, time: formatDateTime(node.lock.acquiredAt) })}
		</span>
	{/if}

	{#if canWrite}
		<div class="vd__upload" role="group" aria-labelledby={uid}>
			<input
				bind:this={fileInput}
				type="file"
				class="vd__file-input"
				onchange={handleFileChange}
				aria-hidden="true"
				tabindex="-1"
			/>
			{#if officeChoices.length}
				<span class:sr-only={!!node.headVersionId} id={uid + '-online'}>
					{t(node.headVersionId ? 'drive.office.online' : 'drive.office.noVersion')}
				</span>
			{/if}
			{#if localOfficeChoices.length}<span class="sr-only" id={uid + "-local"}>{t('drive.office.local')}</span>{/if}
			{#each officeChoices as choice (choice.providerId)}
				<Button variant="secondary" size="sm" onclick={() => openOnline(choice)} aria-disabled={officeLoading || !node.headVersionId} aria-describedby={description('online-' + choice.providerId, 'online')}>
					{t('drive.office.edit_online', { provider: choice.providerId })}
				</Button>
			{/each}
			{#each localOfficeChoices as app (app.id)}
				<Button variant="secondary" size="sm" onclick={() => openLocal(app.id)} aria-disabled={officeLoading} aria-describedby={description('local-' + app.id, 'local')}>
					{t('drive.office.open_local', { app: app.label })}
				</Button>
			{/each}
			{#if classification === 'gxp'}
				<span class="sr-only" id={uid + '-note'}>{t('drive.version.changeNotePrompt')}</span>
			{/if}
			<Button variant="secondary" size="sm" onclick={(event) => pickFile(event.currentTarget)} aria-disabled={versionStatus?.saving} aria-describedby={description('save', classification === 'gxp' ? 'note' : undefined)}>
				{family ? t('drive.office.upload') : t('drive.upload.drop')}
			</Button>
		</div>
	{/if}
	{#if launchError}
		<div class="vd__error" id={uid + '-launch-error'} role="alert">{t(launchError.message)}</div>
	{/if}
	<div id={uid + '-notice'}>
		<div role="status" aria-live="polite" aria-atomic="true">{!notice?.urgent && !notice?.saving ? message : ''}</div>
		{#if notice?.urgent}
			<div class="vd__error" role="alert">{message}</div>
		{:else if notice?.saving}
			{message}
		{/if}
	</div>

	{#if loading}
		<div class="vd__loading"><Spinner /></div>
	{:else}
		{#if versionsError}
			<div class="vd__versions-error" role="alert">
				<p class="vd__error" id={uid + '-load'}>{versionsError}</p>
				{#if onRetryVersions}
					<Button variant="secondary" size="sm" aria-describedby={uid + '-load'} onclick={onRetryVersions}>{t('common.retry')}</Button>
				{/if}
			</div>
		{/if}

		{#if historyStatus === 'ready'}
			{#snippet historyPagination()}
				{#if historyHasMore}
					<Button variant="ghost" size="sm" onclick={loadMoreHistory} disabled={historyLoadingMore}>
						{historyLoadingMore ? t('drive.history.loadingMore') : t('drive.history.loadMore')}
					</Button>
				{/if}
				{#if historyError}
					<p class="vd__history-error" role="alert">{historyError}</p>
				{/if}
			{/snippet}
			<Tabs
				items={historyTabs}
				active={historyTab}
				onChange={(id) => (historyTab = id as HistoryTab)}
			/>

			{#if historyTab === 'current'}
				<section class="vd__current" aria-label={t('drive.history.current.label')}>
					<h3 class="vd__section-title">{t('drive.history.current.heading')}</h3>
					<dl class="vd__facts">
						<div>
							<dt>{t('drive.history.current.version')}</dt>
							<dd>{currentVersion ? t('drive.office.version', { id: currentVersion.id }) : t('drive.history.current.none')}</dd>
						</div>
						<div>
							<dt>{t('drive.history.current.saved')}</dt>
							<dd>{currentVersion ? formatDateTime(currentVersion.createdAt) : t('drive.history.current.none')}</dd>
						</div>
						<div>
							<dt>{t('drive.history.current.classification')}</dt>
							<dd>{t(`drive.space.classification.${classification}`)}</dd>
						</div>
						<div>
							<dt>{t('drive.history.current.access')}</dt>
							<dd>{canWrite ? t('drive.history.current.canEdit') : t('drive.history.current.viewOnly')}</dd>
						</div>
					</dl>
				</section>
			{:else if historyTab === 'timeline'}
				<section class="vd__history" aria-label={t('drive.history.timeline.label')}>
					{#if historyCoverage}
						<div
							class:vd__coverage--warning={freshnessLevel(historyCoverage.freshnessSeconds) === 'warning'}
							class:vd__coverage--stale={freshnessLevel(historyCoverage.freshnessSeconds) === 'stale'}
							class="vd__coverage"
						>
							<strong>{historyFreshnessLabel()}</strong>
							<span>{historyCoverageLabel()}</span>
							{#if historyCoverage.omissions.length > 0}
								<span>{t('drive.history.coverage.omissionHint')}</span>
							{/if}
						</div>
					{/if}

					{#if historyItems.length === 0}
						<p class="vd__history-empty">{t('drive.history.empty')}</p>
					{:else}
						<ol class="vd__history-list" aria-label={t('drive.history.timeline.label')}>
							{#each historyItems as item (historyKey(item))}
								<li class="vd__history-row">
									<div class="vd__history-row-head">
										<strong>{historyKindLabel(item.kind)}</strong>
										<time datetime={item.occurredAt}>{formatDateTime(item.occurredAt)}</time>
									</div>
									<div class="vd__history-row-meta">
										<span>{historySourceLabel(item.source)}</span>
										{#if item.source !== 'change'}<span>{historyActor(item)}</span>{/if}
										{#if item.details?.versionId != null || item.details?.resultVersionId != null}
											<span>{t('drive.office.version', { id: String(item.details.versionId ?? item.details.resultVersionId) })}</span>
										{/if}
										{#if item.details?.parentVersionId != null}
											<span>{t('drive.history.baseVersion', { id: String(item.details.parentVersionId) })}</span>
										{/if}
										{#if item.details?.deviceLabel}<span>{item.details.deviceLabel}</span>{/if}
										{#if historyDetailsSummary(item.details)}
											<span>{historyDetailsSummary(item.details)}</span>
										{/if}
									</div>
								</li>
							{/each}
						</ol>
					{/if}

					{@render historyPagination()}
				</section>
			{:else}
				<section class="vd__details" aria-label={t('drive.history.details.label')}>
					<dl class="vd__facts">
						<div>
							<dt>{t('drive.history.details.generatedAt')}</dt>
							<dd>{historyGeneratedAt ? formatDateTime(historyGeneratedAt) : t('drive.history.current.none')}</dd>
						</div>
						<div>
							<dt>{t('drive.history.details.mode')}</dt>
							<dd>{historyCoverage?.mode ?? t('drive.history.current.none')}</dd>
						</div>
						<div>
							<dt>{t('drive.history.details.sources')}</dt>
							<dd>{historyCoverage?.coveredSources.map(historySourceLabel).join(', ') || t('drive.history.current.none')}</dd>
						</div>
						<div>
							<dt>{t('drive.history.details.omissions')}</dt>
							<dd>{historyCoverage?.omissions.join(', ') || t('drive.history.details.none')}</dd>
						</div>
					</dl>
					{#if historyItems.length > 0}
						<h3 class="vd__section-title">{t('drive.history.details.events')}</h3>
						<ul class="vd__details-list">
							{#each historyItems as item (historyKey(item))}
								<li class="vd__details-row">
									<div class="vd__history-row-head">
										<strong>{historyKindLabel(item.kind)}</strong>
										<time datetime={item.occurredAt}>{formatDateTime(item.occurredAt)}</time>
									</div>
									<dl class="vd__details-fields">
										<div><dt>{t('drive.history.details.source')}</dt><dd>{historySourceLabel(item.source)}</dd></div>
										<div><dt>{t('drive.history.details.sourceId')}</dt><dd>{item.sourceId}</dd></div>
										<div><dt>{t('drive.history.details.sourceRank')}</dt><dd>{item.sourceRank}</dd></div>
									</dl>
									<pre class="vd__details-json">{historyDetailsJson(item.details)}</pre>
								</li>
							{/each}
						</ul>
					{/if}
					{@render historyPagination()}
				</section>
			{/if}
		{:else if historyStatus === 'error'}
			<div class="vd__history-error" role="alert">
				<span id={uid + '-history'}>{historyError}</span>
				<Button variant="ghost" size="sm" aria-describedby={uid + '-history'} onclick={retryHistory}>{t('drive.history.retry')}</Button>
			</div>
		{/if}

		{#if historyStatus !== 'ready' || historyTab !== 'details'}
		{#each lanes as lane (lane.branchId ?? 'main')}
			<section class="vd__lane" aria-label={lane.label}>
				<h3 class="vd__lane-title">
					<span>{lane.label}</span>
					{#if lane.status}
						<span> · {t(`drive.branch.status.${lane.status}`)}</span>
					{/if}
				</h3>
				<ol class="vd__list">
					{#each lane.versions as version (version.id)}
						{@const isCurrent = version.id === node.headVersionId}
						{@const protection = protectionFor(version)}
						<li class="vd__row" aria-current={isCurrent ? 'true' : undefined} aria-label={t('drive.office.version', { id: String(version.id) })}>
							<div class="vd__row-head">
								<strong>{t('drive.office.version', { id: String(version.id) })}</strong>
								{#if isCurrent}
									<Badge variant="accent" label={t('drive.version.current')} />
								{/if}
								{#if version.conflictOf != null}
									<Badge variant="warning" label={t('drive.version.conflict')} />
								{/if}
								<time class="vd__meta" datetime={version.createdAt}>{formatDateTime(version.createdAt)}</time>
							</div>
							<div class="vd__row-body">
								<span>{version.authorName?.trim() || t('drive.history.unknownAuthor')}</span>
								{#if version.deviceLabel}<span>{version.deviceLabel}</span>{/if}
								{#if version.parentVersionId != null}
									<span>{t('drive.history.baseVersion', { id: String(version.parentVersionId) })}</span>
								{/if}
								<span class="vd__size">{formatBytes(version.size)}</span>
								{#if version.note}<span class="vd__note">{version.note}</span>{/if}
							</div>
							<div class="vd__labels" data-version-protection={version.id}>
								<VersionProtection {protection} id={uid + '-protection-' + version.id} />
								{#if protection.canToggle}
									{@const action = t(protection.tagged ? 'drive.protection.remove' : 'drive.protection.add')}
									<Button variant="secondary" size="sm" data-toggle-protection={version.id}
										disabled={protectionBusy !== null}
										aria-busy={protectionBusy === version.id}
										aria-label={action + ' · ' + t('drive.office.version', { id: String(version.id) })}
										aria-describedby={description('protection-' + version.id, 'protection-' + version.id)}
										onclick={() => toggleProtection(version)}
									>{action}</Button>
								{/if}
							</div>
							{#if version.labels.length > 0 || canWrite}
								<div class="vd__labels">
									{#each version.labels as label (label)}
										<span class="vd__label-chip">
											{label}
											{#if canWrite}
												<button
													type="button"
													class="vd__label-remove"
													aria-disabled={labelBusy}
													aria-label={t('drive.label.remove', { label })}
													aria-describedby={description('label-' + version.id)}
													onclick={(event) => removeVersionLabel(version.id, label, event.currentTarget)}
												>
													<Icon name="X" size={10} />
												</button>
											{/if}
										</span>
									{/each}
									{#if canWrite}
										{#if addingLabelFor === version.id}
											<input
												class="vd__label-input"
												readonly={labelBusy}
												use:focusInput
												aria-label={t('drive.label.add') + ' · ' + t('drive.office.version', { id: String(version.id) })}
												aria-describedby={description('label-' + version.id, 'label-help')}
												bind:value={labelValue}
												placeholder={t('drive.label.placeholder')}
												onblur={() => {
													if (!labelValue.trim()) addingLabelFor = null;
												}}
												onkeydown={(e) => {
													if (e.isComposing) {
														e.stopPropagation();
														return;
													}
													if (e.key === 'Enter') void submitLabel(version.id);
													if (e.key === 'Escape') {
														e.preventDefault();
														e.stopPropagation();
														void finishLabel();
													}
												}}
											/>
											<span class="vd__hint" id={uid + '-label-help'}>{t('drive.office.labelKeys')}</span>
										{:else}
											<span class="vd__add">
												<IconButton
													label={t('drive.label.add')}
													size="sm"
													onclick={() => {
														addingLabelFor = version.id;
														labelValue = '';
													}}
												>
													<Icon name="Plus" size={12} />
												</IconButton>
											</span>
										{/if}
									{/if}
								</div>
							{/if}
							<div class="vd__row-actions">
								{#if classification === 'regular'}
									<a class="vd__download" href={contentUrl(version.id)} download={node.name}>
										<Icon name="Download" size={14} />
										{t('drive.version.download')}
									</a>
								{:else}
									<Tooltip text={t('drive.version.viewerOnly')}>
										<Button variant="ghost" size="sm" onclick={() => onView(version)}>
											<Icon name="Eye" size={14} />
											{t('drive.version.view')}
										</Button>
									</Tooltip>
									<ExportRequestButton versionId={version.id} action="download" {classification} />
									<ExportRequestButton versionId={version.id} action="print" {classification} />
								{/if}
								{#if !isCurrent && currentVersion}
									<Button variant="ghost" size="sm" onclick={() => (compareTargetId = version.id)}>
										{t('drive.compare.action')}
									</Button>
								{/if}
								{#if canWrite && !isCurrent}
									<Button variant="ghost" size="sm" aria-describedby={description('save')} aria-disabled={versionStatus?.saving} onclick={() => !versionStatus?.saving && onRestoreAsNew(version)}>
										{t('drive.version.restoreAsNew')}
									</Button>
								{/if}
							</div>
						</li>
					{/each}
				</ol>
			</section>
		{/each}
		{/if}
	{/if}
</Drawer>

{#if compareTarget && currentVersion}
	<Dialog open={true} title={t('drive.compare.title')} onClose={() => (compareTargetId = null)} wide>
		<svelte:boundary>
			<CompareView left={compareTarget} right={currentVersion} fileName={node.name} {classification} {onSessionExpired} />
			{#snippet failed(error, reset)}
				<ErrorFallback
					{error}
					onRetry={reset}
					title={t('errors.viewer.title')}
					description={t('errors.viewer.body')}
				/>
			{/snippet}
		</svelte:boundary>
	</Dialog>
{/if}

<style>
	.vd__context {
		font-size: var(--text-sm);
		margin: var(--space-1) 0;
		overflow-wrap: anywhere;
	}
	.vd__hint {
		margin: 0 0 var(--space-2);
		color: var(--text-caption);
		font-size: var(--text-sm);
	}
	:global(.version-drawer .sj-drawer__head-actions) {
		flex-shrink: 1;
		justify-content: flex-end;
	}
	:global(.version-drawer .sj-drawer__title) {
		flex-shrink: 2;
	}
	:global(.version-drawer .sj-drawer__head-actions),
	.vd__history-error,
	.vd__row-head,
	.vd__row-actions,
	.vd__history-row-head,
	.vd__upload {
		flex-wrap: wrap;
		min-width: 0;
	}
	:global(.version-drawer .sj-btn) {
		height: auto;
		min-height: var(--control-height-sm);
		max-width: 100%;
		white-space: normal;
		overflow-wrap: anywhere;
	}
	:global(.version-drawer:focus-visible) {
		outline: var(--space-0-5) solid var(--accent);
		outline-offset: calc(-1 * var(--space-0-5));
	}
	:global(.version-drawer :focus-visible) {
		outline: var(--space-0-5) solid transparent;
		box-shadow: var(--focus-ring);
		outline-offset: var(--space-0-5);
	}

	@media (max-width: 767px), (pointer: coarse) {
		:global(.version-drawer .sj-btn) {
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: active) {
		:global(.version-drawer:focus-visible),
		:global(.version-drawer :focus-visible) {
			outline: var(--space-0-5) solid Highlight;
		}
		.vd__error {
			border: 1px solid CanvasText;
		}
		.vd__row, .vd__label-input, .vd__upload {
			border-color: CanvasText;
		}
		.vd__row[aria-current="true"] {
			forced-color-adjust: auto;
			background-color: Canvas;
			color: CanvasText;
			border: var(--space-0-5) solid Highlight;
		}
		.vd__label-remove {
			color: ButtonText;
		}
	}
	.vd__presence {
		display: inline-flex;
		align-items: center;
		gap: var(--space-1);
		font-size: var(--text-sm);
		color: var(--text-caption);
		width: 100%;
		padding-bottom: var(--space-2);
	}
	.vd__upload {
		display: flex;
		gap: var(--space-2);
		padding: var(--space-2) var(--space-3);
		border-bottom: 1px solid var(--border-subtle);
	}
	.vd__file-input {
		position: absolute;
		width: 1px;
		height: 1px;
		overflow: hidden;
		clip-path: inset(50%);
	}
	.vd__loading {
		display: flex;
		justify-content: center;
		padding: var(--space-6);
	}
	.vd__section-title {
		margin: 0;
		font-size: var(--text-sm);
		font-weight: 600;
	}
	.vd__current,
	.vd__history,
	.vd__details {
		padding: var(--space-3);
		border-bottom: 1px solid var(--border-subtle);
	}
	.vd__facts {
		display: grid;
		grid-template-columns: minmax(0, 1fr) minmax(0, 1fr);
		gap: var(--space-2) var(--space-3);
		margin: var(--space-3) 0 0;
	}
	.vd__facts > div,
	.vd__details-fields > div {
		min-width: 0;
	}
	.vd__facts dt,
	.vd__details-fields dt {
		font-size: var(--text-2xs);
		color: var(--text-caption);
		text-transform: uppercase;
		letter-spacing: 0.02em;
	}
	.vd__facts dd,
	.vd__details-fields dd {
		margin: var(--space-1) 0 0;
		font-size: var(--text-xs);
		color: var(--text-primary);
		overflow-wrap: anywhere;
	}
	.vd__coverage {
		display: flex;
		flex-direction: column;
		gap: 2px;
		margin-bottom: var(--space-3);
		padding: var(--space-2);
		border: 1px solid var(--border-subtle);
		border-radius: var(--radius-sm);
		font-size: var(--text-xs);
		background: var(--surface-sunken);
	}
	.vd__coverage--warning {
		border-color: var(--warning-border, var(--border-subtle));
		background: var(--warning-bg, var(--surface-sunken));
	}
	.vd__coverage--stale {
		border-color: var(--danger-border, var(--border-subtle));
		background: var(--danger-bg, var(--surface-sunken));
	}
	.vd__history-list,
	.vd__details-list {
		list-style: none;
		margin: 0;
		padding: 0;
		display: flex;
		flex-direction: column;
		gap: var(--space-2);
	}
	.vd__history-row,
	.vd__details-row {
		border: 1px solid var(--border-subtle);
		border-radius: var(--radius-sm);
		padding: var(--space-2);
	}
	.vd__history-row-head {
		display: flex;
		align-items: baseline;
		gap: var(--space-2);
	}
	.vd__history-row-head time {
		margin-left: auto;
		font-size: var(--text-xs);
		color: var(--text-caption);
		overflow-wrap: anywhere;
	}
	.vd__history-row-meta {
		display: flex;
		flex-wrap: wrap;
		gap: var(--space-2);
		margin-top: var(--space-1);
		font-size: var(--text-xs);
		color: var(--text-secondary);
	}
	.vd__history-row-meta span + span {
		padding-left: var(--space-2);
		border-left: 1px solid var(--border-subtle);
	}
	.vd__history-empty {
		margin: 0;
		font-size: var(--text-sm);
		color: var(--text-secondary);
	}
	.vd__history-error {
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-2);
		margin: var(--space-2) var(--space-3);
		padding: var(--space-2);
		font-size: var(--text-sm);
		color: var(--danger-fg);
		background: var(--danger-bg);
		border-radius: var(--radius-sm);
	}
	.vd__details-list {
		margin-top: var(--space-2);
	}
	.vd__details-fields {
		display: grid;
		grid-template-columns: repeat(3, minmax(0, 1fr));
		gap: var(--space-2);
		margin: var(--space-2) 0 0;
	}
	.vd__details-json {
		max-height: 180px;
		margin: var(--space-2) 0 0;
		padding: var(--space-2);
		overflow: auto;
		font: var(--text-xs) / 1.4 var(--font-mono);
		white-space: pre-wrap;
		overflow-wrap: anywhere;
		color: var(--text-secondary);
		background: var(--surface-sunken);
		border-radius: var(--radius-xs);
	}
	.vd__error {
		margin: var(--space-2) var(--space-3) 0;
		font-size: var(--text-sm);
		color: var(--danger-fg);
		background: var(--danger-bg);
		padding: var(--space-2);
		border-radius: var(--radius-sm);
	}
	.vd__lane-title {
		margin: 0;
		padding: var(--space-2) var(--space-3) 0;
		font-size: var(--text-xs);
		font-weight: 600;
		text-transform: uppercase;
		letter-spacing: 0.02em;
		color: var(--text-caption);
	}
	.vd__labels {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-1);
		margin-top: var(--space-1);
	}
	.vd__label-chip {
		display: inline-flex;
		max-width: 100%;
		overflow-wrap: anywhere;
		align-items: center;
		gap: 4px;
		font-size: var(--text-xs);
		background: var(--surface-sunken);
		border: 1px solid var(--border-subtle);
		border-radius: var(--radius-xs);
		padding: 1px 6px;
	}
	.vd__label-remove {
		display: inline-flex;
		border: none;
		background: none;
		padding: 0;
		color: var(--text-caption);
		cursor: pointer;
	}
	.vd__label-input {
		max-width: 100%;
		font-size: var(--text-sm);
		border: 1px solid var(--border-accent);
		border-radius: var(--radius-xs);
		padding: 1px 6px;
		background: var(--surface-card);
		color: var(--text-primary);
		min-width: 100px;
	}
	.vd__list {
		list-style: none;
		margin: 0;
		padding: var(--space-2);
		display: flex;
		flex-direction: column;
		gap: var(--space-2);
	}
	.vd__row {
		border: 1px solid var(--border-subtle);
		border-radius: var(--radius-sm);
		padding: var(--space-2);
	}
	.vd__row-head,
	.vd__row-body,
	.vd__row-actions {
		flex-wrap: wrap;
		overflow-wrap: anywhere;
	}
	.vd__row-head {
		display: flex;
		align-items: center;
		gap: var(--space-2);
	}
	.vd__meta {
		font-size: var(--text-xs);
		color: var(--text-caption);
		margin-left: auto;
	}
	.vd__row-body {
		display: flex;
		gap: var(--space-2);
		margin-top: var(--space-1);
		font-size: var(--text-xs);
		color: var(--text-secondary);
	}
	.vd__note {
		overflow-wrap: anywhere;
	}
	.vd__row-actions {
		display: flex;
		align-items: center;
		gap: var(--space-2);
		margin-top: var(--space-2);
	}
	.vd__download {
		display: inline-flex;
		align-items: center;
		gap: 4px;
		font-size: var(--text-xs);
		color: var(--link);
		text-decoration: none;
	}
	.vd__download:hover {
		text-decoration: underline;
	}
</style>
