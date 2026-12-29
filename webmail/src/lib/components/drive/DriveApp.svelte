<svelte:options runes={true} />

<script lang="ts">
	import { onMount, tick } from 'svelte';
	import { SvelteDate, SvelteMap, SvelteSet } from 'svelte/reactivity';
	import { derived } from 'svelte/store';
	import * as api from '$lib/drive/api';
	import {
		type DriveSpace,
		type DriveNode,
		type DriveVersion,
		type PutVersionResult,
		type DriveSearchItem,
	} from '$lib/drive/api';
	import { authenticated, authIdentity, impersonating, user } from '$lib/stores/auth';
	import { isGuestSession } from '$lib/stores/session';
	import { mailLoginGeneration, mailTeardownPending } from '$lib/offline/personalSession';
	import { Button, Dialog, Input, Select, Spinner, ListSkeleton, showToast } from '$lib/components/ui';
	import Icon from '$lib/components/Icon.svelte';
	import { t, formatDateTime } from '$lib/i18n';
	import { formatBytes } from '$lib/utils/display';
	import { driveErrorMessage, editorErrorKey, isAccessLostError, isUnauthorizedError, isUnknownOutcomeError } from '$lib/drive/errors';
	import SpaceList from './SpaceList.svelte';
	import DriveTree from './DriveTree.svelte';
	import FileList from './FileList.svelte';
	import VersionDrawer from './VersionDrawer.svelte';
	import BranchPanel from './BranchPanel.svelte';
	import ActivityFeed from './ActivityFeed.svelte';
	import FolderAdminsSheet from './FolderAdminsSheet.svelte';
	import MembersSheet from './MembersSheet.svelte';
	import UploadProgress from './UploadProgress.svelte';
	import SyncStatusPill from './SyncStatusPill.svelte';
	import SelectiveSyncSheet from './SelectiveSyncSheet.svelte';
	import SecureViewer from './SecureViewer.svelte';
	import ChangeNoteDialog from './ChangeNoteDialog.svelte';
	import SubscriptionsSheet from './SubscriptionsSheet.svelte';
	import NodeAccessDrawer from './NodeAccessDrawer.svelte';
	import DriveQuickView from './DriveQuickView.svelte';
	import ErrorFallback from '$lib/components/ErrorFallback.svelte';
	import { inAppRenderer } from '$lib/drive/opener.svelte';
	import { DriveSearchStore } from '$lib/drive/search.svelte';
	import { driveWatches } from '$lib/drive/watches.svelte';
	import { subscribeEvent } from '$lib/jmap/websocket';
	import { mirrorBridge } from '$lib/drive/mirrorBridge.svelte';
	import { VaultStore } from '$lib/drive/sync/vaultstore.js';
	import { getNative, hasCapability, isNative } from '$lib/native';
	import { getWebmailSyncCoordinator, subscribeMemberWsConnected } from '$lib/sync/webmail/runtime.svelte';
	import { createDriveOnlineSyncAdapter } from '$lib/sync/webmail/adapters/driveOnline';
	import { createDriveVaultSyncAdapter } from '$lib/sync/webmail/adapters/driveNative';
	import { uploadOrchestrator } from '$lib/drive/uploadOrchestrator.svelte';
	import { InitialUploads, type UploadLocation } from '$lib/drive/initialUploads';
	import { VersionSaveFlow, versionReceipt, type VersionStatus } from '$lib/drive/versionSave.svelte';

	const POLL_MS = 30_000; // §4.2 floor: SSE nudge is P2's sync engine

	let spaces = $state<DriveSpace[]>([]);
	let spacesLoading = $state(true);
	let selectedSpaceId = $state<number | null>(null);
	let selectedSpace = $derived(spaces.find((s) => s.id === selectedSpaceId) ?? null);
	let isManager = $derived(selectedSpace?.role === 'manager');
	let governanceEnabled = $derived(spaces.some((space) => space.accessGovernanceEnabled));
	let quickView = $state<'shared' | 'shares' | 'requests' | null>(null);
	let quickItems = $state<api.DriveQuickViewItem[]>([]);
	let quickGeneration = 0;
	let quickLoading = $state(false);
	let quickError = $state('');
	let virtualAnchor = $state<api.DriveQuickViewItem | null>(null);

	let currentFolderId = $state<number | null>(null);
	let currentFolderCapabilities = $state<api.DriveCapability[]>([]);
	let confirmedFolderTrail = $state<Array<{ id: number; name: string }>>([]);
	let sharedFolderName = $derived.by(() => {
		const anchor = virtualAnchor;
		if (anchor?.nodeKind !== 'folder' || Number(anchor.spaceId) !== selectedSpaceId) return;
		const id = Number(anchor.nodeId);
		return confirmedFolderTrail.find((entry) => entry.id === id)?.name;
	});
	let pendingFolderTarget = $state<{
		id: number | null;
		name: string;
		trail: Array<{ id: number; name: string }>;
	} | null>(null);
	let folderNavError = $state('');
	let folderAccessLost = $state(false);
	let canCreate = $derived(!folderAccessLost && !$isGuestSession && $user?.accountType !== 'guest' &&
		currentFolderCapabilities.includes('create_child'));
	let deletedView = $state(false);
	let listing = $state<DriveNode[]>([]);
	let listingLoading = $state(false);
	let sinceSeq = $state(0);

	let selectedFile = $state<DriveNode | null>(null);
	let branchDrawerOpen = $state(false);
	let accessNode = $state<DriveNode | null>(null);
	let selectedCanModify = $derived(selectedFile?.capabilities?.includes('modify_content') ?? false);
	let versions = $state<DriveVersion[]>([]);
	let versionsLoading = $state(false);
	let versionsError = $state('');
	let fileVersionGen = 0;

	let destroyTarget = $state<DriveNode | null>(null);
	let destroyBusy = $state(false);
	let destroyError = $state('');
	let trashedNoticeAction = $state(false);

	let previousBranchFileId: number | undefined;
	$effect(() => {
		const id = selectedFile?.id;
		if (previousBranchFileId === id) return;
		previousBranchFileId = id;
		branchDrawerOpen = false;
	});

	let showSyncSheet = $state(false);
	let showActivity = $state(false);
	let folderAdminsFor = $state<DriveNode | null>(null);

	let showMembers = $state(false);

	let showNewSpaceDialog = $state(false);
	let newSpaceName = $state('');
	let newSpaceClassification = $state<'regular' | 'secure' | 'gxp'>('regular');
	let creatingSpace = $state(false);
	let newSpaceError = $state('');

	let showNewFolderDialog = $state(false);
	let newFolderName = $state('');
	let creatingFolder = $state(false);
	let newFolderError = $state('');

	// ── P6 Task 13: name search ────────────────────────────────────────────
	let searchQuery = $state('');
	let searchScope = $state<'current' | 'all'>('current');
	const driveSearch = new DriveSearchStore();
	let activeSearchScopeLabel = $derived(
		searchScope === 'all'
			? t('drive.search.scope.all')
			: t('drive.search.scope.current', { name: selectedSpace?.name ?? '' }),
	);

	function runSearch() {
		driveSearch.query(searchQuery, { spaceId: searchScope === 'current' ? selectedSpaceId : null });
	}

	let accessGeneration = 0;
	function retireSpaceActions() {
		accessGeneration++;
		destroyTarget = null;
		destroyBusy = false;
		destroyError = '';
		creatingFolder = false;
		showNewFolderDialog = false;
		newFolderName = '';
		newFolderError = '';
	}

	function clearFolderAccess() {
		retireSpaceActions();
		inAppRenderer.close();
		pickedLocation = null;
		if (selectedSpaceId !== null) initialUploads.clear(selectedSpaceId);
		folderAccessLost = true;
		quickGeneration++;
		quickView = null;
		quickItems = [];
		virtualAnchor = null;
		searchQuery = '';
		driveSearch.clear();
		folderAdminsFor = null;
		void focusAccessError();
		fileTrigger = null;
		listingGen += 1;
		fileVersionGen += 1;
		listing = [];
		listingLoading = false;
		currentFolderCapabilities = [];
		confirmedFolderTrail = [];
		pendingFolderTarget = null;
		folderNavError = '';
		selectedFile = null;
		versions = [];
		versionsLoading = false;
		versionsError = '';
		accessNode = null;
		exitAsOf();
		bannerNotice = '';
	}

	function handleSessionExpired() {
		initialUploads.clear();
		clearFolderAccess();
		bannerError = t('drive.errors.sessionExpired');
	}

	async function readFolderAccess(spaceId: number, nodeId: number) {
		const detail = await api.getNodeAccess(nodeId);
		if (detail?.nodeId !== String(nodeId) || detail.spaceId !== String(spaceId) || detail.nodeKind !== 'folder') {
			throw new api.DriveError({ status: 404, code: 'BZ139', detail: 'notFound' });
		}
		return detail;
	}

	async function openSearchResult(item: DriveSearchItem) {
		fileTrigger = null;
		virtualAnchor = null;
		searchQuery = '';
		driveSearch.clear();
		if (selectedSpaceId !== item.spaceId) {
			selectedSpaceId = item.spaceId;
			listing = [];
			currentFolderId = null;
			currentFolderCapabilities = [];
			sinceSeq = 0;
			confirmedFolderTrail = [];
			pendingFolderTarget = null;
			folderNavError = '';
			accessNode = null;
		}
		listingGen += 1;
		const navListingGen = listingGen;
		const navSpaceId = item.spaceId;
		const navRevEpoch = spaceRevocationEpoch.get(navSpaceId) ?? 0;
		const isStale = () => selectedSpaceId !== navSpaceId ||
			listingGen !== navListingGen ||
			(spaceRevocationEpoch.get(navSpaceId) ?? 0) !== navRevEpoch;
		fileVersionGen += 1;
		selectedFile = null;
		versions = [];
		versionsError = '';
		listing = [];
		deletedView = false;
		exitAsOf();
		try {
			if (item.kind === 'folder') {
				await navigateToFolder(item.id, item.name, [{ id: item.id, name: item.name }]);
			} else {
				retireSpaceActions();
				listingLoading = true;
				const targetSpaceId = item.spaceId;
				const parentAccess = item.parentId === null ? null : await readFolderAccess(targetSpaceId, item.parentId);
				if (isStale()) return;
				const nextCaps = item.parentId === null
					? (spaces.find((s) => s.id === targetSpaceId)?.rootCapabilities ?? [])
					: (parentAccess?.capabilities ?? []);
				const nextListing = await api.tree(targetSpaceId, { parent: item.parentId, deleted: false });
				if (isStale()) return;
				currentFolderId = item.parentId;
				currentFolderCapabilities = nextCaps;
				confirmedFolderTrail = item.parentId === null
					? []
					: [{ id: item.parentId, name: parentAccess?.nodeName || String(item.parentId) }];
				pendingFolderTarget = null;
				folderNavError = '';
				listing = nextListing;
				folderAccessLost = false;
				const found = listing.find((n) => n.id === item.id);
				if (found) await selectFile(found);
				else accessNode = null;
			}
		} catch (e) {
			if (isStale()) return;
			if (isUnauthorizedError(e)) {
				handleSessionExpired();
				return;
			}
			const status = (e as { status?: unknown } | null)?.status;
			if (status === 403 || status === 404) {
				clearFolderAccess();
			}
			bannerError = driveErrorMessage(e);
		} finally {
			if (navListingGen === listingGen) listingLoading = false;
		}
	}

	// ── P6 Task 14: change-subscription manager ────────────────────────────
	let showSubscriptions = $state(false);

	// ── P6 Task 17: "space as of…" time-point view ──────────────────────────
	let showAsOfDialog = $state(false);
	let asOfInputValue = $state('');
	let asOfMode = $state(false);
	let asOfAt = $state<string | null>(null);
	let asOfItems = $state<api.DriveAsOfItem[]>([]);
	let asOfGeneration = 0;
	let asOfLoading = $state(false);

	async function applyAsOf(at: string) {
		if (selectedSpaceId === null || !at) return;
		const generation = ++asOfGeneration;
		showAsOfDialog = false;
		asOfLoading = true;
		try {
			const iso = new SvelteDate(at).toISOString();
			const res = await api.spaceAsOf(selectedSpaceId, iso);
			if (generation !== asOfGeneration) return;
			asOfItems = res.items;
			asOfAt = iso;
			asOfMode = true;
			selectedFile = null;
			accessNode = null;
		} catch (e) {
			if (generation !== asOfGeneration) return;
			if (isUnauthorizedError(e)) return handleSessionExpired();
			if (isAccessLostError(e)) exitAsOf();
			bannerError = driveErrorMessage(e);
		} finally {
			if (generation === asOfGeneration) asOfLoading = false;
		}
	}

	function exitAsOf() {
		asOfGeneration++;
		asOfLoading = false;
		asOfMode = false;
		asOfAt = null;
		asOfItems = [];
	}

	let asOfRestoring = $state(false);

	async function restoreAsOfVersion(item: api.DriveAsOfItem) {
		if (item.versionId === null || !selectedSpace || asOfRestoring) return;
		const login = loginGeneration;
		const spaceId = selectedSpace.id;
		const generation = asOfGeneration;
		const current = () => spaceId === selectedSpaceId && generation === asOfGeneration;
		asOfRestoring = true;
		bannerError = '';
		bannerNotice = '';
		trashedNoticeAction = false;
		try {
			const result = await api.restoreVersion(item.id, item.versionId, {
				baseVersionId: listing.find(row => row.id === item.id)?.headVersionId,
				note: t('drive.version.restoreAsNew'),
			});
			if (!current()) return;
			const receipt = versionReceipt(result, 'drive.version.restored');
			bannerNotice = t(receipt.message);
			if (result.wormPending) bannerNotice = [bannerNotice, t('drive.version.wormPendingBanner')].filter(Boolean).join(' ');
			exitAsOf();
			await loadListing();
		} catch (e) {
			if (!current()) return;
			if (isUnauthorizedError(e)) return handleSessionExpired();
			if (isAccessLostError(e) || isUnknownOutcomeError(e)) {
				exitAsOf();
				bannerError = t(isUnknownOutcomeError(e) ? 'drive.errors.unknownOutcome' : editorErrorKey(e));
				await loadListing();
			} else {
				bannerError = driveErrorMessage(e);
			}
		} finally {
			if (login === loginGeneration) asOfRestoring = false;
		}
	}

	let bannerError = $state('');
	// P5: a passive (never-error) notice — e.g. "version saved; storage lock
	// in progress" when a gxp save returns wormPending:true.
	let bannerNotice = $state('');
	let uploadInput = $state<HTMLInputElement | null>(null);

	function surfaceWormPending(result: PutVersionResult) {
		if (!result.wormPending) return;
		trashedNoticeAction = false;
		bannerNotice = t('drive.version.wormPendingBanner');
	}

	// ── P5 Task 11 / P4 Task 14: version-save flow ───────────────────────────
	// The gxp change-control note gate (spec §2.1: a gxp space requires a
	// change note on every save) and the save-as-branch offer on a BZ149 hard
	// lock — see versionSave.svelte.ts for the state machine. DriveApp keeps
	// the dialog markup and this glue: which space/file is selected, the tree
	// reload, and the shared version/banner state.
	let versionStatus = $state<VersionStatus>();
	let fileTrigger: HTMLButtonElement | null = null;
	let closedEntry = $state('');
	let errorBanner = $state<HTMLDivElement>();
	const errorId = $props.id();
	const versionSave = new VersionSaveFlow({
		getSpaceId: () => selectedSpaceId,
		getSelectedFile: () => selectedFile,
		isGxpSpace: () => selectedSpace?.classification === 'gxp',
		startNewUpload: (file, note) => {
			if (pickedLocation) initialUploads.start(pickedLocation, file, note);
		},
		onHeadChanged: (head) => {
			invalidateFileListing();
			if (selectedFile) selectedFile.headVersionId = head ?? undefined;
		},
		onSessionExpired: handleSessionExpired,
		onAccessLost: clearFileAccess,
		refreshSelectedFile,
		onWormPending: surfaceWormPending,
		onStatus: (status) => (versionStatus = status),
		onError: (message) => (versionStatus = { message, urgent: message !== 'drive.office.conflict' }),
	});

	let loginGeneration = 0;
	async function loadSpaces() {
		const login = loginGeneration;
		spacesLoading = true;
		try {
			const fresh = await api.listSpaces();
			if (login !== loginGeneration) return;
			spaces = fresh;
			if (selectedSpaceId === null && spaces.length > 0) {
				selectSpace(spaces[0].id);
			} else if (currentFolderId === null && !virtualAnchor) {
				currentFolderCapabilities = selectedSpace?.rootCapabilities ?? [];
			}
		} catch (e) {
			if (login === loginGeneration) bannerError = driveErrorMessage(e);
		} finally {
			if (login === loginGeneration) spacesLoading = false;
		}
	}

	function leaveSpace() {
		clearFolderAccess();
		spaces = spaces.filter(space => space.id !== selectedSpaceId);
		selectedSpaceId = null;
		void loadSpaces();
	}

	function selectSpace(id: number) {
		retireSpaceActions();
		quickGeneration++;
		fileTrigger = null;
		fileVersionGen += 1;
		quickView = null;
		virtualAnchor = null;
		selectedSpaceId = id;
		listing = [];
		currentFolderId = null;
		currentFolderCapabilities = spaces.find((space) => space.id === id)?.rootCapabilities ?? [];
		confirmedFolderTrail = [];
		pendingFolderTarget = null;
		folderNavError = '';
		deletedView = false;
		selectedFile = null;
		versions = [];
		versionsLoading = false;
		versionsError = '';
		accessNode = null;
		trashedNoticeAction = false;
		searchQuery = '';
		driveSearch.clear();
		sinceSeq = spaces.find((space) => space.id === id)?.changeSeq ?? 0;
		exitAsOf();
		void loadListing();
	}

	async function loadQuickView() {
		if (!quickView) return;
		const generation = ++quickGeneration;
		quickLoading = true;
		quickItems = [];
		quickError = '';
		try {
			const items = await api.listDriveQuickView(quickView);
			if (generation === quickGeneration) quickItems = items;
		} catch (e) {
			if (generation === quickGeneration) quickError = driveErrorMessage(e);
		} finally {
			if (generation === quickGeneration) quickLoading = false;
		}
	}

	function selectQuickView(view: 'shared' | 'shares' | 'requests') {
		retireSpaceActions();
		fileTrigger = null;
		listingGen++;
		exitAsOf();
		searchQuery = '';
		driveSearch.clear();
		quickView = view;
		virtualAnchor = null;
		selectedFile = null;
		accessNode = null;
		void loadQuickView();
	}

	async function openQuickItem(item: api.DriveQuickViewItem) {
		const nodeId = Number(item.nodeId);
		const spaceId = Number(item.spaceId);
		if (!Number.isSafeInteger(nodeId) || nodeId <= 0 || String(nodeId) !== item.nodeId ||
			!Number.isSafeInteger(spaceId) || spaceId <= 0 || String(spaceId) !== item.spaceId) {
			quickError = t('drive.quick.invalidItem');
			return;
		}
		fileTrigger = null;
		const generation = ++listingGen;
		const stale = () => generation !== listingGen || selectedSpaceId !== spaceId || virtualAnchor?.nodeId !== item.nodeId;
		selectedSpaceId = spaceId;
		sinceSeq = spaces.find(space => space.id === spaceId)?.changeSeq ?? 0;
		quickView = null;
		listing = [];
		listingLoading = false;
		currentFolderId = null;
		currentFolderCapabilities = [];
		confirmedFolderTrail = [];
		pendingFolderTarget = null;
		folderNavError = '';
		virtualAnchor = item;
		selectedFile = null;
		accessNode = null;
		deletedView = false;
		try {
			if (item.nodeKind === 'folder') {
				const detail = await readFolderAccess(spaceId, nodeId);
				if (stale()) return;
				currentFolderId = nodeId;
				confirmedFolderTrail = [{ id: nodeId, name: detail.nodeName || item.name }];
				currentFolderCapabilities = detail.capabilities;
				await loadListing();
			} else {
				const meta = await sharedFileMeta(nodeId, spaceId);
				if (stale()) return;
				await selectFile({
					id: nodeId, parentId: meta.parentId, kind: 'file', name: meta.name,
					headVersionId: meta.headVersionId ?? undefined, branchCount: meta.branchCount,
					lock: null, capabilities: meta.capabilities, traverseOnly: meta.traverseOnly,
				});
			}
		} catch (e) {
			if (stale()) return;
			if (isUnauthorizedError(e)) return handleSessionExpired();
			quickView = item.kind === 'share' ? 'shares' : item.kind === 'request' ? 'requests' : 'shared';
			virtualAnchor = null;
			quickError = driveErrorMessage(e);
		}
	}

	// A shared file may be visible without permission to list its parent.
	async function sharedFileMeta(nodeId: number, spaceId: number) {
		const rows = await api.getNodesMeta([nodeId]);
		const meta = rows.find(row => row.nodeId === nodeId && row.spaceId === spaceId && row.kind === 'file');
		if (!meta) throw new api.DriveError({ status: 404, code: 'BZ139', detail: 'notFound' });
		return meta;
	}

	let listingGen = 0;
	let folderNavigationGen: number | undefined;
	const spaceRevocationEpoch = new SvelteMap<number, number>();

	function invalidateFileListing() {
		// A pending navigation owns the listing for its destination folder.
		if (folderNavigationGen === listingGen) return;
		listingGen++;
		listingLoading = false;
	}

	function bumpSpaceRevocationEpoch(spaceId: number): void {
		initialUploads.clear(spaceId);
		listingGen += 1;
		spaceRevocationEpoch.set(spaceId, (spaceRevocationEpoch.get(spaceId) ?? 0) + 1);
	}

	function replaceListing(nodes: DriveNode[]) {
		folderAccessLost = false;
		listing = nodes;
		const target = destroyTarget;
		if (target && !nodes.some(node => node.id === target.id && node.kind === target.kind &&
			node.name === target.name && node.capabilities?.includes('delete'))) {
			destroyTarget = null;
			destroyBusy = false;
			destroyError = '';
		}
		if (accessNode && !nodes.some(node => node.id === accessNode?.id)) accessNode = null;
		if (!selectedFile) return;
		const fresh = nodes.find(node => node.id === selectedFile?.id);
		// Shared files can live outside the current folder.
		if (fresh) selectedFile = fresh;
		else if (virtualAnchor?.nodeKind !== 'file') void closeVersionDrawer();
	}

	async function loadListing(opts?: {
		background?: boolean;
		signal?: AbortSignal;
		fence?: { isCommitAllowed(): boolean };
	}) {
		const targetSpaceId = selectedSpaceId;
		if (targetSpaceId === null) return;
		const gen = ++listingGen;
		const revEpoch = spaceRevocationEpoch.get(targetSpaceId) ?? 0;
		const isStale = (): boolean =>
			gen !== listingGen ||
			selectedSpaceId !== targetSpaceId ||
			(spaceRevocationEpoch.get(targetSpaceId) ?? 0) !== revEpoch ||
			Boolean(opts?.signal?.aborted) ||
			(opts?.fence !== undefined && !opts.fence.isCommitAllowed());
		if (!opts?.background) listingLoading = true;
		try {
			const nextListing = await api.tree(targetSpaceId, { parent: currentFolderId, deleted: deletedView });
			if (isStale()) return;
			replaceListing(nextListing);
		} catch (e) {
			if (isStale()) return;
			const status = (e as { status?: unknown } | null)?.status;
			if (status === 401) {
				handleSessionExpired();
				return;
			}
			if (status === 403 || status === 404) {
				clearFolderAccess();
			}
			bannerError = driveErrorMessage(e);
		} finally {
			if (gen === listingGen) listingLoading = false;
		}
	}

	async function navigateToFolder(
		id: number | null,
		name: string,
		targetTrail: Array<{ id: number; name: string }>,
		knownCaps?: api.DriveCapability[],
	) {
		fileTrigger = null;
		const targetSpaceId = selectedSpaceId;
		if (targetSpaceId === null) return;
		retireSpaceActions();
		const gen = ++listingGen;
		if (id !== currentFolderId) folderNavigationGen = gen;
		const revEpoch = spaceRevocationEpoch.get(targetSpaceId) ?? 0;
		const isStale = (): boolean =>
			gen !== listingGen ||
			selectedSpaceId !== targetSpaceId ||
			(spaceRevocationEpoch.get(targetSpaceId) ?? 0) !== revEpoch;
		listingLoading = true;
		folderNavError = '';
		let resolvedName = name;
		let resolvedTrail = targetTrail;
		try {
			let nextCaps: api.DriveCapability[];
			if (id === null) {
				nextCaps = selectedSpace?.rootCapabilities ?? [];
			} else if (knownCaps) {
				nextCaps = knownCaps;
			} else {
				try {
					const nodeAccess = await readFolderAccess(targetSpaceId, id);
					if (isStale()) return;
					nextCaps = nodeAccess.capabilities;
					if (nodeAccess.nodeName) {
						resolvedName = nodeAccess.nodeName;
						resolvedTrail = targetTrail.map((entry) =>
							entry.id === id ? { ...entry, name: resolvedName } : entry
						);
					}
				} catch (capErr) {
					if (isStale()) return;
					const capStatus = (capErr as { status?: unknown } | null)?.status;
					if (capStatus === 401) {
						handleSessionExpired();
						return;
					}
					if (capStatus === 403 || capStatus === 404) {
						clearFolderAccess();
						bannerError = driveErrorMessage(capErr);
						return;
					}
					nextCaps = [];
				}
			}
			const nextListing = await api.tree(targetSpaceId, { parent: id, deleted: deletedView });
			if (isStale()) return;
			// Commit the target location atomically only after the listing read succeeds.
			fileVersionGen += 1;
			if (id === null) virtualAnchor = null;
			currentFolderId = id;
			currentFolderCapabilities = nextCaps;
			confirmedFolderTrail = resolvedTrail;
			pendingFolderTarget = null;
			folderNavError = '';
			listing = nextListing;
			folderAccessLost = false;
			selectedFile = null;
			versions = [];
			versionsError = '';
			accessNode = null;
			destroyTarget = null;
			exitAsOf();
		} catch (e) {
			if (isStale()) return;
			const status = (e as { status?: unknown } | null)?.status;
			if (status === 401) {
				handleSessionExpired();
				return;
			}
			if (status === 403 || status === 404) {
				clearFolderAccess();
				bannerError = driveErrorMessage(e);
				return;
			}
			// Keep the last confirmed location (D1) intact and show the D2 error + retry.
			pendingFolderTarget = { id, name: resolvedName, trail: resolvedTrail };
			folderNavError = t('drive.tree.folderLoadFailed', { name: resolvedName });
		} finally {
			if (folderNavigationGen === gen) folderNavigationGen = undefined;
			if (gen === listingGen) listingLoading = false;
		}
	}

	function retryPendingFolder() {
		const target = pendingFolderTarget;
		if (!target) return;
		void navigateToFolder(target.id, target.name, target.trail);
	}

	function openFolder(id: number) {
		const folder = listing.find((item) => item.id === id);
		const name = folder?.name ?? String(id);
		const nextTrail = [...confirmedFolderTrail, { id, name }];
		void navigateToFolder(id, name, nextTrail, folder?.capabilities);
	}

	function goUpFolder() {
		if (currentFolderId === null || listingLoading) return;
		if (confirmedFolderTrail.length <= 1) {
			void navigateToFolder(null, selectedSpace?.name ?? t('drive.tree.root'), []);
		} else {
			const nextTrail = confirmedFolderTrail.slice(0, -1);
			const parent = nextTrail[nextTrail.length - 1];
			void navigateToFolder(parent.id, parent.name, nextTrail);
		}
	}

	function navigateBreadcrumb(index: number) {
		if (index < 0) {
			void navigateToFolder(null, selectedSpace?.name ?? t('drive.tree.root'), []);
			return;
		}
		const target = confirmedFolderTrail[index];
		if (!target || target.id === currentFolderId) return;
		void navigateToFolder(target.id, target.name, confirmedFolderTrail.slice(0, index + 1));
	}

	// DriveTree selection includes the synthetic root (null) — DriveTree's own
	// "onSelect" folder id already means "current folder", root included.
	async function selectFolderFromTree(id: number | null) {
		if (id === null) {
			await navigateToFolder(null, selectedSpace?.name ?? t('drive.tree.root'), []);
			return;
		}
		const existingIdx = confirmedFolderTrail.findIndex((entry) => entry.id === id);
		const knownRow = listing.find((item) => item.id === id);
		const name = knownRow?.name ?? confirmedFolderTrail[existingIdx]?.name ?? String(id);
		const nextTrail = existingIdx >= 0
			? confirmedFolderTrail.slice(0, existingIdx + 1)
			: [{ id, name }];
		await navigateToFolder(id, name, nextTrail, knownRow?.capabilities);
	}

	function toggleTrashView() {
		retireSpaceActions();
		fileTrigger = null;
		fileVersionGen += 1;
		deletedView = !deletedView;
		listing = [];
		trashedNoticeAction = false;
		bannerNotice = '';
		selectedFile = null;
		accessNode = null;
		versions = [];
		versionsError = '';
		pendingFolderTarget = null;
		folderNavError = '';
		exitAsOf();
		void loadListing();
	}

	// Revocation removes the triggering row. Release nested save traps before
	// focusing the alert, including a new-file note opened without a drawer.
	async function focusAccessError() {
		if (!selectedFile && !versionSave.showChangeNote && !versionSave.saveAsBranchPrompt) return;
		versionSave.cancelChangeNote();
		versionSave.dismissSaveAsBranch();
		await tick();
		if (!selectedFile) errorBanner?.querySelector('button')?.focus();
	}

	function clearFileAccess(error: unknown) {
		inAppRenderer.close();
		void focusAccessError();
		fileVersionGen++;
		invalidateFileListing();
		if (selectedFile) listing = listing.filter(row => row.id !== selectedFile?.id);
		fileTrigger = null;
		selectedFile = null;
		accessNode = null;
		versions = [];
		versionsError = '';
		versionsLoading = false;
		versionStatus = undefined;
		bannerError = t(editorErrorKey(error));
	}

	async function selectFile(node: DriveNode) {
		closedEntry = '';
		const gen = ++fileVersionGen;
		const targetNodeId = node.id;
		const targetSpaceId = selectedSpaceId;
		accessNode = null;
		if (selectedFile?.id !== node.id) versionStatus = undefined;
		selectedFile = node;
		versions = [];
		versionsError = '';
		versionsLoading = true;
		try {
			const nextVersions = await api.listVersions(targetNodeId);
			if (gen !== fileVersionGen || selectedFile?.id !== targetNodeId || selectedSpaceId !== targetSpaceId) return;
			versions = nextVersions;
		} catch (e) {
			if (gen !== fileVersionGen || selectedFile?.id !== targetNodeId || selectedSpaceId !== targetSpaceId) return;
			if (isUnauthorizedError(e)) return handleSessionExpired();
			if (isAccessLostError(e)) return clearFileAccess(e);
			versions = [];
			versionsError = t('drive.version.loadFailed', { name: node.name });
		} finally {
			if (gen === fileVersionGen) versionsLoading = false;
		}
	}

	async function closeVersionDrawer() {
		const trigger = fileTrigger;
		const nodeId = selectedFile?.id;
		const name = selectedFile?.name;
		const gen = ++fileVersionGen;
		fileTrigger = null;
		selectedFile = null;
		versions = [];
		versionsError = '';
		branchDrawerOpen = false;
		if (nodeId == null) return;

		// A responsive overlay can have replaced the inline heading it captured.
		// Wait for its focus trap to release before returning to the file list.
		await tick();
		if (gen !== fileVersionGen) return;
		const button = trigger?.isConnected ? trigger
			: trigger && document.querySelector<HTMLButtonElement>(`[data-drive-node-id="${nodeId}"]`);
		// A search result or shared-item button disappears on navigation.
		const target = button ?? document.querySelector<HTMLElement>('[data-drive-back], .drive-app__search input');
		if (target && document.activeElement !== target) target.focus();
		if (name && /\.(docx|xlsx|pptx)$/i.test(name)) closedEntry = t('drive.office.closed', { name });
	}

	function retryVersions() {
		if (!selectedFile) return;
		void selectFile(selectedFile);
	}

	function openAccess(node: DriveNode) {
		fileTrigger = null;
		fileVersionGen += 1;
		selectedFile = null;
		versions = [];
		versionsError = '';
		accessNode = node;
	}

	// Re-fetch the version list + tree row after a P4 mutation that can move
	// head_version_id (branch resolve) or the row's branchCount/lock badges
	// (branch create/label set — BranchPanel/VersionDrawer's onChanged hooks).
	async function refreshSelectedFile() {
		const targetFile = selectedFile;
		if (!targetFile) return;
		const targetNodeId = targetFile.id;
		const targetSpaceId = selectedSpaceId;
		const gen = ++fileVersionGen;
		const shared = virtualAnchor?.nodeKind === 'file';
		try {
			const [nextVersions, meta] = await Promise.all([
				api.listVersions(targetNodeId),
				shared && targetSpaceId !== null ? sharedFileMeta(targetNodeId, targetSpaceId) : null,
			]);
			if (gen !== fileVersionGen || selectedFile?.id !== targetNodeId || selectedSpaceId !== targetSpaceId) return;
			if (meta) {
				selectedFile.headVersionId = meta.headVersionId ?? undefined;
				selectedFile.capabilities = meta.capabilities;
				selectedFile.branchCount = meta.branchCount;
			}
			versions = nextVersions;
			versionsError = '';
		} catch (e) {
			if (gen !== fileVersionGen || selectedFile?.id !== targetNodeId || selectedSpaceId !== targetSpaceId) return;
			if (isUnauthorizedError(e)) return handleSessionExpired();
			if (isAccessLostError(e)) return clearFileAccess(e);
			versionsError = t('drive.version.loadFailed', { name: targetFile.name });
		} finally {
			if (gen === fileVersionGen) versionsLoading = false;
		}
		if (!shared && selectedSpaceId === targetSpaceId && folderNavigationGen !== listingGen) await loadListing({ background: true });
	}

	$effect(() => { void loadSpaces(); });

	// ── P6 Task 14: watch push toasts (WS {"@type":"DriveWatch",event:{nodeId,op,spaceId}}) ──
	// Task 13: nodeName for the toast text now reads the shared driveWatches
	// store (§5.6) instead of a private local cache — see watchToastText.
	$effect(() => {
		void driveWatches.load();
		const unsubscribe = subscribeEvent<{ nodeId?: number; op?: string }>('DriveWatch', (event) => {
			if (!event.nodeId || !event.op) return;
			showToast(watchToastText(event.nodeId, event.op));
		});
		return unsubscribe;
	});

	// ── Wave 2.8 (#555): Drive online + native VaultStore + Electron mirror wakeup wiring ──
	$effect(() => {
		const spaceId = selectedSpaceId;
		if (spaceId === null) return;
		const coord = getWebmailSyncCoordinator('member');
		const unsubs: Array<() => void> = [];

		// A paused upload can still belong to a space whose listing adapter
		// was detached on navigation.
		unsubs.push(coord.onScopeRevoked(event => {
			if (event.scopeKind === 'space') initialUploads.clear(Number(event.scopeId));
		}));
		unsubs.push(
			coord.register(
				createDriveOnlineSyncAdapter({
					spaceId,
					getSinceSeq: () => sinceSeq,
					setSinceSeq: (seq) => {
						sinceSeq = seq;
					},
					viewKey: () => JSON.stringify([currentFolderId, deletedView, listingGen]),
					fetchChanges: api.changesPage,
					fetchTree: (offset, budget, signal) => api.treePage(spaceId, currentFolderId, deletedView, offset, budget, signal),
					replaceListing: (nodes: DriveNode[]) => {
						// A shared anchor has no confirmed folder while access is pending.
						if (selectedSpaceId !== spaceId || listingLoading || (virtualAnchor && currentFolderId === null)) return false;
						listingGen++;
						replaceListing(nodes);
						return true;
					},
					requestRefresh: () => coord.trigger({ kind: 'space', id: String(spaceId) }, {consumerId: 'drive-online:' + spaceId}),
					clearSpaceView: () => {
						bumpSpaceRevocationEpoch(spaceId);
						if (selectedSpaceId === spaceId) clearFolderAccess();
					},
				}),
			),
		);

		// Keep the offline-WebSocket polling floor as a coalesced coordinator wakeup.
		const timer = setInterval(() => coord.trigger({ kind: 'space', id: String(spaceId) }, { consumerId: 'drive-online:' + spaceId }), POLL_MS);
		unsubs.push(() => clearInterval(timer));

		if (isNative() && hasCapability('drive')) {
			const native = getNative();
			if (native.drive && native.db) {
				const vaultStore = new VaultStore(native.drive, native.db, spaceId, () => null);
				// Ensure dc_manifest_spaces and backfill are initialized before any revocation purge (#555).
				void vaultStore.open().catch(() => {});
				unsubs.push(
					coord.register(
						createDriveVaultSyncAdapter({
							spaceId,
							vaultStore,
						}),
					),
				);
			}
		}

		if (mirrorBridge.available) {
			// Track actual member WS connectivity scoped to THIS spaceId so sibling
			// mirrored spaces keep fast main-process polling and WS drops revert
			// immediately (#555).
			unsubs.push(
				subscribeMemberWsConnected((connected) => {
					void mirrorBridge.setWakeupConnected(connected, spaceId);
				}),
			);
			unsubs.push(
				coord.register({
					consumerId: `drive-electron-forward:${spaceId}`,
					scope: { kind: 'space', id: String(spaceId) },
					lane: 'background',
					debounceMs: 0,
					runDeltaStep: async (ctx) => {
						ctx.fence.assertCommitAllowed();
						if (ctx.wakeup) {
							await mirrorBridge.notifyWakeup({
								scopeKind: 'space',
								scopeId: String(spaceId),
								seq: ctx.wakeup.seq,
							});
						}
						return { kind: 'complete', recordsProcessed: 0 };
					},
					purgeScopeCache: async (event) => {
						await mirrorBridge.notifyScopeRevoked({
							scopeKind: 'space',
							scopeId: event.scopeId,
							subtreeAnchorId: event.subtreeAnchorId,
							reason: event.reason,
						});
					},
				}),
			);
		}

		return () => {
			for (const off of unsubs) off();
			if (mirrorBridge.available) {
				void mirrorBridge.setWakeupConnected(false, spaceId);
			}
		};
	});

	// ── node actions ─────────────────────────────────────────────────────────
	async function handleRename(node: DriveNode, newName: string) {
		const current = trackSpaceAction();
		try {
			await api.renameNode(node.id, newName);
			if (!current()) return;
			await loadListing();
		} catch (e) {
			if (!current()) return;
			if (isUnauthorizedError(e)) return handleSessionExpired();
			bannerError = driveErrorMessage(e);
		}
	}

	function trackSpaceAction() {
		const login = loginGeneration;
		const spaceId = selectedSpaceId;
		const generation = accessGeneration;
		return () => login === loginGeneration && selectedSpaceId === spaceId && generation === accessGeneration;
	}

	const pendingTrashChanges = new SvelteSet<number>();

	async function handleTrash(node: DriveNode) {
		if (pendingTrashChanges.has(node.id)) return;
		const login = loginGeneration;
		pendingTrashChanges.add(node.id);
		const current = trackSpaceAction();
		try {
			await api.trashNode(node.id);
			if (!current()) return;
			if (selectedFile?.id === node.id) {
				fileVersionGen += 1;
				selectedFile = null;
				versions = [];
				versionsError = '';
			}
			bannerNotice = t('drive.tree.trashedNotice', { name: node.name });
			trashedNoticeAction = true;
			await loadListing();
		} catch (e) {
			if (!current()) return;
			if (isUnauthorizedError(e)) {
				handleSessionExpired();
				return;
			}
			if (isUnknownOutcomeError(e)) {
				await loadListing();
				if (!current() || bannerError) return;
				bannerError = t('drive.errors.unknownOutcome');
				return;
			}
			bannerError = driveErrorMessage(e);
		} finally {
			if (login === loginGeneration) pendingTrashChanges.delete(node.id);
		}
	}

	async function handleRestore(node: DriveNode) {
		if (pendingTrashChanges.has(node.id)) return;
		const login = loginGeneration;
		pendingTrashChanges.add(node.id);
		const current = trackSpaceAction();
		try {
			await api.restoreNode(node.id);
			if (!current()) return;
			bannerNotice = t('drive.tree.restoredNotice', { name: node.name });
			trashedNoticeAction = false;
			await loadListing();
		} catch (e) {
			if (!current()) return;
			if (isUnauthorizedError(e)) {
				handleSessionExpired();
				return;
			}
			if (isUnknownOutcomeError(e)) {
				await loadListing();
				if (!current() || bannerError) return;
				bannerError = t('drive.errors.unknownOutcome');
				return;
			}
			bannerError = driveErrorMessage(e);
		} finally {
			if (login === loginGeneration) pendingTrashChanges.delete(node.id);
		}
	}

	function requestDestroy(node: DriveNode) {
		if (pendingTrashChanges.has(node.id)) return;
		destroyError = '';
		destroyTarget = node;
	}

	function cancelDestroy() {
		if (destroyBusy) return;
		destroyTarget = null;
		destroyError = '';
	}

	async function confirmDestroy() {
		const target = destroyTarget;
		if (!target || destroyBusy || !listing.some((item) => item.id === target.id)) return;
		const active = trackSpaceAction();
		const current = () => active() && destroyTarget === target;
		destroyBusy = true;
		destroyError = '';
		try {
			await api.destroyNode(target.id);
			if (!current()) return;
			destroyBusy = false;
			destroyTarget = null;
			await loadListing();
		} catch (e) {
			if (!current()) return;
			if (isUnauthorizedError(e)) {
				handleSessionExpired();
				return;
			}
			if (isUnknownOutcomeError(e)) {
				await loadListing();
				if (!current()) return;
				if (!listing.some((item) => item.id === target.id)) {
					destroyTarget = null;
					destroyError = '';
					return;
				}
				destroyError = t('drive.errors.unknownOutcome');
				return;
			}
			destroyError = driveErrorMessage(e);
		} finally {
			if (current()) destroyBusy = false;
		}
	}

	// ── P6 Task 14: watch quick-toggle + live push toasts ────────────────────
	// Node names for toast text come from the shared driveWatches store's rows
	// (§5.6/Task 13) rather than a private cache. A DriveWatch push for a node
	// not in the store (an ancestor watch firing for an unvisited descendant)
	// falls back to a generic sentence rather than a blocking name lookup —
	// ponytail: good enough for a live nudge; the Subscription manager list is
	// the durable source of truth.
	async function handleWatchToggle(node: DriveNode) {
		const login = loginGeneration;
		try {
			await driveWatches.watch(node.id);
			if (login !== loginGeneration) return;
			showToast(t('drive.watch.watchingToast', { name: node.name }), {
				actionLabel: t('common.undo'),
				onAction: () => {
					if (login === loginGeneration) void driveWatches.unwatch(node.id).catch(() => {});
				},
			});
		} catch (e) {
			if (login === loginGeneration) bannerError = driveErrorMessage(e);
		}
	}

	function watchToastText(nodeId: number, op: string): string {
		const name = driveWatches.list().find((w) => w.nodeId === nodeId)?.nodeName;
		const key = `drive.watch.toast.${op}`;
		if (name) return t(key, { name });
		return t('drive.watch.toast.generic');
	}

	async function submitNewFolder() {
		const name = newFolderName.trim();
		if (!name || !canCreate || selectedSpaceId === null || creatingFolder || listingLoading) return;
		const targetSpaceId = selectedSpaceId;
		const current = trackSpaceAction();
		creatingFolder = true;
		newFolderError = '';
		try {
			await api.createNode({ spaceId: targetSpaceId, parentId: currentFolderId, kind: 'folder', name });
			if (!current()) return;
			showNewFolderDialog = false;
			newFolderName = '';
			newFolderError = '';
			await loadListing();
		} catch (e) {
			if (!current()) return;
			if (isUnauthorizedError(e)) {
				showNewFolderDialog = false;
				handleSessionExpired();
				return;
			}
			if (isUnknownOutcomeError(e)) {
				await loadListing();
				if (!current()) return;
				newFolderError = t('drive.errors.unknownOutcome');
				return;
			}
			newFolderError = driveErrorMessage(e);
		} finally {
			if (current()) creatingFolder = false;
		}
	}

	// ── space create ────────────────────────────────────────────────────────
	async function submitNewSpace() {
		const name = newSpaceName.trim();
		if (!name || creatingSpace) return;
		const login = loginGeneration;
		creatingSpace = true;
		newSpaceError = '';
		try {
			const { id } = await api.createSpace({ name, classification: newSpaceClassification });
			if (login !== loginGeneration) return;
			showNewSpaceDialog = false;
			newSpaceName = '';
			newSpaceClassification = 'regular';
			newSpaceError = '';
			await loadSpaces();
			if (login === loginGeneration) selectSpace(id);
		} catch (e) {
			if (login !== loginGeneration) return;
			if (isUnauthorizedError(e)) {
				showNewSpaceDialog = false;
				handleSessionExpired();
				return;
			}
			if (isUnknownOutcomeError(e)) {
				await loadSpaces();
				if (login !== loginGeneration) return;
				newSpaceError = t('drive.errors.unknownOutcome');
				return;
			}
			newSpaceError = driveErrorMessage(e);
		} finally {
			if (login === loginGeneration) creatingSpace = false;
		}
	}

	// ── upload ──────────────────────────────────────────────────────────────
	let pickedLocation: UploadLocation | null = null;
	let lastUploadError = '';

	function activeUploadLocation(location: Pick<UploadLocation, 'spaceId' | 'parentId'>) {
		return !!$user && $authenticated && !mailTeardownPending() && canCreate && !deletedView && !asOfMode &&
			!quickView && location.spaceId === selectedSpace?.id && location.parentId === currentFolderId;
	}

	function uploadRevocationEpoch(spaceId: number) {
		return getWebmailSyncCoordinator('member').getRevocationEpoch({ kind: 'space', id: String(spaceId) });
	}

	const initialUploads = new InitialUploads({
		active: location => activeUploadLocation(location) && location.classification === selectedSpace?.classification &&
			location.aclMode === selectedSpace?.aclMode && location.revocationEpoch === uploadRevocationEpoch(location.spaceId),
		error: message => {
			if (message || bannerError === lastUploadError) bannerError = message;
			lastUploadError = message;
		},
		expired: handleSessionExpired,
		refresh: permissionsChanged => {
			if (permissionsChanged) void loadSpaces();
			if (!listingLoading) void loadListing({ background: true });
		},
		saved: result => {
			surfaceWormPending(result);
			if (!listingLoading) void loadListing({ background: true });
		},
	});
	let visibleUploads = $derived(uploadOrchestrator.uploads.filter(item => !item.location || activeUploadLocation(item.location)));

	// Navigation pauses this folder's transfers. Return to the same folder to
	// retry explicitly, after fresh Drive metadata and permission checks.
	$effect(() => {
		const spaceId = selectedSpaceId;
		const parentId = currentFolderId;
		if (spaceId === null || quickView || deletedView || asOfMode) return;
		return () => {
			initialUploads.pause(spaceId, parentId);
			if (versionSave.pendingGxpUpload?.kind === 'new') versionSave.cancelChangeNote();
			pickedLocation = null;
			if (bannerError === lastUploadError) bannerError = '';
			lastUploadError = '';
		};
	});

	// Observe the login lifetime synchronously, including logout followed by a
	// new login of the same user. Ordinary credential refresh keeps that lifetime.
	onMount(() => {
		const session = derived([user, authenticated, impersonating, mailLoginGeneration, isGuestSession],
			([actor, signedIn, delegated, generation, guest]) =>
				JSON.stringify([actor && authIdentity(actor), actor?.accountType, signedIn, delegated, generation, guest]));
		let mounted = false;
		const unsubscribe = session.subscribe(() => {
			if (!mounted) return;
			loginGeneration++;
			pendingTrashChanges.clear();
			initialUploads.clear();
			clearFolderAccess();
			closedEntry = '';
			showSyncSheet = false;
			showSubscriptions = false;
			showMembers = false;
			showActivity = false;
			showAsOfDialog = false;
			asOfInputValue = '';
			asOfRestoring = false;
			showNewSpaceDialog = false;
			newSpaceName = '';
			newSpaceClassification = 'regular';
			newSpaceError = '';
			creatingSpace = false;
			newFolderName = '';
			newFolderError = '';
			creatingFolder = false;
			selectedSpaceId = null;
			spaces = [];
			bannerError = '';
			if ($user && $authenticated && !$isGuestSession && $user.accountType !== 'guest' && !mailTeardownPending()) {
				void loadSpaces();
			} else spacesLoading = false;
		});
		mounted = true;
		return () => {
			unsubscribe();
			loginGeneration++;
			listingGen++;
			initialUploads.clear();
		};
	});

	function handleFilePicked(e: Event) {
		const files = (e.target as HTMLInputElement).files;
		if (!files?.length) return;
		const list = Array.from(files);
		(e.target as HTMLInputElement).value = '';
		if (!selectedSpace || versionSave.showChangeNote || listingLoading) return;
		pickedLocation = {
			spaceId: selectedSpace.id, parentId: currentFolderId,
			classification: selectedSpace.classification, aclMode: selectedSpace.aclMode, aclEpoch: selectedSpace.aclEpoch,
			revocationEpoch: uploadRevocationEpoch(selectedSpace.id),
		};
		if (!activeUploadLocation(pickedLocation)) return;
		versionSave.handleFilePicked(list);
	}

	// Restore is server-side: protected originals and manifests never transit
	// the browser. The reducer binds the source to this file and reuses the
	// canonical save authority for capability, lock, conflict, quota and WORM.
	async function handleRestoreAsNew(version: DriveVersion) {
		if (!versionStatus?.saving) await versionSave.restoreAsNew(version);
	}

	// ── in-app viewer (P3 SecureViewer) ─────────────────────────────────────
	// Regular-space versions keep VersionDrawer's plain download link (never
	// routed through here); secure/gxp versions open in-app instead of a raw
	// download link (spec §8.1). Source is always 'online' — no UI here saves
	// a version into the P3 vault yet, so the 'vault' ContentSource is
	// exercised at the unit level (VaultStore/SecureViewer tests) but not yet
	// reachable from this screen. ponytail: wire a "pin for offline" action
	// through VaultStore.putLocal + open({kind:'vault', manifest}) if/when
	// that UI ships.
	function handleViewVersion(version: DriveVersion) {
		if (!selectedSpace) return;
		inAppRenderer.open(
			{
				versionId: version.id,
				name: selectedFile?.name ?? '',
				contentType: version.contentType ?? null,
				size: version.size,
				classification: selectedSpace.classification,
				previewStatus: version.previewStatus,
			},
			{ kind: 'online' },
		);
	}
</script>

<div class="drive-app">
	<h1 class="sr-only">{t('app.drive')}</h1>
	<div class="sr-only" aria-live="polite" aria-atomic="true">{closedEntry}</div>
	{#if bannerError}
		<div class="drive-app__error" bind:this={errorBanner}>
			<Icon name="AlertTriangle" size={14} />
			<span id={errorId} role="alert">{bannerError}</span>
			<Button variant="ghost" size="sm" aria-describedby={errorId} onclick={() => (bannerError = '')}>{t('common.close')}</Button>
		</div>
	{/if}
	<div class="drive-app__banner" role="status" aria-live="polite">
		{#if bannerNotice}
			<div class="drive-app__notice">
				<Icon name="Lock" size={14} />
				<span>{bannerNotice}</span>
				{#if trashedNoticeAction && !deletedView}
					<Button variant="ghost" size="sm" onclick={() => { trashedNoticeAction = false; toggleTrashView(); }}>
						{t('drive.tree.viewTrash')}
					</Button>
				{/if}
				<Button variant="ghost" size="sm" onclick={() => { bannerNotice = ''; trashedNoticeAction = false; }}>{t('common.close')}</Button>
			</div>
		{/if}
	</div>

	{#if spacesLoading}
		<div class="drive-app__loading"><ListSkeleton rows={5} variant="list" label={t('loading.drive')} /></div>
	{:else}
		<div class="drive-app__body">
			<SpaceList {spaces} selectedId={quickView ? null : selectedSpaceId} {quickView} {governanceEnabled} onSelect={selectSpace} onSelectQuickView={selectQuickView} onNewSpace={() => (showNewSpaceDialog = true)} />

			{#if selectedSpace}
				<div class="drive-app__main">
					<div class="drive-app__toolbar">
						<span class="drive-app__space-name">{quickView ? t(`drive.quick.${quickView}`) : virtualAnchor ? `${t('drive.quick.shared')} › ${sharedFolderName ?? virtualAnchor.name}` : selectedSpace.name}</span>
						{#if virtualAnchor}<Button data-drive-back variant="ghost" size="sm" onclick={() => selectQuickView(virtualAnchor?.kind === 'share' ? 'shares' : 'shared')}><Icon name="ArrowLeft" size={14} />{t('drive.quick.back')}</Button>{/if}
						{#if !quickView}<div class="drive-app__search">
							<Input
								type="search"
								placeholder={t('drive.search.placeholder')}
								aria-label={t('drive.search.label')}
								bind:value={searchQuery}
								oninput={runSearch}
							/>
							<Select
								aria-label={t('drive.search.scope.label')}
								bind:value={searchScope}
								onchange={runSearch}
								options={[
									{ value: 'current', label: t('drive.search.scope.current', { name: selectedSpace.name }) },
									{ value: 'all', label: t('drive.search.scope.all') },
								]}
							/>
						</div>{/if}
						{#if !quickView}<div class="drive-app__toolbar-actions">
							<SyncStatusPill onclick={() => (showSyncSheet = true)} />
							<Button variant="ghost" size="sm" onclick={() => (showActivity = true)}>
								<Icon name="History" size={14} />
								{t('drive.activity.title')}
							</Button>
							<Button variant="ghost" size="sm" onclick={() => (showSubscriptions = true)}>
								<Icon name="Bell" size={14} />
								{t('drive.watch.title')}
							</Button>
							<Button variant="ghost" size="sm" onclick={() => (showAsOfDialog = true)}>
								<Icon name="Clock" size={14} />
								{t('drive.asof.title')}
							</Button>
							{#if !asOfMode}
								<Button variant="ghost" size="sm" onclick={toggleTrashView}>
									<Icon name="Trash2" size={14} />
									{deletedView ? t('drive.tree.root') : t('drive.tree.trashView')}
								</Button>
							{/if}
							<Button variant="ghost" size="sm" onclick={() => (showMembers = true)}>
								<Icon name="Users" size={14} />
								{t('drive.members.title')}
							</Button>
							{#if canCreate && !deletedView && !asOfMode}
								<Button variant="secondary" size="sm" disabled={listingLoading} onclick={() => { newFolderError = ''; showNewFolderDialog = true; }}>
									<Icon name="Folder" size={14} />
									{t('drive.tree.newFolder')}
								</Button>
								<input
									bind:this={uploadInput}
									type="file"
									disabled={listingLoading}
									multiple
									onchange={handleFilePicked}
									class="drive-app__file-input"
									aria-hidden="true"
									tabindex="-1"
								/>
								<Button variant="primary" size="sm" disabled={listingLoading} onclick={() => uploadInput?.click()}>
									<Icon name="Upload" size={14} />
									{t('drive.upload.drop')}
								</Button>
							{/if}
						</div>{/if}
					</div>

					{#if !quickView && !asOfMode}
						<nav class="drive-app__breadcrumb" aria-label={t('drive.breadcrumb.label')}>
							<Button
								variant="ghost"
								size="sm"
								class="drive-app__up-btn"
								data-testid="drive-breadcrumb-up"
								disabled={currentFolderId === null || listingLoading}
								onclick={goUpFolder}
							>
								<Icon name="ChevronUp" size={14} />
								{t('drive.breadcrumb.up')}
							</Button>
							<ol class="drive-app__crumb-list">
								<li>
									<button
										type="button"
										class="drive-app__crumb"
										aria-current={currentFolderId === null ? 'page' : undefined}
										onclick={() => navigateBreadcrumb(-1)}
									>
										{selectedSpace.name}
									</button>
								</li>
								{#each confirmedFolderTrail as crumb, idx (crumb.id)}
									<li class="drive-app__crumb-sep" aria-hidden="true">/</li>
									<li>
										<button
											type="button"
											class="drive-app__crumb"
											aria-current={idx === confirmedFolderTrail.length - 1 ? 'page' : undefined}
											onclick={() => navigateBreadcrumb(idx)}
										>
											{crumb.name}
										</button>
									</li>
								{/each}
							</ol>
						</nav>
					{/if}

					{#if folderNavError && pendingFolderTarget}
						<div class="drive-app__folder-error" role="alert">
							<Icon name="AlertTriangle" size={14} />
							<span>{folderNavError}</span>
							<Button variant="secondary" size="sm" onclick={retryPendingFolder}>{t('common.retry')}</Button>
							<Button variant="ghost" size="sm" onclick={() => { folderNavError = ''; pendingFolderTarget = null; }}>{t('common.close')}</Button>
						</div>
					{/if}

					<!-- Task 15: the only markup search rows and as-of rows genuinely share
					     (icon + name + optional size) — the rest of each row (search's
					     navigate-away click vs as-of's notLive badge / restore-version
					     button) diverges enough that a shared row/list component isn't
					     worth it (measured against FileList too: it's bound to full
					     DriveNode CRUD — rename/trash/watch/folder-admins — none of which
					     either read-only listing has). -->
					{#snippet nodeIconName(kind: 'folder' | 'file', name: string, sizeBytes?: number)}
						<Icon name={kind === 'folder' ? 'Folder' : 'FileText'} size={16} />
						<span class="drive-app__search-name">{name}</span>
						{#if sizeBytes != null}
							<span class="drive-app__search-size">{formatBytes(sizeBytes)}</span>
						{/if}
					{/snippet}

					{#if searchQuery.trim().length >= 2}
						<div class="drive-app__search-results">
							<p class="drive-app__search-scope" aria-live="polite">
								{t('drive.search.scope.showing', { scope: activeSearchScopeLabel })}
							</p>
							{#if driveSearch.loading}
								<div class="drive-app__search-status"><Spinner size={16} /></div>
							{:else if driveSearch.error}
								<p class="drive-app__search-status" role="alert">{driveErrorMessage(driveSearch.error)}</p>
							{:else if driveSearch.results.length === 0}
								<p class="drive-app__search-status" aria-live="polite">
									{t('drive.search.noResults', { q: searchQuery })}
								</p>
							{:else}
								<p class="drive-app__search-count" aria-live="polite">
									{t('drive.search.resultCount', { n: String(driveSearch.results.length) })}
								</p>
								<ul class="drive-app__search-list">
									{#each driveSearch.results as item (item.id)}
										<li>
											<button type="button" class="drive-app__search-row" onclick={() => openSearchResult(item)}>
												{@render nodeIconName(item.kind, item.name, item.kind === 'file' ? item.sizeBytes : undefined)}
											</button>
										</li>
									{/each}
								</ul>
							{/if}
						</div>
					{/if}

					{#if asOfMode && asOfAt}
						<div class="drive-app__asof-banner" role="status">
							<Icon name="Clock" size={14} />
							<span>{t('drive.asof.banner', { space: selectedSpace.name, at: formatDateTime(asOfAt) })}</span>
							<Button variant="ghost" size="sm" onclick={exitAsOf}>{t('drive.asof.exit')}</Button>
						</div>
					{/if}

					<div class="drive-app__panes">
						{#if quickView}
							<DriveQuickView view={quickView} items={quickItems} loading={quickLoading} error={quickError} onOpen={openQuickItem} onRetry={loadQuickView} onOpenSpace={() => selectSpace(selectedSpace.id)} />
						{:else if asOfMode}
							<div class="drive-app__asof-list">
								{#if asOfLoading}
									<div class="fl__loading"><ListSkeleton rows={5} variant="list" label={t('loading.drive')} /></div>
								{:else}
									<ul class="drive-app__search-list">
										{#each asOfItems as item (item.id)}
											<li class="drive-app__asof-row">
												{@render nodeIconName(item.kind, item.name, item.sizeBytes)}
												{#if !item.liveNow}
													<span class="drive-app__asof-badge">
														<Icon name="AlertTriangle" size={12} />
														{t('drive.asof.notLive')}
													</span>
												{/if}
												{#if item.kind === 'file' && item.versionId !== null}
													<Button variant="ghost" size="sm" disabled={asOfRestoring} onclick={() => restoreAsOfVersion(item)}>
														{t('drive.asof.restoreVersion')}
													</Button>
												{/if}
											</li>
										{/each}
									</ul>
								{/if}
							</div>
						{:else}
							{#if !virtualAnchor && !folderAccessLost}<DriveTree spaceId={selectedSpace.id} selectedFolderId={currentFolderId} onSelect={selectFolderFromTree} />{/if}
							<FileList
								nodes={listing}
								loading={listingLoading}
								{deletedView}
								{pendingTrashChanges}
								onOpenFolder={openFolder}
								onSelectFile={(node, trigger) => {
									fileTrigger = trigger;
									void selectFile(node);
								}}
								onRename={handleRename}
								onTrash={handleTrash}
								onRestore={handleRestore}
								onDestroy={requestDestroy}
								onManageFolderAdmins={(node) => (folderAdminsFor = node)}
								onManageAccess={openAccess}
								onWatch={handleWatchToggle}
							/>
							{#if selectedFile}
								<VersionDrawer
									node={selectedFile}
									{versionStatus}
									spaceId={selectedSpace.id}
									{versions}
									{versionsError}
									loading={versionsLoading}
									classification={selectedSpace.classification}
									canWrite={selectedCanModify}
									onClose={closeVersionDrawer}
									onOpenBranches={() => (branchDrawerOpen = true)}
									onRestoreAsNew={handleRestoreAsNew}
									onUploadNewVersion={(file) => versionSave.requestUploadNewVersion(file)}
									onView={handleViewVersion}
									onLabelsChanged={refreshSelectedFile}
									onRetryVersions={retryVersions}
									onSessionExpired={handleSessionExpired}
									onAccessLost={clearFileAccess}
								/>
								<BranchPanel
									open={branchDrawerOpen}
									nodeId={selectedFile.id}
									fromVersionId={selectedFile.headVersionId ?? versions[0]?.id ?? 0}
									canWrite={selectedCanModify}
									fileName={selectedFile.name}
									onClose={() => (branchDrawerOpen = false)}
									onChanged={refreshSelectedFile}
								/>
							{/if}
							{#if accessNode}
								<NodeAccessDrawer node={accessNode} onClose={() => (accessNode = null)} onChanged={loadListing} />
							{/if}
						{/if}
					</div>
				</div>
			{:else}
				<div class="drive-app__empty">{t('drive.space.list')}</div>
			{/if}
		</div>
	{/if}
</div>

<SelectiveSyncSheet open={showSyncSheet} onClose={() => (showSyncSheet = false)} />

<MembersSheet
	open={showMembers}
	spaceId={selectedSpaceId}
	{isManager}
	selfEmail={$user?.email ?? ''}
	onClose={() => (showMembers = false)}
	onLeft={leaveSpace}
/>

<Dialog open={showNewSpaceDialog} title={t('drive.space.create')} onClose={() => { if (creatingSpace) return; newSpaceError = ''; showNewSpaceDialog = false; }}>
	<div class="ns-form">
		<Input label={t('drive.space.name')} bind:value={newSpaceName} />
		<Select
			label={t('drive.space.list')}
			bind:value={newSpaceClassification}
			options={[
				{ value: 'regular', label: t('drive.space.classification.regular') },
				{ value: 'secure', label: t('drive.space.classification.secure') },
				{ value: 'gxp', label: t('drive.space.classification.gxp') },
			]}
		/>
		{#if newSpaceClassification !== 'regular'}
			<p class="ns-form__warning" role="alert">{t('drive.space.noDowngradeWarning')}</p>
		{/if}
		{#if newSpaceError}
			<p class="ns-form__error" role="alert">{newSpaceError}</p>
		{/if}
	</div>
	{#snippet footer()}
		<Button variant="primary" disabled={creatingSpace || !newSpaceName.trim()} onclick={submitNewSpace}>
			{creatingSpace ? t('common.loading') : t('drive.space.create')}
		</Button>
		<Button variant="secondary" disabled={creatingSpace} onclick={() => { newSpaceError = ''; showNewSpaceDialog = false; }}>{t('common.cancel')}</Button>
	{/snippet}
</Dialog>

<Dialog open={showNewFolderDialog} title={t('drive.tree.newFolder')} onClose={() => { if (creatingFolder) return; newFolderError = ''; showNewFolderDialog = false; }}>
	<div class="ns-form">
		<Input label={t('drive.tree.newFolder')} bind:value={newFolderName} />
		{#if newFolderError}
			<p class="ns-form__error" role="alert">{newFolderError}</p>
		{/if}
	</div>
	{#snippet footer()}
		<Button variant="primary" disabled={creatingFolder || listingLoading || !newFolderName.trim()} onclick={submitNewFolder}>
			{creatingFolder ? t('common.loading') : t('common.save')}
		</Button>
		<Button variant="secondary" disabled={creatingFolder} onclick={() => { newFolderError = ''; showNewFolderDialog = false; }}>{t('common.cancel')}</Button>
	{/snippet}
</Dialog>

<Dialog open={destroyTarget !== null} title={t('drive.tree.destroyTitle')} onClose={cancelDestroy}>
	{#if destroyTarget}
		<div class="ns-form">
			<p>
				{destroyTarget.kind === 'folder'
					? t('drive.tree.destroyConfirmFolder', { name: destroyTarget.name })
					: t('drive.tree.destroyConfirmFile', { name: destroyTarget.name })}
			</p>
			{#if destroyError}
				<p class="ns-form__error" role="alert">{destroyError}</p>
			{/if}
		</div>
	{/if}
	{#snippet footer()}
		<Button variant="secondary" disabled={destroyBusy} onclick={cancelDestroy}>{t('common.cancel')}</Button>
		<Button variant="danger" disabled={destroyBusy} onclick={confirmDestroy}>
			{destroyBusy ? t('common.loading') : t('drive.tree.destroy')}
		</Button>
	{/snippet}
</Dialog>

<UploadProgress uploads={visibleUploads} onDismiss={id => initialUploads.dismiss(id)} onRetry={id => initialUploads.retry(id)} />

{#if versionSave.saveAsBranchPrompt}
	<Dialog
		open={true}
		title={t('drive.lock.saveAsBranch')}
		onClose={() => versionSave.dismissSaveAsBranch()}
	>
		<p id={errorId + '-branch'}>{t('drive.lock.saveAsBranchPrompt', { name: versionSave.saveAsBranchPrompt.holderLabel || t('drive.office.anotherUser') })}</p>
		{#snippet footer()}
			<div class="drive-save-actions">
				<Button variant="primary" aria-describedby={errorId + '-branch'} onclick={() => versionSave.confirmSaveAsBranch()}>{t('drive.lock.saveAsBranch')}</Button>
				<Button variant="secondary" onclick={() => versionSave.dismissSaveAsBranch()}>{t('common.cancel')}</Button>
			</div>
		{/snippet}
	</Dialog>
{/if}

{#if showActivity && selectedSpace}
	<Dialog open={true} title={t('drive.activity.title')} onClose={() => (showActivity = false)} wide>
		<ActivityFeed spaceId={selectedSpace.id} />
	</Dialog>
{/if}

{#if folderAdminsFor}
	<FolderAdminsSheet open={true} nodeId={folderAdminsFor.id} onClose={() => (folderAdminsFor = null)} />
{/if}

{#if inAppRenderer.current}
	<svelte:boundary>
		<SecureViewer
			version={inAppRenderer.current.version}
			source={inAppRenderer.current.source}
			onclose={() => inAppRenderer.close()}
		/>
		{#snippet failed(error, reset)}
			<Dialog open={true} title={inAppRenderer.current?.version.name ?? t('errors.viewer.title')} wide onClose={() => inAppRenderer.close()}>
				<ErrorFallback
					{error}
					onRetry={reset}
					onDismiss={() => inAppRenderer.close()}
					title={t('errors.viewer.title')}
					description={t('errors.viewer.body')}
				/>
			</Dialog>
		{/snippet}
	</svelte:boundary>
{/if}

{#if versionSave.showChangeNote}
	<ChangeNoteDialog
		open={true}
		onSubmit={(note) => versionSave.submitChangeNote(note)}
		onCancel={() => versionSave.cancelChangeNote()}
	/>
{/if}

<Dialog open={showAsOfDialog} title={t('drive.asof.title')} onClose={() => (showAsOfDialog = false)}>
	<div class="ns-form">
		<Input type="datetime-local" label={t('drive.asof.title')} bind:value={asOfInputValue} />
	</div>
	{#snippet footer()}
		<Button variant="primary" disabled={!asOfInputValue} onclick={() => applyAsOf(asOfInputValue)}>
			{t('drive.asof.apply')}
		</Button>
		<Button variant="secondary" onclick={() => (showAsOfDialog = false)}>{t('common.cancel')}</Button>
	{/snippet}
</Dialog>

<SubscriptionsSheet open={showSubscriptions} onClose={() => (showSubscriptions = false)} />

<style>
	.drive-app {
		display: flex;
		flex-direction: column;
		height: 100%;
		overflow: hidden;
	}
	:global(.drive-save-actions) {
		display: flex;
		flex-wrap: wrap;
		justify-content: flex-end;
		gap: var(--space-2);
		min-width: 0;
	}
	:global(.drive-save-actions .sj-btn) {
		max-width: 100%;
		height: auto;
		min-height: var(--control-height);
		white-space: normal;
		overflow-wrap: anywhere;
	}

	@media (max-width: 767px), (pointer: coarse) {
		:global(.drive-save-actions .sj-btn) {
			min-height: var(--touch-target-min);
		}
	}

	/* At high zoom a pinned footer can leave no space for the note. */
	@media (max-height: 480px) {
		:global(.sj-dialog:has(.drive-save-actions)) {
			display: block;
			overflow-y: auto;
		}
	}

	@media (forced-colors: active) {
		:global(.sj-dialog:has(.drive-save-actions) :focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
		}
	}
	.drive-app__error {
		display: flex;
		align-items: center;
		gap: var(--space-2);
		padding: var(--space-2) var(--space-3);
		background: var(--danger-bg);
		color: var(--danger-fg);
		font-size: var(--text-sm);
	}
	.drive-app__error span {
		flex: 1;
		overflow-wrap: anywhere;
	}
	.drive-app__notice {
		display: flex;
		align-items: center;
		gap: var(--space-2);
		padding: var(--space-2) var(--space-3);
		background: var(--info-bg);
		color: var(--info-fg);
		font-size: var(--text-sm);
	}
	.drive-app__notice span {
		flex: 1;
	}
	.drive-app__loading,
	.drive-app__empty {
		display: flex;
		align-items: center;
		justify-content: center;
		flex: 1;
		color: var(--text-caption);
	}
	.drive-app__body {
		display: flex;
		flex: 1;
		min-height: 0;
	}
	.drive-app__main {
		flex: 1;
		min-width: 0;
		display: flex;
		flex-direction: column;
	}
	.drive-app__toolbar {
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-3);
		padding: var(--space-2) var(--space-3);
		border-bottom: 1px solid var(--border-default);
		flex-wrap: wrap;
	}
	.drive-app__search {
		display: flex;
		align-items: center;
		gap: var(--space-2);
		flex: 1 1 320px;
		max-width: 480px;
		min-width: 200px;
	}
	.drive-app__search :global(.sj-field) {
		flex: 1;
	}
	.drive-app__search :global(.sj-select-wrap) {
		flex: 0 0 160px;
	}
	.drive-app__space-name {
		font-weight: 600;
		font-size: var(--text-sm);
	}
	.drive-app__toolbar-actions {
		display: flex;
		gap: var(--space-2);
		align-items: center;
		flex-wrap: wrap;
	}
	.drive-app__breadcrumb {
		display: flex;
		align-items: center;
		gap: var(--space-2);
		padding: var(--space-1) var(--space-3);
		border-bottom: 1px solid var(--border-subtle);
		flex-wrap: wrap;
	}
	.drive-app__crumb-list {
		display: flex;
		align-items: center;
		flex-wrap: wrap;
		gap: var(--space-1);
		list-style: none;
		margin: 0;
		padding: 0;
		min-width: 0;
	}
	.drive-app__crumb {
		border: none;
		background: none;
		padding: var(--space-1) var(--space-2);
		border-radius: var(--radius-xs);
		font-size: var(--text-sm);
		color: var(--text-secondary);
		cursor: pointer;
	}
	.drive-app__crumb[aria-current='page'] {
		color: var(--text-primary);
		font-weight: 600;
	}
	.drive-app__crumb:hover {
		background: var(--surface-hover);
	}
	.drive-app__crumb:focus-visible {
		outline: none;
		box-shadow: var(--focus-ring);
	}
	.drive-app__crumb-sep {
		color: var(--text-tertiary);
		font-size: var(--text-xs);
	}
	.drive-app__folder-error {
		display: flex;
		align-items: center;
		gap: var(--space-2);
		flex-wrap: wrap;
		padding: var(--space-2) var(--space-3);
		background: var(--danger-bg);
		color: var(--danger-fg);
		font-size: var(--text-sm);
		border-bottom: 1px solid var(--border-default);
	}
	.drive-app__folder-error span {
		flex: 1;
		min-width: 0;
	}
	.drive-app__search-scope {
		margin: 0;
		padding: var(--space-1) var(--space-3) 0;
		font-size: var(--text-xs);
		color: var(--text-caption);
	}
	.ns-form__error {
		font-size: var(--text-sm);
		color: var(--danger-fg);
		background: var(--danger-bg);
		padding: var(--space-2);
		border-radius: var(--radius-sm);
		margin: 0;
	}
	.drive-app__file-input {
		position: absolute;
		width: 1px;
		height: 1px;
		overflow: hidden;
		clip-path: inset(50%);
	}
	.drive-app__panes {
		flex: 1;
		display: flex;
		min-height: 0;
		position: relative;
	}
	.ns-form {
		display: flex;
		flex-direction: column;
		gap: var(--space-3);
	}
	.ns-form__warning {
		font-size: var(--text-sm);
		color: var(--warning-fg);
		background: var(--warning-bg);
		padding: var(--space-2);
		border-radius: var(--radius-sm);
	}

	/* ── P6 Task 13: search results ──────────────────────────────────────── */
	.drive-app__search-results {
		border-bottom: 1px solid var(--border-default);
		max-height: 280px;
		overflow-y: auto;
	}
	.drive-app__search-status,
	.drive-app__search-count {
		margin: 0;
		padding: var(--space-2) var(--space-3);
		font-size: var(--text-sm);
		color: var(--text-caption);
	}
	.drive-app__search-list {
		list-style: none;
		margin: 0;
		padding: 0 var(--space-2) var(--space-2);
	}
	.drive-app__search-row {
		display: flex;
		align-items: center;
		gap: var(--space-2);
		width: 100%;
		padding: var(--space-2);
		border: none;
		background: none;
		border-radius: var(--radius-sm);
		cursor: pointer;
		text-align: left;
		font-size: var(--text-sm);
		color: var(--text-primary);
	}
	.drive-app__search-row:hover {
		background: var(--surface-hover);
	}
	.drive-app__search-row:focus-visible {
		outline: none;
		box-shadow: var(--focus-ring);
	}
	.drive-app__search-name {
		flex: 1;
		overflow: hidden;
		text-overflow: ellipsis;
		white-space: nowrap;
	}
	.drive-app__search-size {
		font-size: var(--text-xs);
		color: var(--text-caption);
		flex-shrink: 0;
	}

	/* ── P6 Task 17: "space as of…" view ─────────────────────────────────── */
	.drive-app__asof-banner {
		display: flex;
		align-items: center;
		gap: var(--space-2);
		padding: var(--space-2) var(--space-3);
		background: var(--info-bg);
		color: var(--info-fg);
		font-size: var(--text-sm);
	}
	.drive-app__asof-banner span {
		flex: 1;
	}
	.drive-app__asof-list {
		flex: 1;
		min-width: 0;
		overflow-y: auto;
	}
	.drive-app__asof-row {
		display: flex;
		align-items: center;
		gap: var(--space-2);
		padding: var(--space-1) var(--space-2);
	}
	.drive-app__asof-badge {
		display: inline-flex;
		align-items: center;
		gap: 3px;
		font-size: var(--text-xs);
		color: var(--warning-fg);
		flex-shrink: 0;
	}

	@media (max-width: 768px) {
		.drive-app__toolbar-actions {
			width: 100%;
			flex-wrap: wrap;
			overflow-x: visible;
			padding-bottom: 1px;
		}
		.drive-app__toolbar-actions :global(button) {
			flex: 0 0 auto;
		}
		.drive-app__breadcrumb :global(.drive-app__up-btn),
		.drive-app__crumb {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (max-width: 767px) {
		.drive-app__body {
			flex-direction: column;
			overflow-y: auto;
		}
		.drive-app__main {
			flex: 1 0 auto;
		}
		.drive-app__toolbar {
			align-items: stretch;
			gap: var(--space-2);
			padding: var(--space-2);
		}
		.drive-app__space-name {
			width: 100%;
			overflow: hidden;
			text-overflow: ellipsis;
			white-space: nowrap;
		}
		.drive-app__search {
			flex: 1 1 100%;
			min-width: 0;
			max-width: none;
		}
		.drive-app__search :global(.sj-select-wrap) {
			flex-basis: 140px;
		}
		.drive-app__panes {
			/* Keep the tree and file rows reachable below the wrapped toolbar. */
			min-height: calc(6 * var(--touch-target-min));
			flex-direction: column;
			overflow: hidden;
		}
	}

	@media (pointer: coarse) {
		.drive-app__breadcrumb :global(.drive-app__up-btn),
		.drive-app__crumb {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}
</style>
