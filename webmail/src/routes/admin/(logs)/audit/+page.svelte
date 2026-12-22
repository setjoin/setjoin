<svelte:options runes={true} />

<script lang='ts'>
	import { onDestroy, onMount, tick, untrack } from 'svelte';
	import { SvelteSet } from 'svelte/reactivity';
	import {
		Table, Card, Button, Pagination,
		EmptyState, ListSkeleton, Spinner, Tooltip, type TableColumn,
	} from '$lib/components/ui';
	import {
		fetchAuditLog, exportAuditCSV, verifyAuditChain,
		getAuditPolicy, putAuditPolicy,
		type AuditEntry, type AuditPolicy,
	} from '$lib/admin/client';
	import { auditActionChip } from '$lib/admin/audit';
	import {
		auditReviewText, evaluateAuditVerification, formatAuditActor,
		formatAuditDateTime, formatAuditState, formatAuditTargetDisplay,
		formatAuditText, isAuditCsvMediaType, isAuthorizationMessage,
		parseAuditCsv, readAdminErrorStatus, validateAuditList,
	} from '$lib/admin/auditReview';
	import { parseError } from '$lib/errors';
	import { downloadBlob } from '$lib/utils/downloadBlob';
	import { t } from '$lib/i18n';
	import Icon from '$lib/components/Icon.svelte';
	import Dialog from '$lib/components/ui/Dialog.svelte';
	import { useUnsavedGuard } from '$lib/composables/unsaved-guard.svelte';
	import UnsavedGuardDialog from '$lib/composables/UnsavedGuardDialog.svelte';
	import { adminPermissions, authInitializing, authenticated, user } from '$lib/stores/auth';
	import { jmapSession, sessionResolved } from '$lib/stores/session';

	type CopyParams = Record<string, string | number>;
	type VerifyState = 'idle' | 'verifying' | 'intact' | 'invalid' | 'incomplete' | 'error';
	type ExportContext = 'normal' | 'evidence';

	interface ListRequest {
		q?: string;
		action?: string;
		limit: number;
		offset: number;
		page: number;
		pageSize: number;
	}

	interface PreparedExport {
		blob: Blob;
		filename: string;
		generation: number;
		identity: string;
	}

	function tr(key: string, fallback: string, params?: CopyParams): string {
		return auditReviewText(key, fallback, params);
	}

	const PAGE_LIMIT_MAX = 100;
	const OFFSET_MAX = 1000000;
	const DEFAULT_PAGE_SIZE = 50;

	// ── policy editor state ────────────────────────────────────────────────
	const AREA_CHIPS = ['roles', 'identity', 'audit', 'security', 'system'];

	let policy = $state<AuditPolicy | null>(null);
	let policyLoading = $state(true);
	let policyError = $state('');
	let draftLevel = $state<'lean' | 'full'>('lean');
	let draftAreas = $state<string[]>([]);
	let policySaving = $state(false);
	let policySuccess = $state(false);
	let showConfirmLower = $state(false);
	let confirmReason = $state('');

	const policyDirty = $derived(
		policy !== null && (
			draftLevel !== policy.level ||
			JSON.stringify([...draftAreas].sort()) !== JSON.stringify([...policy.reasonRequiredAreas].sort())
		)
	);

	const unsavedGuard = useUnsavedGuard(() => policyDirty);

	const isLowering = $derived(
		policy !== null && (
			(policy.level === 'full' && draftLevel === 'lean') ||
			policy.reasonRequiredAreas.some((a) => !draftAreas.includes(a))
		)
	);

	async function loadPolicy() {
		policyLoading = true;
		policyError = '';
		try {
			policy = await getAuditPolicy();
			draftLevel = policy.level;
			draftAreas = [...policy.reasonRequiredAreas];
		} catch (e) {
			policyError = parseError(e).message;
		} finally {
			policyLoading = false;
		}
	}

	function onSavePolicy() {
		if (!policyDirty) return;
		if (isLowering) {
			confirmReason = '';
			showConfirmLower = true;
		} else {
			void doSavePolicy('');
		}
	}

	async function doSavePolicy(reason: string) {
		showConfirmLower = false;
		policySaving = true;
		policyError = '';
		try {
			await putAuditPolicy({ level: draftLevel, reasonRequiredAreas: draftAreas, reason });
			policy = { level: draftLevel, reasonRequiredAreas: [...draftAreas] };
			policySuccess = true;
			setTimeout(() => { policySuccess = false; }, 3000);
		} catch (e) {
			policyError = parseError(e).message;
		} finally {
			policySaving = false;
		}
	}

	function toggleArea(area: string) {
		if (draftAreas.includes(area)) {
			draftAreas = draftAreas.filter((a) => a !== area);
		} else {
			draftAreas = [...draftAreas, area];
		}
	}

	const confirmTrimmed = $derived(confirmReason.trim());
	const canConfirm = $derived(confirmTrimmed.length > 0);

	// ── access state ──────────────────────────────────────────────────────
	const consoleIds = $derived.by((): string[] => {
		const session = $jmapSession as unknown as { capabilities?: Record<string, unknown> } | null;
		const capabilities = session?.capabilities?.['urn:setjoin:params:jmap:mail'];
		if (!capabilities || typeof capabilities !== 'object') return [];
		const admin = (capabilities as Record<string, unknown>)['admin'];
		if (!admin || typeof admin !== 'object') return [];
		const consoles = (admin as Record<string, unknown>)['consoles'];
		if (!Array.isArray(consoles)) return [];
		return consoles.filter((value): value is string => typeof value === 'string');
	});

	const authReady = $derived($sessionResolved && !$authInitializing && $authenticated && $user != null);
	const canRead = $derived(authReady && consoleIds.includes('logs') && $adminPermissions.includes('audit.read'));
	const canExport = $derived(canRead && $adminPermissions.includes('audit.export'));
	const readKey = $derived([
		authReady,
		consoleIds.includes('logs'),
		$adminPermissions.includes('audit.read'),
		$user?.userId ?? '',
		$user?.email ?? '',
	].join('|'));
	const exportIdentity = $derived([
		readKey,
		$adminPermissions.includes('audit.export'),
	].join('|'));

	// ── list state ────────────────────────────────────────────────────────
	let items = $state<AuditEntry[]>([]);
	let total = $state(0);
	let loading = $state(false);
	let listError = $state('');
	let retryListRequest = $state<ListRequest | null>(null);
	let draftQuery = $state('');
	let draftAction = $state('');
	let appliedQuery = $state('');
	let appliedAction = $state('');
	let page = $state(1);
	let pageSize = $state(DEFAULT_PAGE_SIZE);
	let debounceId: ReturnType<typeof setTimeout> | null = null;
	let listGeneration = 0;
	let activeReadKey = '';
	let unfilteredEstimate = $state<{ count: number; at: string } | null>(null);

	// ── verification state ────────────────────────────────────────────────
	let verifyState = $state<VerifyState>('idle');
	let verifyRowsById = $state<ReadonlyMap<number, boolean>>(new Map());
	let verifyFromId = $state(0);
	let verifyToId = $state(0);
	let verifyFirstInvalidId = $state<number | null>(null);
	let verifyChainBreak = $state(false);
	let verifyMessage = $state('');
	let verifyRetryRequest = $state<{ fromId: number; toId: number } | null>(null);
	let verifyGeneration = 0;

	// ── export dialog state ───────────────────────────────────────────────
	let exportContext = $state<ExportContext>('normal');
	let exportDialogOpen = $state(false);
	let exportPreparing = $state(false);
	let exportError = $state('');
	let exportRetryable = $state(false);
	let exportPrepared = $state<PreparedExport | null>(null);
	let exportRecordCount = $state<number | null>(null);
	let exportGeneration = 0;
	let exportTriggerWrap = $state<HTMLSpanElement | undefined>(undefined);
	let evidenceTriggerWrap = $state<HTMLSpanElement | undefined>(undefined);

	const columns = $derived.by((): TableColumn[] => [
		{ key: 'id', label: tr('admin.audit_review.col.id', 'ID'), mono: true },
		{ key: 'occurredAt', label: tr('admin.audit_review.col.timestamp', 'Timestamp'), mono: true },
		{ key: 'actor', label: tr('admin.audit_review.col.actor', 'Actor'), mono: true },
		{ key: 'ip', label: tr('admin.audit_review.col.source_ip', 'Source IP'), mono: true },
		{ key: 'action', label: tr('admin.audit_review.col.action', 'Action') },
		{ key: 'target', label: tr('admin.audit_review.col.target', 'Target'), mono: true },
		{ key: 'notes', label: tr('admin.audit_review.col.notes', 'Notes') },
		{ key: 'protocol', label: tr('admin.audit_review.col.protocol', 'Protocol'), mono: true },
		{ key: 'verification', label: tr('admin.audit_review.col.verification', 'Verification') },
	]);

	const tableRows = $derived.by((): Record<string, unknown>[] => items.map((item) => {
		const missing = tr('admin.audit_review.not_recorded', 'Not recorded');
		const hasBefore = item.beforeState !== undefined;
		const hasAfter = item.afterState !== undefined;
		return {
			_id: item.id,
			id: item.id,
			occurredAt: formatAuditDateTime(item.occurredAt),
			actor: formatAuditActor(item.userEmail, item.userId),
			ip: formatAuditText(item.ip),
			action: item.action,
			target: formatAuditTargetDisplay(item.targetType, item.targetId),
			notes: formatAuditText(item.notes),
			protocol: missing,
			hasChanges: hasBefore || hasAfter,
			beforeState: hasBefore ? formatAuditState(item.beforeState) : missing,
			afterState: hasAfter ? formatAuditState(item.afterState) : missing,
		};
	}));

	const verifyRange = $derived.by((): { fromId: number; toId: number } | null => {
		if (items.length === 0) return null;
		const seen = new SvelteSet<number>();
		let fromId = Number.POSITIVE_INFINITY;
		let toId = 0;
		for (const item of items) {
			if (!Number.isSafeInteger(item.id) || item.id <= 0) return null;
			if (seen.has(item.id)) return null;
			seen.add(item.id);
			if (item.id < fromId) fromId = item.id;
			if (item.id > toId) toId = item.id;
		}
		if (!Number.isSafeInteger(fromId) || !Number.isSafeInteger(toId) || fromId > toId) return null;
		return { fromId, toId };
	});

	const verifyDisabled = $derived(
		!canRead || loading || listError !== '' || verifyRange === null || verifyState === 'verifying'
	);
	const hasVerificationResult = $derived(
		verifyState === 'intact' || verifyState === 'invalid' || verifyState === 'incomplete'
	);
	const exportInterval = $derived(
		hasVerificationResult && verifyFromId > 0 && verifyToId >= verifyFromId
			? { fromId: verifyFromId, toId: verifyToId }
			: null
	);

	function clearVerification() {
		verifyGeneration += 1;
		verifyState = 'idle';
		verifyRowsById = new Map();
		verifyFromId = 0;
		verifyToId = 0;
		verifyFirstInvalidId = null;
		verifyChainBreak = false;
		verifyMessage = '';
		verifyRetryRequest = null;
	}

	function resetExportDialogState() {
		exportGeneration += 1;
		exportDialogOpen = false;
		exportPreparing = false;
		exportError = '';
		exportRetryable = false;
		exportPrepared = null;
		exportRecordCount = null;
	}

	function clearListState() {
		listGeneration += 1;
		items = [];
		total = 0;
		loading = false;
		listError = '';
		retryListRequest = null;
		clearVerification();
		resetExportDialogState();
	}

	function buildListRequest(
		targetPage: number,
		qValue = appliedQuery,
		actionValue = appliedAction,
	): ListRequest {
		const limit = Math.min(PAGE_LIMIT_MAX, Math.max(1, pageSize));
		const rawOffset = Math.max(0, (Math.max(1, targetPage) - 1) * limit);
		const offset = Math.min(rawOffset, OFFSET_MAX);
		return {
			q: qValue.length > 0 ? qValue : undefined,
			action: actionValue.length > 0 ? actionValue : undefined,
			limit,
			offset,
			page: Math.max(1, targetPage),
			pageSize: limit,
		};
	}

	async function loadList(request: ListRequest): Promise<void> {
		const token = ++listGeneration;
		loading = true;
		listError = '';
		retryListRequest = null;
		clearVerification();
		resetExportDialogState();
		try {
			const data = await fetchAuditLog({
				q: request.q,
				action: request.action,
				limit: request.limit,
				offset: request.offset,
			});
			if (token !== listGeneration) return;
			const checked = validateAuditList(data);
			loading = false;
			if (!checked.ok) {
				listError = tr(
					'admin.audit_review.list.malformed',
					'The audit list response was malformed. Try again.',
				);
				retryListRequest = request;
				return;
			}
			items = checked.items;
			total = checked.total;
			retryListRequest = null;
			listError = '';
			if (!request.q && !request.action) {
				unfilteredEstimate = { count: checked.total, at: new Date().toISOString() };
			}
		} catch (e) {
			if (token !== listGeneration) return;
			loading = false;
			const parsed = parseError(e);
			const status = readAdminErrorStatus(e) ?? readAdminErrorStatus(parsed);
			if (status === 401 || status === 403 || isAuthorizationMessage(parsed.message)) {
				items = [];
				total = 0;
				listError = tr('admin.audit_review.list.denied', 'Audit access was denied.');
				retryListRequest = null;
				return;
			}
			listError = tr('admin.audit_review.list.failed', 'Could not load audit entries. Try again.');
			retryListRequest = request;
		}
	}

	function retryList() {
		const request = retryListRequest;
		if (!request || loading || !canRead) return;
		void loadList(request);
	}

	function applyFilters() {
		if (debounceId !== null) {
			clearTimeout(debounceId);
			debounceId = null;
		}
		appliedQuery = draftQuery;
		appliedAction = draftAction;
		page = 1;
		if (!canRead) return;
		void loadList(buildListRequest(1, appliedQuery, appliedAction));
	}

	function scheduleFilterApply() {
		if (debounceId !== null) clearTimeout(debounceId);
		debounceId = setTimeout(() => {
			debounceId = null;
			applyFilters();
		}, 300);
	}

	function onPageChange(nextPage: number) {
		if (!canRead) return;
		page = Math.max(1, nextPage);
		void loadList(buildListRequest(page));
	}

	function onPageSizeChange(nextSize: number) {
		const limit = Math.min(PAGE_LIMIT_MAX, Math.max(1, nextSize));
		pageSize = limit;
		page = 1;
		if (!canRead) return;
		void loadList(buildListRequest(1));
	}

	function discardAuditListForDeniedVerification() {
		listGeneration += 1;
		items = [];
		total = 0;
		loading = false;
		retryListRequest = null;
		listError = tr('admin.audit_review.verify.denied', 'Audit access was denied. The list was cleared.');
		clearVerification();
		resetExportDialogState();
	}

	async function runVerification(fromId: number, toId: number): Promise<void> {
		clearVerification();
		const token = ++verifyGeneration;
		verifyFromId = fromId;
		verifyToId = toId;
		verifyState = 'verifying';
		const displayed = items.map((item) => ({
			id: item.id,
			occurredAt: item.occurredAt,
			action: item.action,
		}));
		try {
			const payload = await verifyAuditChain(fromId, toId);
			if (token !== verifyGeneration) return;
			const outcome = evaluateAuditVerification(payload, fromId, toId, displayed);
			verifyRowsById = outcome.rowsById;
			verifyFirstInvalidId = outcome.firstInvalidId;
			verifyChainBreak = outcome.chainBreak;
			if (outcome.status === 'intact') {
				verifyState = 'intact';
			} else if (outcome.status === 'invalid') {
				verifyState = 'invalid';
			} else {
				verifyState = 'incomplete';
			}
		} catch (e) {
			if (token !== verifyGeneration) return;
			const parsed = parseError(e);
			const status = readAdminErrorStatus(e) ?? readAdminErrorStatus(parsed);
			if (status === 401 || status === 403 || isAuthorizationMessage(parsed.message)) {
				discardAuditListForDeniedVerification();
				return;
			}
			verifyState = 'error';
			verifyRowsById = new Map();
			verifyFirstInvalidId = null;
			verifyChainBreak = false;
			verifyMessage = tr(
				'admin.audit_review.verify.failed',
				'Could not verify the selected rows. Try again.',
			);
			verifyRetryRequest = { fromId, toId };
		}
	}

	async function onVerify(): Promise<void> {
		const range = verifyRange;
		if (!range || !canRead) return;
		await runVerification(range.fromId, range.toId);
	}

	function retryVerification() {
		const request = verifyRetryRequest;
		if (!request || verifyState === 'verifying' || !canRead) return;
		void runVerification(request.fromId, request.toId);
	}

	function openExportDialog(context: ExportContext) {
		if (!canExport || exportPreparing) return;
		exportContext = context;
		exportGeneration += 1;
		exportDialogOpen = true;
		exportPreparing = false;
		exportError = '';
		exportRetryable = false;
		exportPrepared = null;
		exportRecordCount = null;
	}

	async function closeExportDialog(restoreFocus = false): Promise<void> {
		const context = exportContext;
		exportGeneration += 1;
		exportDialogOpen = false;
		exportPreparing = false;
		exportError = '';
		exportRetryable = false;
		exportPrepared = null;
		exportRecordCount = null;
		if (restoreFocus) {
			await tick();
			const wrap = context === 'evidence' ? evidenceTriggerWrap : exportTriggerWrap;
			wrap?.querySelector<HTMLButtonElement>('button')?.focus();
		}
	}

	async function prepareExport(): Promise<void> {
		if (!exportDialogOpen || !canExport || exportPreparing) return;
		const identity = exportIdentity;
		const token = ++exportGeneration;
		exportPreparing = true;
		exportError = '';
		exportRetryable = false;
		exportPrepared = null;
		exportRecordCount = null;
		try {
			const blob = await exportAuditCSV();
			if (
				token !== exportGeneration ||
				!exportDialogOpen ||
				!canExport ||
				exportIdentity !== identity
			) return;
			if (!isAuditCsvMediaType(blob.type)) {
				exportPreparing = false;
				exportError = tr(
					'admin.audit_review.export.invalid',
					'The prepared file does not match the audit CSV contract. Try again.',
				);
				exportRetryable = true;
				return;
			}
			const text = await blob.text();
			if (
				token !== exportGeneration ||
				!exportDialogOpen ||
				!canExport ||
				exportIdentity !== identity
			) return;
			const parsedCsv = parseAuditCsv(text);
			if (!parsedCsv.ok) {
				exportPreparing = false;
				exportError = tr(
					'admin.audit_review.export.invalid',
					'The prepared file does not match the audit CSV contract. Try again.',
				);
				exportRetryable = true;
				return;
			}
			exportPrepared = { blob, filename: 'audit-log.csv', generation: token, identity };
			exportRecordCount = parsedCsv.recordCount;
			exportPreparing = false;
		} catch (e) {
			if (
				token !== exportGeneration ||
				!exportDialogOpen ||
				!canExport ||
				exportIdentity !== identity
			) return;
			exportPreparing = false;
			exportPrepared = null;
			exportRecordCount = null;
			const parsed = parseError(e);
			const status = readAdminErrorStatus(e) ?? readAdminErrorStatus(parsed);
			if (status === 401 || status === 403 || isAuthorizationMessage(parsed.message)) {
				exportError = tr('admin.audit_review.export.denied', 'Export not permitted for this account.');
				exportRetryable = false;
				return;
			}
			exportError = tr(
				'admin.audit_review.export.failed',
				'The audit file could not be prepared. Try again.',
			);
			exportRetryable = true;
		}
	}

	function downloadPreparedExport() {
		const prepared = exportPrepared;
		if (!canExport || prepared === null) return;
		if (prepared.generation !== exportGeneration || prepared.identity !== exportIdentity) {
			exportPrepared = null;
			exportRecordCount = null;
			return;
		}
		exportPrepared = null;
		downloadBlob(prepared.blob, prepared.filename);
		void closeExportDialog(true);
	}

	onMount(() => {
		void loadPolicy();
	});

	onDestroy(() => {
		if (debounceId !== null) clearTimeout(debounceId);
	});

	$effect(() => {
		const readable = canRead;
		const key = readKey;
		if (!readable) {
			if (activeReadKey !== '') {
				activeReadKey = '';
				untrack(() => {
					clearListState();
					page = 1;
				});
			}
			return;
		}
		if (key === activeReadKey) return;
		activeReadKey = key;
		untrack(() => {
			clearListState();
			page = 1;
			void loadList(buildListRequest(1));
		});
	});

	$effect(() => {
		if (canExport) return;
		untrack(() => {
			if (
				!exportDialogOpen && !exportPreparing && !exportPrepared &&
				exportError === '' && exportRecordCount === null
			) return;
			exportGeneration += 1;
			exportDialogOpen = false;
			exportPreparing = false;
			exportError = '';
			exportRetryable = false;
			exportPrepared = null;
			exportRecordCount = null;
		});
	});
</script>

<header class='page-header'>
	<div class='page-header-left'>
		<h1>{t('admin.sidebar.audit')}</h1>
		<p class='page-desc'>
			{tr('admin.audit_review.description', 'Every admin action and security event recorded by the audit service.')}
		</p>
	</div>
	<div class='page-header-actions'>
		<span bind:this={exportTriggerWrap} class='export-trigger-wrap'>
			<Button
				variant='secondary'
				size='sm'
				disabled={!canExport || loading}
				onclick={() => openExportDialog('normal')}
			>
				<Icon name='Download' size={14} strokeWidth={1.75} aria-hidden='true' />
				{tr('admin.audit_review.export.trigger', 'Export CSV')}
			</Button>
		</span>
		<Tooltip text={t('admin.audit.verify.tooltip_action')}>
			<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
			<span tabindex={0} style='display:inline-flex'>
				<Button
					variant='secondary'
					size='sm'
					onclick={() => void onVerify()}
					disabled={verifyDisabled}
				>
					<Icon name='ShieldCheck' size={14} strokeWidth={1.75} aria-hidden='true' />
					{t('admin.audit.verify')}
				</Button>
			</span>
		</Tooltip>
	</div>
</header>

<div class='filter-bar'>
	<div class='filter-field'>
		<label class='filter-label' for='audit-review-search'>
			{tr('admin.audit_review.filter.events', 'Filter events')}
		</label>
		<input
			id='audit-review-search'
			class='filter-input'
			type='text'
			placeholder={tr('admin.audit_review.filter.events_placeholder', 'Filter events...')}
			bind:value={draftQuery}
			oninput={scheduleFilterApply}
		/>
	</div>
	<div class='filter-field'>
		<label class='filter-label' for='audit-review-action'>
			{tr('admin.audit_review.filter.action', 'Action')}
		</label>
		<input
			id='audit-review-action'
			class='filter-input'
			type='text'
			placeholder={tr('admin.audit_review.filter.action_placeholder', 'e.g. account.update')}
			bind:value={draftAction}
			oninput={scheduleFilterApply}
		/>
	</div>
</div>

<p class='audit-order'>{tr('admin.audit_review.order', 'Fixed order: newest first')}</p>

{#if verifyState === 'verifying'}
	<div class='verify-banner verify-banner--verifying' role='status'>
		<Spinner size={16} />
		<span>
			{tr('admin.audit_review.verify.verifying', 'Verifying rows {from}–{to}…', { from: verifyFromId, to: verifyToId })}
		</span>
	</div>
{:else if verifyState === 'intact'}
	<div class='verify-banner verify-banner--intact' role='status' aria-live='polite'>
		<Icon name='ShieldCheck' size={16} strokeWidth={1.75} aria-hidden='true' />
		<span>
			{tr('admin.audit_review.verify.intact', 'Chain intact — rows {from}–{to} verified.', { from: verifyFromId, to: verifyToId })}
		</span>
	</div>
{:else if verifyState === 'invalid' && verifyChainBreak}
	<div class='verify-banner verify-banner--tamper' role='alert' aria-live='assertive'>
		<div class='verify-banner__body'>
			<Icon name='ShieldAlert' size={18} strokeWidth={1.75} aria-hidden='true' />
			<div>
				<strong>{tr('admin.audit_review.verify.tamper', 'Tamper detected')}</strong>
				<span>
					{tr('admin.audit_review.verify.tamper_body', ' — the chain breaks at row {row}. Entries after this point cannot be trusted.', { row: verifyFirstInvalidId ?? '?' })}
				</span>
			</div>
		</div>
	</div>
{:else if verifyState === 'invalid' || verifyState === 'incomplete'}
	<div class='verify-banner verify-banner--tamper' role='alert' aria-live='assertive'>
		<div class='verify-banner__body'>
			<Icon name='ShieldAlert' size={18} strokeWidth={1.75} aria-hidden='true' />
			{#if verifyState === 'invalid'}
				<span class='verify-banner__message'>
					{tr('admin.audit_review.verify.invalid_row', 'Verification incomplete — row {row} has an invalid verdict. Full coverage could not be confirmed.', { row: verifyFirstInvalidId ?? '?' })}
				</span>
			{:else if verifyFirstInvalidId !== null}
				<span class='verify-banner__message'>
					{tr('admin.audit_review.verify.invalid_row_incomplete', 'Verification incomplete — row {row} has an invalid verdict and full coverage could not be confirmed.', { row: verifyFirstInvalidId })}
				</span>
			{:else if verifyRowsById.size === 0}
				<span class='verify-banner__message'>
					{tr('admin.audit_review.verify.no_records', 'Verification incomplete — no verification records were returned; full coverage could not be confirmed.')}
				</span>
			{:else}
				<span class='verify-banner__message'>
					{tr('admin.audit_review.verify.partial', 'Verification incomplete — full coverage could not be confirmed from the returned chain.')}
				</span>
			{/if}
		</div>
	</div>
{:else if verifyState === 'error'}
	<div class='verify-banner verify-banner--tamper' role='alert' aria-live='assertive'>
		<div class='verify-banner__body'>
			<Icon name='ShieldAlert' size={18} strokeWidth={1.75} aria-hidden='true' />
			<div>
				<strong>{tr('admin.audit_review.verify.failed_title', 'Verification failed')}</strong>
				<span> — {verifyMessage}</span>
			</div>
		</div>
		<Button variant='secondary' size='sm' disabled={!canRead} onclick={retryVerification}>
			{tr('admin.audit_review.retry', 'Retry')}
		</Button>
	</div>
{/if}

{#if hasVerificationResult}
	<p class='verify-note'>
		{tr('admin.audit_review.verify.outside_filter', 'The inclusive verified ID range can include records outside the current filter; rows outside this page are not shown here.')}
	</p>
	<div class='verify-actions'>
		<span bind:this={evidenceTriggerWrap} class='export-trigger-wrap'>
			<Button
				variant='secondary'
				size='sm'
				disabled={!canExport}
				onclick={() => openExportDialog('evidence')}
			>
				<Icon name='Download' size={14} strokeWidth={1.75} aria-hidden='true' />
				{tr('admin.audit_review.export.evidence_trigger', 'Export evidence (CSV)')}
			</Button>
		</span>
	</div>
{/if}

{#if loading && items.length === 0}
	<ListSkeleton rows={6} variant='table' label={t('loading.admin')} />
{:else}
	{#if listError}
		<div class='audit-error audit-error--inline' role='alert'>
			<Icon name='FileSearch' size={24} strokeWidth={1.75} aria-hidden='true' />
			<div>{listError}</div>
			{#if retryListRequest}
				<Button variant='secondary' size='sm' disabled={loading} onclick={retryList}>
					{tr('admin.audit_review.retry', 'Retry')}
				</Button>
			{/if}
		</div>
	{/if}

	{#if items.length === 0 && !loading && !listError}
		<EmptyState
			title={total === 0
				? tr('admin.audit_review.empty', 'No audit entries')
				: tr('admin.audit_review.empty_page', 'No audit entries on this page')}
			watermark={true}
		/>
	{:else if items.length > 0}
		<Card flush={true}>
			<Table
				columns={columns}
				rows={tableRows}
				rowClass={(row) => {
					const id = Number(row['_id']);
					return verifyRowsById.get(id) === false ? 'row--tamper' : '';
				}}
			>
				{#snippet cell(row, col)}
					{@const key = String(col.key)}
					{#if key === 'id'}
						<span class='mono'>{String(row['id'] ?? '')}</span>
					{:else if key === 'occurredAt'}
						<span class='cell-time'>{String(row['occurredAt'] ?? '')}</span>
					{:else if key === 'actor'}
						<span>{String(row['actor'] ?? '')}</span>
					{:else if key === 'ip'}
						<span class='mono'>{String(row['ip'] ?? '')}</span>
					{:else if key === 'action'}
						<code class='action-chip'>{auditActionChip(String(row['action'] ?? ''))}</code>
					{:else if key === 'target'}
						<span>{String(row['target'] ?? '')}</span>
					{:else if key === 'notes'}
						<span>{String(row['notes'] ?? '')}</span>
						{#if row['hasChanges'] === true}
							<details class='change-details'>
								<summary>{tr('admin.audit_review.show_changes', 'Show changes (before and after)')}</summary>
								<div class='change-grid'>
									<div>
										<span class='change-label'>{tr('admin.audit_review.before', 'Before')}</span>
										<pre class='change-value'>{String(row['beforeState'] ?? '')}</pre>
									</div>
									<div>
										<span class='change-label'>{tr('admin.audit_review.after', 'After')}</span>
										<pre class='change-value'>{String(row['afterState'] ?? '')}</pre>
									</div>
								</div>
							</details>
						{/if}
					{:else if key === 'protocol'}
						<span class='proto-label'>{String(row['protocol'] ?? '')}</span>
					{:else if key === 'verification'}
						{@const rowId = Number(row['_id'])}
						{@const isValid = verifyRowsById.get(rowId)}
						{#if isValid === true}
							<Tooltip text={t('admin.audit.verify.tooltip_valid')}>
								<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
								<span class='validity-cell validity-cell--ok' aria-label='valid' tabindex='0'>
									<Icon name='ShieldCheck' size={13} strokeWidth={2} aria-hidden='true' />
									<span class='sr-only'>valid</span>
								</span>
							</Tooltip>
						{:else if isValid === false}
							<Tooltip text={t('admin.audit.verify.tooltip_invalid')}>
								<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
								<span class='validity-cell validity-cell--bad' aria-label='INVALID' tabindex='0'>
									<Icon name='ShieldAlert' size={13} strokeWidth={2} aria-hidden='true' />
									<span class='sr-only'>INVALID</span>
								</span>
							</Tooltip>
						{:else}
							<span class='not-verified'>{tr('admin.audit_review.not_verified', 'Not verified')}</span>
						{/if}
					{/if}
				{/snippet}

				{#snippet footer()}
					<Pagination
						page={page}
						pageSize={pageSize}
						total={total}
						pageSizeOptions={[25, 50, 100]}
						onPageChange={onPageChange}
						onPageSizeChange={onPageSizeChange}
					/>
				{/snippet}
			</Table>
		</Card>
	{/if}
{/if}

<Dialog
	open={exportDialogOpen}
	title={tr('admin.audit_review.export.title', 'Export audit CSV')}
	wide={true}
	onClose={() => void closeExportDialog(true)}
>
	{#snippet children()}
		<div class='export-explanation'>
			<p>
				{tr('admin.audit_review.export.fixed_scope', 'This action prepares the fixed organization-wide audit CSV: the latest up to 10,000 entries, newest first, using the server eight CSV fields. The file is unfiltered; the page search, action filter, page, and verification filters do not apply. Both export actions download this same fixed file and no separate evidence package is created.')}
			</p>
			<p>
				<strong>{tr('admin.audit_review.export.view', 'Current page view:')}</strong>
				{#if appliedQuery.length > 0 || appliedAction.length > 0}
					{tr('admin.audit_review.export.view_filters', ' search {q}, action {action}, page {page}', { q: appliedQuery || tr('admin.audit_review.export.none', 'none'), action: appliedAction || tr('admin.audit_review.export.none', 'none'), page })}
				{:else}
					{tr('admin.audit_review.export.view_unfiltered', ' unfiltered page view, page {page}', { page })}
				{/if}
			</p>
			<p>
				{#if exportInterval}
					{tr('admin.audit_review.export.interval', 'Verified interval shown for context: IDs {from}–{to} inclusive. The file does not use this interval and can include entries outside it.', { from: exportInterval.fromId, to: exportInterval.toId })}
				{:else}
					{tr('admin.audit_review.export.no_interval', 'No verification interval is selected.')}
				{/if}
			</p>
			<p>
				{tr('admin.audit_review.export.counts', 'Loaded rows: {loaded}. Matching rows in the current view: {matching}. The unfiltered file has no preview count; these page counts do not describe the file.', { loaded: items.length, matching: total })}
			</p>
			{#if unfilteredEstimate}
				<p>
					{tr('admin.audit_review.export.estimate', 'Last unfiltered read at {at}: {count} entries (time-stamped estimate only, not the file count).', { at: formatAuditDateTime(unfilteredEstimate.at), count: unfilteredEstimate.count })}
				</p>
			{:else}
				<p>
					{tr('admin.audit_review.export.no_estimate', 'No unfiltered count has been loaded; the file has no preview count.')}
				</p>
			{/if}
			{#if exportPreparing}
				<p role='status'>{tr('admin.audit_review.export.preparing', 'Preparing…')}</p>
			{/if}
			{#if exportError !== ''}
				<p class='export-error' role='alert'>{exportError}</p>
			{/if}
			{#if exportPrepared !== null && exportRecordCount !== null}
				<p role='status'>
					{tr('admin.audit_review.export.prepared', 'Prepared file: {count} records.', { count: exportRecordCount })}
				</p>
			{/if}
		</div>
	{/snippet}
	{#snippet footer()}
		{#if exportPrepared !== null}
			<Button variant='primary' size='sm' disabled={!canExport} onclick={downloadPreparedExport}>
				<Icon name='Download' size={14} strokeWidth={1.75} aria-hidden='true' />
				{tr('admin.audit_review.export.download', 'Download CSV')}
			</Button>
		{:else if exportPreparing}
			<Button variant='primary' size='sm' disabled={true}>
				{tr('admin.audit_review.export.preparing', 'Preparing…')}
			</Button>
		{:else if exportError !== ''}
			{#if exportRetryable}
				<Button variant='secondary' size='sm' disabled={!canExport} onclick={() => void prepareExport()}>
					{tr('admin.audit_review.retry', 'Retry')}
				</Button>
			{/if}
		{:else}
			<Button variant='primary' size='sm' disabled={!canExport} onclick={() => void prepareExport()}>
				{tr('admin.audit_review.export.prepare', 'Prepare CSV')}
			</Button>
		{/if}
		<Button variant='ghost' size='sm' onclick={() => void closeExportDialog(true)}>
			{t('common.cancel')}
		</Button>
	{/snippet}
</Dialog>

<!-- ── Audit policy editor ────────────────────────────────────────────── -->
<details class="policy-editor-wrap" open={false}>
	<summary class="policy-editor-summary">
		<Icon name="Settings" size={14} strokeWidth={1.75} aria-hidden="true" />
		{t('admin.audit.policy.title')}
	</summary>
	<Card>
		{#if policyLoading}
			<div class="policy-loading"><Spinner size={20} /></div>
		{:else if policyError}
			<div class="policy-error" role="alert">{policyError}</div>
		{:else}
			<div class="policy-body">
				<p class="policy-reassurance">
					{t('admin.audit.policy.reassurance')}
				</p>

				<!-- Level segmented control -->
				<div class="policy-field">
					<span class="policy-field__label">
						{t('admin.audit.policy.level.lean')} / {t('admin.audit.policy.level.full')}
						<Tooltip text={t('admin.audit.policy.level.tooltip')}>
							<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
							<span tabindex={0} class="policy-tooltip-icon" aria-label={t('admin.audit.policy.level.tooltip')}>
								<Icon name="Info" size={13} strokeWidth={1.75} aria-hidden="true" />
							</span>
						</Tooltip>
					</span>
					<div class="policy-level-control" role="radiogroup" aria-label="Audit level">
						<label class="policy-level-opt" class:policy-level-opt--active={draftLevel === 'lean'}>
							<input
								type="radio"
								name="audit-level"
								value="lean"
								checked={draftLevel === 'lean'}
								onchange={() => (draftLevel = 'lean')}
							/>
							{t('admin.audit.policy.level.lean')}
						</label>
						<label class="policy-level-opt" class:policy-level-opt--active={draftLevel === 'full'}>
							<input
								type="radio"
								name="audit-level"
								value="full"
								checked={draftLevel === 'full'}
								onchange={() => (draftLevel = 'full')}
							/>
							{t('admin.audit.policy.level.full')}
						</label>
					</div>
				</div>

				<!-- reason_required_areas chips -->
				<div class="policy-field">
					<span class="policy-field__label">
						{t('admin.audit.policy.areas.label')}
						<Tooltip text={t('admin.audit.policy.areas.tooltip')}>
							<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
							<span tabindex={0} class="policy-tooltip-icon">
								<Icon name="Info" size={13} strokeWidth={1.75} aria-hidden="true" />
							</span>
						</Tooltip>
					</span>
					<div class="policy-chips">
						{#each AREA_CHIPS as area}
							<button
								type="button"
								class="policy-chip"
								class:policy-chip--active={draftAreas.includes(area)}
								onclick={() => toggleArea(area)}
								aria-pressed={draftAreas.includes(area)}
							>{area}</button>
						{/each}
					</div>
					{#if draftAreas.length === 0}
						<span class="policy-chips-empty">{t('admin.audit.policy.areas.empty_hint')}</span>
					{/if}
				</div>

				<!-- First-run recommendation -->
				{#if policy?.level === 'lean' && policy.reasonRequiredAreas.length === 0}
					<p class="policy-recommend">{t('admin.audit.policy.recommend')}</p>
				{/if}

				<div class="policy-actions">
					{#if policySuccess}
						<span class="policy-saved" role="status">{t('admin.audit.policy.saved')}</span>
					{/if}
					<Button
						variant="primary"
						size="sm"
						disabled={!policyDirty || policySaving}
						onclick={onSavePolicy}
					>
						{#if policySaving}
							<Spinner size={16} />
							{t('admin.audit.policy.saving')}
						{:else}
							{t('admin.audit.policy.save')}
						{/if}
					</Button>
				</div>
			</div>
		{/if}
	</Card>
</details>

<!-- Confirm-lower dialog -->
<Dialog
	open={showConfirmLower}
	title={t('admin.audit.policy.confirm.title')}
	onClose={() => (showConfirmLower = false)}
>
	{#snippet children()}
		<div class="policy-confirm-body">
			<p>{t('admin.audit.policy.confirm.body')}</p>
			<div class="policy-confirm-reason">
				<label for="policy-confirm-reason-input" class="sj-field__label">
					{t('admin.audit.reason.label')}
				</label>
				<!-- svelte-ignore a11y_autofocus -->
				<textarea
					id="policy-confirm-reason-input"
					class="policy-confirm-textarea"
					bind:value={confirmReason}
					rows={3}
					maxlength={1000}
					placeholder={t('admin.audit.reason.placeholder')}
					autofocus
				></textarea>
				<span class="sj-field__hint">{t('admin.audit.reason.helper', { area: 'audit' })}</span>
			</div>
		</div>
	{/snippet}
	{#snippet footer()}
		<Button
			variant="danger"
			disabled={!canConfirm}
			onclick={() => doSavePolicy(confirmTrimmed)}
		>{t('admin.audit.policy.confirm.apply')}</Button>
		<Button variant="ghost" onclick={() => (showConfirmLower = false)}>{t('common.cancel')}</Button>
	{/snippet}
</Dialog>

<UnsavedGuardDialog guard={unsavedGuard} />

<style>
	.page-header {
		display: flex;
		align-items: flex-start;
		justify-content: space-between;
		gap: var(--space-4);
		margin-bottom: var(--space-4);
		flex-wrap: wrap;
	}

	.page-header-left {
		flex: 1;
		min-width: 0;
	}

	.page-header h1 {
		font-family: var(--font-sans);
		font-size: var(--text-2xl);
		font-weight: var(--weight-semibold);
		letter-spacing: var(--tracking-heading);
		color: var(--text-primary);
		margin: 0 0 var(--space-1);
	}

	.page-desc {
		font-family: var(--font-sans);
		font-size: var(--text-sm);
		color: var(--text-secondary);
		margin: 0;
		line-height: var(--leading-normal);
	}

	.page-header-actions {
		display: flex;
		gap: var(--space-2);
		flex-shrink: 0;
	}

	.filter-bar {
		display: flex;
		align-items: center;
		gap: var(--space-3);
		margin-bottom: var(--space-3);
		flex-wrap: wrap;
	}

	/* ── verify banners ──────────────────────────────────────────── */

	.verify-banner {
		display: flex;
		align-items: center;
		gap: calc(var(--space-2) + var(--space-0-5));
		padding: calc(var(--space-2) + var(--space-0-5)) calc(var(--space-3) + var(--space-0-5));
		border-radius: var(--radius-md);
		font-family: var(--font-sans);
		font-size: var(--text-sm);
		margin-bottom: calc(var(--space-2) + var(--space-0-5));
		border: 1px solid transparent;
	}

	.verify-banner--verifying {
		background: var(--surface-sunken);
		color: var(--text-secondary);
		border-color: var(--border-subtle);
	}

	.verify-banner--intact {
		background: var(--success-bg);
		color: var(--success-fg);
		border-color: var(--success-solid);
	}

	.verify-banner--tamper {
		background: var(--danger-bg);
		color: var(--danger-fg);
		border-color: var(--danger-solid);
		justify-content: space-between;
		flex-wrap: wrap;
		gap: var(--space-2);
	}

	.verify-banner__body {
		display: flex;
		align-items: flex-start;
		gap: calc(var(--space-2) + var(--space-0-5));
		flex: 1;
	}

	/* ── validity column ─────────────────────────────────────────── */

	.validity-cell {
		display: inline-flex;
		align-items: center;
		justify-content: center;
		width: calc(var(--space-5) + var(--space-0-5));
		height: calc(var(--space-5) + var(--space-0-5));
		min-width: var(--space-8);
		min-height: var(--space-8);
		border-radius: var(--radius-xs);
		cursor: default;
	}

	.validity-cell--ok {
		color: var(--success-fg);
	}

	.validity-cell--bad {
		color: var(--danger-fg);
	}

	/* ── tamper row highlight ────────────────────────────────────── */

	:global(tr.row--tamper td) {
		background: var(--danger-bg);
	}

	/* ── action / proto labels ───────────────────────────────────── */

	.action-chip {
		font-family: var(--font-mono);
		font-size: var(--text-xs);
		background: var(--surface-sunken);
		border: 1px solid var(--border-subtle);
		border-radius: var(--radius-xs);
		padding: 1px calc(var(--space-1) + 1px);
		color: var(--text-secondary);
		white-space: nowrap;
	}

	.proto-label {
		font-family: var(--font-mono);
		font-size: var(--text-2xs);
		color: var(--text-caption);
	}

	.audit-error {
		display: flex;
		flex-direction: column;
		align-items: center;
		gap: var(--space-3);
		padding: var(--space-12) var(--space-4);
		color: var(--text-secondary);
		font-family: var(--font-sans);
		font-size: var(--text-sm);
		text-align: center;
	}

	.sr-only {
		position: absolute;
		width: 1px;
		height: 1px;
		padding: 0;
		margin: -1px;
		overflow: hidden;
		clip-path: inset(50%);
		white-space: nowrap;
		border: 0;
	}

	.filter-field {
		display: flex;
		flex-direction: column;
		gap: var(--space-1);
		flex: 1 1 200px;
		max-width: calc(8 * var(--space-10));
		min-width: calc(4 * var(--space-10));
	}

	.filter-label {
		font-family: var(--font-sans);
		font-size: var(--text-xs);
		font-weight: var(--weight-medium);
		color: var(--text-secondary);
	}

	.filter-input {
		height: var(--control-height);
		width: 100%;
		padding: 0 var(--space-3);
		font-family: var(--font-sans);
		font-size: var(--text-sm);
		color: var(--text-primary);
		background: var(--surface-card);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-sm);
	}

	.filter-input:focus-visible {
		outline: none;
		border-color: var(--accent);
		box-shadow: var(--focus-ring);
	}

	.audit-order {
		font-family: var(--font-sans);
		font-size: var(--text-xs);
		color: var(--text-tertiary);
		margin: 0 0 var(--space-3);
	}

	.export-trigger-wrap {
		display: inline-flex;
	}

	.audit-error--inline {
		padding: var(--space-4);
		flex-flow: row wrap;
		text-align: left;
		justify-content: flex-start;
	}

	.verify-banner__message {
		line-height: var(--leading-normal);
	}

	.verify-note {
		font-family: var(--font-sans);
		font-size: var(--text-xs);
		color: var(--text-secondary);
		margin: 0 0 calc(var(--space-2) + var(--space-0-5));
		line-height: var(--leading-normal);
	}

	.verify-actions {
		display: flex;
		justify-content: flex-end;
		margin-bottom: calc(var(--space-2) + var(--space-0-5));
	}

	.not-verified {
		font-family: var(--font-sans);
		font-size: var(--text-xs);
		color: var(--text-caption);
	}

	.change-details {
		margin-top: var(--space-2);
	}

	.change-details summary {
		cursor: pointer;
		font-family: var(--font-sans);
		font-size: var(--text-xs);
		color: var(--accent);
		border-radius: var(--radius-xs);
	}

	.change-details summary:focus-visible {
		outline: 2px solid var(--accent);
		outline-offset: 2px;
	}

	.change-grid {
		display: flex;
		flex-direction: column;
		gap: var(--space-2);
		margin-top: var(--space-2);
	}

	.change-label {
		display: block;
		font-family: var(--font-sans);
		font-size: var(--text-2xs);
		font-weight: var(--weight-medium);
		color: var(--text-secondary);
	}

	.change-value {
		margin: var(--space-1) 0 0;
		padding: var(--space-2);
		background: var(--surface-sunken);
		border: 1px solid var(--border-subtle);
		border-radius: var(--radius-xs);
		font-family: var(--font-mono);
		font-size: var(--text-xs);
		color: var(--text-primary);
		white-space: pre-wrap;
		overflow-wrap: anywhere;
	}

	.export-explanation {
		display: flex;
		flex-direction: column;
		gap: var(--space-2);
	}

	.export-explanation p {
		margin: 0;
	}

	.export-error {
		color: var(--danger-fg);
	}

	@media (max-width: 640px) {
		.page-header-actions {
			flex-wrap: wrap;
		}
		.filter-field {
			max-width: none;
		}
	}

	@media (pointer: coarse) {
		.filter-input,
		.change-details summary,
		.validity-cell {
			min-height: var(--control-height-lg);
		}
	}
	/* ── policy editor ───────────────────────────────────────────── */

	.policy-editor-wrap {
		margin-top: var(--space-6);
	}

	.policy-editor-summary {
		display: flex;
		align-items: center;
		gap: var(--space-2);
		font-family: var(--font-sans);
		font-size: var(--text-sm);
		font-weight: var(--weight-medium);
		color: var(--text-secondary);
		cursor: pointer;
		padding: calc(var(--space-1) + var(--space-0-5)) 0;
		list-style: none;
		user-select: none;
		margin-bottom: var(--space-2);
	}

	.policy-editor-summary::-webkit-details-marker { display: none; }

	.policy-loading {
		padding: var(--space-6);
		display: flex;
		justify-content: center;
	}

	.policy-error {
		color: var(--danger-fg);
		font-size: var(--text-sm);
		padding: var(--space-3) var(--space-4);
	}

	.policy-body {
		padding: var(--space-4);
		display: flex;
		flex-direction: column;
		gap: var(--space-4);
	}

	.policy-reassurance {
		font-family: var(--font-sans);
		font-size: var(--text-sm);
		color: var(--text-secondary);
		background: var(--surface-sunken);
		border-radius: var(--radius-sm);
		padding: calc(var(--space-2) + var(--space-0-5)) calc(var(--space-3) + var(--space-0-5));
		margin: 0;
		border-left: 3px solid var(--accent);
	}

	.policy-field {
		display: flex;
		flex-direction: column;
		gap: var(--space-2);
	}

	.policy-field__label {
		display: inline-flex;
		align-items: center;
		gap: var(--space-1);
		font-family: var(--font-sans);
		font-size: var(--text-sm);
		font-weight: var(--weight-medium);
		color: var(--text-primary);
	}

	.policy-tooltip-icon {
		display: inline-flex;
		align-items: center;
		color: var(--text-tertiary);
		cursor: help;
		border-radius: var(--radius-xs);
		outline-offset: 2px;
	}

	.policy-tooltip-icon:focus-visible {
		outline: 2px solid var(--accent);
	}

	.policy-level-control {
		display: inline-flex;
		border: 1px solid var(--border-default);
		border-radius: var(--radius-sm);
		overflow: hidden;
		width: fit-content;
	}

	.policy-level-opt {
		display: inline-flex;
		align-items: center;
		justify-content: center;
		padding: calc(var(--space-1) + var(--space-0-5)) calc(var(--space-4) + var(--space-0-5));
		font-family: var(--font-sans);
		font-size: var(--text-sm);
		cursor: pointer;
		background: var(--surface-card);
		color: var(--text-secondary);
		min-height: var(--touch-target-min); /* touch target */
		transition: background var(--duration-fast) var(--ease-out);
	}

	.policy-level-opt input[type='radio'] {
		position: absolute;
		opacity: 0;
		width: 0;
		height: 0;
	}

	.policy-level-opt--active {
		background: var(--accent);
		color: var(--text-inverse);
		font-weight: var(--weight-medium);
	}

	.policy-chips {
		display: flex;
		flex-wrap: wrap;
		gap: var(--space-2);
	}

	.policy-chip {
		display: inline-flex;
		align-items: center;
		padding: var(--space-1) var(--space-3);
		font-family: var(--font-mono);
		font-size: var(--text-sm);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-full);
		background: var(--surface-card);
		color: var(--text-secondary);
		cursor: pointer;
		min-height: var(--space-8);
		transition:
			background var(--duration-fast) var(--ease-out),
			color var(--duration-fast) var(--ease-out);
	}

	.policy-chip--active {
		background: var(--accent);
		color: var(--text-inverse);
		border-color: var(--accent);
	}

	.policy-chip:focus-visible {
		outline: 2px solid var(--accent);
		outline-offset: 2px;
	}

	.policy-chips-empty {
		font-family: var(--font-sans);
		font-size: var(--text-xs);
		color: var(--text-tertiary);
	}

	.policy-recommend {
		font-family: var(--font-sans);
		font-size: var(--text-xs);
		color: var(--text-tertiary);
		margin: 0;
	}

	.policy-actions {
		display: flex;
		align-items: center;
		gap: var(--space-3);
		justify-content: flex-end;
	}

	.policy-saved {
		font-family: var(--font-sans);
		font-size: var(--text-sm);
		color: var(--success-fg);
	}

	/* ── confirm-lower dialog ────────────────────────────────────── */

	.policy-confirm-body {
		display: flex;
		flex-direction: column;
		gap: var(--space-3);
	}

	.policy-confirm-body p {
		margin: 0;
	}

	.policy-confirm-reason {
		display: flex;
		flex-direction: column;
		gap: calc(var(--space-1) + 1px);
	}

	.policy-confirm-textarea {
		min-height: var(--space-16);
		padding: var(--space-2) var(--space-3);
		font-family: var(--font-sans);
		font-size: var(--text-sm);
		line-height: var(--leading-normal);
		color: var(--text-primary);
		background: var(--surface-card);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-sm);
		width: 100%;
		resize: vertical;
	}

	.policy-confirm-textarea:focus-visible {
		outline: none;
		border-color: var(--accent);
		box-shadow: var(--focus-ring);
	}

	.sj-field__label {
		font-size: var(--text-sm);
		font-weight: var(--weight-medium);
		color: var(--text-primary);
	}

	.sj-field__hint {
		font-size: var(--text-sm);
		color: var(--text-caption);
	}
</style>
