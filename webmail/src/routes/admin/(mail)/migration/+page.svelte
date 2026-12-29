<svelte:options runes={true} />

<script lang="ts">
    import { onMount, onDestroy } from 'svelte';
    import { SvelteSet } from 'svelte/reactivity';
    import { Checkbox, Badge, Dialog } from '$lib/components/ui';
    import Icon from '$lib/components/Icon.svelte';
    import { logger } from '$lib/logger';
    import { adminFetch } from '$lib/admin/transport';
    import AdminUnavailableState from '$lib/components/admin/AdminUnavailableState.svelte';
    import { downloadBlob } from '$lib/utils/downloadBlob';
    import { adminPermissions, hasPermission } from '$lib/stores/auth';
    import { localeCode, t } from '$lib/i18n';
    import {
        getGlobalSourceConfig,
        saveGlobalIMAPConfig,
        saveGlobalEWSConfig,
        saveM365Config,
        deleteGlobalSourceConfig,
        getM365ConnectUrl,
    } from '$lib/admin/client';
    import {
        createMigrationAdmin,
        type SaveReceipt,
    } from './migrationAdmin.svelte';
    import {
        MAX_CSV_CHARS,
        MAX_CSV_ROWS,
        previewMatchesContext,
        requiresPassword,
        validateCsv,
        type CsvFileError,
        type CsvPreview,
        type CsvRowResult,
    } from './migrationCsv';
    import {
        canCancel,
        createMigrationCancellation,
        type CancelBatch,
        type CancelItemResult,
    } from './migrationCancel.svelte';

    // T55: a CSV preview is bound to the source, auth mode and target list that
    // produced it, and is discarded as soon as any of those change. `csvFileSeq`
    // fences an in-flight FileReader so a late read cannot replace a newer one.
    let csvPreview = $state<CsvPreview | null>(null);
    let csvError = $state<CsvFileError | { code: 'read' } | { code: 'stale' } | null>(null);
    let csvApplied = $state<{
        file: string;
        valid: number;
        duplicate: number;
        skipped: number;
        needsCorrection: number;
    } | null>(null);
    let csvFileSeq = 0;

    const admin = createMigrationAdmin({
        getSourceConfig: (key, request) => getGlobalSourceConfig(key, request),
        saveImap: (config) => saveGlobalIMAPConfig(config),
        saveEws: (config) => saveGlobalEWSConfig(config),
        saveM365: (config) => saveM365Config(config),
        deleteSource: (key) => deleteGlobalSourceConfig(key),
        readJobs: ({ signal }) => adminFetch('/admin/migration/jobs', { allowStatuses: [404, 503], signal }),
        startMigration: (payload, signal) =>
            adminFetch('/admin/migration/start', {
                method: 'POST',
                body: JSON.stringify(payload),
                signal,
            }),
        onCredentialsCleared: () => {
            newPassword = '';
            resetCsvDraft();
            resetConnectionTest();
        },
        onEwsCredentialsChanged: resetConnectionTest,
        onAcceptedAll: () => {
            resetCsvDraft();
        },
    });

    let expandedJob = $state<number | null>(null);
    // T55: selection is an ordered array of job ids. It is pruned against the
    // current cancellable rows after every successful list refresh.
    let selectedJobs = $state<number[]>([]);

    const cancel = createMigrationCancellation({
        jobs: () => admin.jobs,
        jobsReadSeq: () => admin.jobsReadSeq,
        cancelJob: async (id) => {
            await adminFetch(`/admin/migration/jobs/${id}/cancel`, { method: 'POST' });
        },
        refreshJobs: () => admin.retryJobs(),
        canManage: () => hasPermission($adminPermissions, 'mail.pipeline'),
        onConfirmed: (id) => {
            selectedJobs = selectedJobs.filter((selected) => selected !== id);
        },
    });

    const cancellableJobs = $derived(
        admin.jobs.filter((job) => canCancel(job.status) && !cancel.isConfirmed(job.id)),
    );
    const selectedCancellable = $derived(cancellableJobs.filter((job) => selectedJobs.includes(job.id)));
    const allCancellableSelected = $derived(
        cancellableJobs.length > 0 && selectedCancellable.length === cancellableJobs.length,
    );
    const someCancellableSelected = $derived(
        selectedCancellable.length > 0 && selectedCancellable.length < cancellableJobs.length,
    );

    // Add-target form fields stay local; the committed list lives in the state
    // machine so start receipts can be fenced against the exact snapshot.
    let showAddForm = $state(false);
    let newSourceEmail = $state('');
    let newTargetEmail = $state('');
    let newPassword = $state('');

    // Permissions guide
    let showPermGuide = $state(false);
    let m365ShowPsGuide = $state(false);

    // Testing connection (per source request; late results are discarded)
    let testingConnection = $state(false);
    let connectionResult = $state<'success' | 'fail' | null>(null);
    let testSeq = 0;

    // Refresh
    let autoRefresh = $state(false);
    let timer: ReturnType<typeof setInterval> | null = null;

    onMount(() => {
        admin.init();
    });

    $effect(() => {
        // Polling pauses while a cancellation dialog is open (including the
        // retry-remaining confirmation) so the batch snapshot is not raced.
        if ((autoRefresh || hasActive) && cancel.batch === null && !cancel.retrying) {
            timer = setInterval(() => {
                void admin.pollJobs();
            }, 5000);
        } else if (timer) {
            clearInterval(timer);
            timer = null;
        }
        return () => {
            if (timer) clearInterval(timer);
            timer = null;
        };
    });

    // T55-S1: after any successful jobs refresh, selection converges to the
    // currently visible cancellable rows (terminal/disappeared ids drop out).
    $effect(() => {
        const allowed = admin.jobs
            .filter((job) => canCancel(job.status) && !cancel.isConfirmed(job.id))
            .map((job) => job.id);
        const pruned = selectedJobs.filter((id) => allowed.includes(id));
        if (pruned.length !== selectedJobs.length) selectedJobs = pruned;
    });

    // Keep keyboard focus inside the cancellation dialog when its footer swaps
    // between confirming/running/complete (the focused button is replaced).
    let previousCancelFocusKey = '';
    $effect(() => {
        const focusKey = `${cancel.phase}|${cancel.retrying ? 'retrying' : 'idle'}|${cancel.batch?.batchId ?? 'none'}`;
        const previous = previousCancelFocusKey;
        previousCancelFocusKey = focusKey;
        if (previous !== '' && previous !== focusKey && cancel.batch !== null && typeof document !== 'undefined') {
            document.querySelector<HTMLElement>('[role="dialog"]')?.focus();
        }
    });

    // If the dialog's opener unmounted (for example a row whose job became
    // terminal), the focus trap has nowhere to restore focus; move it to the
    // results panel so keyboard/screen-reader users land on the outcomes.
    let previousDialogBatchId: string | null = null;
    $effect(() => {
        const batchId = cancel.batch?.batchId ?? null;
        const hadDialog = previousDialogBatchId !== null;
        previousDialogBatchId = batchId;
        if (!hadDialog || batchId !== null || cancel.results.length === 0 || typeof document === 'undefined') return;
        const active = document.activeElement;
        const lost = active === null || active === document.body || !active.isConnected;
        if (lost) document.getElementById('cancel-results')?.focus();
    });

    onDestroy(() => {
        if (timer) clearInterval(timer);
        timer = null;
        admin.destroy();
        cancel.destroy();
    });

    function retryLoad() {
        void admin.retryJobs();
        void admin.loadSource();
    }

    function connectM365() {
        window.location.href = getM365ConnectUrl(admin.forms.m365.cloud);
    }

    function resetConnectionTest() {
        testSeq += 1;
        testingConnection = false;
        connectionResult = null;
    }

    async function testConnection() {
        if (testingConnection || admin.targetAuthMode === null) return;
        const key = admin.sourceKey;
        const seq = ++testSeq;
        testingConnection = true;
        connectionResult = null;
        try {
            const payload: Record<string, unknown> = { source_type: key };
            if (key === 'imap') {
                payload.host = admin.forms.imap.host;
                payload.port = admin.forms.imap.port;
                payload.ssl = admin.forms.imap.tlsMode !== 'none';
                payload.tls_mode = admin.forms.imap.tlsMode;
            } else if (key === 'ews') {
                payload.url = admin.forms.ews.url;
                payload.username = admin.ewsUsername();
                payload.password = admin.forms.ews.password;
            }
            await adminFetch('/admin/migration/test-connection', {
                method: 'POST',
                body: JSON.stringify(payload),
            });
            if (seq !== testSeq || key !== admin.sourceKey) return;
            connectionResult = 'success';
        } catch {
            if (seq !== testSeq || key !== admin.sourceKey) return;
            connectionResult = 'fail';
        } finally {
            if (seq === testSeq) testingConnection = false;
        }
    }

    function addTarget() {
        if (!newSourceEmail || !newTargetEmail) return;
        const needsPassword = admin.needsPassword;
        if (needsPassword && !newPassword) return;
        admin.addTarget({
            sourceEmail: newSourceEmail.trim(),
            targetEmail: newTargetEmail.trim(),
            password: needsPassword ? newPassword : undefined,
        });
        resetCsvDraft();
        newSourceEmail = '';
        newTargetEmail = '';
        newPassword = '';
        showAddForm = false;
    }

    function removeTarget(index: number) {
        resetCsvDraft();
        admin.removeTarget(index);
    }

    function downloadTemplate() {
        const headers = admin.needsPassword
            ? 'source_email,target_email,password'
            : 'source_email,target_email';
        const blob = new Blob([headers + '\n'], { type: 'text/csv' });
        downloadBlob(blob, 'migration-template.csv');
    }

    function resetCsvDraft() {
        csvFileSeq += 1;
        csvPreview = null;
        csvError = null;
        csvApplied = null;
    }

    function readFileText(file: File): Promise<string> {
        return new Promise((resolve, reject) => {
            const reader = new FileReader();
            reader.onload = () => resolve(typeof reader.result === 'string' ? reader.result : '');
            reader.onerror = () => reject(reader.error ?? new Error('read failed'));
            reader.readAsText(file);
        });
    }

    function csvContext() {
        if (admin.targetAuthMode === null) return null;
        return {
            sourceType: admin.sourceKey,
            authMode: admin.targetAuthMode,
            existingTargets: admin.targets,
        };
    }

    async function importCSV(file: File) {
        const seq = ++csvFileSeq;
        csvPreview = null;
        csvError = null;
        csvApplied = null;
        // UTF-8 uses at most 3 bytes per UTF-16 code unit for BMP text; this
        // bounds memory before reading while validateCsv enforces the exact
        // character limit.
        if (file.size > MAX_CSV_CHARS * 3) {
            csvError = { code: 'too_large', limit: MAX_CSV_CHARS };
            return;
        }
        let text: string;
        try {
            text = await readFileText(file);
        } catch {
            if (seq !== csvFileSeq) return;
            csvError = { code: 'read' };
            return;
        }
        if (seq !== csvFileSeq) return;
        const context = csvContext();
        if (!context) return;
        const result = validateCsv(text, { ...context, fileName: file.name });
        if (!result.ok) {
            csvError = result.error;
            return;
        }
        csvPreview = result.preview;
    }

    function onCsvFileChange(e: Event) {
        const input = e.currentTarget as HTMLInputElement;
        const file = input.files?.[0];
        // Reset immediately so selecting the same file again fires `change`.
        input.value = '';
        if (file) void importCSV(file);
    }

    function applyCSVPreview() {
        const preview = csvPreview;
        if (!preview) return;
        // Re-check identity at confirmation time; a preview that no longer
        // matches the current source/auth mode/target list can never be applied.
        const context = csvContext();
        if (!context || !previewMatchesContext(preview, context)) {
            csvPreview = null;
            csvError = { code: 'stale' };
            return;
        }
        if (preview.validEntries.length === 0) return;
        admin.addTargets(preview.validEntries);
        csvApplied = {
            file: preview.fileName,
            valid: preview.validEntries.length,
            duplicate: preview.counts.duplicate,
            skipped: preview.counts.skipped,
            needsCorrection: preview.counts.needsCorrection,
        };
        csvPreview = null;
        csvError = null;
    }

    function clearCSVPreview() {
        csvFileSeq += 1;
        csvPreview = null;
        csvError = null;
    }

    function csvErrorText(error: CsvFileError | { code: 'read' } | { code: 'stale' }): string {
        switch (error.code) {
            case 'too_large':
                return t('admin.migration_t55.csv.error.too_large', { limit: String(error.limit ?? MAX_CSV_CHARS) });
            case 'too_many_rows':
                return t('admin.migration_t55.csv.error.too_many_rows', { limit: String(error.limit ?? MAX_CSV_ROWS) });
            case 'unclosed_quote':
            case 'malformed_quote':
                return t(`admin.migration_t55.csv.error.${error.code}`, { line: String(error.line ?? 1) });
            case 'missing_columns':
            case 'duplicate_columns':
                return t(`admin.migration_t55.csv.error.${error.code}`, { columns: (error.columns ?? []).join(', ') });
            default:
                return t(`admin.migration_t55.csv.error.${error.code}`);
        }
    }

    function csvStatusText(status: CsvRowResult['status']): string {
        return t(`admin.migration_t55.csv.status.${status}`);
    }

    function csvReasonText(row: CsvRowResult): string {
        return t(`admin.migration_t55.csv.reason.${row.reason ?? 'valid'}`);
    }

    const retryingJobs = new SvelteSet<number>();

    function canRetryJob(id: number) {
        return admin.jobsPhase === 'ready' && !admin.jobsBusy && !retryingJobs.has(id)
            && hasPermission($adminPermissions, 'mail.pipeline');
    }

    async function retryJob(id: number) {
        if (!canRetryJob(id)) return;
        retryingJobs.add(id);
        try {
            await adminFetch(`/admin/migration/jobs/${id}/retry`, { method: 'POST' });
            await admin.retryJobs();
        } catch (err) {
            logger.error('retry migration job', err);
        } finally {
            retryingJobs.delete(id);
        }
    }

    // T55: row Cancel, bulk Cancel Selected, confirm, results and retry all go
    // through the same snapshot/confirmation state machine.
    function openCancelDialog(ids: number[]) {
        if (!hasPermission($adminPermissions, 'mail.pipeline')) return;
        cancel.open(ids);
    }

    function openRowCancel(id: number) {
        openCancelDialog([id]);
    }

    function openSelectedCancel() {
        openCancelDialog(selectedCancellable.map((job) => job.id));
    }

    function toggleDetails(id: number) {
        expandedJob = expandedJob === id ? null : id;
    }

    function cancelResultText(result: CancelItemResult): string {
        if (result.status === 'skipped_changed') {
            return t(`admin.migration_t55.cancel.result.${result.skipReason === 'permission' ? 'permission' : 'skipped'}`);
        }
        return t(`admin.migration_t55.cancel.result.${result.status}`);
    }

    function batchDoneCount(batch: CancelBatch): number {
        return batch.jobs.filter((job) => cancel.batchResultFor(job.id) !== null).length;
    }

    function toggleJobSelection(id: number, checked: boolean) {
        const current = admin.jobs.find((job) => job.id === id);
        if (!current || !canCancel(current.status)) return;
        if (checked) {
            if (!selectedJobs.includes(id)) selectedJobs = [...selectedJobs, id];
        } else {
            selectedJobs = selectedJobs.filter((selected) => selected !== id);
        }
    }

    function toggleAll(e: Event) {
        const checked = (e.currentTarget as HTMLInputElement).checked;
        if (checked) {
            selectedJobs = cancellableJobs.map((job) => job.id);
        } else {
            selectedJobs = [];
        }
    }

    function goToSourceConfig() {
        const section = document.getElementById('migration-source-config');
        if (typeof section?.scrollIntoView === 'function') {
            section.scrollIntoView({ behavior: 'smooth', block: 'start' });
        }
        const target = document.getElementById(`migration-source-tab-${admin.sourceKey}`)
            ?? section?.querySelector<HTMLElement>('input, select, button, textarea');
        target?.focus();
    }

    function lastUpdatedLabel(): string {
        return admin.jobsLastSuccessAt === null
            ? t('admin.migration_admin.jobs.last_updated_never')
            : t('admin.migration_admin.jobs.last_updated', {
                time: new Date(admin.jobsLastSuccessAt).toLocaleString(localeCode()),
            });
    }

    function saveStatusText(receipt: SaveReceipt): string {
        if (receipt.errorKey === 'source.ews_password_required') {
            return t('admin.migration_admin.source.ews_password_required');
        }
        if (receipt.errorKey === 'source.imap_tls_mode_unsupported') {
            return t('admin.migration_admin.imap.tls_mode_unsupported', { mode: admin.forms.imap.tlsMode });
        }
        if (receipt.phase === 'unconfirmed') return t('admin.migration_admin.source.unconfirmed');
        return t('admin.migration_admin.source.rejected');
    }

    function startAlertText(): string {
        if (admin.start.errorKey === 'start.receipt_invalid') {
            return t('admin.migration_admin.start.receipt_invalid');
        }
        if (admin.start.errorKey === 'start.imap_tls_mode_unsupported') {
            return t('admin.migration_admin.imap.tls_mode_unsupported', { mode: admin.forms.imap.tlsMode });
        }
        if (admin.start.phase === 'rejected') return t('admin.migration_admin.start.rejected');
        return t('admin.migration_admin.start.unconfirmed');
    }

    function acceptedText(receipt: { ids: string[]; expected: number }): string {
        return t('admin.migration_admin.start.accepted', {
            accepted: String(receipt.ids.length),
            expected: String(receipt.expected),
            ids: receipt.ids.join(', '),
        });
    }

    function disconnectAlertText(): string {
        if (admin.disconnect.errorKey === 'disconnect.recheck_failed') {
            return t('admin.migration_admin.disconnect.recheck_failed');
        }
        if (admin.disconnect.errorKey === 'disconnect.rejected') {
            return t('admin.migration_admin.disconnect.rejected');
        }
        return t('admin.migration_admin.disconnect.unconfirmed');
    }

    type BadgeVariant = 'neutral' | 'success' | 'warning' | 'danger' | 'info';

    function statusBadge(status: string): { label: string; variant: BadgeVariant } {
        switch (status) {
            case 'pending':   return { label: t('admin.migration.status.pending'),   variant: 'warning' };
            case 'testing':   return { label: t('admin.migration.status.testing'),   variant: 'info' };
            case 'fetching':  return { label: t('admin.migration.status.fetching'),  variant: 'info' };
            case 'importing': return { label: t('admin.migration.status.importing'), variant: 'info' };
            case 'paused':    return { label: t('admin.migration.status.paused'),    variant: 'warning' };
            case 'completed': return { label: t('admin.migration.status.completed'), variant: 'success' };
            case 'cancelled': return { label: t('admin.migration.status.cancelled'), variant: 'neutral' };
            case 'failed':    return { label: t('admin.migration.status.failed'),    variant: 'danger' };
            default:          return { label: status,      variant: 'neutral' };
        }
    }

    // Aggregate stats (only ever computed from a confirmed list or a retained
    // last-good list; never from an unread/empty failure).
    const stats = $derived({
        total: admin.jobs.length,
        done: admin.jobs.filter(j => j.status === 'completed').length,
        running: admin.jobs.filter(j => j.status === 'fetching' || j.status === 'importing').length,
        failed: admin.jobs.filter(j => j.status === 'failed').length,
        pending: admin.jobs.filter(j => j.status === 'pending' || j.status === 'testing').length,
        totalItems: admin.jobs.reduce((sum, j) => sum + (Number(j.progress?.items_done) || 0), 0),
        totalItemsTarget: admin.jobs.reduce((sum, j) => sum + (Number(j.progress?.items_total) || 0), 0),
        totalSpeed: admin.jobs.reduce((sum, j) => sum + (Number(j.progress?.speed) || 0), 0),
    });

    const hasActive = $derived(admin.jobs.some(j => j.status === 'fetching' || j.status === 'importing' || j.status === 'pending'));

    // EWS permission guide content
    const ewsPermissions = [
        { name: 'Impersonation', desc: 'ApplicationImpersonation management role. Allows the service account to access all mailboxes without per-user passwords.' },
        { name: 'EWS Enabled', desc: 'EWS must be enabled for the organization (Set-OrganizationConfig -EwsEnabled $true).' },
        { name: 'Basic Auth', desc: 'If using Basic authentication (not OAuth), it must be enabled for EWS (Set-AuthenticationPolicy -AllowBasicAuthWebServices).' },
        { name: 'Mailbox Access', desc: 'The service account needs Full Access or Impersonation rights to each source mailbox.' },
    ];
</script>

<div class="migration-dashboard" style="max-width:1100px;margin:0 auto;padding:1.5rem;display:flex;flex-direction:column;gap:1.25rem;height:100%">

    <!-- Page header -->
    <header class="page-header" style="margin-bottom:0">
        <div>
            <h1>Migration</h1>
            <p class="small">Migrate email from external sources: IMAP, Exchange EWS, Microsoft 365</p>
        </div>
        <div style="margin-left:auto;display:flex;align-items:center;gap:var(--space-2)">
            <div class="small" style="display:flex;align-items:center;gap:var(--space-1);color:var(--text-secondary)">
                <Checkbox bind:checked={autoRefresh} label="Auto-refresh" />
            </div>
        </div>
    </header>

    {#if admin.unavailableError}
        <AdminUnavailableState error={admin.unavailableError} onRetry={retryLoad} />
    {:else}
    <!-- Summary bar -->
    {#if admin.jobs.length > 0}
    <div class="stat-grid">
        <div class="stat-card">
            <div class="stat-label">Total Jobs</div>
            <div class="stat-value">{stats.total}</div>
        </div>
        <div class="stat-card">
            <div class="stat-label">Done</div>
            <div class="stat-value" style="color:var(--success-solid)">{stats.done}</div>
        </div>
        <div class="stat-card">
            <div class="stat-label">Running</div>
            <div class="stat-value" style="color:var(--info-solid)">{stats.running}</div>
        </div>
        <div class="stat-card">
            <div class="stat-label">Failed</div>
            <div class="stat-value" style="color:var(--danger-solid)">{stats.failed}</div>
        </div>
        <div class="stat-card">
            <div class="stat-label">Pending</div>
            <div class="stat-value" style="color:var(--warning-solid)">{stats.pending}</div>
        </div>
        {#if stats.totalItems > 0}
            <div class="stat-card">
                <div class="stat-label">Throughput</div>
                <div class="stat-value" style="font-size:var(--text-lg)">{stats.totalSpeed} msg/min</div>
            </div>
        {/if}
        {#if hasActive}
            <div class="stat-card" style="border-color:var(--border-accent)">
                <div class="stat-label">Auto-refresh Active</div>
                <div class="stat-value" style="font-size:var(--text-lg)">
                    <span class="dot dot--online" style="margin-right:var(--space-1)"></span> Live
                </div>
            </div>
        {/if}
    </div>
    {/if}

    <!-- Source Config card -->
    <div id="migration-source-config" class="sj-pane" style="padding:var(--space-4);scroll-margin-top:var(--space-4)">
        <h2 class="h3" style="margin-bottom:var(--space-3)">Source Configuration</h2>

        <!-- Tabs -->
        <div class="tabs">
            <button id="migration-source-tab-imap" type="button" class="tab" class:active={admin.sourceKey === 'imap'} aria-pressed={admin.sourceKey === 'imap'} onclick={() => admin.switchSource('imap')}>IMAP</button>
            <button id="migration-source-tab-ews" type="button" class="tab" class:active={admin.sourceKey === 'ews'} aria-pressed={admin.sourceKey === 'ews'} onclick={() => admin.switchSource('ews')}>Exchange EWS</button>
            <button id="migration-source-tab-m365" type="button" class="tab" class:active={admin.sourceKey === 'm365'} aria-pressed={admin.sourceKey === 'm365'} onclick={() => admin.switchSource('m365')}>Microsoft 365</button>
        </div>

        {#if admin.sourceRead.phase === 'loading'}
            <p role="status" class="small source-read-state">{t('admin.migration_admin.source.loading')}</p>
        {:else if admin.sourceRead.phase === 'empty'}
            <p role="status" class="small source-read-state">{t('admin.migration_admin.source.load_empty')}</p>
        {:else if admin.sourceRead.phase === 'error'}
            <div role="alert" class="source-read-state source-read-state--error">
                <span class="small">{t('admin.migration_admin.source.load_error')}</span>
                <button type="button" class="btn btn--ghost btn--sm" onclick={() => admin.loadSource()}>{t('common.retry')}</button>
            </div>
        {/if}

        {#if admin.sourceKey === 'imap'}
            {@const imapReceipt = admin.receiptFor('imap')}
            <div style="display:flex;gap:var(--space-2);flex-wrap:wrap;margin-bottom:var(--space-3)">
                <div class="form-group" style="flex:2;min-width:200px">
                    <label for="imap-host">IMAP Host</label>
                    <input id="imap-host" class="input" type="text" value={admin.forms.imap.host} oninput={(e) => { admin.forms.imap.host = e.currentTarget.value; }} placeholder="imap.example.com" />
                </div>
                <div class="form-group" style="flex:0 0 100px">
                    <label for="imap-port">Port</label>
                    <input id="imap-port" class="input" type="number" value={admin.forms.imap.port} oninput={(e) => { admin.forms.imap.port = Number(e.currentTarget.value); }} />
                </div>
                <div class="form-group" style="flex:0 0 160px">
                    <label for="imap-tls-mode">{t('admin.migration_admin.imap.tls_mode')}</label>
                    <select
                        id="imap-tls-mode"
                        class="input"
                        value={admin.forms.imap.tlsMode}
                        aria-invalid={!admin.imapTlsModeValid ? 'true' : undefined}
                        aria-describedby={!admin.imapTlsModeValid ? 'imap-tls-mode-error' : undefined}
                        onchange={(e) => { admin.forms.imap.tlsMode = e.currentTarget.value; }}>
                        {#if !admin.imapTlsModeValid}
                            <option value={admin.forms.imap.tlsMode} disabled>{admin.forms.imap.tlsMode}</option>
                        {/if}
                        <option value="tls">{t('settings.migration.security.tls')}</option>
                        <option value="starttls">{t('settings.migration.security.starttls')}</option>
                        <option value="none">{t('settings.migration.security.none')}</option>
                    </select>
                </div>
            </div>
            {#if !admin.imapTlsModeValid}
                <p id="imap-tls-mode-error" role="alert" class="tls-mode-error small">
                    {t('admin.migration_admin.imap.tls_mode_unsupported', { mode: admin.forms.imap.tlsMode })}
                </p>
            {/if}

            <!-- Action bar -->
            <div style="display:flex;gap:var(--space-2);align-items:center;margin-bottom:var(--space-3);flex-wrap:wrap">
                <button class="btn btn--secondary" onclick={() => admin.saveSource('imap')} disabled={imapReceipt.phase === 'saving' || !hasPermission($adminPermissions, 'mail.pipeline') || !admin.imapTlsModeValid} aria-describedby={!admin.imapTlsModeValid ? 'imap-tls-mode-error' : imapReceipt.phase === 'rejected' || imapReceipt.phase === 'unconfirmed' ? 'source-save-receipt-imap' : undefined}>
                    {imapReceipt.phase === 'saving' ? 'Saving...' : 'Save IMAP Config'}
                </button>
                <button class="btn btn--primary" onclick={testConnection} disabled={testingConnection || !admin.imapTlsModeValid}>
                    {testingConnection ? 'Testing...' : 'Test Connection'}
                </button>
                <button class="btn btn--ghost btn--sm" onclick={() => showPermGuide = !showPermGuide}>
                    {showPermGuide ? 'Hide' : 'Show'} Setup Guide
                </button>
                {#if imapReceipt.phase === 'saved'}
                    <span id="source-save-receipt-imap" role="status" class="source-save-receipt source-save-receipt--saved">{t('admin.migration_admin.source.saved')}</span>
                {:else if imapReceipt.phase === 'rejected' || imapReceipt.phase === 'unconfirmed'}
                    <span id="source-save-receipt-imap" role="alert" class="source-save-receipt source-save-receipt--failed">{saveStatusText(imapReceipt)}</span>
                {/if}
                {#if connectionResult}
                    <Badge
                        variant={connectionResult === 'success' ? 'success' : 'danger'}
                        label={connectionResult === 'success'
                            ? t('admin.migration_admin.source.test_connected')
                            : t('admin.migration_admin.source.test_failed')}
                    />
                {/if}
            </div>

            <!-- Collapsible setup guide -->
            {#if showPermGuide}
                <div style="background:var(--surface-sunken);border-radius:var(--radius-md);padding:var(--space-3);border:1px solid var(--border-default)">
                    <h3 class="small" style="font-weight:var(--weight-semibold);color:var(--text-secondary);margin-bottom:var(--space-2);text-transform:uppercase;letter-spacing:var(--tracking-caps)">
                        IMAP Connection Requirements
                    </h3>
                    <ul style="list-style:none;padding:0;display:flex;flex-direction:column;gap:var(--space-1)">
                        <li style="display:flex;gap:var(--space-1);align-items:flex-start">
                            <span class="badge badge--active" style="flex-shrink:0;margin-top:2px">1</span>
                            <small>Enable IMAP on the source server (Google Workspace: enable IMAP in Gmail settings; Exchange: Set-ImapSettings -ProtocolEnabled $true).</small>
                        </li>
                        <li style="display:flex;gap:var(--space-1);align-items:flex-start">
                            <span class="badge badge--active" style="flex-shrink:0;margin-top:2px">2</span>
                            <small>Ensure the IMAP port (993 for SSL, 143 for plain) is reachable from this server. Check firewalls and security groups.</small>
                        </li>
                        <li style="display:flex;gap:var(--space-1);align-items:flex-start">
                            <span class="badge badge--active" style="flex-shrink:0;margin-top:2px">3</span>
                            <small>For Google Workspace, use an App Password (not the account password). For Exchange, use the primary SMTP address as the username.</small>
                        </li>
                        <li style="display:flex;gap:var(--space-1);align-items:flex-start">
                            <span class="badge badge--active" style="flex-shrink:0;margin-top:2px">4</span>
                            <small>Migrating from Zimbra: this IMAP tab covers mail (Zimbra ships a standard IMAP server). Calendar and contacts have no IMAP equivalent — export each user's Zimbra calendar/address book as <code>.ics</code>/<code>.vcf</code> and upload them per-user from Settings &gt; Migration. See the "Zimbra" section of <code>docs/guides/M365_MIGRATION.md</code>.</small>
                        </li>
                    </ul>
                </div>
            {/if}

        {:else if admin.sourceKey === 'ews'}
            {@const ewsReceipt = admin.receiptFor('ews')}
            <div style="display:flex;gap:var(--space-2);flex-wrap:wrap;margin-bottom:var(--space-3)">
                <div class="form-group" style="flex:2;min-width:200px">
                    <label for="ews-url">Server URL</label>
                    <input id="ews-url" class="input" type="text" value={admin.forms.ews.url} oninput={(e) => { admin.forms.ews.url = e.currentTarget.value; }} placeholder="https://mail.example.com/EWS/Exchange.asmx" />
                </div>
            </div>
            <div style="display:flex;gap:var(--space-2);flex-wrap:wrap;margin-bottom:var(--space-3)">
                <div class="form-group" style="flex:1;min-width:140px">
                    <label for="ews-domain">Domain\User</label>
                    <input id="ews-domain" class="input" type="text" value={admin.forms.ews.domain} oninput={(e) => { admin.forms.ews.domain = e.currentTarget.value; }} placeholder="DOMAIN" style="max-width:160px" />
                    <span style="display:inline-flex;align-items:center;padding:0 var(--space-1);color:var(--text-disabled)">\</span>
                    <input class="input" type="text" value={admin.forms.ews.user} oninput={(e) => { admin.forms.ews.user = e.currentTarget.value; }} placeholder="username" style="flex:1" />
                </div>
                <div class="form-group" style="flex:1;min-width:140px">
                    <label for="ews-password">Password</label>
                    <input id="ews-password" class="input" type="password" autocomplete="new-password" value={admin.forms.ews.password} oninput={(e) => { admin.forms.ews.password = e.currentTarget.value; }} placeholder="Service account password" />
                </div>
            </div>

            <!-- Auth mode toggle -->
            <fieldset style="border:none;padding:0;margin:0 0 var(--space-3) 0">
                <legend style="font:var(--weight-medium) var(--text-xs)/1 var(--font-sans);color:var(--text-secondary);text-transform:uppercase;letter-spacing:var(--tracking-caps);display:block;margin-bottom:var(--space-1);padding:0">
                    Authentication Mode
                </legend>
                <div style="display:flex;gap:var(--space-4)">
                    <label style="display:flex;align-items:center;gap:var(--space-1);cursor:pointer;font-weight:var(--weight-regular);font-size:var(--text-md)">
                        <input type="radio" checked={admin.forms.authMode === 'impersonation'} onchange={() => { admin.setAuthMode('impersonation'); }} /> Service Account (Impersonation)
                    </label>
                    <label style="display:flex;align-items:center;gap:var(--space-1);cursor:pointer;font-weight:var(--weight-regular);font-size:var(--text-md)">
                        <input type="radio" checked={admin.forms.authMode === 'per_user'} onchange={() => { admin.setAuthMode('per_user'); }} /> Per-User Credentials
                    </label>
                </div>
            </fieldset>
            {#if admin.ewsStartBlocked && admin.sourceRead.phase !== 'loading'}
                <p role="status" class="small source-read-state">{t('admin.migration_admin.source.ews_save_required')}</p>
            {/if}

            <!-- Action bar -->
            <div style="display:flex;gap:var(--space-2);align-items:center;margin-bottom:var(--space-3);flex-wrap:wrap">
                <button class="btn btn--secondary" onclick={() => admin.saveSource('ews')} disabled={admin.forms.authMode === null || ewsReceipt.phase === 'saving' || !hasPermission($adminPermissions, 'mail.pipeline')} aria-describedby={ewsReceipt.phase === 'rejected' || ewsReceipt.phase === 'unconfirmed' ? 'source-save-receipt-ews' : undefined}>
                    {ewsReceipt.phase === 'saving' ? 'Saving...' : 'Save EWS Config'}
                </button>
                <button class="btn btn--primary" onclick={testConnection} disabled={testingConnection || admin.forms.authMode === null}>
                    {testingConnection ? 'Testing...' : 'Test Connection'}
                </button>
                <button class="btn btn--ghost btn--sm" onclick={() => showPermGuide = !showPermGuide}>
                    {showPermGuide ? 'Hide' : 'Show'} Permission Guide
                </button>
                {#if ewsReceipt.phase === 'saved'}
                    <span id="source-save-receipt-ews" role="status" class="source-save-receipt source-save-receipt--saved">{t('admin.migration_admin.source.saved')}</span>
                {:else if ewsReceipt.phase === 'rejected' || ewsReceipt.phase === 'unconfirmed'}
                    <span id="source-save-receipt-ews" role="alert" class="source-save-receipt source-save-receipt--failed">{saveStatusText(ewsReceipt)}</span>
                {/if}
                {#if connectionResult}
                    <Badge
                        variant={connectionResult === 'success' ? 'success' : 'danger'}
                        label={connectionResult === 'success'
                            ? t('admin.migration_admin.source.test_connected')
                            : t('admin.migration_admin.source.test_failed')}
                    />
                {/if}
            </div>

            <!-- Collapsible permission guide -->
            {#if showPermGuide}
                <div style="background:var(--surface-sunken);border-radius:var(--radius-md);padding:var(--space-3);border:1px solid var(--border-default)">
                    <h3 class="small" style="font-weight:var(--weight-semibold);color:var(--text-secondary);margin-bottom:var(--space-2);text-transform:uppercase;letter-spacing:var(--tracking-caps)">
                        EWS Impersonation Setup Guide
                    </h3>
                    <ul style="list-style:none;padding:0;display:flex;flex-direction:column;gap:var(--space-1)">
                        {#each ewsPermissions as perm, i (i)}
                            <li style="display:flex;gap:var(--space-1);align-items:flex-start">
                                <span class="badge badge--active" style="flex-shrink:0;margin-top:2px">{i + 1}</span>
                                <div>
                                    <small style="font-weight:var(--weight-semibold);color:var(--text-secondary);display:block">{perm.name}</small>
                                    <small>{perm.desc}</small>
                                </div>
                            </li>
                        {/each}
                    </ul>
                </div>
            {/if}

        {:else if admin.sourceKey === 'm365'}
            {@const m365Receipt = admin.receiptFor('m365')}
            <!-- M365 Global Config -->
            <!-- Cloud selector -->
            <div class="form-group" style="margin-bottom:var(--space-3);max-width:280px">
                <label for="m365-cloud">Cloud</label>
                <select id="m365-cloud" class="input" value={admin.forms.m365.cloud} onchange={(e) => { admin.forms.m365.cloud = e.currentTarget.value === 'china' ? 'china' : 'global'; }}>
                    <option value="global">Global</option>
                    <option value="china">China (21Vianet)</option>
                </select>
            </div>

            <!-- Step 1: Create app registration -->
            <div style="background:var(--surface-sunken);border-radius:var(--radius-md);padding:var(--space-3);margin-bottom:var(--space-3);border:1px solid var(--border-default)">
                <h3 class="small" style="font-weight:var(--weight-semibold);color:var(--text-secondary);margin-bottom:var(--space-1);text-transform:uppercase;letter-spacing:var(--tracking-caps)">
                    Step 1: Create app registration in Azure
                </h3>
                <a class="btn btn--secondary btn--sm" style="display:inline-flex;margin-bottom:var(--space-1)"
                   href={admin.forms.m365.cloud === 'china' ? 'https://portal.azure.cn/#view/Microsoft_AAD_RegisteredApps/ApplicationsListBlade' : 'https://portal.azure.com/#view/Microsoft_AAD_RegisteredApps/ApplicationsListBlade'}
                   target="_blank" rel="noopener noreferrer">
                    {admin.forms.m365.cloud === 'china' ? 'Open Azure China Portal' : 'Open Azure Portal'} &rarr;
                </a>
                <ol style="padding-left:var(--space-4);margin:0;display:flex;flex-direction:column;gap:var(--space-1)">
                    <li><small>App registrations &rarr; New Registration</small></li>
                    <li><small>Add permissions: Mail.Read, Calendars.Read, Contacts.Read (Application type)</small></li>
                    <li><small>Create client secret &rarr; copy values below</small></li>
                </ol>
            </div>

            <!-- Step 2: Paste credentials -->
            <div style="background:var(--surface-sunken);border-radius:var(--radius-md);padding:var(--space-3);margin-bottom:var(--space-3);border:1px solid var(--border-default)">
                <h3 class="small" style="font-weight:var(--weight-semibold);color:var(--text-secondary);margin-bottom:var(--space-1);text-transform:uppercase;letter-spacing:var(--tracking-caps)">
                    Step 2: Paste credentials
                </h3>
                <div style="display:flex;gap:var(--space-2);flex-wrap:wrap;margin-bottom:var(--space-2)">
                    <div class="form-group" style="flex:1;min-width:240px">
                        <label for="m365-client-id">Client ID</label>
                        <input id="m365-client-id" class="input" type="text" value={admin.forms.m365.clientId} oninput={(e) => { admin.forms.m365.clientId = e.currentTarget.value; }} placeholder="00000000-0000-0000-0000-000000000000" />
                    </div>
                    <div class="form-group" style="flex:1;min-width:240px">
                        <label for="m365-client-secret">Client Secret</label>
                        <input id="m365-client-secret" class="input" type="password" autocomplete="new-password" value={admin.forms.m365.clientSecret} oninput={(e) => { admin.forms.m365.clientSecret = e.currentTarget.value; }} placeholder="Client secret value" />
                    </div>
                </div>
                <div style="display:flex;gap:var(--space-2);align-items:center;flex-wrap:wrap">
                    <button class="btn btn--primary" onclick={() => admin.saveSource('m365')} disabled={m365Receipt.phase === 'saving' || !admin.forms.m365.clientId || !admin.forms.m365.clientSecret || !hasPermission($adminPermissions, 'mail.pipeline')} aria-describedby={m365Receipt.phase === 'rejected' || m365Receipt.phase === 'unconfirmed' ? 'source-save-receipt-m365' : undefined}>
                        {m365Receipt.phase === 'saving' ? 'Saving...' : 'Save'}
                    </button>
                    {#if m365Receipt.phase === 'saved'}
                        <span id="source-save-receipt-m365" role="status" class="source-save-receipt source-save-receipt--saved">{t('admin.migration_admin.source.saved')}</span>
                    {:else if m365Receipt.phase === 'rejected' || m365Receipt.phase === 'unconfirmed'}
                        <span id="source-save-receipt-m365" role="alert" class="source-save-receipt source-save-receipt--failed">{saveStatusText(m365Receipt)}</span>
                    {/if}
                </div>
            </div>

            <!-- Step 3: Grant consent -->
            <div style="background:var(--surface-sunken);border-radius:var(--radius-md);padding:var(--space-3);margin-bottom:var(--space-3);border:1px solid var(--border-default)">
                <h3 class="small" style="font-weight:var(--weight-semibold);color:var(--text-secondary);margin-bottom:var(--space-1);text-transform:uppercase;letter-spacing:var(--tracking-caps)">
                    Step 3: Grant consent
                </h3>
                <div style="display:flex;gap:var(--space-2);align-items:center;flex-wrap:wrap;margin-bottom:var(--space-1)">
                    <button class="btn btn--primary" onclick={connectM365} disabled={!admin.forms.m365.clientId || !admin.forms.m365.clientSecret}>
                        Connect to Microsoft 365 &rarr;
                    </button>
                    {#if admin.m365Connected}
                        <span class="chip chip--accent" style="display:inline-flex;align-items:center;gap:var(--space-1)">
                            <span class="dot dot--online"></span> Connected
                        </span>
                        {#if admin.forms.m365.tenantId}
                            <small style="color:var(--text-secondary)">Tenant: {admin.forms.m365.tenantId}</small>
                        {/if}
                        <button class="btn btn--destructive btn--sm" onclick={() => admin.disconnectM365()} disabled={admin.disconnectBusy || !hasPermission($adminPermissions, 'mail.pipeline')}>
                            {admin.disconnect.phase === 'disconnecting' ? t('admin.migration_admin.disconnect.working') : 'Disconnect'}
                        </button>
                    {:else}
                        <small style="color:var(--text-secondary)">Tenant ID auto-detected from consent</small>
                    {/if}
                </div>
                {#if admin.disconnect.phase === 'disconnecting'}
                    <p role="status" class="small source-read-state">{t('admin.migration_admin.disconnect.working')}</p>
                {:else if admin.disconnect.phase === 'rechecking'}
                    <p role="status" class="small source-read-state">{t('admin.migration_admin.disconnect.rechecking')}</p>
                {:else if admin.disconnect.phase === 'failed' || admin.disconnect.phase === 'unconfirmed'}
                    <div role="alert" class="disconnect-status disconnect-status--failed">
                        <span class="small">{disconnectAlertText()}</span>
                        <button type="button" class="btn btn--secondary btn--sm" onclick={() => admin.recheckM365()} disabled={admin.disconnectBusy}>{t('admin.migration_admin.disconnect.recheck')}</button>
                        <button type="button" class="btn btn--destructive btn--sm" onclick={() => admin.disconnectM365()} disabled={admin.disconnectBusy || !hasPermission($adminPermissions, 'mail.pipeline')}>{t('admin.migration_admin.disconnect.retry')}</button>
                    </div>
                {:else if admin.disconnect.phase === 'still_connected'}
                    <div role="status" class="small source-read-state">
                        <span>{t('admin.migration_admin.disconnect.still_connected')}</span>
                        <button type="button" class="btn btn--destructive btn--sm" onclick={() => admin.disconnectM365()} disabled={admin.disconnectBusy || !hasPermission($adminPermissions, 'mail.pipeline')}>{t('admin.migration_admin.disconnect.retry')}</button>
                    </div>
                {:else if admin.disconnect.phase === 'disconnected'}
                    <p role="status" class="small source-read-state">{t('admin.migration_admin.disconnect.disconnected')}</p>
                {/if}
            </div>

            <!-- M365 RBAC PowerShell guide -->
            <div style="background:var(--surface-sunken);border-radius:var(--radius-md);padding:var(--space-3);border:1px solid var(--border-default)">
                <button class="btn btn--ghost btn--sm ps-guide-toggle"
                        onclick={() => m365ShowPsGuide = !m365ShowPsGuide}>
                    <span class="ps-guide-caret" class:ps-guide-caret--open={m365ShowPsGuide}>
                        <Icon name="ChevronRight" size={14} strokeWidth={1.75} />
                    </span>
                    Permission scoping (RBAC for Applications)
                </button>
                {#if m365ShowPsGuide}
                    <div style="margin-top:var(--space-2);padding-top:var(--space-2);border-top:1px solid var(--border-default)">
                        <small style="color:var(--text-secondary);display:block;margin-bottom:var(--space-1)">
                            To restrict which mailboxes the app can access, use Exchange Online PowerShell:
                        </small>
                        <pre style="background:var(--surface-sunken);border:1px solid var(--border-subtle);padding:var(--space-2);border-radius:var(--radius-sm);font-family:var(--font-mono);font-size:11px;overflow-x:auto;margin:0;line-height:1.5"><code># Connect to Exchange Online
Connect-ExchangeOnline

# Create an application access policy scoped to specific mailboxes
New-ApplicationAccessPolicy -AppId "{admin.forms.m365.clientId || 'YOUR_APP_ID'}" \
  -PolicyScopeGroupId "group@domain.com" \
  -AccessRight RestrictAccess \
  -Description "Migration scope"

# Verify the policy
Test-ApplicationAccessPolicy -Identity "user@domain.com" -AppId "{admin.forms.m365.clientId || 'YOUR_APP_ID'}"</code></pre>
                        <small style="color:var(--text-secondary);display:block;margin-top:var(--space-1)">
                            Without scoping, the application has access to all mailboxes in the tenant.
                        </small>
                    </div>
                {/if}
            </div>
        {/if}
    </div>

    <!-- Migration Targets card -->
    <div class="sj-pane" style="padding:var(--space-4)">
        <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:var(--space-3);flex-wrap:wrap;gap:var(--space-2)">
            <h2 class="h3" style="margin-bottom:0">Migration Targets ({admin.targets.length})</h2>
            <div style="display:flex;gap:var(--space-1);flex-wrap:wrap">
                <button class="btn btn--primary btn--sm" onclick={() => showAddForm = !showAddForm}>
                    {showAddForm ? 'Cancel' : '+ Add User'}
                </button>
                <label class="btn btn--secondary btn--sm csv-file-label" style="cursor:pointer">
                    {t('admin.migration_t55.csv.file_input')}
                    <input type="file" accept=".csv" class="sr-only"
                           disabled={admin.targetAuthMode === null} aria-label={t('admin.migration_t55.csv.file_input')}
                           onchange={onCsvFileChange} />
                </label>
                <button class="btn btn--ghost btn--sm" onclick={downloadTemplate}>
                    Download Template
                </button>
            </div>
        </div>

        <!-- Inline add form -->
        {#if showAddForm}
            <div style="background:var(--surface-sunken);border-radius:var(--radius-md);padding:var(--space-3);margin-bottom:var(--space-3);border:1px solid var(--border-default)">
                <div style="display:flex;gap:var(--space-2);align-items:flex-end;flex-wrap:wrap">
                    <div class="form-group" style="flex:1;min-width:180px">
                        <label for="add-source">Source Email</label>
                        <input id="add-source" class="input" type="email" bind:value={newSourceEmail} placeholder="user@source.com" />
                    </div>
                    <div class="form-group" style="flex:1;min-width:180px">
                        <label for="add-target">Target Email</label>
                        <input id="add-target" class="input" type="email" bind:value={newTargetEmail} placeholder="user@target.com" />
                    </div>
                    {#if admin.needsPassword}
                        <div class="form-group" style="flex:1;min-width:180px">
                            <label for="add-password">Password</label>
                            <input id="add-password" class="input" type="password" bind:value={newPassword} placeholder="User password" />
                        </div>
                    {/if}
                    <button class="btn btn--primary btn--sm" disabled={admin.needsPassword && !newPassword} onclick={addTarget}>Add</button>
                </div>
            </div>
        {/if}

        <!-- CSV validation preview (T55) -->
        {#if csvError}
            <div role="alert" class="csv-error">
                <span class="small">{csvErrorText(csvError)}</span>
                <button type="button" class="btn btn--ghost btn--sm" onclick={() => { csvError = null; }}>
                    {t('common.close')}
                </button>
            </div>
        {/if}
        {#if csvApplied}
            <p role="status" class="csv-applied small">
                {t('admin.migration_t55.csv.applied', {
                    file: csvApplied.file,
                    valid: String(csvApplied.valid),
                    duplicate: String(csvApplied.duplicate),
                    skipped: String(csvApplied.skipped),
                    needsCorrection: String(csvApplied.needsCorrection),
                })}
            </p>
        {/if}
        {#if csvPreview}
            <section class="csv-preview" aria-labelledby="csv-preview-heading">
                <div class="csv-preview-head">
                    <small id="csv-preview-heading" class="csv-preview-title">
                        {t('admin.migration_t55.csv.heading', { file: csvPreview.fileName })}
                    </small>
                    <div style="display:flex;gap:var(--space-1);flex-wrap:wrap">
                        <button type="button" class="btn btn--primary btn--sm" onclick={applyCSVPreview} disabled={csvPreview.counts.valid === 0}>
                            {t('admin.migration_t55.csv.import_valid', { count: String(csvPreview.counts.valid) })}
                        </button>
                        <button type="button" class="btn btn--ghost btn--sm" onclick={clearCSVPreview}>
                            {t('admin.migration_t55.csv.discard')}
                        </button>
                    </div>
                </div>
                <p class="csv-counts small">
                    <span>{t('admin.migration_t55.csv.counts.total', { count: String(csvPreview.counts.total) })}</span>
                    <span>{t('admin.migration_t55.csv.counts.valid', { count: String(csvPreview.counts.valid) })}</span>
                    <span>{t('admin.migration_t55.csv.counts.duplicate', { count: String(csvPreview.counts.duplicate) })}</span>
                    <span>{t('admin.migration_t55.csv.counts.skipped', { count: String(csvPreview.counts.skipped) })}</span>
                    <span>{t('admin.migration_t55.csv.counts.needs_correction', { count: String(csvPreview.counts.needsCorrection) })}</span>
                </p>
                {#if csvPreview.extraColumns.length > 0}
                    <p class="csv-extra small">
                        {t('admin.migration_t55.csv.extra_columns', { columns: csvPreview.extraColumns.join(', ') })}
                    </p>
                {/if}
                <div class="csv-table-scroll scroll">
                    <table class="data-table csv-table" aria-label={t('admin.migration_t55.csv.table_label')}>
                        <thead><tr>
                            <th>{t('admin.migration_t55.csv.table.line')}</th>
                            <th>{t('admin.migration_t55.csv.table.source')}</th>
                            <th>{t('admin.migration_t55.csv.table.target')}</th>
                            {#if requiresPassword(csvPreview.sourceType, csvPreview.authMode)}<th>{t('admin.migration_t55.csv.table.password')}</th>{/if}
                            <th>{t('admin.migration_t55.csv.table.status')}</th>
                            <th>{t('admin.migration_t55.csv.table.reason')}</th>
                        </tr></thead>
                        <tbody>
                            {#each csvPreview.rows as row (row.line)}
                                <tr class="csv-row csv-row--{row.status}">
                                    <td class="small">{row.line}</td>
                                    <td class="csv-email">{row.sourceEmail || '—'}</td>
                                    <td class="csv-email">{row.targetEmail || '—'}</td>
                                    {#if requiresPassword(csvPreview.sourceType, csvPreview.authMode)}<td class="small">{row.hasPassword ? t('admin.migration_t55.csv.password_masked') : '—'}</td>{/if}
                                    <td class="small">{csvStatusText(row.status)}</td>
                                    <td class="small">{csvReasonText(row)}</td>
                                </tr>
                            {/each}
                        </tbody>
                    </table>
                </div>
            </section>
        {/if}

        <!-- Start command receipt / reconciliation (T54b) -->
        {#if admin.start.phase === 'submitting'}
            <p role="status" class="small start-state">{t('admin.migration_admin.start.starting')}</p>
        {/if}
        {#if admin.lastAccepted}
            <div class="start-receipt" role="status" data-testid="start-receipt">
                <strong>{acceptedText(admin.lastAccepted)}</strong>
                {#if admin.lastAccepted.partial}
                    <p class="small start-state-detail">
                        {t('admin.migration_admin.start.partial', { accepted: String(admin.lastAccepted.ids.length), expected: String(admin.lastAccepted.expected) })}
                    </p>
                {/if}
            </div>
        {/if}
        {#if admin.start.phase === 'rejected' || admin.start.phase === 'unconfirmed'}
            <div role="alert" class="start-state start-state--failed">
                <span>{startAlertText()}</span>
                {#if admin.start.phase === 'unconfirmed'}
                    <div class="start-state-actions">
                        <button type="button" class="btn btn--secondary btn--sm" onclick={() => admin.checkTasks()} disabled={admin.checkingTasks}>
                            {admin.checkingTasks ? t('admin.migration_admin.start.checking') : t('admin.migration_admin.start.check_tasks')}
                        </button>
                    </div>
                    {#if admin.start.checked}
                        <p class="small start-state-detail" role="status">
                            {admin.start.foundIds.length > 0
                                ? t('admin.migration_admin.start.check_found', { ids: admin.start.foundIds.join(', ') })
                                : t('admin.migration_admin.start.check_none')}
                        </p>
                    {:else if admin.start.checkFailed}
                        <p class="small start-state-detail" role="alert">{t('admin.migration_admin.start.check_failed')}</p>
                    {/if}
                {/if}
            </div>
        {/if}
        {#if admin.retryGate !== 'none'}
            <div class="start-confirm">
                <label class="small" style="display:flex;align-items:center;gap:var(--space-2);cursor:pointer">
                    <input type="checkbox" checked={admin.retryArmed} onchange={(e) => admin.setRetryArmed(e.currentTarget.checked)} />
                    <span>{admin.retryGate === 'unconfirmed' ? t('admin.migration_admin.start.retry_confirm') : t('admin.migration_admin.start.partial_confirm')}</span>
                </label>
            </div>
        {/if}

        <!-- Targets table -->
        {#if admin.targets.length > 0}
            <div style="margin-bottom:var(--space-3);overflow:auto" class="scroll">
                <table class="data-table">
                    <thead><tr>
                        <th style="width:40px"></th>
                        <th>Source Email</th>
                        <th>Target Email</th>
                        {#if admin.needsPassword}<th>Password</th>{/if}
                        <th style="width:60px"></th>
                    </tr></thead>
                    <tbody>
                        {#each admin.targets as entry, i (entry)}
                            <tr>
                                <td><span class="small" style="color:var(--text-caption)">{i + 1}</span></td>
                                <td>{entry.sourceEmail}</td>
                                <td>{entry.targetEmail}</td>
                                {#if admin.needsPassword}
                                    <td>
                                        {#if entry.password}
                                            {t('admin.migration_t55.csv.password_masked')}
                                        {:else}
                                            <label>
                                                {t('admin.migration_t55.csv.reason.missing_password')}
                                                <input type="password" class="input" autocomplete="off"
                                                    aria-label={t('admin.migration_t55.csv.table.password') + ' ' + entry.sourceEmail}
                                                    onchange={(event) => { entry.password = event.currentTarget.value; resetCsvDraft(); }} />
                                            </label>
                                        {/if}
                                    </td>
                                {/if}
                                <td>
                                    <button class="btn btn--ghost btn--sm" style="color:var(--danger-solid)"
                                            onclick={() => removeTarget(i)}>Remove</button>
                                </td>
                            </tr>
                        {/each}
                    </tbody>
                </table>
            </div>

            <button class="btn btn--primary" onclick={() => admin.startMigration()} disabled={!admin.canStart || !hasPermission($adminPermissions, 'mail.pipeline')} aria-describedby={admin.sourceKey === 'imap' && !admin.imapTlsModeValid ? 'imap-tls-mode-error' : undefined}>
                {#if admin.start.phase === 'submitting'}
                    {t('admin.migration_admin.start.starting')}
                {:else}
                    Start Migration ({admin.targets.length} user{admin.targets.length === 1 ? '' : 's'})
                {/if}
            </button>
        {:else if !showAddForm && csvPreview === null}
            <div class="empty-state">
                <div class="empty-state-icon">+</div>
                <p>No targets configured</p>
                <small>Add users manually, import a CSV, or download the template to get started.</small>
            </div>
        {/if}
    </div>

    <!-- Jobs table -->
    <div class="sj-pane" style="padding:var(--space-4);flex:1;display:flex;flex-direction:column;min-height:0">
        <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:var(--space-3);flex-wrap:wrap;gap:var(--space-2)">
            <div>
                <h2 class="h3" style="margin-bottom:0">Migration Jobs</h2>
                <small class="jobs-last-updated">{lastUpdatedLabel()}</small>
            </div>
            <div style="display:flex;gap:var(--space-2);align-items:center;flex-wrap:wrap">
                {#if selectedCancellable.length > 0}
                    <button type="button" class="btn btn--destructive btn--sm" onclick={openSelectedCancel} disabled={!hasPermission($adminPermissions, 'mail.pipeline') || cancel.busy}>
                        {t('admin.migration_t55.selection.cancel_selected', { count: String(selectedCancellable.length) })}
                    </button>
                {/if}
            </div>
        </div>

        {#if cancellableJobs.length > 0 && (admin.jobsPhase === 'ready' || admin.jobsPhase === 'stale')}
            <p class="small migration-selection-help">
                {t('admin.migration_t55.selection.select_all_help', { count: String(cancellableJobs.length) })}
            </p>
        {/if}

        {#if cancel.results.length > 0 && cancel.batch === null}
            <section
                id="cancel-results"
                class="cancel-results"
                aria-label={t('admin.migration_t55.cancel.results_title')}
                aria-live="polite"
                tabindex="-1">
                <div class="cancel-results-head">
                    <strong class="small">{t('admin.migration_t55.cancel.results_title')}</strong>
                    <div style="display:flex;gap:var(--space-1);flex-wrap:wrap">
                        {#if cancel.canRetryRemaining && hasPermission($adminPermissions, 'mail.pipeline')}
                            <button type="button" class="btn btn--secondary btn--sm" onclick={() => void cancel.retryRemaining()} disabled={cancel.retrying}>
                                {t('admin.migration_t55.cancel.retry_remaining', { count: String(cancel.remainingIds.length) })}
                            </button>
                        {/if}
                        <button type="button" class="btn btn--ghost btn--sm" onclick={() => cancel.dismiss()} disabled={cancel.retrying}>
                            {t('admin.migration_t55.cancel.dismiss')}
                        </button>
                    </div>
                </div>
                {#if cancel.retryRefreshFailed}
                    <p role="alert" class="small cancel-retry-error">{t('admin.migration_t55.cancel.retry_refresh_failed')}</p>
                {/if}
                {#if cancel.retrying}
                    <p role="status" class="small">{t('admin.migration_t55.cancel.refreshing')}</p>
                {/if}
                <ul class="cancel-results-list">
                    {#each cancel.results as result (result.id)}
                        <li class="small">
                            {t('admin.migration_t55.cancel.result_entry', { id: String(result.id), source: result.sourceType, result: cancelResultText(result) })}
                        </li>
                    {/each}
                </ul>
            </section>
        {/if}

        <div style="flex:1;overflow:auto;min-height:0" class="scroll">
            {#if admin.jobsPhase === 'error'}
                <div role="alert" class="jobs-state jobs-state--failed">
                    <p class="jobs-state-title">{t('admin.migration_admin.jobs.unread_title')}</p>
                    <p class="small">{t('admin.migration_admin.jobs.unread_body')}</p>
                    <button type="button" class="btn btn--secondary btn--sm" onclick={() => admin.retryJobs()} disabled={admin.jobsBusy}>{t('common.retry')}</button>
                </div>
            {:else if admin.jobsPhase === 'stale'}
                <div role="alert" class="jobs-state jobs-state--failed">
                    <p class="jobs-state-title">{t('admin.migration_admin.jobs.stale_title')}</p>
                    <p class="small">{t('admin.migration_admin.jobs.stale_body')}</p>
                    <button type="button" class="btn btn--secondary btn--sm" onclick={() => admin.retryJobs()} disabled={admin.jobsBusy}>{t('common.retry')}</button>
                </div>
            {/if}
            {#if admin.jobsPhase === 'loading' && admin.jobs.length === 0}
                <div class="empty-state">
                    <p>Loading...</p>
                </div>
            {:else if admin.jobsPhase === 'empty'}
                <div class="empty-state">
                    <div class="empty-state-icon">+</div>
                    <p>{t('admin.migration_admin.jobs.empty_title')}</p>
                    <small>{t('admin.migration_admin.jobs.empty_body')}</small>
                    <button type="button" class="btn btn--primary" style="margin-top:var(--space-2)" onclick={goToSourceConfig}>
                        {t('admin.migration_admin.jobs.empty_cta')}
                    </button>
                </div>
            {:else if (admin.jobsPhase === 'ready' || admin.jobsPhase === 'stale') && admin.jobs.length > 0}
                <table class="data-table">
                    <thead><tr>
                        <th style="width:44px">
                            <Checkbox
                                checked={allCancellableSelected}
                                indeterminate={someCancellableSelected}
                                disabled={cancellableJobs.length === 0}
                                ariaLabel={t('admin.migration_t55.selection.select_all', { count: String(cancellableJobs.length) })}
                                onchange={toggleAll} />
                        </th>
                        <th style="width:50px">ID</th>
                        <th>Source</th>
                        <th>Status</th>
                        <th>Progress</th>
                        <th>Created</th>
                        <th style="width:120px">Actions</th>
                    </tr></thead>
                    <tbody>
                        {#each admin.jobs as job (job.id)}
                            {@const badge = statusBadge(job.status)}
                            {@const cancellable = canCancel(job.status) && !cancel.isConfirmed(job.id)}
                            <tr class="job-row">
                                <td>
                                    {#if cancellable}
                                        <Checkbox
                                            checked={selectedJobs.includes(job.id)}
                                            ariaLabel={t('admin.migration_t55.selection.job', { id: String(job.id), source: job.source_type, user: String(job.user_id) })}
                                            onchange={(e) => toggleJobSelection(job.id, e.currentTarget.checked)} />
                                    {/if}
                                </td>
                                <td class="small">{job.id}</td>
                                <td>{job.source_type}</td>
                                <td><Badge variant={badge.variant} label={badge.label} /></td>
                                <td>
                                    {#if job.progress && Object.keys(job.progress).length > 0}
                                        <div style="display:flex;align-items:center;gap:var(--space-1)">
                                            <div style="flex:1;max-width:120px;background:var(--border-default);border-radius:4px;height:4px">
                                                <div style="background:var(--accent);height:100%;border-radius:4px;width:{String(job.progress.pct || 0)}%"></div>
                                            </div>
                                            <small>{String(job.progress.pct || 0)}%</small>
                                        </div>
                                    {:else}
                                        <small style="color:var(--text-disabled)">&mdash;</small>
                                    {/if}
                                </td>
                                <td class="small">{new Date(job.created_at).toLocaleString()}</td>
                                <td>
                                    <div style="display:flex;gap:var(--space-1);flex-wrap:wrap;align-items:center">
                                        <button type="button" class="btn btn--ghost btn--sm"
                                                aria-expanded={expandedJob === job.id}
                                                aria-controls={expandedJob === job.id ? `job-detail-${job.id}` : undefined}
                                                aria-label={t('admin.migration_t55.selection.details_for', { id: String(job.id) })}
                                                onclick={() => toggleDetails(job.id)}>
                                            {t('admin.migration_t55.selection.details')}
                                        </button>
                                        {#if cancellable}
                                            <button type="button" class="btn btn--ghost btn--sm" style="color:var(--danger-solid)"
                                                    aria-label={t('admin.migration_t55.cancel.row_button', { id: String(job.id) })}
                                                    onclick={() => openRowCancel(job.id)}
                                                    disabled={!hasPermission($adminPermissions, 'mail.pipeline') || cancel.busy}>
                                                Cancel
                                            </button>
                                        {/if}
                                        {#if job.status === 'failed' || job.status === 'cancelled'}
                                            <button type="button" class="btn btn--ghost btn--sm"
                                                    onclick={() => retryJob(job.id)}
                                                    disabled={!canRetryJob(job.id)}>
                                                Retry
                                            </button>
                                        {/if}
                                    </div>
                                </td>
                            </tr>
                            <!-- Expandable row -->
                            {#if expandedJob === job.id}
                                <tr id={`job-detail-${job.id}`}>
                                    <td colspan="7" style="padding:0;border-bottom:1px solid var(--border-default)">
                                        <div style="padding:var(--space-2) var(--space-4);background:var(--surface-sunken)">
                                            <!-- Progress detail -->
                                            {#if job.progress && Object.keys(job.progress).length > 0}
                                                <div style="padding:0.5rem 0">
                                                    <div style="background:var(--border-default);border-radius:4px;height:6px;margin-bottom:0.25rem">
                                                        <div style="background:var(--accent);height:100%;border-radius:4px;width:{String(job.progress.pct || 0)}%"></div>
                                                    </div>
                                                    <small style="color:var(--text-secondary)">
                                                        {String(job.progress.items_done || 0)}/{String(job.progress.items_total || 0)} items &middot;
                                                        {String(job.progress.speed || 0)} msg/min &middot;
                                                        ETA {String(job.progress.eta || '—')}
                                                    </small>
                                                </div>
                                            {/if}

                                            <!-- Details -->
                                            <dl style="display:grid;grid-template-columns:140px 1fr;gap:var(--space-1) var(--space-2);margin-top:var(--space-2)">
                                                <dt class="small" style="font-weight:var(--weight-semibold);color:var(--text-secondary)">Source Type</dt>
                                                <dd class="small">{job.source_type}</dd>
                                                <dt class="small" style="font-weight:var(--weight-semibold);color:var(--text-secondary)">Conflict Strategy</dt>
                                                <dd class="small">{job.conflict_strategy || 'Default'}</dd>
                                                {#if job.started_at}
                                                    <dt class="small" style="font-weight:var(--weight-semibold);color:var(--text-secondary)">Started</dt>
                                                    <dd class="small">{new Date(job.started_at).toLocaleString()}</dd>
                                                {/if}
                                                {#if job.completed_at}
                                                    <dt class="small" style="font-weight:var(--weight-semibold);color:var(--text-secondary)">Completed</dt>
                                                    <dd class="small">{new Date(job.completed_at).toLocaleString()}</dd>
                                                {/if}
                                            </dl>

                                            <!-- Error log -->
                                            {#if job.error_log && job.error_log.length > 0}
                                                <div style="margin-top:var(--space-2)">
                                                    <small style="font-weight:var(--weight-semibold);color:var(--danger-solid);display:block;margin-bottom:var(--space-1)">Errors</small>
                                                    <ul style="list-style:none;padding:0;display:flex;flex-direction:column;gap:var(--space-1)">
                                                        {#each job.error_log as err, i (i)}
                                                            <li>
                                                                <small style="color:var(--danger-fg);background:var(--danger-bg);padding:var(--space-1) var(--space-1);border-radius:var(--radius-sm);display:block;font-family:var(--font-mono);font-size:11px">{err}</small>
                                                            </li>
                                                        {/each}
                                                    </ul>
                                                </div>
                                            {/if}
                                        </div>
                                    </td>
                                </tr>
                            {/if}
                        {/each}
                    </tbody>
                </table>
            {/if}
        </div>
    </div>

    <!-- T55 batch cancel confirmation / per-item results -->
    {#if cancel.batch}
        {@const ownBatch = cancel.batch}
        <Dialog
            open={true}
            title={t('admin.migration_t55.cancel.dialog_title', { count: String(ownBatch.jobs.length) })}
            onClose={cancel.busy ? undefined : () => cancel.close()}>
            <p class="small cancel-batch-meta">
                {t('admin.migration_t55.cancel.batch', {
                    batchId: ownBatch.batchId,
                    time: new Date(ownBatch.createdAt).toLocaleString(localeCode()),
                })}
            </p>
            <p class="small cancel-consequence">{t('admin.migration_t55.cancel.consequence')}</p>
            {#if cancel.phase === 'running'}
                <p role="status" class="small cancel-working">
                    {t('admin.migration_t55.cancel.working', { done: String(batchDoneCount(ownBatch)), total: String(ownBatch.jobs.length) })}
                </p>
            {:else if cancel.retrying}
                <p role="status" class="small cancel-working">{t('admin.migration_t55.cancel.refreshing')}</p>
            {:else if cancel.phase === 'complete'}
                <p role="status" class="small cancel-done">{t('admin.migration_t55.cancel.done')}</p>
            {/if}
            {#if cancel.retryRefreshFailed}
                <p role="alert" class="small cancel-retry-error">{t('admin.migration_t55.cancel.retry_refresh_failed')}</p>
            {/if}
            <ul class="cancel-job-list" aria-live="polite">
                {#each ownBatch.jobs as job (job.id)}
                    {@const result = cancel.batchResultFor(job.id)}
                    <li class="small cancel-job-item">
                        <span>{t('admin.migration_t55.cancel.item', { id: String(job.id), user: String(job.userId), source: job.sourceType, status: statusBadge(job.status).label })}</span>
                        <strong class="cancel-job-result">{result ? cancelResultText(result) : t('admin.migration_t55.cancel.result.pending')}</strong>
                    </li>
                {/each}
            </ul>
            {#snippet footer()}
                {#if cancel.phase === 'confirming'}
                    <button type="button" class="btn btn--ghost" onclick={() => cancel.close()}>{t('admin.migration_t55.cancel.keep')}</button>
                    <button type="button" class="btn btn--destructive" onclick={() => void cancel.confirm()} disabled={cancel.busy || !hasPermission($adminPermissions, 'mail.pipeline')}>
                        {t('admin.migration_t55.cancel.confirm', { count: String(ownBatch.jobs.length) })}
                    </button>
                {:else if cancel.phase === 'running'}
                    <button type="button" class="btn btn--ghost" disabled>{t('admin.migration_t55.cancel.keep')}</button>
                    <button type="button" class="btn btn--destructive" disabled>
                        {t('admin.migration_t55.cancel.confirm', { count: String(ownBatch.jobs.length) })}
                    </button>
                {:else}
                    {#if cancel.canRetryRemaining && hasPermission($adminPermissions, 'mail.pipeline')}
                        <button type="button" class="btn btn--secondary" onclick={() => void cancel.retryRemaining()} disabled={cancel.retrying}>
                            {t('admin.migration_t55.cancel.retry_remaining', { count: String(cancel.remainingIds.length) })}
                        </button>
                    {/if}
                    <button type="button" class="btn btn--primary" onclick={() => cancel.close()} disabled={cancel.retrying}>{t('admin.migration_t55.cancel.close')}</button>
                {/if}
            {/snippet}
        </Dialog>
    {/if}
    {/if}

</div>

<style>
    .tabs {
        display: flex;
        flex-wrap: wrap;
        gap: 0;
        border-bottom: 1px solid var(--border-strong);
        margin-bottom: var(--space-3);
    }
    .tab {
        padding: var(--space-1) var(--space-3);
        border: none;
        border-bottom: 2px solid transparent;
        background: none;
        cursor: pointer;
        font-family: var(--font-sans);
        font-size: var(--text-md);
        font-weight: var(--weight-medium);
        color: var(--text-secondary);
        transition: color 0.15s, border-color 0.15s;
    }
    .tab:hover {
        color: var(--text-primary);
    }
    .tab.active {
        color: var(--text-primary);
        border-bottom-color: var(--info-solid);
    }
    .dot {
        display: inline-block;
        width: 8px;
        height: 8px;
        border-radius: 50%;
        background: var(--text-disabled);
    }
    .dot--online {
        background: var(--success-solid);
    }
	h1 { font-size: 1.5rem; margin-bottom: 1rem; }
	table {
		width: 100%;
		border-collapse: collapse;
		font-size: var(--text-sm);
	}
	th, td {
		text-align: left;
		padding: 0.5rem;
		border-bottom: 1px solid var(--border-default);
	}
	th {
		font-weight: var(--weight-semibold);
		background: var(--surface-sunken);
	}
	/* PS guide toggle button */
	.ps-guide-toggle {
		display: flex;
		align-items: center;
		gap: var(--space-1);
		margin-bottom: 0;
		padding: 0;
		color: var(--text-secondary);
	}
	.ps-guide-caret {
		display: inline-flex;
		transition: transform var(--duration-fast) var(--ease-out);
	}
	.ps-guide-caret--open {
		transform: rotate(90deg);
	}
    .source-read-state {
        display: flex;
        align-items: center;
        flex-wrap: wrap;
        gap: var(--space-2);
        margin: 0 0 var(--space-3);
        color: var(--text-secondary);
    }
    .source-read-state--error {
        color: var(--danger-fg);
    }
    .source-save-receipt {
        display: inline-flex;
        align-items: center;
        padding: var(--space-1) var(--space-2);
        border-radius: var(--radius-sm);
        font-size: var(--text-sm);
        font-weight: var(--weight-medium);
    }
    .source-save-receipt--saved {
        color: var(--success-fg);
        background: var(--success-bg);
    }
    .source-save-receipt--failed {
        color: var(--danger-fg);
        background: var(--danger-bg);
    }
    .tls-mode-error {
        margin: 0 0 var(--space-3);
        padding: var(--space-2) var(--space-3);
        border: 1px solid var(--danger-solid);
        border-radius: var(--radius-md);
        background: var(--danger-bg);
        color: var(--danger-fg);
        overflow-wrap: anywhere;
    }
    .disconnect-status {
        display: flex;
        align-items: center;
        flex-wrap: wrap;
        gap: var(--space-2);
        color: var(--danger-fg);
    }
    .disconnect-status--failed {
        padding: var(--space-2);
        border-radius: var(--radius-md);
        background: var(--danger-bg);
    }
    .start-receipt {
        margin-bottom: var(--space-3);
        padding: var(--space-3);
        border: 1px solid var(--success-solid);
        border-radius: var(--radius-md);
        background: var(--success-bg);
        color: var(--success-fg);
    }
    .start-state {
        margin: 0 0 var(--space-3);
        color: var(--text-secondary);
    }
    .start-state--failed {
        padding: var(--space-3);
        border: 1px solid var(--danger-solid);
        border-radius: var(--radius-md);
        background: var(--danger-bg);
        color: var(--danger-fg);
    }
    .start-state-actions {
        display: flex;
        align-items: center;
        flex-wrap: wrap;
        gap: var(--space-2);
        margin-top: var(--space-2);
    }
    .start-state-detail {
        margin: var(--space-1) 0 0;
    }
    .start-confirm {
        margin: 0 0 var(--space-3);
        padding: var(--space-2) var(--space-3);
        border: 1px solid var(--warning-solid);
        border-radius: var(--radius-md);
        background: var(--warning-bg);
        color: var(--warning-fg);
    }
    .jobs-last-updated {
        display: block;
        margin-top: var(--space-1);
        color: var(--text-secondary);
    }
    .jobs-state {
        display: flex;
        flex-direction: column;
        align-items: flex-start;
        gap: var(--space-2);
        margin-bottom: var(--space-3);
        padding: var(--space-3);
        border: 1px solid var(--danger-solid);
        border-radius: var(--radius-md);
        background: var(--danger-bg);
        color: var(--danger-fg);
    }
    .jobs-state-title {
        margin: 0;
        font-weight: var(--weight-semibold);
    }
    .csv-file-label {
        position: relative;
        overflow: hidden;
    }
    .csv-file-label:focus-within {
        outline: none;
        box-shadow: var(--focus-ring);
    }
    .csv-error {
        display: flex;
        flex-wrap: wrap;
        align-items: center;
        gap: var(--space-2);
        margin-bottom: var(--space-3);
        padding: var(--space-2) var(--space-3);
        border: 1px solid var(--danger-solid);
        border-radius: var(--radius-md);
        background: var(--danger-bg);
        color: var(--danger-fg);
        overflow-wrap: anywhere;
    }
    .csv-applied {
        margin: 0 0 var(--space-3);
        padding: var(--space-2) var(--space-3);
        border-radius: var(--radius-md);
        background: var(--success-bg);
        color: var(--success-fg);
        overflow-wrap: anywhere;
    }
    .csv-preview {
        background: var(--surface-sunken);
        border: 1px solid var(--border-accent);
        border-radius: var(--radius-md);
        padding: var(--space-3);
        margin-bottom: var(--space-3);
        max-width: 100%;
    }
    .csv-preview-head {
        display: flex;
        flex-wrap: wrap;
        align-items: center;
        justify-content: space-between;
        gap: var(--space-2);
        margin-bottom: var(--space-2);
    }
    .csv-preview-title {
        font-weight: var(--weight-semibold);
        color: var(--text-secondary);
        overflow-wrap: anywhere;
    }
    .csv-counts {
        display: flex;
        flex-wrap: wrap;
        gap: var(--space-1) var(--space-3);
        margin: 0 0 var(--space-2);
        color: var(--text-secondary);
    }
    .csv-extra {
        margin: 0 0 var(--space-2);
        color: var(--text-secondary);
        overflow-wrap: anywhere;
    }
    .csv-table-scroll {
        max-width: 100%;
        max-height: calc(var(--space-16) * 4 + var(--space-1));
        overflow: auto;
    }
    .csv-table {
        width: 100%;
    }
    .csv-table th,
    .csv-table td {
        overflow-wrap: anywhere;
    }
    .migration-selection-help {
        margin: 0 0 var(--space-2);
        color: var(--text-secondary);
    }
    .cancel-results {
        margin-bottom: var(--space-3);
        padding: var(--space-3);
        border: 1px solid var(--border-default);
        border-radius: var(--radius-md);
        background: var(--surface-sunken);
    }
    .cancel-results:focus-visible {
        outline: none;
        box-shadow: var(--focus-ring);
    }
    .cancel-results-head {
        display: flex;
        flex-wrap: wrap;
        align-items: center;
        justify-content: space-between;
        gap: var(--space-2);
        margin-bottom: var(--space-2);
    }
    .cancel-results-list,
    .cancel-job-list {
        list-style: none;
        padding: 0;
        margin: 0;
        display: flex;
        flex-direction: column;
        gap: var(--space-1);
    }
    .cancel-results-list li {
        overflow-wrap: anywhere;
    }
    .cancel-job-item {
        display: flex;
        flex-wrap: wrap;
        align-items: center;
        justify-content: space-between;
        gap: var(--space-1) var(--space-3);
        padding: var(--space-2);
        border: 1px solid var(--border-default);
        border-radius: var(--radius-sm);
        background: var(--surface-sunken);
        overflow-wrap: anywhere;
    }
    .cancel-job-result {
        font-weight: var(--weight-semibold);
    }
    .cancel-batch-meta,
    .cancel-consequence,
    .cancel-working,
    .cancel-done,
    .cancel-retry-error {
        margin: 0 0 var(--space-2);
        color: var(--text-secondary);
    }
    .cancel-retry-error {
        color: var(--danger-fg);
    }

    @media (max-width: 768px), (pointer: coarse) {
        .migration-dashboard :global(.btn),
        .migration-dashboard :global(.input) {
            min-height: var(--touch-target-min);
        }
        .tab {
            min-height: var(--touch-target-min);
        }
        .start-confirm label {
            min-height: var(--touch-target-min);
        }
        .migration-dashboard :global(.sj-check) {
            min-width: var(--touch-target-min);
            min-height: var(--touch-target-min);
            justify-content: center;
        }
    }

    @media (forced-colors: active) {
        .csv-file-label:focus-within,
        .cancel-results:focus-visible {
            outline: 2px solid Highlight;
            outline-offset: 2px;
        }
    }
</style>
