<svelte:options runes={true} />

<script lang="ts">
    import { onDestroy, onMount } from 'svelte';
    import { parseAdminTimestamp } from '../../adminTimestamp';
    import { adminFetch } from '$lib/admin/client';
    import { adminConsoles, adminPermissions, authGeneration, hasPermission } from '$lib/stores/auth';
    import { Card, Badge, Button, Input, Dialog, Tabs, EmptyState, showToast } from '$lib/components/ui';
    import type { TabItem } from '$lib/components/ui';
    import { t } from '$lib/i18n';

    interface WebhookDelivery {
        eventType: string;
        status: string;
        responseCode?: number | null;
        latencyMs?: number | null;
        createdAt: string;
    }

    let subscriptions = $state<any[]>([]);
    let deliveries = $state<WebhookDelivery[]>([]);
    let selectedSub = $state<any>(null);
    let deliveryLoading = $state(false);
    let deliveryError = $state('');
    let deliveryRequest = 0;
    let tab = $state('subscriptions');
    let loading = $state(true);
    let subscriptionsLoaded = $state(false);
    let subscriptionError = $state('');
    let subscriptionRequest = 0;

    type CreatedReceipt = {
        id: number | null;
        url: string;
        scope: string;
        status: 'checking' | 'active' | 'inactive' | 'unconfirmed';
    };

    // Create form
    let showCreate = $state(false);
    let createURL = $state('');
    let createEvents = $state<string[]>([]);
    let createdSecret = $state('');
    let createdReceipt = $state<CreatedReceipt | null>(null);
    let createError = $state('');
    let createBusy = $state(false);
    let rotatedSecret = $state('');
    let rotateTarget = $state<any>(null);
    let rotating = $state(false);
    let rotateError = $state('');
    let rotateRequest = 0;
    let pendingDelete = $state<any>(null);
    let deleteError = $state('');
    let deletingWebhook = $state(false);
	interface EventCatalogItem { type: string; category: string; source: string }
	let eventCatalog = $state<EventCatalogItem[]>([]);
	let catalogError = $state('');
	let allEvents = $derived(eventCatalog.map((event) => event.type));

    onMount(() => { void Promise.all([loadSubscriptions(), loadEventCatalog()]); });

	async function loadEventCatalog() {
		try {
			const res = await adminFetch('/admin/webhooks/events');
			if (!res.ok) { catalogError = t('admin.webhooks_review.catalog_error'); return; }
			const data: unknown = await res.json();
			if (!Array.isArray(data)) throw new Error('catalog-invalid');
			eventCatalog = data as EventCatalogItem[];
			catalogError = '';
		} catch {
			catalogError = t('admin.webhooks_review.catalog_error');
		}
	}

	function safePayloadPreview(eventType: string): string {
		if (!eventType.startsWith('mailwork.')) return 'Event-specific documented fields';
		return JSON.stringify({ mailboxId: '<opaque>', threadId: '<opaque>', eventId: '<uuid>',
			eventType, generation: '<decimal>' });
	}

    async function loadSubscriptions(): Promise<any[] | null> {
        const request = ++subscriptionRequest;
        loading = true;
        subscriptionError = '';
        try {
            const res = await adminFetch('/admin/webhooks');
            if (request !== subscriptionRequest) return null;
            if (!res.ok) throw new Error('subscription-unavailable');
            const data: unknown = await res.json();
            if (request !== subscriptionRequest) return null;
            if (!Array.isArray(data)) throw new Error('subscription-invalid');
            subscriptions = data;
            subscriptionsLoaded = true;
            return data;
        } catch {
            if (request !== subscriptionRequest) return null;
            subscriptionError = t('admin.webhooks_review.list_error');
            return null;
        } finally {
            if (request === subscriptionRequest) loading = false;
        }
    }

    function retrySubscriptions() {
        if (!loading) void loadSubscriptions();
    }

    const canReadHistory = $derived($adminConsoles.includes('system'));
    let deliveryGeneration = $authGeneration;

    $effect(() => {
        if (!canReadHistory || deliveryGeneration !== $authGeneration) {
            deliveryGeneration = $authGeneration;
            deliveryRequest++;
            selectedSub = null;
            deliveries = [];
            deliveryError = '';
            deliveryLoading = false;
        }
    });

    onDestroy(() => { deliveryRequest++; subscriptionRequest++; rotateRequest++; });

    function selectDeliveryLog(sub: { id: number; url: string }) {
        if (!canReadHistory) return;
        if (selectedSub?.id !== sub.id) deliveries = [];
        selectedSub = sub;
        void loadDeliveries(sub.id);
    }

    function retryDeliveries() {
        if (selectedSub && !deliveryLoading) void loadDeliveries(selectedSub.id);
    }

    async function loadDeliveries(subID: number) {
        if (!canReadHistory) return;
        const request = ++deliveryRequest;
        const generation = $authGeneration;
        const current = () => canReadHistory && generation === $authGeneration &&
            request === deliveryRequest && selectedSub?.id === subID;
        deliveryLoading = true;
        deliveryError = '';
        try {
            const res = await adminFetch(`/admin/webhooks/${subID}/deliveries`);
            if (!current()) return;
            if (!res.ok) throw new Error('delivery-unavailable');
            const data: unknown = await res.json();
            if (!current()) return;
            if (!Array.isArray(data) || !data.every(isDelivery)) throw new Error('delivery-invalid');
            deliveries = data;
        } catch (err) {
            if (!current()) return;
            if (err instanceof Error && 'status' in err && (err.status === 401 || err.status === 403)) {
                deliveries = [];
            }
            deliveryError = t('admin.webhooks_review.error');
        } finally {
            if (current()) deliveryLoading = false;
        }
    }

    function isDelivery(value: unknown): value is WebhookDelivery {
        if (typeof value !== 'object' || value === null) return false;
        const row = value as Record<string, unknown>;
        return typeof row.eventType === 'string' && typeof row.status === 'string' &&
            Number.isFinite(parseAdminTimestamp(row.createdAt)) &&
            (row.responseCode == null || Number.isInteger(row.responseCode)) &&
            (row.latencyMs == null || Number.isInteger(row.latencyMs));
    }

    function isCreatedWebhookReceipt(value: unknown): value is {
        id: number;
        scope: 'self' | 'organization';
        secret: string;
        url: string;
    } {
        if (typeof value !== 'object' || value === null || Array.isArray(value)) return false;
        const proto = Object.getPrototypeOf(value);
        if (proto !== Object.prototype && proto !== null) return false;
        const row = value as Record<string, unknown>;
        return typeof row.id === 'number' && Number.isSafeInteger(row.id) && row.id >= 1 &&
            (row.scope === 'self' || row.scope === 'organization') &&
            typeof row.secret === 'string' && row.secret.length > 0 &&
            typeof row.url === 'string' && row.url.length > 0;
    }

    async function createWebhook() {
        if (createBusy || !createURL.trim() || createEvents.length === 0) return;
        createBusy = true;
        createError = ''; createdSecret = ''; createdReceipt = null;
        try {
            const res = await adminFetch('/admin/webhooks', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ url: createURL, eventTypes: createEvents }),
            });
            if (!res.ok) {
                const err = await res.json().catch(() => ({ error: 'Failed' }));
                createError = err.error || 'Failed to create';
                return;
            }
            const data: unknown = await res.json().catch(() => null);
            if (!isCreatedWebhookReceipt(data)) {
                createError = t('admin.webhooks_review.create_invalid');
                return;
            }
            const receipt: CreatedReceipt = {
                id: data.id,
                url: data.url,
                scope: data.scope,
                status: 'checking',
            };
            createdSecret = data.secret;
            createdReceipt = receipt;
            createURL = ''; createEvents = [];
            const loaded = await loadSubscriptions();
            const row = loaded?.find((sub) => sub?.id === receipt.id);
            createdReceipt = row
                ? {
                    ...receipt,
                    status: row.isActive === true ? 'active' : 'inactive',
                    url: typeof row.url === 'string' && row.url ? row.url : receipt.url,
                }
                : { ...receipt, status: 'unconfirmed' };
        } catch (e) {
            createError = e instanceof Error && e.message ? e.message : 'Failed to create';
        } finally {
            createBusy = false;
        }
    }

    function eventScope(sub: any): string {
        const events = Array.isArray(sub?.eventTypes) ? sub.eventTypes : [];
        return events.length ? events.join(', ') : t('admin.webhooks_review.events_none');
    }

    function openDelete(sub: any) {
        if (deletingWebhook || !hasPermission($adminPermissions, 'system.config')) return;
        pendingDelete = sub;
        deleteError = '';
    }

    function closeDelete() {
        if (deletingWebhook) return;
        pendingDelete = null;
        deleteError = '';
    }

    async function confirmDeleteWebhook() {
        if (!pendingDelete || deletingWebhook) return;
        const target = pendingDelete;
        deletingWebhook = true;
        deleteError = '';
        try {
            const res = await adminFetch(`/admin/webhooks/${target.id}`, { method: 'DELETE' });
            if (!res.ok) {
                deleteError = t('admin.webhooks.delete_failed');
                return;
            }
            pendingDelete = null;
            // Once the server confirms deletion, the selected log and any in-flight
            // log response belong to an object that no longer exists.
            if (selectedSub?.id === target.id) {
                deliveryRequest++;
                selectedSub = null;
                deliveries = [];
                deliveryError = '';
                deliveryLoading = false;
            }
            subscriptions = subscriptions.filter((sub) => sub?.id !== target.id);
            await loadSubscriptions();
            showToast(t('admin.webhooks.deleted'));
        } catch {
            deleteError = t('admin.webhooks.delete_failed');
        } finally {
            deletingWebhook = false;
        }
    }

    function openRotate(sub: any) {
        if (rotating || !hasPermission($adminPermissions, 'system.config')) return;
        rotateRequest++;
        rotateTarget = sub;
        rotateError = '';
        rotatedSecret = '';
    }

    function closeRotate() {
        if (rotating) return;
        rotateRequest++;
        rotateTarget = null;
        rotateError = '';
    }

    async function confirmRotate() {
        if (!rotateTarget || rotating) return;
        const target = rotateTarget;
        const request = ++rotateRequest;
        rotating = true;
        rotateError = '';
        try {
            const res = await adminFetch(`/admin/webhooks/${target.id}/rotate-secret`, { method: 'POST' });
            if (request !== rotateRequest || rotateTarget?.id !== target.id) return;
            if (!res.ok) {
                rotateError = t('admin.webhooks_review.rotate_failed');
                return;
            }
            const data: unknown = await res.json().catch(() => null);
            if (request !== rotateRequest || rotateTarget?.id !== target.id) return;
            const secret = typeof data === 'object' && data !== null &&
                typeof (data as Record<string, unknown>).secret === 'string'
                ? (data as Record<string, unknown>).secret as string
                : '';
            if (!secret) {
                rotateError = t('admin.webhooks_review.rotate_failed');
                return;
            }
            rotatedSecret = secret;
            rotateTarget = null;
        } catch {
            if (request === rotateRequest && rotateTarget?.id === target.id) {
                rotateError = t('admin.webhooks_review.rotate_failed');
            }
        } finally {
            rotating = false;
        }
    }

    // Show-once invariant (S19): the create dialog's secret is displayed exactly
    // once and dropped from component state when the dialog closes or is
    // reopened — it never re-renders on a subsequent visit.
    function openCreate() {
        if (createBusy) return;
        createdSecret = '';
        createdReceipt = null;
        createError = '';
        createURL = '';
        createEvents = [];
        showCreate = true;
    }

    function closeCreate() {
        if (createBusy) return;
        createdSecret = '';
        createdReceipt = null;
        createError = '';
        showCreate = false;
    }

    function toggleEvent(ev: string) {
        if (createEvents.includes(ev)) {
            createEvents = createEvents.filter(e => e !== ev);
        } else {
            createEvents = [...createEvents, ev];
        }
    }

    function scopeLabel(scope: string): string {
        if (scope === 'self') return t('admin.webhooks_review.scope_self');
        if (scope === 'organization') return t('admin.webhooks_review.scope_organization');
        return scope;
    }

    function receiptStatusLabel(status: CreatedReceipt['status']): string {
        switch (status) {
            case 'active':
                return t('admin.webhooks_review.status_active');
            case 'inactive':
                return t('admin.webhooks_review.status_inactive');
            case 'unconfirmed':
                return t('admin.webhooks_review.status_unconfirmed');
            default:
                return t('admin.webhooks_review.status_checking');
        }
    }

    function deliveryStatusVariant(s: string): 'success' | 'danger' | 'neutral' {
        if (s === 'success') return 'success';
        if (s === 'failed') return 'danger';
        return 'neutral';
    }

    const tabItems = $derived<TabItem[]>([
        { id: 'subscriptions', label: 'Subscriptions', count: subscriptions.length },
        { id: 'catalog', label: 'Event catalog' },
    ]);
</script>

<div class="sj-page">
    <header class="sj-page-head">
        <div class="sj-page-head-left">
            <h1>Webhooks</h1>
        </div>
    </header>

    <Tabs items={tabItems} active={tab} onChange={(id: string) => tab = id} />

    <div style="margin-top:12px">
    {#if tab === 'subscriptions'}
        <Card title="Subscriptions">
            {#snippet actions()}
                <Button variant="primary" size="sm" onclick={openCreate}>New webhook</Button>
            {/snippet}
            {#snippet children()}
                {#if subscriptionError}
                    <div class="sj-actions">
                        <div class="sj-alert-danger" role="alert">{subscriptionError}</div>
                        <Button variant="ghost" size="sm" onclick={retrySubscriptions} disabled={loading}>{t('admin.webhooks_review.retry')}</Button>
                    </div>
                {/if}
                {#if loading}
                    <EmptyState title={t('admin.webhooks_review.list_loading')} />
                {:else if subscriptionsLoaded && subscriptions.length === 0}
                    {#if !subscriptionError}
                        <EmptyState title="No webhook subscriptions configured." />
                    {/if}
                {:else if subscriptionsLoaded}
                    <div class="sj-table-wrap">
                    <table class="sj-table">
                        <thead><tr><th>URL</th><th>Events</th><th>Active</th><th></th></tr></thead>
                        <tbody>
                            {#each subscriptions as sub (sub.id)}
                                <tr>
                                    <td><span class="sj-ellipsis">{sub.url}</span></td>
                                    <td><Badge variant="info" label={String(sub.eventTypes?.length || 0) + ' events'} /></td>
                                    <td><Badge variant={sub.isActive ? 'success' : 'neutral'} label={sub.isActive ? 'Active' : 'Off'} dot={true} /></td>
                                    <td>
                                        <div class="sj-actions">
                                            <Button variant="ghost" size="sm" onclick={() => selectDeliveryLog(sub)}>Log</Button>
                                            <Button variant="ghost" size="sm" onclick={() => openRotate(sub)} disabled={!hasPermission($adminPermissions, 'system.config')}>Rotate</Button>
                                            <Button variant="ghost" size="sm" onclick={() => openDelete(sub)} disabled={!hasPermission($adminPermissions, 'system.config')}>Delete</Button>
                                        </div>
                                    </td>
                                </tr>
                            {/each}
                        </tbody>
                    </table>
                    </div>
                {/if}
            {/snippet}
        </Card>

        {#if selectedSub}
            <div style="margin-top:12px">
            <Card title={'Delivery log — ' + selectedSub.url}>
                {#snippet children()}
                    {#if deliveryError}
                        <div class="sj-actions">
                            <div class="sj-alert-danger" role="alert">{deliveryError}</div>
                            <Button variant="ghost" size="sm" onclick={retryDeliveries}>{t('admin.webhooks_review.retry')}</Button>
                        </div>
                    {/if}
                    {#if deliveryLoading}
                        <EmptyState title={t('admin.webhooks_review.loading')} />
                    {:else if deliveries.length === 0}
                        {#if !deliveryError}
                            <EmptyState title="No deliveries yet." />
                        {/if}
                    {:else}
                        <div class="sj-table-wrap">
                        <table class="sj-table">
                            <thead><tr><th>Event</th><th>Status</th><th>Code</th><th>Latency</th><th>Time</th></tr></thead>
                            <tbody>
                                {#each deliveries as d, i (`${d.eventType}-${d.createdAt}-${i}`)}
                                    <tr>
                                        <td><Badge variant="accent" label={d.eventType} /></td>
                                        <td><Badge variant={deliveryStatusVariant(d.status)} label={d.status} dot={true} /></td>
                                        <td>{d.responseCode || '—'}</td>
                                        <td>{d.latencyMs != null ? d.latencyMs + 'ms' : '—'}</td>
                                        <td class="sj-muted">{new Date(d.createdAt).toLocaleString()}</td>
                                    </tr>
                                {/each}
                            </tbody>
                        </table>
                        </div>
                    {/if}
                {/snippet}
            </Card>
            </div>
        {/if}

        {#if showCreate}
        <Dialog open={showCreate} title="New webhook" onClose={createBusy ? undefined : closeCreate}>
            {#snippet children()}
                <div class="sj-form">
                    {#if createdReceipt}
                        <div class="sj-secret-box" role="status">
                            <strong>Webhook created.</strong> Copy the secret now — it will not be shown again.
                            <dl class="sj-receipt">
                                <div><dt>{t('admin.webhooks_review.receipt_destination')}</dt><dd>{createdReceipt.url}</dd></div>
                                {#if createdReceipt.scope}
                                    <div><dt>{t('admin.webhooks_review.receipt_scope')}</dt><dd>{scopeLabel(createdReceipt.scope)}</dd></div>
                                {/if}
                                <div><dt>{t('admin.webhooks_review.receipt_status')}</dt><dd>{receiptStatusLabel(createdReceipt.status)}</dd></div>
                            </dl>
                            {#if createdSecret}<code class="sj-secret-code">{createdSecret}</code>{/if}
                        </div>
                    {/if}

                    {#if createError}
                        <div class="sj-alert-danger" role="alert">{createError}</div>
                    {/if}

                    <Input label="Destination URL" type="url" value={createURL}
                        oninput={(e) => createURL = (e.target as HTMLInputElement).value}
                        placeholder="https://your-server.com/webhook"
                        disabled={createBusy} />

                    <div class="sj-events-group" role="group" aria-labelledby="webhook-event-types-label">
                        <div class="sj-events-head">
                            <span class="sj-events-label" id="webhook-event-types-label">Event types</span>
                            <span class="sj-events-count" aria-live="polite">{t('admin.webhooks_review.events_selected', { selected: String(createEvents.length), total: String(allEvents.length) })}</span>
                        </div>
                        <div class="sj-events-chips">
                            {#each allEvents as ev (ev)}
                                <button
                                    type="button"
                                    class="sj-event-chip"
                                    class:sj-event-chip--on={createEvents.includes(ev)}
                                    aria-pressed={createEvents.includes(ev)}
                                    disabled={createBusy}
                                    onclick={() => toggleEvent(ev)}
                                >
                                    {ev}
                                </button>
                            {/each}
                        </div>
                    </div>
                    {#if createURL.trim() && createEvents.length > 0}
                        <div class="sj-create-review" role="group" aria-labelledby="webhook-create-review-title">
                            <strong id="webhook-create-review-title">{t('admin.webhooks_review.create_review_title')}</strong>
                            <p>{t('admin.webhooks_review.create_review_destination', { url: createURL })}</p>
                            <p>{t('admin.webhooks_review.create_review_events', { events: createEvents.join(', ') })}</p>
                        </div>
                    {/if}
					<p class="sj-hint">{createEvents.length ? safePayloadPreview(createEvents[0]) : 'Select an event to preview its redacted payload shape.'}</p>
					{#if catalogError}<div class="sj-alert-danger" role="alert">{catalogError}</div>{/if}
                </div>
            {/snippet}
            {#snippet footer()}
                <Button variant="primary" onclick={createWebhook} disabled={createBusy || !createURL.trim() || createEvents.length === 0 || !hasPermission($adminPermissions, 'system.config')}>Create</Button>
                <Button variant="ghost" onclick={closeCreate} disabled={createBusy}>Cancel</Button>
            {/snippet}
        </Dialog>
        {/if}

        {#if rotatedSecret}
        <Dialog open={true} title="Secret rotated" onClose={() => rotatedSecret = ''}>
            {#snippet children()}
                <div class="sj-secret-box">
                    <strong>New signing secret.</strong> Copy it now — it will not be shown again. The previous secret no longer validates deliveries.<br />
                    <code class="sj-secret-code">{rotatedSecret}</code>
                </div>
            {/snippet}
            {#snippet footer()}
                <Button variant="primary" onclick={() => rotatedSecret = ''}>Done</Button>
            {/snippet}
        </Dialog>
        {/if}

        {#if rotateTarget}
        <Dialog open={true} title={t('admin.webhooks_review.rotate_title')} onClose={rotating ? undefined : closeRotate}>
            {#snippet children()}
                <div class="sj-form">
                    <p>{t('admin.webhooks_review.rotate_intro')}</p>
                    <dl class="sj-receipt sj-review-target" aria-label={t('admin.webhooks_review.rotate_target')}>
                        <div><dt>{t('admin.webhooks_review.receipt_destination')}</dt><dd>{rotateTarget.url}</dd></div>
                        <div><dt>{t('admin.webhooks_review.review_events')}</dt><dd>{eventScope(rotateTarget)}</dd></div>
                    </dl>
                    <p>{t('admin.webhooks_review.rotate_effect')}</p>
                    <p>{t('admin.webhooks_review.rotate_steps')}</p>
                    {#if rotateError}<div class="sj-alert-danger" role="alert">{rotateError}</div>{/if}
                </div>
            {/snippet}
            {#snippet footer()}
                <Button variant="ghost" onclick={closeRotate} disabled={rotating}>{t('common.cancel')}</Button>
                <Button variant="primary" onclick={confirmRotate} disabled={rotating}>{t('admin.webhooks_review.rotate_confirm')}</Button>
            {/snippet}
        </Dialog>
        {/if}

        {#if pendingDelete}
        <Dialog open={true} title={t('admin.webhooks.delete')} onClose={deletingWebhook ? undefined : closeDelete}>
            {#snippet children()}
                <div class="sj-form">
                    <p>{t('admin.webhooks.delete_body')}</p>
                    <dl class="sj-receipt sj-review-target" aria-label={t('admin.webhooks_review.delete_target')}>
                        <div><dt>{t('admin.webhooks_review.receipt_destination')}</dt><dd>{pendingDelete.url}</dd></div>
                        <div><dt>{t('admin.webhooks_review.review_events')}</dt><dd>{eventScope(pendingDelete)}</dd></div>
                        <div><dt>{t('admin.webhooks_review.receipt_status')}</dt><dd>{pendingDelete.isActive ? t('admin.webhooks_review.status_active') : t('admin.webhooks_review.status_inactive')}</dd></div>
                    </dl>
                    {#if deleteError}<div class="sj-alert-danger" role="alert">{deleteError}</div>{/if}
                </div>
            {/snippet}
            {#snippet footer()}
                <Button variant="ghost" disabled={deletingWebhook} onclick={closeDelete}>{t('common.cancel')}</Button>
                <Button variant="danger" disabled={deletingWebhook} onclick={confirmDeleteWebhook}>{t('admin.webhooks.delete_confirm')}</Button>
            {/snippet}
        </Dialog>
        {/if}
    {:else}
        <Card title="Event catalog">
            {#snippet children()}
				<p class="sj-hint">Server-authoritative event catalog. Mail-work payloads contain opaque routing fields only—never subject, sender, body, or private comments.</p>
				{#if catalogError}<div class="sj-alert-danger" role="alert">{catalogError}</div>{/if}
                <div class="sj-table-wrap">
                <table class="sj-table">
					<thead><tr><th>Event type</th><th>Category</th><th>Source</th><th>Redacted payload preview</th></tr></thead>
                    <tbody>
						{#each eventCatalog as event (event.type)}
							<tr><td><code>{event.type}</code></td><td><Badge variant={event.category === 'admin' ? 'success' : 'warning'} label={event.category} /></td><td>{event.source}</td><td><code>{safePayloadPreview(event.type)}</code></td></tr>
						{/each}
                    </tbody>
                </table>
                </div>
            {/snippet}
        </Card>
    {/if}
    </div>
</div>

<style>
    .sj-page { max-width: 980px; }
    .sj-page-head { display: flex; align-items: flex-start; gap: 12px; margin-bottom: 16px; }
    .sj-page-head-left { flex: 1 1 260px; min-width: 0; }
    .sj-page-head-left h1 { margin: 0; font-size: clamp(20px, 16px + 1.2vw, 24px); font-weight: 600; letter-spacing: var(--tracking-display); color: var(--text-primary); }
    .sj-table { width: 100%; border-collapse: collapse; font-size: var(--text-sm); }
    .sj-table th { text-align: left; padding: 8px 12px; font-size: var(--text-2xs); letter-spacing: var(--tracking-caps); text-transform: uppercase; color: var(--text-tertiary); font-weight: 600; border-bottom: 1px solid var(--border-default); white-space: nowrap; }
    .sj-table-wrap { overflow-x: auto; }
    .sj-table td { padding: 8px 12px; border-bottom: 1px solid var(--border-subtle); }
    .sj-ellipsis { display: block; max-width: 300px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .sj-muted { font-size: var(--text-xs); color: var(--text-tertiary); }
    .sj-actions { display: flex; flex-wrap: wrap; gap: 2px; }
    .sj-form { display: flex; flex-direction: column; gap: 12px; }
    .sj-secret-box { padding: 10px 12px; border-radius: var(--radius-sm); margin-bottom: 8px; font-size: var(--text-sm); background: var(--success-bg); color: var(--success-fg); border: 1px solid var(--success-fg); }
    .sj-secret-code { font-family: var(--font-mono); font-size: var(--text-sm); word-break: break-all; user-select: all; }
    .sj-alert-danger { padding: 8px 12px; border-radius: var(--radius-sm); margin-bottom: 4px; font-size: var(--text-sm); background: var(--danger-bg); color: var(--danger-fg); border: 1px solid var(--danger-fg); }
    .sj-events-label { display: block; font-size: var(--text-sm); font-weight: 500; margin-bottom: 6px; color: var(--text-primary); }
    .sj-events-head { display: flex; align-items: baseline; justify-content: space-between; gap: var(--space-2); flex-wrap: wrap; }
    .sj-events-count { font-size: var(--text-sm); color: var(--text-caption); }
    .sj-events-chips { display: flex; flex-wrap: wrap; gap: 6px; }
    .sj-event-chip { padding: 4px 10px; border-radius: var(--radius-sm); border: 1px solid var(--border-default); background: var(--surface-card); color: var(--text-secondary); font-size: var(--text-xs); cursor: pointer; transition: background var(--duration-fast) var(--ease-out); }
    .sj-event-chip:hover { background: var(--surface-hover); }
    .sj-event-chip--on { background: var(--accent-subtle); color: var(--accent-fg-on-subtle); border-color: var(--border-accent); }
    .sj-event-chip:disabled { opacity: 0.5; cursor: not-allowed; }
    .sj-create-review { display: grid; gap: var(--space-1); padding: var(--space-2) var(--space-3); border: 1px solid var(--border-default); border-radius: var(--radius-sm); background: var(--surface-sunken); font-size: var(--text-sm); overflow-wrap: anywhere; }
    .sj-create-review p { margin: 0; }
    .sj-receipt { display: grid; gap: var(--space-1); margin: var(--space-2) 0; font-size: var(--text-sm); }
    .sj-receipt > div { display: grid; grid-template-columns: minmax(96px, auto) minmax(0, 1fr); gap: var(--space-2); }
    .sj-receipt dt { font-weight: var(--weight-semibold); }
    .sj-receipt dd { margin: 0; overflow-wrap: anywhere; }
    .sj-review-target { margin: 0; }
    .sj-hint { font-size: var(--text-sm); color: var(--text-secondary); margin-bottom: 12px; }
</style>
