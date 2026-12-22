<svelte:options runes={true} />

<script lang="ts">
    import { Button, Checkbox, Dialog, showToast } from '$lib/components/ui';
    import Icon from '$lib/components/Icon.svelte';
    import { adminFetch } from '$lib/admin/client';
    import { adminPermissions, hasPermission } from '$lib/stores/auth';
    import { t } from '$lib/i18n';

    let keywords = $state('');
    let fromAddr = $state('');
    let dateFrom = $state('');
    let dateTo = $state('');
    let loading = $state(false);
    let error = $state('');
    let results = $state<any[]>([]);
    let searchID = $state<number | null>(null);
    let searchStatus = $state('');
    let selected = $state<Set<number>>(new Set());
    let confirmHoldOpen = $state(false);
    let holding = $state(false);

    async function startSearch() {
        if (!keywords && !fromAddr) return;
        loading = true; results = []; error = '';
        try {
            const body: Record<string, unknown> = {
                name: `Search ${new Date().toLocaleString()}`,
                keywords,
                fromAddr: fromAddr || undefined,
            };
            if (dateFrom) body.dateFrom = dateFrom;
            if (dateTo) body.dateTo = dateTo;
            const res = await adminFetch('/admin/ediscovery/search', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(body),
            });
            if (!res.ok) throw new Error(`Search failed (${res.status})`);
            const data = await res.json();
            searchID = data.id;
            searchStatus = 'running';
            setTimeout(pollSearch, 2000);
        } catch (e) {
            error = e instanceof Error ? e.message : 'Search failed';
            loading = false;
        }
    }

    async function pollSearch() {
        if (!searchID) return;
        try {
            const res = await adminFetch(`/admin/ediscovery/${searchID}`);
            if (!res.ok) throw new Error(`Search status failed (${res.status})`);
            const data = await res.json();
            searchStatus = data.search?.status || '';
            results = data.results || [];
            if (searchStatus === 'complete') loading = false;
            else if (searchStatus === 'pending' || searchStatus === 'running') setTimeout(pollSearch, 2000);
        } catch (e) {
            error = e instanceof Error ? e.message : 'Search status failed';
            loading = false;
        }
    }

    function toggleSelect(id: number) {
        const s = new Set(selected);
        if (s.has(id)) s.delete(id); else s.add(id);
        selected = s;
    }

    function holdSelected() {
        if (selected.size === 0) return;
        confirmHoldOpen = true;
    }

    async function confirmHold() {
        if (selected.size === 0 || holding) return;
        holding = true;
        error = '';
        try {
            const res = await adminFetch('/admin/ediscovery/hold', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ ids: Array.from(selected) }),
            });
            confirmHoldOpen = false;
            if (!res.ok) throw new Error(`Hold failed (${res.status})`);
            const data = await res.json();
            showToast(t('admin.ediscovery.hold_result', { held: String(data.held), total: String(data.total) }), { variant: 'success' });
        } catch (e) {
            confirmHoldOpen = false;
            error = e instanceof Error ? e.message : 'Hold failed';
        } finally {
            holding = false;
        }
    }

    async function exportSelected() {
        if (selected.size === 0) return;
        const ids = Array.from(selected).join(',');
        window.open(`/admin/ediscovery/export?ids=${ids}`, '_blank');
    }
</script>

<header class="page-header">
    <h1>eDiscovery</h1>
</header>

{#if error}<div class="alert alert-danger" role="alert">{error}</div>{/if}

<div class="search-bar evidence-filters">
    <input class="input" type="search" placeholder="Keywords (body/subject search)" bind:value={keywords} />
    <input class="input" type="text" placeholder="From address" bind:value={fromAddr} />
    <label class="sj-filter-field" for="ediscovery-start-date">
        <span>{t('admin.filter.start_date')}</span>
        <input id="ediscovery-start-date" class="input" type="date" bind:value={dateFrom} />
    </label>
    <label class="sj-filter-field" for="ediscovery-end-date">
        <span>{t('admin.filter.end_date')}</span>
        <input id="ediscovery-end-date" class="input" type="date" bind:value={dateTo} />
    </label>
    <button class="btn btn-primary" onclick={startSearch} disabled={loading || !hasPermission($adminPermissions, 'compliance.write')}>Search</button>
</div>

{#if loading && !results.length}
    <div class="empty-state">
        <Icon name="FileSearch" size={24} strokeWidth={1.75} />
        <div>Searching... {searchStatus}</div>
    </div>
{:else if results.length === 0 && !loading}
    <div class="empty-state">
        <Icon name="FileSearch" size={24} strokeWidth={1.75} />
        <div>Enter keywords and click Search to find messages across all mailboxes.</div>
    </div>
{:else}
    <div class="card">
        <div class="card-header" style="display:flex;justify-content:space-between;align-items:center">
            <span>{results.length} results ({searchStatus})</span>
            <div style="display:flex;gap:0.5rem">
                <button class="btn btn-ghost btn-sm" onclick={holdSelected} disabled={selected.size === 0 || !hasPermission($adminPermissions, 'compliance.write')}>
                    Hold ({selected.size})
                </button>
                <button class="btn btn-primary btn-sm" onclick={exportSelected} disabled={selected.size === 0}>
                    Export ({selected.size})
                </button>
            </div>
        </div>
        <table class="data-table">
            <thead><tr><th>#</th><th>Subject</th><th>From</th><th>Mailbox</th><th>Date</th></tr></thead>
            <tbody>
                {#each results as r (r.id)}
                    <tr>
                        <td><Checkbox checked={selected.has(r.id)} onchange={() => toggleSelect(r.id)} /></td>
                        <td>{r.subject}</td>
                        <td>{r.from}</td>
                        <td>{r.mailbox}</td>
                        <td>{new Date(r.receivedAt).toLocaleDateString()}</td>
                    </tr>
                {/each}
            </tbody>
        </table>
    </div>
{/if}

{#if confirmHoldOpen}
    <Dialog open={true} title={t('admin.ediscovery.hold_title')} onClose={() => { if (!holding) confirmHoldOpen = false; }}>
        {#snippet children()}
            <p>{t('admin.ediscovery.hold_body', { count: String(selected.size) })}</p>
        {/snippet}
        {#snippet footer()}
            <Button variant="ghost" disabled={holding} onclick={() => (confirmHoldOpen = false)}>{t('common.cancel')}</Button>
            <Button variant="danger" disabled={holding} onclick={confirmHold}>{t('admin.ediscovery.hold_confirm')}</Button>
        {/snippet}
    </Dialog>
{/if}

<style>
    .evidence-filters {
        flex-wrap: wrap;
        align-items: end;
    }

    .evidence-filters > input {
        flex: 1 1 22ch;
        min-width: 0;
    }
</style>
