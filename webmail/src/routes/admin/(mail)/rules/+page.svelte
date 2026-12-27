<svelte:options runes={true} />

<script lang="ts">
	import { onMount, tick } from 'svelte';
	import { t } from '$lib/i18n';
	import { jmapSession } from '$lib/stores/session';
	import {
		adminRuleDelete,
		adminRuleUpdate,
		adminFetch,
		type AdminRule
	} from '$lib/admin/client';
	import { adminForwardingCreate, adminForwardingEdit, adminForwardingList } from '$lib/admin/forwarding';
	import { extractSafeErrorDetails, parseError } from '$lib/errors';
	import { adminPermissions, hasPermission } from '$lib/stores/auth';
	import {
		Card, Dialog, Table, Tabs, Badge, Button, IconButton, Switch, Checkbox, Input,
		EmptyState, ListSkeleton, showToast,
		type TableColumn, type TabItem,
	} from '$lib/components/ui';
	import Icon from '$lib/components/Icon.svelte';
	import DlpEditor from './DlpEditor.svelte';
	import type { DlpPattern } from '$lib/admin/policy-replay';
	import TransportEditor from './TransportEditor.svelte';

	type BadgeVariant = 'neutral' | 'success' | 'warning' | 'danger' | 'info' | 'accent';

	let rules = $state<AdminRule[]>([]);
	let loading = $state(true);
	let error = $state('');
	let toggling = $state<Set<number>>(new Set());
	let deletingRule = $state(false);
	let ruleSwitchGen = $state(0);
	let dlpSwitchGen = $state(0);
	let readError = $state('');
	let removal = $state<{ kind: 'rule'; row: AdminRule } | { kind: 'pattern'; row: DlpPattern }>();
	let rulesRefreshGen = 0;


	let canManageForwarding = $state(false);
	const primary = $derived($jmapSession?.primaryAccounts?.['urn:ietf:params:jmap:mail'] ?? '');
	const primaryAccount = $derived($jmapSession?.accounts?.[primary]);
	const canForward = $derived(canManageForwarding && /^[1-9][0-9]*$/.test(primary) && !!primaryAccount
		&& hasPermission($adminPermissions, 'mail.pipeline'));
	let forwarding = $state(false);
	let transport = $state<AdminRule | null>();
	let transportSaving = $state(false);
	const canEditTransport = $derived(hasPermission($adminPermissions, 'mail.pipeline'));
	let editingRule = $state<AdminRule | null>(null);
	let forwardAddress = $state('');
	let keepOriginal = $state(true);
	let forwardSaving = $state(false);
	let forwardError = $state('');
	let forwardErrorNode = $state<HTMLElement>();
	const ruleMutating = $derived(transportSaving || toggling.size > 0 || deletingRule || forwardSaving);

	function openForward(row: AdminRule | null) {
		if (!canForward || ruleMutating) return;
		const action = Array.isArray(row?.actions) ? row.actions.find(a => a?.type === 'forward_to') : null;
		editingRule = row;
		forwardAddress = action?.params?.address ?? '';
		keepOriginal = row?.forwardingKeepOriginal ?? true;
		forwarding = true;
		forwardError = '';
	}

	async function saveForward(event: SubmitEvent) {
		event.preventDefault();
		if (!canForward || !forwarding || ruleMutating) return;
		const row = editingRule;
		forwardSaving = true;
		forwardError = '';
		try {
			if (row) await adminForwardingEdit(row.id, row.actions, forwardAddress, keepOriginal);
			else await adminForwardingCreate(forwardAddress, keepOriginal);
			forwarding = false;
			showToast(t('rules.updated'));
			await refreshRules();
		} catch (e) {
			const { status } = extractSafeErrorDetails(e, { surface: 'admin' });
			if (status === 400) {
				forwardError = t('rules.forwardInvalid');
				await tick();
				forwardErrorNode?.focus();
			} else {
				forwarding = false;
				error = status === 409 ? t('rules.forwardConflict') :
					(status && status < 500 ? parseError(e).message : t('rules.forwardUncertain'));
				await refreshRules();
			}
		} finally {
			forwardSaving = false;
		}
	}

	// DLP tab state
	let tab = $state<'rules' | 'dlp'>('rules');
	let dlpPatterns = $state<DlpPattern[]>([]);
	let dlpLoading = $state(false);
	let dlpLoaded = $state(false);
	let dlpSaving = $state(false);
	let dlpError = $state('');
	const canEditDlp = $derived(hasPermission($adminPermissions, 'mail.security'));
	let editingPattern = $state<number>();
	const canWriteDlp = $derived(canEditDlp && dlpLoaded && !dlpLoading && !dlpSaving);
	const canStartDlpEdit = $derived(canWriteDlp && editingPattern === undefined);
	const canRemove = $derived(removal?.kind === 'rule'
		? canEditTransport && !ruleMutating && !loading && rules.includes(removal.row)
		: !!removal && canStartDlpEdit && dlpPatterns.includes(removal.row));
	let dlpTestText = $state('');
	let testResult = $state<{ matches: DlpPattern[]; unchecked: string[] }>();

	const TAB_ITEMS: TabItem[] = [
		{ id: 'rules', label: 'Mail rules' },
		{ id: 'dlp', label: 'DLP patterns' },
	];

	const RULE_COLUMNS: TableColumn[] = [
		{ key: 'name', label: 'Name', sortable: false },
		{ key: 'type', label: 'Type', sortable: false },
		{ key: 'runOn', label: 'Run on', sortable: false },
		{ key: 'priority', label: 'Priority', sortable: false },
		{ key: 'enabled', label: 'Enabled', sortable: false },
		{ key: 'conditions', label: 'Conditions', sortable: false, mono: true },
		{ key: 'actions', label: '', sortable: false },
	];

	const DLP_COLUMNS: TableColumn[] = [
		{ key: 'name', label: 'Name', sortable: false },
		{ key: 'regex', label: 'Regex', sortable: false, mono: true },
		{ key: 'severity', label: 'Severity', sortable: false },
		{ key: 'enabled', label: 'Enabled', sortable: false },
		{ key: 'actions', label: '', sortable: false },
	];

	onMount(async () => {
		await refreshRules();
	});

	async function refreshRules() {
		const gen = ++rulesRefreshGen;
		loading = true;
		readError = '';
		try {
			const list = await adminForwardingList();
			if (gen !== rulesRefreshGen) return;
			rules = list.rules;
			canManageForwarding = list.canManage;
		} catch (e) {
			if (gen !== rulesRefreshGen) return;
			canManageForwarding = false;
			readError = parseError(e).message;
		} finally {
			if (gen === rulesRefreshGen) loading = false;
		}
	}

	async function loadDLP() {
		if (dlpLoading) return;
		// PUT replaces the entire list. A failed or partial read must never
		// become the empty starting point for a new write.
		dlpLoading = true;
		dlpLoaded = false;
		dlpError = '';
		testResult = undefined;
		try {
			const res = await adminFetch('/admin/dlp/patterns');
			if (!res.ok) throw new Error();
			const list: unknown = await res.json();
			if (!Array.isArray(list) || !list.every(p => p && typeof p.name === 'string'
				&& typeof p.regex === 'string' && typeof p.enabled === 'boolean'
				&& ['critical', 'high', 'medium', 'low'].includes(p.severity))) throw new Error();
			dlpPatterns = list;
			dlpLoaded = true;
		} catch {
			dlpPatterns = [];
			dlpError = t('policyReplay.dlpLoadFailed');
		} finally {
			dlpLoading = false;
		}
	}

	function httpStatus(err: unknown): number | undefined {
		if (typeof err === 'object' && err !== null && 'status' in err) {
			const s = (err as { status?: unknown }).status;
			if (typeof s === 'number' && Number.isFinite(s)) return s;
		}
		return undefined;
	}

	function isDefiniteRejection(err: unknown): boolean {
		const status = httpStatus(err);
		return status !== undefined && status >= 400 && status < 500 && status !== 408;
	}

	async function replacePatterns(rows: DlpPattern[]): Promise<boolean> {
		if (!canWriteDlp) return false;
		dlpSaving = true;
		testResult = undefined;
		dlpError = '';
		try {
			const res = await adminFetch('/admin/dlp/patterns', {
				method: 'PUT',
				body: JSON.stringify(rows)
			});
			if (!res.ok) {
				throw Object.assign(new Error(), { status: res.status });
			}
			await loadDLP();
			return true;
		} catch (err) {
			if (isDefiniteRejection(err)) {
				// Deterministic 4xx validation/conflict leaves editor drafts loaded for retry;
				// table toggles revert their uncommitted Switch state.
				if (editingPattern === undefined) {
					dlpSwitchGen += 1;
					dlpError = t('policyReplay.dlpFailed');
				}
				return false;
			}
			// A timeout, lost response or 5xx leaves the replacement outcome unknown.
			dlpLoaded = false;
			dlpError = t('policyReplay.dlpLoadFailed');
			return false;
		} finally {
			dlpSaving = false;
		}
	}

	function toggleDlpPattern(idx: number) {
		if (!canStartDlpEdit || !dlpPatterns[idx]) return;
		void replacePatterns(dlpPatterns.map((row, i) => i === idx ? { ...row, enabled: !row.enabled } : row));
	}

	function confirmRemoval() {
		if (!removal || !canRemove) return;
		const target = removal;
		removal = undefined;
		if (target.kind === 'rule') void removeRule(target.row.id);
		else void replacePatterns(dlpPatterns.filter(row => row !== target.row));
	}

	async function savePattern(index: number, pattern: DlpPattern) {
		if (index !== editingPattern || (index !== -1 && !dlpPatterns[index])) throw new Error();
		const rows = [...dlpPatterns];
		if (index === -1) rows.push(pattern);
		else rows[index] = pattern;
		if (!await replacePatterns(rows)) throw new Error();
	}

	function testDlpPattern() {
		if (!dlpLoaded || dlpSaving || !dlpTestText.trim()) return;
		const matches: DlpPattern[] = [];
		const unchecked: string[] = [];
		for (const p of dlpPatterns) {
			if (!p.enabled) continue;
			try {
				if (new RegExp(p.regex, 'i').test(dlpTestText)) matches.push(p);
			} catch {
				unchecked.push(p.name);
			}
		}
		testResult = { matches, unchecked };
	}

	function severityVariant(s: string): BadgeVariant {
		switch (s) {
			case 'critical': return 'danger';
			case 'high': return 'warning';
			case 'medium': return 'warning';
			case 'low': return 'success';
			default: return 'neutral';
		}
	}

	function selectTab(id: string) {
		if (id === tab || ruleMutating || dlpSaving || (id !== 'rules' && id !== 'dlp')) return;
		editingPattern = undefined;
		tab = id;
		if (tab === 'dlp' && !dlpSaving) void loadDLP();
	}

	async function toggleRule(r: AdminRule) {
		if (ruleMutating) return;
		toggling = new Set([...toggling, r.id]);
		try {
			await adminRuleUpdate(r.id, { enabled: !r.enabled });
			await refreshRules();
		} catch (e) {
			ruleSwitchGen += 1;
			error = parseError(e).message;
		} finally {
			const next = new Set(toggling);
			next.delete(r.id);
			toggling = next;
		}
	}

	async function removeRule(id: number) {
		if (ruleMutating) return;
		deletingRule = true;
		error = '';
		try {
			await adminRuleDelete(id);
			if (transport && transport.id === id) transport = undefined;
			await refreshRules();
			showToast('Rule deleted');
		} catch (e) {
			error = parseError(e).message;
			if (!isDefiniteRejection(e)) {
				rules = [];
				await refreshRules();
			}
		} finally {
			deletingRule = false;
		}
	}

	function formatConditions(conds: unknown): string {
		if (!conds) return '-';
		try {
			return JSON.stringify(conds).slice(0, 60);
		} catch {
			return String(conds);
		}
	}

	let ruleRows = $derived(rules as unknown as Record<string, unknown>[]);
	let dlpRows = $derived(dlpPatterns as unknown as Record<string, unknown>[]);
</script>

<header class="page-header">
	<div class="page-header-left">
		<h1>Rules</h1>
		<p class="page-desc">Mailbox and transport rules, and data-loss-prevention patterns.</p>
	</div>
</header>

<h2 class="sr-only">{tab === 'rules' ? 'Mailbox and transport rules' : 'Data-loss-prevention patterns'}</h2>
<div class="rule-tabs">
	<Tabs items={TAB_ITEMS} active={tab} disabled={ruleMutating || dlpSaving} onChange={selectTab} />
</div>

{#if error}
	<p class="rules-error" role="alert">{error}</p>
{/if}

{#if tab === 'rules'}
	<div class="rule-actions">
		{#if canEditTransport && transport === undefined}
			<Button size="sm" disabled={ruleMutating} onclick={() => transport = null}>{t('policyReplay.newRule')}</Button>
		{/if}
		{#if canForward && !forwarding}
			<Button variant="secondary" size="sm" disabled={ruleMutating} onclick={() => openForward(null)}>{t('rules.forwardIncoming')}</Button>
		{/if}
	</div>
	{#if canEditTransport && transport !== undefined}
		<TransportEditor rule={transport} close={() => transport = undefined} saved={refreshRules} onBusyChange={busy => (transportSaving = busy)} disabled={ruleMutating && !transportSaving} />
	{/if}
	{#if canForward && forwarding}
		<Card title={editingRule ? t('rules.forwardEdit') : t('rules.forwardIncoming')}>
			{#snippet children()}
				<form class="forward-form" onsubmit={saveForward}>
					<p>{t('rules.forwardMailbox', { mailbox: primaryAccount?.name || $jmapSession?.username || primary })}</p>
					{#if !editingRule}<p>{t('rules.forwardNewMail')}</p>{/if}
					<Input label={t('rules.forwardTo')} type="text" inputmode="email" required bind:value={forwardAddress} disabled={ruleMutating}/>
					<Checkbox label={t('rules.forwardKeep')} checked={keepOriginal} onchange={e => keepOriginal = e.currentTarget.checked} disabled={ruleMutating}/>
					<p>{t('rules.forwardRemoval')}</p>
					{#if forwardError}<p role="alert" tabindex="-1" bind:this={forwardErrorNode}>{forwardError}</p>{/if}
					<div>
						<Button type="submit" size="sm" disabled={ruleMutating}>{t('common.save')}</Button>
						<Button type="button" variant="ghost" size="sm" onclick={() => { if (!ruleMutating) forwarding = false; }} disabled={ruleMutating}>{t('common.cancel')}</Button>
					</div>
				</form>
			{/snippet}
		</Card>
	{/if}
	{#if loading}
		<ListSkeleton rows={5} variant="table" label="Loading rules…" />
	{:else if readError}
		<p class="rules-error" role="alert">{readError}</p>
		<Button size="sm" onclick={refreshRules} disabled={ruleMutating}>{t('common.retry')}</Button>
	{:else if rules.length === 0}
		<EmptyState title="No rules configured." watermark={true} />
	{:else}
		<Card flush={true}>
			{#snippet children()}
				<Table scrollLabel="Mail rules" columns={RULE_COLUMNS} rows={ruleRows}>
					{#snippet cell(row, col)}
						{@const r = row as unknown as AdminRule}
						{#if col.key === 'name'}
							{r.name}
							{#if Array.isArray(r.actions) && r.actions.some(a => a?.type === 'forward_to')}
								<details>
									<summary>{t('rules.forwardDetails')}</summary>
									{#if typeof r.forwardingKeepOriginal === 'boolean'}<p>{r.forwardingKeepOriginal ? t('rules.forwardKept') : t('rules.forwardRemoved')}</p>{/if}
									<pre>{JSON.stringify({ conditions: r.conditions, actions: r.actions }, null, 2)}</pre>
								</details>
							{/if}
						{:else if col.key === 'type'}
							<Badge variant={r.isTransportRule ? 'accent' : 'info'} label={r.isTransportRule ? 'Transport' : 'Mailbox'} />
						{:else if col.key === 'runOn'}
							<Badge variant={r.runOn === 'server' ? 'success' : 'warning'} label={r.runOn} />
						{:else if col.key === 'priority'}
							{r.priority}
						{:else if col.key === 'enabled'}
							{#key `${r.id}-${ruleSwitchGen}`}
								<Switch aria-label={r.name} checked={r.enabled} onchange={() => toggleRule(r)} disabled={ruleMutating || !hasPermission($adminPermissions, 'mail.pipeline')} />
							{/key}
						{:else if col.key === 'conditions'}
							<code class="cond-code">{formatConditions(r.conditions)}</code>
						{:else if col.key === 'actions'}
							{#if r.isTransportRule && canEditTransport}
								<Button size="sm" variant="ghost" disabled={transport !== undefined || ruleMutating} onclick={() => transport = r}>{t('policyReplay.editRule')}</Button>
							{/if}
							{#if canForward && !r.isTransportRule && String(r.mailboxId) === primary && typeof r.forwardingKeepOriginal === 'boolean'}
								<Button size="sm" variant="ghost" disabled={ruleMutating} onclick={() => openForward(r)}>{t('rules.forwardEdit')}</Button>
							{/if}
							<IconButton label="Delete rule" variant="ghost" size="sm" disabled={ruleMutating || !hasPermission($adminPermissions, 'mail.pipeline') || transport?.id === r.id} onclick={() => removal = { kind: 'rule', row: r }}>
								<Icon name="Trash2" size={14} strokeWidth={1.75} />
							</IconButton>
						{/if}
					{/snippet}
				</Table>
			{/snippet}
		</Card>
	{/if}
{:else}
	{#if dlpError}
		<p class="rules-error" role="alert">{dlpError}</p>
		<Button variant="secondary" size="sm" disabled={dlpSaving || dlpLoading || editingPattern !== undefined}
			onclick={loadDLP}>{t('common.retry')}</Button>
	{/if}

	<Card title="DLP patterns">
		{#snippet actions()}
			<Button variant="secondary" size="sm" disabled={!canStartDlpEdit} onclick={() => (editingPattern = -1)}>
				<Icon name="Plus" size={14} strokeWidth={1.75} />
				{t('policyReplay.addPattern')}
			</Button>
		{/snippet}
		{#snippet children()}
			{#if editingPattern !== undefined && canEditDlp}
				{@const index = editingPattern}
				{#key index}
					<DlpEditor pattern={dlpPatterns[index]} canSave={canWriteDlp} save={row => savePattern(index, row)} close={() => (editingPattern = undefined)} />
				{/key}
			{/if}

			{#if dlpLoading}
				<ListSkeleton rows={4} variant="table" label="Loading patterns…" />
			{:else if dlpLoaded && dlpPatterns.length === 0}
				<EmptyState title="No DLP patterns configured." />
			{:else if dlpLoaded}
				<Table scrollLabel="DLP patterns" columns={DLP_COLUMNS} rows={dlpRows}>
					{#snippet cell(row, col)}
						{@const p = row as unknown as DlpPattern}
						{@const idx = dlpPatterns.indexOf(p)}
						{#if col.key === 'name'}
							{p.name}
						{:else if col.key === 'regex'}
							<code class="cond-code">{p.regex.length > 50 ? p.regex.slice(0, 50) + '…' : p.regex}</code>
						{:else if col.key === 'severity'}
							<Badge variant={severityVariant(p.severity)} label={p.severity} />
						{:else if col.key === 'enabled'}
							{#key `${idx}-${dlpSwitchGen}`}
								<Switch aria-label={p.name} checked={p.enabled} onchange={() => toggleDlpPattern(idx)} disabled={!canStartDlpEdit} />
							{/key}
						{:else if col.key === 'actions'}
							{#if canEditDlp}
								<IconButton label={t('policyReplay.editPattern')} variant="ghost" size="sm" disabled={!canStartDlpEdit} onclick={() => (editingPattern = idx)}>
									<Icon name="Pencil" size={14} strokeWidth={1.75} />
								</IconButton>
							{/if}
							<IconButton label="Remove pattern" variant="ghost" size="sm" disabled={!canStartDlpEdit} onclick={() => removal = { kind: 'pattern', row: p }}>
								<Icon name="Trash2" size={14} strokeWidth={1.75} />
							</IconButton>
						{/if}
					{/snippet}
				</Table>
			{/if}

			<div class="dlp-test-section">
				<h3 class="dlp-test-head">Test patterns</h3>
				<div class="dlp-test">
					<div class="dlp-test-field"><Input type="text" placeholder="Paste sample text to test…" label={t('rules.sample')} bind:value={dlpTestText} oninput={() => testResult = undefined} /></div>
					<Button variant="secondary" size="md" disabled={!dlpLoaded || dlpSaving || !dlpTestText.trim()} onclick={testDlpPattern}>Check</Button>
				</div>
				{#if dlpLoaded}
					<div class="dlp-results" role="status">
						{#if testResult}
							{#if testResult.unchecked.length === 0}
								<p class="dlp-results-count">{t('rules.matchesFound', { count: testResult.matches.length })}</p>
							{/if}
							{#each testResult.matches as match (match)}
								<Badge variant="warning" label={`${match.name} (${match.severity})`} />
							{/each}
							{#if testResult.unchecked.length}
								<p>{t('rules.unchecked', { names: testResult.unchecked.join(', ') })}</p>
							{/if}
						{:else}
							{t('rules.untested')}
						{/if}
					</div>
				{/if}
			</div>
		{/snippet}
	</Card>
{/if}

<Dialog open={!!removal} title={removal?.kind === 'rule' ? t('common.delete') : t('common.remove')} onClose={() => removal = undefined}>
	{#snippet children()}
		{#if removal}
			<strong class="target-name">{removal.row.name}</strong>
			<p>{removal.kind === 'rule' ? t('rules.adminDeleteImpact') : t('rules.removeImpact')}</p>
		{/if}
	{/snippet}
	{#snippet footer()}
		<Button variant="ghost" onclick={() => removal = undefined}>{t('common.cancel')}</Button>
		<Button variant="danger" disabled={!canRemove} onclick={confirmRemoval}>
			{removal?.kind === 'rule' ? t('common.delete') : t('common.remove')}
		</Button>
	{/snippet}
</Dialog>

<style>
	.target-name, .dlp-results { overflow-wrap: anywhere; }
	.rule-tabs, .rule-actions { margin-bottom: var(--space-4); }
	.rule-actions { display: flex; flex-wrap: wrap; gap: var(--space-3); }
	.rule-actions:empty { display: none; }

	@media (max-width: 32rem) {
		.rule-actions { flex-direction: column; align-items: stretch; }
	}
	.forward-form { display: grid; gap: var(--space-3); }
	.forward-form p { margin: 0; }
	pre { white-space: pre-wrap; overflow-wrap: anywhere; }
	.page-header {
		margin-bottom: 16px;
	}

	.page-header h1 {
		font-family: var(--font-sans);
		font-size: var(--text-2xl);
		font-weight: var(--weight-semibold);
		letter-spacing: var(--tracking-heading);
		color: var(--text-primary);
		margin: 0 0 4px;
	}

	.page-desc {
		font-family: var(--font-sans);
		font-size: var(--text-sm);
		color: var(--text-secondary);
		margin: 0;
		line-height: var(--leading-normal);
	}

	.rules-error {
		font-family: var(--font-sans);
		font-size: var(--text-sm);
		color: var(--danger-fg);
		background: var(--danger-bg);
		border-radius: var(--radius-sm);
		padding: 8px 12px;
		margin: 12px 0;
	}

	.cond-code {
		font-family: var(--font-mono);
		font-size: var(--text-2xs);
		color: var(--text-tertiary);
	}

	.dlp-test-section {
		margin-top: 16px;
	}

	.dlp-test-head {
		margin: 0 0 8px;
		font-family: var(--font-sans);
		font-size: var(--text-sm);
		font-weight: var(--weight-semibold);
		color: var(--text-primary);
	}

	.dlp-test {
		display: flex;
		gap: 8px;
		align-items: end;
	}

	.dlp-test-field {
		flex: 1;
		min-width: 0;
	}

	.dlp-results {
		margin-top: 8px;
		display: flex;
		flex-wrap: wrap;
		gap: 6px;
		align-items: center;
	}

	.dlp-results-count {
		font-family: var(--font-sans);
		font-size: var(--text-xs);
		color: var(--text-secondary);
		margin: 0;
		width: 100%;
	}
</style>
