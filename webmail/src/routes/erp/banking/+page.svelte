<svelte:options runes={true} />

<script lang="ts">
	import { onDestroy, type ComponentProps } from 'svelte';
	import { SvelteSet } from 'svelte/reactivity';
	import { AccountingError, type createV031AccountingClient, type JournalCreateRequest } from '$lib/api/erp/v031Accounting';
	import BankReconciliationPanel from '$lib/components/erp/bank-reconciliation/BankReconciliationPanel.svelte';
	import { hasScope } from '$lib/components/erp/bank-reconciliation/reconciliation';
	import { copy as shellCopy } from '$lib/components/erp/shell-gate/copy';
	import { Button, Card, Input } from '$lib/components/ui';
	import { locale } from '$lib/i18n';
	import { isAccessDenied, ownData as ownValue, routeEnabled, validLiveScope } from '../ownData';

	type Snapshot = Pick<ComponentProps<typeof BankReconciliationPanel>, 'scope' | 'ledger'>;
	interface BankingData extends Snapshot {
		enabled?: boolean;
		snapshot?: Snapshot | null;
		liveClient?: Pick<ReturnType<typeof createV031AccountingClient>, 'journalCreate'>;
	}

	let { data = { enabled: false } }: { data?: BankingData } = $props();

	const enabled = $derived(routeEnabled(data));
	const client = $derived(enabled ? ownValue(data, 'liveClient') : undefined);
	const snapshot = $derived(enabled ? ownValue(data, 'snapshot') : undefined);
	const ledger = $derived(enabled ? ownValue(data, 'ledger') ?? ownValue(snapshot, 'ledger') : undefined);

	// A retained preview cannot grant live access or override a withdrawn scope.
	const scopeFields = ['tenantId', 'companyId', 'identityId', 'capabilityKey', 'accountId'] as const;
	let scopeRequired = $state(false);
	$effect.pre(() => {
		if (enabled && Reflect.ownKeys(data).includes('scope')) scopeRequired = true;
	});
	const scope = $derived.by(() => {
		if (!enabled) return null;
		const direct = ownValue(data, 'scope');
		const candidate = client || scopeRequired || Object.hasOwn(data, 'scope') ? direct : ownValue(snapshot, 'scope');
		if (!candidate || typeof candidate !== 'object') return null;
		// hasScope and the panel read these fields directly.
		if ('revoked' in candidate && ownValue(candidate, 'revoked') === undefined) return null;
		if (candidate.revoked) return candidate;
		return scopeFields.every(key => ownValue(candidate, key) !== undefined) ? candidate : null;
	});
	const scopeKey = $derived(hasScope(scope) && validLiveScope(scope.tenantId, scope.companyId)
		? JSON.stringify(scopeFields.map(key => scope[key])) : null);
	const denied = new SvelteSet<string>();
	const journalCreate = $derived(ownValue(client, 'journalCreate'));
	const live = $derived.by(() => {
		if (!scopeKey || denied.has(scopeKey)) return null;
		return typeof journalCreate === 'function' ? { journalCreate, scopeKey } : null;
	});

	const copy = $derived({
		en: {
			title: 'Bank journal', code: 'Journal code', name: 'Journal name', create: 'Create bank journal',
			pending: 'Creating bank journal…', created: 'Bank journal created',
			error: 'Could not confirm creation. Check the journals before trying again.',
			stale: 'Context changed. Check the journals for the original company to confirm the result.'
		},
		zh: {
			title: '银行日记账', code: '日记账代码', name: '日记账名称', create: '创建银行日记账',
			pending: '正在创建银行日记账…', created: '已创建银行日记账',
			error: '无法确认创建结果。请在重试前检查日记账。',
			stale: '当前上下文已更改。请检查原公司的日记账以确认结果。'
		},
		de: {
			title: 'Bankjournal', code: 'Journalcode', name: 'Journalname', create: 'Bankjournal erstellen',
			pending: 'Bankjournal wird erstellt…', created: 'Bankjournal erstellt',
			error: 'Erstellung unbestätigt. Prüfen Sie die Journale vor einem erneuten Versuch.',
			stale: 'Kontext geändert. Prüfen Sie die Journale des ursprünglichen Unternehmens.'
		}
	}[$locale]);

	let code = $state('');
	let name = $state('');
	let journalId = $state('');
	let phase = $state<'idle' | 'pending' | 'created' | 'error' | 'stale'>('idle');
	let pending: AbortController | undefined;
	let prevKey: typeof live | undefined;

	$effect.pre(() => {
		if (prevKey === live) return;
		prevKey = live;
		phase = live && pending ? 'stale' : 'idle';
		pending?.abort();
		pending = undefined;
		code = name = journalId = '';
	});
	onDestroy(() => pending?.abort());

	async function createJournal() {
		const current = live;
		if (!current || !client || !hasScope(scope) || pending || !code.trim() || !name.trim()) return;
		const request: JournalCreateRequest = {
			tenantId: scope.tenantId, companyId: scope.companyId,
			code: code.trim(), name: name.trim(), journalKind: 'bank'
		};
		const controller = new AbortController();
		pending = controller;
		const { signal } = controller;
		const stillCurrent = () => !signal.aborted && pending === controller && current === live;
		phase = 'pending';
		try {
			const id = await current.journalCreate.call(client, request, { enabled: true, signal, stillCurrent });
			if (!stillCurrent()) return;
			if (typeof id !== 'string' || !id.trim()) {
				phase = 'error';
				return;
			}
			journalId = id;
			code = name = '';
			phase = 'created';
		} catch (error) {
			if (!stillCurrent()) return;
			if (isAccessDenied(error instanceof AccountingError ? error.problem : error)) denied.add(current.scopeKey);
			else phase = 'error';
		} finally {
			if (pending === controller) pending = undefined;
		}
	}
</script>

{#if enabled}
	<div class="page">
		<BankReconciliationPanel enabled {scope} {ledger} />
		{#if client && scopeKey && denied.has(scopeKey)}
			<p role="status">{shellCopy[$locale].unavailable}</p>
		{:else if live}
			<Card title={copy.title}>
				<div class="journal" lang={$locale}>
					<Input label={copy.code} bind:value={code} disabled={phase === 'pending'} />
					<Input label={copy.name} bind:value={name} disabled={phase === 'pending'} />
					<Button
						variant="secondary"
						disabled={phase === 'pending' || !code.trim() || !name.trim()}
						onclick={() => void createJournal()}
					>{copy.create}</Button>
					<p role="status" aria-atomic="true">
						{#if phase === 'created'}
							{copy.created} <bdi>{journalId}</bdi>
						{:else if phase !== 'idle'}
							{copy[phase]}
						{/if}
					</p>
				</div>
			</Card>
		{/if}
	</div>
{/if}

<style>
	.page, .journal {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-3);
	}

	.page {
		max-width: 110ch;
		margin-inline: auto;
		padding: var(--space-4);
	}

	p {
		margin: 0;
		color: var(--text-primary);
		font-size: var(--text-sm);
	}
</style>
