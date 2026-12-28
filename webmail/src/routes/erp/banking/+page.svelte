<svelte:options runes={true} />

<script lang="ts">
	import { onDestroy, type ComponentProps } from 'svelte';
	import type { createV031AccountingClient, JournalCreateRequest } from '$lib/api/erp/v031Accounting';
	import BankReconciliationPanel from '$lib/components/erp/bank-reconciliation/BankReconciliationPanel.svelte';
	import { hasScope } from '$lib/components/erp/bank-reconciliation/reconciliation';
	import { Button, Card, Input } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	type Snapshot = Pick<ComponentProps<typeof BankReconciliationPanel>, 'scope' | 'ledger'>;
	interface BankingData extends Snapshot {
		enabled?: boolean;
		snapshot?: Snapshot | null;
		liveClient?: Pick<ReturnType<typeof createV031AccountingClient>, 'journalCreate'>;
	}

	let { data = { enabled: false } }: { data?: BankingData } = $props();

	function ownValue<T extends object, K extends keyof T>(source: T | null | undefined, key: K): T[K] | undefined {
		if (source == null) return undefined;
		const desc = Object.getOwnPropertyDescriptor(source, key);
		return desc && Object.prototype.hasOwnProperty.call(desc, 'value') ? desc.value : undefined;
	}

	const enabled = $derived(ownValue(data, 'enabled') === true);
	const client = $derived(enabled ? ownValue(data, 'liveClient') : undefined);
	const snapshot = $derived(enabled ? ownValue(data, 'snapshot') : undefined);
	const ledger = $derived(enabled ? ownValue(data, 'ledger') ?? ownValue(snapshot, 'ledger') : undefined);

	// A retained preview cannot grant live access or override a withdrawn scope.
	const scopeFields = ['tenantId', 'companyId', 'identityId', 'capabilityKey', 'accountId'] as const;
	const scope = $derived.by(() => {
		if (!enabled) return null;
		const source = client || Object.prototype.hasOwnProperty.call(data, 'scope') ? data : snapshot;
		const candidate = ownValue(source, 'scope');
		if (!candidate || typeof candidate !== 'object') return null;
		// hasScope and the panel read these fields directly.
		if ('revoked' in candidate && ownValue(candidate, 'revoked') === undefined) return null;
		if (candidate.revoked) return candidate;
		return scopeFields.every(key => ownValue(candidate, key) !== undefined) ? candidate : null;
	});
	const scopeKey = $derived(hasScope(scope) ? JSON.stringify(scopeFields.map(key => scope[key])) : null);
	const live = $derived.by(() => {
		if (!client || !scopeKey) return null;
		const journalCreate = ownValue(client, 'journalCreate');
		return typeof journalCreate === 'function' ? { journalCreate: journalCreate.bind(client), scopeKey } : null;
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

	$effect.pre(() => {
		phase = live && pending ? 'stale' : 'idle';
		pending?.abort();
		pending = undefined;
		code = name = journalId = '';
	});
	onDestroy(() => pending?.abort());

	async function createJournal() {
		const current = live;
		if (!current || !hasScope(scope) || pending || !code.trim() || !name.trim()) return;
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
			const id = await current.journalCreate(request, { enabled: true, signal, stillCurrent });
			if (!stillCurrent()) return;
			journalId = id;
			code = name = '';
			phase = 'created';
		} catch {
			if (stillCurrent()) phase = 'error';
		} finally {
			if (pending === controller) pending = undefined;
		}
	}
</script>

{#if enabled}
	<div class="page">
		<BankReconciliationPanel enabled {scope} {ledger} />
		{#if live}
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
