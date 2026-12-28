<svelte:options runes={true} />

<script lang="ts">
	import type { ComponentProps } from 'svelte';
	import {
		V033ProblemError, type createV033OpsCnClient, type SubscriptionTransitionRequest
	} from '$lib/api/erp/v033OpsCn';
	import HelpdeskFieldService from '$lib/components/erp/helpdesk-field-service/HelpdeskFieldService.svelte';
	import SubscriptionPreview from '$lib/components/erp/subscriptions/SubscriptionPreview.svelte';
	import {
		dunningHold, validateSubscription, type SubscriptionSnapshot, type SubscriptionTombstone
	} from '$lib/components/erp/subscriptions/subscription';
	import SuiteBindingsPanel from '$lib/components/erp/suite-bindings/SuiteBindingsPanel.svelte';
	import { Button, Card } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	type OperationsData = {
		enabled?: boolean;
		liveClient?: Pick<ReturnType<typeof createV033OpsCnClient>, 'subscriptionTransition'>;
		subscription?: (SubscriptionSnapshot & { subId?: string }) | SubscriptionTombstone | null;
	}
		& Pick<ComponentProps<typeof SuiteBindingsPanel>, 'record' | 'references'>
		& Pick<ComponentProps<typeof SubscriptionPreview>, 'scope'>
		& Pick<ComponentProps<typeof HelpdeskFieldService>, 'scopeKey' | 'snapshot'>;

	let { data = { enabled: false } }: { data?: OperationsData } = $props();
	const labels = $derived({
		en: {
			title: 'ERP operations', live: 'Live subscription', pause: 'Pause subscription',
			resume: 'Resume subscription', pending: 'Updating subscription…',
			success: 'Subscription updated.', error: 'Could not confirm the change. Check the subscription before retrying.',
			stale: 'Live changes are unavailable. Check the company and subscription access.'
		},
		zh: {
			title: 'ERP 运营', live: '在线订阅', pause: '暂停订阅', resume: '恢复订阅',
			pending: '正在更新订阅…', success: '订阅已更新。', error: '无法确认更改。请先检查订阅状态再重试。',
			stale: '当前无法更改订阅。请检查公司和订阅访问权限。'
		},
		de: {
			title: 'ERP-Vorgänge', live: 'Live-Abonnement', pause: 'Abonnement pausieren',
			resume: 'Abonnement fortsetzen', pending: 'Abonnement wird aktualisiert…',
			success: 'Abonnement aktualisiert.', error: 'Änderung unbestätigt. Prüfen Sie das Abonnement vor einem erneuten Versuch.',
			stale: 'Änderungen sind nicht verfügbar. Prüfen Sie das Unternehmen und die Zugriffsrechte.'
		}
	}[$locale]);

	// Only a host-supplied row can identify a live target. Preview events stay local.
	const subscriptionTransition = $derived(
		data?.enabled === true ? data.liveClient?.subscriptionTransition : undefined
	);
	const request = $derived.by((): SubscriptionTransitionRequest | null => {
		if (!subscriptionTransition) return null;
		const { scope, subscription, record } = data;
		if (!scope || !subscription || subscription.revoked || !subscription.subId) return null;
		if (record && (record.access !== 'granted' || record.tenantId !== scope.tenantId ||
			record.companyId !== scope.companyId)) return null;
		const row = validateSubscription(scope, subscription);
		if (!row || row === 'revoked' || dunningHold(row) ||
			(row.status !== 'active' && row.status !== 'paused')) return null;
		return {
			tenantId: scope.tenantId, companyId: scope.companyId, subId: subscription.subId,
			state: row.status === 'active' ? 'paused' : 'active'
		};
	});

	// An equivalent refresh must keep the submit lock. A restored grant gets a fresh signal.
	const context = $derived(request && JSON.stringify([data.scope?.identityId, data.scopeKey, request]));
	let status = $state<'idle' | 'pending' | 'success' | 'error' | 'stale'>('idle');
	let controller: AbortController | undefined;
	$effect.pre(() => {
		status = 'idle';
		const current = subscriptionTransition && context ? new AbortController() : undefined;
		controller = current;
		return () => current?.abort();
	});

	async function updateSubscription() {
		const client = data.liveClient;
		if (!client || !request || !controller || (status !== 'idle' && status !== 'error')) return;
		const send = client.subscriptionTransition;
		const key = context;
		const { signal } = controller;
		const stillCurrent = () => !signal.aborted && send === subscriptionTransition && key === context;
		status = 'pending';
		try {
			const result = await client.subscriptionTransition(request, { enabled: true, signal, stillCurrent });
			if (stillCurrent()) status = result === null ? 'success' : 'error';
		} catch (error) {
			if (!stillCurrent()) return;
			status = error instanceof V033ProblemError && [401, 403].includes(error.problem.status)
				? 'stale' : 'error';
		}
	}
</script>

{#if data?.enabled === true}
	<div class="operations" lang={$locale}>
		<h1>{labels.title}</h1>
		{#if data.liveClient && (!request || status === 'stale')}
			<p role="status">{labels.stale}</p>
		{:else}
			<SuiteBindingsPanel enabled record={data.record} references={data.references} />
			{#if request}
				<Card title={labels.live + ' · ' + request.subId}>
					<Button disabled={status === 'pending' || status === 'success'}
						onclick={() => void updateSubscription()}>
						{request.state === 'paused' ? labels.pause : labels.resume}
					</Button>
					{#if status === 'error'}
						<p role="alert">{labels.error}</p>
					{:else if status === 'pending' || status === 'success'}
						<p role="status">{labels[status]}</p>
					{/if}
				</Card>
			{:else}
				<SubscriptionPreview enabled scope={data.scope} subscription={data.subscription} />
			{/if}
			<HelpdeskFieldService enabled scopeKey={data.scopeKey} snapshot={data.snapshot} />
		{/if}
	</div>
{/if}

<style>
	.operations {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-4);
		max-width: 104ch;
		margin-inline: auto;
		padding: var(--space-5);
		color: var(--text-primary);
		overflow-wrap: anywhere;
	}

	h1 {
		margin: 0;
		font-size: var(--text-2xl);
		letter-spacing: var(--tracking-heading);
	}
</style>
