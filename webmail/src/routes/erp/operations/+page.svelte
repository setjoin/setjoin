<svelte:options runes={true} />

<script lang="ts">
	import type { ComponentProps } from 'svelte';
	import { SvelteSet } from 'svelte/reactivity';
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
	import { isAccessDenied, ownData as ownValue, routeEnabled, validLiveScope } from '../ownData';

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

	// Admit only explicit host data. Neither the gate nor the previews should run getters.
	const host = $derived(routeEnabled(data) ? {
		liveClient: ownValue(data, 'liveClient'),
		scope: ownValue(data, 'scope'),
		subscription: ownValue(data, 'subscription'),
		record: ownValue(data, 'record'),
		references: ownValue(data, 'references'),
		scopeKey: ownValue(data, 'scopeKey'),
		snapshot: ownValue(data, 'snapshot')
	} : null);

	function plainRecord(value: unknown) {
		if (value == null) return true;
		if (typeof value !== 'object' || Array.isArray(value)) return false;
		const proto = Object.getPrototypeOf(value);
		return (proto === null || proto === Object.prototype) &&
			Object.values(Object.getOwnPropertyDescriptors(value)).every(desc => Object.hasOwn(desc, 'value'));
	}

	const validInputs = $derived(host && [host.scope, host.subscription, host.record].every(plainRecord));
	let scopeRequired = $state(false);
	$effect.pre(() => {
		if (host && Object.hasOwn(data, 'scope')) scopeRequired = true;
	});
	const recordMatches = $derived.by(() => {
		if (!host || !validInputs) return false;
		const { scope, record } = host;
		if (!record || record.access !== 'granted') return true;
		if (!scope) return !scopeRequired && !Object.hasOwn(data, 'scope');
		return scope.revoked === false && record.tenantId === scope.tenantId && record.companyId === scope.companyId;
	});

	// Only a host-supplied row can identify a live target. Preview events stay local.
	const subscriptionTransition = $derived(ownValue(host?.liveClient, 'subscriptionTransition'));
	const request = $derived.by((): SubscriptionTransitionRequest | null => {
		if (!host || !recordMatches || typeof subscriptionTransition !== 'function') return null;
		const { scope, subscription, record } = host;
		if (!scope || !subscription || subscription.revoked) return null;
		if (!validLiveScope(scope.tenantId, scope.companyId)) return null;
		if (host.scopeKey != null && typeof host.scopeKey !== 'string') return null;
		const subId = ownValue(subscription, 'subId');
		if (typeof subId !== 'string' || !subId.trim()) return null;
		if (record && record.access !== 'granted') return null;
		const row = validateSubscription(scope, subscription);
		if (!row || row === 'revoked' || dunningHold(row) ||
			(row.status !== 'active' && row.status !== 'paused')) return null;
		return {
			tenantId: scope.tenantId, companyId: scope.companyId, subId,
			state: row.status === 'active' ? 'paused' : 'active'
		};
	});

	// An equivalent refresh must keep the submit lock. A restored grant gets a fresh signal.
	const denied = new SvelteSet<string>();
	const context = $derived.by(() => {
		if (!request) return null;
		const key = JSON.stringify([host?.scope?.identityId, host?.scopeKey, request]);
		return denied.has(key) ? null : key;
	});
	let status = $state<'idle' | 'pending' | 'success' | 'error'>('idle');
	let controller: AbortController | undefined;
	$effect.pre(() => {
		status = 'idle';
		const current = subscriptionTransition && context ? new AbortController() : undefined;
		controller = current;
		return () => current?.abort();
	});

	async function updateSubscription() {
		const send = subscriptionTransition;
		if (!send || !request || !context || !controller || (status !== 'idle' && status !== 'error')) return;
		const key = context;
		const current = controller;
		const { signal } = current;
		const stillCurrent = () => !signal.aborted && send === subscriptionTransition && key === context;
		status = 'pending';
		try {
			const result = await send.call(host?.liveClient, request, { enabled: true, signal, stillCurrent });
			if (stillCurrent()) status = result === null ? 'success' : 'error';
		} catch (error) {
			if (!stillCurrent()) return;
			// The transport can reject before the V033 client receives a problem response.
			const failure = error instanceof V033ProblemError ? error.problem : error;
			if (isAccessDenied(failure)) {
				denied.add(key);
				current.abort();
			} else status = 'error';
		}
	}
</script>

{#if host}
	<div class="operations" lang={$locale}>
		<h1>{labels.title}</h1>
		{#if !validInputs || (host.liveClient && !context)}
			<p role="status">{labels.stale}</p>
		{:else}
			{#if recordMatches}
				<SuiteBindingsPanel enabled record={host.record} references={host.references} />
			{/if}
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
				<SubscriptionPreview enabled scope={host.scope} subscription={host.subscription} />
			{/if}
			<HelpdeskFieldService enabled scopeKey={host.scopeKey} snapshot={host.snapshot} />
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
