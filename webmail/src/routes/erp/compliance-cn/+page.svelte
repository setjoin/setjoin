<svelte:options runes={true} />

<script lang="ts">
	import { onDestroy } from 'svelte';
	import { SvelteSet } from 'svelte/reactivity';
	import { validateCompanyId, validateTenantId } from '$lib/api/erp/shared-types';
	import { V033ProblemError, type createV033OpsCnClient, type JurisdictionPackActivateRequest } from '$lib/api/erp/v033OpsCn';
	import CnEinvoiceBank from '$lib/components/erp/cn-einvoice-bank/CnEinvoiceBank.svelte';
	import type { Snapshot as InvoiceSnapshot } from '$lib/components/erp/cn-einvoice-bank/validator';
	import CnSealContracts from '$lib/components/erp/cn-seal-contracts/CnSealContracts.svelte';
	import type { SealContext, SealSnapshot, Tombstone } from '$lib/components/erp/cn-seal-contracts/sealLedger';
	import JurisdictionPackSelector from '$lib/components/erp/jurisdiction-packs/JurisdictionPackSelector.svelte';
	import { defaultPack, type JurisdictionPack } from '$lib/components/erp/jurisdiction-packs/jurisdictionPacks';
	import { Button, Input } from '$lib/components/ui';
	import { locale } from '$lib/i18n';
	import { isAccessDenied, ownData, routeEnabled } from '../ownData';

	type LiveClient = Pick<ReturnType<typeof createV033OpsCnClient>, 'jurisdictionPackActivate'>;

	interface Props {
		data?: {
			enabled?: boolean;
			// Supply only while pack activation is granted. Preview callbacks stay local.
			liveClient?: LiveClient | null;
			// Both previews use the same company and identity, with independent permissions.
			companyContext?: SealContext | null;
			canPreviewInvoice?: boolean;
			invoiceSnapshot?: InvoiceSnapshot | null;
			sealSnapshot?: SealSnapshot | Tombstone | null;
		};
	}

	let { data = { enabled: false } }: Props = $props();

	const labels = $derived({
		en: {
			version: 'Pack version', activate: 'Activate pack', pending: 'Activating pack…',
			success: 'Pack activated.', error: 'Activation unconfirmed. Check company settings before retrying.',
			stale: 'Selection changed. Check the previous activation in company settings.',
			unavailable: 'Pack activation unavailable for this company.'
		},
		zh: {
			version: '本地化包版本', activate: '启用本地化包', pending: '正在启用本地化包…',
			success: '已启用本地化包。', error: '无法确认是否已启用。请先检查公司设置再重试。',
			stale: '选择已更改。请在公司设置中查看上次启用的结果。',
			unavailable: '当前公司无法启用本地化包。'
		},
		de: {
			version: 'Paketversion', activate: 'Paket aktivieren', pending: 'Paket wird aktiviert…',
			success: 'Paket aktiviert.', error: 'Aktivierung unbestätigt. Prüfen Sie zuerst die Firmeneinstellungen.',
			stale: 'Auswahl geändert. Prüfen Sie die vorige Aktivierung in den Firmeneinstellungen.',
			unavailable: 'Paketaktivierung für diese Firma nicht verfügbar.'
		}
	}[$locale]);

	// Preview components read nested scope and record fields directly. Only pass plain data.
	function plainSnapshot<T>(snapshot: T): T | null {
		const seen = new WeakSet<object>();
		function isData(value: unknown): boolean {
			if (value === null || typeof value !== 'object') return typeof value !== 'function';
			if (seen.has(value)) return true;
			seen.add(value);
			const proto = Object.getPrototypeOf(value);
			const plain = Array.isArray(value)
				? proto === Array.prototype
				: proto === Object.prototype || proto === null;
			if (!plain) return false;
			return Object.values(Object.getOwnPropertyDescriptors(value)).every(
				(desc) => 'value' in desc && isData(desc.value)
			);
		}
		return isData(snapshot) ? snapshot : null;
	}

	const enabled = $derived(routeEnabled(data));
	const client = $derived(enabled ? ownData(data, 'liveClient') : null);
	const activatePack = $derived(ownData(client, 'jurisdictionPackActivate'));
	const context = $derived(enabled ? ownData(data, 'companyContext') : null);
	// Keep the current draft when the host refreshes an equivalent projection.
	const tenantId = $derived(ownData(context, 'tenantId'));
	const companyId = $derived(ownData(context, 'companyId'));
	const identityId = $derived(ownData(context, 'identityId'));
	const capability = $derived(ownData(context, 'capability'));
	const scope = $derived(tenantId && companyId && identityId ? { tenantId, companyId, identityId } : null);
	const sealContext = $derived(scope && capability ? { ...scope, capability } : null);
	const denied = new SvelteSet<string>();
	const live = $derived.by(() => {
		if (!client || typeof activatePack !== 'function' || capability !== 'preview' || !scope ||
			typeof scope.identityId !== 'string' || scope.identityId !== scope.identityId.trim()) return null;
		try {
			validateTenantId(scope.tenantId);
			validateCompanyId(scope.companyId);
		} catch {
			return null;
		}
		const scopeKey = JSON.stringify([scope.tenantId, scope.companyId, scope.identityId]);
		return denied.has(scopeKey) ? null : { client, activatePack, scopeKey, ...scope };
	});

	let packCode = $state<JurisdictionPack['code']>(defaultPack.code);
	let version = $state('');
	let status = $state<'idle' | 'pending' | 'success' | 'error' | 'stale'>('idle');
	let pending: AbortController | undefined;
	let prevKey: typeof live | undefined;
	const canActivate = $derived(!!version.trim() && status !== 'pending' && status !== 'success');

	function resetActivation(code: JurisdictionPack['code'], nextStatus: 'idle' | 'stale') {
		pending?.abort();
		pending = undefined;
		status = nextStatus;
		packCode = code;
		version = '';
	}

	function selectPack(code: JurisdictionPack['code']) {
		resetActivation(code, pending ? 'stale' : 'idle');
	}

	$effect.pre(() => {
		if (prevKey === live) return;
		prevKey = live;
		resetActivation(defaultPack.code, 'idle');
	});
	onDestroy(() => pending?.abort());

	async function activate() {
		const origin = live;
		if (!origin || pending || !canActivate) return;
		const request: JurisdictionPackActivateRequest = {
			tenantId: origin.tenantId, companyId: origin.companyId, packCode, packVersion: version.trim()
		};
		const controller = new AbortController();
		const stillCurrent = () => !controller.signal.aborted && live === origin && packCode === request.packCode;
		pending = controller;
		status = 'pending';
		try {
			const result = await origin.activatePack.call(origin.client, request, {
				enabled: true, signal: controller.signal, stillCurrent
			});
			if (stillCurrent()) status = result === null ? 'success' : 'error';
		} catch (error) {
			if (!stillCurrent()) return;
			if (isAccessDenied(error instanceof V033ProblemError ? error.problem : error)) denied.add(origin.scopeKey);
			else status = 'error';
		} finally {
			if (pending === controller) pending = undefined;
		}
	}
</script>

{#if enabled}
	<div class="compliance">
		{#key live}
			<JurisdictionPackSelector enabled onchange={selectPack} />
		{/key}
		{#if client}
			{#if live}
				<div class="activation" lang={$locale}>
					<Input label={labels.version} bind:value={version} disabled={status === 'pending'}
						oninput={() => { status = 'idle'; }} />
					<Button onclick={activate} disabled={!canActivate}>
						{labels.activate} ({packCode})
					</Button>
					{#if status === 'error'}
						<p role="alert">{labels.error}</p>
					{:else if status !== 'idle'}
						<p role="status">{labels[status]}</p>
					{/if}
				</div>
			{:else}
				<p role="status">{labels.unavailable}</p>
			{/if}
		{/if}
		<div>
			<CnEinvoiceBank
				enabled
				canPreview={ownData(data, 'canPreviewInvoice') === true}
				{scope}
				snapshot={plainSnapshot(ownData(data, 'invoiceSnapshot'))}
			/>
		</div>
		<CnSealContracts
			enabled
			companyContext={sealContext}
			snapshot={plainSnapshot(ownData(data, 'sealSnapshot'))}
		/>
	</div>
{/if}

<style>
	.activation {
		display: flex;
		flex-wrap: wrap;
		align-items: end;
		gap: var(--space-3);
	}

	.compliance {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-4);
		padding: var(--space-4);
	}
</style>
