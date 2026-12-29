<svelte:options runes={true} />

<script lang="ts">
	import { onDestroy, untrack, type ComponentProps } from 'svelte';
	import { SvelteSet } from 'svelte/reactivity';
	import { V033ProblemError, type BomEdgeAddRequest, type createV033OpsCnClient } from '$lib/api/erp/v033OpsCn';
	import MrpBom from '$lib/components/erp/mrp-bom/MrpBom.svelte';
	import MrpConsumption from '$lib/components/erp/mrp-consumption/MrpConsumption.svelte';
	import { copy } from '$lib/components/erp/shell-gate/copy';
	import { Button, Card, Input } from '$lib/components/ui';
	import { locale } from '$lib/i18n';
	import { isAccessDenied } from '../ownData';

	type BomGrant = Exclude<ComponentProps<typeof MrpBom>['access'], 'revoked' | undefined>;
	type Snapshot = Pick<ComponentProps<typeof MrpBom>, 'workOrder'>
		& Pick<ComponentProps<typeof MrpConsumption>, 'order'>
		& { scope?: BomGrant & { readonly tenantId?: number } };
	type ManufacturingData = Snapshot & Pick<ComponentProps<typeof MrpBom>, 'access'>
		& Pick<ComponentProps<typeof MrpConsumption>, 'identityKey' | 'hasPreviewCapability' | 'activeCompany'>
		& {
			enabled?: unknown;
			snapshot?: Snapshot | null;
			liveClient?: Pick<ReturnType<typeof createV033OpsCnClient>, 'bomEdgeAdd'>;
		};

	function dataProperty(source: unknown, key: PropertyKey) {
		if (!source || typeof source !== 'object') return undefined;
		if (!Object.hasOwn(source, key)) {
			// Svelte tracks additions through ownKeys. Reading a missing key could invoke an inherited getter.
			Object.keys(source);
			return undefined;
		}
		const desc = Object.getOwnPropertyDescriptor(source, key);
		return desc && Object.hasOwn(desc, 'value') ? desc : undefined;
	}

	function own<T extends object, K extends keyof T>(source: T | null | undefined, key: K): T[K] | undefined {
		// Validate before reading so $state tracks in-place changes without invoking getters.
		return source && dataProperty(source, key) ? source[key] : undefined;
	}

	// The preview components read these fields directly. Reject accessor-backed
	// records and sparse arrays before passing them through, preserving draft identity.
	function ownFields(record: unknown, keys: string[]) {
		return keys.every(key => dataProperty(record, key) !== undefined);
	}

	function ownRows(rows: unknown, keys: string[]) {
		if (!Array.isArray(rows) || Object.getPrototypeOf(rows) !== Array.prototype) return false;
		for (let i = 0; i < rows.length; i++) {
			if (!ownFields(own(rows, i), keys)) return false;
		}
		return true;
	}

	function bomKey(grant: BomGrant | undefined, tenantId?: number) {
		if (tenantId !== undefined && (!Number.isSafeInteger(tenantId) || tenantId <= 0)) return null;
		const keys = [own(grant, 'companyId'), own(grant, 'identityKey'),
			own(grant, 'capabilityKey'), own(grant, 'scopeKey')];
		return keys.every(key => typeof key === 'string' && key.trim())
			? JSON.stringify([tenantId, ...keys]) : null;
	}

	let { data }: { data?: ManufacturingData } = $props();
	const host = $derived.by(() => {
		const flag = dataProperty(data, 'enabled');
		return flag && data?.enabled === true && flag.value === true ? data : undefined;
	});
	const client = $derived(own(host, 'liveClient'));
	const bomEdgeAdd = $derived(own(client, 'bomEdgeAdd'));
	const access = $derived(own(host, 'access'));
	const identityKey = $derived(own(host, 'identityKey'));
	const activeCompany = $derived(own(host, 'activeCompany'));
	const tenantId = $derived(own(activeCompany, 'tenantId'));
	const companyId = $derived(own(activeCompany, 'companyId'));
	const validCompany = $derived(tenantId !== undefined && Number.isSafeInteger(tenantId) && tenantId > 0 &&
		companyId !== undefined && Number.isSafeInteger(companyId) && companyId > 0);
	const bomScope = $derived.by(() => {
		if (!access || access === 'revoked') return null;
		if (activeCompany !== undefined && (!validCompany || own(access, 'companyId') !== String(companyId))) return null;
		if (identityKey !== undefined && own(access, 'identityKey') !== identityKey) return null;
		return bomKey(access, tenantId);
	});
	const consumptionScope = $derived(validCompany && own(host, 'hasPreviewCapability') === true &&
		typeof identityKey === 'string' && identityKey.trim()
		? JSON.stringify([tenantId, companyId, identityKey]) : null);

	const nested = $derived(own(host, 'snapshot'));
	const snapshot = $derived(nested === undefined ? host : nested);
	// Legacy work orders have no company ID. Once the initial grant changes, even
	// a replacement record needs the grant and tenant captured with the snapshot.
	let legacyBomScope = $state(untrack(() => bomScope));
	$effect.pre(() => {
		if (legacyBomScope !== bomScope) legacyBomScope = null;
	});
	const workOrder = $derived.by(() => {
		if (!snapshot || typeof snapshot !== 'object' || !bomScope) return undefined;
		const scope = own(snapshot, 'scope');
		const origin = 'scope' in snapshot ? bomKey(scope, own(scope, 'tenantId')) : legacyBomScope;
		if (origin !== bomScope) return undefined;
		const record = own(snapshot, 'workOrder');
		if (!record || !ownFields(record, ['reference', 'productId', 'quantity']) ||
			('dueAt' in record && !dataProperty(record, 'dueAt')) ||
			!ownRows(own(record, 'edges'), ['parentId', 'componentId', 'quantity'])) return undefined;
		return record;
	});
	// Consumption orders carry their own tenant and company, checked by MrpConsumption.
	const order = $derived.by(() => {
		const record = own(snapshot, 'order');
		if (!ownFields(record, ['tenantId', 'companyId', 'orderId', 'state', 'asOf', 'currency']) ||
			!ownRows(own(record, 'materials'), ['tenantId', 'companyId', 'materialId', 'unit',
				'available', 'unitCostMinor', 'currency'])) return null;
		return record;
	});
	const consumption = $derived({ order, scope: untrack(() => consumptionScope) });

	// A new grant gets a new lifetime even when switching back to the same company.
	const denied = new SvelteSet<string>();
	const live = $derived(client && typeof bomEdgeAdd === 'function' && bomScope && consumptionScope && !denied.has(bomScope)
		? { client, bomEdgeAdd, bomScope, controller: new AbortController() } : null);
	let phase = $state<'idle' | 'pending' | 'saved' | 'failed' | 'invalid'>('idle');
	let parent = $state('');
	let component = $state('');
	let quantity = $state('');
	const busy = $derived(phase === 'pending');
	let prevKey: typeof live | undefined;
	$effect.pre(() => {
		if (prevKey === live) return;
		prevKey?.controller.abort();
		prevKey = live;
		phase = 'idle';
		parent = component = quantity = '';
	});
	onDestroy(() => prevKey?.controller.abort());

	function positiveInteger(value: string) {
		return /^[1-9][0-9]{0,18}$/.test(value) && BigInt(value) <= 9223372036854775807n;
	}

	async function addComponent(event: SubmitEvent) {
		event.preventDefault();
		const current = live;
		if (!current || busy || phase === 'saved') return;
		if (![parent, component, quantity].every(positiveInteger) || parent === component) {
			phase = 'invalid';
			return;
		}
		const request: BomEdgeAddRequest = {
			tenantId: String(tenantId), companyId: String(companyId),
			parentProductId: parent, componentProductId: component, qtyMilli: BigInt(quantity)
		};
		const { signal } = current.controller;
		const stillCurrent = () => !signal.aborted && current === live;
		phase = 'pending';
		try {
			const result = await current.bomEdgeAdd.call(current.client, request, { enabled: true, signal, stillCurrent });
			if (stillCurrent()) phase = result === null ? 'saved' : 'failed';
		} catch (error) {
			if (!stillCurrent()) return;
			if (isAccessDenied(error instanceof V033ProblemError ? error.problem : error)) denied.add(current.bomScope);
			else phase = 'failed';
		}
	}

	const text = $derived({
		en: {
			title: 'Update bill of materials', parent: 'Parent product ID', component: 'Component product ID',
			quantity: 'Quantity in thousandths', submit: 'Save component', pending: 'Saving component…',
			saved: 'Component saved. The preview is unchanged.',
			failed: 'Save unconfirmed. Check the bill of materials before retrying.',
			invalid: 'Use two different product IDs and a positive whole quantity.',
			stale: 'Check the active company and your access before saving.'
		},
		zh: {
			title: '更新物料清单', parent: '上级产品编号', component: '组件产品编号',
			quantity: '用量（千分之一单位）', submit: '保存组件', pending: '正在保存组件…',
			saved: '组件已保存。预览保持不变。', failed: '无法确认是否已保存。请先检查物料清单再重试。',
			invalid: '请输入两个不同的产品编号和正整数用量。', stale: '保存前请检查当前公司和访问权限。'
		},
		de: {
			title: 'Stückliste aktualisieren', parent: 'ID der Baugruppe', component: 'ID der Komponente',
			quantity: 'Menge in Tausendsteln', submit: 'Komponente speichern', pending: 'Komponente wird gespeichert…',
			saved: 'Komponente gespeichert. Die Vorschau bleibt unverändert.',
			failed: 'Speicherung unbestätigt. Prüfen Sie vor einem erneuten Versuch die Stückliste.',
			invalid: 'Geben Sie zwei verschiedene Produkt-IDs und eine positive ganze Menge ein.',
			stale: 'Prüfen Sie vor dem Speichern die aktive Firma und Ihre Berechtigung.'
		}
	}[$locale]);
</script>

{#if host}
	<div class="manufacturing" lang={$locale}>
		<h1>{copy[$locale].modules.manufacturing[0]}</h1>
		{#if client}
			<Card title={text.title}>
				{#if live}
					<form onsubmit={(event) => void addComponent(event)} oninput={() => phase = 'idle'}>
						<Input label={text.parent} inputmode="numeric" bind:value={parent} disabled={busy} />
						<Input label={text.component} inputmode="numeric" bind:value={component} disabled={busy} />
						<Input label={text.quantity} inputmode="numeric" bind:value={quantity} disabled={busy} />
						<Button type="submit" disabled={busy || phase === 'saved'} aria-busy={busy}>{text.submit}</Button>
					</form>
					{#if phase === 'failed' || phase === 'invalid'}
						<p role="alert">{text[phase]}</p>
					{:else if phase !== 'idle'}
						<p role="status">{text[phase]}</p>
					{/if}
				{:else}
					<p role="status">{text.stale}</p>
				{/if}
			</Card>
		{/if}
		<MrpBom
			enabled
			access={bomScope ? access : 'revoked'}
			{workOrder}
		/>
		<MrpConsumption
			enabled
			{identityKey}
			hasPreviewCapability={!!consumptionScope}
			activeCompany={validCompany ? activeCompany : null}
			order={consumptionScope && consumption.scope === consumptionScope ? consumption.order : null}
		/>
	</div>
{/if}

<style>
	.manufacturing {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-4);
		max-width: 100ch;
		margin-inline: auto;
		padding: var(--space-4);
	}

	h1 {
		margin: 0;
		color: var(--text-primary);
		font-size: var(--text-2xl);
		letter-spacing: var(--tracking-heading);
	}

	form {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, var(--menu-min-width)), 1fr));
		align-items: end;
		gap: var(--space-3);
	}

	[role='alert'] {
		color: var(--danger-fg);
	}
</style>
