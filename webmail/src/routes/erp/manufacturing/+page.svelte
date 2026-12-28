<svelte:options runes={true} />

<script lang="ts">
	import { untrack, type ComponentProps } from 'svelte';
	import type { BomEdgeAddRequest, createV033OpsCnClient } from '$lib/api/erp/v033OpsCn';
	import MrpBom from '$lib/components/erp/mrp-bom/MrpBom.svelte';
	import MrpConsumption from '$lib/components/erp/mrp-consumption/MrpConsumption.svelte';
	import { copy } from '$lib/components/erp/shell-gate/copy';
	import { Button, Card, Input } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	type Snapshot = Pick<ComponentProps<typeof MrpBom>, 'workOrder'>
		& Pick<ComponentProps<typeof MrpConsumption>, 'order'>;
	type ManufacturingData = Snapshot & Pick<ComponentProps<typeof MrpBom>, 'access'>
		& Pick<ComponentProps<typeof MrpConsumption>, 'identityKey' | 'hasPreviewCapability' | 'activeCompany'>
		& {
			enabled?: unknown;
			snapshot?: Snapshot | null;
			liveClient?: Pick<ReturnType<typeof createV033OpsCnClient>, 'bomEdgeAdd'>;
		};

	let { data = { enabled: false } }: { data?: ManufacturingData } = $props();
	const client = $derived(data?.enabled === true ? data.liveClient : undefined);
	const scope = $derived.by(() => {
		const { access, activeCompany, identityKey, hasPreviewCapability } = data;
		if (!activeCompany || !access || access === 'revoked' || hasPreviewCapability !== true ||
			!identityKey?.trim() || access.identityKey !== identityKey ||
			!access.capabilityKey?.trim() || !access.scopeKey?.trim()) return null;
		const { tenantId, companyId } = activeCompany;
		if (!Number.isSafeInteger(tenantId) || tenantId <= 0 || !Number.isSafeInteger(companyId) ||
			companyId <= 0 || access.companyId !== String(companyId)) return null;
		return JSON.stringify([tenantId, companyId, identityKey, access.capabilityKey, access.scopeKey]);
	});

	// Work orders lack a company ID. Capture the grant only when each record is replaced.
	const snapshot = $derived(data.snapshot === undefined ? data : data.snapshot);
	const workOrder = $derived(snapshot?.workOrder);
	const order = $derived(snapshot?.order);
	const bom = $derived({ workOrder, scope: untrack(() => scope) });
	const consumption = $derived({ order, scope: untrack(() => scope) });

	// A new grant gets a new lifetime even when switching back to the same company.
	const live = $derived(client && scope ? { client, scope, controller: new AbortController() } : null);
	let phase = $state<'idle' | 'pending' | 'saved' | 'failed' | 'invalid'>('idle');
	let parent = $state('');
	let component = $state('');
	let quantity = $state('');
	const busy = $derived(phase === 'pending');
	$effect.pre(() => {
		const current = live;
		phase = 'idle';
		parent = component = quantity = '';
		return () => current?.controller.abort();
	});

	function positiveInteger(value: string) {
		return /^[1-9][0-9]{0,18}$/.test(value) && BigInt(value) <= 9223372036854775807n;
	}

	async function addComponent(event: SubmitEvent) {
		event.preventDefault();
		const current = live;
		const company = data.activeCompany;
		if (!current || !company || busy || phase === 'saved') return;
		if (![parent, component, quantity].every(positiveInteger) || parent === component) {
			phase = 'invalid';
			return;
		}
		const request: BomEdgeAddRequest = {
			tenantId: String(company.tenantId), companyId: String(company.companyId),
			parentProductId: parent, componentProductId: component, qtyMilli: BigInt(quantity)
		};
		const { signal } = current.controller;
		const stillCurrent = () => !signal.aborted && current === live;
		phase = 'pending';
		try {
			const result = await current.client.bomEdgeAdd(request, { enabled: true, signal, stillCurrent });
			if (stillCurrent()) phase = result === null ? 'saved' : 'failed';
		} catch {
			if (stillCurrent()) phase = 'failed';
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

{#if data?.enabled === true}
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
			access={client && !scope ? 'revoked' : data.access}
			workOrder={bom.scope === scope ? bom.workOrder : undefined}
		/>
		<MrpConsumption
			enabled
			identityKey={data.identityKey}
			hasPreviewCapability={client && !scope ? false : data.hasPreviewCapability}
			activeCompany={data.activeCompany}
			order={consumption.scope === scope ? consumption.order : null}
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
