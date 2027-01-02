<svelte:options runes={true} />

<script lang="ts">
	import type { Snippet } from 'svelte';
	import { SvelteMap, SvelteSet } from 'svelte/reactivity';
	import { Card, Radio, Select } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';
	import {
		companyMatrix,
		companyNameKey,
		companyTxScopeKey,
		validateCompanyTx,
		type CompanyContext,
		type CompanyMembership,
		type CompanyTx,
	} from './companyTx';
	import { messages } from './copy';

	interface Props extends CompanyContext {
		/** UTC epoch milliseconds of the supplied membership snapshot. */
		checkedAtMs?: number;
		/** Mounted only for a valid selection. Local state is isolated per company and permission scope. */
		children?: Snippet<[CompanyTx]>;
	}

	let { enabled = false, userId, memberships, checkedAtMs, children }: Props = $props();
	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const snapshotMs = $derived(
		typeof checkedAtMs === 'number' && Math.abs(checkedAtMs) <= 8.64e15 ? checkedAtMs : null
	);
	const snapshotCompanies = $derived(companyMatrix({ enabled: true, userId, memberships }));
	const snapshotGrants = $derived(
		snapshotCompanies
			.map(({ companyId, roles }) => JSON.stringify([companyId, [...roles].sort()]))
			.sort()
			.join('\n')
	);
	const latestCheckByUser = new SvelteMap<string, { ms: number; grants: string | null }>();
	const latestCheck = $derived(latestCheckByUser.get(userId) ?? null);
	const conflict = $derived(
		latestCheck !== null && snapshotMs === latestCheck.ms && snapshotGrants !== latestCheck.grants
	);
	const stale = $derived(
		snapshotMs === null
			? checkedAtMs !== undefined || latestCheck !== null
			: conflict || (latestCheck !== null && snapshotMs < latestCheck.ms)
	);
	const context = $derived({ enabled: enabled === true && !stale, userId, memberships });
	const companies = $derived(context.enabled ? snapshotCompanies : []);
	const showCompanyIds = $derived.by(() => {
		const names = companies.map(({ companyName }) => companyNameKey(companyName));
		if (new SvelteSet(names).size < names.length) return true;
		// Tabs and line breaks can render as spaces even though the key strips them.
		const spacedNames = companies.map(({ companyName }) =>
			companyNameKey(companyName.replace(/[\p{White_Space}\u115F\u1160\u2800\u3164\uFFA0]/gu, ' '))
		);
		return new SvelteSet(spacedNames).size < spacedNames.length;
	});

	function companyLabel({ companyName, companyId }: CompanyMembership) {
		const name = companyName.replace(/\p{Bidi_Control}/gu, '');
		// Qualify the whole list on a collision in case a name already ends in another company's ID.
		return showCompanyIds ? `${name.trim()} (${companyId})` : name;
	}

	type Selection = { userId: string; activeCompanyId: string; targetCompanyId: string };
	let selection = $state<Selection | 'denied' | null>(null);
	const tx = $derived(
		selection && selection !== 'denied' && selection.userId === userId
			? validateCompanyTx({ ...context, ...selection, operation: 'read' }).tx
			: null
	);
	const active = $derived(companies.find((row) => row.companyId === tx?.activeCompanyId));
	const target = $derived(companies.find((row) => row.companyId === tx?.targetCompanyId));
	const canConsolidate = $derived(active?.roles.includes('group_consolidation'));

	let previousUserId: string | undefined;
	$effect.pre(() => {
		if (enabled !== true || userId !== previousUserId) selection = null;
		previousUserId = userId;
		if (snapshotMs !== null && (latestCheck === null || snapshotMs > latestCheck.ms)) {
			latestCheckByUser.set(userId, { ms: snapshotMs, grants: snapshotGrants });
		} else if (conflict && latestCheck !== null && latestCheck.grants !== null) {
			// Neither grant set can establish freshness until a newer check arrives.
			latestCheckByUser.set(userId, { ms: latestCheck.ms, grants: null });
		}
		if (selection && selection !== 'denied' && !tx) {
			// Drop revoked IDs so a refreshed grant still requires an explicit choice.
			selection = 'denied';
		}
	});

	function activate(companyId: string) {
		selection = { userId, activeCompanyId: companyId, targetCompanyId: companyId };
	}

	function viewCompany(companyId: string) {
		if (!active || !canConsolidate) return;
		selection = { userId, activeCompanyId: active.companyId, targetCompanyId: companyId };
	}

	function roleNames(roles: CompanyTx['roles']) {
		return new Intl.ListFormat(localeCode()).format(roles.map((role) => copy.role[role]));
	}

	const checked = $derived(
		snapshotMs !== null && !stale
			? `${copy.checked} ${new Intl.DateTimeFormat(localeCode(), {
					timeZone: 'UTC',
					dateStyle: 'medium',
					timeStyle: 'short',
					hourCycle: 'h23',
				}).format(snapshotMs)} UTC`
			: null
	);
</script>

{#if enabled === true}
	<section lang={$locale} aria-label={copy.company}>
		<Card>
			<div class="switcher">
				{#if companies.length}
					<table aria-label={copy.company}>
						<thead>
							<tr><th scope="col">{copy.company}</th><th scope="col">{copy.roles}</th></tr>
						</thead>
						<tbody>
							{#each companies as company (company.companyId)}
								<tr class:active={company === active}>
									<th scope="row">
										<Radio
											name={uid}
											label={companyLabel(company)}
											value={company.companyId}
											checked={company === active}
											onchange={activate}
										/>
									</th>
									<td>{roleNames(company.roles)}</td>
								</tr>
							{/each}
						</tbody>
					</table>
				{/if}

				{#if active && companies.length > 1}
					{#if canConsolidate}
						<Select
							label={copy.report}
							options={companies.map((row) => ({ value: row.companyId, label: companyLabel(row) }))}
							value={target?.companyId}
							onchange={(event) => viewCompany(event.currentTarget.value)}
						/>
					{:else}
						<p class="hint">{copy.restricted}</p>
					{/if}
				{/if}

				<p role="status" aria-live="polite" aria-atomic="true">
					{#if tx && active && target}
						{#if active === target}
							{copy.current(companyLabel(active), roleNames(tx.roles))}
						{:else}
							{copy.consolidating(companyLabel(active), companyLabel(target))}
						{/if}
						{#if tx.readOnly}<strong>{copy.readOnly}</strong>{/if}
					{:else if stale}
						{copy.stale}
					{:else if !companies.length}
						{copy.unavailable}
					{:else if selection}
						{copy.denied}
					{:else}
						{copy.select}
					{/if}
				</p>
				{#if checked}<p class="hint">{checked}</p>{/if}
				{#if tx && children}
					{#each [tx] as scope (companyTxScopeKey(scope))}
						{@render children(scope)}
					{/each}
				{/if}
			</div>
		</Card>
	</section>
{/if}

<style>
	.switcher {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-3);
		color: var(--text-primary);
		font-size: var(--text-sm);
		overflow-wrap: anywhere;
	}

	table {
		table-layout: fixed;
		inline-size: 100%;
		border-collapse: collapse;
	}

	th,
	td {
		padding-inline: var(--space-2);
		text-align: start;
	}

	thead th {
		padding-block: var(--space-1);
		color: var(--text-secondary);
		font-weight: var(--weight-medium);
	}

	tbody :global(.radio) {
		display: flex;
		min-block-size: var(--touch-target-min);
	}

	.active {
		background: var(--surface-selected);
		color: var(--accent-fg-on-subtle);
	}

	p {
		margin: 0;
	}

	.hint {
		color: var(--text-caption);
	}
</style>
