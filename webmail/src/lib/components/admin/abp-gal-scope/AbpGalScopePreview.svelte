<svelte:options runes={true} />

<script lang="ts">
	import { Checkbox, Select } from '$lib/components/ui';
	import { locale } from '$lib/i18n';
	import { messages } from './messages';
	import { protocols, validateAbpGalScope, type GalScope } from './validateAbpGalScope';

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const policies = [
		{ key: 'A', policyId: 1, galId: 11, oabId: 21 },
		{ key: 'B', policyId: 2, galId: 12, oabId: 22 }
	];
	const samples = ['both', 'galOnly', 'oabOnly', 'hidden', 'disabled'] as const;

	let viewer = $state('A');
	let target = $state('A');
	let sample = $state('both');
	let otherPublication = $state(false);

	function scope(key: string, tenantId = 1): GalScope | null {
		const policy = policies.find(entry => entry.key === key);
		if (!policy) return null;
		return { ...policy, tenantId, generation: 1, enabled: true };
	}

	const preview = $derived.by(() => {
		// Tenant-local IDs can coincide. Only the tenant changes in the foreign example.
		const request = target === 'foreign' ? scope('A', 2) : scope(target);
		if (!request || !samples.some(value => value === sample)) return validateAbpGalScope(null);
		return validateAbpGalScope({
			assignment: scope(viewer),
			request,
			recipient: {
				tenantId: request.tenantId,
				enabled: sample !== 'disabled',
				hidden: sample === 'hidden',
				galId: sample === 'oabOnly' ? null : request.galId,
				oabId: sample === 'galOnly' ? null : request.oabId
			},
			// Keep the book ID identical so policy isolation is checked independently.
			publication: otherPublication
				? { ...request, policyId: request.policyId === 1 ? 2 : 1 }
				: request
		});
	});
</script>

<section aria-labelledby={uid} lang={$locale}>
	<header>
		<h2 id={uid}>{copy.title}</h2>
		<p>{copy.intro}</p>
	</header>
	<div class="fields">
		<Select
			label={copy.viewer}
			bind:value={viewer}
			options={[
				...policies.map(({ key }) => ({ value: key, label: `ABP ${key} · GAL ${key}` })),
				{ value: 'none', label: copy.none }
			]}
		/>
		<Select
			label={copy.request}
			bind:value={target}
			options={[
				...policies.map(({ key }) => ({ value: key, label: `GAL ${key}` })),
				{ value: 'foreign', label: copy.foreign }
			]}
		/>
		<Select
			label={copy.recipient}
			bind:value={sample}
			options={samples.map(value => ({ value, label: copy[value] }))}
		/>
	</div>
	<Checkbox label={copy.otherPublication} bind:checked={otherPublication} />

	<div class="results">
		<p role="status" aria-live="polite" aria-atomic="true">{copy.reason[preview.reason]}</p>
		<dl aria-label={copy.results}>
			{#each protocols as protocol (protocol)}
				<div>
					<dt>{protocol}</dt>
					<dd class:visible={preview.visible[protocol]}>
						{preview.visible[protocol] ? copy.shown : copy.denied}
					</dd>
				</div>
			{/each}
		</dl>
	</div>
</section>

<style>
	section {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-3);
		color: var(--text-primary);
		font-size: var(--text-md);
		overflow-wrap: anywhere;
	}

	h2, p, dl, dd {
		margin: 0;
	}

	h2 {
		font-size: var(--text-lg);
		font-weight: var(--weight-semibold);
		margin-bottom: var(--space-1);
	}

	header p, dt {
		color: var(--text-secondary);
		font-size: var(--text-sm);
	}

	.fields, dl {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, calc(4 * var(--space-16))), 1fr));
		align-items: end;
		gap: var(--space-3);
	}

	.fields :global(.sj-select-wrap) {
		min-width: 0;
	}

	section :global(.sj-check) {
		min-height: var(--touch-target-min);
		justify-self: start;
	}

	.results {
		padding: var(--space-3);
		background: var(--surface-sunken);
		border-radius: var(--radius-md);
	}

	dl {
		grid-template-columns: repeat(auto-fit, minmax(min(100%, calc(2 * var(--space-16))), 1fr));
		margin-top: var(--space-3);
	}

	dd {
		display: flex;
		align-items: center;
		gap: var(--space-1);
		font-weight: var(--weight-medium);
		color: var(--text-primary);
	}

	dd::before {
		content: '';
		width: var(--badge-dot-size);
		height: var(--badge-dot-size);
		border-radius: var(--radius-full);
		background: var(--danger-solid);
		flex: none;
	}

	dd.visible::before {
		background: var(--success-solid);
	}
</style>
