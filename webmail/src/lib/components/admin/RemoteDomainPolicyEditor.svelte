<svelte:options runes={true} />

<script module lang="ts">
	export interface AcceptedDomain {
		domain: string;
		domainType: 'authoritative' | 'internal_relay' | 'external_relay';
	}

	export interface RemoteDomainPolicy {
		domainPattern: string;
		allowedOofType: 'none' | 'external' | 'internal_only' | 'external_legacy';
		autoForwardEnabled: boolean;
		autoReplyEnabled: boolean;
		tnefMode: 'inherit' | 'always' | 'never';
		deliveryReportEnabled: boolean;
		ndrEnabled: boolean;
	}

	export interface DomainConfiguration {
		acceptedDomains: AcceptedDomain[];
		remotePolicies: RemoteDomainPolicy[];
	}
</script>

<script lang="ts">
	import { tick, untrack } from 'svelte';
	import { Dialog } from '$lib/components/ui';

	let {
		initialAcceptedDomains = [],
		initialRemotePolicies = [],
		onSave
	}: {
		initialAcceptedDomains?: readonly AcceptedDomain[];
		initialRemotePolicies?: readonly RemoteDomainPolicy[];
		/** Resolve after persistence. Reject to keep the draft open for correction. */
		onSave?: (next: DomainConfiguration) => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const routing = {
		authoritative: 'Authoritative',
		internal_relay: 'Internal relay',
		external_relay: 'External relay'
	};
	const routingHelp = {
		authoritative: 'Reject mail for unknown recipients in this domain.',
		internal_relay: 'Deliver locally where possible and relay mail for other recipients.',
		external_relay: 'Relay all mail for this domain to another mail system.'
	};
	const oof = {
		none: 'None',
		external: 'External',
		internal_only: 'Internal only',
		external_legacy: 'External and legacy'
	};
	const richText = { inherit: 'Inherit', always: 'Always', never: 'Never' };
	const switches = [
		['autoForwardEnabled', 'Auto-forward'],
		['autoReplyEnabled', 'Auto-reply'],
		['deliveryReportEnabled', 'Delivery reports'],
		['ndrEnabled', 'Non-delivery reports (NDR)']
	] as const;

	type Entry = AcceptedDomain | RemoteDomainPolicy;
	type Operation = 'add' | 'edit' | 'remove';

	let config = $state.raw<DomainConfiguration>(untrack(() => ({
		acceptedDomains: initialAcceptedDomains.map((row) => ({ ...row })),
		remotePolicies: initialRemotePolicies.map((row) => ({ ...row }))
	})));
	let search = $state('');
	let query = $derived(search.trim().toLowerCase());
	let sections = $derived([
		{
			id: 'accepted',
			title: 'Accepted domains',
			description: 'Choose how to route incoming mail for each domain.',
			add: 'Add accepted domain',
			rows: config.acceptedDomains.filter((row) => row.domain.toLowerCase().includes(query))
		},
		{
			id: 'remote',
			title: 'Remote domain policies',
			description: 'Control automatic messages, formatting and reports sent to other domains.',
			add: 'Add remote policy',
			rows: config.remotePolicies.filter((row) => row.domainPattern.toLowerCase().includes(query))
		}
	]);

	let operation = $state<Operation | null>(null);
	let draft = $state<Entry>({ domain: '', domainType: 'authoritative' });
	let original = $state('');
	let name = $state('');
	let attempted = $state(false);
	let saving = $state(false);
	let failure = $state('');
	let notice = $state('');
	let domainInput = $state<HTMLInputElement>();
	let cancelButton = $state<HTMLButtonElement>();
	let searchInput = $state<HTMLInputElement>();
	let accepted = $derived('domain' in draft);
	let normalized = $derived(name.trim().toLowerCase());
	let validation = $derived(attempted ? validate() : '');

	function keyOf(row: Entry): string {
		return 'domain' in row ? row.domain : row.domainPattern;
	}

	function validate(): string {
		const host = accepted ? normalized : normalized.replace(/^\*\./, '');
		const labels = host.split('.');
		const catchAll = !accepted && normalized === '*';
		const validHost = normalized.length <= 253 && labels.length >= 2 &&
			!/[^a-zA-Z0-9.*-]/.test(name.trim()) &&
			labels.every((label) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)) &&
			/^(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$/.test(labels[labels.length - 1]);
		if (!catchAll && !validHost) {
			return accepted
				? 'Enter a full domain such as example.com without wildcards.'
				: 'Enter a domain, a subdomain pattern such as *.example.com, or * for all domains.';
		}
		const rows = accepted ? config.acceptedDomains : config.remotePolicies;
		if (rows.some((row) => keyOf(row) !== original && keyOf(row).toLowerCase() === normalized)) {
			return accepted ? 'This domain is already accepted.' : 'This pattern already has a policy.';
		}
		return '';
	}

	function openEditor(action: Operation, row: Entry) {
		operation = action;
		draft = { ...row };
		original = keyOf(row);
		name = original;
		attempted = false;
		failure = '';
		notice = '';
	}

	function add(acceptedDomain: boolean) {
		openEditor('add', acceptedDomain ? { domain: '', domainType: 'authoritative' } : {
			domainPattern: '',
			allowedOofType: 'none',
			autoForwardEnabled: false,
			autoReplyEnabled: false,
			tnefMode: 'inherit',
			deliveryReportEnabled: false,
			ndrEnabled: false
		});
	}

	$effect(() => {
		if (!operation) return;
		const target = operation === 'remove' ? cancelButton : domainInput;
		if (target) void tick().then(() => target.focus());
	});

	function cancel() {
		if (!saving) operation = null;
	}

	function updateRows<T extends Entry>(rows: T[], replacement: T): T[] {
		if (operation === 'add') return [...rows, replacement];
		if (operation === 'remove') return rows.filter((row) => keyOf(row) !== original);
		return rows.map((row) => keyOf(row) === original ? replacement : row);
	}

	async function submit(event: SubmitEvent) {
		event.preventDefault();
		if (!operation || saving) return;
		failure = '';
		attempted = operation !== 'remove';
		if (validation) {
			domainInput?.focus();
			return;
		}

		const next = { ...config };
		if ('domain' in draft) {
			next.acceptedDomains = updateRows(config.acceptedDomains, { ...draft, domain: normalized });
		} else {
			next.remotePolicies = updateRows(config.remotePolicies, { ...draft, domainPattern: normalized });
		}
		saving = true;
		try {
			await onSave?.(structuredClone(next));
		} catch {
			failure = 'Could not save changes. Review the settings and try again.';
			return;
		} finally {
			saving = false;
		}
		config = next;
		const removed = operation === 'remove';
		notice = removed ? `Removed ${original}.` : `Saved ${normalized}.`;
		if (!removed && !normalized.includes(query)) search = '';
		operation = null;
		if (removed || (original && original !== normalized)) {
			await tick();
			searchInput?.focus();
		}
	}
</script>

<div class="policies">
	<div class="policy-toolbar">
		<label class="sj-filter-field" for="{uid}-search">
			Search domains and patterns
			<input class="input" type="search" id="{uid}-search" bind:this={searchInput} bind:value={search}
				oninput={() => (notice = '')} />
		</label>
		<p role="status" aria-live="polite">
			{notice} {sections[0].rows.length} accepted · {sections[1].rows.length} remote
		</p>
	</div>
	{#if !onSave}<p>Changes stay in this editor until you leave the page.</p>{/if}

	{#each sections as section (section.id)}
		{@const inbound = section.id === 'accepted'}
		<section class="card" aria-labelledby="{uid}-{section.id}">
			<header>
				<div>
					<h2 id="{uid}-{section.id}">{section.title}</h2>
					<p>{section.description}</p>
				</div>
				<button type="button" class="btn btn--secondary" onclick={() => add(inbound)}>
					<svg aria-hidden="true" width="16" height="16" viewBox="0 0 24 24"
						fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round">
						<path d="M12 5v14M5 12h14" />
					</svg>
					{section.add}
				</button>
			</header>
			<!-- svelte-ignore a11y_no_noninteractive_tabindex (keyboard scrolling for wide tables) -->
			<div class="results" role="region" aria-label="{section.title} results" tabindex="0">
				<table class="data-table" aria-labelledby="{uid}-{section.id}">
					<thead>
						<tr>
							<th scope="col">{inbound ? 'Domain' : 'Domain pattern'}</th>
							{#if inbound}
								<th scope="col">Domain type</th>
							{:else}
								<th scope="col">Out of office</th>
								<th scope="col">TNEF</th>
								{#each switches as [key, label] (key)}<th scope="col">{label}</th>{/each}
							{/if}
							<th scope="col">Actions</th>
						</tr>
					</thead>
					<tbody>
						{#each section.rows as row (keyOf(row))}
							{@const domain = keyOf(row)}
							<tr>
								<th scope="row">{domain}</th>
								{#if 'domain' in row}
									<td>{routing[row.domainType]}</td>
								{:else}
									<td>{oof[row.allowedOofType]}</td>
									<td>{richText[row.tnefMode]}</td>
									{#each switches as [key] (key)}
										<td>{row[key] ? 'On' : 'Off'}</td>
									{/each}
								{/if}
								<td>
									<div class="actions">
										<button type="button" class="btn-ghost" aria-label="Edit {domain}"
											onclick={() => openEditor('edit', row)}>Edit</button>
										<button type="button" class="btn-ghost-danger" aria-label="Remove {domain}"
											onclick={() => openEditor('remove', row)}>Remove</button>
									</div>
								</td>
							</tr>
						{:else}
							<tr>
								<td colspan={inbound ? 3 : 8}>
									{query ? 'No matching domains.' : inbound ? 'No accepted domains yet.' : 'No remote policies yet.'}
								</td>
							</tr>
						{/each}
					</tbody>
				</table>
			</div>
		</section>
	{/each}
</div>

{#if operation}
	{@const removing = operation === 'remove'}
	{@const verb = removing ? 'Remove' : operation === 'add' ? 'Add' : 'Edit'}
	<Dialog open title="{verb} {accepted ? 'accepted domain' : 'remote policy'}" onClose={saving ? undefined : cancel}>
		<form id="{uid}-form" novalidate onsubmit={submit} aria-busy={saving}>
			{#if removing}
				<p>Remove <strong>{original}</strong>?</p>
				<p>{accepted
					? 'Mail for this domain will lose its configured routing.'
					: 'This policy will no longer apply. Other matching policies may take effect.'}</p>
			{:else}
				<label class="sj-filter-field" for="{uid}-domain">
					{accepted ? 'Domain' : 'Domain pattern'}
					<input class="input" id="{uid}-domain" bind:this={domainInput} bind:value={name}
						required disabled={saving} spellcheck="false" autocapitalize="none" autocomplete="off"
						aria-invalid={!!validation} aria-describedby="{uid}-hint{validation ? ` ${uid}-error` : ''}" />
				</label>
				<p id="{uid}-hint">{accepted ? 'Use a full domain such as example.com.'
					: 'Use example.com, *.example.com for subdomains, or * for all domains.'}</p>
				{#if validation}<p id="{uid}-error" class="sj-alert-danger" role="alert">{validation}</p>{/if}
				{#if 'domain' in draft}
					<label class="sj-filter-field" for="{uid}-routing">
						Domain type
						<select id="{uid}-routing" class="input" bind:value={draft.domainType} disabled={saving}
							aria-describedby="{uid}-routing-help">
							{#each Object.entries(routing) as [value, label] (value)}<option {value}>{label}</option>{/each}
						</select>
					</label>
					<p id="{uid}-routing-help">{routingHelp[draft.domainType]}</p>
				{:else}
					<label class="sj-filter-field" for="{uid}-oof">
						Allowed out-of-office replies
						<select id="{uid}-oof" class="input" bind:value={draft.allowedOofType} disabled={saving}>
							{#each Object.entries(oof) as [value, label] (value)}<option {value}>{label}</option>{/each}
						</select>
					</label>
					<label class="sj-filter-field" for="{uid}-tnef">
						TNEF (rich text)
						<select id="{uid}-tnef" class="input" bind:value={draft.tnefMode} disabled={saving}>
							{#each Object.entries(richText) as [value, label] (value)}<option {value}>{label}</option>{/each}
						</select>
					</label>
					<fieldset>
						<legend>Allow outgoing messages</legend>
						{#each switches as [key, label] (key)}
							<label class="toggle" for="{uid}-{key}">
								<input id="{uid}-{key}" type="checkbox" bind:checked={draft[key]} disabled={saving} />
								{label}
							</label>
						{/each}
					</fieldset>
				{/if}
			{/if}
			{#if failure}<p role="alert" class="sj-alert-danger">{failure}</p>{/if}
		</form>
		{#snippet footer()}
			<button type="button" class="btn-ghost" bind:this={cancelButton} disabled={saving} onclick={cancel}>Cancel</button>
			<button type="submit" form="{uid}-form" class={removing ? 'btn-danger' : 'btn-primary'} disabled={saving}>
				{saving ? 'Saving…' : removing ? 'Confirm removal' : 'Save changes'}
			</button>
		{/snippet}
	</Dialog>
{/if}

<style>
	.policies, form {
		display: grid;
		gap: var(--space-3);
		color: var(--text-primary);
		font-size: var(--text-sm);
	}
	section, .results, fieldset { min-width: 0; }
	.policy-toolbar, header, .actions, .toggle {
		display: flex;
		align-items: center;
		gap: var(--space-2);
	}
	.policy-toolbar, header {
		justify-content: space-between;
		flex-wrap: wrap;
	}
	.policy-toolbar { align-items: end; }
	h2 {
		font-size: var(--text-lg);
		font-weight: var(--weight-semibold);
		margin: 0 0 var(--space-1);
	}
	p { margin: 0; color: var(--text-secondary); }
	.results { overflow-x: auto; margin-top: var(--space-3); }
	.results:focus-visible { outline: none; box-shadow: var(--focus-ring); }
	.data-table th[scope='col'] {
		white-space: normal;
		line-height: var(--leading-snug);
		padding-block: var(--space-2);
	}
	.data-table th[scope='row'] {
		font: var(--weight-medium) var(--text-sm)/var(--leading-normal) var(--font-mono);
		color: var(--text-primary);
		text-transform: none;
		letter-spacing: normal;
		white-space: normal;
		overflow-wrap: anywhere;
		min-width: var(--menu-min-width);
		border-color: var(--border-subtle);
	}
	.data-table td { white-space: nowrap; }
	.data-table tr > :last-child { width: 1%; }
	fieldset {
		border: 1px solid var(--border-default);
		border-radius: var(--radius-sm);
		padding: var(--space-2) var(--space-3);
		margin: 0;
	}
	.toggle { min-height: var(--control-height); }
	input[type='checkbox'] { accent-color: var(--accent); }

	@media (max-width: 767px), (pointer: coarse) {
		button, .input, .toggle { min-height: var(--touch-target-min); }
		button { min-width: var(--touch-target-min); }
	}

	@media (forced-colors: active) {
		.results:focus-visible, button:focus-visible, input:focus-visible, select:focus-visible {
			outline: 2px solid Highlight;
			outline-offset: 2px;
		}
		button, .input, fieldset, section { border-color: ButtonBorder; }
	}
</style>
