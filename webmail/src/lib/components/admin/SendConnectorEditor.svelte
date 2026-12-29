<svelte:options runes={true} />

<script module lang="ts">
	export interface SendConnector {
		name: string;
		enabled: boolean;
		addressSpaces: string[];
		routingMode: 'direct_mx' | 'smart_host';
		smartHost: string;
		tlsMode: 'opportunistic' | 'required' | 'dane' | 'mtasts';
		maxMessageSizeMiB: number;
	}

	function copy(value: SendConnector): SendConnector {
		return { ...value, addressSpaces: [...value.addressSpaces] };
	}

	function sameConnector(a: SendConnector, b: SendConnector): boolean {
		return a.name === b.name &&
			a.enabled === b.enabled &&
			a.routingMode === b.routingMode &&
			(a.routingMode !== 'smart_host' || a.smartHost === b.smartHost) &&
			a.tlsMode === b.tlsMode &&
			a.maxMessageSizeMiB === b.maxMessageSizeMiB &&
			a.addressSpaces.length === b.addressSpaces.length &&
			a.addressSpaces.every((space, index) => space === b.addressSpaces[index]);
	}

	function validDomain(value: string): boolean {
		const labels = value.split('.');
		return value.length <= 253 && labels.length >= 2 && /[a-z]/i.test(labels[labels.length - 1])
			&& labels.every((label) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(label));
	}

	function validSpace(value: string): boolean {
		return value === '*' || validDomain(value.replace(/^\*\./, ''));
	}

	function validEndpoint(value: string): boolean {
		const match = /^([a-z0-9.-]+|\[[a-f0-9:.]+\]):([0-9]{1,5})$/i.exec(value);
		if (!match || Number(match[2]) < 1 || Number(match[2]) > 65535) return false;
		const host = match[1];
		if (host.startsWith('[')) return URL.canParse(`http://${host}`);
		const octets = host.split('.');
		return validDomain(host) || (octets.length === 4
			&& octets.every((part) => /^(0|[1-9]\d{0,2})$/.test(part) && Number(part) <= 255));
	}
</script>

<script lang="ts">
	import { tick, untrack } from 'svelte';
	import { on } from 'svelte/events';
	import { SvelteSet } from 'svelte/reactivity';

	let {
		connector = {
			name: '', enabled: false, addressSpaces: [], routingMode: 'direct_mx',
			smartHost: '', tlsMode: 'opportunistic', maxMessageSizeMiB: 25,
		},
		readOnly = false,
		onsave,
		oncancel,
	}: {
		connector?: SendConnector;
		readOnly?: boolean;
		onsave: (value: SendConnector) => void | Promise<void>;
		oncancel?: () => void;
	} = $props();

	const id = $props.id();
	let saved = $state.raw(untrack(() => copy(connector)));
	let draft = $state(untrack(() => copy(saved)));
	let pendingSpace = $state('');
	let saving = $state.raw<SendConnector>();
	let notice = $state('');
	let problem = $state<{ field: string; message: string }>();
	let form: HTMLFormElement | undefined;
	let locked = $derived(readOnly || !!saving);
	let dirty = $derived(pendingSpace.trim() !== '' || !sameConnector(draft, saved));

	function clearFeedback() {
		problem = undefined;
		notice = '';
	}

	function reset(value: SendConnector) {
		draft = copy(value);
		pendingSpace = '';
		clearFeedback();
	}

	let prevKey = untrack(() => saved);
	$effect(() => {
		const incoming = copy(connector);
		if (sameConnector(incoming, prevKey)) return;
		prevKey = incoming;
		// A controlled parent can echo the submitted value before or after onsave resolves.
		if (untrack(() => sameConnector(incoming, saving ?? saved))) return;
		saved = incoming;
		saving = undefined;
		reset(incoming);
	});

	let prevReadOnly = false;
	$effect(() => {
		if (readOnly === prevReadOnly) return;
		prevReadOnly = readOnly;
		if (readOnly) reset(untrack(() => saved));
	});

	function focusField(field: string) {
		const input = form?.elements.namedItem(`${id}-${field}`);
		if (input instanceof HTMLInputElement) input.focus();
	}

	async function invalid(field: string, message: string) {
		problem = { field, message };
		await tick();
		focusField(field);
	}

	function validation(field: string) {
		const failed = problem?.field === field;
		return {
			'aria-invalid': failed,
			'aria-describedby': failed ? `${id}-error` : field === 'space' ? `${id}-hint` : undefined,
		};
	}

	function addSpace() {
		if (locked) return;
		const value = pendingSpace.trim().toLowerCase();
		if (!validSpace(value)) {
			return invalid('space', 'Enter a domain such as example.com, *.example.com or *.');
		}
		if (draft.addressSpaces.some((space) => space.toLowerCase() === value)) {
			return invalid('space', 'This address space is already in the list.');
		}
		draft.addressSpaces.push(value);
		pendingSpace = '';
		clearFeedback();
		notice = `Added ${value}.`;
		focusField('space');
	}

	function removeSpace(index: number) {
		if (locked) return;
		const [removed] = draft.addressSpaces.splice(index, 1);
		clearFeedback();
		notice = `Removed ${removed}.`;
		focusField('space');
	}

	function cancel() {
		if (locked || !dirty) return;
		reset(saved);
		notice = 'Changes discarded.';
		focusField('name');
		oncancel?.();
	}

	function handleKey(event: KeyboardEvent) {
		if (!form || locked || event.isComposing || event.defaultPrevented) return;
		if (event.key === 'Enter' && event.target === form.elements.namedItem(`${id}-space`)) {
			event.preventDefault();
			addSpace();
		} else if (event.key === 'Escape' && dirty) {
			event.preventDefault();
			event.stopPropagation();
			cancel();
		}
	}

	async function save(event: SubmitEvent) {
		event.preventDefault();
		if (locked || !dirty) return;
		clearFeedback();
		const value = copy(draft);
		value.name = value.name.trim();
		if (!value.name) return invalid('name', 'Enter a connector name.');
		if (pendingSpace.trim()) return invalid('space', 'Add or clear the address space before saving.');
		value.addressSpaces = value.addressSpaces.map((space) => space.trim().toLowerCase());
		if (!value.addressSpaces.length) return invalid('space', 'Add at least one address space.');
		if (!value.addressSpaces.every(validSpace) || new SvelteSet(value.addressSpaces).size !== value.addressSpaces.length) {
			return invalid('space', 'Remove invalid or duplicate address spaces before saving.');
		}
		value.smartHost = value.routingMode === 'smart_host' ? value.smartHost.trim().toLowerCase() : '';
		if (value.routingMode === 'smart_host' && !validEndpoint(value.smartHost)) {
			return invalid('host', 'Enter a host and port from 1 to 65535, such as relay.example.com:25.');
		}
		const size = value.maxMessageSizeMiB;
		if (!Number.isInteger(size) || size < 1 || size > 150) {
			return invalid('size', 'Enter a whole number from 1 to 150 MiB.');
		}

		// A parent can switch connectors while a save is in flight.
		saving = value;
		try {
			await onsave(copy(value));
			if (saving !== value) return;
			saved = value;
			reset(value);
			notice = 'Connector saved.';
		} catch {
			if (saving !== value) return;
			problem = { field: '', message: 'Could not save the connector. Try again.' };
		} finally {
			if (saving === value) saving = undefined;
		}
		const current = saved;
		await tick();
		if (!readOnly && saved === current) focusField('name');
	}
</script>

<form aria-labelledby="{id}-title" novalidate onsubmit={save} bind:this={form}
	{@attach (node) => on(node, 'keydown', handleKey)} oninput={clearFeedback} onchange={clearFeedback}>
	<header>
		<h2 id="{id}-title">Send connector</h2>
		{#if readOnly}<span>Read only</span>{/if}
	</header>
	<fieldset disabled={locked}>
		<legend class="sr-only">Outbound SMTP settings</legend>
		<div class="row">
			<div class="field">
				<label for="{id}-name">Connector name</label>
				<input class="input" id="{id}-name" required bind:value={draft.name}
					{...validation('name')} />
			</div>
			<label class="toggle" for="{id}-enabled">
				<input id="{id}-enabled" type="checkbox" role="switch" bind:checked={draft.enabled} />
				Enabled
			</label>
		</div>

		<section aria-labelledby="{id}-spaces">
			<h3 id="{id}-spaces">Address spaces</h3>
			<p id="{id}-hint">Use example.com for one domain, *.example.com for subdomains or * for all domains.</p>
			{#if draft.addressSpaces.length}
				<ul aria-label="Address spaces">
					{#each draft.addressSpaces as space, index (index)}
						<li>
							<code>{space}</code>
							{#if !readOnly}
								<button class="btn btn--ghost" type="button" aria-label="Remove {space}" onclick={() => removeSpace(index)}>
									<svg aria-hidden="true" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round">
										<path d="M6 6l12 12M18 6 6 18" />
									</svg>
								</button>
							{/if}
						</li>
					{/each}
				</ul>
			{:else}
				<p>No address spaces added.</p>
			{/if}
			{#if !readOnly}
				<div class="row">
					<div class="field">
						<label for="{id}-space">New address space</label>
						<input class="input" id="{id}-space" bind:value={pendingSpace}
							spellcheck="false" autocapitalize="none" {...validation('space')} />
					</div>
					<button class="btn btn--secondary" type="button" onclick={addSpace}>
						<svg aria-hidden="true" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round">
							<path d="M12 5v14M5 12h14" />
						</svg>
						Add
					</button>
				</div>
			{/if}
		</section>

		<div class="row">
			<div class="field">
				<label for="{id}-route">Routing mode</label>
				<select class="input" id="{id}-route" bind:value={draft.routingMode}>
					<option value="direct_mx">Direct delivery (MX)</option>
					<option value="smart_host">Smart host</option>
				</select>
			</div>
			{#if draft.routingMode === 'smart_host'}
				<div class="field">
					<label for="{id}-host">Smart host (host:port)</label>
					<input class="input" id="{id}-host" required bind:value={draft.smartHost}
						spellcheck="false" autocapitalize="none" {...validation('host')} />
				</div>
			{/if}
		</div>
		<div class="row">
			<div class="field">
				<label for="{id}-tls">TLS mode</label>
				<select class="input" id="{id}-tls" bind:value={draft.tlsMode}>
					<option value="opportunistic">Opportunistic</option>
					<option value="required">Required</option>
					<option value="dane">DANE</option>
					<option value="mtasts">MTA-STS</option>
				</select>
			</div>
			<div class="field">
				<label for="{id}-size">Max message size (MiB)</label>
				<input class="input" id="{id}-size" required type="number" min="1" max="150" step="1"
					bind:value={draft.maxMessageSizeMiB}
					{...validation('size')} />
			</div>
		</div>
	</fieldset>

	{#if problem}
		<div id="{id}-error" class="sj-alert-danger" role="alert">{problem.message}</div>
	{/if}
	<footer>
		<p role="status">
			{#if saving}
				Saving connector…
			{:else}
				{notice} {dirty ? 'Unsaved changes' : ''}
			{/if}
		</p>
		{#if dirty && !readOnly}
			<button class="btn btn--secondary" type="button" disabled={locked} onclick={cancel}>Cancel</button>
			<button class="btn btn--primary" type="submit" disabled={locked}>Save changes</button>
		{/if}
	</footer>
</form>

<style>
	form, fieldset, section, .field {
		display: grid;
		min-width: 0;
		gap: var(--space-3);
	}
	form {
		color: var(--text-primary);
		font-size: var(--text-sm);
	}
	fieldset, h2, h3, p, ul {
		margin: 0;
		padding: 0;
		border: 0;
	}
	h2 { font-size: var(--text-lg); }
	h3, label { font-size: var(--text-sm); font-weight: var(--weight-medium); }
	header, footer, .row, .toggle, li {
		display: flex;
		align-items: center;
		gap: var(--space-2);
	}
	header, li { justify-content: space-between; }
	.row, footer { flex-wrap: wrap; }
	.row { align-items: flex-end; gap: var(--space-3); }
	.field, footer p { flex: 1 1 14rem; }
	.field { gap: var(--space-1); }
	.input { min-width: 0; width: 100%; box-sizing: border-box; }
	.toggle { min-height: var(--control-height); accent-color: var(--accent); }
	section, footer:has(button) {
		border-top: 1px solid var(--border-default);
		padding-top: var(--space-3);
	}
	section { padding-bottom: var(--space-3); border-bottom: 1px solid var(--border-default); gap: var(--space-2); }
	p, header span { color: var(--text-secondary); overflow-wrap: anywhere; }
	ul { list-style: none; }
	li { min-height: var(--row-height); border-bottom: 1px solid var(--border-subtle); }
	code { font-family: var(--font-mono); overflow-wrap: anywhere; }
	.input[aria-invalid='true'] { border-color: var(--danger-fg); }
	.input:focus-visible { box-shadow: var(--focus-ring); }

	@media (pointer: coarse), (max-width: 767px) {
		.btn, .input, .toggle { min-height: var(--touch-target-min); min-width: var(--touch-target-min); }
	}

	@media (forced-colors: active) {
		.input, .btn { border-color: ButtonBorder; }
		:focus-visible { outline: 2px solid Highlight; outline-offset: 2px; }
	}
</style>
