<svelte:options runes={true} />

<script module lang="ts">
	export type SupportCell = 'EX2019-ONPREM-INITIAL' | 'EXSE-CU1-ONPREM';
	export type Mapping = 'native' | 'alternative' | 'partial' | 'missing';

	export interface CellAssessment {
		capabilities: readonly { id: string; mapping: Mapping }[];
		evidenceTier?: 'T0' | 'T1' | 'T2';
		waivers?: readonly { capabilityId: string; owner: string; expiresAt: string }[];
	}

	export interface VersionOverride {
		client: string;
		version: string;
		action: 'allow' | 'block' | 'quarantine';
	}
</script>

<script lang="ts">
	import { tick } from 'svelte';
	import { on } from 'svelte/events';
	import { SvelteDate } from 'svelte/reactivity';

	interface DashboardProps {
		cells: Partial<Record<SupportCell, CellAssessment>>;
		/** ISO timestamp of the assessment snapshot, including UTC offset. */
		asOf: string;
		rules?: readonly VersionOverride[];
		onRulesChange?: (next: VersionOverride[]) => void;
	}

	let { cells, asOf, rules = [], onRulesChange }: DashboardProps = $props();
	const uid = $props.id();
	const mappings: Mapping[] = ['native', 'alternative', 'partial', 'missing'];
	const directions = ['up', 'down'] as const;
	const warningWindow = 30 * 24 * 60 * 60 * 1000;
	let selectedCell = $state<SupportCell>('EXSE-CU1-ONPREM');
	let assessment = $derived(cells[selectedCell]);
	let counts = $derived.by(() => {
		const totals: Record<Mapping, number> = { native: 0, alternative: 0, partial: 0, missing: 0 };
		for (const capability of assessment?.capabilities ?? []) totals[capability.mapping]++;
		return totals;
	});

	function instant(value: string) {
		if (!/^\d{4}-\d\d-\d\dT\d\d:\d\d(?::\d\d(?:\.\d+)?)?(?:Z|[+-]\d\d:\d\d)$/.test(value)) return NaN;
		const day = value.slice(0, 10);
		const midnight = Date.parse(day);
		// Date.parse can silently roll an impossible calendar date into the next month.
		if (!Number.isFinite(midnight) || !new SvelteDate(midnight).toISOString().startsWith(day)) return NaN;
		return Date.parse(value);
	}

	function utcTime(value: string) {
		return new SvelteDate(value).toISOString().slice(0, 19).replace('T', ' ') + ' UTC';
	}

	let snapshot = $derived(instant(asOf));
	let alerts = $derived(
		(assessment?.waivers ?? [])
			.map((waiver) => ({ ...waiver, remaining: instant(waiver.expiresAt) - snapshot }))
			.filter(({ remaining }) => !Number.isFinite(remaining) || remaining <= warningWindow)
			.sort((a, b) => {
				if (!Number.isFinite(a.remaining)) return Number.isFinite(b.remaining) ? -1 : 0;
				if (!Number.isFinite(b.remaining)) return 1;
				return a.remaining - b.remaining;
			})
	);

	// Overrides are an independent draft. A fresh rules prop replaces the local ordering.
	const sourceRules = $derived(rules);
	let draft = $derived([...sourceRules]);
	let editing = $state(false);
	let client = $state('');
	let version = $state('');
	let action = $state<VersionOverride['action']>('quarantine');
	let error = $state<{ field: 'client' | 'version'; message: string }>();
	let announcement = $state('');
	let trigger = $state<HTMLButtonElement>();
	let clientInput = $state<HTMLInputElement>();
	let versionInput = $state<HTMLInputElement>();
	let rows = $state<HTMLTableSectionElement>();

	$effect(() => {
		if (!clientInput?.form) return;
		clientInput.focus();
		return on(clientInput.form, 'keydown', (event) => {
			if (event.key === 'Escape' && !event.isComposing) {
				event.preventDefault();
				event.stopPropagation();
				closeEditor();
			}
		});
	});

	function closeEditor() {
		editing = false;
		client = '';
		version = '';
		action = 'quarantine';
		error = undefined;
		trigger?.focus();
	}

	function changeRules(next: VersionOverride[], message: string) {
		draft = next;
		announcement = message;
		onRulesChange?.(next.map((rule) => ({ ...rule })));
	}

	function addRule(event: SubmitEvent) {
		event.preventDefault();
		const rule = { client: client.trim(), version: version.trim(), action };
		if (!rule.client) {
			error = { field: 'client', message: 'Enter a client name.' };
			clientInput?.focus();
			return;
		}
		if (!/^\d+(?:\.\d+)*(?:\.\*)?$/.test(rule.version)) {
			error = { field: 'version', message: 'Enter a version such as 16.2 or 16.*.' };
			versionInput?.focus();
			return;
		}
		const clientKey = rule.client.toLowerCase();
		if (draft.some((item) => item.client.toLowerCase() === clientKey && item.version === rule.version)) {
			error = { field: 'version', message: 'A rule already exists for this client and version.' };
			versionInput?.focus();
			return;
		}
		changeRules([...draft, rule], `Added ${rule.client} ${rule.version} at position ${draft.length + 1}.`);
		closeEditor();
	}

	function updateRow(index: number, operation: 'up' | 'down' | 'remove') {
		const next = [...draft];
		const [rule] = next.splice(index, 1);
		const name = `${rule.client} ${rule.version}`;
		let target = Math.min(index, next.length - 1);
		if (operation === 'remove') {
			changeRules(next, `Removed ${name}.`);
		} else {
			target = index + (operation === 'up' ? -1 : 1);
			next.splice(target, 0, rule);
			changeRules(next, `Moved ${name} to position ${target + 1}.`);
		}
		void tick().then(() => {
			const row = rows?.rows.item(target);
			const button = row?.querySelector<HTMLButtonElement>(`[data-operation="${operation}"]:enabled`)
				?? row?.querySelector<HTMLButtonElement>('button:enabled');
			(button ?? trigger)?.focus();
		});
	}
</script>

<section class="card dashboard" aria-labelledby="{uid}-title">
	<header class="line">
		<h2 id="{uid}-title">Exchange readiness</h2>
		<label class="sj-filter-field" for="{uid}-cell">
			Support cell
			<select class="input" id="{uid}-cell" bind:value={selectedCell}>
				<option>EXSE-CU1-ONPREM</option>
				<option>EX2019-ONPREM-INITIAL</option>
			</select>
		</label>
	</header>

	<div class="summary" aria-live="polite" aria-atomic="true">
		<div class="line">
			<h3>{selectedCell === 'EXSE-CU1-ONPREM' ? 'Exchange SE CU1' : 'Exchange 2019'}</h3>
			{#if assessment}
				<span class="parity-badge">experimental · {assessment.evidenceTier ?? 'No evidence tier'}</span>
			{:else}
				<span class="parity-badge">Unassessed</span>
			{/if}
		</div>
		{#if assessment}
			<dl>
				{#each mappings as mapping (mapping)}
					<div>
						<dt>{mapping}</dt>
						<dd>{counts[mapping]}</dd>
					</div>
				{/each}
			</dl>
		{:else}
			<p>No capability assessment for this support cell.</p>
		{/if}

		<h3>Waiver alerts</h3>
		{#if !assessment?.waivers}
			<p>Waiver data unavailable.</p>
		{:else if !Number.isFinite(snapshot)}
			<p class="error">Check the assessment time before reviewing waivers.</p>
		{:else}
			<p>Expired or due within 30 days of <time datetime={asOf}>{utcTime(asOf)}</time></p>
			{#if alerts.length}
				<ul>
					{#each alerts as waiver (waiver)}
						<li class="line">
							<strong>{waiver.capabilityId}</strong>
							<span>{waiver.owner}</span>
							{#if Number.isFinite(waiver.remaining)}
								<time datetime={waiver.expiresAt}>{utcTime(waiver.expiresAt)}</time>
								<span class="parity-badge" class:danger={waiver.remaining <= 0}>
									{waiver.remaining <= 0 ? 'Expired' : 'Warning'}
								</span>
							{:else}
								<span class="parity-badge danger">Invalid expiry</span>
							{/if}
						</li>
					{/each}
				</ul>
			{:else}
				<p>No waivers need attention.</p>
			{/if}
		{/if}
	</div>

	<div class="line">
		<h3 id="{uid}-rules">MDM client version overrides</h3>
		<button type="button" class="btn btn--primary" bind:this={trigger}
			aria-expanded={editing} onclick={() => editing ? closeEditor() : (editing = true)}>
			<svg aria-hidden="true" width="16" height="16" viewBox="0 0 24 24" fill="none"
				stroke="currentColor" stroke-width="1.75" stroke-linecap="round">
				<path d="M5 12h14M12 5v14" />
			</svg>
			Add rule
		</button>
	</div>
	<p>Draft rules apply across support cells. The first match takes priority.</p>
	{#if editing}
		<form aria-label="New version override" onsubmit={addRule} novalidate oninput={() => (error = undefined)}>
			<div class="fields">
				<label class="sj-filter-field" for="{uid}-client">
					Client
					<input class="input" id="{uid}-client" bind:this={clientInput} bind:value={client} required
						aria-invalid={error?.field === 'client'}
						aria-describedby={error?.field === 'client' ? `${uid}-error` : undefined} />
				</label>
				<label class="sj-filter-field" for="{uid}-version">
					Version
					<input class="input" id="{uid}-version" bind:this={versionInput} bind:value={version}
						aria-invalid={error?.field === 'version'}
						aria-describedby={error?.field === 'version' ? `${uid}-error` : `${uid}-hint`} required />
				</label>
				<label class="sj-filter-field" for="{uid}-action">
					Action
					<select class="input" id="{uid}-action" bind:value={action}>
						<option>allow</option>
						<option>block</option>
						<option>quarantine</option>
					</select>
				</label>
				<button class="btn btn--primary" type="submit">Add to draft</button>
				<button class="btn btn--secondary" type="button" onclick={closeEditor}>Cancel</button>
			</div>
			<p id="{uid}-hint">Use an exact version (16.2) or a version family (16.*).</p>
			{#if error}<p id="{uid}-error" role="alert" class="error">{error.message}</p>{/if}
		</form>
	{/if}
	<!-- Keyboard users need horizontal scrolling when the table exceeds the panel width. -->
	<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
	<div class="scroll" role="region" aria-labelledby="{uid}-rules" tabindex="0">
		<table class="data-table" aria-labelledby="{uid}-rules">
			<thead>
				<tr>
					<th scope="col">Priority</th>
					<th scope="col">Client</th>
					<th scope="col">Version</th>
					<th scope="col">Action</th>
					<th scope="col">Controls</th>
				</tr>
			</thead>
			<tbody bind:this={rows}>
				{#each draft as rule, index (rule)}
					{@const name = `${rule.client} ${rule.version}`}
					<tr>
						<td>{index + 1}</td>
						<td>{rule.client}</td>
						<td><code>{rule.version}</code></td>
						<td>
							<span class="parity-badge" class:danger={rule.action === 'block'} class:success={rule.action === 'allow'}>
								{rule.action}
							</span>
						</td>
						<td>
							<div class="controls">
								{#each directions as direction (direction)}
									<button type="button" class="btn btn--ghost" data-operation={direction}
										aria-label="Move {name} {direction}" disabled={direction === 'up' ? index === 0 : index === draft.length - 1}
										onclick={() => updateRow(index, direction)}>
										<svg aria-hidden="true" width="16" height="16" viewBox="0 0 24 24"
											fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round">
											<path d={direction === 'up' ? 'M5 15l7-7 7 7' : 'M5 9l7 7 7-7'} />
										</svg>
									</button>
								{/each}
								<button type="button" class="btn-ghost-danger" data-operation="remove"
									aria-label="Remove {name}" onclick={() => updateRow(index, 'remove')}>Remove</button>
							</div>
						</td>
					</tr>
				{:else}
					<tr><td colspan="5">No version overrides.</td></tr>
				{/each}
			</tbody>
		</table>
	</div>
	<p role="status">{announcement}</p>
</section>

<style>
	.dashboard, .summary { display: grid; gap: var(--space-3); grid-template-columns: minmax(0, 1fr); }
	.dashboard { color: var(--text-primary); overflow-wrap: anywhere; }
	.summary { border-block: 1px solid var(--border-default); padding-block: var(--space-4); }
	.line, .fields, .controls, .parity-badge { display: flex; align-items: center; gap: var(--space-2); }
	.line { justify-content: space-between; flex-wrap: wrap; }
	h2, h3, p, dl, dd, ul { margin: 0; }
	h2 { font-size: var(--text-xl); }
	h3 { font-size: var(--text-lg); }
	p, dt, li, .parity-badge { font-size: var(--text-sm); color: var(--text-secondary); }
	dl, form { background: var(--surface-sunken); border-radius: var(--radius-md); padding: var(--space-3); }
	dl { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(8rem, 100%), 1fr)); gap: var(--space-3); }
	dt { text-transform: capitalize; }
	dd { font-size: var(--text-2xl); font-weight: var(--weight-semibold); font-variant-numeric: tabular-nums; }
	ul { padding: 0; }
	li { padding-block: var(--space-2); border-top: 1px solid var(--border-subtle); }
	.parity-badge {
		width: fit-content;
		padding: var(--space-1) var(--space-2);
		border-radius: var(--radius-sm);
		background: var(--warning-bg);
		color: var(--warning-fg);
	}
	.parity-badge::before { content: ''; width: var(--space-2); height: var(--space-2); background: currentcolor; border-radius: var(--radius-full); }
	.danger { background: var(--danger-bg); color: var(--danger-fg); }
	.success { background: var(--success-bg); color: var(--success-fg); }
	.error { color: var(--danger-fg); }
	.fields { flex-wrap: wrap; align-items: flex-end; }
	.fields label { flex: 1 1 9rem; }
	form p { margin-top: var(--space-2); }
	.scroll { overflow-x: auto; }
	.scroll:focus-visible { outline: 2px solid var(--link); outline-offset: 2px; }
	.controls button { flex: none; }

	@media (pointer: coarse), (max-width: 767px) {
		button, input, select { min-height: var(--touch-target-min); min-width: var(--touch-target-min); }
	}

	@media (forced-colors: active) {
		.dashboard, .parity-badge, button, input, select { border: 1px solid ButtonBorder; }
		button:disabled { color: GrayText; border-color: GrayText; }
		.dashboard :focus-visible { outline: 2px solid Highlight; outline-offset: 2px; }
	}
</style>
