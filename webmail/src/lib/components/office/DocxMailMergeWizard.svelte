<svelte:options runes={true} />

<script lang="ts" module>
	/** One parsed CSV or selected workbook sheet. Values are display text from the importer. */
	export type MergeSource = {
		id: string;
		name: string;
		version: string;
		headers: readonly string[];
		rows: readonly {
			rowIndex: number;
			cells: readonly string[];
			diagnostics?: readonly string[];
		}[];
	} & ({ format: 'csv' } | { format: 'xlsx'; sheet: string });

	export type MergePlan = {
		sourceId: string;
		version: string;
		sheet?: string;
		recipientColumn: string;
		fields: { placeholder: string; column: string; required: boolean }[];
		rowIndices: number[];
	};

	export type MergeBatch = {
		sha256: string;
		sender: string;
		policy: 'selfConfirm' | 'dualReview' | 'unknown';
		reviewer?: string;
		approval: 'awaitingConfirmation' | 'awaitingReview' | 'approved' | 'rejected' | 'revoked' | 'invalidated';
		delivery: 'unconfirmed' | 'running' | 'paused' | 'stopped' | 'cancelled' | 'blocked';
		receipts: readonly {
			rowIndex: number;
			recipient: string;
			state: 'pending' | 'inFlight' | 'unknown' | 'succeeded' | 'failed';
		}[];
	};

	type Command = 'pause' | 'resume' | 'cancel';
	type Result<T> = T | Promise<T>;
</script>

<script lang="ts">
	import { tick } from 'svelte';
	import { SvelteMap, SvelteSet } from 'svelte/reactivity';
	import { uniqueBindings } from './uniqueBindings';
	import { Button, Checkbox, Dialog, pageCount, Pagination, Progress, Select, Table } from '$lib/components/ui';

	let {
		sources, placeholders, batch, readOnly = false, revoked = false,
		onPrepare, onConfirm, onDispatch, onControl, onClose
	}: {
		sources: readonly MergeSource[];
		placeholders: readonly { name: string; required: boolean }[];
		/** The host publishes current policy, decisions and receipts, and rechecks grants on every action. */
		batch?: MergeBatch;
		readOnly?: boolean;
		revoked?: boolean;
		/** Prepare only the listed rows and return the exact snapshot digest for this plan. */
		onPrepare: (plan: MergePlan) => Result<string>;
		onConfirm: (sha256: string) => Result<void>;
		onDispatch: (sha256: string) => Result<void>;
		onControl: (action: Command, sha256: string) => Result<void>;
		onClose: () => void;
	} = $props();

	const uid = $props.id();
	const steps = ['Source', 'Recipients', 'Approval', 'Progress'];
	const decisions = {
		awaitingConfirmation: 'Awaiting your confirmation', awaitingReview: 'Awaiting the second reviewer',
		approved: 'Approved', rejected: 'Rejected', revoked: 'Approval revoked', invalidated: 'Approval expired'
	};
	const deliveryLabels = {
		unconfirmed: 'Waiting for dispatch status', running: 'Running', paused: 'Paused',
		stopped: 'Stopped', cancelled: 'Cancelled', blocked: 'Blocked'
	};
	const receiptLabels = {
		pending: 'Pending', inFlight: 'In flight', unknown: 'Unknown', succeeded: 'Succeeded', failed: 'Failed'
	};

	let step = $state(0);
	let sourceId = $state('');
	let page = $state(1);
	let pageSize = $state(25);
	let pending = $state<symbol>();
	const busy = $derived(pending !== undefined);
	let problem = $state('');
	let cancelling = $state(false);
	let confirmedPolicy = $state<string>();
	let review = $state.raw<{ digest: string; planKey: string }>();
	let dispatched = $state.raw<{ digest: string; rows: { rowIndex: number; recipient: string }[] }>();
	// Forget recipients on revocation without reopening an uncertain dispatch.
	const attemptedDigests = new SvelteSet<string>();
	const locked = $derived(readOnly || revoked || busy);
	const availableSources = $derived(uniqueBindings(sources, item => item?.id));
	const source = $derived(availableSources.find(item => item.id === sourceId) ?? availableSources[0]);
	$effect.pre(() => {
		if (sourceId && source?.id !== sourceId) sourceId = '';
	});
	function supported(item: MergeSource) {
		return item.format === 'csv' ||
			(item.format === 'xlsx' && typeof item.sheet === 'string' && !!item.sheet.trim());
	}
	const options = $derived(availableSources.map(item => ({
		value: item.id,
		label: !supported(item) ? `${item.name} · Unsupported source`
			: item.format === 'xlsx' ? `${item.name} · XLSX · ${item.sheet}` : `${item.name} · CSV`
	})));
	const validHeaders = $derived.by(() => {
		const names = new SvelteSet<string>();
		for (const header of source?.headers ?? []) {
			if (typeof header !== 'string') return false;
			const name = header.toLowerCase();
			if (!name.trim() || names.has(name)) return false;
			names.add(name);
		}
		return true;
	});
	const columns = $derived([{ value: '', label: 'Choose a column' },
		...(validHeaders ? source?.headers ?? [] : []).map(value => ({ value, label: value }))]);

	function matchColumn(name: string) {
		if (!validHeaders) return '';
		return source?.headers.find(header => header.toLowerCase() === name.toLowerCase()) ?? '';
	}

	// Preserve edits across host refreshes, but never apply them to a different sheet or schema.
	const sheet = $derived(source?.format === 'xlsx' ? source.sheet : undefined);
	const validFields = $derived(Array.isArray(placeholders) &&
		uniqueBindings(placeholders, field => field?.name).length === placeholders.length &&
		placeholders.every(field => typeof field.required === 'boolean'));
	const mergeFields = $derived(validFields ? placeholders : []);
	const schema = $derived(JSON.stringify([source?.id, source?.version, sheet, source?.headers, placeholders]));
	let selection = $state.raw<{ schema: string; email: string; fields: string[] }>();
	const recipientColumn = $derived(selection?.schema === schema ? selection.email : matchColumn('email'));
	const mapping = $derived(selection?.schema === schema ? selection.fields : mergeFields.map(field => matchColumn(field.name)));
	const validRowIndices = $derived.by(() => {
		const indices = new SvelteSet<number>();
		for (const row of source?.rows ?? []) {
			if (!row) return false;
			const { rowIndex } = row;
			if (!Number.isSafeInteger(rowIndex) || rowIndex < 0 || indices.has(rowIndex)) return false;
			indices.add(rowIndex);
		}
		return true;
	});
	const mapped = $derived(!!source?.rows.length && supported(source) && validHeaders && validFields &&
		validRowIndices && !!recipientColumn && mapping.every(Boolean));

	function setColumn(value: string, index?: number) {
		if (locked || step !== 0 || !validFields) return;
		const fields = [...mapping];
		if (index !== undefined) fields[index] = value;
		selection = { schema, email: index === undefined ? value : recipientColumn, fields };
	}

	// Match the ASCII mailbox syntax accepted by mail_merge/preview.rs. Never trim an address into validity.
	function validEmail(value: string) {
		const [local, domain, extra] = value.split('@');
		if (!local || !domain || extra !== undefined || value.length > 254 || local.length > 64) return false;
		if (local.startsWith('.') || local.endsWith('.') || local.includes('..')) return false;
		if (/[^a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]/.test(local)) return false;
		const labels = domain.split('.');
		return labels.length > 1 && /^[a-zA-Z]{2,}$/.test(labels.at(-1) ?? '') &&
			labels.every(label => label.length > 0 && label.length <= 63 &&
				!label.startsWith('-') && !label.endsWith('-') && !/[^a-zA-Z0-9-]/.test(label));
	}

	const preview = $derived.by(() => {
		if (!source || !mapped) return [];
		const emailIndex = source.headers.indexOf(recipientColumn);
		const indices = mapping.map(column => source.headers.indexOf(column));
		const seen = new SvelteMap<string, number>();
		return source.rows.map(({ rowIndex, cells, diagnostics }) => {
			const warnings = [...(diagnostics ?? [])];
			const text = (index: number) => typeof cells?.[index] === 'string' ? cells[index] : '';
			const recipient = text(emailIndex);
			if (!Array.isArray(cells) || cells.length !== source.headers.length) warnings.push('Column count mismatch');
			else if (source.headers.some((_, index) => !Object.hasOwn(cells, index) || typeof cells[index] !== 'string')) {
				warnings.push('Invalid cell value');
			}
			if (!recipient.trim()) warnings.push('Missing email');
			else if (!validEmail(recipient)) warnings.push('Invalid email');
			else {
				const key = recipient.toLowerCase();
				const first = seen.get(key);
				if (first !== undefined) warnings.push(`Duplicate of row ${first}`);
				else seen.set(key, rowIndex);
			}
			const values = indices.map((index, i) => {
				const value = text(index);
				if (placeholders[i].required && !value.trim()) warnings.push(`Missing ${placeholders[i].name}`);
				return value;
			});
			return { rowIndex, recipient, values, warnings };
		});
	});
	const ready = $derived(preview.filter(row => !row.warnings.length));
	const excluded = $derived(preview.length - ready.length);
	const audience = $derived(ready.length === 1 ? '1 recipient' : `${ready.length} recipients`);
	const plan = $derived<MergePlan | undefined>(source && ready.length && ready.length <= 1000 ? {
		sourceId: source.id, version: source.version, sheet,
		recipientColumn, rowIndices: ready.map(row => row.rowIndex),
		fields: placeholders.map(({ name, required }, i) => ({ placeholder: name, required, column: mapping[i] }))
	} : undefined);

	// The host may republish equivalent source objects when an approval or receipt arrives.
	const planKey = $derived(JSON.stringify(plan && [plan, ready]));
	const current = $derived(batch && batch.sha256 === (dispatched?.digest ?? review?.digest) ? batch : undefined);
	const validPolicy = $derived(current && typeof current.sender === 'string' && validEmail(current.sender) &&
		(current.policy === 'selfConfirm' || (current.policy === 'dualReview' &&
			typeof current.reviewer === 'string' && !!current.reviewer.trim())));
	const canApprove = $derived(!locked && step === 2 && review?.planKey === planKey && !!plan &&
		validPolicy && current?.delivery === 'unconfirmed');
	const approved = $derived(canApprove && current?.approval === 'approved');
	const policyKey = $derived(approved && current
		? JSON.stringify([current.sender, current.policy, current.reviewer]) : undefined);
	const confirmed = $derived(policyKey !== undefined && confirmedPolicy === policyKey);

	$effect.pre(() => {
		if (readOnly || revoked) {
			pending = undefined;
			problem = '';
		}
		if (revoked) {
			step = 0;
			sourceId = '';
			selection = undefined;
			page = 1;
			pageSize = 25;
			dispatched = undefined;
		}
	});

	$effect(() => {
		if (!confirmed) confirmedPolicy = undefined;
		if (readOnly || revoked || review?.planKey !== planKey) review = undefined;
		if (revoked || readOnly || !canControl) cancelling = false;
	});

	const reports = $derived.by(() => {
		const receipts = new SvelteMap<number, MergeBatch['receipts'][number] | null>();
		for (const receipt of current?.receipts ?? []) {
			if (!receipt) continue;
			const previous = receipts.get(receipt.rowIndex);
			if (previous === undefined) receipts.set(receipt.rowIndex, receipt);
			else if (previous && (previous.recipient !== receipt.recipient || previous.state !== receipt.state)) {
				receipts.set(receipt.rowIndex, null);
			}
		}
		return (dispatched?.rows ?? []).map(row => {
			const receipt = receipts.get(row.rowIndex);
			const receiptState = receipt?.recipient === row.recipient ? receipt.state : undefined;
			return { ...row, state: receiptState, status: receiptState ? receiptLabels[receiptState] : 'Awaiting receipt' };
		});
	});
	const finished = $derived(reports.filter(row => row.state === 'succeeded' || row.state === 'failed').length);
	const complete = $derived(reports.length > 0 && finished === reports.length);
	const canControl = $derived(!locked && step === 3 && !complete && validPolicy && current?.approval === 'approved' &&
		(current.delivery === 'running' || current.delivery === 'paused' || current.delivery === 'stopped'));
	const maxPage = $derived(pageCount(step === 3 ? reports.length : preview.length, pageSize));
	$effect.pre(() => {
		if (page < 1 || page > maxPage) page = Math.max(1, Math.min(page, maxPage));
	});
	const start = $derived((page - 1) * pageSize);
	const tabId = (index: number) => `${uid}-step-${index}`;

	function available(index: number) {
		if (index === step) return true;
		if (busy || dispatched || revoked) return false;
		return index === 0 || (index === 1 && mapped);
	}

	function move(index: number) {
		step = index;
		page = 1;
		problem = '';
		confirmedPolicy = undefined;
		if (index < 2) review = undefined;
		void tick().then(() => document.getElementById(tabId(index))?.focus());
	}

	function navigate(event: KeyboardEvent) {
		if (event.isComposing || event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
		const enabled = steps.map((_, i) => i).filter(available);
		const position = enabled.indexOf(step);
		let index: number;
		switch (event.key) {
			case 'Home': index = enabled[0]; break;
			case 'End': index = enabled[enabled.length - 1]; break;
			case 'ArrowLeft': index = enabled[(position + enabled.length - 1) % enabled.length]; break;
			case 'ArrowRight': index = enabled[(position + 1) % enabled.length]; break;
			default: return;
		}
		event.preventDefault();
		if (index !== step) move(index);
	}

	async function run(action: (isCurrent: () => boolean) => Result<void>, failure: string) {
		if (locked) return;
		const token = Symbol();
		pending = token;
		const isCurrent = () => pending === token && !readOnly && !revoked;
		problem = '';
		try {
			await action(isCurrent);
		} catch {
			if (isCurrent()) problem = failure;
		} finally {
			if (pending === token) pending = undefined;
		}
	}

	function prepare() {
		const requested = plan;
		const key = planKey;
		if (step !== 1 || !requested) return;
		void run(async isCurrent => {
			const digest = await onPrepare(requested);
			if (!isCurrent() || planKey !== key) return;
			if (typeof digest !== 'string' || !/^[a-f0-9]{64}$/.test(digest)) {
				problem = 'The batch digest is missing or invalid. Prepare the batch again.';
				return;
			}
			if (attemptedDigests.has(digest)) {
				problem = 'Dispatch was already attempted for this batch. Check its receipts.';
				return;
			}
			review = { digest, planKey: key };
			move(2);
		}, 'Could not prepare the batch. Check the source and try again.');
	}

	function confirmPolicy() {
		if (!canApprove || current?.approval !== 'awaitingConfirmation') return;
		const digest = current.sha256;
		void run(() => onConfirm(digest), 'Could not confirm approval. Check the latest decision.');
	}

	function dispatch() {
		if (!approved || !confirmed || !current || dispatched) return;
		const digest = current.sha256;
		// A lost response must never reopen the dispatch gate. Reconcile through host receipts.
		attemptedDigests.add(digest);
		dispatched = { digest, rows: ready.map(({ rowIndex, recipient }) => ({ rowIndex, recipient })) };
		move(3);
		void run(() => onDispatch(digest), 'Dispatch status is uncertain. Check receipts before starting another batch.');
	}

	function control(action: Command) {
		if (!canControl || !current) return;
		if (action === 'pause' && current.delivery !== 'running') return;
		if (action === 'resume' && current.delivery === 'running') return;
		if (action === 'cancel' && !cancelling) return;
		cancelling = false;
		const digest = current.sha256;
		void run(() => onControl(action, digest), 'Could not update the batch. Check its current status.');
	}
</script>

{#snippet pager(total: number)}
	{#if total > 25}
		<Pagination {page} {pageSize} {total} onPageChange={value => page = value}
			onPageSizeChange={value => { page = 1; pageSize = value; }} />
	{/if}
{/snippet}

<Dialog open wide title="Mail merge" {onClose}>
	{#if revoked}
		<p role="alert">Access revoked. Close this window to return to the document.</p>
	{:else}
		<div class="steps" role="tablist" aria-label="Mail merge steps">
			{#each steps as label, i (label)}
				<button type="button" role="tab" id={tabId(i)} aria-selected={step === i}
					aria-controls="{uid}-panel-{i}" tabindex={step === i ? 0 : -1} disabled={!available(i)}
					onclick={() => { if (available(i) && step !== i) move(i); }} onkeydown={navigate}>
					<span aria-hidden="true">{i + 1}</span> {label}
				</button>
			{/each}
		</div>
		{#if readOnly}<p>Read-only access. Changes and batch actions are disabled.</p>{/if}
		<p class="summary" role="status" aria-live="polite" aria-atomic="true">
			{#if busy}Updating batch…
			{:else if step === 0}
				{#if source}{source.rows.length} rows · {source.headers.length} columns
				{:else}No CSV or XLSX sources available.{/if}
			{:else if step === 1}
				{ready.length} ready · {excluded} excluded
			{:else if step === 2}
				{current ? decisions[current.approval] : 'No matching approval snapshot'}
			{:else}
				{complete ? 'Complete' : current ? deliveryLabels[current.delivery] : 'Waiting for batch status'}
				· {finished} of {reports.length} resolved
			{/if}
		</p>
		{#if problem}<p role="alert">{problem}</p>{/if}
		<div role="tabpanel" id="{uid}-panel-0" aria-labelledby={tabId(0)} hidden={step !== 0}>
			{#if step === 0 && source}
				<h2>Match document fields</h2>
				<Select label="Data source" value={source.id} {options} disabled={locked}
					onchange={e => { if (!locked) sourceId = e.currentTarget.value; }} />
				<div class="fields">
					<Select label="Recipient email" value={recipientColumn} options={columns} disabled={locked || !validFields}
						onchange={e => setColumn(e.currentTarget.value)} />
					{#each mergeFields as field, i (field.name)}
						<Select label={`«${field.name}»${field.required ? ' (required)' : ''}`}
							value={mapping[i]} options={columns} disabled={locked}
							onchange={e => setColumn(e.currentTarget.value, i)} />
					{/each}
				</div>
				{#if !supported(source)}<p role="alert">Choose a CSV file or an XLSX worksheet.</p>
				{:else if !source.rows.length}<p role="alert">This source has no recipients.</p>
				{:else if !validHeaders}<p role="alert">This source has blank or duplicate column names.</p>
				{:else if !validFields}<p role="alert">This document has invalid or duplicate merge fields.</p>
				{:else if !validRowIndices}<p role="alert">This source has invalid or duplicate row numbers.</p>
				{:else if !mapped}<p>Choose a column for each field. Optional values may be blank.</p>{/if}
			{/if}
		</div>
		<div role="tabpanel" id="{uid}-panel-1" aria-labelledby={tabId(1)} hidden={step !== 1}>
			{#if step === 1}
				<h2>Recipient preview</h2>
				{#if excluded}<p>Rows with warnings will be excluded from this batch.</p>{/if}
				{#if !ready.length}<p role="alert">No valid recipients. Check the field mapping or source.</p>
				{:else if ready.length > 1000}<p role="alert">Choose a source with at most 1,000 valid recipients.</p>{/if}
				<Table rows={preview.slice(start, start + pageSize)} scrollLabel="Recipient preview"
					columns={[{ key: 'rowIndex', label: 'Row' }, { key: 'recipient', label: 'Email' },
						{ key: 'values', label: 'Merge fields' }, { key: 'warnings', label: 'Validation' }]}>
					{#snippet cell(row, column)}
						{#if column.key === 'rowIndex'}{row.rowIndex}
						{:else if column.key === 'recipient'}{row.recipient || '—'}
						{:else if column.key === 'values'}
							{#if row.warnings.length}—
							{:else}
								{#each mergeFields as field, i (field.name)}
									<div><strong>{field.name}</strong> {row.values[i] || '—'}</div>
								{/each}
							{/if}
						{:else if row.warnings.length}
							<span class="warning">{row.warnings.join(' · ')}</span>
						{:else}Ready{/if}
					{/snippet}
				</Table>
				{@render pager(preview.length)}
			{/if}
		</div>
		<div role="tabpanel" id="{uid}-panel-2" aria-labelledby={tabId(2)} hidden={step !== 2}>
			{#if step === 2}
				<h2>Approval policy</h2>
				{#if current && review}
					<p>{source?.name}{#if sheet} · {sheet}{/if} · {audience} · {excluded} excluded</p>
					<p>From <strong>{current.sender}</strong></p>
					{#if !validPolicy}<p role="alert">Approval policy or sender unavailable. Dispatch is blocked.</p>
					{:else if current.policy === 'dualReview'}
						<p>Dual review requires your confirmation and approval from <strong>{current.reviewer}</strong>.</p>
					{:else}<p>Self-confirmation requires your approval before dispatch.</p>{/if}
					<p>Batch SHA-256 <code>{current.sha256}</code></p>
					{#if current.approval === 'approved'}
						<Checkbox label={`I confirm dispatch to ${audience}`} disabled={!approved}
							checked={confirmed} onchange={e => { confirmedPolicy = e.currentTarget.checked ? policyKey : undefined; }} />
					{:else if ['rejected', 'invalidated', 'revoked'].includes(current.approval)}
						<p role="alert">Return to recipients to prepare a new batch.</p>
					{/if}
				{:else}
					<p role="alert">The batch could not be verified. Return to recipients and prepare it again.</p>
				{/if}
			{/if}
		</div>
		<div role="tabpanel" id="{uid}-panel-3" aria-labelledby={tabId(3)} hidden={step !== 3}>
			{#if step === 3}
				<h2>Batch progress</h2>
				<Progress value={finished} max={reports.length} label="Resolved recipients" />
				<Table rows={reports.slice(start, start + pageSize)} scrollLabel="Recipient receipts"
					columns={[{ key: 'rowIndex', label: 'Row' }, { key: 'recipient', label: 'Email' },
						{ key: 'status', label: 'Receipt' }]} />
				{@render pager(reports.length)}
				<p>Closing this window leaves the batch unchanged.</p>
			{/if}
		</div>
	{/if}
	{#snippet footer()}
		<div class="actions">
			<Button variant="ghost" onclick={onClose}>{step === 3 || revoked ? 'Done' : 'Cancel'}</Button>
			{#if !revoked}
				{#if step === 1 || step === 2}
					<Button variant="secondary" disabled={busy} onclick={() => move(step - 1)}>Back</Button>
				{/if}
				{#if step === 0}
					<Button disabled={!mapped} onclick={() => move(1)}>Preview recipients</Button>
				{:else if step === 1}
					<Button disabled={!plan || locked} onclick={prepare}>Prepare batch</Button>
				{:else if step === 2}
					{#if current?.approval === 'awaitingConfirmation'}
						<Button disabled={!canApprove} onclick={confirmPolicy}>Confirm approval</Button>
					{:else}
						<Button disabled={!approved || !confirmed} onclick={dispatch}>Dispatch batch</Button>
					{/if}
				{:else if !complete && current && ['running', 'paused', 'stopped'].includes(current.delivery)}
					<Button variant="danger" disabled={!canControl} onclick={() => cancelling = true}>Cancel batch</Button>
					{#if current.delivery === 'running'}
						<Button disabled={!canControl} onclick={() => control('pause')}>Pause</Button>
					{:else}
						<Button disabled={!canControl} onclick={() => control('resume')}>Resume</Button>
					{/if}
				{/if}
			{/if}
		</div>
	{/snippet}
</Dialog>

<Dialog open={cancelling && !!canControl} title="Cancel batch?" onClose={() => cancelling = false}>
	<p>Stop remaining deliveries for this batch of {reports.length}. Messages already submitted cannot be recalled.</p>
	{#snippet footer()}
		<Button variant="secondary" onclick={() => cancelling = false}>Keep batch</Button>
		<Button variant="danger" onclick={() => control('cancel')}>Confirm cancellation</Button>
	{/snippet}
</Dialog>

<style>
	.steps, .actions {
		display: flex;
		flex-wrap: wrap;
		gap: var(--space-2);
	}
	.actions {
		justify-content: flex-end;
	}
	.steps {
		border-bottom: 1px solid var(--border-default);
	}
	.steps button {
		display: inline-flex;
		gap: var(--space-2);
		align-items: center;
		justify-content: center;
		flex: 1;
		min-height: var(--tab-height);
		padding: var(--space-1) var(--space-2);
		border: none;
		border-bottom: var(--space-0-5) solid transparent;
		background: transparent;
		font: inherit;
		color: var(--text-secondary);
		cursor: pointer;
	}
	.steps button[aria-selected="true"] {
		border-color: var(--accent);
		color: var(--text-accent);
		font-weight: var(--weight-semibold);
	}
	.steps button:enabled:hover { background: var(--surface-hover); }
	.steps button:enabled:active { background: var(--surface-pressed); }
	.steps button:disabled { color: var(--text-caption); cursor: not-allowed; }
	.steps button:focus-visible { outline: none; box-shadow: var(--focus-ring); }
	.steps span {
		background: var(--surface-sunken);
		border-radius: var(--radius-full);
		padding-inline: var(--space-2);
	}
	[role="tabpanel"]:not([hidden]), .fields {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-3);
	}
	.fields { grid-template-columns: repeat(2, minmax(0, 1fr)); }
	.summary { margin-block: var(--space-3); }
	h2, p { margin: 0; }
	h2 { color: var(--text-primary); font-size: var(--text-md); }
	code { display: block; font-family: var(--font-mono); }
	.warning { color: var(--warning-fg); white-space: normal; }
	[role="alert"] { color: var(--danger-fg); }

	@media (max-width: 767px), (pointer: coarse) {
		.steps button { min-height: var(--touch-target-min); }
	}

	@media (max-width: 480px) {
		.fields { grid-template-columns: minmax(0, 1fr); }
		.steps button { flex-basis: 40%; }
	}

	@media (forced-colors: active) {
		.steps { border-color: ButtonBorder; }
		.steps button:focus-visible { outline: 2px solid Highlight; outline-offset: 2px; }
		.steps button[aria-selected="true"] { border-color: Highlight; }
		.steps button:disabled { color: GrayText; }
	}
</style>
