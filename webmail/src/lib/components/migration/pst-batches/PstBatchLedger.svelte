<svelte:options runes={true} />

<script lang="ts">
	import { SvelteMap } from 'svelte/reactivity';
	import { Badge, Button, ListSkeleton, Table } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';
	import { copy } from './copy';
	import {
		inspectLedger, reviewPreview, type PstCommand, type PstCounts, type PstLedger
	} from './ledger';

	let {
		ledger, measuredManifestSha256, loading = false, unavailable = false,
		revoked = false, readOnly = false, onBatch
	}: {
		/** Trusted job snapshot. Replace on refresh, including after an uncertain write. */
		ledger: PstLedger | null;
		/** Fresh measurement of the original all-pending inventory, independent of the saved head. */
		measuredManifestSha256: string | null;
		loading?: boolean;
		unavailable?: boolean;
		revoked?: boolean;
		readOnly?: boolean;
		/** Reauthorize and compare the head on each call. Return delta counts for dry runs.
		 * On apply, refresh the durable ledger. Resolution alone never advances a checkpoint. */
		onBatch?: (command: PstCommand) => Promise<PstCounts | void>;
	} = $props();

	const uid = $props.id();
	const { text, numbers } = $derived({ text: copy[$locale], numbers: new Intl.NumberFormat(localeCode()) });
	const fields = ['imported', 'skippedDuplicate', 'quarantinedCorrupt'] as const;
	const columns = $derived([
		{ key: 'batch', label: text.batch },
		...fields.map(key => ({ key, label: text[key] }))
	]);

	const result = $derived(ledger && !revoked && !loading && !unavailable
		? inspectLedger(ledger, measuredManifestSha256) : null);
	const report = $derived(result && 'totals' in result ? result : null);
	function writeKey({ tenantId, mailboxId, jobId, sourceManifestSha256, checkpointSha256 }: PstCommand | PstLedger) {
		return JSON.stringify([tenantId, mailboxId, jobId, sourceManifestSha256, checkpointSha256]).toLowerCase();
	}
	const session = $derived(ledger && report?.command && !readOnly && onBatch
		? { ledger, report, command: report.command, key: writeKey(report.command), run: onBatch } : null);

	type Phase = 'previewing' | 'review' | 'previewFailed' | 'applying' | 'requested' | 'uncertain';
	type Request = {
		owner: NonNullable<typeof session>;
		phase: Phase;
		preview?: ReturnType<typeof reviewPreview>;
	};
	let request = $state.raw<Request | null>(null);
	type Write = { phase: 'applying' } | { phase: 'requested' | 'uncertain'; sequence: number };
	const writes = new SvelteMap<string, Write>();
	// Svelte can wrap a cached ledger again. Verify the runtime's target symbol
	// on a local probe, since $state.snapshot would create a fresh copy.
	function stateTargetKey() {
		const keys: symbol[] = [];
		const target = new Proxy({}, {
			has(object, key) {
				if (typeof key === 'symbol') keys.push(key);
				return Reflect.has(object, key);
			}
		});
		const probe = $state({ target });
		const wrapped = probe.target;
		return keys.find(key => key in wrapped && Object.is(Reflect.get(wrapped, key), target));
	}
	const targetKey = stateTargetKey();
	function snapshotIdentity(snapshot: PstLedger | null) {
		if (!targetKey || !snapshot || typeof snapshot !== 'object') return null;
		const target: unknown = targetKey in snapshot ? Reflect.get(snapshot, targetKey) : snapshot;
		return target !== null && typeof target === 'object' ? target : null;
	}
	const observed = new WeakMap<object, number>();
	let completed = 0;
	// Only a snapshot first seen after the latest write settled can confirm its outcome.
	function observe(snapshot: PstLedger | null) {
		const identity = snapshotIdentity(snapshot);
		if (identity && !observed.has(identity)) observed.set(identity, completed);
	}
	$effect.pre(() => observe(ledger));
	const current = $derived.by((): Request | null => {
		if (!session) return null;
		const write = writes.get(session.key);
		const identity = snapshotIdentity(session.ledger);
		const firstSeen = identity ? observed.get(identity) ?? completed : 0;
		if (write && (write.phase === 'applying' || firstSeen < write.sequence)) {
			return { owner: session, phase: write.phase };
		}
		return request?.owner === session ? request : null;
	});
	const locked = $derived(current !== null && current.phase !== 'review' && current.phase !== 'previewFailed');

	async function run(dryRun: boolean) {
		const owner = session;
		if (!owner || locked) return;
		if (!dryRun) {
			if (!current?.preview || current.preview.exceedsLimit) return;
			request = null;
			writes.set(owner.key, { phase: 'applying' });
			let phase: 'requested' | 'uncertain';
			try {
				await owner.run({ ...owner.command, dryRun });
				phase = 'requested';
			} catch {
				phase = 'uncertain';
			}
			observe(ledger);
			writes.set(owner.key, { phase, sequence: ++completed });
			return;
		}
		request = { owner, phase: 'previewing' };
		try {
			const response = await owner.run({ ...owner.command, dryRun });
			if (request?.owner !== owner || session !== owner) return;
			const preview = reviewPreview(owner.report, response);
			request = { owner, phase: preview ? 'review' : 'previewFailed', preview };
		} catch {
			if (request?.owner === owner && session === owner) request = { owner, phase: 'previewFailed' };
		}
	}
</script>

{#snippet outcomes(counts: PstCounts)}
	{#each fields as key (key)}
		<div>
			<dt>{text[key]}</dt>
			<dd class:warning={key === 'quarantinedCorrupt' && counts[key] > 0}>{numbers.format(counts[key])}</dd>
		</div>
	{/each}
{/snippet}

<section aria-labelledby="{uid}-title" lang={$locale}>
	<header>
		<h2 id="{uid}-title">{text.title}</h2>
		{#if report}
			<span>{text.job} <bdi>{report.jobId}</bdi></span>
			<Badge dot variant="success" label={text.verified} />
		{/if}
	</header>
	{#if revoked}
		<p role="alert">{text.revoked}</p>
	{:else if loading}
		<ListSkeleton variant="table" label={text.loading} />
	{:else if unavailable}
		<p role="alert">{text.unavailable}</p>
	{:else if !result}
		<p role="status">{text.empty}</p>
	{:else if !report}
		<p role="alert">{text[result.status]}</p>
		{#if result.status === 'mismatch'}
			<dl class="hashes">
				<div><dt>{text.manifest}</dt><dd><code>{result.pin}</code></dd></div>
				<div><dt>{text.measured}</dt><dd><code>{result.measured}</code></dd></div>
			</dl>
		{/if}
	{:else}
		{#if report.status === 'limitExceeded'}
			<p role="alert">{text.limitExceeded}</p>
		{:else}
			<p role="status" class:warning={report.status === 'exceptions'}>{text[report.status]}</p>
		{/if}
		<dl class="counts">
			<div><dt>{text.sourceTotal}</dt><dd>{numbers.format(report.sourceTotal)}</dd></div>
			<div><dt>{text.settled}</dt><dd>{numbers.format(report.settled)}</dd></div>
			<div><dt>{text.pending}</dt><dd>{numbers.format(report.pending)}</dd></div>
			{@render outcomes(report.totals)}
			<div><dt>{text.badItemLimit}</dt><dd>{numbers.format(report.badItemLimit)}</dd></div>
		</dl>
		{#if session}
			<div class="actions">
				<Button variant="secondary" disabled={locked} aria-busy={current?.phase === 'previewing'}
					onclick={() => void run(true)}>{text.preview}</Button>
				{#if current?.phase === 'previewFailed' || current?.phase === 'uncertain'}
					<p role="alert">{text[current.phase]}</p>
				{:else}
					<p role="status" aria-live="polite">{current ? text[current.phase] : ''}</p>
				{/if}
			</div>
			{#if current?.preview}
				<dl class="counts" id="{uid}-preview">{@render outcomes(current.preview)}</dl>
				{#if current.preview.exceedsLimit}
					<p role="alert">{text.wouldExceed}</p>
				{:else}
					<div class="actions">
						<Button aria-describedby="{uid}-preview" onclick={() => void run(false)}>{text.resume}</Button>
					</div>
				{/if}
			{/if}
		{:else if report.command}
			<p>{text.readOnly}</p>
		{/if}
		<h3>{text.history}</h3>
		{#if report.rows.length}
			<Table {columns} rows={report.rows} rowKey={row => row.checkpointSha256} scrollLabel={text.history}>
				{#snippet cell(row, column)}
					{@const key = fields.find(field => field === column.key)}
					{numbers.format(key ? row[key] : row.batch)}
				{/snippet}
			</Table>
		{:else}
			<p>{text.initial}</p>
		{/if}
		<dl class="hashes">
			<div><dt>{text.manifest}</dt><dd><code>{report.pin}</code></dd></div>
			<div><dt>{text.checkpoint}</dt><dd><code>{report.head}</code></dd></div>
		</dl>
	{/if}
</section>

<style>
	section {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-3);
		font-size: var(--text-sm);
		color: var(--text-primary);
		font-variant-numeric: tabular-nums;
		overflow-wrap: anywhere;
	}
	header, .actions {
		display: flex;
		flex-wrap: wrap;
		gap: var(--space-2);
		align-items: center;
	}
	h2, h3, dl, dd, p { margin: 0; }
	h2 { font-size: var(--text-lg); }
	h3 { font-size: var(--text-sm); }
	h2, h3, .counts dd { font-weight: var(--weight-semibold); }
	header span, dt, p { color: var(--text-secondary); }
	[role='alert'] { color: var(--danger-fg); }
	.warning { color: var(--warning-fg); }
	dl {
		display: grid;
		gap: var(--space-2) var(--space-4);
	}
	.counts {
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 20ch), 1fr));
		padding-block: var(--space-3);
		border-block: 1px solid var(--border-default);
	}
	.counts div {
		display: flex;
		flex-direction: column;
		justify-content: space-between;
	}
	dd { margin-top: var(--space-1); }
	code { font-family: var(--font-mono); }

	@media (forced-colors: active) {
		.counts { border-color: CanvasText; }
	}
</style>
