<svelte:options runes={true} />

<script lang="ts">
	import { Badge, Button, Card, Input, Select } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';
	import { copy } from './copy';
	import {
		noteLimit, projectLedger, validatePreview,
		type SealContext, type SealPreview, type SealSnapshot, type Tombstone
	} from './sealLedger';

	interface Props {
		enabled?: boolean;
		companyContext?: SealContext | null;
		snapshot?: SealSnapshot | Tombstone | null;
		/** Local preview only. No approval, signing or persistence. */
		onPreview?: (entry: SealPreview) => void | Promise<void>;
	}

	let { enabled = false, companyContext, snapshot, onPreview }: Props = $props();
	const ui = $derived({
		...copy[$locale],
		date: new Intl.DateTimeFormat(localeCode(), {
			timeZone: 'UTC', dateStyle: 'medium', timeStyle: 'short', hourCycle: 'h23'
		})
	});
	const ledger = $derived(projectLedger(enabled, companyContext, snapshot));
	const available = $derived(ledger?.rows.some((row) => 'stage' in row));
	const options = $derived(ledger?.rows.flatMap((row) =>
		'stage' in row && row.stage === 'ready'
			? [{ value: row.id, label: `${row.number} · ${row.counterparty}` }]
			: []
	) ?? []);

	let selected = $state('');
	let note = $state('');
	let busy = $state(false);
	let failed = $state(false);
	let prepared = $state<SealPreview | null>(null);
	const draft = $derived(validatePreview(ledger, selected, note));

	function clearDraft() {
		selected = '';
		note = '';
		prepared = null;
		failed = false;
	}

	// A new CompanyTx projection invalidates both the editor and pending results.
	$effect.pre(() => {
		void ledger;
		clearDraft();
		busy = false;
	});

	async function prepare() {
		const entry = draft;
		const origin = ledger;
		if (!entry || busy) return;
		busy = true;
		failed = false;
		try {
			await onPreview?.(entry);
			if (origin !== ledger) return;
			clearDraft();
			prepared = entry;
		} catch {
			if (origin === ledger) failed = true;
		} finally {
			if (origin === ledger) busy = false;
		}
	}
</script>

{#if enabled === true}
	<section lang={$locale} aria-label={ui.title}>
		<Card title={ui.title}>
			{#if ledger && available}
				<p class="hint">{ui.intro}</p>
				<ul>
					{#each ledger.rows as row, index ('stage' in row ? row.id : index)}
						<li>
							{#if 'stage' in row}
								<header>
									<h3>{row.number} · {row.counterparty}</h3>
									{#if row.stage === 'mismatch'}
										<p class="warning">{ui.mismatch}</p>
									{:else}
										<Badge
											dot
											variant={row.stage === 'recorded' ? 'success' : row.stage === 'rejected' ? 'danger' : 'info'}
											label={ui[row.stage]}
										/>
									{/if}
								</header>
								<dl>
									<div><dt>{ui.seal}</dt><dd>{row.seal.name}</dd></div>
									<div><dt>{ui.custodian}</dt><dd>{row.seal.custodian}</dd></div>
									<div><dt>{ui.purpose}</dt><dd>{row.purpose}</dd></div>
									<div><dt>{ui.approval}</dt><dd>{row.approval.id}</dd></div>
									{#if row.evidence}
										{@const receipt = row.evidence.pdfSet}
										{@const usage = row.evidence.usage}
										<div>
											<dt>{ui.signed}</dt>
											<dd>{receipt.signer} · {ui.date.format(receipt.signedAt)} UTC</dd>
										</div>
										<div><dt>{ui.archive}</dt><dd>{row.evidence.driveVersion.id}</dd></div>
										{#if usage}
											<div>
												<dt>{ui.recordedBy}</dt>
												<dd>{usage.operator} · {ui.date.format(usage.recordedAt)} UTC</dd>
											</div>
										{/if}
										<div class="digest"><dt>{ui.digest}</dt><dd>{receipt.signedSha256}</dd></div>
									{/if}
								</dl>
							{:else}
								<p>{ui.unavailable}</p>
							{/if}
						</li>
					{/each}
				</ul>
				{#if ledger.canPreview && options.length}
					<div class="editor">
						<Select
							label={ui.contract}
							options={[{ value: '', label: ui.choose }, ...options]}
							bind:value={selected}
							disabled={busy}
							onchange={() => { note = ''; failed = false; prepared = null; }}
						/>
						<Input
							label={ui.note}
							bind:value={note}
							maxlength={noteLimit}
							disabled={busy || !selected}
							oninput={() => { failed = false; }}
						/>
					</div>
					<div class="actions">
						<Button disabled={!draft || busy} onclick={() => void prepare()}>{ui.preview}</Button>
						<Button variant="secondary" disabled={busy || (!selected && !prepared)} onclick={clearDraft}>
							{prepared ? ui.close : ui.reset}
						</Button>
					</div>
					{#if prepared}
						<dl>
							<div>
								<dt>{ui.contract}</dt>
								<dd>{options.find((option) => option.value === prepared?.contractId)?.label}</dd>
							</div>
							<div><dt>{ui.note}</dt><dd>{prepared.note}</dd></div>
							<div class="digest"><dt>{ui.digest}</dt><dd>{prepared.signedSha256}</dd></div>
						</dl>
					{/if}
				{/if}
			{/if}
			<p role="status" aria-live="polite" aria-atomic="true" class="hint">
				{#if !ledger || (ledger.rows.length && !available)}
					{ui.unavailable}
				{:else if !ledger.rows.length}
					{ui.empty}
				{:else if !ledger.canPreview}
					{ui.readOnly}
				{:else if !options.length}
					{ui.noEligible}
				{:else if busy}
					{ui.busy}
				{:else if failed}
					{ui.failed}
				{:else if prepared}
					{ui.done}
				{:else if !selected}
					{ui.selectContract}
				{:else if !draft}
					{ui.enterNote}
				{:else}
					{ui.ready}
				{/if}
			</p>
		</Card>
	</section>
{/if}

<style>
	section {
		color: var(--text-primary);
		font-size: var(--text-md);
		overflow-wrap: anywhere;
	}

	h3, p, ul, dl, dd {
		margin: 0;
	}

	h3 {
		font-size: var(--text-lg);
		font-weight: var(--weight-semibold);
	}

	.hint, dt {
		color: var(--text-secondary);
		font-size: var(--text-sm);
	}

	.warning {
		color: var(--danger-fg);
	}

	ul {
		list-style: none;
		padding: 0;
		margin-block: var(--space-3);
	}

	li {
		padding-block: var(--space-3);
		border-block-start: thin solid var(--border-subtle);
	}

	header, .actions {
		display: flex;
		align-items: center;
		flex-wrap: wrap;
		gap: var(--space-2);
	}

	header {
		justify-content: space-between;
	}

	dl, .editor {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 23ch), 1fr));
		gap: var(--space-2) var(--space-4);
		margin-block-start: var(--space-3);
	}

	.digest {
		grid-column: 1 / -1;
	}

	.digest dd {
		font-family: var(--font-mono);
		font-size: var(--text-sm);
	}

	.actions, [role='status'] {
		margin-block-start: var(--space-3);
	}
</style>
