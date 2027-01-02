<svelte:options runes={true} />

<script lang="ts">
	import { Badge, Button, Card, Select, Textarea } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';
	import { messages } from './messages';
	import { parseStatement, type StatementFormat, type StatementResult } from './statement';
	import {
		hasScope, reconcile, validateSelection,
		type BankAccess, type LedgerEntry, type PreviewMatch
	} from './reconciliation';

	interface Props {
		enabled?: boolean;
		/** Supplied by the authenticated host. Replace with { revoked: true } on loss of access. */
		scope?: BankAccess;
		ledger?: readonly LedgerEntry[];
		/** Local review only. No posting or authorization is performed here. */
		onPreview?: (matches: readonly PreviewMatch[]) => void | Promise<void>;
	}

	let { enabled = false, scope = null, ledger = [], onPreview }: Props = $props();

	interface Selection {
		selected: string[];
		phase?: 'pending' | 'done' | 'failed';
	}

	const copy = $derived({
		...messages[$locale],
		language: localeCode(),
		date: new Intl.DateTimeFormat(localeCode(), { timeZone: 'UTC', dateStyle: 'medium' }),
		percent: new Intl.NumberFormat(localeCode(), { style: 'percent' }),
		number: new Intl.NumberFormat(localeCode())
	});

	const active = $derived(enabled === true && hasScope(scope) ? scope : null);
	const scopeKey = $derived(active && JSON.stringify([
		active.tenantId, active.companyId, active.identityId, active.capabilityKey, active.accountId
	]));
	let owner: string | null = null;
	let format = $state<StatementFormat>('CSV');
	let source = $state('');
	let parsed = $state.raw<StatementResult>();
	let review = $state<Selection>({ selected: [] });

	$effect.pre(() => {
		if (owner === scopeKey) return;
		owner = scopeKey;
		format = 'CSV';
		reset();
	});

	const result = $derived.by(() => {
		if (!active || !parsed) return null;
		return parsed.ok ? reconcile(active, parsed, ledger) : parsed;
	});
	const rows = $derived(result?.ok ? result.rows : []);
	let reviewKey: string | null = null;
	let chosen: readonly string[] | undefined;

	function selectionKey(selected: readonly string[]) {
		return rows.length ? JSON.stringify([
			scopeKey, format, source,
			rows.map((row, index) => {
				const match = row.candidates.find(({ entry }) => entry.id === selected[index]);
				return match && [row.kind, match.confidence === row.candidates[0].confidence,
					match.entry.id, match.entry.date, match.entry.reference, match.confidence];
			})
		]) : null;
	}

	function rememberSelection() {
		chosen = [...review.selected];
		reviewKey = selectionKey(chosen);
	}

	// A fresh selection also detaches any outstanding preview from the next review.
	$effect.pre(() => {
		const suggested = rows.map(row => row.kind === 'suggested' ? row.candidates[0].entry.id : '');
		if (selectionKey(chosen ?? suggested) === reviewKey) return;
		chosen = undefined;
		reviewKey = selectionKey(suggested);
		review = { selected: suggested };
	});
	const pairs = $derived(validateSelection(rows, review.selected));
	const busy = $derived(review.phase === 'pending');
	const status = $derived.by(() => {
		if (scope?.revoked) return copy.revoked;
		if (!active) return copy.errors.scope;
		if (result && !result.ok) {
			const row = 'row' in result && result.row ? copy.row + ' ' + copy.number.format(result.row) + ' · ' : '';
			return row + copy.errors[result.error];
		}
		if (!rows.length) return copy.ready;
		if (!pairs) return copy.conflict;
		const summary = [
			copy.total + ' ' + copy.number.format(rows.length),
			copy.selected + ' ' + copy.number.format(pairs.length),
			copy.unmatched + ' ' + copy.number.format(rows.filter(row => row.kind === 'unmatched').length)
		];
		if (review.phase) summary.push(copy[review.phase]);
		return summary.join(' · ');
	});

	function reset() {
		source = '';
		parsed = undefined;
	}

	function parse() {
		if (active && !busy) parsed = parseStatement(format, source);
	}

	function choose(index: number, id: string) {
		if (busy || review.selected[index] === id) return;
		review.selected[index] = id;
		review.phase = undefined;
		rememberSelection();
	}

	async function preview() {
		const current = review;
		const matches = pairs;
		if (!active || !matches?.length || busy || current.phase === 'done') return;
		rememberSelection();
		current.phase = 'pending';
		try {
			await onPreview?.(matches.map(match => ({ ...match })));
			current.phase = 'done';
		} catch {
			current.phase = 'failed';
		}
	}

	function amount(minor: bigint, currency: string) {
		const formatter = new Intl.NumberFormat(copy.language, { style: 'currency', currency, currencyDisplay: 'code' });
		const digits = formatter.resolvedOptions().maximumFractionDigits ?? 2;
		const scale = 10n ** BigInt(digits);
		const magnitude = minor < 0n ? -minor : minor;
		const whole = copy.number.format(magnitude / scale);
		const fraction = (magnitude % scale).toString().padStart(digits, '0');
		// Let Intl place the sign and currency even for negative amounts below one unit.
		return formatter.formatToParts(minor < 0n ? -1n : 1n).map(part => {
			if (part.type === 'integer') return whole;
			if (part.type === 'fraction') return fraction;
			return part.value;
		}).join('');
	}
</script>

{#if enabled === true}
	<section lang={$locale} aria-label={copy.title}>
		<Card title={copy.title}>
			<div class="stack">
				{#if active}
					<p>{copy.notice}</p>
					{#key scopeKey}
						<Select
							label={copy.format}
							options={['CSV', 'OFX', 'CAMT']}
							bind:value={format}
							disabled={busy}
							onchange={() => { parsed = undefined; }}
						/>
						<Textarea
							label={copy.input}
							hint={copy.hints[format]}
							rows={5}
							bind:value={source}
							disabled={busy}
							oninput={() => { parsed = undefined; }}
						/>
					{/key}
					<div class="line">
						<Button variant={rows.length ? 'secondary' : 'primary'} disabled={busy || !source.trim()} onclick={parse}>
							{copy.parse}
						</Button>
						<Button variant="ghost" disabled={busy || !source} onclick={reset}>{copy.reset}</Button>
					</div>
				{/if}

				<p role="status" aria-live="polite" aria-atomic="true">{status}</p>

				{#if rows.length}
					<p>{copy.rules}</p>
					<ol class="stack">
						{#each rows as row, index (row.line.id)}
							{@const line = row.line}
							<li>
								<div class="line">
									<strong><bdi>{line.id}</bdi></strong>
									<time datetime={line.date}>{copy.date.format(Date.parse(line.date))}</time>
									<strong>{amount(line.amountMinor, line.currency)}</strong>
									<Badge dot label={copy[row.kind]} variant={row.kind === 'suggested' ? 'success' : 'warning'} />
									{#if row.candidates.length}
										<span>{copy.best} {copy.percent.format(row.candidates[0].confidence / 100)}</span>
									{/if}
								</div>
								{#if line.reference || line.description}
									<p><bdi>{[line.reference, line.description].filter(Boolean).join(' · ')}</bdi></p>
								{/if}
								{#if row.candidates.length}
									<Select
										label={copy.entry + ' ' + line.id}
										value={review.selected[index]}
										disabled={busy}
										options={[
											{ value: '', label: copy.skip },
											...row.candidates.map(({ entry, confidence }) => ({
												value: entry.id,
												label: [copy.percent.format(confidence / 100), entry.id,
													copy.date.format(Date.parse(entry.date)), entry.reference].filter(Boolean).join(' · ')
											}))
										]}
										onchange={(event) => choose(index, event.currentTarget.value)}
									/>
								{/if}
							</li>
						{/each}
					</ol>
					<div class="line">
						<Button
							disabled={!pairs?.length || busy || review.phase === 'done'}
							onclick={() => void preview()}
						>{copy.preview}</Button>
					</div>
					{#if review.phase === 'done' && pairs}
						<ul class="stack" aria-label={copy.selected}>
							{#each pairs as pair (pair.statementId)}
								<li>
									<div class="line">
										<bdi>{pair.statementId}</bdi>
										<span aria-hidden="true">→</span>
										<bdi>{pair.ledgerId}</bdi>
										<strong>{copy.percent.format(pair.confidence / 100)}</strong>
									</div>
								</li>
							{/each}
						</ul>
					{/if}
				{/if}
			</div>
		</Card>
	</section>
{/if}

<style>
	.stack, li {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-3);
		color: var(--text-primary);
		font-size: var(--text-sm);
		overflow-wrap: anywhere;
	}

	.line {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-2);
		font-variant-numeric: tabular-nums;
	}

	p, ol, ul {
		margin: 0;
		padding: 0;
		color: var(--text-secondary);
	}

	[role='status'] {
		padding: var(--space-2) var(--space-3);
		background: var(--surface-sunken);
		border-radius: var(--radius-sm);
		color: var(--text-primary);
		font-weight: var(--weight-medium);
	}

	li {
		border-block-start: thin solid var(--border-subtle);
		padding-block-start: var(--space-3);
		gap: var(--space-2);
	}
</style>
