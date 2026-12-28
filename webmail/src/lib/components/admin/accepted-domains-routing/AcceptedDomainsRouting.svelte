<svelte:options runes={true} />

<script module lang="ts">
	import { MAX_HOPS, validateRouting, type DomainRule } from './routing';

	const rules = [
		{ pattern: 'mail.example', kind: 'Authoritative', enabled: true, connectorId: null },
		{ pattern: 'shared.example', kind: 'InternalRelay', enabled: true, connectorId: 1 },
		{ pattern: 'partner.example', kind: 'ExternalRelay', enabled: true, connectorId: 2 }
	] as const satisfies readonly DomainRule[];

	const initialTrace = { receivedHops: 0, relayHops: 0, maxHops: 10, history: [] };
	const matrix = [...rules, { pattern: 'other.example', kind: null }].map(({ pattern, kind }) => {
		const probe = { ...initialTrace, domain: pattern };
		return {
			domain: pattern,
			kind,
			hit: validateRouting(rules, { ...probe, localRecipient: true }).decision,
			miss: validateRouting(rules, { ...probe, localRecipient: false }).decision
		};
	});

	function count(value: string): number {
		return /^[0-9]+$/.test(value) ? Number(value) : NaN;
	}
</script>

<script lang="ts">
	import { Button, Card, Input, Select } from '$lib/components/ui';
	import { locale } from '$lib/i18n';
	import { messages } from './messages';

	const copy = $derived(messages[$locale]);
	let domain = $state<string>(rules[1].pattern);
	let directory = $state('miss');
	let previous = $state('');
	let received = $state(String(initialTrace.receivedHops));
	let relays = $state(String(initialTrace.relayHops));
	let limit = $state(String(initialTrace.maxHops));

	const prior = $derived(rules.find(rule => rule.pattern === previous));
	const receivedHops = $derived(count(received));
	const relayHops = $derived(count(relays));
	const maxHops = $derived(count(limit));
	const result = $derived(validateRouting(rules, {
		domain,
		localRecipient: directory === 'hit' ? true : directory === 'miss' ? false : null,
		receivedHops,
		relayHops,
		maxHops,
		history: prior?.connectorId ? [{ domain: prior.pattern, connectorId: prior.connectorId }] : []
	}));
	const candidate = $derived(result.decision === 'local' || 'nextHop' in result);
</script>

<Card title={copy.title}>
	<div class="preview" lang={$locale}>
		<p>{copy.intro}</p>
		<!-- svelte-ignore a11y_no_noninteractive_tabindex (keyboard scrolling for the matrix on narrow screens) -->
		<div class="matrix" role="region" aria-label={copy.matrix} tabindex="0">
			<table aria-label={copy.matrix}>
				<thead>
					<tr>
						<th scope="col">{copy.kind}</th>
						<th scope="col">{copy.hit}</th>
						<th scope="col">{copy.miss}</th>
					</tr>
				</thead>
				<tbody>
					{#each matrix as row (row.domain)}
						<tr>
							<th scope="row">
								{row.kind ?? copy.unlisted}
								<Button variant="ghost" onclick={() => domain = row.domain}>
									{row.domain}
								</Button>
							</th>
							<td>{copy.decisions[row.hit]}</td>
							<td>{copy.decisions[row.miss]}</td>
						</tr>
					{/each}
				</tbody>
			</table>
		</div>

		<div class="fields">
			<Input label={copy.domain} mono bind:value={domain} autocomplete="off" spellcheck={false} />
			<Select label={copy.lookup} bind:value={directory} options={[
				{ value: 'hit', label: copy.hit },
				{ value: 'miss', label: copy.miss },
				{ value: 'unavailable', label: copy.unavailable }
			]} />
			<Select label={copy.previous} bind:value={previous} options={[
				{ value: '', label: copy.none },
				...rules.filter(rule => rule.connectorId !== null).map(rule => rule.pattern)
			]} />
		</div>
		<div class="trace">
			<div class="fields">
				<Input label={copy.received} inputmode="numeric" bind:value={received}
					aria-invalid={!Number.isSafeInteger(receivedHops)} />
				<Input label={copy.relays} inputmode="numeric" bind:value={relays}
					aria-invalid={!Number.isSafeInteger(relayHops)} />
				<Input label="{copy.limit} (1–{MAX_HOPS})" inputmode="numeric" bind:value={limit}
					aria-invalid={!(maxHops >= 1 && maxHops <= MAX_HOPS)} />
			</div>
			<p>{copy.trace}</p>
		</div>

		<div role="status" aria-live="polite" aria-atomic="true" class:candidate>
			<strong>{copy.decisions[result.decision]}</strong>
			{#if 'nextHop' in result}
				<span>{copy.hop.replace('{next}', String(result.nextHop)).replace('{limit}', String(maxHops))}</span>
			{/if}
		</div>
	</div>
</Card>

<style>
	.preview,
	.trace {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-4);
		font-size: var(--text-sm);
		line-height: var(--leading-normal);
		color: var(--text-primary);
		overflow-wrap: anywhere;
	}
	.trace {
		gap: var(--space-2);
	}
	p {
		margin: 0;
		color: var(--text-secondary);
	}
	.matrix {
		overflow-x: auto;
	}
	.matrix:focus-visible {
		outline: none;
		box-shadow: var(--focus-ring);
	}
	table {
		width: 100%;
		border-collapse: collapse;
		text-align: start;
	}
	th,
	td {
		padding: var(--space-2) var(--space-3);
		border-bottom: thin solid var(--border-subtle);
		text-align: start;
		overflow-wrap: normal;
	}
	th {
		font-weight: var(--weight-semibold);
	}
	thead {
		background: var(--surface-page);
	}
	tbody th {
		width: 1%;
		white-space: nowrap;
	}
	tbody th :global(button) {
		display: flex;
		color: var(--link);
		font-family: var(--font-mono);
		padding-inline: var(--space-1);
	}
	.fields {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, var(--menu-min-width)), 1fr));
		gap: var(--space-3);
		align-items: end;
	}
	[role='status'] {
		display: flex;
		align-items: center;
		flex-wrap: wrap;
		gap: var(--space-2);
		padding: var(--space-3);
		border-radius: var(--radius-sm);
		background: var(--warning-bg);
		color: var(--warning-fg);
	}
	strong::before {
		content: '';
		display: inline-block;
		width: var(--badge-dot-size);
		height: var(--badge-dot-size);
		margin-inline-end: var(--space-2);
		vertical-align: middle;
		border-radius: var(--radius-full);
		background: currentcolor;
	}
	[role='status'].candidate {
		background: var(--info-bg);
		color: var(--info-fg);
	}
	span {
		margin-inline-start: auto;
		font-variant-numeric: tabular-nums;
	}

	@media (forced-colors: active) {
		.matrix:focus-visible {
			outline: var(--space-0-5) solid Highlight;
		}
		[role='status'],
		strong::before {
			border: thin solid CanvasText;
		}
	}
</style>
