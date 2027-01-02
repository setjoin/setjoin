<svelte:options runes={true} />

<script lang="ts">
	import { tick, untrack } from 'svelte';
	import Icon from '$lib/components/Icon.svelte';
	import { Badge, Button, Card, IconButton, Input, Select } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';
	import { messages } from './messages';
	import {
		isNonblank, previewReversal, snapshotLines, validateVoucher, validateVoucherHeader,
		type CompanyAccess, type ReversalMethod, type Voucher, type VoucherLine
	} from './voucher';

	interface Props {
		enabled?: boolean;
		company?: CompanyAccess | null;
		voucher?: Voucher | null;
	}

	let { enabled = false, company, voucher }: Props = $props();

	const fields = ['account', 'debit', 'credit'] as const;
	const lineBreak = /[\r\n]/;
	const revoked = $derived(enabled === true && company?.status === 'revoked');
	const session = $derived.by(() => {
		if (enabled !== true || company?.status !== 'active') return null;
		if (!Object.hasOwn(company, 'status') || !Object.hasOwn(company, 'companyId')
			|| !Object.hasOwn(company, 'identityId')) return null;
		const { companyId, identityId } = company;
		if (!isNonblank(companyId) || !isNonblank(identityId)) return null;
		if (!voucher || voucher.companyId !== companyId) return null;
		if (voucher.status !== 'draft' && voucher.status !== 'posted') return null;
		const day = validateVoucherHeader(voucher);
		if (day === null) return null;
		const lines = snapshotLines(voucher.lines);
		if (!lines) return null;
		// Single-line inputs strip CR and LF, leaving the editor and preview with different values.
		if (voucher.status === 'draft' && lines.some(line =>
			fields.some(field => lineBreak.test(line[field])))) return null;
		const key = JSON.stringify([
			companyId, identityId, voucher.reference, voucher.date, voucher.currency, voucher.status,
			lines.map(({ account, debit, credit }) => [account, debit, credit])
		]);
		return { key, voucher, day, lines };
	});

	const uid = $props.id();
	const copy = $derived({
		...messages[$locale],
		date: new Intl.DateTimeFormat(localeCode(), { timeZone: 'UTC', dateStyle: 'medium' }),
		number: new Intl.NumberFormat(localeCode())
	});

	const blank = () => ({ account: '', debit: '', credit: '' });
	const sides = ['debit', 'credit'] as const;

	const initialSheet = $derived.by(() => {
		const source = session?.voucher;
		const draft = source?.status === 'draft';
		const lines = session?.lines.map(({ account, debit, credit }, key) => ({
			key, account, debit, credit
		})) ?? [];
		while (draft && lines.length < 2) lines.push({ key: lines.length, ...blank() });
		return { lines, draft, reviewing: false, method: '' as ReversalMethod | '' };
	});

	// Seed server rendering too. A new session resets edits, review and reversal before DOM updates.
	let sheet = $state.raw(untrack(() => initialSheet));
	let prevKey = untrack(() => session?.key);
	$effect.pre(() => {
		if (prevKey === session?.key) return;
		prevKey = session?.key;
		sheet = initialSheet;
	});

	const editing = $derived(!!session && sheet.draft && !sheet.reviewing);
	const check = $derived(validateVoucher(sheet.lines));
	const firstIssue = $derived(check.issues.findIndex(issue => issue !== null));
	const reversal = $derived(session && sheet.method ? previewReversal(session.voucher, sheet.method) : null);
	const status = $derived.by(() => {
		if (!sheet.draft && !check.valid) return copy.unavailable;
		const issue = check.issues[firstIssue];
		if (issue) return copy.lineName(firstIssue + 1) + ' · ' + copy[issue.code];
		if (!check.totals) return copy.amount;
		const { debit, credit } = check.totals;
		if (debit > credit) return copy.shortCredit + ' ' + copy.number.format(debit - credit);
		if (credit > debit) return copy.shortDebit + ' ' + copy.number.format(credit - debit);
		return [copy.balanced, copy.number.format(debit), reversal && copy[reversal.method]]
			.filter(Boolean).join(' · ');
	});

	function guardTransfer(event: ClipboardEvent | DragEvent) {
		const data = 'clipboardData' in event ? event.clipboardData : event.dataTransfer;
		if (lineBreak.test(data?.getData('text/plain') ?? '')) event.preventDefault();
	}

	function change(index: number, field: keyof VoucherLine, value: string) {
		if (!editing) return;
		const lines = sheet.lines.slice();
		lines[index] = { ...lines[index], [field]: value };
		sheet = { ...sheet, lines };
	}

	async function resize(remove?: number) {
		if (!editing || (remove !== undefined && sheet.lines.length <= 2)) return;
		const source = session?.key;
		const lines = sheet.lines.slice();
		if (remove === undefined) lines.push({ key: lines[lines.length - 1].key + 1, ...blank() });
		else lines.splice(remove, 1);
		sheet = { ...sheet, lines };
		const next = lines[Math.min(remove ?? lines.length, lines.length - 1)];
		await tick();
		if (editing && session?.key === source) document.getElementById(uid + '-account-' + next.key)?.focus();
	}

	function toggleReview() {
		if (!session || !sheet.draft || !check.valid) return;
		sheet = { ...sheet, reviewing: !sheet.reviewing };
	}

	function selectMethod(value: string) {
		if (session?.voucher.status !== 'posted' || !check.valid) return;
		const method = value === 'red-storno' || value === 'credit-note' ? value : '';
		sheet = { ...sheet, method };
	}
</script>

{#if revoked || session}
	<section lang={$locale} aria-labelledby={session ? uid : undefined}>
		<Card>
			{#if revoked}
				<p role="status">{copy.revoked}</p>
			{:else if session}
				{#key session.key}
					{@render content(session.voucher, session.day)}
				{/key}
			{/if}
		</Card>
	</section>
{/if}

{#snippet content(source: Voucher, day: number)}
	<div class="sheet">
		<header>
			<h2 id={uid}>{copy.title} <bdi>{source.reference}</bdi></h2>
			<Badge dot variant={sheet.draft ? 'info' : 'success'}
				label={sheet.draft ? copy.draft : copy.posted} />
			<time datetime={source.date}>{copy.date.format(day)}</time>
		</header>
		<p id="{uid}-units">{copy.units} · <bdi>{source.currency}</bdi></p>
		<p>{editing ? copy.instructions : sheet.draft ? copy.local : copy.locked}</p>

		{@render ledger(sheet.lines, check.totals, sheet.reviewing ? copy.review : copy.title, editing)}

		<footer>
			<p id="{uid}-status" role="status" aria-live="polite" aria-atomic="true" class:balanced={check.valid}>
				{status}
			</p>
			{#if sheet.draft}
				{#if editing}
					<Button variant="secondary" onclick={() => void resize()}>{copy.add}</Button>
				{/if}
				<Button disabled={!check.valid} onclick={toggleReview}>
					{editing ? copy.preview : copy.edit}
				</Button>
			{:else if check.valid}
				<Select label={copy.method} value={sheet.method}
					options={[
						{ value: '', label: copy.none },
						{ value: 'red-storno', label: copy['red-storno'] },
						{ value: 'credit-note', label: copy['credit-note'] }
					]}
					onchange={event => selectMethod(event.currentTarget.value)} />
			{/if}
		</footer>

		{#if reversal}
			<h3>{copy[reversal.method]} · <bdi>{reversal.originalReference}</bdi></h3>
			<p>{reversal.method === 'red-storno' ? copy.red : copy.swap}</p>
			{@render ledger(reversal.lines, reversal.totals, copy[reversal.method])}
		{/if}
	</div>
{/snippet}

{#snippet ledger(
	lines: readonly (VoucherLine & { key?: number })[],
	totals: { debit: bigint; credit: bigint } | null,
	name: string,
	editable = false
)}
	<!-- Keyboard users need horizontal scrolling for wide amounts and narrow panels. -->
	<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
	<div class="scroll" role="region" aria-label={name} tabindex="0">
		<table aria-label={name} aria-describedby="{uid}-units">
			<thead>
				<tr>
					<th scope="col">{copy.line}</th>
					<th scope="col">{copy.account}</th>
					<th scope="col" class="amount">{copy.debit}</th>
					<th scope="col" class="amount">{copy.credit}</th>
					{#if editable}<th scope="col">{copy.actions}</th>{/if}
				</tr>
			</thead>
			<tbody>
				{#each lines as line, i (line.key ?? i)}
					{@const issue = check.issues[i]}
					<tr>
						<th scope="row">{i + 1}</th>
						{#if editable}
							{#each fields as field (field)}
								{@const amount = field !== 'account'}
								{@const invalid = issue?.fields.includes(field)}
								<td class="field" class:amount onpaste={guardTransfer} ondrop={guardTransfer}>
									<Input id="{uid}-{field}-{line.key}"
										aria-label="{copy[field]} {i + 1}"
										aria-describedby={[
											amount && uid + '-units',
											invalid && firstIssue === i && uid + '-status'
										].filter(Boolean).join(' ')}
										aria-invalid={invalid}
										inputmode={amount ? 'numeric' : 'text'} mono={amount}
										value={line[field]} oninput={event => change(i, field, event.currentTarget.value)} />
								</td>
							{/each}
							<td>
								<IconButton label="{copy.remove} {i + 1}" disabled={lines.length <= 2}
									onclick={() => void resize(i)}>
									<Icon name="Trash2" size={16} strokeWidth={1.75} aria-hidden="true" />
								</IconButton>
							</td>
						{:else}
							<td><bdi>{line.account}</bdi></td>
							{#each sides as side (side)}
								{@const value = line[side]}
								<td class="amount" class:negative={value.startsWith('-')}>
									{totals ? copy.number.format(BigInt(value)) : value}
								</td>
							{/each}
						{/if}
					</tr>
				{/each}
			</tbody>
			{#if totals}
				<tfoot>
					<tr>
						<th scope="row" colspan="2">{copy.total}</th>
						<td class="amount">{copy.number.format(totals.debit)}</td>
						<td class="amount">{copy.number.format(totals.credit)}</td>
						{#if editable}<td></td>{/if}
					</tr>
				</tfoot>
			{/if}
		</table>
	</div>
{/snippet}

<style>
	.sheet {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-2);
		color: var(--text-primary);
		font-size: var(--text-md);
		overflow-wrap: anywhere;
	}

	header, footer {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-3);
	}

	h2, h3, p { margin: 0; }
	h2 { font-size: var(--text-xl); }
	h3 { margin-top: var(--space-4); font-size: var(--text-lg); }
	time { margin-inline-start: auto; }
	time, p, th { color: var(--text-secondary); font-size: var(--text-sm); }

	.scroll {
		overflow-x: auto;
		margin-block: var(--space-2);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
	}

	.scroll:focus-visible {
		outline: none;
		box-shadow: var(--focus-ring);
	}

	table {
		width: 100%;
		border-collapse: collapse;
		text-align: start;
		font-variant-numeric: tabular-nums;
	}

	th, td {
		padding: var(--space-2) var(--space-3);
		text-align: start;
	}

	tbody tr { border-block-start: 1px solid var(--border-subtle); }
	thead, tfoot { background: var(--surface-sunken); }
	tfoot { border-block-start: 1px solid var(--border-default); font-weight: var(--weight-semibold); }
	.field { min-width: 15ch; }
	.amount, .amount :global(input) { text-align: end; }
	.amount { white-space: nowrap; }
	.negative { color: var(--danger-fg); }

	[role='status'] {
		flex: 1 1 22ch;
		font-weight: var(--weight-medium);
		font-variant-numeric: tabular-nums;
	}

	.balanced { color: var(--success-fg); }

	@media (forced-colors: active) {
		.scroll:focus-visible {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
		}
	}
</style>
