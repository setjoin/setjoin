<svelte:options runes={true} />

<script lang="ts">
	import { Badge, Button, Card, Select } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';
	import {
		validateBankFeeds, type BankFeedAccess, type BankFeedPreview,
		type BankFeedRevocation, type BankFeedSnapshot
	} from './bankFeeds';
	import { copy } from './copy';

	let {
		enabled = false,
		access = null,
		snapshot = null,
		onPreview
	}: {
		enabled?: boolean;
		access?: BankFeedAccess | null;
		snapshot?: BankFeedSnapshot | BankFeedRevocation | null;
		/** Optional read-only observer. Never a posting or bank sync command. */
		onPreview?: (preview: BankFeedPreview) => void | Promise<void>;
	} = $props();

	const report = $derived(enabled === true ? validateBankFeeds(snapshot, access) : null);
	let accountId = $state('');
	let phase = $state<'review' | 'pending' | 'preview' | 'error'>('review');
	let generation = 0;

	function resetPreview() {
		generation++;
		phase = 'review';
	}

	// Every verified snapshot has a fresh projection, including a simultaneous
	// grant and snapshot change with identical account IDs.
	$effect.pre(() => {
		accountId = report?.feeds[0]?.accountId ?? '';
		resetPreview();
	});

	const active = $derived(accountId
		? report?.feeds.find((feed) => feed.accountId === accountId)
		: report?.feeds[0]);
	const display = $derived({
		labels: copy[$locale],
		day: new Intl.DateTimeFormat(localeCode(), { timeZone: 'UTC', dateStyle: 'medium' }),
		instant: new Intl.DateTimeFormat(localeCode(), {
			timeZone: 'UTC', dateStyle: 'medium', timeStyle: 'short', hourCycle: 'h23'
		}),
		count: new Intl.NumberFormat(localeCode()),
		money: active && currencyFormatter(active.currency)
	});
	const labels = $derived(display.labels);
	const options = $derived(report?.feeds.map((feed) => ({
		value: feed.accountId,
		label: `${feed.name} · ${feed.currency} · ${labels[feed.health]}`
	})) ?? []);

	function currencyFormatter(currency: string) {
		const format = new Intl.NumberFormat(localeCode(), {
			style: 'currency', currency, currencyDisplay: 'code'
		});
		const digits = format.resolvedOptions().maximumFractionDigits ?? 0;
		const scale = 10n ** BigInt(digits);
		return (minor: bigint) => {
			const whole = minor / scale;
			const fraction = ((minor < 0n ? -minor : minor) % scale).toString().padStart(digits, '0');
			// BigInt has no negative zero. Give Intl the sign for amounts such as -0.01.
			return format.formatToParts(minor < 0n && whole === 0n ? -0 : whole)
				.map((part) => part.type === 'fraction' ? fraction : part.value).join('');
		};
	}

	const previewing = $derived(phase === 'preview');
	const rows = $derived(previewing ? active?.rows.filter((row) => row.eligible) : active?.rows);

	async function togglePreview() {
		const current = report;
		const feed = active;
		if (!current || !feed?.eligibleIds.length || phase === 'pending') return;
		if (phase === 'preview') {
			phase = 'review';
			return;
		}

		const selection: BankFeedPreview = {
			scope: { ...current.scope }, accountId: feed.accountId, transactionIds: [...feed.eligibleIds]
		};
		const started = generation;
		phase = 'pending';
		try {
			await onPreview?.(selection);
			if (generation === started && active === feed) phase = 'preview';
		} catch {
			if (generation === started && active === feed) phase = 'error';
		}
	}
</script>

{#if enabled === true}
	<section lang={$locale} aria-label={labels.title}>
		<Card title={labels.title}>
			<div class="review">
				{#if report && active}
					<p class="hint">{labels.hint}</p>
					<Select label={labels.account} {options} bind:value={accountId} onchange={resetPreview} />
					<dl>
						<div>
							<dt>{labels.last}</dt>
							<dd>{active.last === null ? labels.never : display.instant.format(active.last) + ' UTC'}</dd>
						</div>
						<div>
							<dt>{labels.asOf}</dt>
							<dd>{display.instant.format(report.asOf)} UTC</dd>
						</div>
						<div>
							<dt>{labels.lock}</dt>
							<dd>{report.lockDate === null ? labels.open : display.day.format(report.lockDate)}</dd>
						</div>
					</dl>
				{/if}

				<div role="status" aria-live="polite" aria-atomic="true">
					{#if !report}
						{labels.unavailable}
					{:else if !active}
						{labels.empty}
					{:else}
						<div class="summary">
							<Badge
								dot
								variant={active.health === 'current' ? 'success' : active.health === 'failed' ? 'danger' : 'warning'}
								label={labels[active.health]}
							/>
							<strong>{previewing ? labels.previewing : active.name} · {active.currency}</strong>
							{#if active.rows.length}
								<span>{labels.eligible} {display.count.format(active.eligibleIds.length)}</span>
								<span>{labels.excluded} {display.count.format(active.rows.length - active.eligibleIds.length)}</span>
							{:else}
								{labels.noRows}
							{/if}
						</div>
						{#if active.health !== 'current'}
							<p>{labels.paused}</p>
						{:else if phase === 'pending'}
							<p>{labels.pending}</p>
						{:else if phase === 'error'}
							<p class="problem">{labels.error}</p>
						{/if}
					{/if}
				</div>

				{#if active && active.rows.length}
					<ul>
						{#each rows ?? [] as row (row)}
							<li>
								<dl>
									<div>
										<dt>{labels.reference}</dt>
										<dd><bdi>{row.externalId || '—'}</bdi></dd>
									</div>
									<div>
										<dt>{labels.booking}</dt>
										<dd>{row.day === null ? '—' : display.day.format(row.day)}</dd>
									</div>
									<div>
										<dt>{labels.amount}</dt>
										<dd class="amount">{row.amount === null || !display.money ? '—' : display.money(row.amount)}</dd>
									</div>
								</dl>
								<span class:problem={row.blockers.length > 0}>
									{row.blockers.length ? row.blockers.map((reason) => labels[reason]).join(' · ')
										: row.eligible ? labels.eligible : labels.held}
								</span>
							</li>
						{/each}
					</ul>
					<div>
						<Button
							variant={previewing ? 'secondary' : 'primary'}
							aria-busy={phase === 'pending'}
							disabled={!active.eligibleIds.length || phase === 'pending'}
							onclick={() => void togglePreview()}
						>
							{previewing ? labels.back : labels.preview}
						</Button>
					</div>
				{/if}
			</div>
		</Card>
	</section>
{/if}

<style>
	.review {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-4);
		color: var(--text-primary);
		font-size: var(--text-sm);
		font-variant-numeric: tabular-nums;
		overflow-wrap: anywhere;
	}

	p, dl, dd, ul {
		margin: 0;
	}

	.hint, dt {
		color: var(--text-caption);
	}

	dl {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, var(--menu-min-width)), 1fr));
		gap: var(--space-2);
	}

	.summary {
		display: flex;
		align-items: center;
		flex-wrap: wrap;
		gap: var(--space-2) var(--space-3);
	}

	.summary + p, dd {
		margin-block-start: var(--space-1);
	}

	ul {
		list-style: none;
		padding: 0;
	}

	li {
		display: grid;
		gap: var(--space-2);
		border-block-start: thin solid var(--border-subtle);
		padding-block: var(--list-item-py);
	}

	.amount {
		font-weight: var(--weight-semibold);
	}

	.problem {
		color: var(--danger-fg);
	}
</style>
