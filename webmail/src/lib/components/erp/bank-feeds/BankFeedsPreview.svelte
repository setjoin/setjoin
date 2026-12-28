<svelte:options runes={true} />

<script lang="ts">
	import { Badge, Button, Card, Select } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';
	import { validateBankFeeds, type BankFeedPreview, type BankFeedSnapshot } from './bankFeeds';
	import { copy } from './copy';

	let {
		enabled = false,
		snapshot = null,
		onPreview
	}: {
		enabled?: boolean;
		snapshot?: BankFeedSnapshot | null;
		/** Optional read-only observer. Never a posting or bank sync command. */
		onPreview?: (preview: BankFeedPreview) => void | Promise<void>;
	} = $props();

	const report = $derived(enabled === true ? validateBankFeeds(snapshot) : null);
	let accountId = $derived(report?.feeds[0]?.accountId ?? '');
	const active = $derived(report?.feeds.find((feed) => feed.accountId === accountId));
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

	// Keep minor units exact even near the safe integer limit, including negative subunits.
	function currencyFormatter(currency: string) {
		const format = new Intl.NumberFormat(localeCode(), {
			style: 'currency', currency, currencyDisplay: 'code'
		});
		const digits = format.resolvedOptions().maximumFractionDigits ?? 0;
		const scale = 10 ** digits;
		return (minor: number) => {
			const fraction = String(Math.abs(minor) % scale).padStart(digits, '0');
			return format.formatToParts(Math.trunc(minor / scale))
				.map((part) => part.type === 'fraction' ? fraction : part.value).join('');
		};
	}

	function previewState() {
		const state = $state<{ phase: 'review' | 'pending' | 'preview' | 'error' }>({ phase: 'review' });
		return state;
	}

	// Replacing the snapshot or switching accounts retires even an in-flight preview.
	const view = $derived(active && previewState());
	const previewing = $derived(view?.phase === 'preview');
	const rows = $derived(previewing ? active?.rows.filter((row) => row.eligible) : active?.rows);

	async function togglePreview() {
		const current = view;
		const feed = active;
		if (!current || !feed?.eligibleIds.length || current.phase === 'pending') return;
		if (current.phase === 'preview') {
			current.phase = 'review';
			return;
		}

		const selection = { accountId: feed.accountId, transactionIds: [...feed.eligibleIds] };
		current.phase = 'pending';
		try {
			await onPreview?.(selection);
			current.phase = 'preview';
		} catch {
			current.phase = 'error';
		}
	}
</script>

{#if enabled === true}
	<section lang={$locale} aria-label={labels.title}>
		<Card title={labels.title}>
			<div class="review">
				{#if report && active}
					<p class="hint">{labels.hint}</p>
					<Select label={labels.account} {options} bind:value={accountId} />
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
						{:else if view?.phase === 'pending'}
							<p>{labels.pending}</p>
						{:else if view?.phase === 'error'}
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
							aria-busy={view?.phase === 'pending'}
							disabled={!active.eligibleIds.length || view?.phase === 'pending'}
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
