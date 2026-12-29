<svelte:options runes={true} />

<script lang="ts">
	import { Button, Card, Input } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';
	import { copy } from './copy';
	import {
		inspectSession,
		validateReconciliation,
		type CommerceContext,
		type CommerceSession,
		type ReconciliationPreview
	} from './reconciliation';

	interface Props {
		enabled?: boolean;
		context?: CommerceContext;
		session?: CommerceSession;
		/** Synchronous, local preview only. Never closes or posts a session. */
		onPreview?: (preview: ReconciliationPreview) => void;
	}

	let { enabled = false, context, session, onPreview }: Props = $props();
	const statusId = $props.id();
	let counted = $state('');
	let phase = $state<'draft' | 'pending' | 'failed' | 'done'>('draft');
	const locked = $derived(phase === 'pending' || phase === 'done');
	const inspection = $derived(enabled === true ? inspectSession(context, session) : inspectSession());
	const result = $derived(validateReconciliation(inspection, counted));

	$effect.pre(() => {
		// Follow the scoped snapshot, including queue and capability changes.
		// Neither typing nor switching languages should invalidate the draft.
		void inspection;
		counted = '';
		phase = 'draft';
	});

	const text = $derived(copy[$locale]);
	const display = $derived.by(() => {
		if (inspection.status !== 'ready') return null;
		const { session, totals, openedAt } = inspection;
		const { currency, minorDigits } = session;
		const scale = 10n ** BigInt(minorDigits);
		const formatter = new Intl.NumberFormat(localeCode(), {
			style: 'currency', currency, currencyDisplay: 'code',
			minimumFractionDigits: minorDigits, maximumFractionDigits: minorDigits
		});

		// Keep the integer and fractional parts exact even beyond MAX_SAFE_INTEGER.
		function money(amount: bigint) {
			const whole = amount / scale;
			const fraction = ((amount < 0n ? -amount : amount) % scale).toString().padStart(minorDigits, '0');
			return formatter.formatToParts(amount < 0n && whole === 0n ? -0 : whole)
				.map((part) => part.type === 'fraction' ? fraction : part.value).join('');
		}

		const opened = new Intl.DateTimeFormat(localeCode(), {
			timeZone: 'UTC', dateStyle: 'medium', timeStyle: 'short', hourCycle: 'h23'
		}).format(Date.parse(openedAt));
		return {
			opened, money,
			rows: [
				{ label: text.opening, amount: totals.opening },
				{ label: text.pos, amount: totals.cash.pos },
				{ label: text.online, amount: totals.cash.online },
				{ label: text.movements, amount: totals.movements }
			]
		};
	});

	const status = $derived.by(() => {
		if (result.status === 'queued') {
			const count = new Intl.NumberFormat(localeCode()).format(result.count);
			return text.queued.replace('{count}', count);
		}
		if (result.status === 'mismatch' && display) {
			return text.mismatch.replace('{amount}', display.money(result.difference));
		}
		if (result.status === 'balanced' && phase === 'failed') return text.failed;
		if (result.status === 'balanced' && phase === 'done' && display) {
			return text.previewed.replace('{amount}', display.money(result.preview.countedMinor));
		}
		return text[result.status];
	});

	function updateCount(value: string) {
		if (value === counted) return;
		counted = value;
		if (phase !== 'pending') phase = 'draft';
	}

	function preview() {
		if (result.status !== 'balanced' || locked) return;
		const submitted = result;
		phase = 'pending';
		try {
			onPreview?.({ ...submitted.preview });
			phase = 'done';
		} catch {
			phase = 'failed';
		}
		if (result !== submitted) phase = 'draft';
	}
</script>

{#if enabled === true}
	<section lang={$locale} aria-label={text.title}>
		<Card title={text.title}>
			<div class="reconciliation">
				{#if inspection.status === 'ready' && display}
					<div class="session">
						<strong>{inspection.register}</strong>
						<span>{text.opened} <time datetime={inspection.openedAt}>{display.opened} UTC</time></span>
					</div>
					<dl>
						{#each display.rows as row (row.label)}
							<div>
								<dt>{row.label}</dt>
								<dd>{display.money(row.amount)}</dd>
							</div>
						{/each}
						<div class="expected">
							<dt>{text.expected}</dt>
							<dd>{display.money(inspection.totals.expected)}</dd>
						</div>
						<div class="excluded">
							<dt>{text.nonCash}</dt>
							<dd>{display.money(inspection.totals.nonCash)}</dd>
						</div>
					</dl>
					<Input
						label={text.counted + ' (' + inspection.session.currency + ')'}
						inputmode="decimal"
						autocomplete="off"
						hint={text.hint}
						aria-invalid={result.status === 'invalidCount'}
						aria-describedby={statusId}
						bind:value={() => counted, updateCount}
					/>
				{/if}
				<div class="feedback">
					<p id={statusId} role="status" aria-live="polite" aria-atomic="true">{status}</p>
					{#if inspection.status === 'ready'}
					<Button onclick={preview} disabled={result.status !== 'balanced' || locked}>
						{phase === 'failed' ? text.retry : text.action}
						</Button>
					{/if}
				</div>
			</div>
		</Card>
	</section>
{/if}

<style>
	.reconciliation {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-4);
		color: var(--text-primary);
		font-size: var(--text-sm);
		overflow-wrap: anywhere;
		font-variant-numeric: tabular-nums;
	}
	.session, .feedback, dl > div {
		display: flex;
		flex-wrap: wrap;
		align-items: baseline;
		justify-content: space-between;
		gap: var(--space-1) var(--space-4);
	}
	.session span, .excluded, p {
		color: var(--text-secondary);
	}
	dl, dd, p {
		margin: 0;
	}
	dl {
		display: grid;
		gap: var(--space-2);
	}
	dd {
		margin-inline-start: auto;
		text-align: end;
	}
	.expected {
		padding-block-start: var(--space-2);
		border-block-start: thin solid var(--border-default);
		font-size: var(--text-md);
		font-weight: var(--weight-semibold);
	}
	.feedback {
		align-items: center;
		row-gap: var(--space-3);
	}
</style>
