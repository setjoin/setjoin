<svelte:options runes={true} />

<script lang="ts">
	import { Badge, Button, Card } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';
	import { copy } from './copy';
	import {
		availability, prepareBoard, slaCountdown, validateDispatch,
		type DispatchBoard, type DispatchPreview
	} from './dispatch';

	interface Props {
		enabled?: boolean;
		scopeKey?: string | null;
		snapshot?: DispatchBoard | null;
		onPreview?: (visit: DispatchPreview) => void | Promise<void>;
	}

	let { enabled = false, scopeKey = null, snapshot = null, onPreview }: Props = $props();
	const isEnabled = $derived(enabled === true);
	const board = $derived(isEnabled ? prepareBoard(scopeKey, snapshot) : null);
	let previews = $state.raw<DispatchPreview[]>([]);
	let selectedId = $state('');
	let feedback = $state<'pending' | 'failed' | 'expired' | 'success' | null>(null);
	let now = $state(Date.now());

	const view = $derived(board && availability(board, previews));
	const selected = $derived(view?.tickets.find((ticket) => ticket.id === selectedId));
	const pending = $derived(feedback === 'pending');
	const overdue = $derived(view?.tickets.filter((ticket) => ticket.due < now).length ?? 0);
	const available = $derived(view?.slots.some((slot) => !slot.blocked && slot.start > now));
	const unassigned = $derived(view?.tickets.some((ticket) => !ticket.assigned && !ticket.proposed));
	const ui = $derived.by(() => {
		const code = localeCode();
		const options: Intl.DateTimeFormatOptions = {
			timeZone: 'UTC', year: 'numeric', month: 'short', day: 'numeric',
			hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23'
		};
		const seconds = new Intl.DateTimeFormat(code, options);
		const milliseconds = new Intl.DateTimeFormat(code, { ...options, fractionalSecondDigits: 3 });
		return {
			text: copy[$locale],
			format: (ms: number) => (ms % 1000 === 0 ? seconds : milliseconds).format(ms)
		};
	});

	function reset() {
		selectedId = '';
		feedback = null;
		previews = [];
	}

	// A replacement projection invalidates all selections, including pending previews.
	$effect.pre(() => {
		reset();
		if (!board || (!board.tickets.length && !board.slots.length)) return;
		now = Date.now();
		const timer = setInterval(() => { now = Date.now(); }, 1000);
		return () => clearInterval(timer);
	});

	function selectTicket(id: string) {
		selectedId = selectedId === id ? '' : id;
		feedback = null;
	}

	function checkVisit(ticketId: string, slotId: string) {
		now = Date.now();
		const visit = view && validateDispatch(view, ticketId, slotId, now);
		if (!visit) feedback = 'expired';
		return visit;
	}

	async function preview(slotId: string) {
		const source = board;
		if (pending || !source || !selected) return;
		const visit = checkVisit(selected.id, slotId);
		if (!visit) return;

		feedback = 'pending';
		try {
			await onPreview?.({ ...visit });
			if (board !== source) return;
			const confirmed = checkVisit(visit.ticketId, visit.slotId);
			if (!confirmed) return;
			previews = [...previews, confirmed];
			selectedId = '';
			feedback = 'success';
		} catch {
			if (board === source) feedback = 'failed';
		}
	}
</script>

{#if isEnabled}
	{@const t = ui.text}
	<div class="board" lang={$locale}>
		{#if view}
			<div class="summary">
				<span>{t.preview}</span>
				<div role="status" aria-live="polite" aria-atomic="true">
					<strong>{t.overdue} {overdue}</strong>
					{#if feedback === 'success'}
						{t.success} {previews.at(-1)?.ticketId}
					{:else if feedback}
						{t[feedback]}
					{:else if unassigned && view.slots.length && !available}
						{t.noAvailability}
					{:else if selected}
						{t.choose} {selected.id}
					{:else if unassigned && available}
						{t.instructions}
					{/if}
				</div>
			</div>

			<section lang={$locale} aria-label={t.helpdesk}>
				<Card title={t.helpdesk} flush>
					<ul>
						{#each view.tickets as ticket (ticket.id)}
							{@const countdown = slaCountdown(ticket.due, now)}
							{@const active = selectedId === ticket.id}
							<li class:active>
								<div class="details">
									<strong><code>{ticket.id}</code> {ticket.subject}</strong>
									<span class="meta">
										{t.deadline}
										<time datetime={ticket.dueUtc}>{ui.format(ticket.due)} UTC</time>
									</span>
									<div class="countdown">
										<Badge
											dot
											variant={countdown.state === 'overdue' ? 'danger' : countdown.state === 'due' ? 'warning' : 'info'}
											label={t[countdown.state]}
										/>
										{countdown.clock}
									</div>
								</div>
								{#if ticket.assigned}
									<Badge dot variant="success" label={t.assigned} />
								{:else if ticket.proposed}
									<Badge dot variant="info" label={t.planned} />
								{:else}
									<Button
										variant="secondary"
										aria-label={`${t.select} ${ticket.id}`}
										aria-pressed={active}
										disabled={pending || !available}
										onclick={() => selectTicket(ticket.id)}
									>{active ? t.selected : t.select}</Button>
								{/if}
							</li>
						{:else}
							<li>{t.emptyTickets}</li>
						{/each}
					</ul>
				</Card>
			</section>

			<section lang={$locale} aria-label={t.calendar}>
				<Card title={t.calendar} flush>
					<ul>
						{#each view.slots as slot (slot.id)}
							{@const start = ui.format(slot.start)}
							{@const end = ui.format(slot.end)}
							<li>
								<div class="details">
									<strong>{slot.technicianName}</strong>
									<span class="meta">
										<time datetime={slot.startUtc}>{start}</time> –
										<time datetime={slot.endUtc}>{end}</time> UTC
									</span>
									{#if slot.preview}
										<code>{slot.preview.ticketId}</code>
									{:else if slot.ticketId && view.tickets.some((ticket) => ticket.id === slot.ticketId)}
										<code>{slot.ticketId}</code>
									{/if}
								</div>
								{#if slot.preview}
									<Badge dot variant="info" label={t.planned} />
								{:else if slot.blocked}
									<Badge dot variant="neutral" label={t.busy} />
								{:else if slot.start <= now}
									<span class="meta">{t.past}</span>
								{:else}
									<Button
										variant="secondary"
										disabled={!selected || pending}
										aria-label={`${t.plan} ${slot.technicianName} ${start} – ${end} UTC`}
										onclick={() => void preview(slot.id)}
									>{t.plan}</Button>
								{/if}
							</li>
						{:else}
							<li>{t.emptySlots}</li>
						{/each}
					</ul>
					{#if previews.length}
						<div class="actions">
							<Button variant="ghost" disabled={pending} onclick={reset}>{t.clear}</Button>
						</div>
					{/if}
				</Card>
			</section>
		{:else}
			<div role="status">{t.unavailable}</div>
		{/if}
	</div>
{/if}

<style>
	.board {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, var(--dialog-width)), 1fr));
		gap: var(--space-4);
		color: var(--text-primary);
		font-size: var(--text-md);
		overflow-wrap: anywhere;
	}

	.summary {
		display: grid;
		grid-column: 1 / -1;
		gap: var(--space-1);
	}

	.summary > span,
	.meta {
		color: var(--text-caption);
		font-size: var(--text-sm);
	}

	.summary strong {
		margin-inline-end: var(--space-3);
	}

	ul {
		padding: 0;
		margin: 0;
		list-style: none;
	}

	li,
	.actions {
		display: flex;
		align-items: center;
		justify-content: space-between;
		flex-wrap: wrap;
		gap: var(--space-3);
		padding: var(--space-3) var(--space-4);
	}

	li + li,
	.actions {
		border-block-start: thin solid var(--border-subtle);
	}

	.active {
		background: var(--surface-selected);
	}

	.active .meta {
		color: var(--text-secondary);
	}

	.details {
		display: grid;
		flex: 1 1 var(--datetime-picker-min-width);
		gap: var(--space-1);
		min-inline-size: 0;
	}

	.countdown {
		display: flex;
		align-items: center;
		gap: var(--space-2);
		font-weight: var(--weight-semibold);
	}

	time,
	.countdown {
		font-variant-numeric: tabular-nums;
	}

	code {
		font-family: var(--font-mono);
	}
</style>
