import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, assert, beforeEach, describe, expect, it, vi } from 'vitest';
import HelpdeskFieldService from '../helpdesk-field-service/HelpdeskFieldService.svelte';
import {
	availability, prepareBoard, validateDispatch,
	type CalendarSlot, type DispatchBoard, type DispatchPreview
} from '../helpdesk-field-service/dispatch';

const scopeKey = 'dispatch-a';
const now = Date.parse('2028-02-28T23:59:59Z');
const ticket = { id: 'T2', subject: 'Inspect pump', dueUtc: '2028-02-29T00:00:00Z' };
const earlier = { id: 'T1', subject: 'Check valve', dueUtc: '2028-02-28T23:59:59.999Z' };
const later = { id: 'T3', subject: 'Test alarm', dueUtc: '2028-02-29T00:00:00.001Z' };
const slot: CalendarSlot = {
	id: 'first', technicianId: 'tech-1', technicianName: 'Lee', busy: false,
	startUtc: ticket.dueUtc, endUtc: '2028-02-29T00:30:00Z'
};
const backup: CalendarSlot = {
	...slot, id: 'backup', technicianId: 'tech-2', technicianName: 'Kim', startUtc: later.dueUtc
};
const snapshot: DispatchBoard = { scopeKey, tickets: [later, ticket, earlier], slots: [backup, slot] };
const select = () => screen.getByRole('button', { name: 'Select ticket T2' });
const firstVisit = () => screen.getByRole('button', { name: /^Preview visit Lee/ });
const retryVisit = () => screen.getByRole('button', { name: /^Preview visit Kim/ });
const status = () => screen.getByRole('status');

describe('Helpdesk SLA and field service preview (#1974)', () => {
	beforeEach(() => {
		vi.useFakeTimers({ toFake: ['Date', 'setInterval', 'clearInterval'] });
		vi.setSystemTime(now);
	});

	afterEach(() => {
		cleanup();
		vi.useRealTimers();
	});

	it('expires a pending visit at the deadline and retries one millisecond before the next start', async () => {
		const pending = Promise.withResolvers<void>();
		const onPreview = vi.fn<(visit: DispatchPreview) => Promise<void>>()
			.mockReturnValueOnce(pending.promise).mockResolvedValueOnce(undefined);
		render(HelpdeskFieldService, { enabled: true, scopeKey, snapshot, onPreview });
		expect(status()).toHaveTextContent('Overdue 0');
		await fireEvent.click(select());
		await fireEvent.click(firstVisit());
		expect(retryVisit()).toBeDisabled();

		await vi.advanceTimersByTimeAsync(1000);
		await tick();
		expect(status()).toHaveTextContent('Preparing the preview');
		expect(status()).toHaveTextContent('Overdue 1');
		const deadlines = within(screen.getByRole('region', { name: 'Helpdesk SLA deadlines' }));
		const [past, due, future] = deadlines.getAllByRole('listitem');
		expect(past).toHaveTextContent(/T1.*Overdue.*00:00:01/);
		expect(due).toHaveTextContent(/T2.*Due now.*00:00:00/);
		expect(future).toHaveTextContent(/T3.*Time left.*00:00:01/);

		pending.resolve();
		await pending.promise;
		await tick();
		expect(status()).toHaveTextContent('That slot has started.');
		expect(select()).toHaveAttribute('aria-pressed', 'true');
		expect(screen.queryByText('Preview')).toBeNull();
		expect(retryVisit()).toBeEnabled();
		await fireEvent.click(retryVisit());
		expect(onPreview.mock.calls).toStrictEqual([
			[{ ticketId: 'T2', slotId: 'first', technicianId: 'tech-1', startUtc: ticket.dueUtc, endUtc: slot.endUtc }],
			[{ ticketId: 'T2', slotId: 'backup', technicianId: 'tech-2', startUtc: later.dueUtc, endUtc: slot.endUtc }]
		]);
		expect(status()).toHaveTextContent('Visit preview ready for ticket T2');
		const calendar = within(screen.getByRole('region', { name: 'Field service calendar' }));
		const [expired, proposed] = calendar.getAllByRole('listitem');
		expect(expired).toHaveTextContent(/Lee.*Started/);
		expect(proposed).toHaveTextContent(/Kim.*T2.*Preview/);

		await vi.advanceTimersByTimeAsync(1000);
		await tick();
		expect(status()).toHaveTextContent('Overdue 3');
		expect(due).toHaveTextContent(/T2.*Overdue.*00:00:01.*Preview/);
		expect(past).toHaveTextContent(/Overdue.*00:00:02/);
		expect(screen.queryByText('Scheduled')).toBeNull();
	});

	it('drops a pending visit when a replacement board has an empty interval', async () => {
		const pending = Promise.withResolvers<void>();
		const onPreview = vi.fn(() => pending.promise);
		const { rerender } = render(HelpdeskFieldService, { enabled: true, scopeKey, snapshot, onPreview });
		await fireEvent.click(select());
		await fireEvent.click(firstVisit());
		expect(onPreview).toHaveBeenCalledTimes(1);
		const empty = { ...backup, endUtc: backup.startUtc };
		await rerender({ snapshot: { ...snapshot, slots: [slot, empty] } });
		expect(status()).toHaveTextContent('The schedule is unavailable.');
		expect(screen.queryByRole('region')).toBeNull();

		await rerender({ snapshot });
		await fireEvent.click(select());
		pending.resolve();
		await pending.promise;
		await tick();
		expect(status()).toHaveTextContent('Please choose a time for ticket T2');
		expect(firstVisit()).toBeEnabled();
		expect(screen.queryByText('Preview')).toBeNull();
	});
});

describe('Field service interval bounds (#1974)', () => {
	it.each(['busy', 'preview'])('blocks even a one-millisecond overlap with a %s visit', (kind) => {
		const visit = { ...slot, startUtc: '2028-02-29T00:10:00Z' };
		const before = { ...slot, id: 'before', endUtc: visit.startUtc };
		const after = { ...slot, id: 'after', startUtc: visit.endUtc, endUtc: '2028-02-29T01:00:00Z' };
		const otherTechnician = { ...backup, startUtc: visit.startUtc };
		const board = prepareBoard(scopeKey, {
			scopeKey, tickets: [ticket, later],
			slots: [
				kind === 'busy' ? { ...visit, busy: true } : visit,
				before, { ...before, id: 'ends-inside', endUtc: '2028-02-29T00:10:00.001Z' },
				after, { ...after, id: 'starts-inside', startUtc: '2028-02-29T00:29:59.999Z' },
				otherTechnician
			]
		});
		assert(board);
		let view = availability(board, []);
		if (kind === 'preview') {
			const proposal = validateDispatch(view, ticket.id, visit.id, now);
			assert(proposal);
			view = availability(board, [proposal]);
		}
		for (const id of ['ends-inside', visit.id, 'starts-inside']) {
			expect(validateDispatch(view, later.id, id, now)).toBeNull();
		}
		for (const candidate of [before, after, otherTechnician]) {
			expect(validateDispatch(view, later.id, candidate.id, now)).toStrictEqual({
				ticketId: later.id, slotId: candidate.id, technicianId: candidate.technicianId,
				startUtc: candidate.startUtc, endUtc: candidate.endUtc
			});
		}
	});
});
