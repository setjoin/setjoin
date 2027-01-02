// AttendancePanel.test.ts — Meet B2 Task 10, spec §9: host/cohost-only
// ended-meeting attendance, client-computed duration, CSV export.
import { describe, it, expect, vi, afterEach } from 'vitest';
import { render, screen, fireEvent } from '@testing-library/svelte/svelte5';
import AttendancePanel from './AttendancePanel.svelte';
import { formatDateTime } from '$lib/i18n';
import type { AttendanceRow } from '$lib/meet/api';

function row(over: Partial<AttendanceRow>): AttendanceRow {
	return {
		identity: 'u:1',
		displayName: 'Alice',
		role: 'host',
		isGuest: false,
		joinedAt: '2026-07-15T10:00:00Z',
		leftAt: '2026-07-15T10:30:00Z',
		...over,
	};
}

afterEach(() => vi.restoreAllMocks());

describe('AttendancePanel', () => {
	it('rows render name/joined/left via formatDateTime (not a raw ISO string)', () => {
		const r = row({});
		render(AttendancePanel, { attendance: [r] });
		expect(screen.getByText('Alice')).toBeTruthy();
		expect(screen.getByText(formatDateTime(r.joinedAt!))).toBeTruthy();
		expect(screen.getByText(formatDateTime(r.leftAt!))).toBeTruthy();
		expect(screen.queryByText(r.joinedAt!)).toBeNull();
	});

	it('duration is computed client-side from the two stamps', () => {
		render(AttendancePanel, { attendance: [row({ joinedAt: '2026-07-15T10:00:00Z', leftAt: '2026-07-15T10:30:00Z' })] });
		expect(screen.getByText('30m')).toBeTruthy();
	});

	it('duration renders — when joinedAt is null', () => {
		render(AttendancePanel, { attendance: [row({ joinedAt: null, leftAt: null })] });
		expect(screen.getAllByText('—').length).toBeGreaterThan(0);
	});

	it('leaves an ended session duration unknown in the table and CSV without a departure', async () => {
		vi.spyOn(Date, 'now').mockReturnValue(Date.parse('2026-07-16T10:00:00Z'));
		const create = vi.spyOn(URL, 'createObjectURL').mockReturnValue('blob:mock');
		vi.spyOn(URL, 'revokeObjectURL').mockImplementation(() => undefined);
		vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => undefined);
		render(AttendancePanel, { attendance: [row({ leftAt: null })] });
		expect(screen.getAllByRole('cell').at(-1)).toHaveTextContent('—');
		await fireEvent.click(screen.getByText('Export CSV'));
		const text = await (create.mock.calls[0][0] as Blob).text();
		expect(text.split('\n')[1]).toBe('Alice,host,false,2026-07-15T10:00:00Z,,—');
	});

	it('a guest row shows the guest Badge', () => {
		render(AttendancePanel, { attendance: [row({ identity: 'g:1', displayName: 'Gary Guest', isGuest: true })] });
		expect(screen.getByText('Guest')).toBeTruthy();
	});

	it('the export button produces a CSV Blob whose header row is name,role,guest,joined,left,duration', async () => {
		let capturedBlob: Blob | null = null;
		vi.spyOn(URL, 'createObjectURL').mockImplementation((b: Blob | MediaSource) => {
			capturedBlob = b as Blob;
			return 'blob:mock';
		});
		vi.spyOn(URL, 'revokeObjectURL').mockImplementation(() => undefined);
		render(AttendancePanel, { attendance: [row({})] });
		await fireEvent.click(screen.getByText('Export CSV'));
		expect(capturedBlob).toBeTruthy();
		const text = await (capturedBlob as unknown as Blob).text();
		expect(text.split('\n')[0]).toBe('name,role,guest,joined,left,duration');
	});

	it('quotes a bare carriage return in a name and doubles embedded quotes', async () => {
		const create = vi.spyOn(URL, 'createObjectURL').mockReturnValue('blob:mock');
		vi.spyOn(URL, 'revokeObjectURL').mockImplementation(() => undefined);
		vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => undefined);
		render(AttendancePanel, { attendance: [
			row({ displayName: 'A\rB' }),
			row({ identity: 'u:2', displayName: 'C, "D"' }),
		] });
		await fireEvent.click(screen.getByText('Export CSV'));
		const text = await (create.mock.calls[0][0] as Blob).text();
		expect(text.split('\n').slice(1)).toEqual([
			'"A\rB",host,false,2026-07-15T10:00:00Z,2026-07-15T10:30:00Z,30m',
			'"C, ""D""",host,false,2026-07-15T10:00:00Z,2026-07-15T10:30:00Z,30m',
		]);
	});

	it('exports formula-like guest names as text before CSV quoting', async () => {
		const create = vi.spyOn(URL, 'createObjectURL').mockReturnValue('blob:mock');
		vi.spyOn(URL, 'revokeObjectURL').mockImplementation(() => undefined);
		vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => undefined);
		const names = ['=1+1', ' +2', '-3', '\t@Lee', '=A, "B"', 'A+B'];
		render(AttendancePanel, { attendance: names.map((displayName, i) =>
			row({ identity: 'g:' + (i + 1), displayName, isGuest: true })) });
		await fireEvent.click(screen.getByText('Export CSV'));
		const text = await (create.mock.calls[0][0] as Blob).text();
		expect(text.split('\n').slice(1).map(line => line.split(',host,true,')[0])).toEqual([
			"'=1+1", "' +2", "'-3", "'\t@Lee", `"'=A, ""B"""`, 'A+B',
		]);
	});

	it('renders nothing when attendance is empty (the anti-oracle)', () => {
		const { container } = render(AttendancePanel, { attendance: [] });
		expect(container.textContent?.trim()).toBe('');
	});
});
