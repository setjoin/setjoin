import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent } from '@testing-library/svelte/svelte5';
import DirectoryMemberList from './DirectoryMemberList.svelte';
import type { DirectoryMember } from '$lib/stores/directory';

// Mock the directory store's network call.
const directoryMembers = vi.fn();
vi.mock('$lib/stores/directory', () => ({
	directoryMembers: (...args: unknown[]) => directoryMembers(...args)
}));

const getPresence = vi.fn();
vi.mock('$lib/chat/api', () => ({
	getPresence: (...args: unknown[]) => getPresence(...args)
}));

function member(over: Partial<DirectoryMember> = {}): DirectoryMember {
	return {
		id: '1',
		displayName: 'Alice Smith',
		email: 'alice@example.com',
		jobTitle: 'Engineer',
		department: 'Eng',
		phone: '',
		isManager: false,
		avatar: null,
		...over
	} as DirectoryMember;
}

describe('DirectoryMemberList', () => {
	beforeEach(() => {
		directoryMembers.mockReset();
		getPresence.mockReset();
		getPresence.mockResolvedValue({});
	});
	afterEach(() => {
		vi.clearAllMocks();
	});

	it('renders members returned by the store', async () => {
		directoryMembers.mockResolvedValue({ list: [member()], total: 1 });
		render(DirectoryMemberList, { props: { departmentId: 5 } });
		expect(await screen.findByText('Alice Smith')).toBeTruthy();
		expect(screen.getByText('alice@example.com')).toBeTruthy();
		// store called with the department id, offset 0, and the fixed page limit.
		expect(directoryMembers).toHaveBeenCalledWith(5, 0, 50);
	});

	it('marks managers with a Lucide Star icon (no emoji)', async () => {
		directoryMembers.mockResolvedValue({ list: [member({ isManager: true })], total: 1 });
		const { container } = render(DirectoryMemberList, { props: { departmentId: 5 } });
		await screen.findByText('Alice Smith');
		const badge = container.querySelector('.manager-badge');
		expect(badge).not.toBeNull();
		// The badge renders a Lucide svg, not the ⭐ emoji glyph.
		expect(badge!.querySelector('svg')).not.toBeNull();
		expect(badge!.textContent).not.toContain('⭐');
		expect(badge!.getAttribute('title')).toBe('Manager');
	});

	it('renders a person\'s full address set (primary + aliases + UPN) — ARCH-004', async () => {
		directoryMembers.mockResolvedValue({
			list: [
				member({
					email: 'alice@example.com',
					addresses: [
						{ email: 'alice@example.com', type: 'primary', isPrimary: true },
						{ email: 'a.smith@example.com', type: 'alias', isPrimary: false },
						{ email: 'alice@subsidiary.example', type: 'alias', isPrimary: false },
						{ email: 'asmith@corp.local', type: 'upn', isPrimary: false }
					]
				})
			],
			total: 1
		});
		const { container } = render(DirectoryMemberList, { props: { departmentId: 5 } });
		await screen.findByText('Alice Smith');

		// Every address in the set is rendered as a mailto link, including aliases + UPN.
		const mailtos = Array.from(container.querySelectorAll('a[href^="mailto:"]')).map(
			(a) => a.getAttribute('href')
		);
		expect(mailtos).toContain('mailto:alice@example.com');
		expect(mailtos).toContain('mailto:a.smith@example.com');
		expect(mailtos).toContain('mailto:alice@subsidiary.example');
		expect(mailtos).toContain('mailto:asmith@corp.local');

		// The secondary addresses live in the multi-address list with kind labels.
		const extras = container.querySelector('.member-addresses');
		expect(extras).not.toBeNull();
		expect(extras!.textContent).toContain('a.smith@example.com');
		expect(extras!.textContent).toContain('asmith@corp.local');
		// Alias rows are tagged "Alias"; the UPN row is tagged "UPN".
		const kinds = Array.from(extras!.querySelectorAll('.address-kind')).map((s) => s.textContent);
		expect(kinds).toContain('Alias');
		expect(kinds).toContain('UPN');
		// The primary address is NOT duplicated inside the secondary list.
		expect(extras!.textContent).not.toContain('alice@example.com');
	});

	it('renders only the primary when a person has a single address', async () => {
		directoryMembers.mockResolvedValue({
			list: [
				member({
					email: 'bob@example.com',
					addresses: [{ email: 'bob@example.com', type: 'primary', isPrimary: true }]
				})
			],
			total: 1
		});
		const { container } = render(DirectoryMemberList, { props: { departmentId: 5 } });
		await screen.findByText('Alice Smith');
		expect(screen.getByText('bob@example.com')).toBeTruthy();
		// No secondary-address list when there is nothing beyond the primary.
		expect(container.querySelector('.member-addresses')).toBeNull();
	});

	it('falls back to the bare email when no address set is present (legacy payload)', async () => {
		directoryMembers.mockResolvedValue({
			list: [member({ email: 'legacy@example.com', addresses: undefined })],
			total: 1
		});
		const { container } = render(DirectoryMemberList, { props: { departmentId: 5 } });
		await screen.findByText('Alice Smith');
		const link = container.querySelector('.member-contact a');
		expect(link?.getAttribute('href')).toBe('mailto:legacy@example.com');
		expect(container.querySelector('.member-addresses')).toBeNull();
	});

	it('shows the empty state when the department has no members', async () => {
		directoryMembers.mockResolvedValue({ list: [], total: 0 });
		render(DirectoryMemberList, { props: { departmentId: 5 } });
		expect(await screen.findByText('No members in this department.')).toBeTruthy();
	});

	it('does not load when departmentId is 0 (no department selected)', async () => {
		render(DirectoryMemberList, { props: { departmentId: 0 } });
		await Promise.resolve();
		expect(directoryMembers).not.toHaveBeenCalled();
		expect(screen.getByText(/Choose a department/i)).toBeVisible();
		expect(screen.queryByText('No members in this department.')).toBeNull();
	});

	it('retries the same failed page without treating a failed read as an empty department', async () => {
		directoryMembers
			.mockResolvedValueOnce({ list: [member()], total: 51, offset: 0 })
			.mockRejectedValueOnce(new Error('unavailable'))
			.mockResolvedValueOnce({ list: [member({ id: '51', displayName: 'Last member' })], total: 51, offset: 50 });
		render(DirectoryMemberList, { props: { departmentId: 9 } });
		await fireEvent.click(await screen.findByRole('button', { name: 'Next page' }));
		expect(await screen.findByRole('alert')).toHaveTextContent(/load members/i);
		expect(screen.queryByText('No members in this department.')).toBeNull();
		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		expect(await screen.findByText('Last member')).toBeVisible();
		expect(screen.getByText('51–51 of 51')).toBeVisible();
		expect(directoryMembers.mock.calls).toEqual([[9, 0, 50], [9, 50, 50], [9, 50, 50]]);
	});

	it('drops stale success and failure when the user changes or clears the department', async () => {
		const slow = Promise.withResolvers<{ list: DirectoryMember[]; total: number }>();
		const late = Promise.withResolvers<never>();
		directoryMembers.mockReturnValueOnce(slow.promise)
			.mockResolvedValueOnce({ list: [member({ id: '7', displayName: 'Sales member' })], total: 1 })
			.mockReturnValueOnce(late.promise);
		const { rerender } = render(DirectoryMemberList, { props: { departmentId: 1 } });
		await rerender({ departmentId: 2 });
		expect(await screen.findByText('Sales member')).toBeVisible();
		slow.resolve({ list: [member()], total: 1 });
		await slow.promise;
		expect(screen.queryByText('Alice Smith')).toBeNull();
		await rerender({ departmentId: 3 });
		await rerender({ departmentId: 0 });
		late.reject(new Error('previous department'));
		await Promise.allSettled([late.promise]);
		expect(await screen.findByText(/Choose a department/i)).toBeVisible();
		expect(screen.queryByText('Sales member')).toBeNull();
		expect(screen.queryByRole('alert')).toBeNull();
		expect(directoryMembers.mock.calls).toEqual([[1, 0, 50], [2, 0, 50], [3, 0, 50]]);
	});

	it('paginates via the M1 Pagination range when total exceeds the page size', async () => {
		directoryMembers.mockResolvedValue({
			list: Array.from({ length: 50 }, (_, i) => member({ id: String(i), displayName: `User ${i}` })),
			total: 120
		});
		const { container } = render(DirectoryMemberList, { props: { departmentId: 9 } });
		await screen.findByText('User 0');
		// M1 Pagination shows an en-dash range label.
		const range = container.querySelector('.sj-pagination__range');
		expect(range).not.toBeNull();
		expect(range!.textContent).toContain('1–50 of 120');

		// Next page maps page 2 -> offset 50.
		directoryMembers.mockClear();
		directoryMembers.mockResolvedValue({
			list: [member({ id: 'x', displayName: 'Page Two' })],
			total: 120
		});
		const next = container.querySelector('[aria-label="Next page"]') as HTMLButtonElement;
		await fireEvent.click(next);
		await screen.findByText('Page Two');
		expect(directoryMembers).toHaveBeenCalledWith(9, 50, 50);
	});

	it('renders intra-org local presence badges on DirectoryMemberList avatars and omits them for external/federated members', async () => {
		directoryMembers.mockResolvedValue({
			list: [
				member({ id: '1', displayName: 'Alice Smith', presence: 'available' }),
				member({ id: '2', displayName: 'Bob Busy' }),
				member({ id: '3', displayName: 'Ext Guest', email: 'guest@partner.test', presence: 'available', external: true }),
				member({ id: '4', displayName: 'Fed Peer', email: 'peer@other.org', presence: 'busy', federated: true }),
			],
			total: 4
		});
		const { container } = render(DirectoryMemberList, {
			props: { departmentId: 5, presenceByMemberId: { '2': 'dnd' } }
		});
		await screen.findByText('Alice Smith');

		expect(container.querySelector('[data-presence="available"]')).not.toBeNull();
		expect(container.querySelector('[data-presence="dnd"]')).not.toBeNull();
		expect(screen.getByRole('img', { name: 'Alice Smith, Available' })).toBeTruthy();
		expect(screen.getByRole('img', { name: 'Bob Busy, Do not disturb' })).toBeTruthy();

		// Only the 2 intra-org members have presence badges; external and federated have ZERO.
		expect(container.querySelectorAll('[data-presence]')).toHaveLength(2);
		expect(container.querySelectorAll('.avatar__presence')).toHaveLength(2);
	});

	it('looks up best-effort local presence via getPresence for numeric intra-org IDs, omits external/federated, and survives failures silently', async () => {
		directoryMembers.mockResolvedValue({
			list: [
				member({ id: '10', displayName: 'Alice Intra' }),
				member({ id: '11', displayName: 'Bob Offline' }),
				member({ id: '12', displayName: 'Ext Guest', email: 'ext@partner.test', external: true }),
				member({ id: '13', displayName: 'Fed Peer', email: 'fed@other.org', federated: true }),
				member({ id: 'non-numeric', displayName: 'Non Numeric' }),
			],
			total: 5
		});
		getPresence.mockResolvedValue({ '10': true, '11': false });

		const { container } = render(DirectoryMemberList, { props: { departmentId: 5 } });
		await screen.findByText('Alice Intra');

		await vi.waitFor(() => {
			expect(getPresence).toHaveBeenCalledWith([10, 11]);
			expect(container.querySelector('[data-presence="available"]')).not.toBeNull();
			expect(container.querySelector('[data-presence="offline"]')).not.toBeNull();
		});
		expect(screen.getByRole('img', { name: 'Alice Intra, Available' })).toBeTruthy();
		expect(screen.getByRole('img', { name: 'Bob Offline, Offline' })).toBeTruthy();
		expect(container.querySelectorAll('[data-presence]')).toHaveLength(2);

		// Offline / rejected getPresence fails silently without breaking member list
		getPresence.mockReset();
		getPresence.mockRejectedValueOnce(new Error('presence unavailable'));
		directoryMembers.mockResolvedValue({
			list: [member({ id: '21', displayName: 'Carol Resilient' })],
			total: 1
		});
		const resilient = render(DirectoryMemberList, { props: { departmentId: 6 } });
		expect(await resilient.findByText('Carol Resilient')).toBeTruthy();
	});
});
