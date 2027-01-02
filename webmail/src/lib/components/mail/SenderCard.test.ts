import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, fireEvent } from '@testing-library/svelte/svelte5';
import SenderCard from './SenderCard.svelte';

// Mock the JMAP client + contacts store the card looks the sender up through,
// plus the VIP-senders store (own network calls, covered by vipSenders' own tests).
const mocks = vi.hoisted(() => ({
	contactQuery: vi.fn(),
	contactGet: vi.fn(),
	galSearch: vi.fn(),
	createContact: vi.fn(),
	vipLoad: vi.fn(),
	vipSet: vi.fn(),
	vipIsVip: vi.fn(),
}));

vi.mock('$lib/jmap/client', () => ({
	contactQuery: mocks.contactQuery,
	contactGet: mocks.contactGet,
	galSearch: mocks.galSearch,
}));
vi.mock('$lib/stores/contacts', () => ({
	createContact: mocks.createContact,
}));
vi.mock('$lib/stores/vipSenders.svelte', () => ({
	vipSenders: {
		loaded: true,
		load: mocks.vipLoad,
		set: mocks.vipSet,
		isVip: mocks.vipIsVip,
	},
}));

beforeEach(() => {
	vi.clearAllMocks();
	mocks.contactQuery.mockResolvedValue({ ids: [] });
	mocks.contactGet.mockResolvedValue([]);
	mocks.galSearch.mockResolvedValue([]);
	mocks.createContact.mockResolvedValue('new-id');
	mocks.vipLoad.mockResolvedValue(undefined);
	mocks.vipSet.mockResolvedValue(undefined);
	mocks.vipIsVip.mockReturnValue(false);
});

describe('SenderCard', () => {
	it('renders the looked-up personal contact and hides the add button', async () => {
		mocks.contactQuery.mockResolvedValue({ ids: ['c1'] });
		mocks.contactGet.mockResolvedValue([
			{ id: 'c1', displayName: 'Bob Boss', company: 'ACME', jobTitle: 'CTO', emails: [{ type: 'work', address: 'bob@acme.com' }] },
		]);

		const { container, getByLabelText } = render(SenderCard, { name: 'Bob', email: 'bob@acme.com' });
		await fireEvent.click(getByLabelText('Sender details'));

		await vi.waitFor(() => expect(container.textContent).toContain('Bob Boss'));
		expect(container.textContent).toContain('ACME');
		expect(container.textContent).toContain('CTO');
		expect(mocks.galSearch).not.toHaveBeenCalled(); // exact personal match → no GAL fallback
		expect(container.textContent).not.toContain('Add to contacts');
	});

	it('exact-matches the lowercased email (substring query must not false-dedup)', async () => {
		// contactQuery is a substring ILIKE — a non-exact hit must be rejected, so the
		// card falls through to GAL.
		mocks.contactQuery.mockResolvedValue({ ids: ['c9'] });
		mocks.contactGet.mockResolvedValue([
			{ id: 'c9', displayName: 'Bobby Other', emails: [{ type: 'work', address: 'bobby@acme.com' }] },
		]);
		mocks.galSearch.mockResolvedValue([{ id: 'g1', displayName: 'GAL Bob', email: 'bob@acme.com' }]);

		const { container, getByLabelText } = render(SenderCard, { name: 'Bob', email: 'bob@acme.com' });
		await fireEvent.click(getByLabelText('Sender details'));

		await vi.waitFor(() => expect(container.textContent).toContain('GAL Bob'));
		expect(mocks.galSearch).toHaveBeenCalledWith('bob@acme.com');
		// GAL hit is not a personal contact → the add button is offered.
		expect(container.textContent).toContain('Add to contacts');
	});

	it('does not attribute a partial directory hit to the sender', async () => {
		mocks.galSearch.mockResolvedValue([
			{ id: 'g1', email: 'rob@example.test', displayName: 'Other Person', company: 'Unrelated' },
		]);
		const view = render(SenderCard, { name: 'Original sender', email: 'ob@example.test' });
		await fireEvent.click(view.getByLabelText('Sender details'));
		await view.findByText('Add to contacts');
		expect(mocks.galSearch).toHaveBeenCalledWith('ob@example.test');
		expect(view.getByText('Original sender')).toBeInTheDocument();
		expect(view.container.textContent).not.toMatch(/Other Person|Unrelated/);
	});

	it('dismisses sender details on Escape without forwarding it to the reading pane', async () => {
		const view = render(SenderCard, { name: 'Sender', email: 'sender@example.test' });
		const trigger = view.getByRole('button', { name: 'Sender details' });
		await fireEvent.click(trigger);
		const vip = view.getByRole('button', { name: 'Mark as VIP' });
		vip.focus();
		await fireEvent.keyDown(vip, { key: 'Escape', isComposing: true });
		await fireEvent.keyDown(vip, { key: 'Escape', keyCode: 229 });
		const consumed = new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true });
		consumed.preventDefault();
		vip.dispatchEvent(consumed);
		expect(view.getByRole('dialog')).toBeInTheDocument();
		const parentKey = vi.fn();
		view.container.addEventListener('keydown', parentKey);
		await fireEvent.keyDown(vip, { key: 'Escape' });
		expect(parentKey).not.toHaveBeenCalled();
		expect(view.queryByRole('dialog')).toBeNull();
		expect(trigger).toHaveFocus();
	});

	it('retires contact details and looks up the new address when the sender changes', async () => {
		mocks.galSearch.mockResolvedValueOnce([{ email: 'a@example.test', displayName: 'First Person' }]);
		const view = render(SenderCard, { name: 'A', email: 'a@example.test' });
		await fireEvent.click(view.getByLabelText('Sender details'));
		await view.findByText('First Person');
		await view.rerender({ name: 'B', email: 'b@example.test' });
		expect(view.queryByRole('dialog')).toBeNull();
		await fireEvent.click(view.getByLabelText('Sender details'));
		await view.findByText('Add to contacts');
		expect(mocks.galSearch).toHaveBeenLastCalledWith('b@example.test');
		expect(view.queryByText('First Person')).toBeNull();
	});

	it('stops a pending lookup when the card is removed', async () => {
		const late = Promise.withResolvers<{ ids: string[] }>();
		mocks.contactQuery.mockReturnValueOnce(late.promise);
		const view = render(SenderCard, { name: 'Sender', email: 'sender@example.test' });
		await fireEvent.click(view.getByLabelText('Sender details'));
		expect(mocks.contactQuery).toHaveBeenCalledOnce();
		view.unmount();
		late.resolve({ ids: ['c1'] });
		await late.promise;
		expect(mocks.contactGet).not.toHaveBeenCalled();
		expect(mocks.galSearch).not.toHaveBeenCalled();
	});

	it('disables address-based actions for a message without a sender address', async () => {
		const view = render(SenderCard, { name: 'Unknown', email: '' });
		await fireEvent.click(view.getByLabelText('Sender details'));
		expect(view.queryByText('Add to contacts')).toBeNull();
		expect(view.getByLabelText('Mark as VIP')).toBeDisabled();
		expect(mocks.contactQuery).not.toHaveBeenCalled();
	});

	it('add-to-contacts calls createContact with the sender email (address, not value)', async () => {
		const { getByLabelText, getByText } = render(SenderCard, { name: 'New Person', email: 'new@x.com' });
		await fireEvent.click(getByLabelText('Sender details'));

		await vi.waitFor(() => expect(getByText('Add to contacts')).toBeTruthy());
		await fireEvent.click(getByText('Add to contacts'));

		expect(mocks.createContact).toHaveBeenCalledWith({
			displayName: 'New Person',
			emails: [{ type: 'other', address: 'new@x.com' }],
		});
	});

	it('toggles VIP membership via the star button', async () => {
		const { getByLabelText } = render(SenderCard, { name: 'Bob', email: 'Bob@Acme.com' });
		await fireEvent.click(getByLabelText('Sender details'));

		await fireEvent.click(getByLabelText('Mark as VIP'));
		expect(mocks.vipSet).toHaveBeenCalledWith('Bob@Acme.com', true);
	});

	it('structurally omits local presence badge DOM on email sender cards (even when opened)', async () => {
		const { container, getByLabelText } = render(SenderCard, {
			name: 'External Sender',
			email: 'sender@external.example',
			external: true,
		});
		expect(container.querySelector('[data-presence]')).toBeNull();
		expect(container.querySelector('.avatar__presence')).toBeNull();

		await fireEvent.click(getByLabelText('Sender details'));
		expect(container.querySelector('[data-presence]')).toBeNull();
		expect(container.querySelector('.avatar__presence')).toBeNull();
	});
});
