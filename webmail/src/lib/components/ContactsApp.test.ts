import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, fireEvent, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import ContactsApp from './ContactsApp.svelte';
import { uploadBlob } from '$lib/jmap/client';
import { directoryMembers, directoryTree, setDirectoryAccountId } from '$lib/stores/directory';
import { addressBooks, contacts, createContact, updateContact, deleteContact, galResults, isGAL, loadContacts, findDuplicates, duplicates, duplicateContacts, merge, selectedAddressBookId } from '$lib/stores/contacts';
import { contactGroups, deleteGroup, expandGroup, loadGroups } from '$lib/stores/contactGroups';
import { setLocale } from '$lib/i18n';
import type { ContactCard } from '$lib/types/jmap';

function mockStore<T>(initial: T) {
	let val = initial;
	const subs = new Set<(v: T) => void>();
	return {
		subscribe: vi.fn((cb: (v: T) => void) => { subs.add(cb); cb(val); return () => subs.delete(cb); }),
		set: vi.fn((v: T) => { val = v; for (const cb of subs) cb(v); }),
		update: vi.fn((change: (v: T) => T) => {
			val = change(val);
			for (const cb of subs) cb(val);
		}),
	};
}

vi.mock('$lib/stores/contacts', () => ({
	addressBooks: mockStore([]),
	contacts: mockStore([]),
	selectedAddressBookId: mockStore(null),
	galResults: mockStore([]),
	viewMode: mockStore('list'),
	searchText: mockStore(''),
	isGAL: mockStore(false),
	duplicates: mockStore([{ email: 'a@x.test', contactIds: ['1', '2'] }]),
	duplicateContacts: mockStore({
		'1': { id: '1', displayName: 'Ann A', jobTitle: 'Eng', emails: [{ type: 'work', address: 'a@x.test' }] },
		'2': { id: '2', displayName: 'Ann', emails: [{ type: 'home', address: 'a@x.test' }] }
	}),
	loadAddressBooks: vi.fn(),
	loadContacts: vi.fn(),
	searchGAL: vi.fn(),
	createContact: vi.fn(),
	updateContact: vi.fn(),
	deleteContact: vi.fn(),
	findDuplicates: vi.fn().mockResolvedValue(undefined),
	merge: vi.fn().mockResolvedValue(undefined),
}));

vi.mock('$lib/stores/directory', () => ({
	setDirectoryAccountId: vi.fn(),
	directoryTree: vi.fn().mockResolvedValue([]),
	directoryMembers: vi.fn(),
}));

vi.mock('$lib/stores/contactGroups', () => ({
	contactGroups: mockStore([{ id: '1', name: 'Marketing', memberCount: 2, members: [] }]),
	loadGroups: vi.fn().mockResolvedValue(undefined),
	deleteGroup: vi.fn().mockResolvedValue(undefined),
	expandGroup: vi.fn().mockResolvedValue([]),
}));

vi.mock('$lib/jmap/client', () => ({
	loadSession: vi.fn(),
	uploadBlob: vi.fn(),
}));

vi.mock('$app/navigation', () => ({
	goto: vi.fn(),
}));

describe('ContactsApp', () => {
	beforeEach(() => {
		vi.clearAllMocks();
	});

	afterEach(() => {
		localStorage.removeItem('directoryMode');
		selectedAddressBookId.set(null);
		isGAL.set(false);
		contacts.set([]);
		addressBooks.set([]);
		setLocale('en');
	});

	it('renders the pim-shell root element', () => {
		const { container } = render(ContactsApp);
		const root = container.querySelector('[data-pim-shell]');
		expect(root).toBeTruthy();
	});

	it('renders the pim topbar title "Contacts"', () => {
		const { container } = render(ContactsApp);
		const title = container.querySelector('.pim-topbar__title');
		expect(title).toBeTruthy();
		expect(title!.textContent).toBe('Contacts');
	});

	it('directory search filters the directory tree (dirSearch is wired)', async () => {
		vi.mocked(directoryTree).mockResolvedValueOnce([
			{ id: '1', name: 'Engineering', parentId: null, memberCount: 0 } as never,
			{ id: '2', name: 'Marketing', parentId: null, memberCount: 0 } as never,
		]);
		const { container } = render(ContactsApp);

		// Both departments visible after the directory loads.
		await waitFor(() => {
			expect(container.textContent).toContain('Engineering');
			expect(container.textContent).toContain('Marketing');
		});

		// Typing into the directory search filters the tree to matches only.
		const dirInput = container.querySelector('.dir-search-bar input') as HTMLInputElement;
		expect(dirInput).toBeTruthy();
		await fireEvent.input(dirInput, { target: { value: 'eng' } });

		await waitFor(() => {
			expect(container.textContent).toContain('Engineering');
			expect(container.textContent).not.toContain('Marketing');
		});
	});

	it('never looks up members using a partial department id', async () => {
		vi.mocked(directoryTree).mockResolvedValueOnce([
			{ id: '7x', name: 'Invalid department', parentId: null, memberCount: 1 } as never,
			{ id: '8', name: 'Valid department', parentId: null, memberCount: 0 } as never
		]);
		render(ContactsApp);
		await screen.findByText('Valid department');
		expect(screen.queryByRole('button', { name: /Invalid department/ })).toBeNull();
		expect(directoryMembers).not.toHaveBeenCalled();
	});

	describe('contact photo previews', () => {
		const create = vi.fn();
		const revoke = vi.fn();
		beforeEach(() => {
			localStorage.setItem('directoryMode', 'false');
			vi.stubGlobal('URL', class extends URL {
				static createObjectURL = create;
				static revokeObjectURL = revoke;
			});
		});
		afterEach(() => {
			vi.unstubAllGlobals();
			localStorage.removeItem('directoryMode');
		});

		it.each(['older', { blobId: 'older' }])('keeps a rejected draft open, omits an unchanged photo and closes on retry (%j)', async (avatar) => {
			contacts.set([{ id: '4', displayName: 'Dara', avatar }]);
			vi.mocked(updateContact).mockRejectedValueOnce(new Error('Save failed')).mockResolvedValueOnce(undefined);
			const { getByText, getByRole, findByRole, queryByRole, getByLabelText } = render(ContactsApp);
			await fireEvent.click(getByText('Dara'));
			await fireEvent.click(getByRole('button', { name: 'Edit' }));
			const name = getByLabelText(/Display Name/);
			await fireEvent.input(name, { target: { value: 'Dara Liu' } });
			await fireEvent.click(getByRole('button', { name: 'Save' }));
			const alert = await findByRole('alert');
			expect(getByRole('dialog')).toContainElement(alert);
			expect(alert).toHaveTextContent('Save failed');
			expect(name).toHaveValue('Dara Liu');
			expect(vi.mocked(updateContact).mock.lastCall?.[1]).not.toHaveProperty('avatar');
			await fireEvent.click(getByRole('button', { name: 'Save' }));
			await waitFor(() => expect(queryByRole('dialog')).toBeNull());
			expect(updateContact).toHaveBeenLastCalledWith('4', expect.objectContaining({ displayName: 'Dara Liu' }));
			contacts.set([]);
		});

		it('shows a rejected deletion inside the details dialog', async () => {
			contacts.set([{ id: '5', displayName: 'Ida' }]);
			vi.mocked(deleteContact).mockRejectedValueOnce(new Error('Delete failed'));
			const { getByText, getByRole, findByRole } = render(ContactsApp);
			await fireEvent.click(getByText('Ida'));
			await fireEvent.click(getByRole('button', { name: 'Delete' }));
			expect(deleteContact).not.toHaveBeenCalled();
			const review = getByRole('dialog', { name: 'Delete contact' });
			expect(review).toHaveTextContent('Ida');
			await fireEvent.click(within(review).getByRole('button', { name: 'Delete contact' }));
			const alert = await findByRole('alert');
			expect(getByRole('dialog', { name: 'Delete contact' })).toContainElement(alert);
			expect(alert).toHaveTextContent('Delete failed');
			contacts.set([]);
		});

		it('previews the selected file locally and releases it when replaced, cancelled or unmounted', async () => {
			const { getByRole, getByLabelText, findByRole, unmount } = render(ContactsApp);
			const choose = async (name: string) => {
				const file = new File([name], name, { type: 'image/png' });
				create.mockReturnValueOnce(`blob:${name}`);
				vi.mocked(uploadBlob).mockResolvedValueOnce({ blobId: 'uploaded', size: file.size });
				await fireEvent.change(getByLabelText('Photo'), { target: { files: [file] } });
				expect(await findByRole('img', { name: 'preview' })).toHaveAttribute('src', `blob:${name}`);
				expect(create).toHaveBeenLastCalledWith(file);
			};

			await fireEvent.click(getByRole('button', { name: 'New contact' }));
			await choose('first.png');
			await choose('second.png');
			expect(revoke).toHaveBeenCalledWith('blob:first.png');
			await fireEvent.click(getByRole('button', { name: 'Cancel' }));
			expect(revoke).not.toHaveBeenCalledWith('blob:second.png');
			await fireEvent.click(getByRole('button', { name: 'Discard changes' }));
			expect(revoke).toHaveBeenCalledWith('blob:second.png');
			await fireEvent.click(getByRole('button', { name: 'New contact' }));
			await choose('third.png');
			unmount();
			expect(revoke).toHaveBeenCalledWith('blob:third.png');
			expect(revoke).toHaveBeenCalledTimes(3);
		});

		it('blocks saving an in-flight upload and discards its result if the dialog was cancelled', async () => {
			let finish!: (value: { blobId: string; size: number }) => void;
			const upload = new Promise<{ blobId: string; size: number }>((resolve) => { finish = resolve; });
			vi.mocked(uploadBlob).mockReturnValueOnce(upload);
			const { getByRole, getByLabelText, queryByRole } = render(ContactsApp);
			await fireEvent.click(getByRole('button', { name: 'New contact' }));
			const file = new File(['test'], 'late.png', { type: 'image/png' });
			await fireEvent.change(getByLabelText('Photo'), { target: { files: [file] } });
			expect(getByRole('button', { name: 'Create' })).toBeDisabled();
			await fireEvent.click(getByRole('button', { name: 'Cancel' }));
			expect(getByRole('dialog', { name: 'Discard changes?' })).toHaveTextContent(/upload/i);
			await fireEvent.click(getByRole('button', { name: 'Discard changes' }));
			await fireEvent.click(getByRole('button', { name: 'New contact' }));
			expect(getByLabelText('Photo')).toBeEnabled();
			finish({ blobId: 'late', size: file.size });
			await upload;
			expect(create).not.toHaveBeenCalled();
			expect(queryByRole('img', { name: 'preview' })).toBeNull();
		});
	});

	describe('contact editing and scope', () => {
		beforeEach(() => {
			localStorage.setItem('directoryMode', 'false');
			addressBooks.set([{ id: '42', name: 'Personal' }]);
			selectedAddressBookId.set('42');
		});

		it('keeps an open edit without sending an update if synchronization already removed the contact', async () => {
			contacts.set([{ id: '78', displayName: 'Alex Example', addressbookId: '42' }]);
			render(ContactsApp);
			await fireEvent.click(await screen.findByText('Alex Example'));
			await fireEvent.click(await screen.findByRole('button', { name: 'Edit' }));
			const editor = within(screen.getByRole('dialog', { name: 'Edit contact' }));
			const field = editor.getByLabelText('Display Name');
			await fireEvent.input(field, { target: { value: 'Pending edit' } });
			contacts.set([]);
			await tick();
			await fireEvent.click(editor.getByRole('button', { name: 'Save' }));
			expect(await editor.findByRole('alert')).toHaveTextContent(/changed|review/i);
			expect(field).toHaveValue('Pending edit');
			expect(updateContact).not.toHaveBeenCalled();
		});

		it('labels every repeated field, focuses the first invalid value and preserves the other rows', async () => {
			render(ContactsApp);
			await fireEvent.click(await screen.findByRole('button', { name: 'New contact' }));
			const editor = within(screen.getByRole('dialog'));
			await fireEvent.input(editor.getByLabelText('Display Name'), { target: { value: 'Alex' } });
			await fireEvent.click(editor.getByRole('button', { name: 'Add email' }));
			await fireEvent.click(editor.getByRole('button', { name: 'Add phone' }));
			const email = editor.getByLabelText('Email 1');
			const phone = editor.getByLabelText('Phone 2');
			expect(editor.getByLabelText('Email type 2')).toBeVisible();
			expect(editor.getByLabelText('Phone type 1')).toBeVisible();
			await fireEvent.input(email, { target: { value: 'missing-domain' } });
			await fireEvent.input(editor.getByLabelText('Email 2'), { target: { value: 'keep@example.test' } });
			await fireEvent.input(editor.getByLabelText('Phone 1'), { target: { value: '    ' } });
			await fireEvent.input(phone, { target: { value: '8'.repeat(33) } });
			await fireEvent.click(editor.getByRole('button', { name: 'Create' }));
			await waitFor(() => expect(email).toHaveFocus());
			expect(email).toHaveAttribute('aria-invalid', 'true');
			expect(email).toHaveAccessibleDescription(/email/i);
			expect(phone).toHaveAttribute('aria-invalid', 'true');
			expect(phone).toHaveAccessibleDescription(/32/);
			expect(createContact).not.toHaveBeenCalled();
			await fireEvent.input(email, { target: { value: 'valid@example.test' } });
			await fireEvent.input(phone, { target: { value: ' 123 ' } });
			await fireEvent.click(editor.getByRole('button', { name: 'Create' }));
			expect(createContact).toHaveBeenCalledWith(expect.objectContaining({
				emails: [expect.objectContaining({ address: 'valid@example.test' }), expect.objectContaining({ address: 'keep@example.test' })],
				phones: [expect.objectContaining({ number: '123' })]
			}));
		});

		it('keeps dirty edits through Escape, backdrop and close while a clean editor closes immediately', async () => {
			render(ContactsApp);
			const create = await screen.findByRole('button', { name: 'New contact' });
			await fireEvent.click(create);
			await fireEvent.keyDown(document, { key: 'Escape' });
			expect(screen.queryByRole('dialog')).toBeNull();
			await fireEvent.click(create);
			const editor = screen.getByRole('dialog', { name: 'New contact' });
			const name = within(editor).getByLabelText('Display Name');
			await fireEvent.input(name, { target: { value: 'Unsaved' } });
			name.focus();
			await fireEvent.keyDown(document, { key: 'Escape' });
			expect(screen.getByRole('dialog', { name: 'Discard changes?' })).toBeVisible();
			await fireEvent.keyDown(document, { key: 'Escape' });
			expect(name).toHaveFocus();
			expect(name).toHaveValue('Unsaved');
			await fireEvent.mouseDown(editor.parentElement!);
			await fireEvent.click(screen.getByRole('button', { name: 'Keep editing' }));
			expect(name).toHaveValue('Unsaved');
			await fireEvent.click(within(editor).getByRole('button', { name: 'Close' }));
			await fireEvent.click(screen.getByRole('button', { name: 'Discard changes' }));
			expect(screen.queryByRole('dialog')).toBeNull();
			expect(createContact).not.toHaveBeenCalled();
		});

		it('offers contact tools, the expanded global address list name, and a route back from the directory', async () => {
			render(ContactsApp);
			expect(screen.getByRole('button', { name: 'Global address list' })).toBeVisible();
			for (const name of ['New contact', 'Import CSV', 'Export CSV', 'Export vCard', 'Find duplicates']) {
				expect(screen.getByRole('button', { name })).toBeVisible();
			}
			await fireEvent.click(screen.getByRole('button', { name: 'Directory' }));
			expect(await screen.findByText('No departments available.')).toBeVisible();
			expect(setDirectoryAccountId).toHaveBeenCalledWith('-1');
			expect(directoryMembers).not.toHaveBeenCalled();
			await fireEvent.click(screen.getByRole('button', { name: 'Contacts' }));
			expect(screen.getByRole('button', { name: 'New contact' })).toBeVisible();
		});

		it('keeps the contact editor usable when switching the displayed language', async () => {
			render(ContactsApp);
			await fireEvent.click(screen.getByRole('button', { name: 'New contact' }));
			await fireEvent.input(screen.getByLabelText('Display Name'), { target: { value: 'Draft' } });
			setLocale('zh');
			await tick();
			expect(screen.getByRole('dialog', { name: '新建联系人' })).toBeVisible();
			expect(screen.getByLabelText('显示名称')).toHaveValue('Draft');
			setLocale('de');
			await tick();
			expect(screen.getByRole('dialog', { name: 'Neuer Kontakt' })).toBeVisible();
			expect(screen.getByLabelText('Anzeigename')).toHaveValue('Draft');
		});

		it('does not expose personal edits, deletion or forwarding for an expanded group recipient', async () => {
			vi.mocked(expandGroup).mockResolvedValueOnce([{ name: 'Recipient', email: 'member@example.test' }]);
			render(ContactsApp);
			await fireEvent.click(screen.getByRole('button', { name: 'Global address list' }));
			expect(screen.getByRole('button', { name: 'Global address list' })).toHaveAttribute('aria-pressed', 'true');
			await fireEvent.click(await screen.findByText('Marketing'));
			await fireEvent.click(await screen.findByText('Recipient'));
			const detail = within(screen.getByRole('dialog'));
			expect(detail.queryByRole('button', { name: /Edit|Delete|Forward as vCard/ })).toBeNull();
			expect(detail.queryByRole('button', { name: 'Add to Contacts' })).toBeNull();
			expect(createContact).not.toHaveBeenCalled();
			expect(updateContact).not.toHaveBeenCalled();
			expect(deleteContact).not.toHaveBeenCalled();
		});

		it('does not mix late group projections with a newer group', async () => {
			const late = Promise.withResolvers<Awaited<ReturnType<typeof expandGroup>>>();
			contactGroups.set([{ id: '1', name: 'Marketing', memberCount: 2 }, { id: '2', name: 'Sales', memberCount: 1 }]);
			vi.mocked(expandGroup).mockReturnValueOnce(late.promise)
				.mockResolvedValueOnce([{ name: 'New selection', email: 'sales@example.test' }]);
			render(ContactsApp);
			await fireEvent.click(screen.getByText('Marketing'));
			await fireEvent.click(screen.getByText('Sales'));
			await screen.findByText('New selection');
			late.resolve([{ name: 'Old selection', email: 'previous@example.test' }]);
			await late.promise;
			await tick();
			expect(screen.getByText('New selection')).toBeVisible();
			expect(screen.queryByText('Old selection')).toBeNull();
		});
	});

	describe('creating before the initial address book resolves', () => {
		beforeEach(() => {
			localStorage.setItem('directoryMode', 'false');
			addressBooks.set([]);
			selectedAddressBookId.set(null);
		});

		afterEach(() => { vi.unstubAllGlobals(); });

		it('creates exactly one contact with its uploaded photo as the initial book resolves', async () => {
			const file = new File(['synthetic image'], 'photo.png', { type: 'image/png' });
			const revoke = vi.fn();
			vi.stubGlobal('URL', class extends URL {
				static createObjectURL = vi.fn(() => 'blob:current-contact');
				static revokeObjectURL = revoke;
			});
			vi.mocked(uploadBlob).mockResolvedValueOnce({ blobId: 'first-photo', size: file.size });
			render(ContactsApp);
			await fireEvent.click(await screen.findByRole('button', { name: 'New contact' }));
			const editor = within(screen.getByRole('dialog', { name: 'New contact' }));
			await fireEvent.change(editor.getByLabelText('Photo'), { target: { files: [file] } });
			expect(await editor.findByRole('img', { name: 'preview' })).toHaveAttribute('src', 'blob:current-contact');
			expect(uploadBlob).toHaveBeenCalledTimes(1);
			expect(createContact).not.toHaveBeenCalled();
			addressBooks.set([
				{ id: '42', name: 'Contacts' },
				{ id: '43', name: 'Archive' }
			]);
			selectedAddressBookId.set('42');
			await tick();
			const book = editor.getByLabelText('Address Book');
			await fireEvent.change(book, { target: { value: '42' } });
			expect(book).toHaveValue('42');
			await fireEvent.input(editor.getByLabelText('Display Name'), { target: { value: 'Alex' } });
			await fireEvent.click(editor.getByRole('button', { name: 'Create' }));
			await waitFor(() => expect(createContact).toHaveBeenCalledWith(expect.objectContaining({
				addressbookId: '42',
				displayName: 'Alex',
				avatar: 'first-photo'
			})));
			await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
			expect(createContact).toHaveBeenCalledTimes(1);
			expect(revoke).toHaveBeenCalledWith('blob:current-contact');
		});

		it('invalidates the draft when the resolved book changes again', async () => {
			render(ContactsApp);
			await fireEvent.click(await screen.findByRole('button', { name: 'New contact' }));
			const editor = within(screen.getByRole('dialog', { name: 'New contact' }));
			addressBooks.set([
				{ id: '42', name: 'Contacts' },
				{ id: '43', name: 'Archive' }
			]);
			selectedAddressBookId.set('42');
			await tick();
			const book = editor.getByLabelText('Address Book');
			await fireEvent.change(book, { target: { value: '42' } });
			expect(book).toHaveValue('42');
			await fireEvent.input(editor.getByLabelText('Display Name'), { target: { value: 'Alex' } });
			selectedAddressBookId.set('43');
			await tick();
			await fireEvent.click(editor.getByRole('button', { name: 'Create' }));
			const alert = await editor.findByRole('alert');
			expect(alert).toHaveTextContent(/changed|review/i);
			expect(createContact).not.toHaveBeenCalled();
		});
	});

	describe('vCard import results', () => {
		const post = vi.fn<typeof fetch>();
		const card = (id: string, birthday: string) => [
			'BEGIN:VCARD', 'VERSION:4.0', 'UID:' + id, 'FN:' + id, 'BDAY:' + birthday, 'END:VCARD', ''
		].join('\r\n');
		const rejected = card('u-bad', '00000101');
		const failure = 'contact u-bad: database error';

		beforeEach(async () => {
			localStorage.setItem('directoryMode', 'false');
			selectedAddressBookId.set('42');
			vi.stubGlobal('fetch', post.mockReset());
			render(ContactsApp);
			await waitFor(() => expect(loadContacts).toHaveBeenCalled());
			vi.mocked(loadContacts).mockClear();
		});

		afterEach(() => {
			vi.unstubAllGlobals();
		});

		async function choose(text: string, name = 'birthdays.vcf') {
			await fireEvent.click(screen.getByRole('button', { name: 'Import CSV' }));
			const dialog = within(screen.getByRole('dialog', { name: 'Import contacts' }));
			const input = dialog.getByLabelText(/Choose a CSV or vCard/);
			const file = new File([text], name, { type: name.endsWith('.csv') ? 'text/csv' : 'text/vcard' });
			await fireEvent.change(input, { target: { files: [file] } });
			return { dialog, file };
		}

		async function send({ dialog, file }: Awaited<ReturnType<typeof choose>>) {
			const previous = post.mock.calls.length;
			await fireEvent.click(dialog.getByRole('button', { name: 'Import' }));
			await waitFor(() => expect(post).toHaveBeenCalledTimes(previous + 1));
			expect(post).toHaveBeenLastCalledWith('/api/contacts/import/vcf', expect.objectContaining({ method: 'POST' }));
			const body = post.mock.lastCall?.[1]?.body as FormData;
			expect(body.get('file')).toBe(file);
			expect(body.get('addressBookId')).toBe('42');
			return body;
		}

		async function submit(text: string) {
			const selection = await choose(text);
			await send(selection);
			return selection.dialog;
		}

		it('shows rejected cards while refreshing the successful rows and closes after a corrected import', async () => {
			const valid = card('leap', '20000229') + card('no-year', '--0229');
			post.mockResolvedValueOnce(new Response(JSON.stringify({ imported: 2, skipped: 0, errors: [failure] })));
			const dialog = await submit(valid + rejected);
			expect(await dialog.findByRole('alert')).toHaveTextContent(failure);
			expect(dialog.getByRole('status')).toHaveTextContent('Imported 2, skipped 0');
			expect(dialog.queryByRole('button', { name: 'Import' })).toBeNull();
			expect(loadContacts).toHaveBeenCalledTimes(1);
			await fireEvent.keyDown(document, { key: 'Escape' });
			expect(screen.queryByRole('dialog')).toBeNull();

			post.mockResolvedValueOnce(new Response(JSON.stringify({ imported: 1, skipped: 2, errors: null })));
			await submit(valid + card('u-bad', '19960229'));
			await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
			expect(post).toHaveBeenCalledTimes(2);
			expect(loadContacts).toHaveBeenCalledTimes(2);
		});

		it.each(['partial', 'clean'])('refreshes a late %s import without replacing the next file or strategy', async (outcome) => {
			const first = Promise.withResolvers<Response>();
			post.mockReturnValueOnce(first.promise);
			const partial = outcome === 'partial';
			await submit(card('first', '20000229') + (partial ? rejected : ''));
			await fireEvent.keyDown(document, { key: 'Escape' });
			const next = await choose(card('second', '19960229'), 'second.vcf');
			const strategy = next.dialog.getByLabelText('On duplicate');
			await fireEvent.change(strategy, { target: { value: 'overwrite' } });

			first.resolve(new Response(JSON.stringify({ imported: 1, skipped: 0, errors: partial ? [failure] : null })));
			await waitFor(() => expect(loadContacts).toHaveBeenCalledTimes(1));
			await tick();
			expect(strategy).toBeVisible();
			expect(strategy).toHaveValue('overwrite');
			expect(next.dialog.queryByRole('alert')).toBeNull();
			expect(next.dialog.getByRole('button', { name: 'Import' })).toBeEnabled();

			post.mockResolvedValueOnce(new Response(JSON.stringify({ imported: 1, skipped: 0, errors: null })));
			const body = await send(next);
			expect(body.get('strategy')).toBe('overwrite');
			await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
			expect(post).toHaveBeenCalledTimes(2);
			expect(loadContacts).toHaveBeenCalledTimes(2);
		});

		it.each(['import success', 'import rejected', 'import error', 'preview success', 'preview error'])(
			'keeps a new upload busy after a late %s', async (outcome) => {
				const old = Promise.withResolvers<unknown>();
				const reply = new Response();
				const read = vi.fn(() => old.promise);
				reply.json = read;
				post.mockResolvedValueOnce(reply);
				const preview = outcome.startsWith('preview');
				if (preview) await choose('Name,Email\nOld,old@example.test\n', 'old.csv');
				else await submit(outcome === 'import rejected' ? rejected : card('first', '20000229'));
				await waitFor(() => expect(read).toHaveBeenCalledOnce());
				await fireEvent.keyDown(document, { key: 'Escape' });

				const pending = Promise.withResolvers<Response>();
				post.mockReturnValueOnce(pending.promise);
				const next = await choose(card('second', '19960229'), 'second.vcf');
				await send(next);
				if (outcome.endsWith('error')) old.reject(new Error('Previous request failed'));
				else if (preview) old.resolve({ headers: ['Name', 'Email'], sample: [['Old', 'old@example.test']] });
				else if (outcome === 'import rejected') old.resolve({ imported: 0, skipped: 0, errors: [failure] });
				else old.resolve({ imported: 1, skipped: 0, errors: null });
				await old.promise.catch(() => undefined);
				await tick();
				expect(next.dialog.getByRole('button', { name: 'Importing…' })).toBeDisabled();
				expect(next.dialog.queryByRole('alert')).toBeNull();
				expect(next.dialog.queryByText('old@example.test')).toBeNull();
				expect(loadContacts).toHaveBeenCalledTimes(outcome === 'import success' ? 1 : 0);

				pending.resolve(new Response(JSON.stringify({ imported: 1, skipped: 0, errors: null })));
				await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
				expect(post).toHaveBeenCalledTimes(2);
			}
		);

		it('still closes when every card was already present', async () => {
			post.mockResolvedValueOnce(new Response(JSON.stringify({ imported: 0, skipped: 1, errors: null })));
			await submit(card('leap', '20000229'));
			await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
			expect(loadContacts).toHaveBeenCalledTimes(1);
		});

		it.each([
			{ text: rejected, errors: [failure] },
			{ text: '', errors: null }
		])('keeps a zero-record result available for review %#', async ({ text, errors }) => {
			post.mockResolvedValueOnce(new Response(JSON.stringify({ imported: 0, skipped: 0, errors })));
			const dialog = await submit(text);
			expect(await dialog.findByRole('status')).toHaveTextContent('Imported 0, skipped 0');
			if (errors) expect(dialog.getByRole('alert')).toHaveTextContent(failure);
			else expect(dialog.queryByRole('alert')).toBeNull();
			expect(post).toHaveBeenCalledTimes(1);
		});
	});

	describe('contact groups + CSV import (A4)', () => {
		beforeEach(() => {
			// The groups sidebar + CSV button live in the non-directory ("Contacts") view.
			localStorage.setItem('directoryMode', 'false');
		});

		it('renders a Groups section in the contacts sidebar', async () => {
			const { findByText } = render(ContactsApp);
			expect(await findByText('Groups')).toBeInTheDocument();
		});

		it('lists existing groups with their names', async () => {
			const { findByText } = render(ContactsApp);
			expect(await findByText('Marketing')).toBeInTheDocument();
		});

		it('renders an Import CSV button', async () => {
			const { findByText } = render(ContactsApp);
			expect(await findByText('Import CSV')).toBeInTheDocument();
		});

		describe('export navigation', () => {
			// jsdom doesn't perform real navigation, so a bare `location.href = x`
			// assignment logs "Not implemented: navigation" and leaves href
			// unchanged. Stub `location` with a plain writable object so the
			// assignment is observable, matching the pattern in jmap/client.test.ts.
			beforeEach(() => {
				selectedAddressBookId.set('42');
				vi.stubGlobal('location', { href: '' });
			});
			afterEach(() => {
				vi.unstubAllGlobals();
				selectedAddressBookId.set(null);
			});

			it('Export CSV navigates to the export endpoint scoped to the selected address book', async () => {
				const { findByText } = render(ContactsApp);
				await fireEvent.click(await findByText('Export CSV'));
				expect(window.location.href).toBe('/api/contacts/export/csv?addressBookId=42');
			});

			it('Export vCard navigates to the vcf export endpoint scoped to the selected address book', async () => {
				const { findByText } = render(ContactsApp);
				await fireEvent.click(await findByText('Export vCard'));
				expect(window.location.href).toBe('/api/contacts/export/vcf?addressBookId=42');
			});
		});

		it('exposes a New group affordance', async () => {
			const { findByLabelText } = render(ContactsApp);
			expect(await findByLabelText('New group')).toBeInTheDocument();
		});
	});

	describe('find & merge duplicates', () => {
		beforeEach(() => {
			localStorage.setItem('directoryMode', 'false');
		});

		it('shows the duplicate clusters + Merge, and Merge keeps the fuller card', async () => {
			const { findByText, getByText } = render(ContactsApp);

			// Enter the duplicates view.
			await fireEvent.click(await findByText('Find duplicates'));
			expect(vi.mocked(findDuplicates)).toHaveBeenCalled();

			// The cluster renders both involved contacts + their shared email.
			expect(await findByText('a@x.test')).toBeInTheDocument();
			expect(await findByText('Ann A')).toBeInTheDocument();
			expect(await findByText('Ann')).toBeInTheDocument();

			// Merge: keeps '1' (fuller: has jobTitle) and drops '2'.
			await fireEvent.click(getByText('Merge'));
			expect(merge).not.toHaveBeenCalled();
			const review = within(screen.getByRole('dialog', { name: 'Merge contacts' }));
			await fireEvent.click(review.getByRole('button', { name: 'Merge contacts' }));
			await waitFor(() => expect(vi.mocked(merge)).toHaveBeenCalledWith('1', '2'));
		});
	});

	describe('reviewing a specific contact, group or pair', () => {
		beforeEach(() => {
			localStorage.setItem('directoryMode', 'false');
			selectedAddressBookId.set('42');
			addressBooks.set([{ id: '42', name: 'Personal' }]);
			contactGroups.set([{ id: '1', name: 'Marketing', memberCount: 2 }]);
			contacts.set([{ id: '5', displayName: 'Ida', addressbookId: '42' }]);
		});

		async function reviewPair() {
			duplicates.set([{ email: 'team@example.test', contactIds: ['31', '32', '33'] }]);
			duplicateContacts.set(Object.fromEntries(['31', '32', '33'].map((id) => [id, {
				id, displayName: 'Alex', company: 'Office ' + id, emails: [{ type: 'work', address: 'team@example.test' }]
			}])));
			render(ContactsApp);
			await fireEvent.click(screen.getByRole('button', { name: 'Find duplicates' }));
			const keeper = await screen.findByRole('radio', { name: /Alex.*Office 33/i });
			await fireEvent.click(keeper);
			expect(keeper).toBeChecked();
			await fireEvent.click(screen.getByRole('button', { name: 'Merge' }));
			return screen.getByRole('dialog', { name: 'Merge contacts' });
		}

		it('names the chosen pair, cancels without changes and merges it exactly once', async () => {
			const review = await reviewPair();
			expect(review).toHaveTextContent(/Keep.*Office 33/i);
			expect(review).toHaveTextContent(/Remove.*Office 31/i);
			expect(review).toHaveTextContent(/1 other/i);
			expect(review).toHaveTextContent(/email.*phone/i);
			await fireEvent.click(within(review).getByRole('button', { name: 'Cancel' }));
			expect(merge).not.toHaveBeenCalled();
			const pending = Promise.withResolvers<void>();
			vi.mocked(merge).mockReturnValueOnce(pending.promise);
			await fireEvent.click(screen.getByRole('button', { name: 'Merge' }));
			const submit = within(screen.getByRole('dialog')).getByRole('button', { name: 'Merge contacts' });
			await Promise.all([fireEvent.click(submit), fireEvent.click(submit)]);
			expect(submit).toBeDisabled();
			await fireEvent.keyDown(document, { key: 'Escape' });
			expect(screen.getByRole('dialog')).toBeVisible();
			expect(merge).toHaveBeenCalledTimes(1);
			expect(merge).toHaveBeenCalledWith('33', '31');
			duplicates.set([{ email: 'team@example.test', contactIds: ['32', '33'] }]);
			pending.resolve();
			await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
			expect(screen.getByRole('radio', { name: /Alex.*Office 32/i })).toBeVisible();
		});

		it('invalidates a review when its original pair is no longer current', async () => {
			const review = await reviewPair();
			const submit = within(review).getByRole('button', { name: 'Merge contacts' });
			duplicates.set([{ email: 'team@example.test', contactIds: ['32', '33'] }]);
			await fireEvent.click(submit);
			expect(merge).not.toHaveBeenCalled();
			expect(await screen.findByRole('alert')).toHaveTextContent(/changed|review/i);
		});

		it('keeps a failed pair operation distinguishable from success', async () => {
			const review = await reviewPair();
			vi.mocked(merge).mockRejectedValueOnce(new Error('Pair not confirmed'));
			await fireEvent.click(within(review).getByRole('button', { name: 'Merge contacts' }));
			expect(await screen.findByRole('alert')).toHaveTextContent(/not confirmed/i);
			expect(screen.queryByText('Contacts merged')).toBeNull();
		});

		it.each(['Directory', 'Global address list', 'Marketing'])('rechecks the original duplicate results after switching to %s', async (destination) => {
			const review = await reviewPair();
			vi.mocked(merge).mockRejectedValueOnce(new Error('Pair not confirmed'));
			await fireEvent.click(within(review).getByRole('button', { name: 'Merge contacts' }));
			await within(review).findByRole('alert');
			await fireEvent.click(within(review).getByRole('button', { name: 'Cancel' }));
			await fireEvent.click(destination === 'Marketing' ? screen.getByText(destination) :
				screen.getByRole('button', { name: destination }));
			const alert = screen.getByRole('alert');
			expect(alert).toHaveTextContent(/result is not confirmed/i);
			const scan = Promise.withResolvers<void>();
			vi.mocked(findDuplicates).mockReturnValueOnce(scan.promise);
			try {
				await fireEvent.click(within(alert).getByRole('button', { name: 'Retry' }));
				await waitFor(() => expect(findDuplicates).toHaveBeenCalledTimes(2));
				expect(alert).toBeInTheDocument();
				expect(within(alert).getByRole('button', { name: 'Retry' })).toBeDisabled();
				scan.reject(new Error('Temporary duplicate read failure'));
				await waitFor(() => expect(within(alert).getByRole('button', { name: 'Retry' })).toBeEnabled());
				expect(alert).toHaveTextContent(/could not refresh|could not verify/i);
				await fireEvent.click(within(alert).getByRole('button', { name: 'Retry' }));
				await waitFor(() => expect(screen.queryByRole('alert')).toBeNull());
				expect(findDuplicates).toHaveBeenCalledTimes(3);
				expect(merge).toHaveBeenCalledTimes(1);
				expect(screen.queryByRole('button', { name: 'Merge' })).toBeNull();
				const selected = destination === 'Marketing' ? screen.getByRole('button', { name: /^Marketing/ })
					: screen.getByRole('button', { name: destination });
				expect(selected).toHaveAttribute('aria-pressed', 'true');
			} finally {
				scan.resolve();
				vi.mocked(findDuplicates).mockReset().mockResolvedValue(undefined);
			}
		});

		it.each(['detail', 'edit'])('keeps unconfirmed deletion visible inside the %s dialog after canceling review', async (mode) => {
			render(ContactsApp);
			await fireEvent.click(await screen.findByText('Ida'));
			if (mode === 'edit') {
				await fireEvent.click(screen.getByRole('button', { name: 'Edit' }));
				await fireEvent.input(screen.getByLabelText('Display Name'), { target: { value: 'Ida draft' } });
			}
			const original = screen.getByRole('dialog');
			await fireEvent.click(within(original).getByRole('button', { name: 'Delete' }));
			const review = screen.getByRole('dialog', { name: 'Delete contact' });
			vi.mocked(deleteContact).mockRejectedValueOnce(new Error('Deletion was not confirmed'));
			await fireEvent.click(within(review).getByRole('button', { name: 'Delete contact' }));
			await within(review).findByRole('alert');
			await fireEvent.click(within(review).getByRole('button', { name: 'Cancel' }));
			expect(screen.getByRole('dialog')).toBe(original);
			expect(within(original).getByRole('button', { name: 'Delete' })).toBeDisabled();
			expect(screen.queryByText(/Could not refresh the list/i)).toBeNull();
			const notice = within(original).getByRole('alert');
			expect(notice).toHaveTextContent(/result is not confirmed/i);
			vi.mocked(loadContacts).mockClear();
			await fireEvent.click(within(notice).getByRole('button', { name: 'Retry' }));
			await waitFor(() => expect(within(original).queryByRole('alert')).toBeNull());
			expect(loadContacts).toHaveBeenCalledTimes(1);
			expect(deleteContact).toHaveBeenCalledTimes(1);
			expect(within(original).getByRole('button', { name: 'Delete' })).toBeEnabled();
			if (mode === 'edit') expect(screen.getByLabelText('Display Name')).toHaveValue('Ida draft');
		});

		it('reconciles a confirmed merge with a failed read without repeating the write', async () => {
			const review = await reviewPair();
			vi.mocked(merge).mockResolvedValueOnce({ refreshFailed: true } as never);
			await fireEvent.click(within(review).getByRole('button', { name: 'Merge contacts' }));
			const alert = await screen.findByRole('alert');
			expect(alert).toHaveTextContent(/merged/i);
			expect(alert).toHaveTextContent(/refresh|reload/i);
			await fireEvent.click(within(alert).getByRole('button', { name: 'Retry' }));
			await waitFor(() => expect(screen.queryByRole('alert')).toBeNull());
			expect(findDuplicates).toHaveBeenCalledTimes(2);
			expect(merge).toHaveBeenCalledTimes(1);
		});

		it('lets the user cancel contact deletion and retries only the list after a confirmed delete', async () => {
			render(ContactsApp);
			await fireEvent.click(await screen.findByText('Ida'));
			await fireEvent.click(screen.getByRole('button', { name: 'Delete' }));
			const review = screen.getByRole('dialog', { name: 'Delete contact' });
			expect(review).toHaveTextContent('Ida');
			await fireEvent.click(within(review).getByRole('button', { name: 'Cancel' }));
			expect(deleteContact).not.toHaveBeenCalled();
			await fireEvent.click(screen.getByRole('button', { name: 'Delete' }));
			vi.mocked(loadContacts).mockRejectedValueOnce(new Error('read unavailable'));
			await fireEvent.click(screen.getByRole('button', { name: 'Delete contact' }));
			const alert = await screen.findByRole('alert');
			expect(alert).toHaveTextContent(/deleted/i);
			expect(screen.queryByRole('button', { name: /Ida/ })).toBeNull();
			await fireEvent.click(within(alert).getByRole('button', { name: 'Retry' }));
			await waitFor(() => expect(screen.queryByRole('alert')).toBeNull());
			expect(deleteContact).toHaveBeenCalledTimes(1);
			expect(deleteContact).toHaveBeenCalledWith('5');
		});

		it('explains group-only deletion, supports cancellation and retries only the read', async () => {
			render(ContactsApp);
			const remove = await screen.findByRole('button', { name: /Delete group.*Marketing/i });
			await fireEvent.click(remove);
			const review = screen.getByRole('dialog', { name: 'Delete group' });
			expect(review).toHaveTextContent('Marketing');
			expect(review).toHaveTextContent(/contacts.*(not|remain)/i);
			await fireEvent.keyDown(document, { key: 'Escape' });
			expect(deleteGroup).not.toHaveBeenCalled();
			await fireEvent.click(remove);
			vi.mocked(deleteGroup).mockResolvedValueOnce({ refreshFailed: true } as never);
			const submit = within(screen.getByRole('dialog')).getByRole('button', { name: 'Delete group' });
			await fireEvent.click(submit);
			const alert = await screen.findByRole('alert');
			expect(alert).toHaveTextContent(/deleted/i);
			await fireEvent.click(within(alert).getByRole('button', { name: 'Retry' }));
			await waitFor(() => expect(screen.queryByRole('alert')).toBeNull());
			expect(loadGroups).toHaveBeenCalledTimes(2);
			expect(deleteGroup).toHaveBeenCalledTimes(1);
			expect(deleteGroup).toHaveBeenCalledWith('1');
			expect(deleteContact).not.toHaveBeenCalled();
		});
	});

	describe('GAL card renders a person\'s full address set (ARCH-004)', () => {
		const galPerson: ContactCard = {
			id: 'gal-1',
			displayName: 'Alice Smith',
			jobTitle: 'Engineer',
			email: 'alice@example.com',
			addresses: [
				{ email: 'alice@example.com', type: 'primary', isPrimary: true },
				{ email: 'a.smith@example.com', type: 'alias', isPrimary: false },
				{ email: 'asmith@corp.local', type: 'upn', isPrimary: false }
			]
		};

		beforeEach(() => {
			localStorage.setItem('directoryMode', 'false');
			addressBooks.set([{ id: 'ab1', name: 'Personal' }]);
			selectedAddressBookId.set('ab1');
			isGAL.set(true);
			galResults.set([galPerson]);
		});

		it.each(['book', 'result'])('refuses an import when the original %s has been replaced', async change => {
			render(ContactsApp);
			await fireEvent.click(await screen.findByText('Alice Smith'));
			if (change === 'book') {
				addressBooks.set([{ id: 'ab2', name: 'Replacement' }]);
				selectedAddressBookId.set('ab2');
			} else {
				galResults.set([{ ...galPerson, displayName: 'Refreshed card' }]);
			}
			await tick();
			const dialog = within(screen.getByRole('dialog'));
			await fireEvent.click(dialog.getByRole('button', { name: 'Add to Contacts' }));
			expect(dialog.getByRole('alert')).toHaveTextContent('These details have changed');
			expect(createContact).not.toHaveBeenCalled();
		});

		it('shows the primary address plus a "+N more" indicator in the list card', async () => {
			const { container } = render(ContactsApp);
			await waitFor(() => expect(container.textContent).toContain('Alice Smith'));
			const emailLine = container.querySelector('.contact-card .email');
			expect(emailLine).not.toBeNull();
			expect(emailLine!.textContent).toContain('alice@example.com');
			// Two non-primary addresses (alias + UPN) => "+2 more".
			expect(emailLine!.querySelector('.addr-more')!.textContent).toContain('+2 more');
		});

		it('renders every address with its kind label in the detail modal', async () => {
			const { container } = render(ContactsApp);
			await waitFor(() => expect(container.textContent).toContain('Alice Smith'));
			// Open the detail modal for the GAL person.
			const card = container.querySelector('.contact-card') as HTMLElement;
			await fireEvent.click(card);

			await waitFor(() => {
				const links = Array.from(document.querySelectorAll('.addr-line a')).map((a) =>
					a.getAttribute('href')
				);
				expect(links).toContain('mailto:alice@example.com');
				expect(links).toContain('mailto:a.smith@example.com');
				expect(links).toContain('mailto:asmith@corp.local');
			});
			const kinds = Array.from(document.querySelectorAll('.addr-line .addr-kind')).map(
				(s) => s.textContent
			);
			expect(kinds).toContain('Primary');
			expect(kinds).toContain('Alias');
			expect(kinds).toContain('UPN');
			expect(within(screen.getByRole('dialog')).getByRole('button', { name: 'Add to Contacts' })).toBeEnabled();
		});
	});

	it('renders ListSkeleton instead of a centered spinner while contacts are loading', async () => {
		localStorage.setItem('directoryMode', 'false');
		const { loadContacts } = await import('$lib/stores/contacts');
		const { loadSession } = await import('$lib/jmap/client');
		vi.mocked(loadSession).mockResolvedValueOnce({} as never);
		isGAL.set(false);
		selectedAddressBookId.set('ab-1');
		vi.mocked(loadContacts).mockReturnValue(new Promise(() => {}));
		try {
			const { container, getByRole } = render(ContactsApp);
			await waitFor(() => expect(container.querySelector('.sj-skeleton')).not.toBeNull());
			expect(container.querySelector('.sj-spinner')).toBeNull();
			expect(getByRole('status', { name: 'Loading contacts…' }).getAttribute('aria-busy')).toBe('true');
		} finally {
			selectedAddressBookId.set(null);
			vi.mocked(loadContacts).mockReset();
		}
	});
});
