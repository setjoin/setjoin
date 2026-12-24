import { tick } from 'svelte';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/svelte/svelte5';
import { t } from '$lib/i18n';
import { jmapCall } from '$lib/jmap/client';
import type { Participant } from '$lib/chat/participants';
import ChatParticipants from './ChatParticipants.svelte';

vi.mock('$lib/jmap/client', () => ({ jmapCall: vi.fn() }));

type JmapReply = Awaited<ReturnType<typeof jmapCall>>;
const mockedJmapCall = vi.mocked(jmapCall);

const alex: Participant = { id: 42, name: 'Alex Sample', email: 'alex@example.test' };
const blair: Participant = { id: 43, name: 'Blair Sample', email: 'blair@example.test' };
const casey: Participant = { id: 44, name: 'Casey Sample', email: 'casey@example.test' };

function personRow(person: Participant) {
	return { id: String(person.id), displayName: person.name, email: person.email ?? '' };
}

function searchReply(people: Participant[]): JmapReply {
	return {
		methodResponses: [
			['ContactCard/directorySearch', { accountId: '71', list: people.map(personRow) }, 'people'],
		],
	};
}

function forbiddenReply(): JmapReply {
	// JMAP uses the special method name "error", outside the request-name union.
	return { methodResponses: [['error', { type: 'forbidden' }, 'people']] } as unknown as JmapReply;
}

type PickerOverrides = Partial<{
	self: number;
	accountId: string | null;
	known: Participant[];
	existing: number[];
	disabled: boolean;
	current: () => boolean;
}>;

function renderPicker(overrides: PickerOverrides = {}) {
	const onReview = vi.fn<(people: Participant[]) => void>();
	render(ChatParticipants, {
		props: {
			self: 1,
			accountId: '71',
			known: [alex, blair],
			existing: [],
			disabled: false,
			current: () => true,
			onReview,
			...overrides,
		},
	});
	return { onReview };
}

function labelOf(person: Participant) {
	return [person.name, person.email].filter(Boolean).join(' · ');
}

function addName(person: Participant) {
	return t('chat.people.add', { person: labelOf(person) });
}

function removeName(person: Participant) {
	return t('chat.people.remove', { person: labelOf(person) });
}

function getButton(name: string): HTMLButtonElement {
	return screen.getByRole('button', { name }) as HTMLButtonElement;
}

function getInput(label: string): HTMLInputElement {
	return screen.getByLabelText(label) as HTMLInputElement;
}

function queryAdd(person: Participant) {
	return screen.queryByRole('button', { name: addName(person) });
}

// #901 T22 distinguishes a lost read grant from a transient lookup failure.
describe('ChatParticipants', () => {
	beforeEach(() => {
		mockedJmapCall.mockReset();
	});

	it('aborts an in-flight search when the query changes and ignores the stale reply', async () => {
		const first = Promise.withResolvers<JmapReply>();
		mockedJmapCall.mockReturnValueOnce(first.promise).mockResolvedValueOnce(searchReply([blair]));
		renderPicker({ known: [] });
		const input = getInput(t('chat.people.find'));
		await fireEvent.input(input, { target: { value: 'Alex' } });
		await fireEvent.click(getButton(t('chat.people.search')));
		expect(screen.getByRole('status').textContent).toBe(t('common.loading'));
		const signal = mockedJmapCall.mock.calls[0]?.[2] as AbortSignal | undefined;
		expect(signal).toBeDefined();
		await fireEvent.input(input, { target: { value: 'Blair' } });
		expect(signal?.aborted).toBe(true);
		expect(screen.queryByRole('status')).toBeNull();
		first.resolve(searchReply([alex]));
		await first.promise;
		expect(queryAdd(alex)).toBeNull();
		expect(screen.queryByRole('alert')).toBeNull();
		await fireEvent.click(getButton(t('chat.people.search')));
		await waitFor(() => expect(queryAdd(blair)).not.toBeNull());
		expect(queryAdd(alex)).toBeNull();
	});

	it('adds one manual valid ID and reviews exactly that person once', async () => {
		const { onReview } = renderPicker();
		const manual = getInput(t('chat.dm.userIds'));
		await fireEvent.input(manual, { target: { value: '42' } });
		expect(screen.getByRole('status').textContent).toBe(t('chat.people.pending'));
		expect(getButton(t('chat.people.apply')).disabled).toBe(false);
		await fireEvent.click(getButton(t('chat.people.apply')));
		expect(screen.getByRole('heading', { name: t('chat.people.selected') })).toBeTruthy();
		expect(getButton(removeName(alex))).toBeTruthy();
		expect(queryAdd(alex)).toBeNull();
		await fireEvent.click(getButton(t('chat.dm.submit')));
		expect(onReview).toHaveBeenCalledTimes(1);
		expect(onReview).toHaveBeenCalledWith([alex]);
	});

	it('does not add any part of a manual list containing an unavailable ID', async () => {
		const { onReview } = renderPicker();
		const manual = getInput(t('chat.dm.userIds'));
		await fireEvent.input(manual, { target: { value: '42, 999' } });
		expect(screen.getByRole('alert').textContent).toBe(t('chat.people.unknown'));
		expect(getButton(t('chat.people.apply')).disabled).toBe(true);
		expect(screen.queryByRole('heading', { name: t('chat.people.selected') })).toBeNull();
		expect(getButton(t('chat.dm.submit')).disabled).toBe(true);
		await fireEvent.click(getButton(t('chat.people.apply')));
		expect(onReview).not.toHaveBeenCalled();
	});

	it('removes a selected person and allows choosing the same person again once', async () => {
		const { onReview } = renderPicker();
		await fireEvent.click(getButton(addName(alex)));
		expect(getButton(removeName(alex))).toBeTruthy();
		await fireEvent.click(getButton(removeName(alex)));
		expect(screen.queryByRole('heading', { name: t('chat.people.selected') })).toBeNull();
		expect(getButton(addName(alex))).toBeTruthy();
		await fireEvent.click(getButton(addName(alex)));
		await fireEvent.click(getButton(t('chat.dm.submit')));
		expect(onReview).toHaveBeenCalledTimes(1);
		expect(onReview).toHaveBeenCalledWith([alex]);
	});

	it('keeps duplicate manual entries inert and labelled controls keyboard-safe', async () => {
		const { onReview } = renderPicker();
		expect(getInput(t('chat.people.find'))).toBeTruthy();
		expect(getButton(t('chat.people.search'))).toBeTruthy();
		expect(getInput(t('chat.dm.userIds'))).toBeTruthy();
		await fireEvent.click(getButton(addName(alex)));
		expect(queryAdd(alex)).toBeNull();
		expect(getButton(removeName(alex))).toBeTruthy();
		const manual = getInput(t('chat.dm.userIds'));
		await fireEvent.input(manual, { target: { value: '42' } });
		expect(screen.getByRole('alert').textContent).toBe(t('chat.people.duplicate'));
		expect(getButton(t('chat.people.apply')).disabled).toBe(true);
		await fireEvent.keyDown(manual, { key: 'Enter', code: 'Enter' });
		expect(getButton(t('chat.dm.submit'))).toBeDisabled();
		expect(onReview).not.toHaveBeenCalled();
		await fireEvent.input(manual, { target: { value: '' } });
		expect(getButton(t('chat.dm.submit'))).toBeEnabled();
		await fireEvent.click(getButton(t('chat.dm.submit')));
		expect(onReview).toHaveBeenCalledTimes(1);
		expect(onReview).toHaveBeenCalledWith([alex]);
	});

	it('disables every action without calling the directory or review when disabled', async () => {
		const { onReview } = renderPicker({ disabled: true });
		expect(getInput(t('chat.people.find')).disabled).toBe(true);
		expect(getButton(t('chat.people.search')).disabled).toBe(true);
		expect(getInput(t('chat.dm.userIds')).disabled).toBe(true);
		expect(getButton(t('chat.people.apply')).disabled).toBe(true);
		const add = getButton(addName(alex));
		const submit = getButton(t('chat.dm.submit'));
		expect(add.disabled).toBe(true);
		expect(submit.disabled).toBe(true);
		await fireEvent.click(add);
		await fireEvent.click(submit);
		expect(onReview).not.toHaveBeenCalled();
		expect(mockedJmapCall).not.toHaveBeenCalled();
	});

	const deniedCases: Array<[string, () => Promise<JmapReply>]> = [
		['a forbidden method response', async () => forbiddenReply()],
		['an HTTP 403 rejection', async () => {
			throw Object.assign(new Error('HTTP 403 for alex@example.test'), { status: 403 });
		}],
	];

	it.each(deniedCases)('withdraws results and selected directory people on %s after a successful lookup', async (_case, denied) => {
		mockedJmapCall.mockResolvedValueOnce(searchReply([alex, blair])).mockImplementationOnce(denied);
		const { onReview } = renderPicker({ known: [] });
		const input = getInput(t('chat.people.find'));
		await fireEvent.input(input, { target: { value: 'Sample' } });
		await fireEvent.click(getButton(t('chat.people.search')));
		await waitFor(() => expect(queryAdd(blair)).not.toBeNull());
		await fireEvent.click(getButton(addName(alex)));
		expect(getButton(removeName(alex))).toBeTruthy();
		await fireEvent.click(getButton(t('chat.people.search')));
		await waitFor(() => expect(screen.getByRole('alert')).toBeTruthy());
		expect(screen.getByRole('alert').textContent).toBe(t('chat.people.failed'));
		expect(screen.getByRole('alert').textContent).not.toContain('alex@example.test');
		expect(queryAdd(blair)).toBeNull();
		expect(screen.queryByRole('button', { name: removeName(alex) })).toBeNull();
		expect(getButton(t('chat.dm.submit'))).toBeDisabled();
		expect(onReview).not.toHaveBeenCalled();
		expect(mockedJmapCall).toHaveBeenCalledTimes(2);
	});

	it('keeps the prior selection and shows only a safe error after a transient timeout', async () => {
		mockedJmapCall
			.mockResolvedValueOnce(searchReply([alex, blair]))
			.mockRejectedValueOnce(Object.assign(new Error('timeout details'), { name: 'TimeoutError' }))
			.mockResolvedValueOnce(searchReply([blair]));
		const { onReview } = renderPicker({ known: [] });
		const input = getInput(t('chat.people.find'));
		await fireEvent.input(input, { target: { value: 'Sample' } });
		await fireEvent.click(getButton(t('chat.people.search')));
		await waitFor(() => expect(queryAdd(alex)).not.toBeNull());
		await fireEvent.click(getButton(addName(alex)));
		await fireEvent.click(getButton(t('chat.people.search')));
		await waitFor(() => expect(screen.getByRole('alert')).toBeTruthy());
		expect(screen.getByRole('alert').textContent).toBe(t('chat.people.failed'));
		expect(screen.getByRole('alert').textContent).not.toContain('timeout details');
		expect(getButton(removeName(alex))).toBeTruthy();
		expect(getButton(t('chat.dm.submit')).disabled).toBe(false);
		await fireEvent.click(getButton(t('chat.people.search')));
		await waitFor(() => expect(queryAdd(blair)).not.toBeNull());
		expect(screen.queryByRole('alert')).toBeNull();
		expect(getButton(removeName(alex))).toBeTruthy();
		await fireEvent.click(getButton(t('chat.dm.submit')));
		expect(onReview).toHaveBeenCalledTimes(1);
		expect(onReview).toHaveBeenCalledWith([alex]);
	});

	it('recovers keyboard focus to the next or previous remaining search result, then the search input', async () => {
		mockedJmapCall.mockResolvedValueOnce(searchReply([alex, blair, casey]));
		renderPicker({ known: [] });
		const searchInput = getInput(t('chat.people.find'));
		await fireEvent.input(searchInput, { target: { value: 'Sample' } });
		await fireEvent.click(getButton(t('chat.people.search')));
		await waitFor(() => expect(queryAdd(alex)).not.toBeNull());
		expect(mockedJmapCall).toHaveBeenCalledTimes(1);
		expect(mockedJmapCall).toHaveBeenCalledWith(
			[['ContactCard/directorySearch', { accountId: '71', query: 'Sample', limit: 20 }, 'people']],
			undefined,
			expect.any(AbortSignal),
			expect.any(Function),
		);

		const first = getButton(addName(alex));
		first.focus();
		expect(document.activeElement).toBe(first);
		await fireEvent.click(first);
		await tick();
		expect(document.activeElement).toBe(getButton(addName(blair)));

		const last = getButton(addName(casey));
		last.focus();
		expect(document.activeElement).toBe(last);
		await fireEvent.click(last);
		await tick();
		expect(document.activeElement).toBe(getButton(addName(blair)));

		const remaining = getButton(addName(blair));
		remaining.focus();
		expect(document.activeElement).toBe(remaining);
		await fireEvent.click(remaining);
		await tick();
		expect(document.activeElement).toBe(getInput(t('chat.people.find')));
		expect(queryAdd(alex)).toBeNull();
		expect(queryAdd(blair)).toBeNull();
		expect(queryAdd(casey)).toBeNull();
	});

	it('recovers keyboard focus to the previous or next remaining chip, then the search input', async () => {
		renderPicker({ known: [alex, blair, casey] });
		await fireEvent.click(getButton(addName(alex)));
		await fireEvent.click(getButton(addName(blair)));
		await fireEvent.click(getButton(addName(casey)));
		expect(mockedJmapCall).not.toHaveBeenCalled();

		const lastRemove = getButton(removeName(casey));
		lastRemove.focus();
		expect(document.activeElement).toBe(lastRemove);
		await fireEvent.click(lastRemove);
		await tick();
		expect(document.activeElement).toBe(getButton(removeName(blair)));

		const firstRemove = getButton(removeName(alex));
		firstRemove.focus();
		expect(document.activeElement).toBe(firstRemove);
		await fireEvent.click(firstRemove);
		await tick();
		expect(document.activeElement).toBe(getButton(removeName(blair)));

		const remainingRemove = getButton(removeName(blair));
		remainingRemove.focus();
		expect(document.activeElement).toBe(remainingRemove);
		await fireEvent.click(remainingRemove);
		await tick();
		expect(document.activeElement).toBe(getInput(t('chat.people.find')));
		expect(screen.queryByRole('heading', { name: t('chat.people.selected') })).toBeNull();
		expect(mockedJmapCall).not.toHaveBeenCalled();
	});
});
