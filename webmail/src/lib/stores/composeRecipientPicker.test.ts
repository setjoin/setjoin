import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { contactGet, contactQuery } from '$lib/jmap/client';
import { recordSend } from '$lib/utils/contactRanking';
import { user } from './auth';
import { ComposeStore } from './composeStore.svelte';
import { contactGroups } from './contactGroups';

vi.mock('$lib/jmap/client', async original => ({
	...await original<typeof import('$lib/jmap/client')>(),
	galSearch: vi.fn(async () => []),
	contactQuery: vi.fn(async () => ({ ids: [] })),
	contactGet: vi.fn(async () => []),
}));

// Exercise the real ranking cache together with the merged picker (webmail/DOX.md, Compose).
describe('Compose recipient picker', () => {
	let compose: ComposeStore;

	beforeEach(() => {
		vi.useFakeTimers();
		user.set({ email: 'sender@example.test', isAdmin: false, hasMailbox: true });
		compose = new ComposeStore();
		contactGroups.set([{ id: 'team', name: 'Alex Team', memberCount: 2 }]);
	});

	afterEach(() => {
		compose.teardown();
		contactGroups.set([]);
		user.set(null);
		vi.useRealTimers();
	});

	it('keeps a recent recipient after the matching group when the top five need directory results', () => {
		for (let i = 1; i <= 5; i++) {
			recordSend(`staff${i}@example.test`, 'Alex', 'directory');
			recordSend(`staff${i}@example.test`, 'Alex', 'directory');
		}
		recordSend('alex@vendor.test', 'Alex Vendor', 'external');

		compose.cc = 'first@example.test, A';
		compose.onGalInput('cc', compose.cc);
		expect(compose.suggestionCount()).toBe(2);
		expect(compose.cacheSuggestions.map(row => row.email)).toEqual(['alex@vendor.test']);
		for (const key of ['ArrowDown', 'ArrowDown', 'Enter']) {
			compose.onGalKeydown('cc', new KeyboardEvent('keydown', { key }));
		}
		expect(compose.cc).toBe('first@example.test, Alex Vendor <alex@vendor.test>');
		expect(compose.galShow).toBe(false);
	});

	it('refills five ranked slots after personal contacts arrive and after forgetting a recipient', async () => {
		const cards = Array.from({ length: 5 }, (_, i) => ({
			id: String(i + 1), displayName: 'Alex',
			emails: [{ type: 'work', address: `contact${i}@example.test` }],
		}));
		vi.mocked(contactQuery).mockResolvedValueOnce({ ids: cards.map(card => card.id) });
		vi.mocked(contactGet).mockResolvedValueOnce(cards);
		for (const card of cards) {
			recordSend(card.emails[0].address, 'Alex', 'local');
			recordSend(card.emails[0].address, 'Alex', 'local');
		}
		const recent = ['a', 'b', 'c', 'd', 'e', 'f'].map(id => `${id}@vendor.test`);
		for (const email of recent) recordSend(email, 'Alex', 'external');

		compose.to = 'Alex';
		compose.onGalInput('to', compose.to);
		expect(compose.cacheSuggestions.map(row => row.email)).toEqual(cards.map(card => card.emails[0].address));
		await vi.advanceTimersByTimeAsync(200);
		expect(compose.personalResults).toHaveLength(5);
		expect(compose.cacheSuggestions.map(row => row.email)).toEqual(recent.slice(0, 5));
		compose.forgetSuggestion(recent[0], new Event('click'));
		expect(compose.cacheSuggestions.map(row => row.email)).toEqual(recent.slice(1));
		await compose.pickAt(10); // One group, five personal contacts and the fifth cache row.
		expect(compose.to).toBe('Alex <f@vendor.test>');
	});
});
