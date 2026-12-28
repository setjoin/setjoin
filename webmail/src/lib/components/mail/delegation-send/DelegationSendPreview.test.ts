import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import { copy } from './copy';
import DelegationSendPreview from './DelegationSendPreview.svelte';

const toggle = (name: string) => screen.getByRole('switch', { name });
const destination = (name: string) => screen.getByRole('radio', { name });
const network = vi.fn();

function sendResults(status: HTMLElement) {
	const summary = within(status);
	expect(summary.getAllByRole('term').map(term => term.textContent)).toEqual([
		'Full access', 'Send As', 'Send on Behalf'
	]);
	const [, sendAs, sendOnBehalf] = summary.getAllByRole('definition');
	return { sendAs, sendOnBehalf };
}

beforeEach(() => {
	network.mockClear();
	vi.stubGlobal('fetch', network);
});

afterEach(() => {
	cleanup();
	vi.unstubAllGlobals();
	setLocale('en');
	expect(network).not.toHaveBeenCalled();
});

describe('delegated mailbox preview', () => {
	it('updates one live summary without granting either send mode through FullAccess', async () => {
		render(DelegationSendPreview);
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-live', 'polite');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		const { sendAs, sendOnBehalf } = sendResults(status);
		expect(status).toHaveTextContent('Cannot manage the mailbox.');
		expect(destination('Both mailboxes')).toBeChecked();
		expect(toggle('Send As')).toHaveAccessibleDescription(copy.en.hints.sendAs);
		expect(toggle('Send on Behalf')).toHaveAccessibleDescription(copy.en.hints.sendOnBehalf);

		await fireEvent.click(toggle('Full access'));
		expect(status).toHaveTextContent('Can manage the mailbox.');
		expect(toggle('Send As')).not.toBeChecked();
		expect(toggle('Send on Behalf')).not.toBeChecked();
		expect(status).not.toHaveTextContent('Can send.');

		await fireEvent.click(toggle('Send As'));
		await fireEvent.click(toggle('Full access'));
		expect(status).toHaveTextContent('Cannot manage the mailbox.');
		expect(sendAs).toHaveTextContent('Can send.');
		expect(sendOnBehalf).toHaveTextContent('No sending permission.');

		await fireEvent.click(toggle('Send on Behalf'));
		await fireEvent.click(toggle('Send As'));
		expect(sendAs).toHaveTextContent('No sending permission.');
		expect(sendOnBehalf).toHaveTextContent('Can send.');
		expect(screen.getByRole('status')).toBe(status);
	});

	it('previews both copy flags independently and recovers from a blocked destination', async () => {
		render(DelegationSendPreview);
		const status = screen.getByRole('status');
		const { sendAs, sendOnBehalf } = sendResults(status);
		await fireEvent.click(toggle('Send As'));
		await fireEvent.click(toggle('Send on Behalf'));
		await fireEvent.click(toggle(copy.en.flags.sendAs));
		expect(sendAs).toHaveTextContent('Can send. ' + copy.en.policy.delegate_only);
		expect(sendOnBehalf).toHaveTextContent('Can send. ' + copy.en.policy.both);

		await fireEvent.click(destination('Delegator only'));
		expect(sendAs).toHaveTextContent('Sending blocked. ' + copy.en.policy.blocked);
		expect(sendOnBehalf).toHaveTextContent('Can send. ' + copy.en.policy.shared_only);
		expect(toggle('Send As')).toBeChecked();

		await fireEvent.click(toggle(copy.en.flags.sendAs));
		await fireEvent.click(toggle(copy.en.flags.sendOnBehalf));
		expect(sendAs).toHaveTextContent('Can send. ' + copy.en.policy.shared_only);
		expect(sendOnBehalf).toHaveTextContent('Sending blocked. ' + copy.en.policy.blocked);

		await fireEvent.click(destination('Delegate only'));
		expect(status).not.toHaveTextContent('Sending blocked.');
		expect(sendAs).toHaveTextContent('Can send. ' + copy.en.policy.delegate_only);
		expect(sendOnBehalf).toHaveTextContent('Can send. ' + copy.en.policy.delegate_only);
		expect(toggle(copy.en.flags.sendOnBehalf)).not.toBeChecked();
		expect(screen.getByRole('status')).toBe(status);
	});

	it('changes language in place and retains the selected permission, policy and focus', async () => {
		render(DelegationSendPreview);
		const status = screen.getByRole('status');
		const control = toggle('Send on Behalf');
		await fireEvent.click(control);
		await fireEvent.click(destination('Delegator only'));
		await fireEvent.click(toggle(copy.en.flags.sendOnBehalf));
		control.focus();

		for (const language of ['zh', 'de', 'en'] as const) {
			setLocale(language);
			await tick();
			const words = copy[language];
			const region = screen.getByRole('region', { name: words.title });
			expect(region).toHaveAttribute('lang', language);
			expect(region).toHaveTextContent({ zh: '您', de: 'Sie', en: 'You' }[language]);
			expect(toggle(words.labels.sendOnBehalf)).toBe(control);
			expect(control).toHaveFocus();
			expect(control).toBeChecked();
			expect(control).toHaveAccessibleDescription(words.hints.sendOnBehalf);
			expect(destination(words.destinations.shared_only)).toBeChecked();
			expect(toggle(words.flags.sendOnBehalf)).not.toBeChecked();
			expect(screen.getByRole('status', { name: words.result })).toBe(status);
			expect(status).toHaveTextContent(words.blocked);
			expect(status).toHaveTextContent(words.policy.blocked);
		}
	});

	it('isolates permission switches and native radio groups between previews', async () => {
		render(DelegationSendPreview);
		render(DelegationSendPreview);
		const [first, second] = screen.getAllByRole('region').map(region => within(region));
		await fireEvent.click(first.getByRole('radio', { name: 'Delegate only' }));
		await fireEvent.click(first.getByRole('switch', { name: 'Send As' }));
		expect(second.getByRole('radio', { name: 'Both mailboxes' })).toBeChecked();
		expect(second.getByRole('switch', { name: 'Send As' })).not.toBeChecked();
		expect(second.getByRole('status')).not.toHaveTextContent('Can send.');
	});
});
