import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/svelte/svelte5';
const assistComplete = vi.hoisted(() => vi.fn());
vi.mock('$lib/admin/assist', async (importOriginal) => ({ ...(await importOriginal<object>()), assistComplete }));
import AssistDrawer from './AssistDrawer.svelte';

describe('AssistDrawer', () => {
	beforeEach(() => { vi.clearAllMocks(); assistComplete.mockResolvedValue({ content: 'Check **queue**\n`mailctl status`' }); });
	it('stays absent while closed and closes through Escape or the button', async () => {
		const onClose = vi.fn(); const { rerender } = render(AssistDrawer, { open: false, onClose });
		expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
		await rerender({ open: true, onClose });
		const dialog = screen.getByRole('dialog', { name: 'Assist' });
		await fireEvent.keyDown(dialog, { key: 'Escape' });
		expect(onClose).toHaveBeenCalledTimes(1);
		await fireEvent.click(screen.getByRole('button', { name: 'Close' }));
		expect(onClose).toHaveBeenCalledTimes(2);
	});

	it('sends sanitized history from Enter and renders rich assistant output', async () => {
		render(AssistDrawer, { open: true });
		const input = screen.getByPlaceholderText('Ask about alerts, queue, threats…');
		await fireEvent.input(input, { target: { value: '<unsafe> status' } });
		await fireEvent.keyDown(input, { key: 'Enter' });
		await waitFor(() => expect(assistComplete).toHaveBeenCalled());
		expect(screen.getByText('<unsafe> status')).toBeInTheDocument();
		expect(document.querySelector('script')).toBeNull();
		expect(screen.getByText('queue')).toBeInTheDocument();
		expect(screen.getByText('mailctl status')).toBeInTheDocument();
		const payload = assistComplete.mock.calls[0][0];
		expect(payload.messages.at(-1)).toEqual({ role: 'user', content: '<unsafe> status' });
	});

	it('runs a suggested question and surfaces a bounded service error', async () => {
		assistComplete.mockRejectedValueOnce(new Error('assistant unavailable'));
		render(AssistDrawer, { open: true });
		const suggestions = screen.getAllByRole('button').filter((b) => b.classList.contains('assist-suggested'));
		await fireEvent.click(suggestions[0]);
		await waitFor(() => expect(screen.getByText('assistant unavailable')).toBeInTheDocument());
	});

	function liveStatus(): string {
		return screen
			.queryAllByRole('status')
			.map((node) => `${node.textContent ?? ''} ${node.getAttribute('aria-label') ?? ''}`)
			.join(' ')
			.trim();
	}

	it('announces pending and then confirmed for a delayed response', async () => {
		let resolveResponse: (value: { content: string }) => void = () => {};
		const delayed = new Promise<{ content: string }>((resolve) => {
			resolveResponse = resolve;
		});
		assistComplete.mockReturnValueOnce(delayed);
		render(AssistDrawer, { open: true });
		const input = screen.getByPlaceholderText('Ask about alerts, queue, threats…');
		await fireEvent.input(input, { target: { value: 'Summarize the queue' } });
		await fireEvent.keyDown(input, { key: 'Enter' });
		let pendingText = '';
		await waitFor(() => {
			pendingText = liveStatus();
			expect(pendingText).toMatch(/sending|thinking|waiting|pending|loading|working|request|asking|responding|processing|generating|in progress/i);
		});
		resolveResponse({ content: 'Queue is clear' });
		await waitFor(() => expect(screen.getByText('Queue is clear')).toBeInTheDocument());
		await waitFor(() => {
			const settledText = liveStatus();
			expect(settledText).not.toBe('');
			expect(settledText).not.toBe(pendingText);
			expect(settledText).toMatch(/reply|replied|responded|response|received|ready|complete|done|success|finish|answered|deliver|confirm/i);
		});
	});

	it('announces pending and then failure for a rejected delayed response', async () => {
		let rejectResponse: (reason: Error) => void = () => {};
		const delayed = new Promise<{ content: string }>((_, reject) => {
			rejectResponse = reject;
		});
		assistComplete.mockReturnValueOnce(delayed);
		render(AssistDrawer, { open: true });
		const input = screen.getByPlaceholderText('Ask about alerts, queue, threats…');
		await fireEvent.input(input, { target: { value: 'Summarize the queue' } });
		await fireEvent.keyDown(input, { key: 'Enter' });
		let pendingText = '';
		await waitFor(() => {
			pendingText = liveStatus();
			expect(pendingText).toMatch(/sending|thinking|waiting|pending|loading|working|request|asking|responding|processing|generating|in progress/i);
		});
		rejectResponse(new Error('assistant unavailable'));
		await waitFor(() => expect(screen.getByText('assistant unavailable')).toBeInTheDocument());
		await waitFor(() => {
			const settledText = liveStatus();
			expect(settledText).not.toBe('');
			expect(settledText).not.toBe(pendingText);
			expect(settledText).toMatch(/fail|error|unavailable|problem|wrong|reject|unable|unsuccess|could not/i);
		});
	});

	it('returns focus to the opener when a pending request is closed', async () => {
		assistComplete.mockReturnValueOnce(new Promise<{ content: string }>(() => {}));
		const trigger = document.createElement('button');
		trigger.type = 'button';
		trigger.textContent = 'Open assist';
		document.body.appendChild(trigger);
		try {
			const onClose = vi.fn();
			const { rerender } = render(AssistDrawer, { open: false, onClose });
			trigger.focus();
			await rerender({ open: true, onClose });
			const input = screen.getByPlaceholderText('Ask about alerts, queue, threats…');
			await fireEvent.input(input, { target: { value: 'Dismiss while waiting' } });
			await fireEvent.keyDown(input, { key: 'Enter' });
			await fireEvent.click(screen.getByRole('button', { name: 'Close' }));
			expect(onClose).toHaveBeenCalledTimes(1);
			await rerender({ open: false, onClose });
			expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
			await waitFor(() => expect(document.activeElement).toBe(trigger));
		} finally {
			trigger.remove();
		}
	});
});
