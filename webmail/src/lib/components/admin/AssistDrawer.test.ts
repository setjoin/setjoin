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

	it.each(['suggestion', 'keyboard'] as const)('keeps Escape reachable after %s submission changes the focused control', async (source) => {
		const { t } = await import('$lib/i18n');
		const reply = Promise.withResolvers<{ content: string }>();
		assistComplete.mockReturnValueOnce(reply.promise);
		const close = vi.fn();
		render(AssistDrawer, { open: true, onClose: close });
		const dialog = screen.getByRole('dialog');
		if (source === 'suggestion') {
			const preset = screen.getByRole('button', { name: t('admin.assist.q_alerts') });
			preset.focus();
			await fireEvent.click(preset);
		} else {
			const box = screen.getByRole('textbox');
			await fireEvent.input(box, { target: { value: 'Review the queue' } });
			box.focus();
			await fireEvent.keyDown(box, { key: 'Enter' });
		}
		expect(assistComplete).toHaveBeenCalledTimes(1);
		expect(dialog).toHaveFocus();
		reply.resolve({ content: 'Example reply' });
		await waitFor(() => expect(liveStatus()).toContain('Example reply'));
		expect(dialog.contains(document.activeElement)).toBe(true);
		await fireEvent.keyDown(document.activeElement ?? document.body, { key: 'Escape' });
		expect(close).toHaveBeenCalledTimes(1);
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

	it('sends the locale-matched answer-language instruction for every preset question', async () => {
		const { locale, switchLocale, t } = await import('$lib/i18n');
		const { get } = await import('svelte/store');
		const previousLocale = get(locale);
		const presetKeys = ['admin.assist.q_alerts', 'admin.assist.q_queue', 'admin.assist.q_threats'] as const;
		const cases: { code: 'en' | 'zh' | 'de'; expected: RegExp }[] = [
			{ code: 'en', expected: /answer in [^.\n]*\b(?:english|en)\b/i },
			{ code: 'zh', expected: /answer in [^.\n]*(?:\b(?:chinese|zh)\b|中文)/i },
			{ code: 'de', expected: /answer in [^.\n]*\b(?:german|deutsch|de)\b/i },
		];
		try {
			for (const { code, expected } of cases) {
				await switchLocale(code);
				for (const key of presetKeys) {
					assistComplete.mockClear();
					const { unmount } = render(AssistDrawer, { open: true });
					try {
						await fireEvent.click(screen.getByRole('button', { name: t(key) }));
						await waitFor(() => expect(assistComplete).toHaveBeenCalledTimes(1));
						const request: { messages: { role: string; content: string }[] } = assistComplete.mock.calls[0][0];
						expect(request).toMatchObject({
							locale: { en: 'en-US', zh: 'zh-CN', de: 'de-DE' }[code],
							context: 'Setjoin admin console'
						});
						const system = request.messages.find((message) => message.role === 'system');
						expect(system?.content ?? '').toMatch(expected);
					} finally {
						unmount();
					}
				}
			}
		} finally {
			await switchLocale(previousLocale);
		}
	});

	it('does not replay an earlier response in the live status when a second message completes', async () => {
		let resolveFirst!: (value: { content: string }) => void;
		const first = new Promise<{ content: string }>((resolve) => {
			resolveFirst = resolve;
		});
		assistComplete.mockReturnValueOnce(first);
		render(AssistDrawer, { open: true });
		const input = screen.getByPlaceholderText('Ask about alerts, queue, threats…');
		await fireEvent.input(input, { target: { value: 'First.test queue summary' } });
		await fireEvent.keyDown(input, { key: 'Enter' });
		await waitFor(() => expect(liveStatus()).toMatch(/sending|thinking|waiting|pending|loading|working|request|asking|responding|processing|generating|in progress/i));
		resolveFirst({ content: 'First.test reply alpha' });
		await waitFor(() => expect(screen.getByText('First.test reply alpha')).toBeInTheDocument());
		await waitFor(() => expect(liveStatus()).toMatch(/reply|replied|responded|response|received|ready|complete|done|success|finish|answered|deliver|confirm/i));

		let resolveSecond!: (value: { content: string }) => void;
		const second = new Promise<{ content: string }>((resolve) => {
			resolveSecond = resolve;
		});
		assistComplete.mockReturnValueOnce(second);
		await fireEvent.input(input, { target: { value: 'Second.test queue summary' } });
		await fireEvent.keyDown(input, { key: 'Enter' });
		let secondPending = '';
		await waitFor(() => {
			secondPending = liveStatus();
			expect(secondPending).toMatch(/sending|thinking|waiting|pending|loading|working|request|asking|responding|processing|generating|in progress/i);
			expect(secondPending).not.toContain('First.test reply alpha');
		});
		resolveSecond({ content: 'Second.test reply beta' });
		await waitFor(() => expect(screen.getByText('Second.test reply beta')).toBeInTheDocument());
		await waitFor(() => {
			const secondSettled = liveStatus();
			expect(secondSettled).not.toBe(secondPending);
			expect(secondSettled).toMatch(/reply|replied|responded|response|received|ready|complete|done|success|finish|answered|deliver|confirm/i);
			expect(secondSettled).not.toContain('First.test reply alpha');
		});
	});
});
