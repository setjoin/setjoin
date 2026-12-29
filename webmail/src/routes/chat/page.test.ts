import { flushSync, mount, unmount } from 'svelte';
import { expect, it, vi } from 'vitest';
import { goto } from '$app/navigation';
import ChatApp from '$lib/components/chat/ChatApp.svelte';
import Page from './+page.svelte';

vi.mock('$app/stores', async () => {
	const { readable } = await import('svelte/store');
	const { SvelteURL } = await import('svelte/reactivity');
	return { page: readable({ url: new SvelteURL('https://example.test/chat?channel=17&seq=42') }) };
});
vi.mock('$app/navigation', () => ({ goto: vi.fn() }));
vi.mock('$lib/components/chat/ChatApp.svelte', () => ({ default: vi.fn(() => ({})) }));

it('handles rejected URL cleanup without retrying or losing the notification target', async () => {
	const cleanup = Promise.reject(new Error('Navigation cancelled'));
	const handleRejection = vi.spyOn(cleanup, 'catch');
	vi.mocked(goto).mockReturnValueOnce(cleanup);

	const page = mount(Page, { target: document.createElement('div') });
	try {
		flushSync();
		expect(handleRejection).toHaveBeenCalledWith(expect.any(Function));
		await expect(handleRejection.mock.results[0].value).resolves.toBeUndefined();
		flushSync();
		expect(goto).toHaveBeenCalledTimes(1);
		expect(ChatApp).toHaveBeenCalledWith(
			expect.anything(),
			expect.objectContaining({ deepLinkChannel: 17, deepLinkSeq: 42 })
		);
	} finally {
		await unmount(page);
	}
});
