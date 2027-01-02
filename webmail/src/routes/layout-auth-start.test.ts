import { afterEach, expect, it, vi } from 'vitest';
import { page } from '$app/state';
import { goto } from '$app/navigation';
import { get } from 'svelte/store';

afterEach(() => {
	vi.unstubAllGlobals();
	vi.clearAllMocks();
});

it.each(['/meet/join/meet-slug-1', '/inbox'])('checks the session once when leaving public booking for %s', async (path) => {
	vi.resetModules();
	const { default: Layout } = await import('./+layout.svelte');
	const { authResolution } = await import('$lib/stores/auth');
	const { createRawSnippet, mount, tick, unmount } = await import('svelte');
	const { SvelteURL } = await import('svelte/reactivity');
	const url = new SvelteURL('https://example.test/book/alex');
	Object.assign(page, { url });
	const fetchMock = vi.fn<typeof fetch>().mockResolvedValue(new Response(null, { status: 401 }));
	vi.stubGlobal('fetch', fetchMock);
	const children = createRawSnippet(() => ({ render: () => '<main></main>' }));
	const layout = mount(Layout, { target: document.body, props: { children } });
	try {
		await tick();
		expect(get(authResolution)).toEqual({ state: 'probing', attempt: 0 });
		expect(fetchMock).not.toHaveBeenCalled();
		expect(goto).not.toHaveBeenCalled();

		url.pathname = path;
		await vi.waitFor(() => expect(get(authResolution)).toMatchObject({ state: 'anonymous', status: 401 }));
		await tick();
		if (path === '/inbox') expect(goto).toHaveBeenCalledExactlyOnceWith('/');
		else expect(goto).not.toHaveBeenCalled();

		url.pathname = '/meet/join/second';
		await tick();
		expect(fetchMock).toHaveBeenCalledExactlyOnceWith('/auth/me', expect.objectContaining({ method: 'GET' }));
	} finally {
		await unmount(layout);
	}
});
