import { describe, expect, it, vi, beforeEach } from 'vitest';
import { httpRequest } from '$lib/http';
import { prepareInlineBody } from './inlineBody';

vi.mock('$lib/http', () => ({ httpRequest: vi.fn() }));

const hash = 'a'.repeat(64);
const url = '/api/blobs/' + hash;
const cid = { 'cid:logo': hash };
const src = '<img alt="logo" src="' + url + '">';
const load = vi.mocked(httpRequest);

function image(mime = 'image/png', size = 3): Response {
	return {
		headers: new Headers({ 'Content-Type': mime, 'Content-Length': String(size) }),
		blob: async () => new Blob(['png'], { type: mime }),
	} as Response;
}

beforeEach(() => { load.mockReset(); });

describe('sandboxed mail body', () => {
	it('fetches each displayed CID once from the authenticated gateway, leaving body text and web images alone', async () => {
		const body = '<p>' + url + '</p><img src="https://example.test/badge">' + src + src;
		const view = prepareInlineBody(body, { ...cid, 'cid:other': 'b'.repeat(64) });
		expect(view.html).toBe('<p>' + url + '</p><img src="https://example.test/badge"><img alt="logo"><img alt="logo">');
		expect(load).not.toHaveBeenCalled();
		const controller = new AbortController();
		load.mockResolvedValue(image());
		const html = await view.resolve!(controller.signal);
		expect(load).toHaveBeenCalledOnce();
		expect(load).toHaveBeenCalledWith(url, expect.objectContaining({ signal: controller.signal }));
		expect(html).toContain('<p>' + url + '</p><img src="https://example.test/badge">');
		expect(html.match(/data:image\/png;base64,cG5n/g)).toHaveLength(2);
	});

	it('does no work for ordinary HTML or hashes absent from the attachment map', () => {
		expect(prepareInlineBody('<p>plain</p>', cid)).toEqual({ html: '<p>plain</p>' });
		expect(prepareInlineBody(src, { 'cid:other': 'b'.repeat(64) })).toEqual({ html: src });
		expect(load).not.toHaveBeenCalled();
	});

	it.each([
		['unavailable', undefined],
		['non-image', image('text/plain')],
		['vector', image('image/svg+xml')],
		['oversized', image('image/jpeg', 26 * 1024 * 1024)],
	])('retains alt text and omits an %s image', async (_reason, response) => {
		if (response) load.mockResolvedValue(response);
		else load.mockRejectedValue(new Error('unavailable'));
		const view = prepareInlineBody(src, cid);
		expect(await view.resolve!(new AbortController().signal)).toBe('<img alt="logo">');
	});

	it('leaves a cancelled view unpopulated and avoids further reads', async () => {
		const view = prepareInlineBody(src, cid);
		const controller = new AbortController();
		controller.abort();
		expect(await view.resolve!(controller.signal)).toBe(view.html);
		expect(load).not.toHaveBeenCalled();
	});
});
