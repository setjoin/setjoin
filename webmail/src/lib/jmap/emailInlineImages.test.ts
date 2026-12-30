import { afterEach, describe, expect, it, vi } from 'vitest';
import { prepareInlineBody } from '$lib/mail/inlineBody';
import { renderEmailBodyHTML, sanitizeHTML } from '$lib/sanitize';
import { emailGet, FULL_EMAIL_PROPS } from './client';

const small = 'a'.repeat(64);
const large = 'b'.repeat(64);

function image(bytes: string) {
	const blob = new Blob([bytes], { type: 'image/png' });
	return {
		ok: true, status: 200, blob: async () => blob,
		headers: new Headers({ 'content-type': blob.type, 'content-length': String(blob.size) }),
	};
}

afterEach(() => { vi.unstubAllGlobals(); });

describe('Email/get inline image references', () => {
	it('keeps filenames and resolves overlapping and mixed-case image sources through the reader', async () => {
		const attachments = [
			{ blobId: small, name: '小.png', type: 'image/png', cid: 'logo@x.test', disposition: 'inline', size: 3 },
			{ blobId: large, name: '大.png', type: 'image/png', cid: 'logo@x.test.cn', disposition: 'inline', size: 3 },
			{ blobId: 'c'.repeat(64), name: 'März 报告.pdf', type: 'application/pdf', cid: 'file@x.test', disposition: 'attachment', size: 120 },
		];
		const bodyHTML = '<p>See cid:logo@x.test</p><img src="cid:logo@x.test.cn" alt="cid:logo@x.test">' +
			'<img src="CID:Logo&#64;X.TEST"><img src="cid:logo@x.test"><img src="cid:file@x.test">';
		const inlineImages = { 'cid:logo@x.test': small, 'cid:logo@x.test.cn': large };
		const list = [
			{ id: '7', mailboxIds: { '9': true }, hasAttachment: true, attachments, inlineImages, bodyHTML },
			{ id: '8', mailboxIds: { '9': true }, hasAttachment: false, attachments: [], inlineImages: null,
				bodyHTML: '<p>See cid:logo@x.test</p><img src="cid:logo@x.test">' },
		];
		const fetch = vi.fn()
			.mockResolvedValueOnce(new Response(JSON.stringify({
				methodResponses: [['Email/get', { accountId: '42', state: '8', list, notFound: [] }, '0']],
			})))
			.mockResolvedValueOnce(image('big'))
			.mockResolvedValueOnce(image('min'));
		vi.stubGlobal('fetch', fetch);

		const [mail, empty] = await emailGet(['7', '8'], FULL_EMAIL_PROPS, undefined, '42');
		expect(JSON.parse(fetch.mock.calls[0][1].body).methodCalls[0][1].properties)
			.toEqual(expect.arrayContaining(['attachments', 'inlineImages', 'bodyHTML']));
		const html = renderEmailBodyHTML(mail);
		expect(html).toContain('<p>See cid:logo@x.test</p>');
		expect(html).toContain('alt="cid:logo@x.test"');
		expect(html).toContain('src="cid:file@x.test"');
		const view = prepareInlineBody(html, mail.inlineImages);
		const rendered = await view.resolve!(new AbortController().signal);
		expect(fetch.mock.calls.slice(1).map(([url]) => url)).toEqual(['/api/blobs/' + large, '/api/blobs/' + small]);
		expect(rendered.match(/data:image\/png;base64,[A-Za-z0-9]+/g)).toEqual([
			'data:image/png;base64,Ymln', 'data:image/png;base64,bWlu', 'data:image/png;base64,bWlu',
		]);
		expect(mail.attachments).toEqual(attachments);
		expect(mail.bodyHTML).toBe(bodyHTML);
		expect(empty.attachments).toEqual([]);
		expect(renderEmailBodyHTML(empty)).toBe(empty.bodyHTML);
		expect(renderEmailBodyHTML(mail)).toBe(html);
	});

	it('keeps ambiguous and unmatched IDs unresolved and scopes each lookup to its message', () => {
		const bodyHTML = '<img src="cid:logo@x.test"><img src="cid:logo@x.test.cn">';
		const inlineImages = { 'cid:logo@x.test': small, 'cid:LOGO@x.test': large };
		expect(renderEmailBodyHTML({ bodyHTML, inlineImages })).toBe(bodyHTML);
		expect(renderEmailBodyHTML({ bodyHTML, inlineImages: { 'cid:logo@x.test': large } }))
			.toBe(`<img src="/api/blobs/${large}"><img src="cid:logo@x.test.cn">`);
		expect(renderEmailBodyHTML({ bodyHTML })).toBe(bodyHTML);
		expect(sanitizeHTML(bodyHTML)).toBe('<img><img>');
	});

	it('keeps percent escapes literal when matching an image reference', () => {
		const bodyHTML = '<img src="cid:chart%2E1@x.test">';
		expect(renderEmailBodyHTML({ bodyHTML, inlineImages: { 'cid:chart.1@x.test': small } })).toBe(bodyHTML);
	});
});
