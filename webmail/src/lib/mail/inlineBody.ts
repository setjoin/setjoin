import { httpRequest } from '$lib/http';
import type { Email } from '$lib/types/jmap';
import { INLINE_IMAGE_TYPES, MAX_ATTACH_BYTES } from './attachmentLimits';

interface InlineBody {
	html: string;
	resolve?: (signal: AbortSignal) => Promise<string>;
}

function dataUrl(blob: Blob): Promise<string> {
	return new Promise((resolve, reject) => {
		const reader = new FileReader();
		reader.onload = () => resolve(String(reader.result));
		reader.onerror = () => reject(reader.error);
		reader.readAsDataURL(blob);
	});
}

// The sandboxed message has an opaque origin. Only the parent can load an
// authenticated CID image. Work from sanitized markup in an inert template
// and keep the original alt text if a referenced image cannot be loaded.
export function prepareInlineBody(html: string, images: Email['inlineImages']): InlineBody {
	if (!images || !html) return { html };
	const urls = new Set(Object.values(images)
		.filter(hash => /^[a-f0-9]{64}$/.test(hash))
		.map(hash => '/api/blobs/' + hash));
	if (!urls.size) return { html };

	const template = document.createElement('template');
	template.innerHTML = html;
	const refs = new Map<string, HTMLImageElement[]>();
	for (const image of template.content.querySelectorAll('img')) {
		const url = image.getAttribute('src');
		if (!url || !urls.has(url)) continue;
		image.removeAttribute('src');
		const matches = refs.get(url) ?? [];
		matches.push(image);
		refs.set(url, matches);
	}
	if (!refs.size) return { html };

	return {
		html: template.innerHTML,
		async resolve(signal) {
			let remaining = MAX_ATTACH_BYTES;
			for (const [url, elements] of refs) {
				if (signal.aborted || !remaining) break;
				try {
					const response = await httpRequest(url, { signal, loginRedirect: null });
					const type = response.headers.get('content-type')?.split(';')[0].trim().toLowerCase();
					// Include repetitions of the same image in the rendered byte budget.
					const max = Math.floor(remaining / elements.length);
					const length = Number(response.headers.get('content-length'));
					if (!type || !INLINE_IMAGE_TYPES.includes(type) ||
						!Number.isSafeInteger(length) || length <= 0 || length > max) {
						await response.body?.cancel();
						continue;
					}
					const blob = await response.blob();
					if (signal.aborted || blob.size !== length) continue;
					remaining -= blob.size * elements.length;
					const src = await dataUrl(blob.slice(0, blob.size, type));
					if (!signal.aborted) for (const image of elements) image.setAttribute('src', src);
				} catch {
					// Keep the rest of the message readable when a single image is unavailable.
				}
			}
			return template.innerHTML;
		},
	};
}
