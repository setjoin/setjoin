import { SvelteMap, SvelteSet } from 'svelte/reactivity';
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

// Fetch exposes decoded bytes. Stop at the declared limit instead of buffering
// an arbitrarily larger body before checking its size.
async function readImage(body: ReadableStream<Uint8Array>, length: number, type: string, signal: AbortSignal) {
	const reader = body.getReader();
	try {
		const bytes = new Uint8Array(length);
		let offset = 0;
		while (!signal.aborted) {
			const { done, value } = await reader.read();
			if (done) return offset === length ? new Blob([bytes], { type }) : null;
			if (value.byteLength > length - offset) break;
			bytes.set(value, offset);
			offset += value.byteLength;
		}
		await reader.cancel();
		return null;
	} finally {
		reader.releaseLock();
	}
}

// The sandboxed message has an opaque origin. Only the parent can load an
// authenticated CID image. Work from sanitized markup in an inert template
// and keep the original alt text if a referenced image cannot be loaded.
export function prepareInlineBody(html: string, images: Email['inlineImages']): InlineBody {
	if (!images || !html) return { html };
	const urls = new SvelteSet(Object.values(images)
		.filter(hash => typeof hash === 'string' && /^[a-f0-9]{64}$/.test(hash))
		.map(hash => '/api/blobs/' + hash));
	if (!urls.size) return { html };

	const template = document.createElement('template');
	template.innerHTML = html;
	const refs = new SvelteMap<string, number[]>();
	template.content.querySelectorAll('img').forEach((image, index) => {
		const url = image.getAttribute('src');
		if (!url || !urls.has(url)) return;
		image.removeAttribute('src');
		const matches = refs.get(url) ?? [];
		matches.push(index);
		refs.set(url, matches);
	});
	if (!refs.size) return { html };

	const placeholder = template.innerHTML;
	return {
		html: placeholder,
		async resolve(signal) {
			if (signal.aborted) return placeholder;
			// A retry must never inherit another read's authenticated images.
			const output = template.cloneNode(true) as HTMLTemplateElement;
			const targets = output.content.querySelectorAll('img');
			let remaining = MAX_ATTACH_BYTES;
			for (const [url, indexes] of refs) {
				if (signal.aborted || !remaining) break;
				try {
					const response = await httpRequest(url, { signal, loginRedirect: null });
					const type = response.headers.get('content-type')?.split(';')[0].trim().toLowerCase();
					// Include repetitions of the same image in the rendered byte budget.
					const max = Math.floor(remaining / indexes.length);
					const header = response.headers.get('content-length') ?? '';
					const length = Number(header);
					if (response.status !== 200 || !response.body || !type || !INLINE_IMAGE_TYPES.includes(type) ||
						!/^\d+$/.test(header) ||
						!Number.isSafeInteger(length) || length <= 0 || length > max) {
						await response.body?.cancel();
						continue;
					}
					const blob = await readImage(response.body, length, type, signal);
					if (signal.aborted || !blob) continue;
					remaining -= blob.size * indexes.length;
					const src = await dataUrl(blob);
					if (!signal.aborted) for (const index of indexes) targets[index].setAttribute('src', src);
				} catch {
					// Keep the rest of the message readable when a single image is unavailable.
				}
			}
			return signal.aborted ? placeholder : output.innerHTML;
		},
	};
}
