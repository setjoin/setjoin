import { SvelteSet, SvelteURL } from 'svelte/reactivity';
import {
	parseVCard,
	serializeVCard,
	type VCardPreview
} from '$lib/contacts/vcardExchange';
import {
	reviewOrgAddressMap,
	type AddressMapReview,
	type MapContext,
	type MapLocation
} from '$lib/contacts/orgAddressMap';

export type CardResult =
	| { kind: 'ready'; preview: VCardPreview; wire: string }
	| { kind: 'unsupported' | 'invalid' | 'oversized' };

const cardMime = /^text\/(?:x-)?vcard(?: *; *charset *= *(?:utf-8|"utf-8"))?$/i;
const disallowedText = /[\p{Bidi_Control}\p{Cs}\uFFFD]/u;

export function hasVisibleText(text: unknown): boolean {
	return typeof text === 'string' && /[^\s\p{Cc}\p{Default_Ignorable_Code_Point}]/u.test(text);
}

function externalHost(host: string): boolean {
	return host.length <= 253 && /\.[a-z]{2,63}$/i.test(host) &&
		!/\.(?:localhost|local|internal|lan|home|arpa)$/i.test(host) &&
		host.split('.').every((label) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(label));
}

function httpsReference(value: string): boolean {
	const host = /^https:\/\/([a-z0-9.-]+)(?=[/?#]|$)/i.exec(value)?.[1];
	return !!host && externalHost(host) && !/%(?![a-f0-9]{2})|%(?:00|0a|0d)/i.test(value);
}

// The shared parser drops parameters. Inspect the original unfolded PHOTO as well,
// so contradictory media types cannot survive as an apparently safe reference.
// No inline data, remote loading or MIME inference from arbitrary query strings.
function validPhoto(input: string, url: string): boolean {
	const lines = input.replace(/\r?\n[ \t]/g, '').split(/\r?\n/);
	const photos = lines.filter((line) => /^(?:[a-z0-9-]+\.)?photo[;:]/i.test(line));
	if (!photos.length) return !url;
	if (photos.length !== 1 || !httpsReference(url)) return false;
	const extension = /^https:\/\/[a-z0-9.-]+\/[\w./~-]+\.(png|jpe?g)$/i.exec(url)?.[1];
	if (!extension || new SvelteURL(url).href.toLowerCase() !== url.toLowerCase()) return false;
	const format = extension.toLowerCase() === 'png' ? 'png' : 'jpeg';
	const header = photos[0].slice(0, photos[0].indexOf(':')).toLowerCase();
	const params = header.split(';').slice(1);
	return new SvelteSet(params).size === params.length && params.every((param) =>
		param === 'value=uri' || param === 'type=' + format || param === 'mediatype=image/' + format
	);
}

/** UTF-8 decoded input only. Rebuild from public fields, never pass through raw content. */
export function sanitizeVCard(input: string, mimeType: string): CardResult {
	if (typeof mimeType !== 'string' || mimeType.length > 128 || !cardMime.test(mimeType)) {
		return { kind: 'unsupported' };
	}
	try {
		// Enforces the wire, unfolded line, property and list limits before extra scans.
		const preview = parseVCard(input);
		const { fields } = preview;
		if (!hasVisibleText(fields.displayName) || disallowedText.test(input) ||
			!validPhoto(input, fields.photoUrl) || !fields.urls.every(httpsReference)) {
			return { kind: 'invalid' };
		}
		const wire = serializeVCard(fields, preview.version);
		return { kind: 'ready', preview, wire };
	} catch (error) {
		return { kind: error instanceof RangeError ? 'oversized' : 'invalid' };
	}
}

const unavailable: MapContext = { online: false, serviceAvailable: false };

export function isValidPostalAddress(address: unknown): address is string {
	// Check for lone surrogates before stripping line breaks can join two invalid halves.
	return typeof address === 'string' && address.length <= 1024 && hasVisibleText(address) &&
		!disallowedText.test(address) && !/\p{Cc}/u.test(address.replace(/\r?\n/g, ''));
}

/** Only a separate postal selection may reach the organization provider. */
export function reviewAddressMap(
	location: MapLocation,
	context?: MapContext | null
): AddressMapReview | null {
	if (!isValidPostalAddress(location.address)) return null;

	const review = reviewOrgAddressMap(location, context ?? unavailable);
	if (review.kind === 'confirm' && !externalHost(review.notice.destinationHost)) {
		return { kind: 'copy-only', copyText: review.copyText };
	}
	return review;
}
