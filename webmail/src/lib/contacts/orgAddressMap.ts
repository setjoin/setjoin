import { SvelteSet } from 'svelte/reactivity';

/** The organization supplies both the template and its independent host allowlist. */
export interface OrgAddressMapConfig {
	readonly enabled: boolean;
	readonly allowedHosts: readonly string[];
	readonly template: string;
}

export interface MapContext {
	readonly config?: OrgAddressMapConfig | null;
	readonly online: boolean;
	readonly serviceAvailable: boolean;
}

export interface MapLocation {
	/** One postal address in its original local order. GAL addresses are email aliases. */
	readonly address: string;
	readonly coordinates?: Readonly<{ latitude: number; longitude: number }>;
}

type MapNotice = Readonly<{
	destinationHost: string;
	shares: 'address' | 'coordinates';
}>;

type MapLink = Readonly<{ href: string; rel: 'noopener noreferrer' }>;

export type AddressMapReview =
	| Readonly<{ kind: 'copy-only'; copyText: string }>
	| Readonly<{
			kind: 'confirm';
			copyText: string;
			notice: MapNotice;
			decide: (action: 'open' | 'cancel', current: MapContext) => MapLink | null;
	  }>;

function approvedProvider(context: MapContext): { template: string; notice: MapNotice } | null {
	const { config, online, serviceAvailable } = context;
	if (online !== true || serviceAvailable !== true || config?.enabled !== true) return null;

	const { template, allowedHosts } = config;
	if (typeof template !== 'string' || !Array.isArray(allowedHosts)) return null;
	const match = /^https:\/\/([a-z0-9.-]+)(\/[\w.~/-]*)?\?(.+)$/i.exec(template);
	if (!match) return null;

	const host = match[1].toLowerCase();
	const allowed = allowedHosts.some(
		(entry: unknown) => typeof entry === 'string' && entry.toLowerCase() === host
	);
	const dnsLabel = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
	if (!allowed || host.length > 253 || !host.split('.').every((label) => dnsLabel.test(label))) {
		return null;
	}
	try {
		// Reject browser rewrites such as abbreviated IPs and parent path segments.
		const url = new URL(template);
		if (url.hostname !== host || url.pathname !== (match[2] ?? '/')) return null;
	} catch {
		return null;
	}
	const shares = sharedFields(match[3]);
	if (!shares) return null;
	return { template, notice: Object.freeze({ destinationHost: host, shares }) };
}

/** Only whole query values can vary. A template must share exactly one kind of location. */
function sharedFields(query: string): MapNotice['shares'] | null {
	const keys = new SvelteSet<string>();
	const slots: string[] = [];
	for (const pair of query.split('&')) {
		const match = /^([\w.-]+)=([\w.~-]+|\{address\}|\{lat\}|\{lon\}|\{lat\},\{lon\})$/.exec(pair);
		if (!match || keys.has(match[1])) return null;
		keys.add(match[1]);
		if (match[2].startsWith('{')) slots.push(match[2]);
	}
	const fields = slots.sort().join(',');
	if (fields === '{address}') return 'address';
	return fields === '{lat},{lon}' ? 'coordinates' : null;
}

function encodeAddress(address: string): string {
	// RFC 3986 query component, including punctuation left literal by encodeURIComponent.
	return encodeURIComponent(address).replace(
		/[!'()*]/g,
		(char) => '%' + char.charCodeAt(0).toString(16).toUpperCase()
	);
}

function coordinate(value: number, limit: number): string | null {
	if (!Number.isFinite(value) || Math.abs(value) > limit) return null;
	// Expand small exponents without rounding the point or using locale-specific digits.
	const [digits, exponent] = Math.abs(value).toString().split('e-');
	if (!exponent) return String(value);
	return (value < 0 ? '-0.' : '0.') + '0'.repeat(Number(exponent) - 1) + digits.replace('.', '');
}

/** Call on a user gesture. Only the redacted notice belongs in the confirmation dialog. */
export function reviewOrgAddressMap(location: MapLocation, context: MapContext): AddressMapReview {
	const copyText = typeof location.address === 'string' ? location.address.trim() : '';
	const fallback = Object.freeze({ kind: 'copy-only', copyText } as const);
	const provider = approvedProvider(context);
	if (!provider || !copyText) return fallback;
	const { template, notice } = provider;

	let buildHref: () => string;
	if (notice.shares === 'address') {
		const address = copyText.replace(/\s+/gu, ' ');
		if (/[\p{Cc}\p{Cs}]/u.test(address)) return fallback;
		buildHref = () => template.replace('{address}', encodeAddress(address));
	} else {
		const point = location.coordinates;
		if (!point) return fallback;
		const lat = coordinate(point.latitude, 90);
		const lon = coordinate(point.longitude, 180);
		if (lat === null || lon === null) return fallback;
		buildHref = () => template.replace('{lat}', lat).replace('{lon}', lon);
	}

	return Object.freeze({
		kind: 'confirm',
		copyText,
		notice,
		decide(action: 'open' | 'cancel', current: MapContext): MapLink | null {
			if (action !== 'open' || approvedProvider(current)?.template !== template) return null;
			return Object.freeze({ href: buildHref(), rel: 'noopener noreferrer' });
		}
	});
}
