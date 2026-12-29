export type Strategy = 'cache-first' | 'network-only' | 'passthrough';
export const SHELL_MANIFEST_PATH = '/critical-shell.v1.json';

const SENSITIVE_PREFIXES = [
	'/api/',
	'/jmap',
	'/.well-known/jmap',
	'/.well-known/setjoin',
	'/auth/',
	'/downloads/',
	'/updates/',
	'/terms/',
	'/blobs/',
	// Same-origin attachment content route — kept in lockstep with the service
	// worker's navigation-shell ban list (service-worker.ts) so the two lists
	// cannot drift: user attachment bytes are never cacheable, exactly as they
	// are never shell-servable.
	'/mail-attachment',
];

function normalizeAssetPath(path: string): string {
	return path.startsWith('/') ? path : `/${path}`;
}

function matchesPrefix(pathname: string, prefix: string): boolean {
	const root = prefix.endsWith('/') ? prefix.slice(0, -1) : prefix;
	return pathname === root || pathname.startsWith(`${root}/`);
}

export function isSensitivePath(pathname: string): boolean {
	try {
		const decoded = decodeURIComponent(pathname);
		if (decoded === SHELL_MANIFEST_PATH || decoded === '/service-worker.js' || /%2f|%5c/i.test(pathname)) return true;
		return SENSITIVE_PREFIXES.some((prefix) => matchesPrefix(decoded, prefix));
	} catch {
		return true;
	}
}

/**
 * Decide how the service worker should handle a request.
 *
 * Cacheability is allowlist-only: a GET is cache-first only when its exact
 * pathname is present in the current build's public-asset manifest. Unknown,
 * query-bearing, credential-bearing, and user-data paths are network-only.
 */
export function chooseStrategy(url: URL, method: string, publicAssets: ReadonlySet<string> = new Set()): Strategy {
	if (method !== 'GET') return 'passthrough';
	if (url.username || url.password || url.href.includes('?') || url.href.includes('#')) return 'network-only';
	if (isSensitivePath(url.pathname)) return 'network-only';
	return publicAssets.has(normalizeAssetPath(url.pathname)) ? 'cache-first' : 'network-only';
}
