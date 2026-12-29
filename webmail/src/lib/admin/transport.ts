import { httpRequest, type HttpOptions } from '$lib/http';

// All admin paths are app JSON served below the gateway's canonical /api mux.
const API_BASE = '/api';

// Deliberately not async: preserve the direct Promise returned by httpRequest
// and avoid an extra thenable-resolution microtask in component tests.
export function adminFetch(path: string, opts: HttpOptions = {}): Promise<Response> {
	const headers: Record<string, string> =
		opts.headers instanceof Headers || Array.isArray(opts.headers)
			? Object.fromEntries(new Headers(opts.headers))
			: { ...opts.headers };
	const hasExplicitCT = Object.keys(headers).some((key) => key.toLowerCase() === 'content-type');
	if (!hasExplicitCT && !(opts.body instanceof FormData)) {
		headers['Content-Type'] = 'application/json';
	}
	return httpRequest(API_BASE + path, {
		...opts,
		headers,
		cache: 'no-store',
		loginRedirect: '/login',
		forbiddenMessage: 'Admin access required'
	});
}
