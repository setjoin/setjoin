/** Meeting codes are opaque. Preserve case and supported legacy lengths. */
export function isMeetingCode(value: unknown): value is string {
	return typeof value === 'string' && /^[a-zA-Z0-9_-]+$/.test(value);
}

/** Extract only the local resolver's input. Never navigate to pasted text. */
export function meetingCode(raw: string, origin: string): string | null {
	const text = raw.trim();
	if (isMeetingCode(text)) return text;
	if (!/^(?:\/meet\/|\/meet\?|https?:\/\/)/i.test(text) || /[\s\\#]/.test(text)) return null;
	try {
		const url = new URL(text, origin);
		if (url.origin !== origin || url.username || url.password) return null;
		if (url.pathname === '/meet' && url.searchParams.size === 1) {
			const slug = url.searchParams.get('slug');
			return isMeetingCode(slug) ? slug : null;
		}
		const guest = /^\/meet\/join\/([^/]+)$/.exec(url.pathname);
		return guest && !url.search && isMeetingCode(guest[1]) ? guest[1] : null;
	} catch {
		return null;
	}
}
