export function isNativeMailReadPath(path: string): boolean {
	return path === '/auth/me' || path === '/.well-known/jmap' || path === '/.well-known/setjoin' ||
		path === '/jmap';
}

export interface NativeMailRead {
	path: string;
	method: string;
	body?: string;
	headers: Record<string, string>;
}

export interface NativeMailReply {
	status: number;
	headers: Record<string, string>;
	bytes: Uint8Array<ArrayBuffer>;
}
