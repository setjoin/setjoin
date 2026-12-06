// Paths reached during enrolled mail-cache bootstrap and recovery capture.
export function isRecoverySourcePath(path: string): boolean {
	if (typeof path !== 'string') return false;
	return /^\/jmap\/recovery-raw\/[1-9]\d*\/[1-9]\d*$/.test(path) ||
		/^\/jmap\/download\/[1-9]\d*\/[a-f0-9]{64}\/recovery\.bin\?type=application\/octet-stream$/.test(path);
}

export function isNativeMailReadPath(path: string): boolean {
	return path === '/auth/me' || path === '/.well-known/jmap' || path === '/.well-known/setjoin' ||
		path === '/jmap' || isRecoverySourcePath(path);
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
