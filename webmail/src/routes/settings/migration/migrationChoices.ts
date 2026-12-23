export type Source = 'imap' | 'ews' | 'm365';
export type Action = 'pause' | 'resume' | 'cancel';

const MAX_UPLOAD_BYTES = 64 * 1024 * 1024;
const MULTIPART_OVERHEAD_BYTES = 16 * 1024;
const MAX_FILE_BYTES = MAX_UPLOAD_BYTES - MULTIPART_OVERHEAD_BYTES;

export function validPort(text: string): number | null {
	if (!/^[1-9]\d{0,4}$/.test(text)) return null;
	const port = Number(text);
	return port <= 65535 ? port : null;
}

export function validMode(mode: string): boolean {
	return mode === 'tls' || mode === 'starttls';
}

export function filesProblem(ics: File | null, vcf: File | null): 'empty' | 'large' | null {
	const files = [ics, vcf].filter((file): file is File => file !== null);
	if (files.length === 0) return 'empty';
	if (files.some((file) => file.size === 0)) return 'empty';
	const total = files.reduce((sum, file) => sum + file.size, 0);
	if (!Number.isSafeInteger(total)) return 'large';
	return total > MAX_FILE_BYTES ? 'large' : null;
}

export function sourceList(ics: File | null, vcf: File | null): string {
	const sources = ['imap'];
	if (ics !== null && ics.size > 0) sources.push('ics');
	if (vcf !== null && vcf.size > 0) sources.push('vcf');
	return sources.join('|');
}

export function isTerminal(status: string): boolean {
	return status === 'completed' || status === 'failed' || status === 'cancelled';
}

export function legalActions(status: string): Action[] {
	switch (status) {
		case 'pending':
		case 'testing':
			return ['cancel'];
		case 'fetching':
		case 'importing':
			return ['pause', 'cancel'];
		case 'paused':
			return ['resume', 'cancel'];
		default:
			return [];
	}
}
