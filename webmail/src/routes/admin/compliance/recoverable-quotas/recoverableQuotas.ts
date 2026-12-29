export const protections = ['litigationHold', 'inPlaceHold', 'worm', 'dpv'] as const;
export const folders = ['Deletions', 'Versions', 'Purges', 'DiscoveryHolds'] as const;
export const quotaFields = ['used', 'warning', 'prohibitSend', 'prohibitSendReceive'] as const;

type Protection = (typeof protections)[number];
type Folder = (typeof folders)[number];
type QuotaField = (typeof quotaFields)[number];

// A positive signal always wins. Only four explicit negatives clear the preview.
export function holdDecision(flags: Partial<Record<Protection, unknown>> | null) {
	const active = protections.filter(key => flags?.[key] === true);
	if (active.length) return { blocked: true, reason: 'held', active } as const;
	if (protections.some(key => flags?.[key] !== false)) {
		return { blocked: true, reason: 'unknownHold', active } as const;
	}
	return { blocked: false, reason: 'clear', active } as const;
}

export const bytesPerMiB = 1024 * 1024;
export const maxMiB = Math.floor(Number.MAX_SAFE_INTEGER / bytesPerMiB);

export function parseMiB(input: string): number | null {
	// Validate the original digits before conversion can round a fractional input.
	if (!/^[0-9]+$/.test(input)) return null;
	const bytes = Number(input) * bytesPerMiB;
	return Number.isSafeInteger(bytes) ? bytes : null;
}

function validBytes(value: unknown): value is number {
	return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
}

type StorageResult =
	| { total: number }
	| { error: 'invalidFolder'; folder: Folder }
	| { error: 'overflow' };

export function recoverableTotal(folderBytes: Partial<Record<Folder, number | null>>): StorageResult {
	let total = 0;
	for (const folder of folders) {
		const bytes = folderBytes[folder];
		if (!validBytes(bytes)) return { error: 'invalidFolder', folder };
		if (bytes > Number.MAX_SAFE_INTEGER - total) return { error: 'overflow' };
		total += bytes;
	}
	return { total };
}

// Mailbox usage is independent of Recoverable Items storage and hold state.
export function quotaLevel(bytes: Partial<Record<QuotaField, number | null>>) {
	const { used, warning, prohibitSend, prohibitSendReceive } = bytes;
	if (!validBytes(used) || !validBytes(warning) || warning === 0 ||
		!validBytes(prohibitSend) || prohibitSend === 0 ||
		!validBytes(prohibitSendReceive) || prohibitSendReceive === 0) return 'invalidQuota';
	if (warning > prohibitSend || prohibitSend > prohibitSendReceive) return 'unordered';
	if (used >= prohibitSendReceive) return 'sendReceiveBlocked';
	if (used >= prohibitSend) return 'sendBlocked';
	if (used >= warning) return 'warned';
	return 'belowWarning';
}

type PreviewStatus = 'delivered' | 'deferred' | 'bounced' | 'queued' | 'unknown';

function deliveryStatus(status: unknown): PreviewStatus {
	switch (status) {
		case 'delivered':
		case 'deferred':
		case 'bounced':
		case 'queued':
			return status;
		default:
			return 'unknown';
	}
}

// One latest status per recipient. Never forward addresses, identifiers or SMTP diagnostics.
export function trackingPreview(recipients: readonly { readonly status: unknown }[]) {
	return recipients.map((row, index) => ({
		ordinal: index + 1,
		status: deliveryStatus(row.status)
	}));
}
