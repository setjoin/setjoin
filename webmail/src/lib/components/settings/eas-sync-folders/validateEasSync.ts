const scopes = ['folderSync', 'mail', 'calendar', 'contacts'] as const;
type Scope = (typeof scopes)[number];
type Watermarks<T> = Readonly<{ deviceToServer: T; serverToDevice: T }>;

/**
 * Display checkpoints for one enrollment, never wire SyncKeys or device identifiers.
 * Zero means no checkpoint yet. Send large unsigned counters as decimal strings.
 * Replace the snapshot on enrollment changes and withdraw it with null while unknown.
 */
export type EasSyncSnapshot =
	| { readonly revoked: true }
	| ({ readonly revoked: false } & Readonly<Record<Scope, Watermarks<number | string>>>);

type Row = { readonly scope: Scope } & Watermarks<bigint>;
type SyncStatus =
	| { state: 'unavailable' | 'revoked' }
	| { state: 'reported'; rows: readonly Row[]; confirmed: number };

function own(value: unknown, key: string): unknown {
	if (!value || typeof value !== 'object' || Array.isArray(value) || !Object.hasOwn(value, key)) {
		return undefined;
	}
	return (value as Record<string, unknown>)[key];
}

function watermark(value: unknown): bigint | null {
	if (typeof value === 'number' && Number.isSafeInteger(value) && value >= 0) {
		return BigInt(value);
	}
	if (typeof value !== 'string' || value.length > 20 || !/^(0|[1-9][0-9]*)$/.test(value)) {
		return null;
	}
	const counter = BigInt(value);
	return counter <= 18446744073709551615n ? counter : null;
}

function checkAccess(snapshot: unknown): SyncStatus | null {
	try {
		const revoked = own(snapshot, 'revoked');
		if (revoked === false) return null;
		return { state: revoked === true ? 'revoked' : 'unavailable' };
	} catch {
		return { state: 'unavailable' };
	}
}

/** Revocation takes precedence over stale or incomplete counters in the same snapshot. */
export function validateEasSync(snapshot: unknown): SyncStatus {
	const initial = checkAccess(snapshot);
	if (initial) return initial;
	try {
		const rows: Row[] = [];
		let confirmed = 0;
		for (const scope of scopes) {
			const pair = own(snapshot, scope);
			const afterPair = checkAccess(snapshot);
			if (afterPair) return afterPair;
			const deviceToServer = watermark(own(pair, 'deviceToServer'));
			const afterUpload = checkAccess(snapshot);
			if (afterUpload) return afterUpload;
			const serverToDevice = watermark(own(pair, 'serverToDevice'));
			const afterDownload = checkAccess(snapshot);
			if (afterDownload) return afterDownload;
			if (deviceToServer === null || serverToDevice === null) return { state: 'unavailable' };
			if (deviceToServer > 0n) confirmed++;
			if (serverToDevice > 0n) confirmed++;
			rows.push({ scope, deviceToServer, serverToDevice });
		}
		return { state: 'reported', rows, confirmed };
	} catch {
		return checkAccess(snapshot) ?? { state: 'unavailable' };
	}
}
