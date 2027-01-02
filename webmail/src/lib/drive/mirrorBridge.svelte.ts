// mirrorBridge.svelte.ts — renderer-facing runes store over
// window.setjoinNative.driveMirror (Drive P2's Electron FolderMirror). Absent
// on a plain browser / mobile shell — `available` degrades honestly rather
// than throwing (mirrors the offline/vault VAULT_VERSION lesson: a sub-shape
// version mismatch degrades too, never mis-calls a changed API).
//
// Also owns the C3/C14/C15 auth handoff: only the renderer holds the SPA's
// cookie session, so only it can mint the short-lived drive-scoped bearer
// token main authenticates with — POST /api/drive/native-token, then hand it
// to main via driveMirror.refreshToken. Main slides the token forward itself
// after that.
import { SvelteSet } from 'svelte/reactivity';
import { getNative, hasCapability } from '$lib/native';
import { typedFetch } from '$lib/http';
import { mailLoginSignal } from '$lib/offline/mailLogin';
import { DRIVE_MIRROR_VERSION, type DriveMirrorStatus } from '$lib/native/types';
import { DriveSyncCoordinator, type DriveSyncRequest } from './sync/coordinator.js';

const EMPTY_STATUS: DriveMirrorStatus = { running: false, paused: false, perSpace: [], issues: [] };

interface NativeTokenResponse {
	token: string;
	expiresAt: string;
}

function validStatus(status: DriveMirrorStatus): boolean {
	return !!status && typeof status.running === 'boolean' && typeof status.paused === 'boolean' &&
		Array.isArray(status.issues) && Array.isArray(status.perSpace) && status.perSpace.every(row =>
			row && Number.isSafeInteger(row.spaceId) && row.spaceId > 0 &&
			['idle', 'syncing', 'error', 'auth-expired', 'vault-locked', 'policy-blocked'].includes(row.state));
}

type Selection = Omit<DriveMirrorStatus, 'perSpace'> & {
	selectionRevision: number;
	perSpace: Array<DriveMirrorStatus['perSpace'][number] & (
		{ selectionUnavailable?: never; excludes: string[] } | { selectionUnavailable: true; excludes?: never }
	)>;
};

function validSelection(status: DriveMirrorStatus): status is Selection {
	if (!validStatus(status) || status.selectionCount !== status.perSpace.length ||
		typeof status.selectionRevision !== 'number' || !Number.isSafeInteger(status.selectionRevision) ||
		status.selectionRevision < 0) return false;
	const ids = new SvelteSet<number>();
	for (const row of status.perSpace) {
		if (ids.has(row.spaceId)) return false;
		ids.add(row.spaceId);
		if (row.selectionUnavailable === true) {
			if (row.state !== 'policy-blocked' || row.unmanagedAclRiskAccepted !== false ||
				row.excludes !== undefined) return false;
			continue;
		}
		if (row.selectionUnavailable !== undefined || row.aclMode !== 'acl' ||
			typeof row.unmanagedAclRiskAccepted !== 'boolean' || row.state === 'vault-locked' ||
			(row.state === 'auth-expired' && !status.paused) ||
			(row.state === 'policy-blocked' && row.unmanagedAclRiskAccepted) ||
			!Array.isArray(row.excludes) || new SvelteSet(row.excludes).size !== row.excludes.length) return false;
		for (const path of row.excludes) {
			if (typeof path !== 'string' || path.includes('\0') ||
				path.split('/').some(part => !part || part === '.' || part === '..')) return false;
		}
	}
	return true;
}

class MirrorBridgeState {
	// Computed once — the bridge is injected before this module loads and is
	// stable for the page lifetime (same pattern as offline/state.svelte.ts's
	// nativeAvailable).
	readonly available: boolean =
		hasCapability('driveMirror') && getNative().driveMirror?.version === DRIVE_MIRROR_VERSION;

	status = $state<DriveMirrorStatus>(EMPTY_STATUS);

	private pollHandle: ReturnType<typeof setInterval> | null = null;
	private mintedOnce = false;
	private readGeneration = 0;
	private writeGeneration = 0;
	private saving: Promise<void> | undefined;

	private get bridge() {
		return getNative().driveMirror;
	}

	async refresh(): Promise<void> {
		if (!this.available || !this.bridge) return;
		const login = mailLoginSignal();
		const generation = ++this.readGeneration;
		try {
			const status = await this.bridge.status();
			if (login.aborted || generation !== this.readGeneration || !validStatus(status)) return;
			this.status = status;
			if (status.perSpace.some((s) => s.state === 'auth-expired')) {
				await this.mintAndSendToken();
			}
		} catch {
			/* transient -- next poll retries */
		}
	}

	/** Unlike polling, a full replacement requires a fresh authorized selection.
	 * A new Drive mount must wait for the previous mount's native write. */
	async readSelection(signal: AbortSignal): Promise<Selection> {
		if (!this.available || !this.bridge) throw new Error('Drive mirror unavailable');
		const login = mailLoginSignal();
		if (this.saving) await this.saving.catch(() => {});
		signal.throwIfAborted();
		login.throwIfAborted();
		const generation = this.writeGeneration;
		const auth = await typedFetch<NativeTokenResponse>('/api/drive/native-token', { method: 'POST' });
		signal.throwIfAborted();
		login.throwIfAborted();
		const status = await this.bridge.status({ token: auth.token, expiresAt: auth.expiresAt });
		signal.throwIfAborted();
		login.throwIfAborted();
		if (generation !== this.writeGeneration || !validSelection(status)) {
			throw new Error('Drive selection unavailable');
		}
		this.readGeneration++;
		this.status = { ...status, perSpace: status.perSpace.map(row => ({ ...row, excludes: undefined })) };
		return status;
	}

	/** Mints a fresh drive-scoped bearer token via the SPA's own cookie session
	 *  and hands it to main. Called on first poll and whenever a space reports
	 *  'auth-expired'. */
	async mintAndSendToken(): Promise<void> {
		if (!this.available || !this.bridge) return;
		const login = mailLoginSignal();
		try {
			const res = await typedFetch<NativeTokenResponse>('/api/drive/native-token', { method: 'POST' });
			if (!login.aborted) await this.bridge.refreshToken(res.token, res.expiresAt);
		} catch {
			/* not logged in yet / transient -- next poll retries */
		}
	}

	startPolling(intervalMs = 5000): void {
		if (!this.available || this.pollHandle) return;
		if (!this.mintedOnce) {
			this.mintedOnce = true;
			void this.mintAndSendToken().then(() => this.refresh());
		} else {
			void this.refresh();
		}
		this.pollHandle = setInterval(() => void this.refresh(), intervalMs);
	}

	stopPolling(): void {
		if (this.pollHandle) clearInterval(this.pollHandle);
		this.pollHandle = null;
	}

	async configure(
		spaces: Array<{ spaceId: number; excludes: string[]; acceptUnmanagedAclRisk?: boolean }>,
		expectedRevision?: number,
	): Promise<void> {
		const bridge = this.bridge;
		if (!this.available || !bridge || this.saving) throw new Error('Drive mirror unavailable');
		const login = mailLoginSignal();
		this.readGeneration++;
		this.writeGeneration++;
		this.saving = (async () => {
			await bridge.configure({
				serverOrigin: window.location.origin, spaces,
				...(expectedRevision === undefined ? {} : { expectedRevision }),
			});
			if (!login.aborted) await this.mintAndSendToken();
			if (!login.aborted) await this.refresh();
		})();
		try {
			await this.saving;
		} finally {
			this.saving = undefined;
		}
	}

	async setPaused(paused: boolean): Promise<void> {
		if (!this.bridge) return;
		await this.bridge.setPaused(paused);
		await this.refresh();
	}

	/**
	 * Preflight a captured pass before executing any work. The caller owns the
	 * per-session ledger and must replace it with the returned resume (null
	 * discards it). Only the resume stage can authorize a specific action.
	 * Native resync is a space-wide hint and cannot execute that action.
	 */
	runSyncPass(request: DriveSyncRequest) {
		return DriveSyncCoordinator(request);
	}

	async resync(spaceId?: number): Promise<void> {
		if (!this.bridge) return;
		await this.bridge.resync(spaceId);
		await this.refresh();
	}

	async openRoot(spaceId: number): Promise<void> {
		await this.bridge?.openRoot(spaceId);
	}

	async notifyWakeup(hint: { scopeKind: 'space'; scopeId: string; seq: number }): Promise<boolean> {
		if (!this.available || !this.bridge?.notifyWakeup) return false;
		try {
			return await this.bridge.notifyWakeup(hint);
		} catch {
			return false;
		}
	}

	async setWakeupConnected(connected: boolean, spaceId?: number): Promise<void> {
		if (!this.available || !this.bridge?.setWakeupConnected) return;
		try {
			await this.bridge.setWakeupConnected(connected, spaceId);
		} catch {
			/* best-effort bridge hint */
		}
	}

	async notifyScopeRevoked(hint: {
		scopeKind: 'space';
		scopeId: string;
		subtreeAnchorId?: string;
		reason?: string;
	}): Promise<boolean> {
		if (!this.available || !this.bridge?.notifyScopeRevoked) return false;
		try {
			return await this.bridge.notifyScopeRevoked(hint);
		} catch {
			return false;
		}
	}
}

export const mirrorBridge = new MirrorBridgeState();
