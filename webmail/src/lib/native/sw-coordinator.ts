import { SHELL_MANIFEST_PATH, SHELL_PROTOCOL_VERSION } from './sw-generation';

export interface ServiceWorkerGenerationCoordinator {
	setSafeToActivate(safe: boolean): void;
	dispose(): void;
}

interface CandidateEnvelope {
	protocolVersion?: unknown;
	buildId?: unknown;
}

function serviceWorkerContainer(): ServiceWorkerContainer | undefined {
	try {
		return navigator.serviceWorker;
	} catch {
		return undefined;
	}
}

function focusedWorkIsUnsafe(): boolean {
	let active = document.activeElement;
	while (active) {
		if (active.closest('input, textarea, select, iframe, [contenteditable=""], [contenteditable="true" i], [contenteditable="plaintext-only" i], [aria-busy="true"]')) return true;
		active = active.shadowRoot?.activeElement ?? null;
	}
	return false;
}

async function candidateBuildId(): Promise<string | null> {
	try {
		const response = await fetch(SHELL_MANIFEST_PATH, { cache: 'no-store', credentials: 'same-origin' });
		if (!response.ok || response.redirected || new URL(response.url).origin !== location.origin) return null;
		const value = await response.json() as CandidateEnvelope;
		return value.protocolVersion === SHELL_PROTOCOL_VERSION && typeof value.buildId === 'string' && value.buildId.length > 0
			? value.buildId
			: null;
	} catch {
		return null;
	}
}

/**
 * Coordinates the prompt-free safe boundary for an already installed worker.
 * The worker remains waiting while a compose/form/upload/Meet boundary is live;
 * after activation the new document must mount and acknowledge its exact build.
 */
export function installServiceWorkerGenerationCoordinator(
	currentBuildId: string,
	initiallySafe = true,
): ServiceWorkerGenerationCoordinator {
	const serviceWorker = serviceWorkerContainer();
	if (!serviceWorker) return { setSafeToActivate() {}, dispose() {} };
	let safe = initiallySafe;
	let disposed = false;
	let painted = false;
	const acknowledgedControllers = new WeakSet<ServiceWorker>();
	let activating: { worker: ServiceWorker; buildId: string } | null = null;
	let discoverySequence = 0;
	let registration: ServiceWorkerRegistration | null = null;

	const acknowledgeMounted = () => {
		if (disposed || !painted || activating) return;
		const controller = serviceWorker.controller;
		if (!controller || acknowledgedControllers.has(controller)) return;
		controller.postMessage({
			type: 'SETJOIN_SHELL_MOUNTED',
			protocolVersion: SHELL_PROTOCOL_VERSION,
			buildId: currentBuildId,
		});
		acknowledgedControllers.add(controller);
	};

	const canActivate = () => !disposed && safe && document.visibilityState === 'visible' && !focusedWorkIsUnsafe();
	const reloadOnce = (buildId: string) => {
		const key = `setjoin-sw-reload-v1:${buildId}`;
		try {
			if (sessionStorage.getItem(key) === '1') return;
			sessionStorage.setItem(key, '1');
		} catch {
			// Defer until a safe boundary where the reload guard can be persisted.
			return;
		}
		location.reload();
	};
	const maybeActivate = async () => {
		if (!canActivate()) return;
		if (activating && activating.worker === serviceWorker.controller) {
			reloadOnce(activating.buildId);
			return;
		}
		if (!registration) {
			let found: ServiceWorkerRegistration | undefined;
			try {
				found = await serviceWorker.getRegistration();
			} catch {
				return;
			}
			if (!canActivate()) return;
			registration ??= found ?? null;
		}
		const waiting = registration?.waiting;
		if (!waiting) return;
		const sequence = ++discoverySequence;
		const buildId = await candidateBuildId();
		if (sequence !== discoverySequence || !buildId || !canActivate() || registration?.waiting !== waiting) return;
		if (activating?.worker === waiting && activating.buildId === buildId) return;
		waiting.postMessage({
			type: 'SETJOIN_ACTIVATE_CANDIDATE',
			protocolVersion: SHELL_PROTOCOL_VERSION,
			buildId,
		});
		activating = { worker: waiting, buildId };
	};

	const onStateChange = () => { void maybeActivate(); };
	const onUpdateFound = () => registration?.installing?.addEventListener('statechange', onStateChange);
	const onControllerChange = () => {
		if (disposed || !serviceWorker.controller) return;
		if (!activating || activating.worker !== serviceWorker.controller) {
			activating = null;
			acknowledgeMounted();
			return;
		}
		if (canActivate()) reloadOnce(activating.buildId);
	};
	const onPotentialSafeBoundary = () => { void maybeActivate(); };
	const onFocusOut = () => { requestAnimationFrame(onPotentialSafeBoundary); };

	void serviceWorker.ready.then((ready) => {
		if (disposed) return;
		registration = ready;
		registration.addEventListener('updatefound', onUpdateFound);
		onUpdateFound();
		// Two frames mean the Svelte tree has committed, painted, and reached the
		// useful-shell acknowledgement point for this exact executable build.
		requestAnimationFrame(() => {
			requestAnimationFrame(() => {
				painted = true;
				acknowledgeMounted();
			});
		});
		void maybeActivate();
	});
	serviceWorker.addEventListener('controllerchange', onControllerChange);
	document.addEventListener('visibilitychange', onPotentialSafeBoundary);
	document.addEventListener('focusout', onFocusOut);

	return {
		setSafeToActivate(next) {
			safe = next;
			if (safe) void maybeActivate();
		},
		dispose() {
			disposed = true;
			registration?.removeEventListener('updatefound', onUpdateFound);
			registration?.installing?.removeEventListener('statechange', onStateChange);
			serviceWorker.removeEventListener('controllerchange', onControllerChange);
			document.removeEventListener('visibilitychange', onPotentialSafeBoundary);
			document.removeEventListener('focusout', onFocusOut);
		},
	};
}
