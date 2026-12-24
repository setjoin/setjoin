export type PolicyResult =
	| { kind: 'saved' | 'deleted'; id: number; name: string }
	| { kind: 'rejected' | 'missing' | 'unknown' | 'denied' };

export type PolicyOperation = {
	current: () => boolean;
	finish: (result: PolicyResult) => void;
};

export type PolicyInstance = {
	signal: AbortSignal;
	isCurrent: () => boolean;
	begin: () => PolicyOperation | undefined;
	retire: () => void;
};

export function createPolicyInstance(
	allowed: () => boolean,
	setBusy: (value: boolean) => void,
	complete: (outcome: PolicyResult) => void,
): PolicyInstance {
	const controller = new AbortController();
	let serial = 0;
	let active: number | undefined;
	const isCurrent = () => !controller.signal.aborted && allowed();

	function begin(): PolicyOperation | undefined {
		if (!isCurrent() || active !== undefined) return;
		const id = ++serial;
		active = id;
		const current = () => active === id && isCurrent();
		setBusy(true);
		if (!current()) return;
		return {
			current,
			finish(result) {
				if (!current()) return;
				// Release before publication. An accepted result starts a new read.
				active = undefined;
				setBusy(false);
				if (serial === id && isCurrent()) complete(result);
			},
		};
	}

	function retire() {
		if (controller.signal.aborted) return;
		const wasBusy = active !== undefined;
		active = undefined;
		controller.abort();
		if (wasBusy) setBusy(false);
	}

	return { signal: controller.signal, isCurrent, begin, retire };
}
