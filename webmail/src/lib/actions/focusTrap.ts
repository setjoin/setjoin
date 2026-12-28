// Shared focus trap: focus the node on mount, trap Tab/Shift+Tab within it,
// call onEscape on Escape, restore focus to the previously-focused element on destroy.
interface FocusTrapParams {
	onEscape?: () => void;
}

const FOCUSABLE =
	'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

interface ActiveTrap {
	node: HTMLElement;
}

interface EscapeLayer {
	onEscape: () => void;
}

const activeTraps: ActiveTrap[] = [];
const escapeStack: EscapeLayer[] = [];

function canHandleEscape(e: KeyboardEvent, layer: EscapeLayer): boolean {
	// Leave candidate cancellation to the IME, including when only keyCode 229 signals composition.
	if (e.key !== 'Escape' || e.defaultPrevented || e.isComposing || e.keyCode === 229) return false;
	return escapeStack[escapeStack.length - 1] === layer;
}

/** Native keyboard handlers below the document listener must yield to its top layer. */
export function hasActiveEscapeLayer(): boolean {
	return escapeStack.length > 0;
}

/**
 * Register a transient overlay layer (e.g. Menu or SplitButton dropdown) on the
 * shared Escape stack so pressing Escape closes only the topmost layer and
 * prevents an enclosing overlay Drawer/Dialog focusTrap from closing too.
 */
export function registerEscapeLayer(onEscape: () => void): () => void {
	const layer: EscapeLayer = { onEscape };
	escapeStack.push(layer);

	function onKeydown(e: KeyboardEvent) {
		if (!canHandleEscape(e, layer)) return;
		e.preventDefault();
		e.stopPropagation();
		layer.onEscape();
	}

	document.addEventListener('keydown', onKeydown);
	return () => {
		document.removeEventListener('keydown', onKeydown);
		const idx = escapeStack.lastIndexOf(layer);
		if (idx !== -1) escapeStack.splice(idx, 1);
	};
}

export function focusTrap(node: HTMLElement, params: FocusTrapParams = {}) {
	let opts = params;
	const previouslyFocused = document.activeElement as HTMLElement | null;
	const trap = { node };
	const layer: EscapeLayer = { onEscape: () => opts.onEscape?.() };
	activeTraps.push(trap);
	escapeStack.push(layer);
	node.focus();

	function onKeydown(e: KeyboardEvent) {
		if (activeTraps[activeTraps.length - 1] !== trap) return;
		if (canHandleEscape(e, layer)) {
			e.preventDefault();
			opts.onEscape?.();
			return;
		}
		if (e.key !== 'Tab') return;
		const items = Array.from(node.querySelectorAll<HTMLElement>(FOCUSABLE));
		if (items.length === 0) {
			e.preventDefault();
			node.focus();
			return;
		}
		const first = items[0];
		const last = items[items.length - 1];
		const active = document.activeElement as HTMLElement | null;
		const inside = active !== null && node.contains(active);
		if (e.shiftKey && (!inside || active === first || active === node)) {
			e.preventDefault();
			last.focus();
		} else if (!e.shiftKey && (!inside || active === last || active === node)) {
			e.preventDefault();
			first.focus();
		}
	}

	function onFocusin(e: FocusEvent) {
		if (activeTraps[activeTraps.length - 1] !== trap || node.contains(e.target as Node)) return;
		node.focus();
	}

	document.addEventListener('keydown', onKeydown);
	document.addEventListener('focusin', onFocusin);
	return {
		update(p: FocusTrapParams) { opts = p; },
		destroy() {
			document.removeEventListener('keydown', onKeydown);
			document.removeEventListener('focusin', onFocusin);
			const layerIdx = escapeStack.lastIndexOf(layer);
			if (layerIdx !== -1) escapeStack.splice(layerIdx, 1);
			const wasTopmost = activeTraps[activeTraps.length - 1] === trap;
			const index = activeTraps.lastIndexOf(trap);
			if (index !== -1) activeTraps.splice(index, 1);
			if (!wasTopmost) return;

			const next = activeTraps[activeTraps.length - 1];
			if (next && (!previouslyFocused?.isConnected || !next.node.contains(previouslyFocused))) {
				next.node.focus();
			} else if (previouslyFocused?.isConnected) {
				previouslyFocused.focus();
			}
		},
	};
}
