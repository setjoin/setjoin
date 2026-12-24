const MAIN_LANDMARK_SELECTOR = '#main-content, #main, main, [role="main"]';

/** Locate a recovered main landmark, including when the root itself is the landmark. */
export function findMainLandmark(root: ParentNode = document): HTMLElement | null {
	if (root instanceof HTMLElement && root.matches(MAIN_LANDMARK_SELECTOR)) return root;
	return root.querySelector<HTMLElement>(MAIN_LANDMARK_SELECTOR);
}

/** Ensure a programmatic focus target is focusable without replacing an existing tabindex. */
export function focusMainLandmark(target: HTMLElement | null | undefined): boolean {
	if (!target) return false;
	if (!target.hasAttribute('tabindex')) target.setAttribute('tabindex', '-1');
	target.focus({ preventScroll: true });
	return true;
}

/** Move focus to the recovered main landmark after a render-error retry re-renders in place. */
export function focusRecoveredMain(root: ParentNode = document): HTMLElement | null {
	const target = findMainLandmark(root);
	focusMainLandmark(target);
	return target;
}
