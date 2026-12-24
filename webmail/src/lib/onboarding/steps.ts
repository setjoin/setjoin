// Welcome-tour step configuration + DOM target resolution.
// Pure data + small DOM helpers; no Svelte runes here.

export interface TourStep {
	id: 'apps' | 'compose' | 'search' | 'organize';
	/** Stable semantic selector. Responsive variants intentionally share it. */
	target: string;
	placement: 'top' | 'bottom' | 'left' | 'right';
	titleKey: string;
	bodyKey: string;
	hintKey?: string;
	forwardKey?: string;
}

export const TOUR_STEPS: TourStep[] = [
	{ id: 'apps', target: '[data-tour="apps"]', placement: 'right', titleKey: 'onboarding.apps.title', bodyKey: 'onboarding.apps.body' },
	{ id: 'compose', target: '[data-tour="compose"]', placement: 'right', titleKey: 'onboarding.compose.title', bodyKey: 'onboarding.compose.body', hintKey: 'onboarding.compose.hint', forwardKey: 'onboarding.next_instead' },
	{ id: 'search', target: '[data-tour="search"]', placement: 'bottom', titleKey: 'onboarding.search.title', bodyKey: 'onboarding.search.body', hintKey: 'onboarding.search.hint' },
	{ id: 'organize', target: '[data-tour="organize"]', placement: 'left', titleKey: 'onboarding.organize.title', bodyKey: 'onboarding.organize.body' },
];

function isVisible(el: HTMLElement): boolean {
	// Non-zero box, fully inside the layout viewport, and (in real browsers)
	// checkVisibility — catches collapsed-but-sized / visibility:hidden /
	// content-visibility containers per spec §4.4. In jsdom `checkVisibility`
	// is undefined → `?? true` falls back to the rect check.
	const r = el.getBoundingClientRect();
	const disabled =
		(el instanceof HTMLButtonElement ||
			el instanceof HTMLInputElement ||
			el instanceof HTMLSelectElement ||
			el instanceof HTMLTextAreaElement) &&
		el.disabled;
	const hiddenFromUsers =
		el.hidden ||
		el.getAttribute('aria-hidden') === 'true' ||
		el.closest('[aria-hidden="true"], [hidden]') !== null;
	const view = el.ownerDocument.defaultView;
	const inViewport =
		r.width > 0 &&
		r.height > 0 &&
		r.left >= 0 &&
		r.top >= 0 &&
		r.right <= (view?.innerWidth ?? 0) &&
		r.bottom <= (view?.innerHeight ?? 0);
	return (
		!disabled &&
		!hiddenFromUsers &&
		inViewport &&
		view?.getComputedStyle(el).visibility === 'visible' &&
		(el.checkVisibility?.({ checkOpacity: true, checkVisibilityCSS: true }) ?? true)
	);
}

/** First *visible* element matching the selector (so rail vs burger resolves by viewport). */
export function resolveTarget(selector: string, doc: Document = document): HTMLElement | null {
	const hosts = Array.from(doc.querySelectorAll<HTMLElement>(selector));
	const candidates = hosts
		.map((host) => {
			const subject = host.matches('[data-tour="organize"]')
				? host.querySelector<HTMLElement>('.sj-mailrow__subject')
				: null;
			return subject ?? host;
		})
		.filter(isVisible);
	if (selector === '[data-tour="apps"]') {
		return candidates.find((el) => el.tagName === 'BUTTON') ?? candidates[0] ?? null;
	}
	return candidates[0] ?? null;
}

/** TOUR_STEPS minus any step whose actionable anchor is absent/hidden right now. */
export function resolveVisibleSteps(doc: Document = document): TourStep[] {
	return TOUR_STEPS.filter((s) => resolveTarget(s.target, doc) !== null);
}
