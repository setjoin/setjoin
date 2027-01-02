import { describe, it, expect, beforeEach, vi } from 'vitest';
import { TOUR_STEPS, resolveTarget, resolveVisibleSteps } from './steps';

function makeVisible() {
	// jsdom returns a 0-size rect by default; force a non-zero box.
	Element.prototype.getBoundingClientRect = vi.fn(
		() => ({ x: 10, y: 10, top: 10, left: 10, right: 110, bottom: 50, width: 100, height: 40, toJSON() {} }) as DOMRect,
	);
}

describe('steps', () => {
	beforeEach(() => {
		document.body.innerHTML = '';
		makeVisible();
	});

	it('TOUR_STEPS has the four expected anchored ids in order', () => {
		expect(TOUR_STEPS.map((s) => s.id)).toEqual(['apps', 'compose', 'search', 'organize']);
	});

	it('resolveTarget returns the first visible match, null when absent', () => {
		expect(resolveTarget('[data-tour="apps"]')).toBeNull();
		const el = document.createElement('div');
		el.setAttribute('data-tour', 'apps');
		document.body.appendChild(el);
		expect(resolveTarget('[data-tour="apps"]')).toBe(el);
	});

	it('resolveVisibleSteps keeps present targets and drops absent ones', () => {
		for (const id of ['apps', 'compose', 'search']) {
			const el = document.createElement('div');
			el.setAttribute('data-tour', id);
			document.body.appendChild(el);
		}
		// 'organize' is absent (empty inbox).
		const ids = resolveVisibleSteps().map((s) => s.id);
		expect(ids).toEqual(['apps', 'compose', 'search']);
	});

	it('rejects disabled and aria-hidden targets as non-actionable', () => {
		const disabled = document.createElement('button');
		disabled.dataset.tour = 'compose';
		disabled.disabled = true;
		document.body.appendChild(disabled);
		const hidden = document.createElement('div');
		hidden.setAttribute('aria-hidden', 'true');
		const nested = document.createElement('button');
		nested.dataset.tour = 'search';
		hidden.appendChild(nested);
		document.body.appendChild(hidden);

		expect(resolveTarget('[data-tour="compose"]')).toBeNull();
		expect(resolveTarget('[data-tour="search"]')).toBeNull();
	});

	it.each(['disabled', 'inert', 'aria-disabled'])('skips a button inside a %s fieldset', (attribute) => {
		const group = document.createElement('fieldset');
		group.setAttribute(attribute, 'true');
		const blocked = document.createElement('button');
		const enabled = document.createElement('button');
		blocked.dataset.tour = enabled.dataset.tour = 'compose';
		group.append(blocked);
		document.body.append(group, enabled);

		expect(resolveTarget('[data-tour="compose"]')).toBe(enabled);
		enabled.remove();
		expect(resolveTarget('[data-tour="compose"]')).toBeNull();
	});

	it('rejects partly clipped responsive anchors and chooses the next fully visible enabled button', () => {
		const clipped = document.createElement('button');
		clipped.dataset.tour = 'compose';
		clipped.getBoundingClientRect = () => new DOMRect(-20, 10, 100, 40);
		const visible = document.createElement('button');
		visible.dataset.tour = 'compose';
		visible.getBoundingClientRect = () => new DOMRect(10, 10, 100, 40);
		document.body.append(clipped, visible);

		expect(resolveTarget('[data-tour="compose"]')).toBe(visible);
	});

	it('rejects an entirely offscreen responsive anchor and chooses the next fully visible enabled button', () => {
		const offscreen = document.createElement('button');
		offscreen.dataset.tour = 'apps';
		offscreen.getBoundingClientRect = () => new DOMRect(-200, 10, 100, 40);
		const visible = document.createElement('button');
		visible.dataset.tour = 'apps';
		visible.getBoundingClientRect = () => new DOMRect(10, 10, 100, 40);
		document.body.append(offscreen, visible);

		expect(resolveTarget('[data-tour="apps"]')).toBe(visible);
	});

	it('picks the actionable menu and message subject inside their visible containers', () => {
		const rail = document.createElement('nav');
		const menu = document.createElement('button');
		rail.dataset.tour = menu.dataset.tour = 'apps';
		const row = document.createElement('div');
		row.dataset.tour = 'organize';
		const subject = document.createElement('button');
		subject.className = 'sj-mailrow__subject';
		row.append(subject);
		document.body.append(rail, menu, row);
		expect(resolveTarget('[data-tour="apps"]')).toBe(menu);
		expect(resolveTarget('[data-tour="organize"]')).toBe(subject);
	});

	it('rejects a single entirely offscreen target', () => {
		const offscreen = document.createElement('button');
		offscreen.dataset.tour = 'apps';
		offscreen.getBoundingClientRect = () => new DOMRect(-200, 10, 100, 40);
		document.body.appendChild(offscreen);

		expect(resolveTarget('[data-tour="apps"]')).toBeNull();
	});

	it('rejects visibility-hidden anchors and chooses the next fully visible enabled button', () => {
		const hiddenMenu = document.createElement('div');
		hiddenMenu.style.visibility = 'hidden';
		const hiddenAnchor = document.createElement('button');
		hiddenAnchor.dataset.tour = 'compose';
		hiddenAnchor.getBoundingClientRect = () => new DOMRect(10, 10, 100, 40);
		hiddenMenu.appendChild(hiddenAnchor);

		const visible = document.createElement('button');
		visible.dataset.tour = 'compose';
		visible.getBoundingClientRect = () => new DOMRect(10, 10, 100, 40);
		document.body.append(hiddenMenu, visible);

		expect(resolveTarget('[data-tour="compose"]')).toBe(visible);
	});
});
