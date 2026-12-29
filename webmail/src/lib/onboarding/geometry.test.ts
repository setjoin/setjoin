import { describe, expect, it } from 'vitest';
import {
	isSoftwareKeyboardOpen,
	positionCoachmark,
	visualViewportRect,
	type RectLike,
} from './geometry';

const target: RectLike = {
	top: 300,
	right: 460,
	bottom: 340,
	left: 360,
	width: 100,
	height: 40,
};
const card = { width: 300, height: 180 };
const viewport = { top: 0, left: 0, width: 1024, height: 768 };

describe('positionCoachmark', () => {
	it('uses the preferred side when it fits', () => {
		expect(positionCoachmark(target, card, viewport, { preferred: 'right' })).toMatchObject({
			placement: 'right',
			left: 474,
		});
	});

	it('chooses a side with more usable area when the preferred side overflows', () => {
		const edge = { ...target, left: 920, right: 1000 };
		expect(positionCoachmark(edge, card, viewport, { preferred: 'right' }).placement).toBe('left');
	});

	it.each([0, 276])('keeps the pointer centered on a 44px control at x=%i after clamping', (left) => {
		const button = { left, top: 40, right: left + 44, bottom: 84, width: 44, height: 44 };
		const result = positionCoachmark(button, { width: 304, height: 200 }, { ...viewport, width: 320 }, {
			preferred: 'right', allowed: ['bottom', 'top'],
		});
		expect(result.placement).toBe('bottom');
		expect(result.top).toBe(98);
		expect(Math.abs(result.left + result.arrowOffset - (left + 22))).toBeLessThanOrEqual(2);
	});

	it('keeps the whole mail row clear while pointing at its subject', () => {
		const row = { top: 270, bottom: 370, left: 0, right: 390, width: 390, height: 100 };
		const subject = { top: 304, bottom: 332, left: 24, right: 180, width: 156, height: 28 };
		const result = positionCoachmark(row, card, { ...viewport, width: 390 }, {
			allowed: ['bottom', 'top'], arrowTarget: subject,
		});
		expect(result.placement).toBe('bottom');
		expect(result.top).toBe(384);
		expect(result.left + result.arrowOffset).toBe(102);
	});

	it('clamps the card inside an offset visual viewport', () => {
		const result = positionCoachmark(
			{ ...target, top: 12, bottom: 52, left: 110, right: 210 },
			card,
			{ top: 80, left: 40, width: 390, height: 500 },
			{ preferred: 'top' },
		);
		expect(result.left).toBeGreaterThanOrEqual(48);
		expect(result.top).toBeGreaterThanOrEqual(88);
		expect(result.left + card.width).toBeLessThanOrEqual(422);
		expect(result.top + card.height).toBeLessThanOrEqual(572);
	});

	it.each([
		{ height: 480, gap: 14 },
		{ height: 432, gap: 8 },
	])('keeps a wide card clear of the target with a $gap px gap', ({ height, gap }) => {
		const top = height / 2 - 20;
		const button = { top, bottom: top + 40, left: 260, right: 300, width: 40, height: 40 };
		const result = positionCoachmark(button, card, { ...viewport, width: 560, height }, {
			preferred: 'right',
		});
		expect(result).toMatchObject({ placement: 'bottom', top: button.bottom + gap, left: 130 });
	});

	it('keeps the card separated from the target', () => {
		const result = positionCoachmark(target, card, viewport, { preferred: 'bottom', gap: 14 });
		if (result.placement === 'bottom') expect(result.top).toBeGreaterThanOrEqual(target.bottom + 14);
		if (result.placement === 'top') expect(result.top + card.height).toBeLessThanOrEqual(target.top - 14);
		if (result.placement === 'left') expect(result.left + card.width).toBeLessThanOrEqual(target.left - 14);
		if (result.placement === 'right') expect(result.left).toBeGreaterThanOrEqual(target.right + 14);
	});
});

describe('visualViewportRect', () => {
	it('uses offsets from the visual viewport', () => {
		expect(
			visualViewportRect(
				{ offsetLeft: 11, offsetTop: 22, width: 333, height: 444 } as VisualViewport,
				{ width: 1000, height: 800 },
			),
		).toEqual({ left: 11, top: 22, width: 333, height: 444 });
	});

	it('falls back to the layout viewport', () => {
		expect(visualViewportRect(undefined, { width: 1000, height: 800 })).toEqual({
			left: 0,
			top: 0,
			width: 1000,
			height: 800,
		});
	});
});

describe('isSoftwareKeyboardOpen', () => {
	it('requires a focused editable control and a substantial viewport loss', () => {
		expect(isSoftwareKeyboardOpen({ layoutHeight: 800, visualHeight: 500, editableFocused: true })).toBe(true);
		expect(isSoftwareKeyboardOpen({ layoutHeight: 800, visualHeight: 700, editableFocused: true })).toBe(false);
		expect(isSoftwareKeyboardOpen({ layoutHeight: 800, visualHeight: 500, editableFocused: false })).toBe(false);
	});
});
