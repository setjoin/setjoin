import { expect, type Locator, type Page } from './fixtures/test';

/**
 * Move keyboard focus onto `target` via Shift + `.focus()` so `:focus-visible`
 * engages, and assert the element renders a visible outline (non-zero width,
 * style != 'none') — critical under `@media (forced-colors: active)` where
 * box-shadow focus rings are stripped.
 */
export async function expectVisibleFocusOutline(page: Page, target: Locator): Promise<void> {
	await page.keyboard.press('Shift');
	await target.focus();
	await expect(target).toBeFocused();
	const outline = await target.evaluate((el) => {
		const cs = getComputedStyle(el);
		return {
			style: cs.outlineStyle,
			width: cs.outlineWidth,
			focusVisible: el.matches(':focus-visible'),
		};
	});
	expect(outline.focusVisible).toBe(true);
	expect(outline.style).not.toBe('none');
	expect(outline.width).not.toBe('0px');
}
