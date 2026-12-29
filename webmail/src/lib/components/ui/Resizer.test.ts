// webmail/src/lib/components/ui/Resizer.test.ts
import { describe, it, expect, vi } from 'vitest';
import { render, screen, fireEvent } from '@testing-library/svelte/svelte5';
import Resizer from './Resizer.svelte';

describe('Resizer', () => {
	it('renders a focusable vertical separator with value semantics', () => {
		render(Resizer, { label: 'Resize sidebar', valueNow: 232, valueMin: 200, valueMax: 320 });
		const sep = screen.getByRole('separator');
		expect(sep).toHaveAttribute('aria-orientation', 'vertical');
		expect(sep).toHaveAttribute('aria-label', 'Resize sidebar');
		expect(sep).toHaveAttribute('tabindex', '0');
		expect(sep).toHaveAttribute('aria-valuenow', '232');
		expect(sep).toHaveAttribute('aria-valuemin', '200');
		expect(sep).toHaveAttribute('aria-valuemax', '320');
	});

	it('steps -16/+16 on ArrowLeft/ArrowRight', async () => {
		const onStep = vi.fn();
		render(Resizer, { label: 'Resize', onStep });
		const sep = screen.getByRole('separator');
		await fireEvent.keyDown(sep, { key: 'ArrowRight' });
		expect(onStep).toHaveBeenCalledWith(16);
		await fireEvent.keyDown(sep, { key: 'ArrowLeft' });
		expect(onStep).toHaveBeenCalledWith(-16);
		expect(onStep).toHaveBeenCalledTimes(2);
	});

	it('leaves shortcuts, composition and already handled arrows alone', async () => {
		const onStep = vi.fn();
		render(Resizer, { label: 'Resize', onStep });
		const sep = screen.getByRole('separator');
		for (const init of [
			{ altKey: true }, { ctrlKey: true }, { metaKey: true }, { isComposing: true }, { keyCode: 229 }
		]) {
			expect(await fireEvent.keyDown(sep, { key: 'ArrowLeft', ...init })).toBe(true);
		}
		const handled = new KeyboardEvent('keydown', { key: 'ArrowRight', bubbles: true, cancelable: true });
		handled.preventDefault();
		await fireEvent(sep, handled);
		expect(onStep).not.toHaveBeenCalled();
	});

	it('ignores other keys', async () => {
		const onStep = vi.fn();
		render(Resizer, { label: 'Resize', onStep });
		await fireEvent.keyDown(screen.getByRole('separator'), { key: 'ArrowUp' });
		expect(onStep).not.toHaveBeenCalled();
	});

	it('calls onReset on double-click', async () => {
		const onReset = vi.fn();
		render(Resizer, { label: 'Resize', onReset });
		await fireEvent.dblClick(screen.getByRole('separator'));
		expect(onReset).toHaveBeenCalledTimes(1);
	});

	it('reports drag travel relative to the pointer-down position', async () => {
		const onDragStart = vi.fn();
		const onDrag = vi.fn();
		const onDragEnd = vi.fn();
		render(Resizer, { label: 'Resize', onDragStart, onDrag, onDragEnd });
		const sep = screen.getByRole('separator');
		await fireEvent.pointerDown(sep, { clientX: 500, pointerId: 1 });
		expect(onDragStart).toHaveBeenCalledTimes(1);
		await fireEvent.pointerMove(sep, { clientX: 540, pointerId: 1 });
		expect(onDrag).toHaveBeenCalledWith(40);
		await fireEvent.pointerMove(sep, { clientX: 460, pointerId: 1 });
		expect(onDrag).toHaveBeenCalledWith(-40);
		await fireEvent.pointerUp(sep, { pointerId: 1 });
		expect(onDragEnd).toHaveBeenCalledTimes(1);
	});

	it('accepts only the initiating pointer and ends once on capture loss', async () => {
		const onDragStart = vi.fn();
		const onDrag = vi.fn();
		const onDragEnd = vi.fn();
		render(Resizer, { label: 'Resize', onDragStart, onDrag, onDragEnd });
		const sep = screen.getByRole('separator');
		function pointer(type: string, pointerId: number, clientX: number, button = 0) {
			const event = new MouseEvent(type, { bubbles: true, clientX, button });
			Object.defineProperty(event, 'pointerId', { value: pointerId });
			return fireEvent(sep, event);
		}
		await pointer('pointerdown', 1, 100, 2);
		expect(onDragStart).not.toHaveBeenCalled();
		await pointer('pointerdown', 1, 100);
		await pointer('pointerdown', 2, 400);
		await pointer('pointermove', 2, 410);
		await pointer('pointercancel', 2, 410);
		expect(onDragStart).toHaveBeenCalledTimes(1);
		expect(onDrag).not.toHaveBeenCalled();
		expect(onDragEnd).not.toHaveBeenCalled();
		await pointer('pointermove', 1, 115);
		expect(onDrag).toHaveBeenCalledWith(15);
		await pointer('lostpointercapture', 1, 115);
		expect(onDragEnd).toHaveBeenCalledTimes(1);
		await pointer('pointermove', 1, 130);
		await pointer('pointerup', 1, 130);
		expect(onDrag).toHaveBeenCalledTimes(1);
		expect(onDragEnd).toHaveBeenCalledTimes(1);
	});

	it('does not report moves before pointerdown', async () => {
		const onDrag = vi.fn();
		render(Resizer, { label: 'Resize', onDrag });
		await fireEvent.pointerMove(screen.getByRole('separator'), { clientX: 540 });
		expect(onDrag).not.toHaveBeenCalled();
	});

	it('stops reporting after pointerup', async () => {
		const onDrag = vi.fn();
		render(Resizer, { label: 'Resize', onDrag });
		const sep = screen.getByRole('separator');
		await fireEvent.pointerDown(sep, { clientX: 500, pointerId: 1 });
		await fireEvent.pointerUp(sep, { pointerId: 1 });
		await fireEvent.pointerMove(sep, { clientX: 999, pointerId: 1 });
		expect(onDrag).not.toHaveBeenCalled();
	});
});
