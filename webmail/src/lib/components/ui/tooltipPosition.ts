export interface TooltipRect {
	top: number;
	left: number;
	right: number;
	bottom: number;
	width: number;
	height: number;
}

export interface TooltipSize {
	width: number;
	height: number;
}

export interface TooltipViewport {
	width: number;
	height: number;
}

export interface TooltipPosition {
	top: number;
	left: number;
	placement: 'above' | 'below';
}

export const TOOLTIP_GAP_PX = 6;
export const TOOLTIP_VIEWPORT_MARGIN_PX = 8;

export function computeTooltipPosition(
	trigger: TooltipRect,
	tip: TooltipSize,
	viewport: TooltipViewport,
	gap = TOOLTIP_GAP_PX,
	margin = TOOLTIP_VIEWPORT_MARGIN_PX
): TooltipPosition {
	const fitsAbove = trigger.top >= tip.height + gap + margin;
	const fitsBelow = trigger.bottom + gap + tip.height + margin <= viewport.height;
	const spaceAbove = trigger.top - margin;
	const spaceBelow = viewport.height - trigger.bottom - margin;

	const placement: 'above' | 'below' = fitsAbove
		? 'above'
		: fitsBelow || spaceBelow >= spaceAbove
			? 'below'
			: 'above';

	const maxLeft = Math.max(margin, viewport.width - tip.width - margin);
	const centeredLeft = trigger.left + trigger.width / 2 - tip.width / 2;
	const left = Math.min(Math.max(margin, centeredLeft), maxLeft);

	const rawTop =
		placement === 'above'
			? trigger.top - tip.height - gap
			: trigger.bottom + gap;
	const maxTop = Math.max(margin, viewport.height - tip.height - margin);
	const top = Math.min(Math.max(margin, rawTop), maxTop);

	return { top, left, placement };
}
