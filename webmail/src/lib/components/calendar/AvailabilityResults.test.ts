import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent } from '@testing-library/svelte/svelte5';
import AvailabilityResults from './AvailabilityResults.svelte';
import { setLocale } from '$lib/i18n';
import type { AvailabilityResult, AvailabilitySlot } from '$lib/types/jmap';

const ZONE = 'America/New_York';
const EDT_START = '2026-11-01T05:15:00Z';
const EDT_END = '2026-11-01T05:45:00Z';
const EST_START = '2026-11-01T06:15:00Z';
const EST_END = '2026-11-01T06:45:00Z';

function offsetLabel(iso: string): string {
	const parts = new Intl.DateTimeFormat('en-US', {
		timeZone: ZONE,
		timeZoneName: 'shortOffset'
	}).formatToParts(new Date(iso));
	return parts.find((part) => part.type === 'timeZoneName')?.value ?? '';
}

const edtSlot: AvailabilitySlot = {
	windowIndex: 0,
	start: EDT_START,
	end: EDT_END,
	score: 2,
	contiguousFreeMinutes: 30,
	conflictCount: 0
};
const estSlot: AvailabilitySlot = {
	windowIndex: 0,
	start: EST_START,
	end: EST_END,
	score: 1,
	contiguousFreeMinutes: 30,
	conflictCount: 0
};
const result: AvailabilityResult = {
	accountId: '93',
	durationMinutes: 30,
	windows: [
		{
			start: '2026-11-01T04:00:00Z',
			end: '2026-11-01T08:00:00Z',
			people: [{ index: 0, state: 'known', busy: [] }]
		}
	],
	slots: [edtSlot, estSlot]
};

function renderResults(overrides: { loading?: boolean; pickingKey?: string } = {}) {
	const onPick = vi.fn();
	render(AvailabilityResults, {
		props: {
			result,
			labels: [],
			checkedAt: null,
			zone: ZONE,
			loading: false,
			pickingKey: '',
			onPick,
			...overrides
		}
	});
	return { onPick };
}

beforeEach(() => {
	setLocale('en');
});

describe('AvailabilityResults', () => {
	it('labels both fallback 01:15 options and picks the chosen slot', async () => {
		const { onPick } = renderResults();
		const buttons = screen.getAllByRole('button');
		expect(buttons).toHaveLength(2);
		expect(offsetLabel(EDT_START)).not.toBe(offsetLabel(EST_START));
		const firstText = buttons[0].textContent ?? '';
		const secondText = buttons[1].textContent ?? '';
		expect(firstText).toContain(`01:15 (${offsetLabel(EDT_START)})`);
		expect(secondText).toContain(`01:15 (${offsetLabel(EST_START)})`);
		expect(firstText).not.toBe(secondText);
		await fireEvent.click(buttons[0]);
		expect(onPick).toHaveBeenCalledTimes(1);
		expect(onPick).toHaveBeenCalledWith(edtSlot);
	});

	it('disables slot buttons while rechecking and marks the picking slot', () => {
		const pickingKey = `${edtSlot.windowIndex}-${edtSlot.start}-${edtSlot.end}`;
		renderResults({ loading: true, pickingKey });
		const buttons = screen.getAllByRole('button');
		expect(buttons).toHaveLength(2);
		expect(buttons.every((button) => button.hasAttribute('disabled'))).toBe(true);
		expect(buttons[0].textContent).toContain('Rechecking…');
		expect(buttons[1].textContent).not.toContain('Rechecking…');
	});
});
