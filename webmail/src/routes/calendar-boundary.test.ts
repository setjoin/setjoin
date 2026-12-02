import { describe, it, expect, vi, afterEach } from 'vitest';
import { render, screen, fireEvent } from '@testing-library/svelte/svelte5';
import { setLocale } from '$lib/i18n';

const calCrashState = vi.hoisted(() => ({
	shouldThrow: true,
}));

vi.mock('$lib/components/CalendarApp.svelte', () => ({
	default: (_anchor: unknown) => {
		if (calCrashState.shouldThrow) {
			throw new Error('CalendarApp render crash');
		}
		const el = document.createElement('div');
		el.setAttribute('data-testid', 'calendar-recovered');
		el.textContent = 'Calendar OK';
		if (_anchor && (_anchor as Node).parentNode) {
			(_anchor as Node).parentNode!.insertBefore(el, _anchor as Node);
		}
		return {};
	},
}));

import CalendarPage from './calendar/+page.svelte';

afterEach(() => {
	calCrashState.shouldThrow = true;
	setLocale('en');
});

describe('calendar/+page.svelte <svelte:boundary>', () => {
	it('contains CalendarApp render errors and recovers on Retry', async () => {
		calCrashState.shouldThrow = true;
		render(CalendarPage);

		expect(screen.getByText('Unable to display calendar')).toBeInTheDocument();
		expect(screen.getByRole('link', { name: 'Go to Inbox' })).toHaveAttribute('href', '/inbox');

		calCrashState.shouldThrow = false;
		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		expect(screen.getByTestId('calendar-recovered')).toBeInTheDocument();
	});
});
