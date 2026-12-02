import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { render, screen, fireEvent } from '@testing-library/svelte/svelte5';
import ErrorDetailsDisclosure from './ErrorDetailsDisclosure.svelte';
import { setLocale } from '$lib/i18n';

const writeTextMock = vi.fn().mockResolvedValue(undefined);

beforeEach(() => {
	setLocale('en');
	writeTextMock.mockClear();
	Object.defineProperty(navigator, 'clipboard', {
		value: { writeText: writeTextMock },
		configurable: true,
	});
});

afterEach(() => {
	setLocale('en');
});

describe('ErrorDetailsDisclosure', () => {
	it('renders nothing when no allowlisted error details are present', () => {
		const { container } = render(ErrorDetailsDisclosure, {
			details: {},
		});
		expect(container.querySelector('details')).toBeNull();
	});

	it('renders collapsed details by default, expands on toggle, and copies formatted details', async () => {
		const { container } = render(ErrorDetailsDisclosure, {
			details: { requestId: 'req-123', status: 503, code: 'BZ080' },
		});

		const detailsEl = container.querySelector('details');
		expect(detailsEl).not.toBeNull();
		expect(detailsEl!.open).toBe(false);

		await fireEvent.click(screen.getByText('Error details'));
		expect(detailsEl!.open).toBe(true);
		expect(detailsEl!.textContent).toContain('req-123');
		expect(detailsEl!.textContent).toContain('503');
		expect(detailsEl!.textContent).toContain('BZ080');

		await fireEvent.click(screen.getByRole('button', { name: 'Copy error details' }));
		expect(writeTextMock).toHaveBeenCalledWith(
			'x-request-id: req-123\nstatus: 503\ncode: BZ080'
		);
		expect(screen.getByRole('button', { name: 'Copied' })).toBeInTheDocument();
	});

	it('follows token-only CSS contract (no raw hex, no blur/backdrop-filter/scale, no raw px spacing)', () => {
		const src = readFileSync(
			join(process.cwd(), 'src/lib/components/ErrorDetailsDisclosure.svelte'),
			'utf-8'
		);
		const styleMatch = src.match(/<style>([\s\S]*?)<\/style>/);
		const css = styleMatch ? styleMatch[1] : '';
		expect(css).not.toMatch(/#[0-9a-fA-F]{3,8}/);
		expect(css).not.toMatch(/backdrop-filter/);
		expect(css).not.toMatch(/blur\(/);
		expect(css).not.toMatch(/transform:\s*scale/);
		expect(css).not.toMatch(/\b(gap|padding|margin)\s*:[^;]*\b[2-9]\d*px/);
	});
});
