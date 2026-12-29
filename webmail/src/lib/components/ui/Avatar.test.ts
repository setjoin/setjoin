import { describe, it, expect, afterEach } from 'vitest';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { render, screen } from '@testing-library/svelte/svelte5';
import Avatar from './Avatar.svelte';
import PresenceBadge from './PresenceBadge.svelte';
import { setLocale } from '$lib/i18n';
import type { LocalPresence } from './presence';

const ALL_STATES: { state: LocalPresence; enLabel: string; deLabel: string }[] = [
	{ state: 'available', enLabel: 'Available', deLabel: 'Verfügbar' },
	{ state: 'busy', enLabel: 'Busy', deLabel: 'Beschäftigt' },
	{ state: 'dnd', enLabel: 'Do not disturb', deLabel: 'Bitte nicht stören' },
	{ state: 'away', enLabel: 'Away', deLabel: 'Abwesend' },
	{ state: 'offline', enLabel: 'Offline', deLabel: 'Offline' },
];

afterEach(() => {
	setLocale('en');
});

describe('Avatar', () => {
	it('renders initials when no image is given', () => {
		render(Avatar, { name: 'Lena Fischer' });
		expect(screen.getByText('LF')).toBeTruthy();
	});

	it('renders the image when src is given', () => {
		render(Avatar, { name: 'Priya Raman', src: '/photos/priya.jpg' });
		const img = screen.getByAltText('Priya Raman') as HTMLImageElement;
		expect(img.getAttribute('src')).toBe('/photos/priya.jpg');
	});

	it.each(['//example.invalid/photo', '/\\example.invalid/photo', '/\t/example.invalid/photo', '/\r\n/example.invalid/photo'])(
		'falls back to initials for a non-local image path %j',
		async (src) => {
			const { rerender } = render(Avatar, { name: 'Priya Raman', src: '/photos/priya.jpg' });
			expect(screen.getByAltText('Priya Raman')).toBeInTheDocument();
			await rerender({ src });
			expect(screen.queryByRole('img')).toBeNull();
			expect(screen.getByText('PR')).toBeInTheDocument();
		},
	);

	it('sizes follow the sm/md/lg/xl scale with 0.38 font ratio', () => {
		const { container } = render(Avatar, { name: 'Ada', size: 'xl' });
		const el = container.querySelector('.avatar') as HTMLElement;
		expect(el.getAttribute('style')).toContain('width: 64px');
		expect(el.getAttribute('style')).toContain('height: 64px');
		expect(el.getAttribute('style')).toContain('font-size: 24px');
	});

	it('defaults to md (32px)', () => {
		const { container } = render(Avatar, { name: 'Ada' });
		const el = container.querySelector('.avatar') as HTMLElement;
		expect(el.getAttribute('style')).toContain('width: 32px');
		expect(el.getAttribute('style')).toContain('font-size: 12px');
	});

	it('uses the deterministic hue as background', () => {
		// avatarHash('Lena Fischer') = 1497240750; 1497240750 % 8 = 6 → purple
		const { container } = render(Avatar, { name: 'Lena Fischer' });
		const el = container.querySelector('.avatar') as HTMLElement;
		expect(el.getAttribute('style')).toContain('var(--tag-purple-dot)');
	});

	it('uses a semantic neutral surface background behind images (no legacy base token)', () => {
		const { container } = render(Avatar, { name: 'Priya Raman', src: '/photos/priya.jpg' });
		const el = container.querySelector('.avatar') as HTMLElement;
		expect(el.getAttribute('style')).toContain('var(--surface-sunken)');
		expect(el.getAttribute('style')).not.toContain('var(--gray-200)');
	});

	it('shows ? for an empty name', () => {
		render(Avatar, {});
		expect(screen.getByText('?')).toBeTruthy();
	});

	describe('intra-org local presence badge & federation omission guard', () => {
		it.each(['unknown', 'toString'])('omits a standalone badge for invalid state %s and recovers', async (invalid) => {
			const { container, rerender } = render(PresenceBadge, { presence: 'busy' });
			expect(container.querySelector('[data-presence="busy"]')).toBeInTheDocument();
			await rerender({ presence: invalid as LocalPresence });
			expect(container.querySelector('.avatar__presence')).toBeNull();
			await rerender({ presence: 'offline' });
			expect(container.querySelector('[data-presence="offline"]')).toBeInTheDocument();
		});

		it('omits presence badge DOM by default when no presence is provided', () => {
			const { container } = render(Avatar, { name: 'Lena Fischer' });
			expect(container.querySelector('.avatar__presence')).toBeNull();
			expect(container.querySelector('[data-presence]')).toBeNull();
		});

		it.each(ALL_STATES)(
			'renders distinct SVG glyph, aria-hidden non-focusable badge, and localized status for $state',
			async ({ state, enLabel, deLabel }) => {
				const { container, rerender } = render(Avatar, {
					name: 'Lena Fischer',
					presence: state,
				});

				const badge = container.querySelector('.avatar__presence') as HTMLElement;
				expect(badge).not.toBeNull();
				expect(badge.classList.contains(`avatar__presence--${state}`)).toBe(true);
				expect(badge.getAttribute('data-presence')).toBe(state);
				expect(badge.getAttribute('aria-hidden')).toBe('true');
				expect(badge.getAttribute('tabindex')).toBeNull();
				expect(badge.tabIndex).toBe(-1);

				const svg = badge.querySelector('svg');
				expect(svg).not.toBeNull();
				expect(svg?.getAttribute('aria-hidden')).toBe('true');

				// Accessible description on parent avatar control
				expect(screen.getByRole('img', { name: `Lena Fischer, ${enLabel}` })).toBeTruthy();

				// Localized status in another locale
				setLocale('de');
				await rerender({ name: 'Lena Fischer', presence: state });
				expect(screen.getByRole('img', { name: `Lena Fischer, ${deLabel}` })).toBeTruthy();
			},
		);

		it('renders 5 geometrically distinct SVG glyphs across the 5 presence states', () => {
			const shapes = new Set<string>();
			for (const { state } of ALL_STATES) {
				const { container, unmount } = render(Avatar, { name: 'Lena', presence: state });
				const svg = container.querySelector('.avatar__presence svg') as SVGElement;
				expect(svg).not.toBeNull();
				shapes.add(svg.innerHTML.replace(/\s+/g, ' ').trim());
				unmount();
			}
			expect(shapes.size).toBe(5);
		});

		it('surfaces status alone when name is empty', () => {
			render(Avatar, { name: '', presence: 'dnd' });
			expect(screen.getByRole('img', { name: 'Do not disturb' })).toBeTruthy();
		});

		it('keeps image clipped in .avatar__circle while badge sits outside it on .avatar', () => {
			const { container } = render(Avatar, {
				name: 'Priya Raman',
				src: '/photos/priya.jpg',
				presence: 'available',
			});
			const circle = container.querySelector('.avatar__circle') as HTMLElement;
			const badge = container.querySelector('.avatar__presence') as HTMLElement;
			expect(circle).not.toBeNull();
			expect(circle.querySelector('img')).not.toBeNull();
			expect(circle.contains(badge)).toBe(false);
			expect(container.querySelector('.avatar')?.contains(badge)).toBe(true);
		});

		it('structurally omits presence badge DOM when federated=true (never offline/unknown)', () => {
			const { container } = render(Avatar, {
				name: 'Remote User',
				presence: 'available',
				federated: true,
			});
			expect(container.querySelector('.avatar__presence')).toBeNull();
			expect(container.querySelector('[data-presence]')).toBeNull();
			expect(screen.queryByRole('img', { name: /Available|Offline/i })).toBeNull();
		});

		it('structurally omits presence badge DOM when external=true (never offline/unknown)', () => {
			const { container } = render(Avatar, {
				name: 'Guest User',
				presence: 'busy',
				external: true,
			});
			expect(container.querySelector('.avatar__presence')).toBeNull();
			expect(container.querySelector('[data-presence]')).toBeNull();
			expect(screen.queryByRole('img', { name: /Busy|Offline/i })).toBeNull();
		});

		it('includes forced-colors high-contrast and semantic status token styles without base tokens', () => {
			const uiDir = dirname(fileURLToPath(import.meta.url));
			const avatarSrc = readFileSync(join(uiDir, 'Avatar.svelte'), 'utf-8');
			const badgeSrc = readFileSync(join(uiDir, 'PresenceBadge.svelte'), 'utf-8');
			const combined = `${avatarSrc}\n${badgeSrc}`;
			expect(combined).toContain('@media (forced-colors: active)');
			expect(combined).toContain('var(--success-solid)');
			expect(combined).toContain('var(--danger-solid)');
			expect(combined).toContain('var(--warning-solid)');
			expect(combined).toContain('var(--border-strong)');
			expect(combined).toContain('var(--surface-card)');
			expect(combined).not.toMatch(/var\(\s*--(gray|indigo)-/);
		});
	});
});
