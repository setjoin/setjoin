import { describe, it, expect } from 'vitest';
import { render, screen } from '@testing-library/svelte/svelte5';
import { createRawSnippet } from 'svelte';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import EmptyState from './EmptyState.svelte';

const uiDir = dirname(fileURLToPath(import.meta.url));

describe('EmptyState', () => {
	it('renders the title', () => {
		render(EmptyState, { title: 'No messages' });
		expect(screen.getByText('No messages')).toBeTruthy();
	});

	it('hides the watermark by default', () => {
		const { container } = render(EmptyState, { title: 'x' });
		expect(container.querySelector('img')).toBeNull();
	});

	it('shows the decorative logomark watermark when enabled', () => {
		const { container } = render(EmptyState, { title: 'x', watermark: true });
		const img = container.querySelector('img')!;
		expect(img.getAttribute('src')).toBe('/brand/logo-mark.svg');
		expect(img.classList.contains('sj-ink')).toBe(true);
		expect(img.getAttribute('alt')).toBe('');
	});

	it('renders the action snippet', () => {
		const action = createRawSnippet(() => ({ render: () => '<button>Compose</button>' }));
		render(EmptyState, { title: 'x', action });
		expect(screen.getByText('Compose')).toBeTruthy();
	});

	it('renders an optional description when provided', () => {
		const { container } = render(EmptyState, {
			title: 'No messages',
			description: 'Messages in this folder appear here.'
		});
		const desc = container.querySelector('.sj-empty__desc');
		expect(desc).toBeTruthy();
		expect(desc!.textContent).toBe('Messages in this folder appear here.');
	});

	it('omits the description element when not provided', () => {
		const { container } = render(EmptyState, { title: 'No messages' });
		expect(container.querySelector('.sj-empty__desc')).toBeNull();
	});

	it('renders an optional Lucide icon by name as decorative', () => {
		const { container } = render(EmptyState, { title: 'No messages', icon: 'Inbox' });
		const iconWrap = container.querySelector('.sj-empty__icon');
		expect(iconWrap).toBeTruthy();
		expect(iconWrap!.getAttribute('aria-hidden')).toBe('true');
		expect(iconWrap!.querySelector('svg')).toBeTruthy();
	});

	it('renders an optional icon snippet', () => {
		const icon = createRawSnippet(() => ({ render: () => '<svg data-testid="custom-icon"></svg>' }));
		const { container } = render(EmptyState, { title: 'No messages', icon });
		const iconWrap = container.querySelector('.sj-empty__icon');
		expect(iconWrap).toBeTruthy();
		expect(iconWrap!.querySelector('[data-testid="custom-icon"]')).toBeTruthy();
	});

	it('uses AA-compliant foreground tokens for title and description instead of --text-tertiary', () => {
		const src = readFileSync(join(uiDir, 'EmptyState.svelte'), 'utf-8');
		const titleBlock = src.match(/\.sj-empty__title\s*\{[^}]*\}/)?.[0] ?? '';
		const descBlock = src.match(/\.sj-empty__desc\s*\{[^}]*\}/)?.[0] ?? '';
		expect(titleBlock).not.toContain('--text-tertiary');
		expect(titleBlock).toMatch(/--text-(primary|secondary)/);
		expect(descBlock).toContain('--text-caption');
	});
});
