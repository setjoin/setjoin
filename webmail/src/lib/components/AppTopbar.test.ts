import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { createRawSnippet, tick } from 'svelte';
import { render, fireEvent, screen } from '@testing-library/svelte/svelte5';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadLocale, setLocale } from '$lib/i18n';
import AppTopbar from './AppTopbar.svelte';

describe('AppTopbar', () => {
	beforeEach(() => {
		vi.clearAllMocks();
		vi.useFakeTimers();
		setLocale('en');
	});

	afterEach(() => {
		vi.clearAllMocks();
		vi.useRealTimers();
		setLocale('en');
	});

	it('renders header.sj-topbar', () => {
		const { container } = render(AppTopbar, { title: 'Mail' });
		const header = container.querySelector('header.sj-topbar');
		expect(header).toBeTruthy();
	});

	it('topbar has border-bottom via inline style or class containing sj-topbar', () => {
		const { container } = render(AppTopbar, { title: 'Mail' });
		const header = container.querySelector('header.sj-topbar');
		expect(header).toBeTruthy();
		// The class sj-topbar applies the border-bottom via scoped styles
		expect(header!.classList.contains('sj-topbar')).toBe(true);
	});

	it('renders burger IconButton when showBurger=true', () => {
		const { container } = render(AppTopbar, { title: 'Mail', showBurger: true });
		const burger = container.querySelector('[aria-label="Menu"]');
		expect(burger).toBeTruthy();
	});

	it('burger IconButton has class sj-burger-lg when showBurger=true and uses Tooltip without native title', async () => {
		const { container } = render(AppTopbar, { title: 'Mail', showBurger: true });
		const burger = container.querySelector('[aria-label="Menu"]') as HTMLButtonElement;
		expect(burger).toBeTruthy();
		expect(burger.classList.contains('sj-burger-lg')).toBe(true);
		expect(burger.hasAttribute('title')).toBe(false);
		expect(container.querySelector('.sj-burger-lg .tooltip-root')).toBeTruthy();

		await fireEvent.focusIn(burger);
		await tick();
		expect(screen.getByRole('tooltip')).toHaveTextContent('Menu');
	});

	it('does not render burger IconButton when showBurger=false', () => {
		const { container } = render(AppTopbar, { title: 'Mail', showBurger: false });
		const burger = container.querySelector('[aria-label="Menu"]');
		expect(burger).toBeNull();
	});

	it('does not render burger IconButton when showBurger is not provided', () => {
		const { container } = render(AppTopbar, { title: 'Mail' });
		const burger = container.querySelector('[aria-label="Menu"]');
		expect(burger).toBeNull();
	});

	it('renders app title text matching title prop', () => {
		const { container } = render(AppTopbar, { title: 'Calendar' });
		const titleEl = container.querySelector('.sj-topbar-title');
		expect(titleEl).toBeTruthy();
		expect(titleEl!.textContent?.trim()).toBe('Calendar');
	});

	it('renders search input when onSearch prop is provided', () => {
		const onSearch = vi.fn();
		const { container } = render(AppTopbar, { title: 'Mail', onSearch });
		const input = container.querySelector('input[type="text"]') ?? container.querySelector('input:not([type])');
		expect(input).toBeTruthy();
	});

	it('does not render search input when onSearch prop is absent', () => {
		const { container } = render(AppTopbar, { title: 'Mail' });
		const input = container.querySelector('input[type="text"]') ?? container.querySelector('input:not([type])');
		expect(input).toBeNull();
	});

	it('calls onBurger when burger button is clicked', async () => {
		const onBurger = vi.fn();
		const { container } = render(AppTopbar, { title: 'Mail', showBurger: true, onBurger });
		const burger = container.querySelector('[aria-label="Menu"]') as HTMLButtonElement;
		expect(burger).toBeTruthy();
		await fireEvent.click(burger!);
		expect(onBurger).toHaveBeenCalledOnce();
	});

	it('search input uses provided searchPlaceholder', () => {
		const onSearch = vi.fn();
		const { container } = render(AppTopbar, {
			title: 'Mail',
			onSearch,
			searchPlaceholder: 'Search mail',
		});
		const input = container.querySelector('input') as HTMLInputElement;
		expect(input).toBeTruthy();
		expect(input!.placeholder).toBe('Search mail');
	});

	it('search input calls onSearch after debounce on input', async () => {
		const onSearch = vi.fn();
		const { container } = render(AppTopbar, { title: 'Mail', onSearch });
		const input = container.querySelector('input') as HTMLInputElement;
		expect(input).toBeTruthy();
		await fireEvent.input(input!, { target: { value: 'hello' } });
		// Should not call immediately
		expect(onSearch).not.toHaveBeenCalled();
		// Advance timer by 300ms
		vi.advanceTimersByTime(300);
		expect(onSearch).toHaveBeenCalledWith('hello');
	});

	it('Actions snippet renders in the right slot when provided', () => {
		const actions = createRawSnippet(() => ({
			render: () => `<button data-testid="action-btn">Archive</button>`,
		}));
		const { container } = render(AppTopbar, { title: 'Mail', actions });
		const btn = container.querySelector('[data-testid="action-btn"]');
		expect(btn).toBeTruthy();
		expect(btn!.textContent).toBe('Archive');
	});
});

describe('AppTopbar data-tour anchor', () => {
	it('marks the burger with data-tour="apps" when showBurger', () => {
		const { container } = render(AppTopbar, { title: 'Mail', showBurger: true, onBurger: () => {} });
		expect(container.querySelector('button[data-tour="apps"]')).toBeTruthy();
	});
});

describe('AppTopbar unmount cleanup, focus ring, and localized placeholder (#693)', () => {
	beforeEach(() => {
		vi.useFakeTimers();
		setLocale('en');
	});

	afterEach(() => {
		vi.useRealTimers();
		setLocale('en');
	});

	it('cancels pending search debounce timer when unmounted', async () => {
		const onSearch = vi.fn();
		const { container, unmount } = render(AppTopbar, { title: 'Mail', onSearch });
		const input = container.querySelector('input') as HTMLInputElement;
		await fireEvent.input(input, { target: { value: 'pending query' } });
		unmount();
		vi.advanceTimersByTime(300);
		expect(onSearch).not.toHaveBeenCalled();
	});

	it('localizes default search placeholder across en, zh, and de', async () => {
		const onSearch = vi.fn();
		const { container } = render(AppTopbar, { title: 'Mail', onSearch });
		const input = container.querySelector('input') as HTMLInputElement;
		expect(input.placeholder).toBe('Search');
		expect(input.getAttribute('aria-label')).toBe('Search');

		setLocale('zh');
		await tick();
		expect(input.placeholder).toBe('搜索');
		expect(input.getAttribute('aria-label')).toBe('搜索');

		setLocale('de');
		await tick();
		expect(input.placeholder).toBe('Suchen');
		expect(input.getAttribute('aria-label')).toBe('Suchen');
	});

	it('applies --focus-ring focus styling to the search input', () => {
		const here = dirname(fileURLToPath(import.meta.url));
		const src = readFileSync(join(here, 'AppTopbar.svelte'), 'utf-8');
		expect(src).toMatch(/\.sj-topbar-search-input[^{]*\{[^}]*box-shadow:\s*var\(--focus-ring\)/s);
	});
});

describe('AppTopbar command palette trigger pill (#699)', () => {
	beforeEach(async () => {
		await Promise.all([loadLocale('en'), loadLocale('zh'), loadLocale('de')]);
		setLocale('en');
	});

	afterEach(() => {
		setLocale('en');
	});

	it('does not render command trigger pill when onCommandPalette is omitted', () => {
		const { container } = render(AppTopbar, { title: 'Mail' });
		expect(container.querySelector('.sj-topbar-command-pill')).toBeNull();
	});

	it('renders accessible, localized command trigger pill with OS-aware shortcut hint and calls handler on click', async () => {
		const onCommandPalette = vi.fn();
		const { container } = render(AppTopbar, {
			title: 'Mail',
			onCommandPalette,
			apple: true,
		});

		const trigger = screen.getByRole('button', { name: 'Open command palette (⌘K)' });
		expect(trigger.getAttribute('aria-haspopup')).toBe('dialog');
		expect(trigger.textContent).toContain('Search or jump to…');
		expect(trigger.textContent).toContain('⌘K');

		await fireEvent.click(trigger);
		expect(onCommandPalette).toHaveBeenCalledTimes(1);

		setLocale('zh');
		await tick();
		expect(screen.getByRole('button', { name: '打开命令面板 (⌘K)' })).toBeInTheDocument();
		expect(trigger.textContent).toContain('搜索或跳转…');

		setLocale('de');
		await tick();
		expect(screen.getByRole('button', { name: 'Befehlspalette öffnen (⌘K)' })).toBeInTheDocument();
		expect(trigger.textContent).toContain('Suchen oder springen…');

		const here = dirname(fileURLToPath(import.meta.url));
		const src = readFileSync(join(here, 'AppTopbar.svelte'), 'utf-8');
		expect(src).toMatch(/\.sj-topbar-command-pill:focus-visible\s*\{[^}]*box-shadow:\s*var\(--focus-ring\)/s);
		expect(container.querySelector('.sj-topbar-command-pill')).toBeTruthy();
	});

	it('renders Ctrl+K hint on non-Apple platforms', () => {
		render(AppTopbar, {
			title: 'Mail',
			onCommandPalette: vi.fn(),
			apple: false,
		});
		const trigger = screen.getByRole('button', { name: 'Open command palette (Ctrl+K)' });
		expect(trigger.textContent).toContain('Ctrl+K');
	});

	it('enforces >=44px touch floor on command pill for compact viewports and coarse pointers', () => {
		const here = dirname(fileURLToPath(import.meta.url));
		const src = readFileSync(join(here, 'AppTopbar.svelte'), 'utf-8');
		expect(src).toMatch(/@media\s*\(max-width:\s*767px\),\s*\(pointer:\s*coarse\)\s*\{[^}]*\.sj-topbar-command-pill\s*\{[^}]*min-height:\s*44px/s);
	});
});
