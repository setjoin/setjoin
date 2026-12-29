import { describe, it, expect, afterEach } from 'vitest';
import { render, screen } from '@testing-library/svelte/svelte5';
import axe from 'axe-core';
import { setLocale } from '$lib/i18n';
import ListSkeleton from './ListSkeleton.svelte';

describe('ListSkeleton', () => {
	afterEach(() => {
		setLocale('en');
	});

	it('renders an accessible status region with aria-busy and default 5 rows', () => {
		const { container } = render(ListSkeleton);
		const status = screen.getByRole('status');
		expect(status.getAttribute('aria-busy')).toBe('true');
		expect(status.getAttribute('aria-label')).toBe('Loading items…');
		expect(container.querySelectorAll('.sj-skeleton__row')).toHaveLength(5);
	});

	it.each([NaN, Infinity])('uses the default row count for non-finite rows %s', (rows) => {
		const { container } = render(ListSkeleton, { rows });
		expect(container.querySelectorAll('.sj-skeleton__row')).toHaveLength(5);
	});

	it.each([1001, 2 ** 32])('falls back to five placeholders before allocating %s rows', (rows) => {
		const { container } = render(ListSkeleton, { rows });
		expect(container.querySelectorAll('.sj-skeleton__row')).toHaveLength(5);
	});

	it('respects custom rows, label, variant, and compact props', () => {
		const { container } = render(ListSkeleton, {
			rows: 3,
			variant: 'table',
			compact: true,
			label: 'Loading messages…',
		});
		const status = screen.getByRole('status', { name: 'Loading messages…' });
		expect(status.classList.contains('sj-skeleton--table')).toBe(true);
		expect(status.classList.contains('sj-skeleton--compact')).toBe(true);
		expect(container.querySelector('.sj-skeleton__header')).not.toBeNull();
		expect(container.querySelectorAll('.sj-skeleton__row')).toHaveLength(3);
	});

	it('renders grid variant without avatars or table headers', () => {
		const { container } = render(ListSkeleton, { rows: 4, variant: 'grid' });
		const status = screen.getByRole('status');
		expect(status.classList.contains('sj-skeleton--grid')).toBe(true);
		expect(container.querySelector('.sj-skeleton__header')).toBeNull();
		expect(container.querySelector('.sj-skeleton__avatar')).toBeNull();
		expect(container.querySelectorAll('.sj-skeleton__row')).toHaveLength(4);
	});

	it('localizes the default label across en, zh, and de', () => {
		setLocale('zh');
		const zhRender = render(ListSkeleton);
		expect(zhRender.getByRole('status').getAttribute('aria-label')).toBe('正在加载列表…');
		zhRender.unmount();

		setLocale('de');
		const deRender = render(ListSkeleton);
		expect(deRender.getByRole('status').getAttribute('aria-label')).toBe('Einträge werden geladen…');
	});

	it('has zero axe-core accessibility violations', async () => {
		const { container } = render(ListSkeleton, { rows: 4, variant: 'list' });
		const results = await axe.run(container);
		expect(results.violations).toEqual([]);
	});
});
