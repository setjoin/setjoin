import { afterEach, describe, it, expect, vi } from 'vitest';
import { render, screen, fireEvent } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import Pagination from './Pagination.svelte';

afterEach(() => {
	setLocale('en');
});

describe('Pagination', () => {
	it('shows the range label in start–end of total form', () => {
		render(Pagination, { page: 1, pageSize: 50, total: 1283 });
		expect(screen.getByText('1–50 of 1,283')).toBeTruthy();
	});

	it('disables Previous on the first page only', () => {
		render(Pagination, { page: 1, pageSize: 50, total: 1283 });
		expect((screen.getByLabelText('Previous page') as HTMLButtonElement).disabled).toBe(true);
		expect((screen.getByLabelText('Next page') as HTMLButtonElement).disabled).toBe(false);
	});

	it('disables Next on the last page and shows the partial range', () => {
		render(Pagination, { page: 26, pageSize: 50, total: 1283 });
		expect(screen.getByText('1,251–1,283 of 1,283')).toBeTruthy();
		expect((screen.getByLabelText('Next page') as HTMLButtonElement).disabled).toBe(true);
	});

	it('emits page changes from the arrows', async () => {
		const onPageChange = vi.fn();
		render(Pagination, { page: 2, pageSize: 50, total: 1283, onPageChange });
		await fireEvent.click(screen.getByLabelText('Previous page'));
		expect(onPageChange).toHaveBeenLastCalledWith(1);
		await fireEvent.click(screen.getByLabelText('Next page'));
		expect(onPageChange).toHaveBeenLastCalledWith(3);
	});

	it('uses the same bounded page for the label, disabled controls and navigation after a result change', async () => {
		const onPageChange = vi.fn();
		const { rerender } = render(Pagination, { page: 5, pageSize: 50, total: 210, onPageChange });
		await rerender({ total: 65 });
		expect(screen.getByText('51–65 of 65')).toBeInTheDocument();
		const prev = screen.getByLabelText('Previous page');
		const next = screen.getByLabelText('Next page');
		expect(next).toBeDisabled();
		await fireEvent.click(next);
		expect(onPageChange).not.toHaveBeenCalled();
		await fireEvent.click(prev);
		expect(onPageChange).toHaveBeenCalledWith(1);
		await rerender({ page: 0 });
		expect(screen.getByText('1–50 of 65')).toBeInTheDocument();
		expect(prev).toBeDisabled();
		await fireEvent.click(prev);
		await fireEvent.click(next);
		expect(onPageChange).toHaveBeenCalledTimes(2);
		expect(onPageChange).toHaveBeenLastCalledWith(2);
	});

	it('emits the numeric page size but keeps the select and range in sync until accepted', async () => {
		const onPageSizeChange = vi.fn();
		const { rerender } = render(Pagination, { page: 1, pageSize: 50, total: 1283, onPageSizeChange });
		const select = screen.getByLabelText('Rows per page');
		await fireEvent.change(select, { target: { value: '100' } });
		expect(onPageSizeChange).toHaveBeenCalledWith(100);
		expect(select).toHaveValue('50');
		expect(screen.getByText('1–50 of 1,283')).toBeInTheDocument();
		await rerender({ pageSize: 100 });
		expect(select).toHaveValue('100');
		expect(screen.getByText('1–100 of 1,283')).toBeInTheDocument();
		expect(onPageSizeChange).toHaveBeenCalledTimes(1);
	});

	it('offers unique valid sizes and rejects changes outside the current options', async () => {
		const onPageSizeChange = vi.fn();
		const { rerender } = render(Pagination, {
			page: 1, pageSize: 50, total: 1283, onPageSizeChange,
			pageSizeOptions: [50, 0, -1, NaN, Infinity, 2.5, 50, Number.MAX_SAFE_INTEGER + 1, 25]
		});
		const select = screen.getByRole('combobox');
		expect(screen.getAllByRole('option').map((opt) => opt.textContent)).toEqual(['50', '25']);
		await fireEvent.change(select, { target: { value: '100' } });
		expect(onPageSizeChange).not.toHaveBeenCalled();
		await fireEvent.change(select, { target: { value: '25' } });
		expect(onPageSizeChange).toHaveBeenCalledWith(25);
		await rerender({ pageSizeOptions: [0] });
		expect(select).toBeDisabled();
		await fireEvent.change(select);
		expect(onPageSizeChange).toHaveBeenCalledTimes(1);
	});

	it('localizes the range, page-size label and arrow names in German and on live switch', async () => {
		setLocale('de');
		render(Pagination, { page: 1, pageSize: 50, total: 1283 });
		expect(screen.getByText('1–50 von 1.283')).toBeTruthy();
		expect(screen.getByLabelText('Zeilen pro Seite')).toBeTruthy();
		expect(screen.getByLabelText('Vorherige Seite')).toBeTruthy();
		expect(screen.getByLabelText('Nächste Seite')).toBeTruthy();
		expect(screen.queryByText(/Rows per page|Previous page|Next page/)).toBeNull();
		setLocale('zh');
		await tick();
		expect(screen.getByText('第 1–50 条，共 1,283 条')).toBeTruthy();
		expect(screen.getByLabelText('每页行数')).toBeTruthy();
		expect(screen.getByLabelText('上一页')).toBeTruthy();
		expect(screen.getByLabelText('下一页')).toBeTruthy();
		expect(screen.queryByText(/Rows per page|Previous page|Next page/)).toBeNull();
	});

	it('localizes the empty range in Chinese', () => {
		setLocale('zh');
		render(Pagination, { page: 1, pageSize: 50, total: 0 });
		expect(screen.getByText('共 0 条')).toBeTruthy();
		expect(screen.queryByText('0 of 0')).toBeNull();
	});
});
