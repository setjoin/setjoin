import { describe, it, expect, vi } from 'vitest';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { render, fireEvent, screen } from '@testing-library/svelte/svelte5';
import Switch from './Switch.svelte';

describe('Switch', () => {
	it('names a compact table switch without duplicating its row label visually', () => {
		render(Switch, { props: { 'aria-label': 'Account enabled for Robin', disabled: true } });
		expect(screen.getByRole('switch', { name: 'Account enabled for Robin' })).toBeDisabled();
		expect(screen.queryByText('Account enabled for Robin')).toBeNull();
	});

	it('forwards an external aria-describedby to the switch input', () => {
		render(Switch, {
			props: {
				'aria-label': 'Forward invoices',
				'aria-describedby': 'rule-readonly-reason-41',
				disabled: true
			}
		});
		expect(screen.getByRole('switch', { name: 'Forward invoices' })).toHaveAttribute(
			'aria-describedby',
			'rule-readonly-reason-41'
		);
	});

	it('exposes role switch with aria-checked in sync', async () => {
		render(Switch, { props: { label: 'IMAP' } });
		const input = screen.getByRole('switch');
		expect(input).toHaveAttribute('aria-checked', 'false');
		await fireEvent.click(input);
		expect(input).toHaveAttribute('aria-checked', 'true');
	});

	it('toggles checked on click and forwards onchange', async () => {
		const onchange = vi.fn();
		render(Switch, { props: { label: 'IMAP', onchange } });
		const input = screen.getByRole('switch') as HTMLInputElement;
		expect(input.checked).toBe(false);
		await fireEvent.click(input);
		expect(input.checked).toBe(true);
		expect(onchange).toHaveBeenCalledTimes(1);
	});

	it('renders label and description', () => {
		render(Switch, {
			props: { label: 'IMAP', description: 'Disable to free memory if everyone uses JMAP' }
		});
		expect(screen.getByText('IMAP')).toBeInTheDocument();
		expect(
			screen.getByText('Disable to free memory if everyone uses JMAP')
		).toBeInTheDocument();
	});

	it('links an external description via aria-describedby on the switch input', () => {
		render(Switch, {
			props: { label: 'Agent Access', 'aria-describedby': 'feature-description' }
		});
		const input = screen.getByRole('switch', { name: 'Agent Access' });
		expect(input).toHaveAttribute('aria-describedby', 'feature-description');
	});

	it('keeps the accessible name stable across checked states', async () => {
		render(Switch, { props: { label: 'Agent Access' } });
		const input = screen.getByRole('switch', { name: 'Agent Access' });
		expect(input).toHaveAttribute('aria-checked', 'false');
		await fireEvent.click(input);
		expect(input).toHaveAttribute('aria-checked', 'true');
		expect(screen.getByRole('switch', { name: 'Agent Access' })).toBe(input);
	});

	it('applies the on class to the root when checked', async () => {
		const { container } = render(Switch, { props: { label: 'IMAP', checked: true } });
		expect(container.querySelector('label.sj-switch--on')).not.toBeNull();
	});

	it('renders track and thumb elements', () => {
		const { container } = render(Switch, { props: { label: 'IMAP' } });
		expect(container.querySelector('.sj-switch__track')).not.toBeNull();
		expect(container.querySelector('.sj-switch__thumb')).not.toBeNull();
	});

	it('does not toggle or fire onchange when disabled', async () => {
		const onchange = vi.fn();
		const { container } = render(Switch, { props: { label: 'IMAP', disabled: true, onchange } });
		const input = screen.getByRole('switch') as HTMLInputElement;
		expect(container.querySelector('label.sj-switch--disabled')).not.toBeNull();
		await fireEvent.click(input);
		expect(input.checked).toBe(false);
		expect(onchange).not.toHaveBeenCalled();
	});

	it('wires semantic track/thumb/hover/active tokens with zero base-palette reads or press-scale', () => {
		const src = readFileSync(
			join(dirname(fileURLToPath(import.meta.url)), 'Switch.svelte'),
			'utf-8'
		);
		expect(src).toContain('var(--control-track)');
		expect(src).toContain('var(--control-track-hover)');
		expect(src).toContain('var(--control-track-active)');
		expect(src).toContain('var(--text-inverse)');
		expect(src).toContain('var(--accent-solid-hover)');
		expect(src).toContain('var(--accent-solid-active)');
		expect(src).not.toMatch(/var\(--(gray|indigo)-/);
		expect(src).not.toMatch(/transform:\s*scale/);
	});
});
