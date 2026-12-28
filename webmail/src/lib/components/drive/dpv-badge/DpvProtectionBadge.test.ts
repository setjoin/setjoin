import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import { dpvModel } from './dpvModel';
import DpvProtectionBadge from './DpvProtectionBadge.svelte';

const clear = { dpv: false, legalHold: false, worm: false };
const combinations = [
	[false, false, false, false],
	[false, false, true, true],
	[false, true, false, true],
	[false, true, true, true],
	[true, false, false, true],
	[true, false, true, true],
	[true, true, false, true],
	[true, true, true, true],
] as const;

afterEach(() => {
	cleanup();
	setLocale('en');
});

function actions() {
	return { featureEnabled: true, onDpvChange: vi.fn(), onDelete: vi.fn() };
}

function button(name: string) {
	return screen.getByRole('button', { name });
}

function expectFlags(dpv: boolean, legalHold: boolean, worm: boolean) {
	const status = screen.getByRole('status');
	const terms = within(status).getAllByRole('term');
	const states = within(status).getAllByRole('definition');
	expect(terms.map(term => term.textContent)).toEqual([
		'Delete-Protected Version tag (DPV)', 'Legal Hold', 'WORM retention',
	]);
	expect(states).toHaveLength(3);
	[dpv, legalHold, worm].forEach((active, index) => {
		expect(terms[index]).toBeVisible();
		expect(states[index]).toBeVisible();
		expect(states[index]).toHaveTextContent(active ? /^Active$/ : /^Inactive$/);
	});
}

describe('dpvModel', () => {
	it.each(combinations)('DPV=%s, Legal Hold=%s, WORM=%s gives protected=%s', (dpv, legalHold, worm, blocked) => {
		const flags = Object.freeze({ dpv, legalHold, worm });
		const model = dpvModel(flags);
		expect(model.protected).toBe(blocked);
		expect(model.deleteBlocked).toBe(blocked);
		expect(model.outcome).toBe(blocked ? 'blocked' : 'clear');
		expect(model.canToggle).toBe(false);
	});
});

describe('DpvProtectionBadge', () => {
	it('renders nothing by default and removes all controls when the feature closes', async () => {
		const { container, rerender } = render(DpvProtectionBadge, { ...clear, dpv: true });
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');
		await rerender(actions());
		expectFlags(true, false, false);
		await rerender({ featureEnabled: false });
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');
	});

	it.each(combinations)(
		'displays DPV=%s, Legal Hold=%s, WORM=%s independently and blocks deletion=%s',
		async (dpv, legalHold, worm, blocked) => {
			const props = actions();
			render(DpvProtectionBadge, { ...props, dpv, legalHold, worm });
			expectFlags(dpv, legalHold, worm);
			const remove = button('Delete');
			if (blocked) {
				expect(remove).toBeDisabled();
				expect(remove).toHaveAccessibleDescription(/You cannot delete or overwrite this version/);
			} else {
				expect(remove).toBeEnabled();
				expect(remove).toHaveAccessibleDescription(/None of these protections is active/);
			}
			await fireEvent.click(remove);
			expect(props.onDelete).toHaveBeenCalledTimes(blocked ? 0 : 1);
			expect(props.onDpvChange).not.toHaveBeenCalled();
		}
	);

	it.each([
		[true, false],
		[false, true],
		[true, true],
	] as const)('removing DPV preserves Legal Hold=%s and WORM=%s', async (legalHold, worm) => {
		const props = actions();
		const { rerender } = render(DpvProtectionBadge, { ...props, dpv: true, legalHold, worm });
		expectFlags(true, legalHold, worm);
		const toggle = button('Remove protection tag');
		toggle.focus();
		expect(toggle).toHaveFocus();
		await fireEvent.click(toggle);
		expect(props.onDpvChange.mock.calls).toEqual([[false]]);
		expectFlags(true, legalHold, worm);
		await rerender({ dpv: false });
		expectFlags(false, legalHold, worm);
		expect(button('Add protection tag')).toHaveFocus();
		expect(button('Delete')).toBeDisabled();
		await fireEvent.click(button('Delete'));
		expect(props.onDelete).not.toHaveBeenCalled();
	});

	it('waits for confirmed changes in both directions and blocks duplicate actions while busy', async () => {
		const props = actions();
		const { rerender } = render(DpvProtectionBadge, { ...props, ...clear });
		await fireEvent.click(button('Add protection tag'));
		await rerender({ busy: true });
		expect(button('Add protection tag')).toBeDisabled();
		expect(button('Delete')).toBeDisabled();
		await fireEvent.click(button('Add protection tag'));
		await fireEvent.click(button('Delete'));
		expect(props.onDpvChange.mock.calls).toEqual([[true]]);
		expect(props.onDelete).not.toHaveBeenCalled();

		await rerender({ busy: false, dpv: true });
		expectFlags(true, false, false);
		await fireEvent.click(button('Remove protection tag'));
		expect(props.onDpvChange.mock.calls).toEqual([[true], [false]]);
		expect(button('Delete')).toBeDisabled();
		await rerender({ dpv: false });
		expect(button('Delete')).toBeEnabled();
		await rerender({ legalHold: true });
		expect(button('Delete')).toBeDisabled();
		await rerender({ legalHold: false, worm: true });
		expect(button('Delete')).toBeDisabled();
		await rerender({ worm: false });
		expect(button('Delete')).toBeEnabled();
	});

	it('keeps the flags visible without granting actions when callbacks are absent', () => {
		render(DpvProtectionBadge, { ...clear, featureEnabled: true });
		expectFlags(false, false, false);
		expect(screen.getAllByRole('button')).toHaveLength(1);
		expect(button('Delete')).toBeDisabled();
	});

	it('blocks actions when a refresh leaves a flag unconfirmed', async () => {
		const props = actions();
		const { rerender } = render(DpvProtectionBadge, { ...props, ...clear });
		await rerender({ worm: undefined });
		expect(screen.getByRole('status')).toHaveTextContent('Protection is unconfirmed');
		expect(screen.queryByRole('button', { name: 'Add protection tag' })).toBeNull();
		expect(button('Delete')).toBeDisabled();
		await fireEvent.click(button('Delete'));
		expect(props.onDelete).not.toHaveBeenCalled();
	});

	it('links native keyboard controls to a polite live status scoped to each version', () => {
		render(DpvProtectionBadge, { ...actions(), ...clear });
		render(DpvProtectionBadge, { ...actions(), ...clear, worm: true });
		const groups = screen.getAllByRole('group', { name: 'Version protection' });
		expect(groups).toHaveLength(2);
		const statuses = groups.map(group => within(group).getByRole('status'));
		expect(statuses[0].id).not.toBe(statuses[1].id);
		expect(statuses[0]).toHaveAttribute('aria-live', 'polite');
		expect(statuses[0]).toHaveAttribute('aria-atomic', 'true');
		for (const control of within(groups[0]).getAllByRole('button')) {
			expect(control).toBeInstanceOf(HTMLButtonElement);
			expect(control).toHaveAttribute('type', 'button');
			expect(control).toHaveAttribute('aria-describedby', statuses[0].id);
			control.focus();
			expect(control).toHaveFocus();
		}
		const secondDelete = within(groups[1]).getByRole('button', { name: 'Delete' });
		expect(secondDelete).toHaveAttribute('aria-describedby', statuses[1].id);
	});

	it('updates protection and action labels in place when the locale changes', async () => {
		render(DpvProtectionBadge, { ...actions(), ...clear, legalHold: true });
		const group = screen.getByRole('group', { name: 'Version protection' });
		setLocale('zh');
		await tick();
		expect(group).toHaveAccessibleName('版本保护');
		expect(group).toHaveTextContent('法律保留');
		expect(button('添加保护标记')).toBeEnabled();
		expect(button('删除')).toBeDisabled();
		setLocale('de');
		await tick();
		expect(group).toHaveAccessibleName('Versionsschutz');
		expect(group).toHaveTextContent('Rechtliche Sperre');
		expect(button('Schutzmarkierung hinzufügen')).toBeEnabled();
		expect(button('Löschen')).toBeDisabled();
	});
});
