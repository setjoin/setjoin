import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { t } from '$lib/i18n';

const api = vi.hoisted(() => ({
	featureList: vi.fn(),
	featureSet: vi.fn(),
	getDefaults: vi.fn(),
	putDefaults: vi.fn(),
}));

vi.mock('$lib/admin/client', () => ({
	adminFeatureList: api.featureList,
	adminFeatureSet: api.featureSet,
	adminGetJitDefaults: api.getDefaults,
	adminPutJitDefaults: api.putDefaults,
}));

import JitSettingsPanel from './JitSettingsPanel.svelte';

describe('JitSettingsPanel', () => {
	beforeEach(() => {
		vi.clearAllMocks();
		api.featureList.mockResolvedValue([{ key: 'rbac.jit', enabled: false }]);
		api.getDefaults.mockResolvedValue({
			defaultMaxDurationMinutes: 480,
			defaultRequireJustification: false,
		});
		api.featureSet.mockResolvedValue(undefined);
		api.putDefaults.mockResolvedValue(undefined);
	});

	afterEach(() => {
		vi.unstubAllGlobals();
	});

	it.each(['featureList', 'getDefaults'] as const)('withholds editable settings if %s fails', async (read) => {
		api[read].mockRejectedValueOnce(new Error('Settings unavailable'));
		render(JitSettingsPanel);

		expect(await screen.findByRole('alert')).toBeVisible();
		expect(screen.queryByRole('switch')).toBeNull();
		expect(screen.queryByRole('combobox')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		expect(api.featureSet).not.toHaveBeenCalled();
		expect(api.putDefaults).not.toHaveBeenCalled();
	});

	it('submits the reviewed defaults once and locks them until the write settles', async () => {
		const pending = Promise.withResolvers<void>();
		api.putDefaults.mockReturnValueOnce(pending.promise);
		render(JitSettingsPanel);
		const save = await screen.findByRole('button', { name: t('admin.jit.defaults_save') });
		save.click();
		save.click();
		expect(api.putDefaults).toHaveBeenCalledOnce();
		await waitFor(() => expect(screen.getByRole('combobox')).toBeDisabled());
		expect(screen.getByRole('switch', { name: t('admin.jit.policy_require_justif') })).toBeDisabled();
		pending.resolve();
		await waitFor(() => expect(save).toBeEnabled());
	});

	it('locks the switch until the write settles, rolls back on failure and clears the error on retry', async () => {
		let rejectWrite!: (reason: Error) => void;
		api.featureSet.mockReturnValueOnce(new Promise<void>((_, reject) => {
			rejectWrite = reject;
		}));
		render(JitSettingsPanel);
		const toggle = await screen.findByRole('switch', { name: /Just-in-time activation/i });
		async function enable() {
			await fireEvent.click(toggle);
			const dialog = within(await screen.findByRole('dialog'));
			await fireEvent.input(dialog.getByRole('textbox'), { target: { value: 'Quarterly audit' } });
			await fireEvent.click(dialog.getByRole('button', { name: 'Turn on' }));
		}

		await enable();
		expect(toggle).toBeDisabled();
		expect(api.featureSet).toHaveBeenCalledTimes(1);
		rejectWrite(new Error('Update failed'));
		expect(await screen.findByRole('alert')).toBeVisible();
		expect(toggle).toBeEnabled();
		expect(toggle).not.toBeChecked();

		await enable();
		await waitFor(() => expect(toggle).toBeEnabled());
		expect(api.featureSet).toHaveBeenCalledTimes(2);
		expect(toggle).toBeChecked();
		expect(screen.queryByRole('alert')).toBeNull();
	});

	it('prompts for an audit reason inside a Dialog (never window.prompt) when enabling JIT', async () => {
		const promptSpy = vi.fn(() => {
			throw new Error('prompt() must not be called');
		});
		vi.stubGlobal('prompt', promptSpy);

		render(JitSettingsPanel);
		const toggle = (await screen.findByRole('switch', {
			name: /Just-in-time activation/i,
		})) as HTMLInputElement;
		expect(toggle.checked).toBe(false);

		await fireEvent.click(toggle);
		const dialog = await screen.findByRole('dialog');
		expect(dialog).toHaveTextContent(/every eligible admin/i);

		const reasonBox = within(dialog).getByRole('textbox');
		await fireEvent.input(reasonBox, { target: { value: 'Enable JIT for quarterly audit' } });
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Turn on' }));

		await waitFor(() =>
			expect(api.featureSet).toHaveBeenCalledWith(
				'rbac.jit',
				true,
				'Enable JIT for quarterly audit'
			)
		);
		expect(promptSpy).not.toHaveBeenCalled();
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(toggle.checked).toBe(true);
	});

	it('reverts the toggle when cancelling the enable or disable Dialog', async () => {
		api.featureList.mockResolvedValueOnce([{ key: 'rbac.jit', enabled: true }]);
		render(JitSettingsPanel);
		const toggle = (await screen.findByRole('switch', {
			name: /Just-in-time activation/i,
		})) as HTMLInputElement;
		expect(toggle.checked).toBe(true);

		await fireEvent.click(toggle);
		const dialog = await screen.findByRole('dialog');
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
		expect(api.featureSet).not.toHaveBeenCalled();
		expect(toggle.checked).toBe(true);
	});

	it('prompts for an audit reason inside a Dialog when disabling JIT', async () => {
		api.featureList.mockResolvedValueOnce([{ key: 'rbac.jit', enabled: true }]);
		render(JitSettingsPanel);
		const toggle = (await screen.findByRole('switch', {
			name: /Just-in-time activation/i,
		})) as HTMLInputElement;

		await fireEvent.click(toggle);
		const dialog = await screen.findByRole('dialog');
		await fireEvent.input(within(dialog).getByRole('textbox'), {
			target: { value: 'Emergency incident response' },
		});
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Turn off' }));

		await waitFor(() =>
			expect(api.featureSet).toHaveBeenCalledWith(
				'rbac.jit',
				false,
				'Emergency incident response'
			)
		);
		expect(toggle.checked).toBe(false);
	});
});
