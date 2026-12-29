import { expect, it, vi } from 'vitest';
import { fireEvent } from '@testing-library/svelte/svelte5';
import { blockDialogShortcuts } from './blockDialogShortcuts';

it('applies help shortcut changes without remounting the dialog', async () => {
	const parent = document.createElement('div');
	const dialog = document.createElement('div');
	dialog.setAttribute('role', 'dialog');
	const content = document.createElement('div');
	const close = document.createElement('button');
	dialog.append(content, close);
	parent.append(dialog);
	const shortcut = vi.fn();
	parent.addEventListener('keydown', shortcut);
	const action = blockDialogShortcuts(content, true);

	await fireEvent.keyDown(close, { key: '?' });
	expect(shortcut).toHaveBeenCalledTimes(1);
	action?.update(false);
	await fireEvent.keyDown(close, { key: '?' });
	expect(shortcut).toHaveBeenCalledTimes(1);
	action?.update(true);
	await fireEvent.keyDown(close, { key: 'a' });
	expect(shortcut).toHaveBeenCalledTimes(1);
	await fireEvent.keyDown(close, { key: '?' });
	expect(shortcut).toHaveBeenCalledTimes(2);
	action?.destroy();
	await fireEvent.keyDown(close, { key: 'a' });
	expect(shortcut).toHaveBeenCalledTimes(3);
});
