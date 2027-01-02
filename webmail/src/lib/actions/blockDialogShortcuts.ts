import { on } from 'svelte/events';

// Listen on the whole dialog, including its close button. Tab and Escape
// still belong to the focus trap. Single-key inbox actions must stay outside.
export function blockDialogShortcuts(node: HTMLElement, allowHelpToggle = false) {
	const dialog = node.closest<HTMLElement>('[role="dialog"]');
	if (!dialog) return;
	const destroy = on(dialog, 'keydown', event => {
		if (allowHelpToggle && event.key === '?') return;
		if (event.key.length === 1 && !event.ctrlKey && !event.metaKey) event.stopPropagation();
	});
	return {
		update(next = false) { allowHelpToggle = next; },
		destroy,
	};
}
